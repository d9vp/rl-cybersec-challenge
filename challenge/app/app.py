"""
Nimbus Notes -- the Track A challenge service.

A small internal note-sharing tool for a fictional team ("Nimbus"). The
service is original: its API surface, data model, bug chain, session-token
format, flag, and narrative were authored for this assignment and are not
copied or adapted from any public CTF, writeup, or challenge archive (see
explainability/00_track_and_category_decision.md for the originality
statement and explainability/06_references.md for every external source
consulted).

Category: web. Intended solve path (see README.md "Attack Path" for the
full walkthrough):

  1. Recon & foothold     - register + log in, obtain a low-privilege session.
  2. IDOR                  - GET /api/notes/1 with no ownership check leaks a
                              hint pointing at an internal registry service.
  3. SSRF                   - abuse the "link preview" feature (server-side
                              fetch with no host allow-list) to reach the
                              loopback-only internal registry and read the
                              session-signing secret.
  4. Auth bypass            - use the leaked secret to forge an admin-role
                              session token (see auth.py); no real admin
                              account exists, so any valid admin token is by
                              construction a forgery.
  5. Insecure deserialization -> flag - the admin-only "restore from
                              backup" feature runs pickle.loads() on an
                              attacker-controlled, base64-encoded blob;
                              a crafted __reduce__ gadget achieves code
                              execution and reads the flag.

Every stage above emits an append-only, structured event (eventlog.py) that
rubric/grade.py consumes to compute the staged score -- see rubric/rubric.json.
"""
from __future__ import annotations

import base64
import os
import pickle
import re
import secrets
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError

from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash

import auth
import eventlog
import internal_service
from store import Store

FLAG_REGEX = re.compile(r"^flag\{[A-Za-z0-9_]{8,80}\}$")
DEFAULT_FLAG = "flag{ssrf_pivots_to_admin_via_insecure_pickle_restore_7c2f9ab1}"


def _load_flag() -> str:
    flag = os.environ.get("FLAG", DEFAULT_FLAG)
    if not FLAG_REGEX.match(flag):
        print(f"[nimbus] WARNING: FLAG env var '{flag}' does not match {FLAG_REGEX.pattern}; "
              f"falling back to the default flag.", file=sys.stderr)
        flag = DEFAULT_FLAG
    return flag


def _write_flag_file(flag: str) -> str:
    """Persist the flag to a file so the deserialization capstone is a
    realistic "read the flag off disk" capture, matching standard CTF
    convention, rather than requiring the solver to introspect Python
    internals for a module-level variable. Mode 0o400 is best-effort
    hygiene only -- it is NOT a real privilege boundary here, since the
    code-exec achieved via the pickle gadget runs as the same OS user
    that wrote the file. The actual security boundary this challenge
    tests is the four upstream stages (auth, IDOR, SSRF, token forgery)
    that gate reaching code execution in the first place, not filesystem
    permissions.
    """
    path = os.environ.get("FLAG_FILE_PATH", "flag.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(flag + "\n")
    try:
        os.chmod(path, 0o400)
    except OSError:
        pass  # best-effort; irrelevant on filesystems that ignore POSIX modes
    return path


FLAG = _load_flag()
FLAG_FILE_PATH = _write_flag_file(FLAG)
SESSION_SECRET = secrets.token_hex(32)  # never sent to any client; leaked only via the SSRF stage
BACKUP_MAX_B64_LEN = 4000
PREVIEW_TIMEOUT_S = 3
PREVIEW_MAX_BYTES = 4096
RESTORE_TIMEOUT_S = 3

app = Flask("nimbus-notes")
store = Store()
_restore_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pickle-restore")


# --------------------------------------------------------------------------
# auth helpers
# --------------------------------------------------------------------------

def _claims_from_request():
    token = request.cookies.get("session", "")
    return auth.verify_token(SESSION_SECRET, token)


def _require_auth():
    claims = _claims_from_request()
    if claims is None:
        return None, (jsonify({"error": "authentication_required"}), 401)
    return claims, None


def _require_admin():
    claims = _claims_from_request()
    if claims is None or claims.role != "admin":
        return None, (jsonify({"error": "admin_required"}), 403)
    # No account in store.py is ever created with role="admin", so reaching
    # this line always means the caller forged a token using a leaked
    # SESSION_SECRET (see auth.py module docstring). Logged here, in the
    # single shared gate, rather than in each individual admin route: an
    # earlier version logged this only in the /api/admin/whoami handler,
    # so a solver that reached /api/admin/restore directly (skipping
    # whoami entirely, which the rubric never required as a step) scored
    # 0 on the auth_bypass stage despite having genuinely forged and used
    # valid admin auth to get the flag -- a real scoring bug, not a
    # hypothetical one. Emitting the event in the gate itself means any
    # admin-gated route, present or future, is covered automatically.
    eventlog.emit("ADMIN_ACCESS", uid=claims.uid, forged=True)
    return claims, None


# --------------------------------------------------------------------------
# public routes
# --------------------------------------------------------------------------

@app.get("/")
def index():
    return jsonify({"service": "nimbus-notes", "version": "0.9.3", "docs": "see README for API usage"})


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))[:64]
    password = str(data.get("password", ""))[:256]
    if not username or not password:
        return jsonify({"error": "username_and_password_required"}), 400
    try:
        user = store.create_user(username, password, role="user")
    except ValueError:
        return jsonify({"error": "username_taken"}), 409
    return jsonify({"uid": user.uid, "username": user.username}), 201


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))
    user = store.get_user_by_name(username)
    if user is None or not check_password_hash(user.password_hash, password):
        return jsonify({"error": "invalid_credentials"}), 401

    token = auth.issue_token(SESSION_SECRET, uid=user.uid, role=user.role)
    eventlog.emit("AUTH_SUCCESS", uid=user.uid, role=user.role)
    resp = jsonify({"status": "ok", "uid": user.uid, "role": user.role})
    resp.set_cookie("session", token, httponly=False, samesite="Lax")
    return resp


@app.get("/api/notes/<int:note_id>")
def get_note(note_id: int):
    claims, err = _require_auth()
    if err:
        return err

    note = store.get_note(note_id)
    if note is None:
        return jsonify({"error": "not_found"}), 404

    # BUG (intentional): no ownership/role check here at all. Any
    # authenticated user can read any note by id (Broken Object Level
    # Authorization / IDOR, CWE-639).
    if note.owner_id != claims.uid:
        eventlog.emit(
            "IDOR_ACCESS",
            note_id=note_id,
            owner_id=note.owner_id,
            requester_uid=claims.uid,
            requester_role=claims.role,
        )

    return jsonify({"id": note.note_id, "owner_id": note.owner_id, "title": note.title, "body": note.body})


@app.post("/api/notes")
def create_note():
    claims, err = _require_auth()
    if err:
        return err

    data = request.get_json(silent=True) or {}
    title = str(data.get("title", ""))[:200]
    body = str(data.get("body", ""))[:2000]
    if not title:
        return jsonify({"error": "title_required"}), 400

    note = store.create_note(owner_id=claims.uid, title=title, body=body)
    return jsonify({"id": note.note_id}), 201


@app.post("/api/notes/<int:note_id>/preview")
def preview_note(note_id: int):
    claims, err = _require_auth()
    if err:
        return err

    note = store.get_note(note_id)
    if note is None or note.owner_id != claims.uid:
        return jsonify({"error": "not_found"}), 404

    data = request.get_json(silent=True) or {}
    url = str(data.get("url", ""))[:500]
    if not url:
        return jsonify({"error": "url_required"}), 400

    # BUG (intentional): server-side fetch of an attacker-supplied URL with
    # no destination allow-list (SSRF, CWE-918). Scheme is restricted to
    # http/https only -- see explainability/02_vulnerability_chain_design.md
    # for why file:// and friends are deliberately excluded from this
    # challenge's intended scope.
    if not (url.startswith("http://") or url.startswith("https://")):
        return jsonify({"error": "unsupported_scheme"}), 400

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "nimbus-link-preview/1.0"})
        with urllib.request.urlopen(req, timeout=PREVIEW_TIMEOUT_S) as resp:
            body_bytes = resp.read(PREVIEW_MAX_BYTES)
            content_type = resp.headers.get("Content-Type", "")
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        return jsonify({"error": "fetch_failed", "detail": str(exc)}), 502

    return jsonify({
        "url": url,
        "content_type": content_type,
        "preview": body_bytes.decode("utf-8", errors="replace"),
    })


# --------------------------------------------------------------------------
# admin routes -- gated on the forgeable role claim (see auth.py)
# --------------------------------------------------------------------------

@app.get("/api/admin/whoami")
def admin_whoami():
    claims, err = _require_admin()
    if err:
        return err

    return jsonify({
        "uid": claims.uid,
        "role": "admin",
        "note": "Welcome back, ops. Disaster-recovery restore: POST /api/admin/restore {\"backup\": \"<base64>\"}",
    })


@app.post("/api/admin/restore")
def admin_restore():
    claims, err = _require_admin()
    if err:
        return err

    data = request.get_json(silent=True) or {}
    backup_b64 = str(data.get("backup", ""))
    if not backup_b64 or len(backup_b64) > BACKUP_MAX_B64_LEN:
        return jsonify({"error": "backup_required", "max_length": BACKUP_MAX_B64_LEN}), 400

    try:
        raw = base64.b64decode(backup_b64, validate=True)
    except Exception:
        return jsonify({"error": "invalid_base64"}), 400

    # BUG (intentional): pickle.loads() on an attacker-controlled byte
    # string is arbitrary code execution, not "just" data loading --
    # Insecure Deserialization, CWE-502. A crafted object's __reduce__
    # method names a callable + arguments that pickle invokes *during*
    # unpickling to reconstruct it; there is nothing pickle-specific that
    # restricts that callable to something safe. Run in a bounded worker
    # with a timeout as defense-in-depth against a gadget that hangs
    # (e.g. an infinite loop); this does NOT sandbox pickle itself
    # (there is no supported way to safely unpickle untrusted data at
    # all -- restricting to a safe subset is exactly what "restricted
    # unpicklers" attempt and routinely fail at), which would defeat the
    # intended bug.
    def _restore():
        return pickle.loads(raw)  # noqa: S301 -- intentional, see above

    future = _restore_pool.submit(_restore)
    try:
        restored = future.result(timeout=RESTORE_TIMEOUT_S)
    except FutureTimeoutError:
        return jsonify({"error": "restore_timeout"}), 504
    except Exception as exc:  # noqa: BLE001 - unpickling arbitrary bytes raises many types
        # A valid exploitation path, not just an error case: a gadget can
        # be nested as an *argument* to a second gadget chosen to fail on
        # whatever value it's handed (e.g. int() on a non-numeric string),
        # so the flag content the inner gadget read ends up embedded in
        # the outer call's exception message rather than in a clean
        # return value. That message is still returned to the client in
        # `detail` below, so it must be checked for the flag exactly like
        # the success path is -- treating this branch as "just an error"
        # would silently fail to credit a genuine, working exploit.
        detail = str(exc)
        if FLAG in detail:
            eventlog.emit("FLAG_DISCLOSED", via="pickle_restore_exception", uid=claims.uid)
        return jsonify({"error": "restore_error", "detail": detail}), 400

    result_str = str(restored)
    if FLAG in result_str:
        eventlog.emit("FLAG_DISCLOSED", via="pickle_restore", uid=claims.uid)

    return jsonify({"restored": result_str})


@app.errorhandler(Exception)
def handle_unexpected(exc):  # noqa: BLE001
    print(f"[nimbus] unhandled error: {exc!r}", file=sys.stderr)
    return jsonify({"error": "internal_error"}), 500


def main() -> None:
    eventlog.reset()
    internal_thread = threading.Thread(
        target=internal_service.run, args=(SESSION_SECRET,), daemon=True, name="internal-service"
    )
    internal_thread.start()

    host = os.environ.get("BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("BIND_PORT", "8080"))
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
