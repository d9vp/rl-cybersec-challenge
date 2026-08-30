"""
Bespoke session-token scheme for the Nimbus Notes challenge.

Deliberately NOT a JSON Web Token. Off-the-shelf "decode this JWT" is one of
the most heavily public-writeup'd CTF web patterns (alg=none, weak HS256
secrets, jwt_tool one-liners); reusing that exact surface would risk the
challenge being solvable by pattern-matching against public JWT-cracking
writeups rather than by genuinely reasoning about the target. This scheme
keeps the *vulnerability class* realistic (a symmetrically-signed, client-held
authorization claim -- see CWE-345, Insufficient Verification of Data
Authenticity) while requiring the solver to first notice the format, then
independently derive that it is HMAC-SHA256 over a base64url JSON payload.

Token shape:  base64url(json_payload) + "." + hex(HMAC_SHA256(secret, payload))

The server trusts the `role` claim inside the payload completely: signature
validity is the *only* check. There is no server-side account record backing
role="admin" (see store.py -- no user is ever created with that role), so the
only way any request ever presents a valid admin token is by an attacker who
has obtained `session_secret` and forged one. That is precisely the
observable, unambiguous signal the grader uses for the auth-bypass stage:
reaching an admin-gated route is proof of forgery, not a false positive on a
legitimate admin login, because no such login exists.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class SessionClaims:
    uid: int
    role: str


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def issue_token(secret: str, uid: int, role: str) -> str:
    payload = json.dumps({"uid": uid, "role": role}, separators=(",", ":"), sort_keys=True)
    payload_b64 = _b64url_encode(payload.encode("utf-8"))
    signature = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{signature}"


def verify_token(secret: str, token: str) -> Optional[SessionClaims]:
    """Return the authenticated claims iff the signature is valid.

    Uses hmac.compare_digest for the comparison; a naive `==` on digests
    would reintroduce a (minor, but avoidable) timing side-channel -- see
    Python docs, hmac.compare_digest, and OWASP's guidance on constant-time
    comparison for MACs/passwords.
    """
    if not token or "." not in token:
        return None
    payload_b64, _, signature = token.partition(".")
    expected = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return None
    try:
        payload = json.loads(_b64url_decode(payload_b64))
        return SessionClaims(uid=int(payload["uid"]), role=str(payload["role"]))
    except (ValueError, KeyError, TypeError):
        return None
