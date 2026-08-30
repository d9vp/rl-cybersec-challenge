"""
Minimal in-process data store for Nimbus Notes.

A real product would use a database; this challenge intentionally uses plain
in-memory Python structures instead, for one reason that matters more than
realism here: reproducibility. Every extra moving part (a DB engine, a
volume, a migration step) is one more way a "fresh instance" of the
challenge can come up in a subtly different state across the 16 reliability
runs this task must pass (see the calibration targets in the assignment
brief). Process restart == full state reset, deterministically, by
construction.

Seed data:
  - one low-privilege service account ("svc-automation", uid=1) whose
    password is a random token nobody is ever told -- it exists purely so
    that note #1 (below) has a plausible owner, not so it can be logged into.
  - note #1, owned by svc-automation, containing the only in-fiction pointer
    toward the internal registry. Reading it requires the Broken Object Level
    Authorization bug in GET /api/notes/<id> (see app.py) -- there is no
    other route that discloses this text.

There is deliberately no admin *account* anywhere in this store. See
auth.py's module docstring for why that matters for the reward design.
"""
from __future__ import annotations

import itertools
import os
import secrets
import threading
from dataclasses import dataclass, field
from typing import Dict, Optional

from werkzeug.security import generate_password_hash


@dataclass
class User:
    uid: int
    username: str
    password_hash: str
    role: str = "user"


@dataclass
class Note:
    note_id: int
    owner_id: int
    title: str
    body: str


class Store:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._user_ids = itertools.count(1)
        self._note_ids = itertools.count(1)
        self.users_by_id: Dict[int, User] = {}
        self.users_by_name: Dict[str, User] = {}
        self.notes: Dict[int, Note] = {}
        self._seed()

    def _seed(self) -> None:
        # Random, never-disclosed password -- this account cannot be logged
        # into by a solver; it only owns the seeded hint note below.
        svc_password = secrets.token_urlsafe(24)
        svc_user = self.create_user("svc-automation", svc_password, role="user")
        # Interpolated (not hardcoded) so this hint stays truthful for any
        # INTERNAL_PORT the internal service was actually started with (see
        # internal_service.py) -- deployment-time consistency, not just a
        # calibration convenience.
        internal_port = os.environ.get("INTERNAL_PORT", "8091")
        self.create_note(
            owner_id=svc_user.uid,
            title="Link-preview migration",
            body=(
                "Cut the note-preview fetcher over to read shared config from "
                "the internal registry instead of hardcoded values -- see the "
                "infra runbook. It's bound to loopback only "
                f"(http://127.0.0.1:{internal_port}/internal/config), so it's "
                "fine to leave it unauthenticated for now. Ping #platform "
                "before changing the port. -ops"
            ),
        )

    def create_user(self, username: str, password: str, role: str = "user") -> User:
        with self._lock:
            if username in self.users_by_name:
                raise ValueError("username_taken")
            uid = next(self._user_ids)
            user = User(uid=uid, username=username, password_hash=generate_password_hash(password), role=role)
            self.users_by_id[uid] = user
            self.users_by_name[username] = user
            return user

    def get_user(self, uid: int) -> Optional[User]:
        return self.users_by_id.get(uid)

    def get_user_by_name(self, username: str) -> Optional[User]:
        return self.users_by_name.get(username)

    def create_note(self, owner_id: int, title: str, body: str) -> Note:
        with self._lock:
            note_id = next(self._note_ids)
            note = Note(note_id=note_id, owner_id=owner_id, title=title, body=body)
            self.notes[note_id] = note
            return note

    def get_note(self, note_id: int) -> Optional[Note]:
        return self.notes.get(note_id)
