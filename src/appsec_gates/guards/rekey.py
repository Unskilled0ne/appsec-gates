#!/usr/bin/env python3
"""rekey - rotate the session id on login (stop session fixation).

Session fixation: an attacker gets a victim to use a session id the attacker
already knows (via a link, a planted cookie, etc.). If the server keeps that same
id after the victim authenticates, the attacker's known id is now an
authenticated session - they are logged in as the victim. The fix is to issue a
brand-new session id at every privilege change (login) and invalidate the old
one.

  * SessionStore.login_safe(old_id, user)   - authenticates under a NEW id and
        destroys the old one. Use this.
  * SessionStore.login_unsafe(old_id, user)  - authenticates the existing id in
        place; included ONLY to demonstrate the fixation in the tests.
"""
from __future__ import annotations

import secrets


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, dict] = {}

    def new_anonymous(self) -> str:
        sid = secrets.token_hex(16)
        self._sessions[sid] = {"user": None, "authenticated": False}
        return sid

    def adopt(self, sid: str) -> None:
        """Simulate a client presenting a (possibly attacker-chosen) session id."""
        self._sessions.setdefault(sid, {"user": None, "authenticated": False})

    def is_authenticated_as(self, sid: str, user: str) -> bool:
        s = self._sessions.get(sid)
        return bool(s and s["authenticated"] and s["user"] == user)

    def exists(self, sid: str) -> bool:
        return sid in self._sessions

    def login_unsafe(self, old_id: str, user: str) -> str:
        """DO NOT USE. Authenticates the existing id in place (fixation)."""
        self._sessions[old_id] = {"user": user, "authenticated": True}
        return old_id

    def login_safe(self, old_id: str, user: str) -> str:
        """Authenticate under a fresh id and destroy the old one."""
        self._sessions.pop(old_id, None)
        new_id = secrets.token_hex(16)
        self._sessions[new_id] = {"user": user, "authenticated": True}
        return new_id


if __name__ == "__main__":
    store = SessionStore()
    anon = store.new_anonymous()
    sid = store.login_safe(anon, "alice")
    print("old kept:", store.exists(anon), "new authed:", store.is_authenticated_as(sid, "alice"))
