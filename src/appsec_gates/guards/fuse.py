#!/usr/bin/env python3
"""fuse - password-reset tokens that expire and can be used only once.

A reset link is a bearer credential. If the token never expires, an old link
(sitting in an inbox, a proxy log, a browser history) stays valid forever; if it
can be used more than once, an attacker who observes it can reset the account
again later. A correct token is single-use and short-lived - it "burns" on first
use.

  * ResetStore.issue(user, now)               - mint a token.
  * ResetStore.consume_safe(token, now)        - return the user once, within the
        TTL, then invalidate it. Use this.
  * ResetStore.consume_unsafe(token)           - returns the user with no expiry
        or single-use check; included ONLY to demonstrate the abuse in tests.
"""
from __future__ import annotations

import secrets


class _Entry:
    __slots__ = ("user", "issued_at", "used")

    def __init__(self, user: str, issued_at: int) -> None:
        self.user = user
        self.issued_at = issued_at
        self.used = False


class ResetStore:
    def __init__(self, ttl_seconds: int = 900) -> None:
        self.ttl_seconds = ttl_seconds  # default 15 minutes
        self._tokens: dict[str, _Entry] = {}

    def issue(self, user: str, now: int) -> str:
        token = secrets.token_urlsafe(32)
        self._tokens[token] = _Entry(user=user, issued_at=now)
        return token

    def consume_unsafe(self, token: str):
        """DO NOT USE. No expiry, no single-use: the token works forever, repeatedly."""
        entry = self._tokens.get(token)
        return entry.user if entry else None

    def consume_safe(self, token: str, now: int):
        """Return the user only if the token is unused and within the TTL, then burn it."""
        entry = self._tokens.get(token)
        if entry is None or entry.used:
            return None
        if now - entry.issued_at > self.ttl_seconds:
            return None
        entry.used = True  # burn on first successful use
        return entry.user


if __name__ == "__main__":
    store = ResetStore()
    t = store.issue("alice", now=0)
    print("first:", store.consume_safe(t, now=1))
    print("second:", store.consume_safe(t, now=2))
