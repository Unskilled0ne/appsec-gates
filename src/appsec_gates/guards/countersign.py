#!/usr/bin/env python3
"""countersign - reject cross-site requests with a session-bound CSRF token.

Cross-Site Request Forgery: a victim who is logged in to your site visits an
attacker's page, which silently fires a state-changing request (transfer, email
change, delete). The browser attaches the victim's cookies, so the request looks
authentic - unless it must also carry a secret the attacker's page cannot read
or guess. A synchronizer token bound to the session is that secret.

  * issue_token(session_id, secret)            - mint a token for this session.
  * accept_safe(session_id, submitted, secret) - True only for a valid,
        matching, untampered token. Use this to gate state-changing requests.
  * accept_unsafe(session_id, submitted, secret) - performs the action with no
        token check; included ONLY to demonstrate the CSRF in the tests.
"""
from __future__ import annotations

import hashlib
import hmac


def issue_token(session_id: str, secret: bytes) -> str:
    """Token = HMAC(secret, session_id). Bound to the session, unforgeable
    without the server secret."""
    return hmac.new(secret, session_id.encode(), hashlib.sha256).hexdigest()


def accept_safe(session_id: str, submitted: str | None, secret: bytes) -> bool:
    """Accept the request only if the submitted token is valid for this session."""
    if not submitted:
        return False
    expected = issue_token(session_id, secret)
    # Constant-time compare so a wrong token cannot be guessed byte by byte.
    return hmac.compare_digest(expected, submitted)


def accept_unsafe(session_id: str, submitted: str | None, secret: bytes) -> bool:
    """DO NOT USE. Performs the state change with no CSRF check."""
    return True


if __name__ == "__main__":
    import secrets
    import sys
    key = secrets.token_bytes(32)
    sid = sys.argv[1] if len(sys.argv) > 1 else "session-123"
    tok = issue_token(sid, key)
    print("token:", tok)
    print("accepted:", accept_safe(sid, tok, key))
