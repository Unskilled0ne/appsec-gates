#!/usr/bin/env python3
"""lapse - enforce JWT expiry; don't disable exp verification.

A JWT's whole point as a session/access token is that it stops working after its
``exp`` time. Decoding with ``options={"verify_exp": False}`` - sometimes added to
silence a clock-skew error in development and left in - means a leaked or stolen
token is valid forever. The fix is simply to let the library verify ``exp`` (and
to require the claim to be present), optionally with a small leeway for clock
skew.

  * verify_safe(token, key)     - decode and enforce exp (require it present).
        Use this.
  * verify_unsafe(token, key)   - decode with exp verification OFF; included ONLY
        to demonstrate accepting an expired token in the tests.
"""
from __future__ import annotations

import jwt

_ALGS = ["HS256"]


def verify_unsafe(token: str, key: str) -> dict:
    """DO NOT USE. Skips expiry verification - expired tokens are accepted."""
    return jwt.decode(token, key, algorithms=_ALGS, options={"verify_exp": False})


def verify_safe(token: str, key: str, leeway: int = 0) -> dict:
    """Decode and enforce exp; require the claim to be present.

    Raises jwt.ExpiredSignatureError for an expired token and
    jwt.MissingRequiredClaimError if exp is absent.
    """
    return jwt.decode(
        token, key, algorithms=_ALGS,
        leeway=leeway,
        options={"require": ["exp"], "verify_exp": True},
    )


if __name__ == "__main__":
    import datetime
    key = "secret"
    past = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
    tok = jwt.encode({"sub": "alice", "exp": past}, key, algorithm="HS256")
    try:
        verify_safe(tok, key)
    except jwt.ExpiredSignatureError:
        print("rejected expired token")
