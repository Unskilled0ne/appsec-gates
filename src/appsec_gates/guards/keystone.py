#!/usr/bin/env python3
"""keystone - sign JWTs with a high-entropy secret (a guessable one is forgeable).

An HS256 JWT is only as strong as its signing secret. The signature is an HMAC
anyone can test offline: given one real token, an attacker runs a wordlist
against it, and the moment a candidate verifies they hold the secret - and can
mint any token they like, including ``role: admin``. A long random secret makes
that offline search hopeless.

  * mint(claims, secret)        - issue an HS256 token.
  * crack_hs256(token, wordlist) - the offline attack: return the secret if a
        wordlist entry verifies the token, else None. (A short wordlist stands in
        for a real cracking run.)

The lesson: generate the secret with ``secrets.token_hex(32)`` or longer; never
a word, a product name, or a reused password.
"""
from __future__ import annotations

import jwt


def mint(claims: dict, secret: str) -> str:
    """Issue an HS256-signed JWT."""
    return jwt.encode(claims, secret, algorithm="HS256")


def crack_hs256(token: str, wordlist: list[str]) -> str | None:
    """Return the signing secret if any wordlist entry verifies the token."""
    for candidate in wordlist:
        try:
            jwt.decode(token, candidate, algorithms=["HS256"])
            return candidate
        except jwt.InvalidTokenError:
            continue
    return None


if __name__ == "__main__":
    import secrets
    strong = secrets.token_hex(32)
    print("example strong secret:", strong)
    print("token:", mint({"sub": "alice"}, strong))
