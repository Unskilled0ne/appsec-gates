#!/usr/bin/env python3
"""pinion - verify a JWT's signature and pin its algorithm before trusting it.

A JWT is only as trustworthy as its verification. Two classic ways to get it
wrong let an attacker mint their own "admin" token:

  * reading the claims WITHOUT verifying the signature (``verify_signature:
    False``) - the single most common JWT bug;
  * not pinning the algorithm, so an ``alg: none`` token or a token signed with
    the wrong key/scheme is accepted.

  * verify_safe(token, public_pem) - verifies the RS256 signature against the
        issuer's public key with the algorithm pinned. Use this.
  * read_unverified(token)         - decodes claims without checking the
        signature; included ONLY to demonstrate the forgery in the tests. Never
        authorize on its output.
"""
from __future__ import annotations

import jwt


def verify_safe(token: str, public_pem: bytes) -> dict:
    """Verify the signature with the issuer's public key; pin RS256."""
    return jwt.decode(token, public_pem, algorithms=["RS256"])


def read_unverified(token: str) -> dict:
    """DO NOT AUTHORIZE ON THIS. Returns claims without verifying the signature."""
    return jwt.decode(token, options={"verify_signature": False})


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("usage: pinion.py TOKEN PUBLIC_KEY_PEM_PATH", file=sys.stderr)
        raise SystemExit(2)
    with open(sys.argv[2], "rb") as fh:
        pub = fh.read()
    try:
        print("verified:", verify_safe(sys.argv[1], pub))
    except jwt.InvalidTokenError as exc:
        print(f"rejected: {type(exc).__name__}")
        raise SystemExit(1)
