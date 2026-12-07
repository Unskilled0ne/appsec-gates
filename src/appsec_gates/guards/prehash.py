#!/usr/bin/env python3
"""prehash - defeat bcrypt's 72-byte truncation by SHA-256 pre-hashing.

bcrypt silently ignores everything past the first 72 bytes of a password. For a
long passphrase (or a password manager's 100-char string), two different inputs
that share their first 72 bytes produce the same hash - so an attacker who knows
the first 72 bytes authenticates with any tail. The fix is to hash the password
with SHA-256 first and feed bcrypt the fixed-length digest (base64-encoded), so
every byte of the input affects the result.

  * hash_safe(password)            - bcrypt over the SHA-256 digest. Use this.
  * verify_safe(password, stored)  - matching verifier.
  * hash_unsafe / verify_unsafe    - bcrypt over the raw password; included ONLY
        to demonstrate the truncation collision in the tests.
"""
from __future__ import annotations

import base64
import hashlib

import bcrypt


def _digest(password: str) -> bytes:
    return base64.b64encode(hashlib.sha256(password.encode()).digest())


def hash_unsafe(password: str, rounds: int = 4) -> bytes:
    """DO NOT USE. bcrypt over the raw password - truncates at 72 bytes."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=rounds))


def verify_unsafe(password: str, stored: bytes) -> bool:
    """DO NOT USE. Verifier for the truncating hash."""
    return bcrypt.checkpw(password.encode(), stored)


def hash_safe(password: str, rounds: int = 4) -> bytes:
    """bcrypt over the SHA-256 digest, so the full password length matters."""
    return bcrypt.hashpw(_digest(password), bcrypt.gensalt(rounds=rounds))


def verify_safe(password: str, stored: bytes) -> bool:
    """Verify a password against a prehash_safe hash."""
    return bcrypt.checkpw(_digest(password), stored)


if __name__ == "__main__":
    h = hash_safe("a very long passphrase " * 5)
    print("verified:", verify_safe("a very long passphrase " * 5, h))
