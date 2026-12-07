#!/usr/bin/env python3
"""brine - password storage done the boring, correct way: Argon2id.

Provides a tiny policy around argon2-cffi:
  * hash_password  - produce an Argon2id hash with vetted parameters
  * verify         - constant-time verify; wrong password or tampered hash fail
  * needs_rehash   - True if a stored hash is weaker than current policy
  * classify       - label an arbitrary stored credential as secure or insecure,
                     so a migration can find md5/sha1/plaintext rows to burn

Argon2id is the password-hashing competition winner and the OWASP first choice
for new applications.
"""
from __future__ import annotations

import re

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

# Parameters at/above OWASP's Argon2id guidance (>= 19 MiB memory, t>=2, p>=1).
_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=64 * 1024,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Markers of credentials that must never be accepted as "stored securely".
_INSECURE = re.compile(
    r"^\$(1|apr1|md5)\$"          # unix md5-crypt
    r"|^[0-9a-f]{32}$"            # bare MD5 hex
    r"|^[0-9a-f]{40}$"            # bare SHA-1 hex
    r"|^[0-9a-f]{64}$",          # bare SHA-256 hex (unsalted fast hash)
    re.IGNORECASE,
)


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify(stored_hash: str, password: str) -> bool:
    try:
        return _HASHER.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    try:
        return _HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def classify(stored: str) -> str:
    """Return 'secure' for a modern adaptive hash, else 'insecure'."""
    if stored.startswith(("$argon2id$", "$argon2i$", "$2a$", "$2b$", "$2y$", "$scrypt$")):
        return "secure"
    if _INSECURE.match(stored.strip()):
        return "insecure"
    # Anything we do not positively recognise (including plaintext) is insecure.
    return "insecure"
