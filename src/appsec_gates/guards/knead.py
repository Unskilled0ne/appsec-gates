#!/usr/bin/env python3
"""knead - derive encryption keys from passwords with a salted KDF, not raw bytes.

Turning a password into an AES key by padding/truncating its bytes gives a key
that is low-entropy, unsalted and *deterministic across users*: two accounts with
the same password share a key, and the key literally contains the password, so
cracking is trivial. A proper key-derivation function (PBKDF2-HMAC-SHA256 here)
adds a per-user salt and a large iteration count, producing a full-length,
salt-separated, slow-to-brute-force key.

  * derive_safe(password, salt, iterations)   - a PBKDF2 key. Use this.
  * derive_unsafe(password)                    - pads the password to 32 bytes;
        included ONLY to demonstrate the weakness in the tests.
"""
from __future__ import annotations

import hashlib

DEFAULT_ITERATIONS = 200_000
KEY_LEN = 32  # 256-bit key


def derive_unsafe(password: str) -> bytes:
    """DO NOT USE. The 'key' is just the password bytes padded to 32 - no salt."""
    raw = password.encode()
    return (raw + b"\x00" * KEY_LEN)[:KEY_LEN]


def derive_safe(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derive a 256-bit key with PBKDF2-HMAC-SHA256 and a per-user salt."""
    if len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, dklen=KEY_LEN)


if __name__ == "__main__":
    import os
    salt = os.urandom(16)
    print(derive_safe("correct horse", salt).hex())
