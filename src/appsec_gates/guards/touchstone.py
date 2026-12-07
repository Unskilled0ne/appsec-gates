#!/usr/bin/env python3
"""touchstone - verify a downloaded artifact against a pinned SHA-256 before use.

Fetching a dependency, binary, model file or config over the network and using it
without checking its hash trusts the network, the mirror and the CDN. A
compromised mirror or a man-in-the-middle swaps the bytes and you execute/load
theirs (a supply-chain attack). The fix is to pin the expected SHA-256 and refuse
anything that doesn't match, comparing in constant time.

  * load_safe(data, expected_sha256)   - return the bytes only if they match the
        pinned digest; raise IntegrityError otherwise. Use this.
  * load_unsafe(data, expected_sha256) - returns the bytes without checking;
        included ONLY to demonstrate the tampering in the tests.
  * digest(data)                        - the SHA-256 hex digest.
"""
from __future__ import annotations

import hashlib
import hmac


class IntegrityError(Exception):
    """Raised when an artifact's hash does not match the pinned digest."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_unsafe(data: bytes, expected_sha256: str) -> bytes:
    """DO NOT USE. Returns the bytes without verifying the digest."""
    return data


def load_safe(data: bytes, expected_sha256: str) -> bytes:
    """Return the bytes only if their SHA-256 equals the pinned digest."""
    actual = digest(data)
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        raise IntegrityError(f"artifact digest mismatch: expected {expected_sha256}, got {actual}")
    return data


if __name__ == "__main__":
    blob = b"trusted release v1"
    pin = digest(blob)
    print("ok:", load_safe(blob, pin) == blob)
