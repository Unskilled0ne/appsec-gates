#!/usr/bin/env python3
"""imprint - pin third-party scripts with Subresource Integrity (SRI).

A page that loads a script from a CDN with no ``integrity`` attribute runs
whatever bytes the CDN returns. If that CDN (or the account, or the path) is
compromised, the attacker's JavaScript runs in your origin - a supply-chain
attack. SRI pins the expected content: the browser computes the hash of what it
fetched and refuses to run it unless the hash matches the one you published.

  * compute_sri(content, algo="sha384")   - the SRI token for some bytes.
  * verify_safe(content, expected_sri)     - True only if the content matches the
        pinned hash. Use this to gate loading.
  * verify_unsafe(content)                  - loads unconditionally (no integrity
        check); included ONLY to demonstrate the risk in the tests.
"""
from __future__ import annotations

import base64
import hashlib

_ALGOS = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def compute_sri(content: bytes, algo: str = "sha384") -> str:
    """Return an SRI token, e.g. 'sha384-<base64 digest>'."""
    if algo not in _ALGOS:
        raise ValueError(f"unsupported algo: {algo}")
    digest = _ALGOS[algo](content).digest()
    return f"{algo}-{base64.b64encode(digest).decode()}"


def verify_safe(content: bytes, expected_sri: str) -> bool:
    """True iff `content` matches the pinned SRI token (constant-time compare)."""
    try:
        algo, _ = expected_sri.split("-", 1)
    except ValueError:
        return False
    if algo not in _ALGOS:
        return False
    import hmac
    return hmac.compare_digest(compute_sri(content, algo), expected_sri)


def verify_unsafe(content: bytes) -> bool:
    """DO NOT USE for third-party content. Always 'loads', whatever the bytes."""
    return True


if __name__ == "__main__":
    import sys
    data = sys.stdin.buffer.read()
    print(compute_sri(data))
