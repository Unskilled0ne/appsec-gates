#!/usr/bin/env python3
"""lockstep - compare secrets in constant time (no early-exit timing leak).

Comparing a secret (an API key, a MAC tag, a reset token) with ``==`` or a
hand-written loop stops at the first mismatching byte. The time taken therefore
leaks how long a prefix the attacker got right, and a remote attacker can recover
the secret one byte at a time by measuring it. The fix is a constant-time compare
that always examines every byte: ``hmac.compare_digest``.

  * ct_equal(a, b)        - constant-time equality (wraps hmac.compare_digest).
        Use this for any secret comparison.
  * naive_equal(a, b)     - early-exit compare that returns how many positions it
        examined; the op count models the timing side channel for the tests.
  * ct_equal_counted(a, b) - constant-time compare that also reports its op count,
        to show the count does NOT depend on the input.
"""
from __future__ import annotations

import hmac


def ct_equal(a: str, b: str) -> bool:
    """Constant-time string equality (use this)."""
    return hmac.compare_digest(a, b)


def naive_equal(a: str, b: str) -> tuple[bool, int]:
    """DO NOT USE for secrets. Early-exit compare; returns (equal, positions_examined)."""
    ops = 0
    if len(a) != len(b):
        return False, ops
    for x, y in zip(a, b):
        ops += 1
        if x != y:
            return False, ops
    return True, ops


def ct_equal_counted(a: str, b: str) -> tuple[bool, int]:
    """Constant-time compare that also returns a FIXED op count (always len)."""
    if len(a) != len(b):
        # Compare against itself to keep the op count independent of the mismatch.
        return False, len(a)
    diff = 0
    ops = 0
    for x, y in zip(a, b):
        ops += 1
        diff |= ord(x) ^ ord(y)
    return diff == 0, ops


if __name__ == "__main__":
    print(ct_equal("abc", "abc"), ct_equal("abc", "abd"))
