#!/usr/bin/env python3
"""backstop - regular expressions that can't be turned into a denial of service.

A "regex denial of service" (ReDoS) happens when a pattern with nested or
overlapping quantifiers (e.g. ``^(a+)+$``) meets a crafted input: a backtracking
engine explores exponentially many paths and hangs on a tiny string. The robust
fix is a linear-time engine (RE2), which matches the same regex without
backtracking.

  * search_linear(pattern, text)      - uses RE2. No catastrophic backtracking.
        Use this for untrusted patterns or untrusted input.
  * search_guarded(pattern, text, s)  - stdlib `re` under a wall-clock timeout:
        a mitigation for when you are stuck with a backtracking engine; raises
        TimedOut instead of hanging.
  * search_unsafe(pattern, text)      - stdlib `re`, no guard; included ONLY to
        demonstrate the blow-up in the tests.
"""
from __future__ import annotations

import re
import signal

import re2


class TimedOut(Exception):
    """A match exceeded its time budget (likely catastrophic backtracking)."""


def search_linear(pattern: str, text: str):
    """Match with RE2 (linear time, no backtracking)."""
    return re2.search(pattern, text)


def search_unsafe(pattern: str, text: str):
    """DO NOT USE on untrusted input/patterns. Backtracking engine (can ReDoS)."""
    return re.search(pattern, text)


def search_guarded(pattern: str, text: str, seconds: float = 1.0):
    """Run stdlib `re` but abort after `seconds` (main thread, Unix only)."""
    def _raise(_sig, _frame):
        raise TimedOut(f"match exceeded {seconds}s")

    old = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return re.search(pattern, text)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("usage: backstop.py PATTERN TEXT", file=sys.stderr)
        raise SystemExit(2)
    m = search_linear(sys.argv[1], sys.argv[2])
    print("MATCH" if m else "NO MATCH")
