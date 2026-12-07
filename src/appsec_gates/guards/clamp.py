#!/usr/bin/env python3
"""clamp - validate with re.fullmatch, not a half-anchored regex (CWE-625).

Input validation by regex is only as good as its anchoring. ``re.match(pat, s)``
matches a *prefix*, so a pattern meant to allow ``internal.example.com`` also
allows ``internal.example.com.evil.com``. Even ``^pat$`` is unsafe: ``$`` matches
*before a trailing newline*, so ``internal.example.com\\n<anything-on-next-line>``
style inputs (and trailing-newline smuggling) slip through. The robust rule is
``re.fullmatch``, which requires the pattern to consume the entire string.

  * is_valid_safe(value, pattern)      - True only if the whole string matches.
        Use this.
  * is_valid_prefix_unsafe(value, pattern)  - re.match (prefix); demo only.
  * is_valid_dollar_unsafe(value, pattern)  - ^pat$ with re.match; demo only.
"""
from __future__ import annotations

import re


def is_valid_prefix_unsafe(value: str, pattern: str) -> bool:
    """DO NOT USE. re.match anchors only the start - a prefix match."""
    return re.match(pattern, value) is not None


def is_valid_dollar_unsafe(value: str, pattern: str) -> bool:
    """DO NOT USE. ^pat$ still lets a trailing newline through."""
    return re.match(r"^" + pattern + r"$", value) is not None


def is_valid_safe(value: str, pattern: str) -> bool:
    """Accept only if the pattern matches the entire string (no prefix, no newline)."""
    return re.fullmatch(pattern, value) is not None


if __name__ == "__main__":
    pat = r"internal\.example\.com"
    print("prefix-unsafe:", is_valid_prefix_unsafe("internal.example.com.evil.com", pat))
    print("safe:", is_valid_safe("internal.example.com.evil.com", pat))
