#!/usr/bin/env python3
"""tranche - clamp client-controlled page sizes (stop unbounded resource use).

An endpoint that trusts a client-supplied ``limit``/``page_size`` lets one
request ask for everything: ``?limit=10000000`` dumps the whole table and
hammers the database (OWASP API4: Unrestricted Resource Consumption). Negative
or non-numeric values cause their own surprises. The fix is to coerce the
parameter and clamp it into ``[1, max_limit]``, falling back to a default when it
is missing or invalid.

  * clamp_limit(raw, default, max_limit)  - the bounded page size.
  * page_safe(items, raw, default, max_limit)  - a page sized by clamp_limit.
        Use this.
  * page_unsafe(items, raw)  - slices by the raw client value; included ONLY to
        demonstrate the abuse in the tests.
"""
from __future__ import annotations


def clamp_limit(raw, default: int = 20, max_limit: int = 100) -> int:
    """Coerce `raw` to an int and clamp it into [1, max_limit]; else `default`."""
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    if value < 1:
        return default
    return min(value, max_limit)


def page_unsafe(items: list, raw) -> list:
    """DO NOT USE. Slices by the raw client-supplied limit."""
    return items[: int(raw)]


def page_safe(items: list, raw, default: int = 20, max_limit: int = 100) -> list:
    """Return a page whose size is clamped into [1, max_limit]."""
    return items[: clamp_limit(raw, default, max_limit)]


if __name__ == "__main__":
    import sys
    raw = sys.argv[1] if len(sys.argv) > 1 else "20"
    print("clamped limit:", clamp_limit(raw))
