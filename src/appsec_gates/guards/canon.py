#!/usr/bin/env python3
"""canon - reject duplicate query parameters (stop HTTP parameter pollution).

HTTP doesn't define what ``?role=user&role=admin`` means, so different code picks
different occurrences: a security filter might inspect the *first* value while the
handler (or a downstream service) uses the *last*. An attacker exploits that
differential - the filter sees ``user`` and allows the request, the app acts as
``admin``. The fix is to canonicalize: require exactly one value per parameter and
reject the request if a key is repeated.

  * get_param_safe(query, key)       - the single value, or raise DuplicateParam
        if the key appears more than once. Use this at both the check and the use.
  * first_value_unsafe / last_value_unsafe - pick the first/last occurrence;
        included ONLY to demonstrate the differential in the tests.
"""
from __future__ import annotations

from urllib.parse import parse_qs


class DuplicateParam(ValueError):
    """Raised when a query parameter appears more than once."""


def _values(query: str, key: str):
    return parse_qs(query, keep_blank_values=True).get(key, [])


def first_value_unsafe(query: str, key: str):
    """DO NOT USE. Returns the first occurrence (what a naive filter might read)."""
    vals = _values(query, key)
    return vals[0] if vals else None


def last_value_unsafe(query: str, key: str):
    """DO NOT USE. Returns the last occurrence (what another layer might use)."""
    vals = _values(query, key)
    return vals[-1] if vals else None


def get_param_safe(query: str, key: str):
    """Return the single value for `key`; raise DuplicateParam if it repeats."""
    vals = _values(query, key)
    if len(vals) > 1:
        raise DuplicateParam(f"parameter {key!r} given {len(vals)} times")
    return vals[0] if vals else None


if __name__ == "__main__":
    try:
        get_param_safe("role=user&role=admin", "role")
    except DuplicateParam as exc:
        print("rejected:", exc)
