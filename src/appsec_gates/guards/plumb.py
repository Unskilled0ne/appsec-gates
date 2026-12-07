#!/usr/bin/env python3
"""plumb - reject over-deep JSON before it crashes the parser.

json.loads is recursive: a payload like ``[[[[...]]]]`` nested 20,000 deep raises
RecursionError (and can abort the process), so a single small request is a denial
of service. A byte-size cap doesn't help - the payload is tiny. The fix is to
measure nesting depth with a cheap, non-recursive scan and reject anything deeper
than a sane limit before handing it to the parser.

  * parse_safe(text, max_depth)   - parse only if nesting depth <= max_depth;
        raise TooDeep otherwise. Use this.
  * parse_unsafe(text)            - json.loads directly; included ONLY to
        demonstrate the RecursionError in the tests.
  * max_nesting_depth(text)        - the deepest [/{ nesting, scanned iteratively.
"""
from __future__ import annotations

import json


class TooDeep(ValueError):
    """Raised when JSON nesting exceeds the configured limit."""


def max_nesting_depth(text: str) -> int:
    """Largest bracket/brace nesting depth, computed without recursion.

    String contents are skipped so brackets inside strings don't count.
    """
    depth = max_depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch in "]}":
            depth -= 1
    return max_depth


def parse_unsafe(text: str):
    """DO NOT USE. json.loads directly - deep input raises RecursionError."""
    return json.loads(text)


def parse_safe(text: str, max_depth: int = 100):
    """Reject JSON nested deeper than max_depth, then parse normally."""
    depth = max_nesting_depth(text)
    if depth > max_depth:
        raise TooDeep(f"JSON nesting depth {depth} exceeds limit {max_depth}")
    return json.loads(text)


if __name__ == "__main__":
    try:
        parse_safe("[" * 20000 + "]" * 20000, max_depth=100)
    except TooDeep as exc:
        print("rejected:", exc)
