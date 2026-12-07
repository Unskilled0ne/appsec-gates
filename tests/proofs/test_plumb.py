#!/usr/bin/env python3
"""Two-way proof for plumb: a deeply nested JSON payload crashes the recursive
parser with RecursionError, while the depth-guarded parser rejects it with a
controlled error; normal JSON parses correctly."""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("plumb", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "plumb.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

DEEP = "[" * 20000 + "]" * 20000  # tiny on the wire, 20k levels deep

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the naive parser raises RecursionError on deep input.
    try:
        m.parse_unsafe(DEEP)
        check("the attack is real: naive json.loads crashes on deep nesting", False, "no error")
    except RecursionError:
        check("the attack is real: naive json.loads raises RecursionError on deep nesting", True)

    # 2) The safe parser rejects it with a controlled TooDeep (no RecursionError).
    try:
        m.parse_safe(DEEP, max_depth=100)
        check("safe parser rejects the deep payload", False, "no error")
    except m.TooDeep:
        check("safe parser rejects the deep payload with a controlled error", True)
    except RecursionError:
        check("safe parser rejects the deep payload with a controlled error", False, "recursed")

    # 3) The depth scan is accurate and non-recursive.
    check("depth scan counts a simple nesting", m.max_nesting_depth('[[[1]]]') == 3)
    check("depth scan counts mixed objects/arrays", m.max_nesting_depth('{"a":[{"b":1}]}') == 3)
    check("depth scan ignores brackets inside strings", m.max_nesting_depth('["a[b[c"]') == 1)

    # 4) Normal JSON parses correctly under the safe parser.
    obj = {"user": "alice", "roles": ["a", "b"], "meta": {"n": 1}}
    text = json.dumps(obj)
    check("safe parser returns the correct object for normal JSON", m.parse_safe(text, max_depth=100) == obj)

    # 5) Depth exactly at the limit is accepted; one deeper is rejected.
    at_limit = "[" * 100 + "1" + "]" * 100
    over_limit = "[" * 101 + "1" + "]" * 101
    check("safe parser accepts JSON exactly at the depth limit", m.parse_safe(at_limit, max_depth=100) is not None)
    try:
        m.parse_safe(over_limit, max_depth=100)
        check("safe parser rejects JSON one level over the limit", False)
    except m.TooDeep:
        check("safe parser rejects JSON one level over the limit", True)

    print()
    print("=" * 46)
    print(f" plumb json depth limit: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
