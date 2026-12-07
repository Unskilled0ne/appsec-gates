#!/usr/bin/env python3
"""Two-way proof for fathom: an abusively deep query executes without a guard and
is rejected by the depth limit; a reasonable query runs and returns data."""
import importlib.util
import os
import sys

from graphql import build_schema

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fathom", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "fathom.py"))
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def make_schema():
    schema = build_schema(
        "type User { name: String!, friends: [User!]! }\ntype Query { me: User! }"
    )
    schema.query_type.fields["me"].resolve = lambda root, info: {"name": "alice"}
    schema.type_map["User"].fields["friends"].resolve = lambda u, info: [{"name": "bob"}, {"name": "carol"}]
    return schema


LIMIT = 4
SHALLOW = "{ me { name friends { name } } }"
DEEP = "{ me { friends { friends { friends { friends { friends { name } } } } } } }"


def main():
    schema = make_schema()

    # Depth is measured correctly on the parsed document.
    check("depth of the shallow query is within the limit", f.query_depth(SHALLOW) <= LIMIT)
    check("depth of the deep query exceeds the limit", f.query_depth(DEEP) > LIMIT)

    # 1) The attack is real: without a guard the deep query executes.
    unguarded = f.execute_unsafe(schema, DEEP)
    check("the attack is real: the deep query executes with no guard",
          unguarded.errors is None and unguarded.data is not None)

    # 2) The guard rejects the deep query before execution.
    try:
        f.execute_safe(schema, DEEP, LIMIT)
        check("safe execute rejects the over-deep query", False, "(it executed!)")
    except f.DepthLimitExceeded:
        check("safe execute rejects the over-deep query", True)

    # 3) A reasonable query runs and returns the expected data.
    ok = f.execute_safe(schema, SHALLOW, LIMIT)
    check("safe execute runs a within-limit query", ok.errors is None)
    check("safe execute returns the expected data",
          ok.data == {"me": {"name": "alice", "friends": [{"name": "bob"}, {"name": "carol"}]}},
          f"({ok.data})")

    print()
    print("=" * 46)
    print(f" fathom graphql depth: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
