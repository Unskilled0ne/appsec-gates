#!/usr/bin/env python3
"""Two-way proof for warrant: the IDOR is real without an ownership check, and
fetch_safe enforces object-level authorization."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("warrant", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "warrant.py"))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def store():
    return {
        "doc-1": {"owner": "alice", "body": "alice private"},
        "doc-2": {"owner": "bob", "body": "bob private"},
    }


def main():
    s = store()

    # 1) The attack is real: no check means bob reads alice's document by id.
    check("the attack is real: unsafe fetch returns another user's record",
          w.fetch_unsafe(s, "doc-1")["body"] == "alice private")

    # 2) Owner can read their own record through the safe path.
    check("owner reads their own record", w.fetch_safe(s, "doc-1", "alice")["body"] == "alice private")

    # 3) A different user is denied (the IDOR is closed).
    try:
        w.fetch_safe(s, "doc-1", "bob")
        check("a non-owner is denied another user's record", False, "(returned it!)")
    except w.Denied:
        check("a non-owner is denied another user's record", True)

    # 4) An admin may read any record (role override).
    check("an admin may read any record", w.fetch_safe(s, "doc-1", "root", is_admin=True)["owner"] == "alice")

    # 5) A missing id is NotFound (not a leak of someone else's record).
    try:
        w.fetch_safe(s, "doc-404", "alice")
        check("a missing record raises NotFound", False, "(returned something!)")
    except w.NotFound:
        check("a missing record raises NotFound", True)

    # 6) Denial does not depend on the record's contents (no partial leak).
    try:
        w.fetch_safe(s, "doc-2", "alice")
        check("alice cannot reach bob's record", False)
    except w.Denied:
        check("alice cannot reach bob's record", True)

    print()
    print("=" * 46)
    print(f" warrant object authz: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
