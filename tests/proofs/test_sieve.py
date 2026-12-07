#!/usr/bin/env python3
"""Two-way proof for sieve: operator-object payloads bypass a naive Mongo login,
and are refused by the scalar check; legitimate string logins still work."""
import importlib.util
import os
import sys

import mongomock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sieve", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "sieve.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def coll():
    c = mongomock.MongoClient().db.users
    c.insert_many([
        {"user": "admin", "password": "S3cret-admin-pw"},
        {"user": "alice", "password": "alice-pw"},
    ])
    return c


NE = {"$ne": None}
GT = {"$gt": ""}


def main():
    # 1) The attack is real: operator objects bypass the naive login.
    check("the attack is real: {$ne:null} password bypasses the naive login",
          s.login_unsafe(coll(), "admin", NE) is not None)
    check("the attack is real: {$gt:''} password bypasses the naive login",
          s.login_unsafe(coll(), "admin", GT) is not None)
    check("the attack is real: operator object in the user field bypasses too",
          s.login_unsafe(coll(), NE, GT) is not None)

    # 2) The scalar check refuses every operator object.
    check("safe login refuses a {$ne:null} password", s.login_safe(coll(), "admin", NE) is None)
    check("safe login refuses a {$gt:''} password", s.login_safe(coll(), "admin", GT) is None)
    check("safe login refuses an operator object in the user field", s.login_safe(coll(), NE, "x") is None)

    # 3) Legitimate string logins behave correctly on the safe path.
    ok = s.login_safe(coll(), "admin", "S3cret-admin-pw")
    check("safe login accepts correct string credentials", ok is not None and ok["user"] == "admin")
    check("safe login rejects a wrong password string", s.login_safe(coll(), "admin", "nope") is None)

    print()
    print("=" * 46)
    print(f" sieve nosql injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
