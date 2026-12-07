#!/usr/bin/env python3
"""Two-way proof for bind: the injections really work against the interpolated
query, and the parameterized query treats the same input as an inert value."""
import importlib.util
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bind", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "bind.py"))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def db():
    conn = sqlite3.connect(":memory:")
    b.seed(conn)
    return conn


BYPASS = "' OR '1'='1"
UNION = "x' UNION SELECT id, password, role FROM users --"
LEGIT = "alice"


def main():
    # 1) The attacks are real against the interpolated query.
    bypass_rows = b.login_unsafe(db(), BYPASS)
    check("the attack is real: ' OR '1'='1 returns every row (auth bypass)", len(bypass_rows) == 3)

    union_rows = b.login_unsafe(db(), UNION)
    leaked = {r[1] for r in union_rows}
    check("the attack is real: UNION SELECT exfiltrates password column",
          {"s3cret-a", "hunter2", "pw-carol"} <= leaked, f"(leaked {leaked})")

    # 2) The parameterized query neutralises the same inputs.
    check("safe query: auth-bypass payload returns no rows", b.login_safe(db(), BYPASS) == [])
    check("safe query: UNION payload returns no rows", b.login_safe(db(), UNION) == [])

    # 3) Legitimate lookups work on both, returning exactly the one user.
    check("unsafe query returns the right single row for a real user",
          b.login_unsafe(db(), LEGIT) == [(1, "alice", "admin")])
    check("safe query returns the right single row for a real user",
          b.login_safe(db(), LEGIT) == [(1, "alice", "admin")])

    # 4) A name that merely contains a quote is handled as data, not an error.
    conn = db()
    conn.execute("INSERT INTO users VALUES (4, \"o'brien\", 'pw', 'user')")
    check("safe query matches a literal name containing a quote",
          b.login_safe(conn, "o'brien") == [(4, "o'brien", "user")])

    print()
    print("=" * 46)
    print(f" bind sql injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
