#!/usr/bin/env python3
"""Two-way proof for ordinal: an interpolated ORDER BY becomes a blind-SQLi
oracle that leaks a secret via row ordering, while the allowlist rejects any
non-column sort; legitimate sorting still works."""
import importlib.util
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ordinal", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "ordinal.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

ALLOWED = {"id", "name"}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def fresh_db():
    db = sqlite3.connect(":memory:")
    db.executescript(
        "CREATE TABLE users(id INTEGER, name TEXT, secret TEXT);"
        "INSERT INTO users VALUES (1,'alice','TOPSECRET'),(2,'bob','x'),(3,'carol','y');"
    )
    return db


def main():
    db = fresh_db()

    # 1) The attack is real: a CASE-expression sort is a blind oracle on the secret.
    oracle = ("CASE WHEN (SELECT secret FROM users WHERE id=1)=%s "
              "THEN id ELSE -id END")
    order_true = m.order_by_unsafe(db, "users", "id", oracle % "'TOPSECRET'")
    order_false = m.order_by_unsafe(db, "users", "id", oracle % "'WRONG'")
    check("the attack is real: injected CASE sort executes (returns rows)", len(order_true) == 3)
    check("the attack is real: row order leaks the secret (true vs false predicate differ)",
          order_true != order_false)
    # The attacker reads the secret bit: ascending order => predicate was true.
    check("the attack is real: ascending order confirms the guessed secret",
          order_true == [1, 2, 3] and order_false == [3, 2, 1])

    # 2) The allowlist rejects the injected sort expression.
    try:
        m.order_by_safe(db, "users", "id", oracle % "'TOPSECRET'", "ASC", ALLOWED)
        check("safe rejects the injected CASE sort", False, "no error")
    except ValueError:
        check("safe rejects the injected CASE sort", True)

    # 3) A bogus direction is rejected too.
    try:
        m.order_by_safe(db, "users", "id", "name", "ASC; DROP TABLE users", ALLOWED)
        check("safe rejects an injected direction", False, "no error")
    except ValueError:
        check("safe rejects an injected direction", True)

    # 4) Legitimate sorting works both ways.
    check("safe sorts by an allowed column ascending",
          m.order_by_safe(db, "users", "id", "name", "asc", ALLOWED) == [1, 2, 3])
    check("safe sorts by an allowed column descending",
          m.order_by_safe(db, "users", "id", "name", "desc", ALLOWED) == [3, 2, 1])

    # 5) The table is intact (no injection took effect under the safe path).
    check("users table still has all rows", db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3)

    print()
    print("=" * 46)
    print(f" ordinal order-by injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
