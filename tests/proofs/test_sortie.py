#!/usr/bin/env python3
"""Two-way proof for sortie: an interpolated ORDER BY leaks a secret via a
blind ordering oracle and accepts arbitrary subqueries, while an allowlisted
column/direction rejects both and still sorts correctly."""
import importlib.util
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sortie", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "sortie.py"))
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


def fresh_db(secret):
    db = sqlite3.connect(":memory:")
    db.executescript(
        "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT);"
        "INSERT INTO users(id,name) VALUES (1,'alice'),(2,'bob');"
        "CREATE TABLE secret(pw TEXT);"
    )
    db.execute("INSERT INTO secret VALUES (?)", (secret,))
    return db


def oracle_payload(threshold):
    # order descending (bob first) iff the secret's first char > threshold
    return f"CASE WHEN (SELECT pw FROM secret) > '{threshold}' THEN -id ELSE id END"


def main():
    # 1) The attack is real: the row order leaks a bit about the hidden secret.
    hi = m.order_unsafe(fresh_db("zsecret"), oracle_payload("m"))   # 'z' > 'm'  -> desc
    lo = m.order_unsafe(fresh_db("asecret"), oracle_payload("m"))   # 'a' <= 'm' -> asc
    check("the attack is real: ORDER BY injection leaks a secret bit via row order",
          hi[0] == "bob" and lo[0] == "alice" and hi != lo)

    # 2) The attack is real: an arbitrary subquery is accepted as the sort key.
    got = m.order_unsafe(fresh_db("zsecret"), "(SELECT pw FROM secret)")
    check("the attack is real: an arbitrary subquery is accepted as the sort key",
          sorted(got) == ["alice", "bob"])

    # 3) The allowlist rejects the oracle payload.
    try:
        m.order_safe(fresh_db("zsecret"), oracle_payload("m"), "ASC", ALLOWED)
        check("safe order rejects the injected CASE payload", False, "no error")
    except m.InvalidOrdering:
        check("safe order rejects the injected CASE payload", True)

    # 4) The allowlist rejects an arbitrary subquery column.
    try:
        m.order_safe(fresh_db("zsecret"), "(SELECT pw FROM secret)", "ASC", ALLOWED)
        check("safe order rejects a subquery column", False)
    except m.InvalidOrdering:
        check("safe order rejects a subquery column", True)

    # 5) A bad direction is rejected.
    try:
        m.order_safe(fresh_db("x"), "name", "ASC; DROP TABLE users", ALLOWED)
        check("safe order rejects a non-ASC/DESC direction", False)
    except m.InvalidOrdering:
        check("safe order rejects a non-ASC/DESC direction", True)

    # 6) An allowlisted column sorts correctly both ways.
    check("safe order sorts ascending by an allowlisted column",
          m.order_safe(fresh_db("x"), "name", "ASC", ALLOWED) == ["alice", "bob"])
    check("safe order sorts descending by an allowlisted column",
          m.order_safe(fresh_db("x"), "name", "desc", ALLOWED) == ["bob", "alice"])

    print()
    print("=" * 46)
    print(f" sortie ORDER BY allowlist: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
