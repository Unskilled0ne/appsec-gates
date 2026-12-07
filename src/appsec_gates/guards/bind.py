#!/usr/bin/env python3
"""bind - query a database without SQL injection, by binding parameters.

Building SQL by interpolating user input into the query string lets input become
code: `name = '' OR '1'='1'` returns every row, and a `UNION SELECT` reads
columns the query never meant to expose. Passing the input as a bound parameter
(`WHERE name = ?`) keeps it as a value the database compares literally - it can
never change the shape of the query.

  * login_safe(db, name)   - parameterized. Use this.
  * login_unsafe(db, name) - string-interpolated; included ONLY to demonstrate
        the injection in the tests. Never build queries this way.
"""
from __future__ import annotations

import sqlite3


def login_safe(db: sqlite3.Connection, name: str) -> list[tuple]:
    """Look up a user by name with a bound parameter (injection-proof)."""
    cur = db.execute("SELECT id, name, role FROM users WHERE name = ?", (name,))
    return cur.fetchall()


def login_unsafe(db: sqlite3.Connection, name: str) -> list[tuple]:
    """DO NOT USE. Interpolates user input straight into the SQL string."""
    cur = db.execute(f"SELECT id, name, role FROM users WHERE name = '{name}'")
    return cur.fetchall()


def seed(db: sqlite3.Connection) -> None:
    db.executescript(
        """
        CREATE TABLE users(id INTEGER, name TEXT, password TEXT, role TEXT);
        INSERT INTO users VALUES
          (1, 'alice', 's3cret-a', 'admin'),
          (2, 'bob',   'hunter2',  'user'),
          (3, 'carol', 'pw-carol', 'user');
        """
    )


if __name__ == "__main__":
    import sys
    conn = sqlite3.connect(":memory:")
    seed(conn)
    rows = login_safe(conn, sys.argv[1] if len(sys.argv) > 1 else "alice")
    for r in rows:
        print(r)
