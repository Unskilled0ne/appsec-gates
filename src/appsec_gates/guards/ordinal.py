#!/usr/bin/env python3
"""ordinal - allowlist ORDER BY columns; you cannot parameterize an identifier.

Bind parameters protect *values*, but a sort column or direction is an
*identifier/keyword* and can't be a placeholder - so developers interpolate it:
``f"ORDER BY {sort}"``. That is injectable, and a CASE expression turns it into a
blind oracle: the row order flips depending on whether a secret predicate is
true, leaking data one comparison at a time. The only fix is an allowlist of
permitted column names and directions.

  * order_by_safe(db, table, columns, sort, direction, allowed)   - run the query
        only if sort/direction are allowlisted. Use this.
  * order_by_unsafe(db, table, columns, sort, direction)          - interpolates
        the sort clause verbatim; included ONLY to demonstrate the oracle in tests.
"""
from __future__ import annotations


def order_by_unsafe(db, table: str, columns: str, sort: str, direction: str = ""):
    """DO NOT USE. Interpolates the sort clause - injectable."""
    return [row[0] for row in db.execute(f"SELECT {columns} FROM {table} ORDER BY {sort} {direction}")]


def order_by_safe(db, table: str, columns: str, sort: str, direction: str, allowed):
    """Run the query only if `sort` is an allowed column and `direction` is ASC/DESC."""
    if sort not in allowed:
        raise ValueError(f"sort column not allowed: {sort!r}")
    dir_up = direction.upper()
    if dir_up not in {"ASC", "DESC"}:
        raise ValueError(f"direction not allowed: {direction!r}")
    # sort is a vetted identifier from the allowlist; direction is a fixed keyword.
    return [row[0] for row in db.execute(f"SELECT {columns} FROM {table} ORDER BY {sort} {dir_up}")]


if __name__ == "__main__":
    import sqlite3
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE t(id INTEGER, name TEXT);"
                     "INSERT INTO t VALUES (1,'a'),(2,'b');")
    print(order_by_safe(db, "t", "id", "name", "asc", {"id", "name"}))
