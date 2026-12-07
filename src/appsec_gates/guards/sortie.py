#!/usr/bin/env python3
"""sortie - order rows by an allowlisted column, never an interpolated one.

A bound parameter (``?``) can stand in for a *value*, but never for an SQL
identifier, so ``ORDER BY ?`` is impossible and developers reach for
``f"ORDER BY {col}"``. That is injectable: an attacker supplies a ``CASE``
expression over a subquery and reads a secret one bit at a time by watching the
row order flip (a blind-SQLi oracle), and arbitrary subqueries are accepted. Since
identifiers can't be parameterized, the only fix is an allowlist: the column must
be one you named, and the direction must be ASC or DESC.

  * order_safe(db, col, direction, allowed)   - query ordered by an allowlisted
        column; raises InvalidOrdering otherwise. Use this.
  * order_unsafe(db, col, direction)           - interpolates col/direction;
        included ONLY to demonstrate the injection in the tests.
"""
from __future__ import annotations

import sqlite3
from typing import Iterable


class InvalidOrdering(ValueError):
    """Raised when the column is not allowlisted or the direction is not ASC/DESC."""


def order_unsafe(db: sqlite3.Connection, col: str, direction: str = "ASC"):
    """DO NOT USE. Interpolates the column/direction straight into the SQL."""
    return [r[0] for r in db.execute(f"SELECT name FROM users ORDER BY {col} {direction}")]


def order_safe(db: sqlite3.Connection, col: str, direction: str, allowed: Iterable[str]):
    """Order by a column that must be in `allowed`; direction must be ASC/DESC."""
    allowed = set(allowed)
    if col not in allowed:
        raise InvalidOrdering(f"column not allowlisted: {col!r}")
    direction = direction.upper()
    if direction not in {"ASC", "DESC"}:
        raise InvalidOrdering(f"direction must be ASC or DESC: {direction!r}")
    # col is now one of our own identifiers and direction is a fixed keyword.
    return [r[0] for r in db.execute(f"SELECT name FROM users ORDER BY {col} {direction}")]


if __name__ == "__main__":
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE users(id INTEGER, name TEXT);"
                     "INSERT INTO users VALUES (1,'alice'),(2,'bob');")
    print(order_safe(db, "name", "DESC", {"id", "name"}))
