#!/usr/bin/env python3
"""sieve - keep query operators out of NoSQL queries built from user input.

NoSQL injection: a handler parses a JSON request body and drops the values
straight into a MongoDB-style query. Where the code expects a password string,
the attacker sends an *object* - ``{"$ne": null}`` or ``{"$gt": ""}`` - which
Mongo interprets as the "not equal"/"greater than" operator. ``password`` now
matches *any* value, and the login is bypassed. The fix is to require the inputs
to be scalars (strings) before they reach the query.

  * login_safe(collection, user, password)   - rejects non-string inputs, so an
        operator object never reaches the query. Use this.
  * login_unsafe(collection, user, password)  - passes values straight in;
        included ONLY to demonstrate the injection in the tests.
"""
from __future__ import annotations


def _is_scalar(value) -> bool:
    return isinstance(value, (str, int, float, bool)) and not isinstance(value, dict)


def login_unsafe(collection, user, password):
    """DO NOT USE. Uses request values directly, so operator objects get through."""
    return collection.find_one({"user": user, "password": password})


def login_safe(collection, user, password):
    """Query only when both inputs are scalars; an operator object is refused."""
    if not isinstance(user, str) or not isinstance(password, str):
        return None
    return collection.find_one({"user": user, "password": password})


if __name__ == "__main__":
    import mongomock
    coll = mongomock.MongoClient().db.users
    coll.insert_one({"user": "admin", "password": "pw"})
    print("safe $ne bypass:", login_safe(coll, "admin", {"$ne": None}))
    print("safe legit:", login_safe(coll, "admin", "pw") is not None)
