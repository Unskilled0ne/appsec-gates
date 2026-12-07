#!/usr/bin/env python3
"""warrant - object-level authorization (stop IDOR / BOLA).

Insecure Direct Object Reference / Broken Object-Level Authorization is the most
common serious web bug: an endpoint looks a record up by an id from the request
and returns it without checking the caller is allowed to see *that* record. Swap
the id and you read someone else's data.

  * fetch_safe(store, doc_id, caller, is_admin=False)
        returns the record only if the caller owns it (or is an admin); raises
        Denied otherwise and NotFound if it does not exist. Use this.
  * fetch_unsafe(store, doc_id)
        returns the record by id with no ownership check; included ONLY to
        demonstrate the IDOR in the tests.
"""
from __future__ import annotations


class Denied(Exception):
    """The caller is not authorized for this object."""


class NotFound(Exception):
    """No such object."""


def fetch_unsafe(store: dict, doc_id: str) -> dict:
    """DO NOT USE. Returns any record by id, no authorization check."""
    return store[doc_id]


def fetch_safe(store: dict, doc_id: str, caller: str, is_admin: bool = False) -> dict:
    """Return the record only if the caller owns it or is an admin."""
    record = store.get(doc_id)
    if record is None:
        raise NotFound(doc_id)
    if not is_admin and record["owner"] != caller:
        # Authorize on the object, not just the route.
        raise Denied(f"{caller} may not access {doc_id}")
    return record


if __name__ == "__main__":
    import sys
    demo = {"doc-1": {"owner": "alice", "body": "alice's notes"}}
    try:
        rec = fetch_safe(demo, sys.argv[1], sys.argv[2])
        print("OK:", rec["body"])
    except (Denied, NotFound) as exc:
        print(f"{type(exc).__name__}: {exc}")
        raise SystemExit(1)
