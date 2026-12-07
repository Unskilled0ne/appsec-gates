#!/usr/bin/env python3
"""stencil - bind request data to a record through an allowlist (stop mass assignment).

Mass assignment / over-posting: a handler copies every field of a request body
onto a model, so an attacker adds ``"role": "admin"`` or ``"balance": 999999`` to
an otherwise innocent update and sets fields they were never meant to touch.

  * apply_safe(record, payload, allowed) - only fields in ``allowed`` are copied;
        everything else is ignored and reported. Use this.
  * apply_unsafe(record, payload)        - copies every field; included ONLY to
        demonstrate the escalation in the tests.
"""
from __future__ import annotations


def apply_unsafe(record: dict, payload: dict) -> dict:
    """DO NOT USE. Blindly binds every field from the payload."""
    record.update(payload)
    return record


def apply_safe(record: dict, payload: dict, allowed: set[str]) -> tuple[dict, list[str]]:
    """Apply only allowlisted fields. Returns (record, rejected_field_names)."""
    rejected = sorted(k for k in payload if k not in allowed)
    for key in allowed:
        if key in payload:
            record[key] = payload[key]
    return record, rejected


if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) != 4:
        print("usage: stencil.py RECORD_JSON PAYLOAD_JSON ALLOWED_CSV", file=sys.stderr)
        raise SystemExit(2)
    rec = json.loads(sys.argv[1])
    pay = json.loads(sys.argv[2])
    allow = set(sys.argv[3].split(","))
    out, rej = apply_safe(rec, pay, allow)
    print(json.dumps({"record": out, "rejected": rej}))
