#!/usr/bin/env python3
"""shroud - redact secrets before they reach logs.

Logging a whole request/event object is convenient and dangerous: passwords,
API keys, tokens, card numbers and session cookies end up in plaintext logs,
which are copied, shipped to third parties and kept for years. The fix is to
redact sensitive fields by key (recursively) before anything is formatted or
written.

  * redact(obj, sensitive)   - a deep copy with sensitive values masked.
  * format_safe(event, sensitive) - a log string with secrets redacted. Use this.
  * format_unsafe(event)      - formats the event verbatim; included ONLY to
        demonstrate the leak in the tests.
"""
from __future__ import annotations

import json

DEFAULT_SENSITIVE = frozenset({
    "password", "passwd", "secret", "token", "access_token", "refresh_token",
    "api_key", "apikey", "authorization", "cookie", "set-cookie",
    "ssn", "card", "card_number", "cvv", "private_key",
})

_MASK = "***REDACTED***"


def redact(obj, sensitive=DEFAULT_SENSITIVE):
    """Return a copy of `obj` with the values of sensitive keys masked (deep)."""
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in sensitive:
                out[key] = _MASK
            else:
                out[key] = redact(value, sensitive)
        return out
    if isinstance(obj, (list, tuple)):
        return type(obj)(redact(v, sensitive) for v in obj)
    return obj


def format_unsafe(event: dict) -> str:
    """DO NOT USE. Serializes the event with secrets in the clear."""
    return json.dumps(event, sort_keys=True)


def format_safe(event: dict, sensitive=DEFAULT_SENSITIVE) -> str:
    """Serialize the event with sensitive values redacted."""
    return json.dumps(redact(event, sensitive), sort_keys=True)


if __name__ == "__main__":
    print(format_safe({"user": "alice", "password": "hunter2", "action": "login"}))
