#!/usr/bin/env python3
"""facet - serialize API responses from an allowlist, not the whole object.

A common API bug (OWASP API3: Excessive Data Exposure) is returning the full
internal object - ``return user.__dict__`` or a blanket ORM-to-JSON - which ships
password hashes, tokens, internal flags and other users' data to the client, even
when the UI never shows them. A *blocklist* of fields to strip fails open: the
day someone adds ``mfa_secret`` to the model, it leaks. The fix is an
*allowlist*: only explicitly-named public fields are ever serialized, so new
fields are private by default.

  * serialize_safe(obj, fields)   - a dict of ONLY the allowlisted fields. Use this.
  * serialize_unsafe(obj)         - the whole __dict__; included ONLY to
        demonstrate the over-exposure in the tests.
"""
from __future__ import annotations


def serialize_unsafe(obj) -> dict:
    """DO NOT USE. Dumps every attribute, secrets included."""
    return dict(vars(obj))


def serialize_safe(obj, fields) -> dict:
    """Return only the allowlisted public fields that exist on the object."""
    data = vars(obj)
    return {name: data[name] for name in fields if name in data}


if __name__ == "__main__":
    class U:
        def __init__(self):
            self.id = 1
            self.name = "alice"
            self.password_hash = "$argon2id$..."
    print(serialize_safe(U(), {"id", "name"}))
