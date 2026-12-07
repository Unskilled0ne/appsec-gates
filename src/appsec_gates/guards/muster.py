#!/usr/bin/env python3
"""muster - dispatch to methods by an allowlist, not raw getattr (CWE-470).

A naive "router" or RPC endpoint maps a request string to a method with
``getattr(handler, name)()``. If `name` comes from the client, it can name a
method that was never meant to be callable remotely (an internal
``delete_everything``), or traverse Python's object model via dunder attributes
(``__class__``, ``__init__``, ``__globals__``) toward arbitrary code. The fix is
an explicit allowlist of permitted action names.

  * dispatch_safe(handler, name, allowed, *args)   - call handler.name only if
        it is allowlisted (and not a dunder). Use this.
  * dispatch_unsafe(handler, name, *args)          - raw getattr-and-call;
        included ONLY to demonstrate the abuse in the tests.
"""
from __future__ import annotations


class ActionNotAllowed(Exception):
    """Raised when a requested action is not on the allowlist."""


def dispatch_unsafe(handler, name: str, *args):
    """DO NOT USE. Calls any attribute the client names."""
    return getattr(handler, name)(*args)


def dispatch_safe(handler, name: str, allowed, *args):
    """Call handler.<name>(*args) only if `name` is explicitly allowlisted."""
    if name not in allowed:
        raise ActionNotAllowed(f"action not allowed: {name!r}")
    if name.startswith("__"):
        raise ActionNotAllowed("dunder access is never allowed")
    method = getattr(handler, name)
    if not callable(method):
        raise ActionNotAllowed(f"not a callable action: {name!r}")
    return method(*args)


if __name__ == "__main__":
    class H:
        def ping(self):
            return "pong"

        def delete_everything(self):
            return "DROPPED ALL TABLES"

    print(dispatch_safe(H(), "ping", {"ping"}))
