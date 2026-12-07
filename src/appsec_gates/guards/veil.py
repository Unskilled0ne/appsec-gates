#!/usr/bin/env python3
"""veil - return generic errors to clients, keep the detail server-side.

A handler that sends the raw exception (or a stack trace) back to the client
leaks exactly what an attacker wants: database DSNs, file paths, SQL, library
versions, even credentials embedded in a connection error. The fix is to return
a generic message plus a correlation id, and log the real detail where only
operators can see it.

  * client_response(exc, log_sink)   - the generic {error, reference} to send,
        while the full detail goes to log_sink. Use this.
  * client_response_unsafe(exc)      - returns the raw exception text; included
        ONLY to demonstrate the leak in the tests.
"""
from __future__ import annotations

import uuid


def client_response_unsafe(exc: Exception) -> dict:
    """DO NOT USE. Sends the raw exception detail to the client."""
    return {"error": str(exc)}


def client_response(exc: Exception, log_sink: list) -> dict:
    """Return a generic error with a reference id; append full detail to log_sink."""
    reference = uuid.uuid4().hex
    log_sink.append(f"[{reference}] {type(exc).__name__}: {exc}")
    return {"error": "An internal error occurred.", "reference": reference}


if __name__ == "__main__":
    logs: list[str] = []
    try:
        raise ValueError("connect to postgres://admin:s3cret@db.internal:5432 failed")
    except ValueError as exc:
        print("client sees:", client_response(exc, logs))
        print("server logs:", logs[0])
