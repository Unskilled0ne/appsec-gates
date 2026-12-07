#!/usr/bin/env python3
"""notary - verify an inbound webhook's signature before trusting it.

A webhook endpoint that acts on whatever JSON arrives can be driven by anyone who
learns the URL: forge a "payment succeeded" event and the attacker grants
themselves goods. Providers sign webhooks with a shared secret (Stripe/GitHub
style): an HMAC over ``timestamp.body``. The receiver must recompute it,
compare in constant time, and reject stale timestamps (replay).

  * sign(body, secret, timestamp)         - produce the signature header value.
  * verify_safe(body, header, secret, tolerance, now) - True only for a valid,
        fresh signature. Use this before processing.
  * verify_unsafe(body, header)           - processes without checking; included
        ONLY to demonstrate the spoof in the tests.
"""
from __future__ import annotations

import hashlib
import hmac
import time


def _expected(body: bytes, secret: bytes, timestamp: int) -> str:
    signed = f"{timestamp}.".encode() + body
    return hmac.new(secret, signed, hashlib.sha256).hexdigest()


def sign(body: bytes, secret: bytes, timestamp: int) -> str:
    """Build the signature header value: 't=<ts>,v1=<hmac>'."""
    return f"t={timestamp},v1={_expected(body, secret, timestamp)}"


def _parse(header: str) -> tuple[int | None, str | None]:
    ts = sig = None
    for part in header.split(","):
        key, _, value = part.partition("=")
        if key == "t":
            try:
                ts = int(value)
            except ValueError:
                ts = None
        elif key == "v1":
            sig = value
    return ts, sig


def verify_unsafe(body: bytes, header: str) -> bool:
    """DO NOT USE. Accepts the webhook without verifying the signature."""
    return True


def verify_safe(body: bytes, header: str, secret: bytes,
                tolerance: int = 300, now: int | None = None) -> bool:
    """Accept only a valid, in-tolerance signature (constant-time compared)."""
    ts, sig = _parse(header)
    if ts is None or sig is None:
        return False
    current = int(time.time()) if now is None else now
    if abs(current - ts) > tolerance:
        return False  # stale/replayed (or far-future) timestamp
    return hmac.compare_digest(_expected(body, secret, ts), sig)


if __name__ == "__main__":
    secret = b"whsec_example"
    body = b'{"event":"ping"}'
    ts = int(time.time())
    print("verified:", verify_safe(body, sign(body, secret, ts), secret))
