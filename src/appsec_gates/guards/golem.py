#!/usr/bin/env python3
"""golem - safe deserialization, and why pickle is not.

Deserializing attacker-controlled data with pickle is remote code execution: a
crafted object runs code the moment it is loaded. golem provides safe
alternatives and a demonstration of the danger.

  * safe_dumps / safe_loads   - JSON. Data only, never code. Use this.
  * signed_dumps / signed_loads - for when a richer format is unavoidable: the
        payload is HMAC-signed, and signed_loads verifies the MAC BEFORE
        touching the bytes, so only data your own code produced is accepted.
  * UNSAFE_loads              - raw pickle.loads, included only to demonstrate
        the RCE in the tests. Never use on untrusted input.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import pickle


def safe_dumps(obj) -> str:
    return json.dumps(obj)


def safe_loads(blob: str | bytes):
    """Load JSON. Cannot execute code. Rejects non-JSON (e.g. a pickle)."""
    if isinstance(blob, bytes):
        blob = blob.decode("utf-8", "strict")
    return json.loads(blob)


class BadSignature(Exception):
    """Raised when a signed payload is missing or has an invalid MAC."""


def signed_dumps(obj, key: bytes) -> bytes:
    body = pickle.dumps(obj)
    mac = hmac.new(key, body, hashlib.sha256).digest()
    return mac + body


def signed_loads(blob: bytes, key: bytes):
    """Verify the HMAC, THEN unpickle. Unsigned/tampered payloads are refused
    before any pickle bytes are interpreted, so an attacker without the key
    cannot trigger code execution."""
    if len(blob) < 32:
        raise BadSignature("payload too short to be signed")
    mac, body = blob[:32], blob[32:]
    expected = hmac.new(key, body, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise BadSignature("signature does not verify")
    return pickle.loads(body)  # safe: we authenticated the bytes


def UNSAFE_loads(blob: bytes):  # noqa: N802 - named to stand out as dangerous
    """DO NOT USE on untrusted input. Raw pickle.loads = remote code execution."""
    return pickle.loads(blob)
