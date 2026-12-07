#!/usr/bin/env python3
"""ticket - sign capability URLs so their parameters can't be tampered or reused.

A "capability URL" grants access by what it contains: ``?file=42&exp=...``. If
the parameters aren't signed, the client just edits ``file=42`` to ``file=43``
and reads someone else's document, or bumps ``exp`` to make the link immortal.
The fix is an HMAC over the parameters plus an expiry the server enforces -
exactly how S3/GCS pre-signed URLs work.

  * make_url_safe(file_id, exp, secret)     - a signed, expiring query string.
  * validate_safe(params, secret, now)       - True only if the signature matches
        and the link has not expired. Use this.
  * validate_unsafe(params)                  - trusts the params with no
        signature; included ONLY to demonstrate the tampering in the tests.
"""
from __future__ import annotations

import hashlib
import hmac
from urllib.parse import urlencode, parse_qsl


def _sig(file_id: str, exp: int, secret: bytes) -> str:
    msg = f"file={file_id}&exp={exp}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def make_url_unsafe(file_id: str, exp: int) -> str:
    """DO NOT USE. Unsigned capability params the client can edit."""
    return urlencode({"file": file_id, "exp": exp})


def make_url_safe(file_id: str, exp: int, secret: bytes) -> str:
    """Build a signed, expiring query string: file, exp and sig."""
    return urlencode({"file": file_id, "exp": exp, "sig": _sig(file_id, exp, secret)})


def validate_unsafe(query: str) -> str | None:
    """DO NOT USE. Returns the requested file id with no signature check."""
    params = dict(parse_qsl(query))
    return params.get("file")


def validate_safe(query: str, secret: bytes, now: int) -> str | None:
    """Return the file id only if the signature is valid and the link is unexpired."""
    params = dict(parse_qsl(query))
    file_id, exp, sig = params.get("file"), params.get("exp"), params.get("sig")
    if file_id is None or exp is None or sig is None:
        return None
    try:
        exp_int = int(exp)
    except ValueError:
        return None
    if now > exp_int:
        return None  # expired
    if not hmac.compare_digest(_sig(file_id, exp_int, secret), sig):
        return None  # tampered
    return file_id


if __name__ == "__main__":
    import time
    secret = b"url-signing-key"
    url = make_url_safe("42", int(time.time()) + 60, secret)
    print("url:", url)
    print("valid:", validate_safe(url, secret, int(time.time())))
