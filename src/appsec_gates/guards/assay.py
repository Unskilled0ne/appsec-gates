#!/usr/bin/env python3
"""assay - accept uploads by their real content type, not a claimed one.

Unrestricted file upload: a handler decides a file is a safe image from its
*filename extension* or the client-sent ``Content-Type``. An attacker uploads
``shell.php`` renamed ``photo.png`` (or HTML with an image name) and the server
stores and later serves executable/active content. The fix is to sniff the
actual bytes (magic number) and accept only an allowlist of real types.

  * sniff_mime(content)                      - the real MIME from magic bytes.
  * validate_content_safe(content, allowed)   - True only if the sniffed type is
        allowlisted. Use this.
  * validate_declared_unsafe(declared, allowed) - trusts the client's claimed
        type; included ONLY to demonstrate the bypass in the tests.
"""
from __future__ import annotations

import filetype


def sniff_mime(content: bytes) -> str | None:
    """Return the MIME type detected from the content's magic bytes, or None."""
    kind = filetype.guess(content)
    return kind.mime if kind is not None else None


def validate_declared_unsafe(declared_type: str, allowed: set[str]) -> bool:
    """DO NOT USE. Trusts the client-declared Content-Type / extension."""
    return declared_type in allowed


def validate_content_safe(content: bytes, allowed: set[str]) -> bool:
    """Accept only if the content's real (sniffed) type is on the allowlist."""
    mime = sniff_mime(content)
    return mime is not None and mime in allowed


if __name__ == "__main__":
    import sys
    data = sys.stdin.buffer.read()
    print("sniffed:", sniff_mime(data))
