#!/usr/bin/env python3
"""ration - decompress untrusted data under a size cap (stop decompression bombs).

A "decompression bomb" (zip bomb) is a tiny compressed payload that expands to a
huge amount of data - a few KB of zeros becomes gigabytes. Decompress it without
a bound and the process exhausts memory or disk: a denial of service from one
small request. The fix is to decompress incrementally and stop the moment the
output would exceed a configured budget.

  * inflate_safe(data, max_bytes)   - decompresses in chunks, raising
        TooLarge as soon as the cap is passed. Use this for untrusted input.
  * inflate_unsafe(data)            - zlib.decompress with no bound; included
        ONLY to demonstrate the bomb in the tests.
"""
from __future__ import annotations

import zlib

_CHUNK = 65536


class TooLarge(Exception):
    """Decompressed output exceeded the configured budget."""


def inflate_unsafe(data: bytes) -> bytes:
    """DO NOT USE on untrusted input. Decompresses with no size bound."""
    return zlib.decompress(data)


def inflate_safe(data: bytes, max_bytes: int) -> bytes:
    """Decompress `data`, raising TooLarge if the output exceeds `max_bytes`."""
    decompressor = zlib.decompressobj()
    out = bytearray()
    remaining = data
    while remaining:
        piece = decompressor.decompress(remaining, _CHUNK)
        remaining = decompressor.unconsumed_tail
        out += piece
        if len(out) > max_bytes:
            raise TooLarge(f"decompressed output exceeds {max_bytes} bytes")
    out += decompressor.flush()
    if len(out) > max_bytes:
        raise TooLarge(f"decompressed output exceeds {max_bytes} bytes")
    return bytes(out)


if __name__ == "__main__":
    import sys
    cap = int(sys.argv[1]) if len(sys.argv) > 1 else 1048576
    payload = sys.stdin.buffer.read()
    try:
        print("bytes:", len(inflate_safe(payload, cap)))
    except TooLarge as exc:
        print(f"rejected: {exc}")
        raise SystemExit(1)
