#!/usr/bin/env python3
"""brim - cap how many bytes a request body may occupy in memory.

A handler that does ``body = stream.read()`` trusts the client about size. Send a
multi-gigabyte body (or a slow, endless one) and the process buffers it all,
exhausting memory - a cheap denial of service. The fix is to read with an
explicit ceiling and reject anything larger, buffering at most the cap plus one
byte.

  * read_capped(stream, max_bytes)   - the body, or BodyTooLarge if it exceeds
        max_bytes; never buffers more than max_bytes + 1. Use this.
  * read_unbounded(stream)            - reads the whole stream into memory;
        included ONLY to demonstrate the exhaustion in the tests.
"""
from __future__ import annotations


class BodyTooLarge(Exception):
    """Raised when a request body exceeds the configured limit."""


def read_unbounded(stream) -> bytes:
    """DO NOT USE. Reads the entire stream into memory regardless of size."""
    return stream.read()


def read_capped(stream, max_bytes: int) -> bytes:
    """Read up to max_bytes; raise BodyTooLarge if there is more.

    Reads max_bytes + 1 bytes: if the result is longer than max_bytes the body is
    over the limit, and we stop without consuming (or buffering) the rest.
    """
    chunk = stream.read(max_bytes + 1)
    if len(chunk) > max_bytes:
        raise BodyTooLarge(f"request body exceeds {max_bytes} bytes")
    return chunk


if __name__ == "__main__":
    import io
    try:
        read_capped(io.BytesIO(b"x" * 10_000), max_bytes=1_000)
    except BodyTooLarge as exc:
        print("rejected:", exc)
