#!/usr/bin/env python3
"""Two-way proof for brim: an oversized body is fully buffered by the unbounded
reader and rejected by the capped reader without buffering past the limit; a body
within the cap is returned."""
import importlib.util
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("brim", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "brim.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


class CountingStream:
    """A stream that records how many bytes were actually read from it."""

    def __init__(self, data: bytes):
        self._buf = io.BytesIO(data)
        self.bytes_read = 0

    def read(self, n: int = -1) -> bytes:
        out = self._buf.read(n)
        self.bytes_read += len(out)
        return out


def main():
    CAP = 1_000
    big = b"x" * 5_000_000  # 5 MB "upload"

    # 1) The attack is real: the unbounded reader buffers the entire 5 MB.
    s1 = CountingStream(big)
    body = m.read_unbounded(s1)
    check("the attack is real: unbounded reader buffers the whole oversized body",
          len(body) == len(big))
    check("the attack is real: unbounded reader read all 5 MB from the stream",
          s1.bytes_read == len(big))

    # 2) The capped reader rejects it...
    s2 = CountingStream(big)
    try:
        m.read_capped(s2, max_bytes=CAP)
        check("capped reader rejects an oversized body", False, "no exception")
    except m.BodyTooLarge:
        check("capped reader rejects an oversized body", True)

    # 3) ...without reading/buffering more than the cap + 1.
    check("capped reader read at most cap+1 bytes from the stream",
          s2.bytes_read <= CAP + 1, f"read {s2.bytes_read}")

    # 4) A body within the cap is returned intact.
    small = b"hello world"
    s3 = CountingStream(small)
    check("capped reader returns a body within the cap", m.read_capped(s3, max_bytes=CAP) == small)

    # 5) A body exactly at the cap is accepted; one byte over is rejected.
    check("capped reader accepts a body exactly at the cap",
          m.read_capped(CountingStream(b"a" * CAP), max_bytes=CAP) == b"a" * CAP)
    try:
        m.read_capped(CountingStream(b"a" * (CAP + 1)), max_bytes=CAP)
        check("capped reader rejects a body one byte over the cap", False)
    except m.BodyTooLarge:
        check("capped reader rejects a body one byte over the cap", True)

    print()
    print("=" * 46)
    print(f" brim body size limit: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
