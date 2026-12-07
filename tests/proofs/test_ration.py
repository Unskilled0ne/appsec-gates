#!/usr/bin/env python3
"""Two-way proof for ration: a decompression bomb expands unbounded with a naive
inflate and is stopped at the cap by the bounded one; benign data round-trips."""
import importlib.util
import os
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ration", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "ration.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    decompressed_size = 20 * 1024 * 1024  # 20 MB
    bomb = zlib.compress(b"\x00" * decompressed_size, 9)
    cap = 1 * 1024 * 1024  # 1 MB budget

    # 1) The attack is real: a tiny payload expands enormously with no bound.
    out = r.inflate_unsafe(bomb)
    check("the attack is real: naive inflate expands a tiny payload to 20 MB",
          len(out) == decompressed_size)
    check("the attack is real: compression ratio is enormous (>100x)",
          decompressed_size // len(bomb) > 100, f"(ratio {decompressed_size // len(bomb)}x)")

    # 2) The bounded inflate refuses the bomb at the cap.
    try:
        r.inflate_safe(bomb, cap)
        check("bounded inflate stops the bomb at the cap", False, "(it decompressed!)")
    except r.TooLarge:
        check("bounded inflate stops the bomb at the cap", True)

    # 3) Benign data under the cap decompresses correctly.
    original = b"hello world\n" * 1000
    benign = zlib.compress(original)
    check("bounded inflate decompresses benign data correctly",
          r.inflate_safe(benign, cap) == original)

    # 4) Data exactly at the cap is allowed; one byte over is refused.
    exactly = zlib.compress(b"A" * cap)
    check("bounded inflate allows output exactly at the cap", len(r.inflate_safe(exactly, cap)) == cap)
    over = zlib.compress(b"A" * (cap + 1))
    try:
        r.inflate_safe(over, cap)
        check("bounded inflate refuses output one byte over the cap", False)
    except r.TooLarge:
        check("bounded inflate refuses output one byte over the cap", True)

    print()
    print("=" * 46)
    print(f" ration decompression bomb: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
