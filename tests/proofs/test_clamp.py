#!/usr/bin/env python3
"""Two-way proof for clamp: a prefix-anchored and a ^...$-anchored regex both
admit crafted inputs that re.fullmatch rejects, while the legitimate value is
accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("clamp", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "clamp.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

PATTERN = r"internal\.example\.com"
GOOD = "internal.example.com"
EVIL_SUFFIX = "internal.example.com.evil.com"      # defeats a prefix match
EVIL_NEWLINE = "internal.example.com\n"            # defeats ^...$

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: re.match (no end anchor) accepts the evil suffix.
    check("the attack is real: prefix-anchored regex accepts an evil suffix host",
          m.is_valid_prefix_unsafe(EVIL_SUFFIX, PATTERN) is True)

    # 2) The attack is real: ^...$ accepts a trailing-newline input.
    check("the attack is real: ^...$ regex accepts a trailing-newline value",
          m.is_valid_dollar_unsafe(EVIL_NEWLINE, PATTERN) is True)

    # 3) fullmatch rejects both.
    check("safe fullmatch rejects the evil suffix host", m.is_valid_safe(EVIL_SUFFIX, PATTERN) is False)
    check("safe fullmatch rejects the trailing-newline value", m.is_valid_safe(EVIL_NEWLINE, PATTERN) is False)

    # 4) The legitimate value is accepted by all three (sanity) and by the safe check.
    check("safe fullmatch accepts the exact legitimate value", m.is_valid_safe(GOOD, PATTERN) is True)
    check("sanity: prefix check also accepts the legitimate value",
          m.is_valid_prefix_unsafe(GOOD, PATTERN) is True)

    # 5) A clearly different value is rejected by the safe check.
    check("safe fullmatch rejects an unrelated value", m.is_valid_safe("example.org", PATTERN) is False)

    # 6) A leading-newline smuggle is also rejected by fullmatch.
    check("safe fullmatch rejects a leading-newline value", m.is_valid_safe("\ninternal.example.com", PATTERN) is False)

    print()
    print("=" * 46)
    print(f" clamp regex anchoring: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
