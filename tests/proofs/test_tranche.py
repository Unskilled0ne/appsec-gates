#!/usr/bin/env python3
"""Two-way proof for tranche: an oversized/invalid client limit dumps or breaks a
naive page, and is clamped to a safe bound by the guarded one; a valid limit is
honoured."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("tranche", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "tranche.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

ITEMS = list(range(1000))
DEFAULT, MAXL = 20, 100

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a huge limit dumps the whole collection.
    check("the attack is real: a huge limit dumps everything (naive)",
          len(t.page_unsafe(ITEMS, 10_000_000)) == len(ITEMS))

    # 2) The clamp bounds an oversized limit to max_limit.
    check("safe page clamps a huge limit to max_limit",
          len(t.page_safe(ITEMS, 10_000_000, DEFAULT, MAXL)) == MAXL)

    # 3) Invalid / negative / missing values fall back to the default.
    for bad in [-1, 0, "abc", None, ""]:
        check(f"clamp falls back to default for invalid limit {bad!r}",
              t.clamp_limit(bad, DEFAULT, MAXL) == DEFAULT)

    # 4) A valid in-range limit is honoured exactly.
    check("safe page honours a valid in-range limit", len(t.page_safe(ITEMS, 25, DEFAULT, MAXL)) == 25)
    check("clamp returns the exact value for an in-range limit", t.clamp_limit("50", DEFAULT, MAXL) == 50)

    # 5) A limit exactly at the max is allowed; one over is clamped.
    check("clamp allows a limit exactly at max_limit", t.clamp_limit(MAXL, DEFAULT, MAXL) == MAXL)
    check("clamp caps a limit one over max_limit", t.clamp_limit(MAXL + 1, DEFAULT, MAXL) == MAXL)

    print()
    print("=" * 46)
    print(f" tranche pagination limit: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
