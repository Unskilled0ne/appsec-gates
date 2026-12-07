#!/usr/bin/env python3
"""Two-way proof for backstop: the ReDoS blow-up is real on a backtracking
engine, and RE2 matches the same pattern/input in linear time; a guarded match
aborts instead of hanging."""
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("backstop", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "backstop.py"))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

EVIL = r"^(a+)+$"           # nested quantifier: classic ReDoS pattern
ATTACK = "a" * 32 + "!"     # forces exponential backtracking on a backtracking engine
BENIGN = "a" * 5000         # long but harmless

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the backtracking engine cannot finish in 3s.
    try:
        b.search_guarded(EVIL, ATTACK, seconds=3.0)
        check("the attack is real: backtracking engine blows up on the payload", False,
              "(it finished - no blow-up)")
    except b.TimedOut:
        check("the attack is real: backtracking engine blows up on the payload", True)

    # 2) RE2 matches the same pattern + payload in linear time.
    t = time.time()
    m = b.search_linear(EVIL, ATTACK)
    dt = time.time() - t
    check("RE2 handles the payload fast (< 0.5s)", dt < 0.5, f"({dt:.3f}s)")
    check("RE2 returns the correct result for the payload (no match)", m is None)

    # 3) RE2 is fast on a long benign input too, with the correct result.
    t = time.time()
    m2 = b.search_linear(EVIL, BENIGN)
    dt2 = time.time() - t
    check("RE2 handles a long benign input fast (< 0.5s)", dt2 < 0.5, f"({dt2:.3f}s)")
    check("RE2 returns the correct result for benign input (match)", m2 is not None)

    # 4) On a safe pattern, RE2 and the backtracking engine agree.
    safe_pat = r"\b\d{3}-\d{4}\b"
    sample = "call 555-1234 now"
    check("RE2 and stdlib agree on a safe pattern",
          bool(b.search_linear(safe_pat, sample)) == bool(b.search_unsafe(safe_pat, sample)))

    # 5) The guard does not interfere with a fast match.
    check("guarded match returns normally when fast",
          b.search_guarded(safe_pat, sample, seconds=2.0) is not None)

    print()
    print("=" * 46)
    print(f" backstop redos: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
