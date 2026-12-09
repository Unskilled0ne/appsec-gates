#!/usr/bin/env python3
"""Two-way proof for prehash: with raw bcrypt, a password sharing its first 72
bytes with the real one authenticates (truncation); with SHA-256 pre-hashing it
does not, while the correct password still verifies."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("prehash", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "prehash.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

PREFIX = "A" * 72  # bcrypt's cutoff
REAL = PREFIX + "-the-users-real-secret-tail"
ATTACKER = PREFIX + "-a-completely-different-tail"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: raw bcrypt truncates, so a wrong tail verifies.
    raw_hash = m.hash_unsafe(REAL)
    check("the attack is real: raw bcrypt accepts a password with a different tail (truncation)",
          m.verify_unsafe(ATTACKER, raw_hash) is True)
    check("sanity: raw bcrypt accepts the real password too", m.verify_unsafe(REAL, raw_hash) is True)

    # 2) Pre-hashing defeats the truncation collision.
    safe_hash = m.hash_safe(REAL)
    check("safe hash rejects a password with a different tail",
          m.verify_safe(ATTACKER, safe_hash) is False)
    check("safe hash still accepts the correct full password",
          m.verify_safe(REAL, safe_hash) is True)

    # 3) Normal short passwords keep working under the safe scheme.
    short_hash = m.hash_safe("hunter2")
    check("safe hash accepts a correct short password", m.verify_safe("hunter2", short_hash) is True)
    check("safe hash rejects a wrong short password", m.verify_safe("hunter3", short_hash) is False)

    # 4) Any length works: the digest is always 44 bytes.
    long_pw = "correct horse battery staple " * 10
    check("safe hash accepts a 290-byte password", m.verify_safe(long_pw, m.hash_safe(long_pw)) is True)

    # 5) Salting means two hashes of the same password differ.
    check("two safe hashes of the same password differ (salted)",
          m.hash_safe("hunter2") != m.hash_safe("hunter2"))

    print()
    print("=" * 46)
    print(f" prehash bcrypt truncation: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
