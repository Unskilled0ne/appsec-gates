#!/usr/bin/env python3
"""Two-way proof for cadence: a valid TOTP code can be replayed against a bare
validity check, and is accepted only once by the replay-guarded verifier; wrong
codes are always rejected and distinct codes each work once."""
import importlib.util
import os
import sys

import pyotp

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cadence", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "cadence.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

SECRET = pyotp.random_base32()
T0 = 1_700_000_000           # fixed instant (deterministic)
T1 = T0 + 60                 # a later time-step

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    code0 = pyotp.TOTP(SECRET).at(T0)

    # 1) The attack is real: a bare validity check accepts the same code twice.
    check("the attack is real: bare check accepts the code on first use",
          c.verify_replayable(SECRET, code0, T0) is True)
    check("the attack is real: bare check accepts a REPLAY of the same code",
          c.verify_replayable(SECRET, code0, T0) is True)

    # 2) The replay-guarded verifier accepts it once, then rejects the replay.
    guard = c.ReplayGuardedTOTP(SECRET)
    check("guarded verify accepts the code on first use", guard.verify(code0, T0) is True)
    check("guarded verify rejects the replay of the same code", guard.verify(code0, T0) is False)

    # 3) A wrong code is always rejected.
    check("guarded verify rejects a wrong code", guard.verify("000000", T0) is False)

    # 4) A legitimate new code at a later time-step still works once.
    code1 = pyotp.TOTP(SECRET).at(T1)
    check("guarded verify accepts a fresh code at a later step", guard.verify(code1, T1) is True)
    check("guarded verify rejects the replay of that fresh code", guard.verify(code1, T1) is False)

    print()
    print("=" * 46)
    print(f" cadence totp replay: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
