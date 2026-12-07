#!/usr/bin/env python3
"""Two-way proof for interlock: two concurrent withdrawals overdraw a non-atomic
account (double-spend) and are serialized by the locked one; single-threaded
behaviour is correct on both."""
import importlib.util
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("interlock", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "interlock.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: force both threads past the check before either acts.
    unsafe = m.AccountUnsafe(100)
    barrier = threading.Barrier(2)
    results = []

    def unsafe_worker():
        results.append(unsafe.withdraw(100, on_check=barrier.wait))

    threads = [threading.Thread(target=unsafe_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("the attack is real: both concurrent withdrawals succeed (double-spend)",
          results.count(True) == 2)
    check("the attack is real: the non-atomic account is overdrawn below zero",
          unsafe.balance == -100, f"(balance {unsafe.balance})")

    # 2) The locked account serializes: only one withdrawal of 100 succeeds.
    safe = m.AccountSafe(100)
    safe_results = []

    def safe_worker():
        safe_results.append(safe.withdraw(100))

    threads2 = [threading.Thread(target=safe_worker) for _ in range(2)]
    for t in threads2:
        t.start()
    for t in threads2:
        t.join()
    check("locked account lets exactly one concurrent withdrawal succeed",
          safe_results.count(True) == 1 and safe_results.count(False) == 1)
    check("locked account never goes below zero", safe.balance == 0, f"(balance {safe.balance})")

    # 3) Single-threaded behaviour is correct on the safe account.
    acct = m.AccountSafe(100)
    check("safe withdraw within balance succeeds", acct.withdraw(60) is True and acct.balance == 40)
    check("safe withdraw over remaining balance is refused", acct.withdraw(60) is False and acct.balance == 40)

    print()
    print("=" * 46)
    print(f" interlock race condition: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
