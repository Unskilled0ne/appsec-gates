#!/usr/bin/env python3
"""Two-way proof for mirror: login/reset responses reveal account existence in
the naive flow and are identical in the safe flow; a correct login still
succeeds."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mirror", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "mirror.py"))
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
    # 1) The attack is real: unknown user vs wrong password give DIFFERENT answers.
    unknown = m.login_response_unsafe(user_exists=False, password_ok=False)
    wrong_pw = m.login_response_unsafe(user_exists=True, password_ok=False)
    check("the attack is real: naive login distinguishes unknown-user from wrong-password",
          unknown != wrong_pw)

    # 2) The safe login gives the SAME message for both failures.
    s_unknown = m.login_response_safe(user_exists=False, password_ok=False)
    s_wrong = m.login_response_safe(user_exists=True, password_ok=False)
    check("safe login returns an identical message for unknown-user and wrong-password",
          s_unknown == s_wrong)
    check("safe login failure message does not reveal existence either way",
          "account" not in s_unknown.lower() or s_unknown == s_wrong)

    # 3) Password reset: naive reveals existence, safe does not.
    check("the attack is real: naive reset distinguishes known from unknown email",
          m.reset_response_unsafe(True) != m.reset_response_unsafe(False))
    check("safe reset returns an identical acknowledgement either way",
          m.reset_response_safe(True) == m.reset_response_safe(False))

    # 4) A correct login still succeeds.
    check("safe login still succeeds for correct credentials",
          m.login_response_safe(True, True) == "Welcome back!")

    print()
    print("=" * 46)
    print(f" mirror user enumeration: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
