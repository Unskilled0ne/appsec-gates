#!/usr/bin/env python3
"""Two-way proof for stencil: blind binding escalates privileges, and the
allowlist keeps protected fields untouched while applying legitimate ones."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("stencil", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "stencil.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

ALLOWED = {"display_name", "bio"}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def profile():
    return {"display_name": "alice", "bio": "hi", "role": "user", "balance": 100}


def main():
    # An update that sneaks in privileged fields alongside a legit one.
    malicious = {"display_name": "alice2", "role": "admin", "balance": 999999, "is_verified": True}

    # 1) The attack is real: blind binding escalates role and balance.
    u = s.apply_unsafe(profile(), malicious)
    check("the attack is real: blind bind escalates role to admin", u["role"] == "admin")
    check("the attack is real: blind bind overwrites balance", u["balance"] == 999999)

    # 2) The allowlist blocks the privileged fields.
    rec, rejected = s.apply_safe(profile(), malicious, ALLOWED)
    check("safe bind keeps role unchanged", rec["role"] == "user")
    check("safe bind keeps balance unchanged", rec["balance"] == 100)
    check("safe bind still applies the allowed field", rec["display_name"] == "alice2")
    check("safe bind reports the rejected fields",
          rejected == ["balance", "is_verified", "role"], f"({rejected})")

    # 3) A fully legitimate payload applies cleanly with nothing rejected.
    rec2, rej2 = s.apply_safe(profile(), {"display_name": "neo", "bio": "the one"}, ALLOWED)
    check("legit payload applies all fields", rec2["display_name"] == "neo" and rec2["bio"] == "the one")
    check("legit payload rejects nothing", rej2 == [])

    print()
    print("=" * 46)
    print(f" stencil mass assignment: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
