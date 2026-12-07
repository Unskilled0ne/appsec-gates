#!/usr/bin/env python3
"""Two-way proof for canon: a polluted query makes a first-value filter and a
last-value handler disagree (privilege bypass), while the safe reader rejects the
duplicate outright; a single clean value works."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("canon", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "canon.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

POLLUTED = "role=user&role=admin"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the filter (first) and the handler (last) disagree.
    filter_sees = m.first_value_unsafe(POLLUTED, "role")
    handler_uses = m.last_value_unsafe(POLLUTED, "role")
    check("the attack is real: a first-value filter reads 'user'", filter_sees == "user")
    check("the attack is real: a last-value handler reads 'admin'", handler_uses == "admin")
    check("the attack is real: filter and handler disagree (privilege bypass)",
          filter_sees != handler_uses)
    # Concretely: an allowlist check on the filtered value passes, but the app acts as admin.
    allowlist = {"user", "guest"}
    check("the attack is real: polluted request passes an allowlist yet runs as admin",
          filter_sees in allowlist and handler_uses == "admin")

    # 2) The safe reader rejects the duplicate, so no differential can exist.
    try:
        m.get_param_safe(POLLUTED, "role")
        check("safe reader rejects a duplicated parameter", False, "no error")
    except m.DuplicateParam:
        check("safe reader rejects a duplicated parameter", True)

    # 3) A single clean value is returned.
    check("safe reader returns the single value", m.get_param_safe("role=user", "role") == "user")

    # 4) A missing parameter is None (not an error).
    check("safe reader returns None for a missing parameter", m.get_param_safe("x=1", "role") is None)

    # 5) Using get_param_safe at BOTH the check and the use makes them agree (or both fail).
    try:
        m.get_param_safe(POLLUTED, "role")  # the filter
        used = m.get_param_safe(POLLUTED, "role")  # the handler
        check("safe path never reaches a disagreeing use", False, f"used={used}")
    except m.DuplicateParam:
        check("safe path makes check and use consistent (both reject)", True)

    print()
    print("=" * 46)
    print(f" canon parameter pollution: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
