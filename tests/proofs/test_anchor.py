#!/usr/bin/env python3
"""Two-way proof for anchor: a poisoned Host header controls the link built by a
naive helper, and is ignored (canonical host used) by the allowlisted one."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("anchor", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "anchor.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

ALLOWED = {"app.corp", "www.app.corp"}
CANON = "app.corp"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a spoofed Host poisons the naive link.
    poisoned = a.build_link_unsafe("evil.example", "/reset", "secret-token")
    check("the attack is real: naive link points at the attacker's host",
          poisoned == "https://evil.example/reset?token=secret-token")

    # 2) The safe helper ignores the spoofed host and uses the canonical one.
    for bad in ["evil.example", "app.corp.evil.example", "app.corp:8080", "", None]:
        link = a.build_link_safe(bad, "/reset", "secret-token", ALLOWED, CANON)
        check(f"safe link ignores spoofed host {bad!r}", link == "https://app.corp/reset?token=secret-token",
              f"({link})")

    # 3) A legitimate, allowlisted host is honoured.
    good = a.build_link_safe("www.app.corp", "/reset", "secret-token", ALLOWED, CANON)
    check("safe link honours an allowlisted host", good == "https://www.app.corp/reset?token=secret-token")

    # 4) The token is not leaked to the attacker host in any safe case.
    check("safe link never contains the attacker host",
          "evil.example" not in a.build_link_safe("evil.example", "/verify", "t", ALLOWED, CANON))

    print()
    print("=" * 46)
    print(f" anchor host-header: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
