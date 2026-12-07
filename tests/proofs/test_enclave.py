#!/usr/bin/env python3
"""Two-way proof for enclave: a Domain-scoped cookie is sent to an
attacker-controlled sibling subdomain, while a host-only cookie is sent only to
the host that set it."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("enclave", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "enclave.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

APP = "app.example.com"
EVIL = "uploads.example.com"   # a sibling subdomain an attacker might control/take over

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a Domain=example.com cookie leaks across subdomains.
    wide = m.make_cookie_unsafe("example.com")
    check("the attack is real: Domain-scoped cookie is sent to the app host",
          m.would_send(wide, APP) is True)
    check("the attack is real: Domain-scoped cookie is ALSO sent to a sibling subdomain",
          m.would_send(wide, EVIL) is True)
    check("the attack is real: Domain-scoped cookie is sent to a deep nested subdomain",
          m.would_send(wide, "a.b.example.com") is True)

    # 2) A host-only cookie is confined to the exact host.
    host_only = m.make_cookie_safe(APP)
    check("host-only cookie is sent to the app host", m.would_send(host_only, APP) is True)
    check("host-only cookie is NOT sent to a sibling subdomain", m.would_send(host_only, EVIL) is False)
    check("host-only cookie is NOT sent to the parent domain", m.would_send(host_only, "example.com") is False)
    check("host-only cookie is NOT sent to a nested subdomain", m.would_send(host_only, "x.app.example.com") is False)

    # 3) Neither cookie is sent to an unrelated domain.
    check("Domain cookie not sent to an unrelated domain", m.would_send(wide, "example.org") is False)
    check("host-only cookie not sent to an unrelated domain", m.would_send(host_only, "evil.com") is False)

    # 4) A suffix trick ('notexample.com') does not domain-match.
    check("Domain cookie is not sent to a look-alike suffix host",
          m.would_send(wide, "notexample.com") is False)

    print()
    print("=" * 46)
    print(f" enclave cookie scope: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
