#!/usr/bin/env python3
"""Two-way proof for berth: lookalike redirect_uris that fool a prefix/substring
check are rejected by exact matching, while the genuine registered URI is
accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("berth", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "berth.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

REGISTERED = ["https://app.example.com/callback"]

# Each of these is NOT the registered URI but defeats a naive startswith/contains check.
ATTACKS = [
    "https://app.example.com/callback.evil.com",      # extra suffix on the path
    "https://app.example.com/callback/../../steal",   # path traversal tail
    "https://app.example.com/callback?next=//evil",   # appended query
    "https://app.example.com/callbackevil",           # no separator, still startswith
]

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    for uri in ATTACKS:
        # 1) The attack is real: the prefix check lets the lookalike through.
        check(f"the attack is real: prefix check accepts {uri!r}",
              m.is_allowed_unsafe(uri, REGISTERED) is True)
        # 2) Exact matching rejects it.
        check(f"exact match rejects {uri!r}", m.is_allowed_safe(uri, REGISTERED) is False)

    # A subdomain-swap lookalike that a 'contains' check might pass is also rejected.
    evil_host = "https://app.example.com.evil.com/callback"
    check("exact match rejects a subdomain-swap lookalike host", m.is_allowed_safe(evil_host, REGISTERED) is False)

    # 3) The genuine registered URI is accepted.
    check("exact match accepts the exact registered redirect_uri",
          m.is_allowed_safe("https://app.example.com/callback", REGISTERED) is True)

    # 4) A second registered URI also works; an unregistered one does not.
    multi = ["https://a.example.com/cb", "https://b.example.com/cb"]
    check("exact match accepts a second registered URI", m.is_allowed_safe("https://b.example.com/cb", multi) is True)
    check("exact match rejects an unregistered URI", m.is_allowed_safe("https://c.example.com/cb", multi) is False)

    print()
    print("=" * 46)
    print(f" berth redirect_uri: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
