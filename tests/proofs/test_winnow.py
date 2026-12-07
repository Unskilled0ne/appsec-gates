#!/usr/bin/env python3
"""Two-way proof for winnow: a breached-but-complex password is accepted by a
complexity-only policy and rejected once the breach corpus is consulted; a strong
unbreached password is accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("winnow", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "winnow.py"))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

BREACHED = ["password", "Password1!", "123456", "qwerty", "letmein", "Summer2023!", "admin"]
CORPUS = w.build_corpus(BREACHED)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # "Password1!" satisfies a typical complexity policy but is in the breach list.
    check("the attack is real: complexity-only policy accepts the breached 'Password1!'",
          w.accept_unsafe("Password1!") is True)
    check("the attack is real: complexity-only policy accepts the breached 'Summer2023!'",
          w.accept_unsafe("Summer2023!") is True)

    # The breach-aware check rejects those.
    check("safe check rejects the breached 'Password1!'", w.accept_safe("Password1!", CORPUS) is False)
    check("safe check rejects the breached 'Summer2023!'", w.accept_safe("Summer2023!", CORPUS) is False)

    # is_breached works via the prefix/suffix (k-anonymity) lookup.
    check("is_breached finds a known-leaked password", w.is_breached("password", CORPUS) is True)
    check("is_breached does not flag an unleaked password",
          w.is_breached("correct horse battery staple 9!Z", CORPUS) is False)

    # A strong, unbreached, policy-compliant password is accepted.
    strong = "7xQ!vmKp2$Lw9zF"
    check("safe check accepts a strong unbreached password", w.accept_safe(strong, CORPUS) is True)

    # A weak password that also fails complexity is rejected by both.
    check("complexity-only rejects a too-short password", w.accept_unsafe("short") is False)
    check("safe check rejects a too-short password", w.accept_safe("short", CORPUS) is False)

    print()
    print("=" * 46)
    print(f" winnow breached password: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
