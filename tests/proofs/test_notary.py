#!/usr/bin/env python3
"""Two-way proof for notary: a forged/tampered/replayed webhook is accepted by a
no-check handler and rejected by signature+timestamp verification; a genuine
fresh webhook is accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("notary", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "notary.py"))
n = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n)

SECRET = b"whsec_super_secret"
NOW = 1_700_000_000
BODY = b'{"event":"payment_succeeded","amount":100}'

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    good_header = n.sign(BODY, SECRET, NOW)

    # 1) The attack is real: a forged webhook with a bogus signature is processed.
    forged_header = "t=%d,v1=deadbeef" % NOW
    check("the attack is real: no-check handler accepts a forged webhook",
          n.verify_unsafe(BODY, forged_header) is True)

    # 2) Signature verification rejects the forged signature.
    check("safe verify rejects a bogus signature", n.verify_safe(BODY, forged_header, SECRET, now=NOW) is False)

    # 3) A tampered body no longer matches the genuine signature.
    tampered = b'{"event":"payment_succeeded","amount":1000000}'
    check("safe verify rejects a tampered body under the original signature",
          n.verify_safe(tampered, good_header, SECRET, now=NOW) is False)

    # 4) A replayed (stale) timestamp is rejected even with a valid signature.
    stale_header = n.sign(BODY, SECRET, NOW - 3600)  # 1 hour old, tolerance 300s
    check("safe verify rejects a replayed/stale timestamp",
          n.verify_safe(BODY, stale_header, SECRET, tolerance=300, now=NOW) is False)

    # 5) A wrong secret fails.
    check("safe verify rejects a signature made with the wrong secret",
          n.verify_safe(BODY, n.sign(BODY, b"wrong", NOW), SECRET, now=NOW) is False)

    # 6) A genuine, fresh, correctly-signed webhook is accepted.
    check("safe verify accepts a genuine fresh webhook", n.verify_safe(BODY, good_header, SECRET, now=NOW) is True)

    # 7) A malformed header is rejected, not crashed on.
    check("safe verify rejects a malformed header", n.verify_safe(BODY, "garbage", SECRET, now=NOW) is False)

    print()
    print("=" * 46)
    print(f" notary webhook signature: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
