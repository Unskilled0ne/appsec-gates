#!/usr/bin/env python3
"""Two-way proof for lapse: an expired JWT is accepted when exp verification is
disabled and rejected when enforced; a valid token works and a token with no exp
is refused by the safe path."""
import datetime
import importlib.util
import os
import sys

import jwt

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("lapse", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "lapse.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

KEY = "super-secret-signing-key"


def _tok(**claims):
    return jwt.encode(claims, KEY, algorithm="HS256")


def utc(**delta):
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(**delta)


passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    expired = _tok(sub="alice", exp=datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc))

    # 1) The attack is real: with exp verification off, an expired token is accepted.
    check("the attack is real: verify_unsafe accepts a long-expired token",
          m.verify_unsafe(expired, KEY)["sub"] == "alice")

    # 2) Enforcing exp rejects it.
    try:
        m.verify_safe(expired, KEY)
        check("safe verify rejects an expired token", False, "no error")
    except jwt.ExpiredSignatureError:
        check("safe verify rejects an expired token (ExpiredSignatureError)", True)

    # 3) A currently-valid token is accepted.
    valid = _tok(sub="alice", exp=utc(hours=1))
    check("safe verify accepts a currently-valid token", m.verify_safe(valid, KEY)["sub"] == "alice")

    # 4) A token with no exp claim is refused (can't silently live forever).
    no_exp = _tok(sub="alice")
    try:
        m.verify_safe(no_exp, KEY)
        check("safe verify rejects a token missing the exp claim", False, "no error")
    except jwt.MissingRequiredClaimError:
        check("safe verify rejects a token missing the exp claim (MissingRequiredClaim)", True)

    # 5) Leeway covers small clock skew but not real expiry.
    just_expired = _tok(sub="alice", exp=utc(seconds=-5))
    check("safe verify with leeway accepts a token within clock-skew tolerance",
          m.verify_safe(just_expired, KEY, leeway=30)["sub"] == "alice")
    try:
        m.verify_safe(just_expired, KEY, leeway=0)
        check("safe verify with no leeway still rejects the just-expired token", False)
    except jwt.ExpiredSignatureError:
        check("safe verify with no leeway still rejects the just-expired token", True)

    print()
    print("=" * 46)
    print(f" lapse jwt expiry: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
