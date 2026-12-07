#!/usr/bin/env python3
"""Two-way proof for consign: a token minted for service-a is accepted by
service-b when aud is unchecked, and rejected once aud is verified; the token
works at its own service."""
import datetime
import importlib.util
import os
import sys

import jwt

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("consign", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "consign.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

KEY = "shared-signing-secret"   # shared across services - the realistic setup


def _tok(aud, **extra):
    claims = {"sub": "alice", "aud": aud,
              "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)}
    claims.update(extra)
    return jwt.encode(claims, KEY, algorithm="HS256")


passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    token_for_a = _tok("service-a")

    # 1) The attack is real: service-b accepts a token minted for service-a.
    claims = m.verify_unsafe(token_for_a, KEY)
    check("the attack is real: with aud unchecked, a service-a token decodes at service-b",
          claims["aud"] == "service-a")

    # 2) Verifying aud at service-b rejects the service-a token.
    try:
        m.verify_safe(token_for_a, KEY, audience="service-b")
        check("safe verify rejects a token for a different audience", False, "no error")
    except jwt.InvalidAudienceError:
        check("safe verify rejects a token for a different audience (InvalidAudienceError)", True)

    # 3) The token is accepted at its own service.
    check("safe verify accepts the token at its intended audience",
          m.verify_safe(token_for_a, KEY, audience="service-a")["sub"] == "alice")

    # 4) A token with no aud claim is rejected by the safe path (required).
    no_aud = jwt.encode(
        {"sub": "alice", "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)},
        KEY, algorithm="HS256")
    try:
        m.verify_safe(no_aud, KEY, audience="service-b")
        check("safe verify rejects a token missing aud", False, "no error")
    except (jwt.MissingRequiredClaimError, jwt.InvalidAudienceError):
        check("safe verify rejects a token missing aud", True)

    # 5) A token whose aud is a list including this service is accepted (multi-audience).
    multi = _tok(["service-b", "service-c"])
    check("safe verify accepts a token whose aud list includes this service",
          m.verify_safe(multi, KEY, audience="service-b")["sub"] == "alice")

    print()
    print("=" * 46)
    print(f" consign jwt audience: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
