#!/usr/bin/env python3
"""Two-way proof for facet: the naive serializer leaks secret fields, the
allowlist serializer exposes only public ones - and stays safe when a new
sensitive field is added to the model (allowlist fails closed)."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("facet", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "facet.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

PUBLIC_FIELDS = {"id", "name", "avatar_url"}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


class User:
    def __init__(self):
        self.id = 7
        self.name = "alice"
        self.avatar_url = "/a/7.png"
        self.password_hash = "$argon2id$v=19$m=65536$...$secret"
        self.email = "alice@example.com"
        self.is_admin = True
        self.reset_token = "rt_live_abcdef"


def main():
    user = User()

    # 1) The attack is real: the naive serializer exposes secrets.
    dumped = m.serialize_unsafe(user)
    check("the attack is real: naive serializer leaks the password hash", "password_hash" in dumped)
    check("the attack is real: naive serializer leaks the reset token", "reset_token" in dumped)
    check("the attack is real: naive serializer leaks the is_admin flag", "is_admin" in dumped)

    # 2) The allowlist serializer exposes only public fields.
    safe = m.serialize_safe(user, PUBLIC_FIELDS)
    check("safe serializer excludes the password hash", "password_hash" not in safe)
    check("safe serializer excludes the reset token", "reset_token" not in safe)
    check("safe serializer excludes the email", "email" not in safe)
    check("safe serializer excludes the is_admin flag", "is_admin" not in safe)
    check("safe serializer includes id and name", safe.get("id") == 7 and safe.get("name") == "alice")

    # 3) Allowlist fails CLOSED: a newly-added sensitive field does not leak.
    user.mfa_secret = "JBSWY3DPEHPK3PXP"
    safe2 = m.serialize_safe(user, PUBLIC_FIELDS)
    check("safe serializer does not leak a newly-added sensitive field (fails closed)",
          "mfa_secret" not in safe2)

    # 4) A missing allowlisted field is simply absent (no crash).
    thin = type("T", (), {})()
    thin.id = 1
    check("safe serializer tolerates an object missing some allowlisted fields",
          m.serialize_safe(thin, PUBLIC_FIELDS) == {"id": 1})

    print()
    print("=" * 46)
    print(f" facet data exposure: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
