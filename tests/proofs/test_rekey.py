#!/usr/bin/env python3
"""Two-way proof for rekey: an attacker-known session id becomes authenticated
after an in-place login (fixation) but is useless after a rotating login; the
legitimate user is authenticated under the new id."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rekey", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "rekey.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    FIXED = "ATTACKER-KNOWN-SESSION-ID"

    # 1) The attack is real: the victim logs in on the attacker's fixed id,
    #    and that known id is now authenticated as the victim.
    store = r.SessionStore()
    store.adopt(FIXED)                       # attacker planted this id in the victim's browser
    same = store.login_unsafe(FIXED, "victim")
    check("the attack is real: in-place login keeps the attacker's session id", same == FIXED)
    check("the attack is real: the attacker-known id is now authenticated as the victim",
          store.is_authenticated_as(FIXED, "victim") is True)

    # 2) The rotating login defeats fixation: a new id is issued, old is gone.
    store2 = r.SessionStore()
    store2.adopt(FIXED)
    new_id = store2.login_safe(FIXED, "victim")
    check("safe login issues a different session id", new_id != FIXED)
    check("safe login invalidates the old (attacker-known) id", store2.exists(FIXED) is False)
    check("the attacker-known id is NOT authenticated after a rotating login",
          store2.is_authenticated_as(FIXED, "victim") is False)

    # 3) The legitimate user is authenticated under the new id.
    check("the victim is authenticated under the fresh id",
          store2.is_authenticated_as(new_id, "victim") is True)

    print()
    print("=" * 46)
    print(f" rekey session fixation: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
