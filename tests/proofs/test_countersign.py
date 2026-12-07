#!/usr/bin/env python3
"""Two-way proof for countersign: a request with no / forged / cross-session
token is accepted by a naive handler (the CSRF) but rejected by the token check;
a legitimate same-session token is accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("countersign", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "countersign.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

SECRET = b"server-side-csrf-signing-key-32b!"
VICTIM = "victim-session"
ATTACKER = "attacker-session"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    good = c.issue_token(VICTIM, SECRET)

    # 1) The attack is real: a forged cross-site POST carries no valid token,
    #    yet the naive handler performs the action anyway.
    check("the attack is real: naive handler accepts a request with no token",
          c.accept_unsafe(VICTIM, None, SECRET) is True)

    # 2) The token check rejects the same forged request.
    check("safe handler rejects a request with no token", c.accept_safe(VICTIM, None, SECRET) is False)

    # 3) A guessed/empty token is rejected.
    check("safe handler rejects an empty token", c.accept_safe(VICTIM, "", SECRET) is False)
    check("safe handler rejects a garbage token", c.accept_safe(VICTIM, "deadbeef", SECRET) is False)

    # 4) A token minted for a different session does not work (per-session binding).
    attacker_tok = c.issue_token(ATTACKER, SECRET)
    check("safe handler rejects a token from another session",
          c.accept_safe(VICTIM, attacker_tok, SECRET) is False)

    # 5) A tampered token is rejected.
    tampered = ("0" if good[0] != "0" else "1") + good[1:]
    check("safe handler rejects a tampered token", c.accept_safe(VICTIM, tampered, SECRET) is False)

    # 6) The legitimate same-session token is accepted.
    check("safe handler accepts the correct same-session token",
          c.accept_safe(VICTIM, good, SECRET) is True)

    print()
    print("=" * 46)
    print(f" countersign csrf: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
