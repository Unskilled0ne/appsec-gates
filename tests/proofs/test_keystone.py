#!/usr/bin/env python3
"""Two-way proof for keystone: a JWT signed with a weak secret is cracked offline
and an admin token forged that the server accepts, while a high-entropy secret
resists the same wordlist attack."""
import importlib.util
import os
import secrets
import sys

import jwt

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("keystone", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "keystone.py"))
k = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k)

WORDLIST = ["123456", "password", "secret", "admin", "letmein", "changeme",
            "qwerty", "password123", "hunter2", "welcome"]

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # The server issues a legitimate token signed with a WEAK secret.
    weak = "password"
    legit = k.mint({"sub": "alice", "role": "user"}, weak)

    # 1) The attack is real: the secret is recovered offline from one token.
    found = k.crack_hs256(legit, WORDLIST)
    check("the attack is real: weak secret recovered from a token via wordlist", found == weak)

    # 2) With the secret, the attacker forges an admin token the server accepts.
    forged = k.mint({"sub": "attacker", "role": "admin"}, found)
    accepted = jwt.decode(forged, weak, algorithms=["HS256"])
    check("the attack is real: forged admin token verifies against the server secret",
          accepted.get("role") == "admin")

    # 3) A high-entropy secret resists the same offline attack.
    strong = secrets.token_hex(32)
    legit_strong = k.mint({"sub": "alice", "role": "user"}, strong)
    check("strong secret is not recovered by the wordlist",
          k.crack_hs256(legit_strong, WORDLIST + [strong[:8], "p@ssw0rd"]) is None)

    # 4) The legitimate token still verifies normally with the strong secret.
    check("strong-secret token still verifies for the real secret",
          jwt.decode(legit_strong, strong, algorithms=["HS256"]).get("sub") == "alice")

    print()
    print("=" * 46)
    print(f" keystone jwt secret strength: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
