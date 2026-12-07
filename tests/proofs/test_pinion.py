#!/usr/bin/env python3
"""Two-way proof for pinion: forged tokens (alg:none, attacker-signed, tampered)
are trusted when claims are read without verification, and all are rejected when
the signature is verified with the issuer's key and RS256 is pinned."""
import base64
import importlib.util
import json
import os
import sys

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("pinion", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "pinion.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def priv_pem(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def pub_pem(k):
    return k.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)


def main():
    server = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_pub = pub_pem(server)

    legit = jwt.encode({"sub": "alice", "role": "user"}, priv_pem(server), algorithm="RS256")
    forged_none = jwt.encode({"sub": "attacker", "role": "admin"}, key=None, algorithm="none")
    forged_other = jwt.encode({"sub": "attacker", "role": "admin"}, priv_pem(attacker), algorithm="RS256")

    h, body, sig = legit.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=="))
    claims["role"] = "admin"
    tampered = h + "." + base64.urlsafe_b64encode(
        json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=").decode() + "." + sig

    forgeries = {
        "alg:none token": forged_none,
        "attacker-signed token": forged_other,
        "tampered legit token": tampered,
    }

    # 1) The attack is real: reading claims without verification trusts the forgeries.
    for name, tok in forgeries.items():
        check(f"the attack is real: unverified read trusts the {name} as admin",
              p.read_unverified(tok).get("role") == "admin")

    # 2) Verifying the signature (pinned RS256) rejects every forgery.
    for name, tok in forgeries.items():
        try:
            p.verify_safe(tok, server_pub)
            check(f"safe verify rejects the {name}", False, "(accepted!)")
        except jwt.InvalidTokenError:
            check(f"safe verify rejects the {name}", True)

    # 3) The legitimate token still verifies, with the real claims.
    out = p.verify_safe(legit, server_pub)
    check("safe verify accepts the legitimate token", out.get("sub") == "alice" and out.get("role") == "user")

    print()
    print("=" * 46)
    print(f" pinion jwt verification: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
