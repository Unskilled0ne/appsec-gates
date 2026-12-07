#!/usr/bin/env python3
"""Two-way proof for brine: Argon2id does the right thing (accepts the correct
password, rejects everything else) and weak storage is recognised as insecure."""
import hashlib
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("brine", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "brine.py"))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    pw = "correct horse battery staple"

    h = b.hash_password(pw)
    check("hash is Argon2id", h.startswith("$argon2id$"), h[:20])
    check("hash embeds a per-password salt", h != b.hash_password(pw))  # salts differ
    check("correct password verifies", b.verify(h, pw))
    check("wrong password is rejected", not b.verify(h, "wrong password"))

    tampered = h[:-1] + ("a" if h[-1] != "a" else "b")
    check("tampered hash is rejected", not b.verify(tampered, pw))

    check("a current-policy hash does not need rehash", not b.needs_rehash(h))

    # A hash made with weak parameters must be flagged for rehash-on-login.
    from argon2 import PasswordHasher, Type
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1, type=Type.ID).hash(pw)
    check("a weak-parameter hash needs rehash", b.needs_rehash(weak))

    # classify(): modern adaptive hashes are secure; fast/unsalted/plaintext are not
    check("Argon2id classified secure", b.classify(h) == "secure")
    md5 = hashlib.md5(pw.encode()).hexdigest()
    sha1 = hashlib.sha1(pw.encode()).hexdigest()
    sha256 = hashlib.sha256(pw.encode()).hexdigest()
    check("bare MD5 classified insecure", b.classify(md5) == "insecure")
    check("bare SHA-1 classified insecure", b.classify(sha1) == "insecure")
    check("bare SHA-256 classified insecure", b.classify(sha256) == "insecure")
    check("plaintext classified insecure", b.classify(pw) == "insecure")

    print()
    print("=" * 46)
    print(f" brine password hashing: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
