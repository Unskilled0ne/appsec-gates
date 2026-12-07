#!/usr/bin/env python3
"""Two-way proof for knead: a padded-password key is shared across users and
contains the password, while a salted PBKDF2 key is per-user, password-free and
full length yet reproducible for decryption."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("knead", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "knead.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    password = "hunter2"

    # 1) The attack is real: two users with the same password get the SAME key.
    alice_bad = m.derive_unsafe(password)
    bob_bad = m.derive_unsafe(password)
    check("the attack is real: padded-password keys are identical across users (no salt)",
          alice_bad == bob_bad)

    # 2) The attack is real: the key literally contains the password bytes.
    check("the attack is real: the padded key leaks the password bytes",
          password.encode() in alice_bad)

    # 3) A salted KDF gives different keys to different users (distinct salts).
    alice_salt, bob_salt = os.urandom(16), os.urandom(16)
    alice_good = m.derive_safe(password, alice_salt)
    bob_good = m.derive_safe(password, bob_salt)
    check("safe KDF gives distinct keys for the same password with different salts",
          alice_good != bob_good)

    # 4) The safe key does not contain the password and is full length.
    check("safe KDF key does not contain the password bytes", password.encode() not in alice_good)
    check("safe KDF key is 32 bytes", len(alice_good) == 32)

    # 5) It is reproducible for the same (password, salt) - needed to decrypt later.
    check("safe KDF is deterministic for the same password+salt",
          m.derive_safe(password, alice_salt) == alice_good)

    # 6) A different password with the same salt yields a different key.
    check("safe KDF key changes with the password",
          m.derive_safe("other-pass", alice_salt) != alice_good)

    # 7) A too-short salt is rejected.
    try:
        m.derive_safe(password, b"short")
        check("safe KDF rejects a too-short salt", False, "no error")
    except ValueError:
        check("safe KDF rejects a too-short salt", True)

    print()
    print("=" * 46)
    print(f" knead key derivation: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
