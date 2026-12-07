#!/usr/bin/env python3
"""Two-way proof for obscura: AES-ECB leaks repeated plaintext blocks and is
deterministic, while AES-GCM hides patterns, is randomized, round-trips, and
detects tampering."""
import importlib.util
import os
import sys

from cryptography.exceptions import InvalidTag

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("obscura", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "obscura.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

KEY = bytes(16)  # fixed key makes the ECB determinism visible
TWO_BLOCKS = b"A" * 16 + b"A" * 16  # two identical 16-byte blocks

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: ECB maps identical plaintext blocks to identical ciphertext.
    ecb = m.encrypt_ecb_unsafe(KEY, TWO_BLOCKS)
    check("the attack is real: ECB leaks the repeated block (ciphertext blocks identical)",
          ecb[:16] == ecb[16:32])
    check("the attack is real: ECB is deterministic (same plaintext -> same ciphertext)",
          m.encrypt_ecb_unsafe(KEY, TWO_BLOCKS) == ecb)

    # 2) AES-GCM hides the pattern.
    _, gcm = m.encrypt_safe(KEY, TWO_BLOCKS)
    check("GCM does not leak the repeated block", gcm[:16] != gcm[16:32])

    # 3) AES-GCM is randomized: same plaintext -> different ciphertext each time.
    n1, c1 = m.encrypt_safe(KEY, TWO_BLOCKS)
    n2, c2 = m.encrypt_safe(KEY, TWO_BLOCKS)
    check("GCM is randomized (same plaintext -> different ciphertext)", (n1, c1) != (n2, c2))

    # 4) GCM round-trips.
    msg = b"transfer 100 to alice"
    nonce, ct = m.encrypt_safe(KEY, msg)
    check("GCM decrypts back to the original plaintext", m.decrypt_safe(KEY, nonce, ct) == msg)

    # 5) GCM detects tampering (authentication); ECB would not.
    tampered = bytearray(ct); tampered[0] ^= 0x01
    try:
        m.decrypt_safe(KEY, nonce, bytes(tampered))
        check("GCM rejects a tampered ciphertext", False, "no error")
    except InvalidTag:
        check("GCM rejects a tampered ciphertext (InvalidTag)", True)

    # 6) A wrong key also fails authentication.
    try:
        m.decrypt_safe(os.urandom(16), nonce, ct)
        check("GCM rejects decryption under the wrong key", False)
    except InvalidTag:
        check("GCM rejects decryption under the wrong key (InvalidTag)", True)

    print()
    print("=" * 46)
    print(f" obscura ecb vs gcm: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
