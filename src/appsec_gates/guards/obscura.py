#!/usr/bin/env python3
"""obscura - authenticated encryption (AES-GCM), not AES-ECB.

AES-ECB encrypts each 16-byte block independently, so identical plaintext blocks
become identical ciphertext blocks: structure leaks straight through (the famous
"ECB penguin"), and encrypting the same message twice yields the same ciphertext.
ECB is also unauthenticated - a tampered ciphertext is silently accepted. The fix
is an authenticated mode with a random nonce, AES-GCM: identical plaintext gives
different ciphertext each time, and any tampering is detected on decrypt.

  * encrypt_safe(key, plaintext)       - (nonce, ciphertext) with AES-GCM. Use this.
  * decrypt_safe(key, nonce, ct)        - authenticated decrypt; raises on tamper.
  * encrypt_ecb_unsafe(key, plaintext)  - AES-ECB; included ONLY to demonstrate
        the pattern leak in the tests.
"""
from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_ecb_unsafe(key: bytes, plaintext: bytes) -> bytes:
    """DO NOT USE. AES-ECB - identical blocks leak, no authentication."""
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_safe(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-GCM under a fresh random 12-byte nonce."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def decrypt_safe(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Authenticated decrypt; raises cryptography.exceptions.InvalidTag on tamper."""
    return AESGCM(key).decrypt(nonce, ciphertext, None)


if __name__ == "__main__":
    key = os.urandom(16)
    nonce, ct = encrypt_safe(key, b"hello world")
    print("roundtrip:", decrypt_safe(key, nonce, ct))
