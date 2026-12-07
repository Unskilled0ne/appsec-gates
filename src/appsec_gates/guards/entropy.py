#!/usr/bin/env python3
"""entropy - generate security tokens from a CSPRNG, not a predictable PRNG.

`random` is a Mersenne Twister: fast, statistically good, and completely
predictable. Its internal state can be reconstructed from 624 consecutive 32-bit
outputs, after which every future output is known. Use it for a session id,
password-reset token or API key and an attacker who sees enough tokens can
predict the next one. `secrets` is a cryptographically secure RNG with no
recoverable state.

  * secure_token(nbytes)   - a token from secrets (CSPRNG). Use this.
  * insecure_word(rng)     - a 32-bit word from a Mersenne Twister; the kind of
        output an attacker harvests. Included to demonstrate the attack.
  * clone_from_outputs(ws) - reconstruct a Mersenne Twister from 624 observed
        32-bit outputs and return a generator that predicts its future outputs.
"""
from __future__ import annotations

import random
import secrets

_N = 624


def secure_token(nbytes: int = 32) -> str:
    """A cryptographically secure, unpredictable hex token."""
    return secrets.token_hex(nbytes)


def insecure_word(rng: random.Random) -> int:
    """One 32-bit output of a Mersenne Twister (predictable in bulk)."""
    return rng.getrandbits(32)


def _undo_right(y: int, shift: int) -> int:
    result = y
    for _ in range(32 // shift + 1):
        result = y ^ (result >> shift)
    return result


def _undo_left(y: int, shift: int, mask: int) -> int:
    result = y
    for _ in range(32 // shift + 1):
        result = y ^ ((result << shift) & mask)
    return result


def _untemper(y: int) -> int:
    y = _undo_right(y, 18)
    y = _undo_left(y, 15, 0xEFC60000)
    y = _undo_left(y, 7, 0x9D2C5680)
    y = _undo_right(y, 11)
    return y


def clone_from_outputs(words: list[int]) -> random.Random:
    """Reconstruct a Mersenne Twister from 624 observed 32-bit outputs."""
    if len(words) < _N:
        raise ValueError(f"need {_N} consecutive 32-bit outputs, got {len(words)}")
    state = tuple(_untemper(w) for w in words[:_N])
    clone = random.Random()
    clone.setstate((3, state + (_N,), None))
    return clone


if __name__ == "__main__":
    print("secure token:", secure_token(16))
