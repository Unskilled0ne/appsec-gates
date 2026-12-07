#!/usr/bin/env python3
"""cadence - make a TOTP (authenticator) code single-use, so it can't be replayed.

A TOTP code is valid for its whole time-step (typically 30s, often a window
either side). If the server only checks that a code is *currently valid*, the
same code works more than once in that window: an attacker who phishes or sniffs
a code can replay it. The fix is to record each accepted code's time-step and
reject a second use.

  * ReplayGuardedTOTP(secret).verify(code, at) - accepts a valid code once per
        time-step, then rejects replays. Use this.
  * verify_replayable(secret, code, at)        - a bare validity check that
        accepts replays; included ONLY to demonstrate the replay in the tests.
"""
from __future__ import annotations

import pyotp

_STEP = 30


def verify_replayable(secret: str, code: str, at: int, valid_window: int = 1) -> bool:
    """DO NOT USE alone. Checks validity only, so the same code works repeatedly."""
    return pyotp.TOTP(secret).verify(code, for_time=at, valid_window=valid_window)


class ReplayGuardedTOTP:
    """Verify TOTP codes, consuming each accepted (code, time-step) once."""

    def __init__(self, secret: str, valid_window: int = 1) -> None:
        self._secret = secret
        self._valid_window = valid_window
        self._used: set[tuple[str, int]] = set()

    def verify(self, code: str, at: int) -> bool:
        if not pyotp.TOTP(self._secret).verify(code, for_time=at, valid_window=self._valid_window):
            return False
        key = (code, at // _STEP)
        if key in self._used:
            return False  # replay of an already-accepted code
        self._used.add(key)
        return True


if __name__ == "__main__":
    import time
    secret = pyotp.random_base32()
    now = int(time.time())
    code = pyotp.TOTP(secret).at(now)
    guard = ReplayGuardedTOTP(secret)
    print("first:", guard.verify(code, now), "replay:", guard.verify(code, now))
