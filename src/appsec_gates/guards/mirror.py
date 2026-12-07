#!/usr/bin/env python3
"""mirror - give the same answer whether or not an account exists (stop enumeration).

Username / account enumeration: login and password-reset flows that say "no such
user" for one input and "wrong password" (or "we sent an email") for another let
an attacker learn which emails are registered - the first step of targeted
phishing and credential stuffing. The fix is a response that does not depend on
whether the account exists.

  * login_response_safe(user_exists, password_ok)   - one message for every
        failure. Use this.
  * reset_response_safe(user_exists)                 - one message either way.
  * *_unsafe(...)                                     - existence-revealing
        responses; included ONLY to demonstrate the enumeration in the tests.
"""
from __future__ import annotations

_LOGIN_FAIL = "Invalid email or password."
_RESET_SENT = "If an account exists for that email, a reset link has been sent."


def login_response_unsafe(user_exists: bool, password_ok: bool) -> str:
    """DO NOT USE. Distinguishes 'no such user' from 'wrong password'."""
    if not user_exists:
        return "No account found for that email."
    if not password_ok:
        return "Incorrect password."
    return "Welcome back!"


def login_response_safe(user_exists: bool, password_ok: bool) -> str:
    """Identical message for any failure; success only when both hold."""
    if user_exists and password_ok:
        return "Welcome back!"
    return _LOGIN_FAIL


def reset_response_unsafe(user_exists: bool) -> str:
    """DO NOT USE. Reveals whether the email is registered."""
    return "Reset link sent." if user_exists else "No account found for that email."


def reset_response_safe(user_exists: bool) -> str:
    """Same acknowledgement whether or not the account exists."""
    return _RESET_SENT


if __name__ == "__main__":
    print(login_response_safe(False, False))
    print(login_response_safe(True, False))
