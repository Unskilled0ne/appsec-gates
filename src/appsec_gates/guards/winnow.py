#!/usr/bin/env python3
"""winnow - reject known-breached passwords, not just "complex" ones.

Complexity rules (upper + lower + digit + symbol, >= 8) happily accept
``Password1!`` - which sits in every credential-stuffing list. A password's real
risk is whether it has already leaked. This checks a candidate against a corpus
of breached password hashes using the Have I Been Pwned *k-anonymity* model: look
up by the first 5 hex chars of its SHA-1, then match the suffix locally, so the
full password (or hash) is never needed in the clear.

  * is_breached(password, corpus)   - True if the password's SHA-1 is in the
        breach corpus (matched by prefix + suffix).
  * accept_safe(password, corpus)    - enforce the policy AND reject breached
        passwords. Use this.
  * accept_unsafe(password)          - complexity policy only; included to show
        it waves a breached password through.
"""
from __future__ import annotations

import hashlib


def _sha1_upper(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest().upper()


def meets_policy(password: str) -> bool:
    """A conventional complexity policy (necessary, not sufficient)."""
    return (len(password) >= 8
            and any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
            and any(not c.isalnum() for c in password))


def build_corpus(breached_passwords) -> dict[str, set[str]]:
    """Build a prefix -> {suffixes} index (the HIBP range model) from known-bad pws."""
    corpus: dict[str, set[str]] = {}
    for pw in breached_passwords:
        h = _sha1_upper(pw)
        corpus.setdefault(h[:5], set()).add(h[5:])
    return corpus


def is_breached(password: str, corpus: dict[str, set[str]]) -> bool:
    """Look the SHA-1 up by 5-char prefix, then match the suffix locally."""
    h = _sha1_upper(password)
    return h[5:] in corpus.get(h[:5], set())


def accept_unsafe(password: str) -> bool:
    """DO NOT USE alone. Complexity policy only - accepts breached passwords."""
    return meets_policy(password)


def accept_safe(password: str, corpus: dict[str, set[str]]) -> bool:
    """Accept only a policy-compliant password that is NOT in the breach corpus."""
    return meets_policy(password) and not is_breached(password, corpus)


if __name__ == "__main__":
    import sys
    corpus = build_corpus(["password", "Password1!", "123456", "qwerty"])
    pw = sys.argv[1] if len(sys.argv) > 1 else "Password1!"
    print("accepted:", accept_safe(pw, corpus))
