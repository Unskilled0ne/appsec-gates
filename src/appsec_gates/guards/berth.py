#!/usr/bin/env python3
"""berth - validate OAuth redirect_uri by exact match, not prefix/substring.

In an OAuth / OpenID authorization flow the server sends the authorization code
(or token) to redirect_uri. If it validates that URI with a "startswith" or
"contains" check, an attacker registers a lookalike -
https://app.example.com.evil.com/cb or https://app.example.com@evil.com/cb or an
extra path/query - and the code is delivered to them: full account takeover. The
only safe rule is an exact match against the pre-registered URIs.

  * is_allowed_safe(redirect_uri, registered)    - exact-match validation. Use this.
  * is_allowed_unsafe(redirect_uri, registered)  - prefix/substring check;
        included ONLY to demonstrate the takeover in the tests.
"""
from __future__ import annotations


def is_allowed_unsafe(redirect_uri: str, registered) -> bool:
    """DO NOT USE. Accepts anything that starts with a registered URI."""
    return any(redirect_uri.startswith(r) for r in registered)


def is_allowed_safe(redirect_uri: str, registered) -> bool:
    """Accept only a redirect_uri byte-for-byte equal to a registered one."""
    return redirect_uri in set(registered)


if __name__ == "__main__":
    registered = ["https://app.example.com/callback"]
    print(is_allowed_safe("https://app.example.com.evil.com/callback", registered))
