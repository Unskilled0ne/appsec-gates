#!/usr/bin/env python3
"""anchor - build absolute links from a trusted host, not the request's Host header.

Host-header injection / password-reset poisoning: an app builds an absolute URL
(a reset or verification link, an email) by trusting the incoming ``Host`` (or
``X-Forwarded-Host``) header. An attacker sends the request with
``Host: evil.example``; the victim's reset email now links to the attacker's
site, leaking the token when clicked.

  * build_link_safe(host_header, path, token, allowed, canonical)
        uses the request host only if it is on the allowlist, otherwise the
        configured canonical host. Use this.
  * build_link_unsafe(host_header, path, token)
        trusts the Host header; included ONLY to demonstrate the poisoning.
"""
from __future__ import annotations


def build_link_unsafe(host_header: str, path: str, token: str) -> str:
    """DO NOT USE. Builds the URL from whatever Host the request carried."""
    return f"https://{host_header}{path}?token={token}"


def build_link_safe(host_header: str | None, path: str, token: str,
                    allowed: set[str], canonical: str) -> str:
    """Build the URL from an allowlisted request host, else the canonical host."""
    host = host_header if host_header in allowed else canonical
    return f"https://{host}{path}?token={token}"


if __name__ == "__main__":
    import sys
    hdr = sys.argv[1] if len(sys.argv) > 1 else "evil.example"
    print(build_link_safe(hdr, "/reset", "abc123", {"app.corp"}, "app.corp"))
