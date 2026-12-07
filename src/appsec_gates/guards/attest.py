#!/usr/bin/env python3
"""attest - verify the server's TLS certificate (don't disable the check).

TLS protects a connection only if the client verifies the server's certificate
against a trust anchor. Pass ``verify=False`` (a depressingly common "fix" for a
cert error) and the client accepts *any* certificate - including an attacker's -
so a machine-in-the-middle reads and rewrites the "encrypted" traffic. The fix
is to leave verification on, and pin the CA when talking to a private service.

  * get_verified(url, verify=True)  - verifies the chain (optionally against a
        pinned CA bundle path). Use this.
  * get_unverified(url)             - verify=False; included ONLY to demonstrate
        that an untrusted certificate is accepted in the tests.
"""
from __future__ import annotations

import requests


def get_verified(url: str, verify=True, timeout: float = 5.0) -> requests.Response:
    """GET with certificate verification on (verify=True or a CA bundle path)."""
    return requests.get(url, verify=verify, timeout=timeout)


def get_unverified(url: str, timeout: float = 5.0) -> requests.Response:
    """DO NOT USE. Disables certificate verification (accepts any cert)."""
    return requests.get(url, verify=False, timeout=timeout)


if __name__ == "__main__":
    import sys
    try:
        print(get_verified(sys.argv[1]).status_code)
    except requests.exceptions.SSLError:
        print("rejected: certificate verification failed")
        raise SystemExit(1)
