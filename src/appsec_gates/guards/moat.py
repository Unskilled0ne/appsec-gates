#!/usr/bin/env python3
"""moat - an SSRF guard for outbound URL fetches.

Server-Side Request Forgery happens when a service can be tricked into fetching
an attacker-chosen URL that points *inward* - the cloud metadata endpoint, a
loopback admin port, a neighbour on the private network. moat decides whether a
URL is safe to fetch before any request is made:

  * only http / https schemes are allowed (no file://, gopher://, ...)
  * the host is resolved, and EVERY resolved address must be globally routable
    - if any resolves to loopback / private / link-local / reserved space the
      URL is refused (this also blocks the 169.254.169.254 metadata address and
      DNS-rebinding that mixes a public and a private answer)

`is_allowed(url)` returns (ok, reason). A real fetcher must also re-check every
redirect hop with this same guard (see README).
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}


def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None)
    return sorted({info[4][0] for info in infos})


def _is_global(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    # is_global is True only for genuinely public space; everything else
    # (loopback, private, link-local, reserved, multicast, unspecified) is out.
    return ip.is_global and not ip.is_multicast


def is_allowed(url: str) -> tuple[bool, str]:
    """Return (ok, reason). ok is True only if the URL is safe to fetch."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        return False, f"scheme {parts.scheme!r} is not allowed"
    host = parts.hostname
    if not host:
        return False, "no host in URL"

    # A bare IP literal is classified directly.
    try:
        ipaddress.ip_address(host)
        addrs = [host]
    except ValueError:
        try:
            addrs = _resolve(host)
        except socket.gaierror as exc:
            return False, f"host does not resolve: {exc}"
        if not addrs:
            return False, "host resolved to no addresses"

    for addr in addrs:
        if not _is_global(addr):
            return False, f"host resolves to non-public address {addr}"
    return True, f"host resolves only to public address(es): {', '.join(addrs)}"


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("usage: moat.py URL", file=sys.stderr)
        raise SystemExit(2)
    ok, reason = is_allowed(sys.argv[1])
    print(("ALLOW: " if ok else "BLOCK: ") + reason)
    raise SystemExit(0 if ok else 1)
