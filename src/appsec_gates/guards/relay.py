#!/usr/bin/env python3
"""relay - trust X-Forwarded-For only from known proxies, never the client.

Code that reads the client IP from the X-Forwarded-For header is trusting the
client: anyone can send ``X-Forwarded-For: 10.0.0.5`` and impersonate an
allowlisted admin IP, or rotate the header to defeat per-IP rate limiting. XFF is
only meaningful when your own reverse proxy added it; the trustworthy source of
the peer address is the TCP connection. The fix: take the real client IP from the
right-most XFF entry that was added by a *trusted* proxy, falling back to the
direct peer.

  * client_ip_safe(xff, peer, trusted_proxies)   - the real client IP. Use this.
  * client_ip_unsafe(xff, peer)                   - the left-most XFF entry,
        attacker-controlled; included ONLY to demonstrate the spoof in tests.
"""
from __future__ import annotations

import ipaddress


def _parse(xff: str):
    return [p.strip() for p in xff.split(",") if p.strip()] if xff else []


def client_ip_unsafe(xff: str, peer: str) -> str:
    """DO NOT USE. Returns the first XFF entry - whatever the client sent."""
    hops = _parse(xff)
    return hops[0] if hops else peer


def client_ip_safe(xff: str, peer: str, trusted_proxies) -> str:
    """Walk XFF right-to-left, skipping trusted proxies; return the first
    address that was not added by one (or the peer if the peer is untrusted)."""
    trusted = {ipaddress.ip_address(p) for p in trusted_proxies}

    def is_trusted(addr: str) -> bool:
        try:
            return ipaddress.ip_address(addr) in trusted
        except ValueError:
            return False

    # If the direct peer isn't a trusted proxy, XFF is unverifiable: use the peer.
    if not is_trusted(peer):
        return peer

    for hop in reversed(_parse(xff)):
        if not is_trusted(hop):
            return hop
    return peer


if __name__ == "__main__":
    print("unsafe:", client_ip_unsafe("10.0.0.5", "203.0.113.9"))
    print("safe:", client_ip_safe("10.0.0.5", "203.0.113.9", {"10.1.1.1"}))
