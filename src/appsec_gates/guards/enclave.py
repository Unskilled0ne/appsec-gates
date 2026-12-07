#!/usr/bin/env python3
"""enclave - scope session cookies to one host, not a whole domain tree.

Setting ``Domain=example.com`` on a session cookie makes the browser send it to
*every* subdomain: app.example.com, static.example.com, and any
attacker-controlled or taken-over host under the domain (blog.example.com on a
shared platform, a stale CNAME). A host-only cookie (no Domain attribute) is sent
only to the exact host that set it. The fix is to omit Domain unless you truly
need cross-subdomain sharing.

  * make_cookie_safe(host)              - a host-only cookie bound to `host`.
  * make_cookie_unsafe(registrable)     - a Domain-scoped cookie; included ONLY
        to demonstrate the over-sharing in the tests.
  * would_send(cookie, request_host)     - RFC 6265 send decision for a request.
"""
from __future__ import annotations


def make_cookie_unsafe(registrable_domain: str) -> dict:
    """DO NOT USE. Domain-scoped: sent to every subdomain of registrable_domain."""
    return {"host": None, "domain": registrable_domain.lower().lstrip(".")}


def make_cookie_safe(host: str) -> dict:
    """A host-only cookie: no Domain attribute, bound to the exact host."""
    return {"host": host.lower(), "domain": None}


def _domain_match(request_host: str, cookie_domain: str) -> bool:
    """RFC 6265 domain-match: equal, or request_host is a subdomain of cookie_domain."""
    request_host = request_host.lower()
    cookie_domain = cookie_domain.lower()
    if request_host == cookie_domain:
        return True
    return request_host.endswith("." + cookie_domain)


def would_send(cookie: dict, request_host: str) -> bool:
    """Whether a conforming browser sends `cookie` to a request for request_host."""
    request_host = request_host.lower()
    if cookie.get("domain"):
        return _domain_match(request_host, cookie["domain"])
    # host-only: exact host equality only
    return request_host == cookie.get("host")


if __name__ == "__main__":
    c = make_cookie_safe("app.example.com")
    print("to app:", would_send(c, "app.example.com"))
    print("to evil subdomain:", would_send(c, "evil.example.com"))
