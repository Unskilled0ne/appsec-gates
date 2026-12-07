#!/usr/bin/env python3
"""tether - keep post-login / "next" redirects on your own site.

Open redirect: a handler reads a user-supplied ``?next=`` (or ``returnTo``) and
redirects to it without checking, so an attacker can send a victim to
``?next=https://evil.example`` from a link that looks like your domain.

``safe_redirect`` returns the target only if it is a safe local path or an
absolute URL on an allowlisted host; otherwise it returns a default. It is built
to resist the usual bypasses: scheme-relative ``//host``, backslash tricks,
``javascript:``/``data:`` schemes, userinfo (``user@host``) and look-alike
suffix hosts.
"""
from __future__ import annotations

from urllib.parse import urlsplit

DEFAULT = "/"


def safe_redirect(target: str, allowed_hosts: set[str] | None = None,
                  default: str = DEFAULT) -> str:
    allowed_hosts = allowed_hosts or set()
    if not target:
        return default

    # Browsers treat backslashes like forward slashes in some parsers; fold them
    # before analysis so "/\evil" and "\\/evil" cannot smuggle a host.
    probe = target.replace("\\", "/")

    # Reject any control/whitespace characters that can be used to split schemes.
    if any(ord(ch) < 0x20 or ch == "\x7f" for ch in probe):
        return default

    parts = urlsplit(probe)

    # Case 1: a relative path. No scheme, no host, must begin with a single '/'.
    if not parts.scheme and not parts.netloc:
        if probe.startswith("/") and not probe.startswith("//"):
            return target
        return default

    # Case 2: an absolute URL. Scheme must be http(s); host must be an exact
    # allowlist match. urlsplit().hostname already excludes any userinfo, so
    # "http://app.corp@evil.example" has hostname "evil.example" and is refused.
    if parts.scheme in ("http", "https") and parts.hostname in allowed_hosts:
        return target

    return default


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("usage: tether.py TARGET [allowed_host ...]", file=sys.stderr)
        raise SystemExit(2)
    hosts = set(sys.argv[2:])
    result = safe_redirect(sys.argv[1], hosts)
    safe = result == sys.argv[1]
    print(f"{'ALLOW' if safe else 'BLOCK'}: {result}")
    raise SystemExit(0 if safe else 1)
