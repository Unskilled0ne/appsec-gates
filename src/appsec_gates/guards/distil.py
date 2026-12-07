#!/usr/bin/env python3
"""distil - build LDAP search filters without injection, by escaping input.

LDAP injection: a login or lookup builds a search filter by interpolating user
input - ``(cn=NAME)``. Send ``NAME = *`` and the filter ``(cn=*)`` matches every
entry; send ``*)(objectClass=*`` and you rewrite the filter's structure. Either
way, authentication or an access check is bypassed. The fix is to escape the
filter metacharacters (RFC 4515) so input stays a literal value.

  * search_safe(conn, base, cn)   - escapes the value with escape_filter_chars.
        Use this.
  * search_unsafe(conn, base, cn)  - interpolates the value raw; included ONLY to
        demonstrate the injection in the tests.
"""
from __future__ import annotations

from ldap3.utils.conv import escape_filter_chars


def search_unsafe(conn, base: str, cn: str) -> list[str]:
    """DO NOT USE. Interpolates user input straight into the LDAP filter."""
    conn.search(base, f"(cn={cn})", attributes=["cn"])
    return [entry["dn"] for entry in conn.response or []]


def search_safe(conn, base: str, cn: str) -> list[str]:
    """Search with the value escaped per RFC 4515, so it stays a literal."""
    conn.search(base, f"(cn={escape_filter_chars(cn)})", attributes=["cn"])
    return [entry["dn"] for entry in conn.response or []]


if __name__ == "__main__":
    print("escaped:", escape_filter_chars("*)(objectClass=*"))
