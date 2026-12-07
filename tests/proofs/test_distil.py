#!/usr/bin/env python3
"""Two-way proof for distil: wildcard / filter-breakout payloads match entries
through a raw LDAP filter and are neutralized by RFC-4515 escaping; a legitimate
lookup still works."""
import importlib.util
import os
import sys

from ldap3 import Connection, MOCK_SYNC, Server

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("distil", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "distil.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

BASE = "ou=users,dc=example,dc=com"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def connect():
    conn = Connection(Server("mock"), client_strategy=MOCK_SYNC)
    conn.strategy.add_entry(f"cn=alice,{BASE}", {"userPassword": "alice-pw", "cn": "alice"})
    conn.strategy.add_entry(f"cn=admin,{BASE}", {"userPassword": "s3cret", "cn": "admin"})
    conn.bind()
    return conn


def main():
    # 1) The attack is real: a wildcard matches every entry via a raw filter.
    conn = connect()
    check("the attack is real: wildcard '*' matches all entries via a raw filter",
          len(d.search_unsafe(conn, BASE, "*")) == 2)

    # 2) Escaping neutralizes the wildcard.
    check("safe search returns nothing for a wildcard payload",
          d.search_safe(conn, BASE, "*") == [])

    # 3) A filter-breakout payload is also neutralized.
    check("safe search returns nothing for a filter-breakout payload",
          d.search_safe(conn, BASE, "*)(objectClass=*") == [])

    # 4) A legitimate lookup returns exactly the right entry on both paths.
    safe_hit = d.search_safe(conn, BASE, "alice")
    check("safe search matches the correct single entry",
          len(safe_hit) == 1 and safe_hit[0] == f"cn=alice,{BASE}")
    check("unsafe search matches the same entry for a valid value",
          len(d.search_unsafe(conn, BASE, "alice")) == 1)

    # 5) A non-existent name returns nothing.
    check("safe search returns nothing for an unknown name", d.search_safe(conn, BASE, "nobody") == [])

    print()
    print("=" * 46)
    print(f" distil ldap injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
