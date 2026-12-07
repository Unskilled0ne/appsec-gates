#!/usr/bin/env python3
"""Two-way proof for axis: an XPath-injection payload bypasses a string-built
login and is neutralized by variable binding; legitimate logins still work."""
import importlib.util
import os
import sys

from lxml import etree

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("axis", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "axis.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

XML = b"""<users>
  <user><name>alice</name><pw>alice-pw</pw><role>user</role></user>
  <user><name>admin</name><pw>s3cret</pw><role>admin</role></user>
</users>"""

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def doc():
    return etree.fromstring(XML)


INJ_NAME = "x' or '1'='1"
INJ_PW = "y' or '1'='1"


def main():
    # 1) The attack is real: the injection matches every user (auth bypass).
    hits = a.login_unsafe(doc(), INJ_NAME, INJ_PW)
    check("the attack is real: injection matches all users via string-built XPath", len(hits) == 2)

    # 2) Variable binding neutralizes the same payload.
    check("safe login returns no match for the injection payload",
          a.login_safe(doc(), INJ_NAME, INJ_PW) == [])

    # 3) A legitimate login returns exactly the right user on both paths.
    safe_hit = a.login_safe(doc(), "admin", "s3cret")
    check("safe login matches the correct single user", len(safe_hit) == 1 and safe_hit[0].findtext("role") == "admin")
    unsafe_hit = a.login_unsafe(doc(), "admin", "s3cret")
    check("unsafe login matches the same user for valid creds", len(unsafe_hit) == 1)

    # 4) A wrong password returns no match.
    check("safe login rejects a wrong password", a.login_safe(doc(), "admin", "nope") == [])

    # 5) A name containing a quote is handled as data, not syntax.
    d = etree.fromstring(b"<users><user><name>o'brien</name><pw>x</pw><role>user</role></user></users>")
    check("safe login matches a literal name containing a quote",
          len(a.login_safe(d, "o'brien", "x")) == 1)

    print()
    print("=" * 46)
    print(f" axis xpath injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
