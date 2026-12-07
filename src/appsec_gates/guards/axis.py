#!/usr/bin/env python3
"""axis - query XML with XPath without injection, by binding variables.

XPath injection is SQL injection's XML cousin: build an XPath expression by
interpolating user input and the input becomes query syntax. A login filter
``//user[name='NAME' and pw='PW']`` with ``NAME = x' or '1'='1`` matches every
user - authentication bypassed. Passing the input as a bound *variable*
(``name=$n``) keeps it a value the engine compares literally.

  * login_safe(doc, name, pw)   - parameterized XPath with $-variables. Use this.
  * login_unsafe(doc, name, pw)  - string-built XPath; included ONLY to
        demonstrate the injection in the tests.
"""
from __future__ import annotations

from lxml import etree


def login_safe(doc, name: str, pw: str):
    """Match a user with bound XPath variables (injection-proof)."""
    return doc.xpath("//user[name=$n and pw=$p]", n=name, p=pw)


def login_unsafe(doc, name: str, pw: str):
    """DO NOT USE. Interpolates user input straight into the XPath expression."""
    return doc.xpath(f"//user[name='{name}' and pw='{pw}']")


if __name__ == "__main__":
    import sys
    sample = b"<users><user><name>alice</name><pw>pw</pw></user></users>"
    doc = etree.fromstring(sample)
    hits = login_safe(doc, sys.argv[1] if len(sys.argv) > 1 else "alice",
                      sys.argv[2] if len(sys.argv) > 2 else "pw")
    print("matched:", len(hits))
