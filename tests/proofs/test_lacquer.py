#!/usr/bin/env python3
"""Two-way proof for lacquer: a hostile value reflected through an unescaped
Jinja2 template yields live HTML, while autoescaping neutralizes it; legitimate
text and attribute contexts are handled correctly."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("lacquer", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "lacquer.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

PAYLOAD = '<script>alert(document.cookie)</script>'
TEMPLATE = "<p>Hello {{ name }}</p>"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: autoescape-off reflects a live <script> tag.
    off = m.render_unsafe(TEMPLATE, name=PAYLOAD)
    check("the attack is real: unescaped render contains a live <script> tag", "<script>" in off)

    # 2) Autoescaping neutralizes it.
    on = m.render_safe(TEMPLATE, name=PAYLOAD)
    check("safe render does not contain a live <script> tag", "<script>" not in on)
    check("safe render HTML-escapes the payload", "&lt;script&gt;" in on)

    # 3) The visible text is preserved (escaping, not stripping).
    check("safe render preserves the surrounding markup", on.startswith("<p>Hello ") and on.endswith("</p>"))

    # 4) An attribute-breaking quote is escaped in an attribute context.
    attr = m.render_safe('<a title="{{ t }}">x</a>', t='" onmouseover="alert(1)')
    check("safe render escapes a double-quote that would break out of an attribute",
          '"' not in attr.split('title=')[1].split('>')[0].replace('title=', '') or "&#34;" in attr)
    check("safe render does not leave a raw onmouseover attribute break",
          'onmouseover="alert(1)"' not in attr)

    # 5) A benign value renders unchanged in text.
    check("safe render leaves benign text intact", m.render_safe(TEMPLATE, name="Alice") == "<p>Hello Alice</p>")

    print()
    print("=" * 46)
    print(f" lacquer autoescaping: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
