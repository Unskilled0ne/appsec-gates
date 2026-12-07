#!/usr/bin/env python3
"""Two-way proof for escapement: an XSS payload is live when rendered without
autoescaping and inert when rendered with it; benign markup reads correctly."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("escapement", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "escapement.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

SCRIPT = "<script>alert(document.cookie)</script>"
ATTR = '" onmouseover="alert(1)'

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    body = "<div>{{ comment }}</div>"
    attr = '<input value="{{ v }}">'

    # 1) The attack is real: without autoescaping the script tag is live.
    u = e.render_unsafe(body, comment=SCRIPT)
    check("the attack is real: unescaped output contains a live <script>", "<script>" in u)

    ua = e.render_unsafe(attr, v=ATTR)
    check("the attack is real: unescaped attribute breaks out (onmouseover)",
          'onmouseover="alert(1)"' in ua)

    # 2) Autoescaping neutralises both.
    s = e.render_safe(body, comment=SCRIPT)
    check("safe output has no live <script>", "<script>" not in s)
    check("safe output shows the payload as escaped text (&lt;script&gt;)", "&lt;script&gt;" in s)

    sa = e.render_safe(attr, v=ATTR)
    check("safe output escapes the attribute-breaking quote", '" onmouseover="alert(1)"' not in sa)
    check("safe output encodes the quote as an entity", ("&#34;" in sa or "&quot;" in sa))

    # 3) The |safe filter re-opens the hole even under autoescaping (a footgun).
    bypass = e.render_safe("<div>{{ c | safe }}</div>", c=SCRIPT)
    check("documented footgun: | safe on untrusted input re-enables XSS", "<script>" in bypass)

    # 4) Benign content renders readably through the safe path.
    benign = e.render_safe("<p>Hello, {{ name }}!</p>", name="Alice")
    check("benign content renders correctly when safe", benign == "<p>Hello, Alice!</p>")

    print()
    print("=" * 46)
    print(f" escapement xss encoding: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
