#!/usr/bin/env python3
"""Two-way proof for tether: off-site / dangerous redirect targets fall back to
the default, and legitimate on-site targets are preserved."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("tether", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "tether.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

ALLOWED = {"app.corp", "admin.corp"}
DEFAULT = "/"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


# Each of these must NOT be used as-is; safe_redirect must return the default.
BLOCK = {
    "absolute off-site URL": "https://evil.example/",
    "scheme-relative //host": "//evil.example",
    "backslash /\\host": "/\\evil.example",
    "backslash \\/host": "\\/evil.example",
    "javascript: scheme": "javascript:alert(document.cookie)",
    "data: scheme": "data:text/html,<script>1</script>",
    "look-alike suffix host": "https://app.corp.evil.example/",
    "userinfo @ trick": "http://app.corp@evil.example/",
    "non-allowlisted host": "https://other.corp/home",
    "empty target": "",
}

# Each of these must be returned unchanged.
ALLOW = {
    "root": "/",
    "relative path": "/dashboard",
    "relative path with query": "/account/settings?tab=security",
    "allowlisted host": "https://app.corp/home",
    "second allowlisted host": "https://admin.corp/panel",
}


def main():
    for name, target in BLOCK.items():
        got = t.safe_redirect(target, ALLOWED, DEFAULT)
        check(f"blocks {name}", got == DEFAULT, f"(returned {got!r})")
    for name, target in ALLOW.items():
        got = t.safe_redirect(target, ALLOWED, DEFAULT)
        check(f"allows {name}", got == target, f"(returned {got!r})")

    print()
    print("=" * 46)
    print(f" tether open redirect: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
