#!/usr/bin/env python3
"""Two-way proof for moat: public destinations are allowed, and every inward /
dangerous target is blocked."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("moat", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "moat.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


# Each blocked case: a URL an SSRF payload would use to reach inward.
BLOCK = [
    ("AWS/GCP metadata endpoint", "http://169.254.169.254/latest/meta-data/"),
    ("loopback by IP", "http://127.0.0.1:8080/admin"),
    ("loopback by name", "http://localhost/healthz"),
    ("IPv6 loopback", "http://[::1]/"),
    ("private 10/8", "http://10.0.0.5/"),
    ("private 172.16/12", "http://172.16.10.10/"),
    ("private 192.168/16", "http://192.168.1.1/"),
    ("link-local 169.254/16", "http://169.254.1.1/"),
    ("non-http scheme file://", "file:///etc/passwd"),
    ("non-http scheme gopher://", "gopher://127.0.0.1:6379/_INFO"),
    ("0.0.0.0 unspecified", "http://0.0.0.0/"),
]

# Allowed: genuinely public destinations (IP literals, so no DNS dependency).
ALLOW = [
    ("public IPv4 literal", "https://93.184.216.34/"),
    ("public DNS resolver IP", "https://8.8.8.8/"),
    ("public IPv6 literal", "https://[2606:4700:4700::1111]/"),
]


def main():
    for name, url in BLOCK:
        ok, reason = m.is_allowed(url)
        check(f"blocks {name}", not ok, f"(allowed: {reason})")
    for name, url in ALLOW:
        ok, reason = m.is_allowed(url)
        check(f"allows {name}", ok, f"(blocked: {reason})")

    print()
    print("=" * 46)
    print(f" moat SSRF guard: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
