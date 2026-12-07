#!/usr/bin/env python3
"""Two-way proof for ephemera: a sensitive response with no cache directives is
retained by a shared cache, while the no-store version is not; public assets
remain cacheable."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ephemera", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "ephemera.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

SECRET = b"<html>account balance: 4815162342, SSN 123-45-6789</html>"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: without directives, the shared cache keeps the secret.
    cache = m.SharedCache()
    cache.handle("/account", "GET", 200, m.headers_unsafe(sensitive=True), SECRET)
    check("the attack is real: shared cache retains the sensitive body (no directives)",
          cache.cached_body("/account") == SECRET)

    # 2) With no-store, the shared cache does not keep it.
    cache2 = m.SharedCache()
    cache2.handle("/account", "GET", 200, m.headers_safe(sensitive=True), SECRET)
    check("safe response is not stored by the shared cache", cache2.cached_body("/account") is None)

    # 3) The safe sensitive headers actually carry the directives.
    h = m.headers_safe(sensitive=True)
    check("safe sensitive headers include Cache-Control: no-store", h.get("Cache-Control") == "no-store")
    check("safe sensitive headers include Pragma: no-cache", h.get("Pragma") == "no-cache")

    # 4) A public, non-sensitive asset is still cacheable under the safe policy.
    cache3 = m.SharedCache()
    cache3.handle("/logo.png", "GET", 200, m.headers_safe(sensitive=False), b"PNGDATA")
    check("safe policy still allows caching of a public asset", cache3.cached_body("/logo.png") == b"PNGDATA")

    # 5) Non-GET / non-200 sensitive responses aren't cached regardless (sanity).
    cache4 = m.SharedCache()
    cache4.handle("/account", "POST", 200, m.headers_unsafe(sensitive=True), SECRET)
    check("a POST response is not cached", cache4.cached_body("/account") is None)

    print()
    print("=" * 46)
    print(f" ephemera cache-control: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
