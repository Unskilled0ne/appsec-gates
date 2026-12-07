#!/usr/bin/env python3
"""ephemera - mark sensitive responses no-store so caches don't keep them.

A response containing personal or authenticated data that goes out without
cache-control directives can be stored by the browser's disk cache and by shared
caches (a corporate proxy, a CDN). The next person on that cache - or anyone who
reads the disk later - gets the secret (CWE-525). The fix: send
``Cache-Control: no-store`` (and ``Pragma: no-cache`` for old HTTP/1.0 proxies)
on anything sensitive, while still allowing public assets to be cached.

  * headers_safe(sensitive)    - response headers; no-store when sensitive. Use this.
  * headers_unsafe(sensitive)  - omits cache directives; included ONLY to
        demonstrate the caching in the tests.
  * SharedCache                - a minimal RFC-flavoured cache used to prove that
        the unsafe response is retained and the safe one is not.
"""
from __future__ import annotations


def headers_unsafe(sensitive: bool) -> dict:
    """DO NOT USE. Never sets cache directives, so sensitive bodies are cacheable."""
    return {"Content-Type": "text/html"}


def headers_safe(sensitive: bool) -> dict:
    """Set no-store for sensitive responses; allow caching of public ones."""
    headers = {"Content-Type": "text/html"}
    if sensitive:
        headers["Cache-Control"] = "no-store"
        headers["Pragma"] = "no-cache"
    else:
        headers["Cache-Control"] = "public, max-age=3600"
    return headers


class SharedCache:
    """A minimal shared/browser cache: stores a GET 200 unless told not to."""

    def __init__(self) -> None:
        self._store: dict[str, bytes] = {}

    @staticmethod
    def _is_cacheable(method: str, status: int, headers: dict) -> bool:
        if method.upper() != "GET" or status != 200:
            return False
        cc = headers.get("Cache-Control", "").lower()
        return not ("no-store" in cc or "private" in cc)

    def handle(self, url: str, method: str, status: int, headers: dict, body: bytes) -> None:
        if self._is_cacheable(method, status, headers):
            self._store[url] = body

    def cached_body(self, url: str):
        return self._store.get(url)


if __name__ == "__main__":
    c = SharedCache()
    c.handle("/me", "GET", 200, headers_safe(sensitive=True), b"SSN=123")
    print("cached:", c.cached_body("/me"))
