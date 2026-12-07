#!/usr/bin/env python3
"""launder - sanitize user-supplied rich HTML with an allowlist (nh3 / ammonia).

Comments, bios and messages that permit *some* formatting (bold, links) can't be
simply escaped - escaping would show the tags as text. Rendering them raw,
though, stores an XSS: <script>, inline event handlers (onerror=) and
javascript: URLs all execute in the next reader's browser. The fix is an
allowlist sanitizer that keeps safe tags/attributes and drops everything else.
This uses nh3 (Python bindings for Rust's ammonia), a real HTML-sanitizing
engine, not a regex.

  * render_safe(html)    - sanitized HTML safe to embed. Use this.
  * render_unsafe(html)  - the raw string; included ONLY to demonstrate the
        stored XSS in the tests.
"""
from __future__ import annotations

import nh3

ALLOWED_TAGS = {"p", "b", "i", "em", "strong", "a", "ul", "ol", "li", "br", "code"}
ALLOWED_ATTRS = {"a": {"href", "title"}}


def render_unsafe(html: str) -> str:
    """DO NOT USE. Returns user HTML verbatim - stored XSS."""
    return html


def render_safe(html: str) -> str:
    """Return HTML with only allowlisted tags/attributes; scripts and handlers removed."""
    return nh3.clean(
        html,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRS,
        url_schemes={"http", "https", "mailto"},
    )


if __name__ == "__main__":
    print(render_safe('<b>hi</b><img src=x onerror=alert(1)><script>evil()</script>'))
