#!/usr/bin/env python3
"""escapement - render user content into HTML without cross-site scripting.

Reflected/stored XSS happens when user input is written into a page without
context-correct encoding, so `<script>` or `" onmouseover=...` becomes live
markup. Jinja2's autoescaping encodes `< > & " '` for the HTML context, turning
a payload into inert text.

  * render_safe(template, **ctx)   - autoescaping ON. Use this.
  * render_unsafe(template, **ctx) - autoescaping OFF; included ONLY to show the
        XSS in the tests. Never render untrusted input this way (and never slap
        `| safe` on untrusted values - it re-opens the hole).
"""
from __future__ import annotations

from jinja2 import Environment, select_autoescape

_SAFE = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_UNSAFE = Environment(autoescape=False)


def render_safe(template: str, **context) -> str:
    return _SAFE.from_string(template).render(**context)


def render_unsafe(template: str, **context) -> str:
    """DO NOT USE on untrusted input. Autoescaping is off."""
    return _UNSAFE.from_string(template).render(**context)


if __name__ == "__main__":
    import sys
    comment = sys.argv[1] if len(sys.argv) > 1 else "<b>hi</b>"
    print(render_safe("<div>{{ comment }}</div>", comment=comment))
