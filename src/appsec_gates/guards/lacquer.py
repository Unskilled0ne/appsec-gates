#!/usr/bin/env python3
"""lacquer - turn on template autoescaping (Jinja2), the default XSS defense.

Rendering data into HTML with autoescaping OFF reflects ``<script>`` straight
into the page: a stored or reflected XSS in one line of template code. Jinja2
does not autoescape by default when you construct an Environment yourself (unlike
Flask's preconfigured one), so this is a common real-world gap. The fix is to
enable autoescaping - ideally select_autoescape so .html/.xml are escaped - and to
mark genuinely-trusted HTML explicitly rather than turning escaping off.

  * render_safe(template, **ctx)     - render with autoescaping on. Use this.
  * render_unsafe(template, **ctx)   - render with autoescaping off; included
        ONLY to demonstrate the XSS in the tests.
"""
from __future__ import annotations

import jinja2

_SAFE_ENV = jinja2.Environment(autoescape=True)
_UNSAFE_ENV = jinja2.Environment(autoescape=False)


def render_unsafe(template: str, **context) -> str:
    """DO NOT USE. Autoescaping off - data is reflected as raw HTML."""
    return _UNSAFE_ENV.from_string(template).render(**context)


def render_safe(template: str, **context) -> str:
    """Render with autoescaping on, so data is HTML-escaped."""
    return _SAFE_ENV.from_string(template).render(**context)


if __name__ == "__main__":
    print(render_safe("<p>{{ name }}</p>", name="<script>alert(1)</script>"))
