#!/usr/bin/env python3
"""inert - keep user input as DATA, never compile it as a template (stop SSTI).

Server-Side Template Injection: user input is passed to the template engine as
the *template source* rather than as a *value*. `{{ 7*7 }}` renders `49`; from
there an attacker reaches object internals and, classically, remote code
execution. The fix is to render a trusted, fixed template and pass user input
only as context values - so `{{ 7*7 }}` stays the literal text it is.

  * render_with_data(trusted_template, **ctx) - user input flows in only as
        values. Use this.
  * render_sandboxed(user_template, **ctx)     - if you truly must compile
        user-provided templates, a SandboxedEnvironment blocks attribute/
        internal access (a mitigation, not a licence to eval untrusted input).
  * render_unsafe(user_template, **ctx)        - compiles the input as the
        template; included ONLY to demonstrate the SSTI in the tests.
"""
from __future__ import annotations

from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment

_ENV = Environment()
_SANDBOX = SandboxedEnvironment()


def render_with_data(trusted_template: str, **context) -> str:
    """Render a fixed, trusted template; user input appears only as values."""
    return _ENV.from_string(trusted_template).render(**context)


def render_sandboxed(user_template: str, **context) -> str:
    """Compile a user-provided template under the sandbox (raises on escapes)."""
    return _SANDBOX.from_string(user_template).render(**context)


def render_unsafe(user_template: str, **context) -> str:
    """DO NOT USE. Compiles untrusted input as the template itself (SSTI)."""
    return _ENV.from_string(user_template).render(**context)


if __name__ == "__main__":
    import sys
    value = sys.argv[1] if len(sys.argv) > 1 else "{{ 7*7 }}"
    print(render_with_data("You said: {{ msg }}", msg=value))
