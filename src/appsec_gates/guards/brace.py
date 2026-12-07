#!/usr/bin/env python3
"""brace - never let user input be the format string (CWE-134, Python edition).

``user_text.format(obj=obj)`` with a user-controlled format string is an
information-disclosure gadget: ``"{obj.secret}"`` reads attributes, and
``"{obj.__class__.__init__.__globals__[APP_SECRET]}"`` walks the object graph to
module globals - the classic trick for leaking a framework's SECRET_KEY. The fix
is to keep the format string developer-controlled and pass user input as a *value*
(``"Hello {0}".format(user_text)``); when a dynamic format really is needed, use
a formatter that forbids attribute/index access.

  * format_value_safe(template, user_value)   - user input is data, not format.
  * SafeFormatter / format_dynamic_safe(fmt)   - a formatter that rejects
        attribute/index field access.
  * format_unsafe(user_fmt, **ctx)             - user controls the format string;
        included ONLY to demonstrate the leak in the tests.
"""
from __future__ import annotations

import string

APP_SECRET = "APP_SECRET_s3cr3t_key"  # a module global, as a framework key would be


class Config:
    """A stand-in app object whose class lives in the same module as APP_SECRET,
    so the ``__class__.__init__.__globals__`` gadget reaches that secret - exactly
    how the real SECRET_KEY leak works in a framework's own module."""

    def __init__(self, secret: str) -> None:
        self.secret = secret


def format_unsafe(user_fmt: str, **ctx) -> str:
    """DO NOT USE. The user controls the format string - attribute/globals access."""
    return user_fmt.format(**ctx)


def format_value_safe(template: str, user_value) -> str:
    """Developer owns `template`; user input is only ever a positional value."""
    return template.format(user_value)


class SafeFormatter(string.Formatter):
    """A Formatter that refuses attribute (.) and index ([]) access in fields."""

    def get_field(self, field_name, args, kwargs):
        if "." in field_name or "[" in field_name:
            raise ValueError(f"attribute/index access not allowed: {field_name!r}")
        return super().get_field(field_name, args, kwargs)


def format_dynamic_safe(fmt: str, **ctx) -> str:
    """Format with a dynamic string but no attribute/index traversal."""
    return SafeFormatter().format(fmt, **ctx)


if __name__ == "__main__":
    class Cfg:
        secret = "hunter2"
    print("leak:", format_unsafe("{cfg.secret}", cfg=Cfg()))
    print("safe:", format_value_safe("Hello {0}", "{cfg.secret}"))
