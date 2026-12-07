#!/usr/bin/env python3
"""scribe - write untrusted values into logs without letting them forge entries.

Log injection / log forging: a value written into a log line unescaped can carry
a newline, so an attacker's input becomes *new log lines*. They forge entries
("user=admin action=grant"), inject misleading data a SIEM will parse, or push a
real event off-screen. Control characters can also corrupt a terminal reading
the log. The fix is to escape CR/LF and other control characters so a field
stays one field on one line.

  * sanitize(value)            - escape CR, LF, TAB and other control chars.
  * log_line_safe(**fields)     - build a `k=v` log line with every value
        sanitized. Use this.
  * log_line_unsafe(**fields)   - interpolates values raw; included ONLY to
        demonstrate the forging in the tests.
"""
from __future__ import annotations


def sanitize(value) -> str:
    """Return `value` as a single-line string with control characters escaped."""
    text = str(value)
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def log_line_unsafe(**fields) -> str:
    """DO NOT USE with untrusted values. Interpolates them raw."""
    return " ".join(f"{k}={v}" for k, v in fields.items())


def log_line_safe(**fields) -> str:
    """Build a single-line k=v record with every value sanitized."""
    return " ".join(f"{k}={sanitize(v)}" for k, v in fields.items())


if __name__ == "__main__":
    import sys
    user = sys.argv[1] if len(sys.argv) > 1 else "alice"
    print(log_line_safe(event="login", user=user))
