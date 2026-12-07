#!/usr/bin/env python3
"""postmark - build email headers without CRLF (header) injection.

Email-header injection: a message is assembled by concatenating user input into
the header block. A recipient or subject field containing ``\\r\\n`` lets the
attacker start a new header - ``Bcc: evil@...`` to exfiltrate the mail, or a
blank line to inject a whole new body. The fix is to set headers through an API
that treats a value as one header and refuses embedded newlines.

  * build_safe(to, subject, body)   - uses email.message.EmailMessage, which
        raises on a header value containing CR/LF. Use this.
  * build_unsafe(to, subject, body)  - concatenates a raw header block; included
        ONLY to demonstrate the injection in the tests.
"""
from __future__ import annotations

from email.message import EmailMessage


def build_unsafe(to: str, subject: str, body: str) -> str:
    """DO NOT USE. Concatenates user input into a raw header block."""
    return f"To: {to}\r\nSubject: {subject}\r\n\r\n{body}"


def build_safe(to: str, subject: str, body: str) -> str:
    """Build the message via the API; a CR/LF in any header raises ValueError."""
    msg = EmailMessage()
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    return msg.as_string()


if __name__ == "__main__":
    import sys
    to = sys.argv[1] if len(sys.argv) > 1 else "user@example.com"
    try:
        print(build_safe(to, "Hello", "body"))
    except ValueError as exc:
        print(f"rejected: {exc}")
        raise SystemExit(1)
