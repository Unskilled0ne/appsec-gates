#!/usr/bin/env python3
"""Two-way proof for postmark: a CRLF payload injects an extra header in a raw
build, and is refused by the EmailMessage API; benign input builds cleanly."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("postmark", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "postmark.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

INJECT_TO = "victim@example.com\r\nBcc: evil@attacker.example"
INJECT_SUBJECT = "Hello\r\nBcc: evil@attacker.example"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a CRLF in the To field injects a Bcc header.
    raw = p.build_unsafe(INJECT_TO, "Hello", "body")
    check("the attack is real: raw build injects a Bcc header via the To field",
          "Bcc: evil@attacker.example" in raw)

    # 2) The API refuses the CRLF in the To field.
    try:
        p.build_safe(INJECT_TO, "Hello", "body")
        check("safe build refuses a CRLF in the To field", False, "(it built!)")
    except ValueError:
        check("safe build refuses a CRLF in the To field", True)

    # 3) The API refuses the CRLF in the Subject field too.
    try:
        p.build_safe("victim@example.com", INJECT_SUBJECT, "body")
        check("safe build refuses a CRLF in the Subject field", False, "(it built!)")
    except ValueError:
        check("safe build refuses a CRLF in the Subject field", True)

    # 4) Benign input builds a clean message with no injected headers.
    out = p.build_safe("victim@example.com", "Hello", "the body")
    check("safe build produces the To header", "To: victim@example.com" in out)
    check("safe build produces the Subject header", "Subject: Hello" in out)
    check("safe build injects no Bcc", "Bcc:" not in out)
    check("safe build preserves the body", "the body" in out)

    print()
    print("=" * 46)
    print(f" postmark header injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
