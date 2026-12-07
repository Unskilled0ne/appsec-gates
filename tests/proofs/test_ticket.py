#!/usr/bin/env python3
"""Two-way proof for ticket: an unsigned capability URL lets the client swap the
file id, while a signed one rejects tampering and expiry; a genuine link works."""
import importlib.util
import os
import sys
from urllib.parse import parse_qsl, urlencode

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ticket", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "ticket.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

SECRET = b"url-signing-secret"
NOW = 1_700_000_000
EXP = NOW + 300

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def tamper_file(query, new_file):
    params = dict(parse_qsl(query))
    params["file"] = new_file
    return urlencode(params)


def main():
    # 1) The attack is real: the client edits file=42 to file=43 on an unsigned URL.
    unsigned = t.make_url_unsafe("42", EXP)
    attacker_url = tamper_file(unsigned, "43")
    check("the attack is real: unsigned URL serves the swapped file id",
          t.validate_unsafe(attacker_url) == "43")

    # 2) A signed URL rejects the same file-id swap.
    signed = t.make_url_safe("42", EXP, SECRET)
    tampered = tamper_file(signed, "43")
    check("signed URL rejects a tampered file id", t.validate_safe(tampered, SECRET, NOW) is None)

    # 3) A signed URL rejects a bumped expiry.
    bumped = dict(parse_qsl(signed)); bumped["exp"] = str(EXP + 10_000)
    check("signed URL rejects a bumped expiry", t.validate_safe(urlencode(bumped), SECRET, NOW) is None)

    # 4) An expired (but correctly signed) link is rejected.
    expired = t.make_url_safe("42", NOW - 1, SECRET)
    check("signed URL rejects an expired link", t.validate_safe(expired, SECRET, NOW) is None)

    # 5) A wrong signing secret fails.
    check("signed URL rejects a link signed with the wrong secret",
          t.validate_safe(t.make_url_safe("42", EXP, b"wrong"), SECRET, NOW) is None)

    # 6) A genuine, unexpired, untampered link validates and returns the file id.
    check("signed URL accepts a genuine link", t.validate_safe(signed, SECRET, NOW) == "42")

    print()
    print("=" * 46)
    print(f" ticket signed url: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
