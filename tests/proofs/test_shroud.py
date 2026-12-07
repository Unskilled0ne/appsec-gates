#!/usr/bin/env python3
"""Two-way proof for shroud: secrets leak through a verbatim log format and are
masked by the redacting one, including nested structures; benign fields survive."""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("shroud", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "shroud.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    event = {
        "user": "alice",
        "action": "login",
        "password": "hunter2",
        "auth": {"api_key": "AKIA-SECRET-123", "token": "tok_live_abc"},
        "items": [{"card_number": "4111111111111111"}, {"sku": "BOOK-1"}],
    }

    # 1) The attack is real: the verbatim format leaks every secret.
    leaked = s.format_unsafe(event)
    check("the attack is real: verbatim log leaks the password", "hunter2" in leaked)
    check("the attack is real: verbatim log leaks the api_key", "AKIA-SECRET-123" in leaked)
    check("the attack is real: verbatim log leaks the card number", "4111111111111111" in leaked)

    # 2) The redacting format masks them, at the top level and when nested.
    safe = s.format_safe(event)
    for secret in ["hunter2", "AKIA-SECRET-123", "tok_live_abc", "4111111111111111"]:
        check(f"safe log does not contain the secret {secret!r}", secret not in safe)
    check("safe log contains the redaction mask", "***REDACTED***" in safe)

    # 3) Non-sensitive fields survive intact.
    parsed = json.loads(safe)
    check("safe log keeps the username", parsed["user"] == "alice")
    check("safe log keeps the action", parsed["action"] == "login")
    check("safe log keeps a benign nested field", parsed["items"][1]["sku"] == "BOOK-1")

    # 4) Key matching is case-insensitive.
    check("redaction is case-insensitive on keys",
          s.redact({"Authorization": "Bearer x"})["Authorization"] == "***REDACTED***")

    # 5) The original object is not mutated.
    check("redact does not mutate the original object", event["password"] == "hunter2")

    print()
    print("=" * 46)
    print(f" shroud secret redaction: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
