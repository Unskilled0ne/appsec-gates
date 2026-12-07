#!/usr/bin/env python3
"""Two-way proof for scribe: a newline in a logged value forges extra log lines
with the naive builder, and is neutralized (one line) by the sanitizing one;
benign values are unchanged."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("scribe", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "scribe.py"))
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
    # Attacker username that tries to forge a second, authoritative-looking line.
    attack = "alice\nevent=grant_admin user=attacker"

    # 1) The attack is real: the naive line splits into a forged second line.
    unsafe = s.log_line_unsafe(event="login", user=attack)
    check("the attack is real: naive log line forges a second line",
          unsafe.count("\n") == 1 and "event=grant_admin" in unsafe.splitlines()[1])

    # 2) The safe line stays a single line with the newline escaped.
    safe = s.log_line_safe(event="login", user=attack)
    check("safe log line contains no real newline", "\n" not in safe)
    check("safe log line escapes the newline as \\n", "\\n" in safe)
    check("safe log line keeps the forged text inside the user field (one record)",
          safe.startswith("event=login user=alice\\nevent=grant_admin"))

    # 3) Carriage returns, tabs and other control chars are escaped too.
    check("safe sanitize escapes CR", s.sanitize("a\rb") == "a\\rb")
    check("safe sanitize escapes TAB", s.sanitize("a\tb") == "a\\tb")
    check("safe sanitize escapes a NUL byte", s.sanitize("a\x00b") == "a\\x00b")
    check("safe sanitize escapes backslash so escapes are unambiguous", s.sanitize("a\\b") == "a\\\\b")

    # 4) Benign values are logged unchanged.
    check("benign value is unchanged", s.log_line_safe(event="login", user="alice") == "event=login user=alice")

    print()
    print("=" * 46)
    print(f" scribe log injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
