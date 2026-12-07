#!/usr/bin/env python3
"""Two-way proof for cleave: the injection really executes via shell=True, and
the argv-based runner treats the same input as inert data."""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cleave", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "cleave.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    d = tempfile.mkdtemp()

    # 1) The attack is real: shell=True runs the injected command.
    m1 = os.path.join(d, "pwned_semicolon")
    c.run_unsafe(f"echo hi; touch {m1}")
    check("the attack is real: ';' injection executes under shell=True", os.path.exists(m1))

    m2 = os.path.join(d, "pwned_subshell")
    c.run_unsafe(f"echo $(touch {m2})")
    check("the attack is real: $() command substitution executes too", os.path.exists(m2))

    # 2) The safe runner treats the same payloads as literal data.
    m3 = os.path.join(d, "pwned_safe1")
    payload = f"hi; touch {m3}"
    r = c.run_safe(["echo", payload])
    check("safe runner did NOT execute the ';' injection", not os.path.exists(m3))
    check("safe runner echoed the payload literally", r.stdout.strip() == payload)

    m4 = os.path.join(d, "pwned_safe2")
    r2 = c.run_safe(["echo", f"x $(touch {m4}) y"])
    check("safe runner did NOT execute the $() substitution", not os.path.exists(m4))

    # 3) Benign use works normally.
    r3 = c.run_safe(["echo", "hello world"])
    check("safe runner returns normal output for benign input", r3.stdout.strip() == "hello world")
    check("safe runner exits 0 for benign input", r3.returncode == 0)

    # 4) Guardrail: run_safe refuses a bare string (a common misuse).
    try:
        c.run_safe("echo hi; touch /tmp/x")  # type: ignore[arg-type]
        check("run_safe rejects a bare string (prevents accidental misuse)", False, "(accepted!)")
    except TypeError:
        check("run_safe rejects a bare string (prevents accidental misuse)", True)

    print()
    print("=" * 46)
    print(f" cleave command injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
