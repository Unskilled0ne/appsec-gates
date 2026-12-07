#!/usr/bin/env python3
"""Two-way proof for operand: a user value of '--force' toggles a flag when
placed directly in argv, and is treated as a plain operand when a '--' separator
precedes it. argparse is the real option-parsing engine."""
import argparse
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("operand", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "operand.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def make_parser():
    p = argparse.ArgumentParser(prog="tool", add_help=False)
    p.add_argument("--force", action="store_true")
    p.add_argument("--output", default=None)
    p.add_argument("target", nargs="?", default=None)
    return p


passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a "--force" target toggles the flag.
    a = make_parser().parse_args(m.build_argv_unsafe("--force"))
    check("the attack is real: a '--force' value is parsed as the --force flag", a.force is True)
    check("the attack is real: the intended target is lost (None)", a.target is None)

    # 2) The attack is real: "--output=/etc/passwd" injects an option value.
    b = make_parser().parse_args(m.build_argv_unsafe("--output=/etc/passwd"))
    check("the attack is real: a '--output=...' value injects the output path",
          b.output == "/etc/passwd")

    # 3) With '--', the same hostile values become plain operands.
    c = make_parser().parse_args(m.build_argv_safe("--force"))
    check("safe: '--force' after '--' is the target operand, flag stays off",
          c.force is False and c.target == "--force")

    d = make_parser().parse_args(m.build_argv_safe("--output=/etc/passwd"))
    check("safe: '--output=...' after '--' is the target operand, output stays default",
          d.output is None and d.target == "--output=/etc/passwd")

    # 4) A benign value behaves identically either way (sanity).
    e = make_parser().parse_args(m.build_argv_safe("report.txt"))
    check("safe: a benign filename is the target with no flags set",
          e.target == "report.txt" and e.force is False and e.output is None)

    # 5) A value that is literally '--' or a leading dash is still just data.
    f = make_parser().parse_args(m.build_argv_safe("-rf"))
    check("safe: a '-rf' value after '--' is the target, not options", f.target == "-rf" and f.force is False)

    print()
    print("=" * 46)
    print(f" operand argument injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
