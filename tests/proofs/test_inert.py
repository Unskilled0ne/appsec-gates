#!/usr/bin/env python3
"""Two-way proof for inert: a template-injection payload executes when compiled
as the template, stays literal text when passed as data, and is blocked by the
sandbox when it reaches for internals."""
import importlib.util
import os
import sys

from jinja2.exceptions import SecurityError

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("inert", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "inert.py"))
i = importlib.util.module_from_spec(spec)
spec.loader.exec_module(i)

ARITH = "{{ 7*7 }}"
INTERNALS = "{{ ().__class__.__mro__ }}"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: compiling the input as the template evaluates it.
    out = i.render_unsafe(ARITH)
    check("the attack is real: input compiled as a template evaluates ({{7*7}} -> 49)", out == "49")
    check("the attack is real: input can reach object internals",
          "class" in i.render_unsafe(INTERNALS))

    # 2) Passing the same payload as DATA keeps it literal.
    safe = i.render_with_data("You said: {{ msg }}", msg=ARITH)
    check("as-data render does not evaluate the payload", "49" not in safe)
    check("as-data render keeps the payload as literal text", "{{ 7*7 }}" in safe)

    safe2 = i.render_with_data("You said: {{ msg }}", msg=INTERNALS)
    check("as-data render keeps an internals payload literal", INTERNALS in safe2)

    # 3) The sandbox blocks the internals escape if you must compile templates.
    try:
        i.render_sandboxed(INTERNALS)
        check("sandbox blocks the internals escape", False, "(it rendered!)")
    except SecurityError:
        check("sandbox blocks the internals escape", True)

    # 4) Benign content renders correctly through the data path.
    check("benign content renders correctly as data",
          i.render_with_data("Hello {{ name }}", name="Alice") == "Hello Alice")

    print()
    print("=" * 46)
    print(f" inert ssti: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
