#!/usr/bin/env python3
"""Two-way proof for brace: a user-controlled format string reads object
attributes and module globals, while treating user input as a value (or using a
restricted formatter) blocks it."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("brace", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "brace.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    cfg = m.Config("db-password-123")

    # 1) The attack is real: a user format string reads an attribute.
    leaked = m.format_unsafe("your config: {cfg.secret}", cfg=cfg)
    check("the attack is real: user format string leaks an object attribute",
          "db-password-123" in leaked)

    # 2) The attack is real: it walks __class__ to module globals (SECRET_KEY trick).
    gadget = "{cfg.__class__.__init__.__globals__[APP_SECRET]}"
    leaked_global = m.format_unsafe(gadget, cfg=cfg)
    check("the attack is real: user format string reaches a module global secret",
          m.APP_SECRET in leaked_global)

    # 3) Treating user input as a VALUE neutralizes the same payloads.
    out = m.format_value_safe("your note: {0}", "{cfg.secret}")
    check("safe-as-value leaves the braces as literal text (no interpolation)",
          out == "your note: {cfg.secret}")
    out2 = m.format_value_safe("your note: {0}", gadget)
    check("safe-as-value does not leak the module global", m.APP_SECRET not in out2)

    # 4) The restricted dynamic formatter rejects attribute/index access.
    try:
        m.format_dynamic_safe("{cfg.secret}", cfg=cfg)
        check("restricted formatter rejects attribute access", False, "no error")
    except ValueError:
        check("restricted formatter rejects attribute access", True)
    try:
        m.format_dynamic_safe("{cfg[0]}", cfg=[1, 2])
        check("restricted formatter rejects index access", False)
    except ValueError:
        check("restricted formatter rejects index access", True)

    # 5) The restricted formatter still does ordinary named substitution.
    check("restricted formatter allows a plain named field",
          m.format_dynamic_safe("hi {name}", name="alice") == "hi alice")

    print()
    print("=" * 46)
    print(f" brace format-string injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
