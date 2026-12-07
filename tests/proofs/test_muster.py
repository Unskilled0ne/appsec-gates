#!/usr/bin/env python3
"""Two-way proof for muster: raw getattr dispatch invokes an internal destructive
method and permits dunder traversal, while the allowlist dispatcher refuses both;
legitimate actions still run."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("muster", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "muster.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

PUBLIC_ACTIONS = {"list_items", "view_item"}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


class Handler:
    def __init__(self):
        self.destroyed = False

    def list_items(self):
        return ["a", "b"]

    def view_item(self, item):
        return f"item:{item}"

    def delete_everything(self):          # internal - must not be client-callable
        self.destroyed = True
        return "ALL DATA DELETED"


def main():
    # 1) The attack is real: raw dispatch calls the internal destructive method.
    h = Handler()
    result = m.dispatch_unsafe(h, "delete_everything")
    check("the attack is real: raw getattr dispatch invokes delete_everything",
          result == "ALL DATA DELETED" and h.destroyed is True)

    # 2) The attack is real: raw dispatch reaches dunder attributes (object-model traversal).
    #    getattr(h, "__class__") is the Handler type; dispatch_unsafe then calls it,
    #    constructing a fresh instance - proof the client reached the type via a dunder.
    constructed = m.dispatch_unsafe(h, "__class__")
    check("the attack is real: raw getattr reaches __class__ and constructs via it",
          isinstance(constructed, Handler))

    # 3) The allowlist dispatcher refuses the destructive method.
    h2 = Handler()
    try:
        m.dispatch_safe(h2, "delete_everything", PUBLIC_ACTIONS)
        check("safe dispatch refuses the internal destructive method", False, "no error")
    except m.ActionNotAllowed:
        check("safe dispatch refuses the internal destructive method", True)
    check("safe dispatch did not run the destructive method", h2.destroyed is False)

    # 4) The allowlist dispatcher refuses dunder names.
    try:
        m.dispatch_safe(h2, "__class__", PUBLIC_ACTIONS | {"__class__"})
        check("safe dispatch refuses a dunder even if allowlisted by mistake", False)
    except m.ActionNotAllowed:
        check("safe dispatch refuses a dunder name", True)

    # 5) Legitimate actions still work (with and without args).
    check("safe dispatch runs an allowlisted no-arg action", m.dispatch_safe(h2, "list_items", PUBLIC_ACTIONS) == ["a", "b"])
    check("safe dispatch runs an allowlisted action with an argument",
          m.dispatch_safe(h2, "view_item", PUBLIC_ACTIONS, "42") == "item:42")

    # 6) An unknown action is refused.
    try:
        m.dispatch_safe(h2, "no_such_action", PUBLIC_ACTIONS)
        check("safe dispatch refuses an unknown action", False)
    except m.ActionNotAllowed:
        check("safe dispatch refuses an unknown action", True)

    print()
    print("=" * 46)
    print(f" muster unsafe reflection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
