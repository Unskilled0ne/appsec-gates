#!/usr/bin/env python3
"""Two-way proof for decant: a YAML payload makes the full loader call attacker-
chosen functions (code execution), while safe_load refuses the tags; benign YAML
parses identically on both."""
import importlib.util
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("decant", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "decant.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the full loader calls functions the document names.
    #    os.getuid / os.getcwd are harmless but prove arbitrary-callable execution
    #    (in the wild this tag is os.system / subprocess).
    uid = d.load_unsafe("!!python/object/apply:os.getuid []")
    check("the attack is real: full loader executed os.getuid() chosen by the document",
          uid == os.getuid())
    cwd = d.load_unsafe("!!python/object/apply:os.getcwd []")
    check("the attack is real: full loader executed os.getcwd() chosen by the document",
          cwd == os.getcwd())

    # 2) safe_load refuses the python/object tags.
    for payload in ["!!python/object/apply:os.getuid []",
                    "!!python/object/apply:os.system ['true']",
                    "!!python/object/new:os.EX_OK {}"]:
        try:
            d.load_safe(payload)
            check(f"safe_load refuses {payload!r}", False, "(it loaded!)")
        except yaml.YAMLError:
            check(f"safe_load refuses {payload!r}", True)

    # 3) Benign YAML parses to the same standard types on both paths.
    benign = "name: alice\nroles: [user, admin]\nactive: true\n"
    expected = {"name": "alice", "roles": ["user", "admin"], "active": True}
    check("safe_load parses benign YAML correctly", d.load_safe(benign) == expected)
    check("both loaders agree on benign YAML", d.load_unsafe(benign) == d.load_safe(benign))

    print()
    print("=" * 46)
    print(f" decant yaml deserialization: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
