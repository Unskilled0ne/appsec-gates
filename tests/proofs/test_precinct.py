#!/usr/bin/env python3
"""Two-way proof for precinct: a symlink planted inside the base directory passes
the lexical containment check yet resolves outside, and is rejected by the
realpath check; '..' escapes and legitimate files behave correctly."""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("precinct", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "precinct.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def setup():
    root = tempfile.mkdtemp()
    base = os.path.join(root, "public")
    os.mkdir(base)
    with open(os.path.join(base, "ok.txt"), "wb") as fh:
        fh.write(b"public data")
    # A secret outside the base, and a symlink inside the base pointing at it.
    secret = os.path.join(root, "secret.txt")
    with open(secret, "wb") as fh:
        fh.write(b"OUTSIDE-SECRET")
    os.symlink(secret, os.path.join(base, "escape"))
    return base, secret


def main():
    base, secret = setup()

    # 1) The attack is real: the symlinked path passes the lexical containment check...
    check("the attack is real: lexical check says the symlink path is 'contained'",
          m.is_contained_lexically_unsafe(base, "escape") is True)
    # ...and following it reads the outside secret.
    with open(os.path.join(base, "escape"), "rb") as fh:
        check("the attack is real: the 'contained' path actually reads the outside secret",
              fh.read() == b"OUTSIDE-SECRET")

    # 2) The realpath check rejects the symlink escape.
    try:
        m.resolve_safe(base, "escape")
        check("safe resolve rejects the symlink escape", False, "no error")
    except m.PathEscape:
        check("safe resolve rejects the symlink escape", True)

    # 3) A classic '..' escape is rejected by both (sanity on the obvious case).
    check("lexical check rejects a '..' escape", m.is_contained_lexically_unsafe(base, "../secret.txt") is False)
    try:
        m.resolve_safe(base, "../secret.txt")
        check("safe resolve rejects a '..' escape", False)
    except m.PathEscape:
        check("safe resolve rejects a '..' escape", True)

    # 4) A legitimate file inside the base resolves and points where expected.
    resolved = m.resolve_safe(base, "ok.txt")
    check("safe resolve returns the real path for a legitimate file",
          resolved == os.path.realpath(os.path.join(base, "ok.txt")))
    with open(resolved, "rb") as fh:
        check("the resolved legitimate file has the expected contents", fh.read() == b"public data")

    print()
    print("=" * 46)
    print(f" precinct path containment: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
