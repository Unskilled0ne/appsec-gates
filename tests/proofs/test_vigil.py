#!/usr/bin/env python3
"""Two-way proof for vigil: a write to a path that is really a planted symlink
clobbers the link target under plain open(), and is refused by O_NOFOLLOW; a
regular-file write still works."""
import errno
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("vigil", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "vigil.py"))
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
    d = tempfile.mkdtemp()
    target = os.path.join(d, "secret.txt")
    with open(target, "wb") as fh:
        fh.write(b"IMPORTANT-SYSTEM-DATA")
    link = os.path.join(d, "userfile")  # the path our code will be asked to write
    os.symlink(target, link)
    return target, link


def main():
    # 1) The attack is real: plain open() follows the planted symlink and clobbers the target.
    target, link = setup()
    m.write_unsafe(link, b"pwned")
    with open(target, "rb") as fh:
        check("the attack is real: unsafe write follows the symlink and clobbers the secret",
              fh.read() == b"pwned")

    # 2) O_NOFOLLOW refuses to write through the symlink.
    target2, link2 = setup()
    try:
        m.write_safe(link2, b"pwned")
        check("safe write refuses to follow the symlink", False, "no error")
    except OSError as exc:
        check("safe write refuses to follow the symlink (ELOOP)", exc.errno == errno.ELOOP, f"errno={exc.errno}")

    # 3) The secret is untouched after the refused safe write.
    with open(target2, "rb") as fh:
        check("safe write left the symlink target intact", fh.read() == b"IMPORTANT-SYSTEM-DATA")

    # 4) A regular-file write still works and round-trips.
    d = tempfile.mkdtemp()
    reg = os.path.join(d, "config.txt")
    m.write_safe(reg, b"hello=world")
    with open(reg, "rb") as fh:
        check("safe write writes a regular file correctly", fh.read() == b"hello=world")
    check("safe write is not itself a symlink", not os.path.islink(reg))

    print()
    print("=" * 46)
    print(f" vigil symlink write: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
