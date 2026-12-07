#!/usr/bin/env python3
"""Two-way proof for cloister: the naive writer leaves a secret group/world
readable, the safe writer creates it owner-only (0600); contents round-trip and
the atomic create refuses to clobber an existing file."""
import importlib.util
import os
import stat
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cloister", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "cloister.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def main():
    d = tempfile.mkdtemp()
    secret = b"api_key=AKIA-TOP-SECRET"

    # 1) The attack is real: the naive writer leaves the file readable by others.
    unsafe_path = os.path.join(d, "creds_unsafe")
    m.write_secret_unsafe(unsafe_path, secret)
    check("the attack is real: naive writer leaves the secret group/other readable",
          m.other_can_read(unsafe_path) is True)
    check("the attack is real: naive file has an other-read bit set",
          bool(mode(unsafe_path) & stat.S_IROTH))

    # 2) The safe writer creates an owner-only file.
    safe_path = os.path.join(d, "creds_safe")
    m.write_secret_safe(safe_path, secret)
    check("safe writer leaves no group/other read permission", m.other_can_read(safe_path) is False)
    check("safe file mode is exactly 0600", mode(safe_path) == 0o600, oct(mode(safe_path)))

    # 3) The secret round-trips (we actually wrote the data).
    with open(safe_path, "rb") as fh:
        check("safe file contains the secret bytes", fh.read() == secret)

    # 4) The atomic create refuses to overwrite an existing file (O_EXCL).
    try:
        m.write_secret_safe(safe_path, b"second")
        check("safe writer refuses to clobber an existing file (O_EXCL)", False, "no error")
    except FileExistsError:
        check("safe writer refuses to clobber an existing file (O_EXCL)", True)

    # 5) None of the 0077 bits are set on the safe file.
    check("safe file has no group/other bits at all", (mode(safe_path) & 0o077) == 0)

    print()
    print("=" * 46)
    print(f" cloister file perms: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
