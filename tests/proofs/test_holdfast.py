#!/usr/bin/env python3
"""Two-way proof for holdfast: a tar member named '../escape.txt' is written
outside the destination by bare extractall and refused by the 'data' filter; a
normal member extracts correctly either way."""
import importlib.util
import io
import os
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("holdfast", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "holdfast.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def make_malicious_tar() -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        evil = b"PWNED"
        ti = tarfile.TarInfo(name="../escape.txt"); ti.size = len(evil)
        tf.addfile(ti, io.BytesIO(evil))
        good = b"legit"
        ti2 = tarfile.TarInfo(name="ok.txt"); ti2.size = len(good)
        tf.addfile(ti2, io.BytesIO(good))
    buf.seek(0)
    return buf


def main():
    # 1) The attack is real: bare extractall writes the '../' member outside dest.
    root = tempfile.mkdtemp()
    dest = os.path.join(root, "out"); os.mkdir(dest)
    with tarfile.open(fileobj=make_malicious_tar()) as tf:
        m.extract_unsafe(tf, dest)
    escaped = os.path.join(root, "escape.txt")
    check("the attack is real: bare extractall wrote a file OUTSIDE the destination",
          os.path.exists(escaped))
    if os.path.exists(escaped):
        with open(escaped, "rb") as fh:
            check("the attack is real: the escaped file has the attacker's contents", fh.read() == b"PWNED")

    # 2) The 'data' filter refuses the traversal member.
    root2 = tempfile.mkdtemp()
    dest2 = os.path.join(root2, "out"); os.mkdir(dest2)
    try:
        with tarfile.open(fileobj=make_malicious_tar()) as tf:
            m.extract_safe(tf, dest2)
        check("safe extract refuses the traversal member", False, "no error")
    except tarfile.FilterError:
        check("safe extract refuses the traversal member (FilterError)", True)
    check("safe extract wrote nothing outside the destination",
          not os.path.exists(os.path.join(root2, "escape.txt")))

    # 3) A normal archive extracts correctly under the safe filter.
    root3 = tempfile.mkdtemp()
    dest3 = os.path.join(root3, "out"); os.mkdir(dest3)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"hello"
        ti = tarfile.TarInfo(name="sub/file.txt"); ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    buf.seek(0)
    with tarfile.open(fileobj=buf) as tf:
        m.extract_safe(tf, dest3)
    target = os.path.join(dest3, "sub", "file.txt")
    check("safe extract writes a legitimate member inside the destination", os.path.exists(target))
    if os.path.exists(target):
        with open(target, "rb") as fh:
            check("the legitimate member has the right contents", fh.read() == b"hello")

    print()
    print("=" * 46)
    print(f" holdfast tar extraction: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
