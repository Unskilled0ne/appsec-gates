#!/usr/bin/env python3
"""Two-way proof for corral: a traversal entry escapes the destination with a
naive extractor, and is refused (with nothing written outside) by the confined
one; a benign archive extracts correctly."""
import importlib.util
import io
import os
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("corral", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "corral.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def tar_with(members):
    """members: list of (name, bytes)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return buf


def main():
    # 1) The attack is real: a naive extractor writes ../../escaped.txt outside dest.
    root = tempfile.mkdtemp()
    dest = os.path.join(root, "a", "out")
    os.makedirs(dest)
    c.extract_unsafe(tar_with([("../../escaped.txt", b"pwned")]), dest)
    escaped = os.path.join(root, "escaped.txt")  # ../../ from root/a/out -> root
    check("the attack is real: naive extractor writes outside the destination",
          os.path.exists(escaped), f"(expected {escaped})")

    # 2) The confined extractor refuses the same entry and writes nothing outside.
    root2 = tempfile.mkdtemp()
    dest2 = os.path.join(root2, "a", "out")
    os.makedirs(dest2)
    try:
        c.extract_safe(tar_with([("../../escaped.txt", b"pwned")]), dest2)
        check("safe extractor refuses the traversal entry", False, "(it extracted!)")
    except c.UnsafeEntry:
        check("safe extractor refuses the traversal entry", True)
    check("safe extractor wrote nothing outside the destination",
          not os.path.exists(os.path.join(root2, "escaped.txt")))

    # 3) Absolute-path entries are refused.
    root3 = tempfile.mkdtemp()
    try:
        c.extract_safe(tar_with([("/tmp/abs-escape.txt", b"x")]), os.path.join(root3, "out"))
        check("safe extractor refuses an absolute-path entry", False, "(it extracted!)")
    except c.UnsafeEntry:
        check("safe extractor refuses an absolute-path entry", True)

    # 4) A benign archive extracts fully and correctly.
    root4 = tempfile.mkdtemp()
    dest4 = os.path.join(root4, "out")
    written = c.extract_safe(tar_with([("a.txt", b"A"), ("sub/b.txt", b"B")]), dest4)
    check("safe extractor extracts a benign archive fully", sorted(written) == ["a.txt", "sub/b.txt"])
    check("safe extractor writes the benign files inside the destination",
          os.path.isfile(os.path.join(dest4, "a.txt")) and os.path.isfile(os.path.join(dest4, "sub", "b.txt")))
    with open(os.path.join(dest4, "sub", "b.txt"), "rb") as fh:
        check("safe extractor preserves benign file contents", fh.read() == b"B")

    print()
    print("=" * 46)
    print(f" corral zip-slip: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
