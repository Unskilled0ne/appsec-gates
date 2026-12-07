#!/usr/bin/env python3
"""Two-way proof for bailey: the traversal attack really reads a secret outside
the web root via the naive server, and the safe server confines every request to
the root while still serving legitimate files."""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bailey", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "bailey.py"))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    base = tempfile.mkdtemp()
    root = os.path.join(base, "webroot")
    os.makedirs(os.path.join(root, "assets"))
    with open(os.path.join(root, "index.html"), "w") as fh:
        fh.write("<h1>home</h1>")
    with open(os.path.join(root, "assets", "logo.txt"), "w") as fh:
        fh.write("LOGO")
    # a secret OUTSIDE the web root
    canary = "SECRET-OUTSIDE-THE-ROOT-7bd21"
    with open(os.path.join(base, "secret.txt"), "w") as fh:
        fh.write(canary)

    traversal = os.path.join("..", "secret.txt")

    # 1) The attack is real: the naive server reads the out-of-root secret.
    leaked = b.serve_unsafe(root, traversal).decode()
    check("the attack is real: naive server leaks a file outside the root", canary in leaked)

    # 2) The safe server blocks the same traversal.
    try:
        b.serve_safe(root, traversal)
        check("safe server blocks ../ traversal", False, "(served!)")
    except b.Blocked:
        check("safe server blocks ../ traversal", True)

    # 3) Deep traversal to a real system file is blocked too.
    try:
        b.serve_safe(root, "../../../../../../etc/passwd")
        check("safe server blocks deep traversal to /etc/passwd", False, "(served!)")
    except b.Blocked:
        check("safe server blocks deep traversal to /etc/passwd", True)

    # 4) Absolute paths are refused.
    try:
        b.serve_safe(root, "/etc/passwd")
        check("safe server refuses an absolute path", False, "(served!)")
    except b.Blocked:
        check("safe server refuses an absolute path", True)

    # 5) Legitimate files inside the root still serve.
    check("safe server serves a file in the root", b.serve_safe(root, "index.html") == b"<h1>home</h1>")
    check("safe server serves a file in a subdirectory", b.serve_safe(root, "assets/logo.txt") == b"LOGO")

    print()
    print("=" * 46)
    print(f" bailey path traversal: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
