#!/usr/bin/env python3
"""Two-way proof for assay: a disguised upload passes a declared-type check and
is rejected by content sniffing; real allowlisted images pass, a non-allowlisted
image and garbage are rejected, and the verdict follows content not filename."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("assay", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "assay.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 64
GIF = b"GIF89a" + b"\x00" * 64
HTML = b"<html><script>alert(document.cookie)</script></html>"

ALLOWED = {"image/png", "image/jpeg"}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a disguised file passes the declared-type check.
    check("the attack is real: HTML declared as image/png passes the naive check",
          a.validate_declared_unsafe("image/png", ALLOWED) is True)

    # 2) Content sniffing rejects the disguised file.
    check("safe check rejects HTML disguised with an image content-type",
          a.validate_content_safe(HTML, ALLOWED) is False)

    # 3) Real allowlisted images are accepted.
    check("safe check accepts a real PNG", a.validate_content_safe(PNG, ALLOWED) is True)
    check("safe check accepts a real JPEG", a.validate_content_safe(JPEG, ALLOWED) is True)

    # 4) A real image whose type is not on the allowlist is rejected.
    check("safe check rejects a real GIF not on the allowlist",
          a.validate_content_safe(GIF, ALLOWED) is False and a.sniff_mime(GIF) == "image/gif")

    # 5) The verdict follows content, not the filename/declared type.
    check("sniff identifies a PNG regardless of any .txt/.exe name", a.sniff_mime(PNG) == "image/png")

    # 6) Unrecognised / empty content is rejected.
    check("safe check rejects unrecognised bytes", a.validate_content_safe(b"not a known file", ALLOWED) is False)
    check("safe check rejects empty content", a.validate_content_safe(b"", ALLOWED) is False)

    print()
    print("=" * 46)
    print(f" assay upload type validation: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
