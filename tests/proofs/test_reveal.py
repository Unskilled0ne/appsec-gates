#!/usr/bin/env python3
"""Two-way proof for reveal: a Trojan-Source bidi override and a zero-width
character in an identifier pass a naive ASCII-control check and are caught by the
dangerous-set scan; benign text is accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("reveal", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "reveal.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# A classic Trojan-Source style line: a Right-to-Left Override (U+202E) makes the
# displayed order differ from the logical order the compiler sees.
TROJAN = 'access_level = "user"‮ };) nimda( fi'
# A zero-width space hidden inside an identifier (homoglyph-free smuggling).
ZWSP_ID = "admin​istrator"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the ASCII-only check passes the bidi-override line.
    check("the attack is real: ASCII-control-only check passes the Trojan-Source line",
          m.is_clean_ascii_only_unsafe(TROJAN) is True)
    check("the attack is real: ASCII-control-only check passes a zero-width-space identifier",
          m.is_clean_ascii_only_unsafe(ZWSP_ID) is True)

    # 2) The safe scan rejects both.
    check("safe scan rejects the Trojan-Source bidi line", m.is_clean_safe(TROJAN) is False)
    check("safe scan rejects the zero-width-space identifier", m.is_clean_safe(ZWSP_ID) is False)

    # 3) find_dangerous pinpoints the offending codepoints.
    hits = m.find_dangerous(TROJAN)
    check("find_dangerous reports exactly one hit in the Trojan line", len(hits) == 1)
    check("find_dangerous identifies the RIGHT-TO-LEFT OVERRIDE",
          hits[0][1] == "U+202E" and "RIGHT-TO-LEFT OVERRIDE" in hits[0][2])
    zhits = m.find_dangerous(ZWSP_ID)
    check("find_dangerous identifies the ZERO WIDTH SPACE",
          len(zhits) == 1 and zhits[0][1] == "U+200B")

    # 4) Benign text passes both checks.
    benign = 'access_level = "user"  # set by policy'
    check("safe scan accepts benign source", m.is_clean_safe(benign) is True)
    check("find_dangerous reports nothing for benign source", m.find_dangerous(benign) == [])

    # 5) A benign non-ASCII string (accented letters, no controls) is still clean.
    check("safe scan accepts legitimate non-ASCII text", m.is_clean_safe("café déjà vu — façade") is True)

    print()
    print("=" * 46)
    print(f" reveal trojan source: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
