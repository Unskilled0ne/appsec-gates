#!/usr/bin/env python3
"""Two-way proof for cartouche: the attacks really work against a naive parser,
and the safe parser refuses them while still handling benign XML."""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cartouche", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "cartouche.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # Plant a secret the XXE payload will try to steal.
    d = tempfile.mkdtemp()
    secret_path = os.path.join(d, "flag.txt")
    canary = "TOP-SECRET-XXE-CANARY-9f3a2b"
    with open(secret_path, "w", encoding="utf-8") as fh:
        fh.write(canary)

    xxe = (f'<?xml version="1.0"?>\n'
           f'<!DOCTYPE data [ <!ENTITY xxe SYSTEM "file://{secret_path}"> ]>\n'
           f'<data>&xxe;</data>')

    billion_laughs = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE lolz [\n'
        '  <!ENTITY lol "lol">\n'
        '  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        '  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">\n'
        ']>\n<lolz>&lol3;</lolz>')

    benign = '<?xml version="1.0"?><note><to>team</to><body>hello</body></note>'

    # 1) Demonstrate the attack is real: the naive parser leaks the secret.
    leaked = c.UNSAFE_parse(xxe).text or ""
    check("the attack is real: naive parser leaks the secret file", canary in leaked)

    # 2) The safe parser refuses XXE (no leak).
    try:
        root = c.parse(xxe)
        text = root.text or ""
        check("safe parser refuses XXE (no secret leaked)", canary not in text, "(LEAKED!)")
    except Exception as exc:  # noqa: BLE001
        check("safe parser refuses XXE (raises)", True)
        print(f"        ({type(exc).__name__})")

    # 3) The safe parser refuses the entity-expansion bomb.
    try:
        c.parse(billion_laughs)
        check("safe parser refuses the billion-laughs bomb", False, "(parsed!)")
    except Exception as exc:  # noqa: BLE001
        check("safe parser refuses the billion-laughs bomb", True)
        print(f"        ({type(exc).__name__})")

    # 4) Benign XML still parses fine through the safe parser.
    root = c.parse(benign)
    check("safe parser still handles benign XML", root.tag == "note" and root[0].text == "team")

    print()
    print("=" * 46)
    print(f" cartouche xxe defense: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
