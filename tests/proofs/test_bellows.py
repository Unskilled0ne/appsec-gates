#!/usr/bin/env python3
"""Two-way proof for bellows: a small nested-entity document amplifies hugely
under the stdlib parser (billion laughs) and is refused outright by defusedxml;
an entity-free document still parses."""
import importlib.util
import os
import sys

from defusedxml.common import EntitiesForbidden

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bellows", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "bellows.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# Four levels of x10 nesting = 10,000x, from a few hundred bytes. Bounded so CI
# demonstrates the amplification without actually exhausting memory.
BOMB = (
    '<?xml version="1.0"?>\n'
    '<!DOCTYPE lolz [\n'
    ' <!ENTITY a "AAAAAAAAAA">\n'
    ' <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">\n'
    ' <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">\n'
    ' <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">\n'
    ']>\n'
    '<lolz>&d;</lolz>'
)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the stdlib parser expands the entities massively.
    text = m.expanded_text(BOMB)
    check("the attack is real: stdlib parser expands &d; to 10,000 characters", len(text) == 10_000)
    ratio = m.expansion_ratio(BOMB)
    check("the attack is real: the expansion dwarfs the input (ratio > 30x)", ratio > 30, f"ratio={ratio:.1f}")

    # 2) defusedxml refuses the entity-defining document.
    try:
        m.parse_safe(BOMB)
        check("safe parser rejects the entity bomb", False, "no error")
    except EntitiesForbidden:
        check("safe parser rejects the entity bomb (EntitiesForbidden)", True)

    # 3) A smaller 2-level bomb is also refused (any entity definition).
    small = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "AA">'
             '<!ENTITY b "&a;&a;&a;">]><x>&b;</x>')
    try:
        m.parse_safe(small)
        check("safe parser rejects even a small entity document", False)
    except EntitiesForbidden:
        check("safe parser rejects even a small entity document", True)

    # 4) A normal, entity-free document still parses under the safe parser.
    doc = m.parse_safe('<?xml version="1.0"?><note><to>alice</to><body>hi</body></note>')
    to = doc.getElementsByTagName("to")[0].firstChild.nodeValue
    check("safe parser still parses a normal document", to == "alice")

    print()
    print("=" * 46)
    print(f" bellows entity expansion: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
