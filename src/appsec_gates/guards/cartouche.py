#!/usr/bin/env python3
"""cartouche - safe XML parsing that refuses XXE and entity-expansion attacks.

`parse` is the safe entry point: it uses defusedxml, which forbids document type
definitions with entity declarations, external entities and network access, so
XXE (reading local files / SSRF via `SYSTEM` entities) and "billion laughs"
expansion bombs are rejected before any damage is done. Benign XML parses
normally.

`UNSAFE_parse` is included ONLY to demonstrate the vulnerable behaviour the safe
path prevents - it resolves external entities with lxml and must never be used
on untrusted input. The tests use it to show the attack really works, then show
`parse` stopping it.
"""
from __future__ import annotations

import defusedxml.ElementTree as SafeET


def parse(xml: str | bytes):
    """Parse untrusted XML safely. Raises on XXE / entity-expansion attempts."""
    return SafeET.fromstring(xml)


def UNSAFE_parse(xml: str | bytes):  # noqa: N802 - named to stand out as dangerous
    """DO NOT USE on untrusted input. Resolves external entities (vulnerable)."""
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
    data = xml.encode() if isinstance(xml, str) else xml
    return etree.fromstring(data, parser)


if __name__ == "__main__":
    import sys
    data = sys.stdin.buffer.read()
    try:
        root = parse(data)
        print(f"OK: parsed <{root.tag}>")
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"REJECTED: {type(exc).__name__}")
        raise SystemExit(1)
