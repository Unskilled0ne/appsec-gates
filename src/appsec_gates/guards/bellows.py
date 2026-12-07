#!/usr/bin/env python3
"""bellows - block XML internal-entity expansion (the "billion laughs" DoS).

An XML document can define entities in terms of other entities. Nest ten levels
and a few hundred bytes of markup expand to gigabytes in the parser's memory - a
denial of service with no external fetch and no huge upload (distinct from XXE,
which reads files/SSRFs). Python's expat-based parsers (minidom, etree with a
custom entity setup, sax) expand internal entities by default. The fix is a
hardened parser that forbids entity definitions outright: defusedxml.

  * parse_safe(xml_text)       - parse with defusedxml; raises EntitiesForbidden
        on any entity definition. Use this.
  * parse_unsafe(xml_text)     - stdlib minidom (expat), which expands entities;
        included ONLY to demonstrate the amplification in the tests.
  * expansion_ratio(xml_text)  - expanded size / input size, via the unsafe path.
"""
from __future__ import annotations

from xml.dom import minidom  # noqa: S408 - intentionally the unsafe parser, for the demo

from defusedxml.minidom import parseString as _safe_parse_string


def parse_unsafe(xml_text: str):
    """DO NOT USE. Expat expands internal entities - vulnerable to billion laughs."""
    return minidom.parseString(xml_text)


def parse_safe(xml_text: str):
    """Parse with defusedxml; raises defusedxml.common.EntitiesForbidden on entities."""
    return _safe_parse_string(xml_text)


def expanded_text(xml_text: str) -> str:
    doc = parse_unsafe(xml_text)
    node = doc.documentElement.firstChild
    return node.nodeValue if node is not None else ""


def expansion_ratio(xml_text: str) -> float:
    """How many times the resolved text dwarfs the source markup (unsafe path)."""
    return len(expanded_text(xml_text)) / max(len(xml_text), 1)


if __name__ == "__main__":
    print("ratio:", expansion_ratio(
        '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "AAAAAAAAAA">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><l>&b;</l>'))
