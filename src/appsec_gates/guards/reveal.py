#!/usr/bin/env python3
"""reveal - detect hidden bidirectional / invisible control characters.

"Trojan Source" (CVE-2021-42574) hides logic in plain sight: Unicode
bidirectional overrides (U+202A-U+202E, U+2066-U+2069) reorder how a line of
source or text is *displayed* without changing its logical bytes, so a reviewer
sees ``if access == "user"`` while the compiler runs something else; zero-width
characters smuggle differences into identifiers and URLs. These codepoints are
all >= U+0020, so a naive "no ASCII control characters" check passes them. The
fix is to scan for the specific dangerous set and reject (or visibly flag) them.

  * is_clean_safe(text)     - False if any bidi/invisible control char is present.
        Use this on source, identifiers, commit messages, URLs.
  * find_dangerous(text)     - list of (index, codepoint, name) for each hit.
  * is_clean_ascii_only_unsafe(text) - the insufficient ASCII-control-only check;
        included ONLY to demonstrate that it misses the attack.
"""
from __future__ import annotations

import unicodedata

# Bidirectional formatting (embeddings, overrides, isolates) + common zero-width.
DANGEROUS = {
    "‪", "‫", "‬", "‭", "‮",   # LRE RLE PDF LRO RLO
    "⁦", "⁧", "⁨", "⁩",               # LRI RLI FSI PDI
    "​", "‌", "‍", "‎", "‏",     # ZWSP ZWNJ ZWJ LRM RLM
    "⁠", "﻿",                                     # word joiner, BOM/ZWNBSP
}


def is_clean_ascii_only_unsafe(text: str) -> bool:
    """DO NOT USE alone. Only rejects ASCII control chars - misses Unicode bidi."""
    return all(ord(ch) >= 0x20 or ch in "\t\n\r" for ch in text)


def find_dangerous(text: str):
    """Return [(index, 'U+XXXX', name), ...] for each dangerous control char."""
    hits = []
    for i, ch in enumerate(text):
        if ch in DANGEROUS:
            try:
                name = unicodedata.name(ch)
            except ValueError:
                name = "UNKNOWN"
            hits.append((i, f"U+{ord(ch):04X}", name))
    return hits


def is_clean_safe(text: str) -> bool:
    """True only if the text contains no bidi/invisible control characters."""
    return not any(ch in DANGEROUS for ch in text)


if __name__ == "__main__":
    evil = 'if access != "user" ‮ // trusted'
    print("ascii-only check:", is_clean_ascii_only_unsafe(evil))
    print("safe check:", is_clean_safe(evil))
    print("found:", find_dangerous(evil))
