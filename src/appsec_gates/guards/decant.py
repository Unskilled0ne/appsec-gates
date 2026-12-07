#!/usr/bin/env python3
"""decant - parse untrusted YAML without letting it instantiate Python objects.

PyYAML's full loader honours tags like ``!!python/object/apply:os.system`` -
they make the parser *call an arbitrary function* or construct arbitrary
objects. Feed untrusted YAML to ``yaml.load`` (or the full ``Loader``) and a
document is remote code execution. ``yaml.safe_load`` understands only standard
YAML types (mappings, sequences, scalars) and refuses those tags.

  * load_safe(text)   - yaml.safe_load; standard types only. Use this.
  * load_unsafe(text)  - the full loader; included ONLY to demonstrate the
        execution in the tests. Never point it at untrusted input.
"""
from __future__ import annotations

import yaml


def load_safe(text: str):
    """Parse YAML into standard Python types only (no object construction)."""
    return yaml.safe_load(text)


def load_unsafe(text: str):
    """DO NOT USE on untrusted input. The full loader can execute code."""
    return yaml.load(text, Loader=yaml.Loader)


if __name__ == "__main__":
    import sys
    print(load_safe(sys.stdin.read() if len(sys.argv) < 2 else sys.argv[1]))
