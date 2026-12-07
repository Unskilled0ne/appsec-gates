#!/usr/bin/env python3
"""precinct - confine file access to a base directory by REAL path, not lexically.

Serving ``base + user_path`` safely needs the resolved file to stay inside the
base directory. A lexical check - normalize the joined path and require it to
start with the base - stops ``../../etc/passwd``, but it is fooled by a symlink
*inside* the base that points outside: the path looks contained but resolves out.
The robust check resolves symlinks with os.path.realpath and verifies containment
with os.path.commonpath.

  * resolve_safe(base, user_path)       - the real path if it is inside base,
        else raise PathEscape. Use this.
  * is_contained_lexically_unsafe(...)   - the normpath+startswith check; included
        ONLY to demonstrate the symlink bypass in the tests.
"""
from __future__ import annotations

import os


class PathEscape(ValueError):
    """Raised when a requested path resolves outside the base directory."""


def is_contained_lexically_unsafe(base: str, user_path: str) -> bool:
    """DO NOT USE alone. Lexical containment - blocks '..' but not symlinks."""
    joined = os.path.normpath(os.path.join(base, user_path))
    base_norm = os.path.normpath(base)
    return joined == base_norm or joined.startswith(base_norm + os.sep)


def resolve_safe(base: str, user_path: str) -> str:
    """Return the real resolved path iff it is contained within base; else raise."""
    base_real = os.path.realpath(base)
    target_real = os.path.realpath(os.path.join(base, user_path))
    try:
        common = os.path.commonpath([base_real, target_real])
    except ValueError:  # different drives, etc.
        raise PathEscape(f"path escapes base: {user_path!r}") from None
    if common != base_real:
        raise PathEscape(f"path escapes base: {user_path!r}")
    return target_real


if __name__ == "__main__":
    import tempfile
    base = tempfile.mkdtemp()
    open(os.path.join(base, "ok.txt"), "w").write("hi")
    print(resolve_safe(base, "ok.txt"))
