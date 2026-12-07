#!/usr/bin/env python3
"""bailey - serve files from a directory without letting the path escape it.

Path traversal happens when a user-supplied path like ``../../etc/passwd`` is
joined to a web root and opened, reading files outside the intended directory.

  * serve_safe(root, user_path)   - resolves the final real path and confirms it
        stays inside root before opening; traversal and absolute paths are
        refused. Use this.
  * serve_unsafe(root, user_path) - the naive join-and-open, included ONLY to
        demonstrate the vulnerability in the tests. Never use on untrusted input.
"""
from __future__ import annotations

import os


class Blocked(Exception):
    """Raised when a request would read outside the served root."""


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def serve_unsafe(root: str, user_path: str) -> bytes:
    """DO NOT USE. Naive join: `../` escapes the root."""
    return _read(os.path.join(root, user_path))


def serve_safe(root: str, user_path: str) -> bytes:
    """Serve root/user_path, but only if it really stays inside root."""
    root_real = os.path.realpath(root)
    # Reject absolute paths outright; join and fully resolve the result.
    if os.path.isabs(user_path):
        raise Blocked("absolute paths are not allowed")
    target = os.path.realpath(os.path.join(root_real, user_path))
    # The resolved target must be root itself or a descendant of it.
    if target != root_real and not target.startswith(root_real + os.sep):
        raise Blocked(f"path escapes the served root: {user_path!r}")
    if not os.path.isfile(target):
        raise Blocked("not a file")
    return _read(target)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("usage: bailey.py ROOT USER_PATH", file=sys.stderr)
        raise SystemExit(2)
    try:
        data = serve_safe(sys.argv[1], sys.argv[2])
    except Blocked as b:
        print(f"BLOCKED: {b}")
        raise SystemExit(1)
    sys.stdout.buffer.write(data)
