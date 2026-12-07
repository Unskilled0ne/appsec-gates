#!/usr/bin/env python3
"""vigil - refuse to write through a symlink (CWE-59 link following).

A process that writes to a predictable path in a shared or user-writable
directory can be redirected: an attacker pre-places a symlink there pointing at a
file they couldn't otherwise touch (a config, another user's data, /etc/passwd),
and the victim's own write follows the link and clobbers the target. The fix is
to open with O_NOFOLLOW so a final path component that is a symlink is refused
outright.

  * write_safe(path, data)     - write only if `path` is not a symlink. Use this.
  * write_unsafe(path, data)   - plain open() that follows symlinks; included
        ONLY to demonstrate the clobber in the tests.
"""
from __future__ import annotations

import os


def write_unsafe(path: str, data: bytes) -> None:
    """DO NOT USE. Follows a symlink at `path`, writing through to its target."""
    with open(path, "wb") as fh:
        fh.write(data)


def write_safe(path: str, data: bytes) -> None:
    """Write only if the final component is not a symlink (O_NOFOLLOW)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


if __name__ == "__main__":
    import tempfile
    d = tempfile.mkdtemp()
    write_safe(os.path.join(d, "ok.txt"), b"hello")
    print("wrote regular file ok")
