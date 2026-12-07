#!/usr/bin/env python3
"""cloister - write secret files owner-only (0600), not world/group readable.

A credentials file, private key or token cache written with default permissions
is often group- and world-readable (mode 0644). On a shared host, any other local
user or compromised service account can then read your secrets (CWE-732). The fix
is to create the file with mode 0600 atomically - using os.open with the mode and
O_CREAT|O_EXCL - so it is never briefly readable and the owner alone can access
it.

  * write_secret_safe(path, data)   - create the file 0600, owner-only. Use this.
  * write_secret_unsafe(path, data) - writes it group/world readable; included
        ONLY to demonstrate the exposure in the tests.
  * other_can_read(path)             - True if group or other has any read bit.
"""
from __future__ import annotations

import os
import stat


def write_secret_unsafe(path: str, data: bytes) -> None:
    """DO NOT USE. Leaves the secret readable by group and other (0644)."""
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o644)  # the common mistake, made explicit and deterministic


def write_secret_safe(path: str, data: bytes) -> None:
    """Create the file 0600 atomically so it is never readable by anyone else."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def other_can_read(path: str) -> bool:
    """True if group OR other holds any read permission on the file."""
    mode = stat.S_IMODE(os.stat(path).st_mode)
    return bool(mode & (stat.S_IRGRP | stat.S_IROTH))


if __name__ == "__main__":
    import tempfile
    d = tempfile.mkdtemp()
    write_secret_safe(os.path.join(d, "token"), b"s3cret")
    print("other can read:", other_can_read(os.path.join(d, "token")))
