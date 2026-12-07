#!/usr/bin/env python3
"""holdfast - extract tar archives with the 'data' filter, not bare extractall.

``TarFile.extractall(dest)`` trusts the archive: a member named ``../escape`` or
``/etc/cron.d/x`` is written outside the destination, and device/symlink members
can do worse (tar-slip, CVE-class path traversal). Python 3.12+ ships extraction
*filters*; ``filter="data"`` refuses members that would land outside the
destination and strips dangerous metadata. (Bare extractall is deprecated and
becomes safe-by-default only in 3.14 - until then you must pass the filter.)

  * extract_safe(tar, dest)     - extractall with filter="data". Use this.
  * extract_unsafe(tar, dest)   - bare extractall (fully trusted); included ONLY
        to demonstrate the traversal in the tests.
"""
from __future__ import annotations

import tarfile
import warnings


def extract_unsafe(tar: tarfile.TarFile, dest: str) -> None:
    """DO NOT USE. Trusts member names - '../' members escape the destination."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # silence the 3.12 deprecation for the demo
        tar.extractall(dest, filter="fully_trusted")


def extract_safe(tar: tarfile.TarFile, dest: str) -> None:
    """Extract with the 'data' filter: members outside dest are refused."""
    tar.extractall(dest, filter="data")


if __name__ == "__main__":
    print("use extract_safe(tar, dest)")
