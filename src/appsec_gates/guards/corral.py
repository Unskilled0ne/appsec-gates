#!/usr/bin/env python3
"""corral - extract an archive without letting entries escape the target dir.

"Zip Slip" / tar traversal: an archive entry named ``../../etc/cron.d/x`` (or an
absolute path, or a symlink) makes a naive extractor write *outside* the
directory you chose, overwriting files anywhere the process can reach. The fix
is to resolve each entry's final path and confine it to the destination before
writing, and to refuse link members.

  * extract_safe(fileobj, dest)   - confines every entry to ``dest`` (rejecting
        traversal, absolute paths and links). Use this.
  * extract_unsafe(fileobj, dest) - joins names naively; included ONLY to
        demonstrate the escape in the tests.
"""
from __future__ import annotations

import os
import tarfile


class UnsafeEntry(Exception):
    """An archive member would write outside the destination."""


def _within(dest: str, target: str) -> bool:
    dest_r = os.path.realpath(dest)
    tgt_r = os.path.realpath(target)
    return tgt_r == dest_r or tgt_r.startswith(dest_r + os.sep)


def extract_unsafe(fileobj, dest: str) -> list[str]:
    """DO NOT USE. Joins member names to dest with no confinement check."""
    written = []
    with tarfile.open(fileobj=fileobj) as tf:
        for m in tf.getmembers():
            target = os.path.join(dest, m.name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tf.extractfile(m)
            if src is not None:
                with open(target, "wb") as out:
                    out.write(src.read())
                written.append(m.name)
    return written


def extract_safe(fileobj, dest: str) -> list[str]:
    """Extract only members that stay inside dest; refuse links and traversal."""
    os.makedirs(dest, exist_ok=True)
    written = []
    with tarfile.open(fileobj=fileobj) as tf:
        for m in tf.getmembers():
            if m.issym() or m.islnk():
                raise UnsafeEntry(f"refusing link member: {m.name}")
            if os.path.isabs(m.name):
                raise UnsafeEntry(f"refusing absolute path: {m.name}")
            target = os.path.join(dest, m.name)
            if not _within(dest, target):
                raise UnsafeEntry(f"entry escapes destination: {m.name}")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tf.extractfile(m)
            if src is not None:
                with open(target, "wb") as out:
                    out.write(src.read())
                written.append(m.name)
    return written


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("usage: corral.py ARCHIVE.tar DEST_DIR", file=sys.stderr)
        raise SystemExit(2)
    with open(sys.argv[1], "rb") as fh:
        try:
            print("extracted:", extract_safe(fh, sys.argv[2]))
        except UnsafeEntry as exc:
            print(f"rejected: {exc}")
            raise SystemExit(1)
