#!/usr/bin/env python3
"""cleave - run external commands without shell injection.

Building a command by interpolating user input into a string and running it with
``shell=True`` is command injection: metacharacters like ``;`` ``|`` ``$()`` are
interpreted by the shell. Passing an argument vector with ``shell=False`` keeps
user input as inert data - the kernel hands it to the program as a single argv
element, never to a shell.

  * run_safe(args)   - args is a list; no shell is involved. Use this.
  * run_unsafe(cmd)  - cmd is a string run with shell=True; included ONLY to
        demonstrate the injection in the tests. Never build this from untrusted
        input.
"""
from __future__ import annotations

import subprocess


def run_safe(args: list[str]) -> subprocess.CompletedProcess:
    """Run argv with no shell. User input in args stays literal data."""
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise TypeError("run_safe expects a list of string arguments")
    return subprocess.run(args, shell=False, capture_output=True, text=True, check=False)


def run_unsafe(cmd: str) -> subprocess.CompletedProcess:
    """DO NOT USE on untrusted input. shell=True interprets metacharacters."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("usage: cleave.py ARG [ARG ...]", file=sys.stderr)
        raise SystemExit(2)
    result = run_safe(["echo", *sys.argv[1:]])
    sys.stdout.write(result.stdout)
