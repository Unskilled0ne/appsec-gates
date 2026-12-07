#!/usr/bin/env python3
"""operand - keep user input an operand, not an option (argument injection).

Even with shell=False (no shell metacharacter risk), passing user input straight
into a command's argument list is unsafe: a value that starts with '-' is parsed
as an *option*. A user-supplied "filename" of ``--force`` (or ``-rf``, ``--output
/etc/x``) flips a flag or redirects output the caller never intended - argument
injection. The POSIX fix is the ``--`` end-of-options separator: everything after
it is treated as a positional operand, whatever it looks like.

  * build_argv_safe(user_value)    - argv with a '--' separator before the operand.
        Use this (then run with shell=False).
  * build_argv_unsafe(user_value)  - the user value placed directly; included
        ONLY to demonstrate the injection in the tests.

The tests parse these with Python's argparse as a real option-parsing engine.
"""
from __future__ import annotations


def build_argv_unsafe(user_value: str) -> list[str]:
    """DO NOT USE. User value sits where an option could be parsed."""
    return [user_value]


def build_argv_safe(user_value: str) -> list[str]:
    """Place '--' before the operand so it can never be read as an option."""
    return ["--", user_value]


if __name__ == "__main__":
    print("unsafe:", build_argv_unsafe("--force"))
    print("safe:", build_argv_safe("--force"))
