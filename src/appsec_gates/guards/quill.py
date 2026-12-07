#!/usr/bin/env python3
"""quill - export user data to CSV without spreadsheet formula injection.

CSV injection (a.k.a. formula injection): a cell whose text begins with ``=``,
``+``, ``-``, ``@`` (or a leading tab/CR) is interpreted as a *formula* when the
file is opened in Excel, Sheets or LibreOffice. Attacker-controlled data exported
to CSV - a name, a comment - can therefore run ``=HYPERLINK``/``=cmd|...`` on the
victim's machine. The fix is to neutralize any cell that starts with a formula
trigger before writing it.

  * neutralize(cell)        - prefix a dangerous cell with a single quote.
  * write_csv_safe(rows, fh) - write rows with every cell neutralized. Use this.
  * write_csv_unsafe(rows, fh) - write cells raw; included ONLY to demonstrate
        the injection in the tests.
"""
from __future__ import annotations

import csv
import io

_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def neutralize(cell):
    """Return `cell` safe for CSV: prefix a leading formula trigger with a quote."""
    text = str(cell)
    if text.startswith(_TRIGGERS):
        return "'" + text
    return text


def write_csv_unsafe(rows, fh) -> None:
    """DO NOT USE with untrusted data. Writes cells verbatim."""
    writer = csv.writer(fh)
    for row in rows:
        writer.writerow(row)


def write_csv_safe(rows, fh) -> None:
    """Write rows with every cell neutralized against formula injection."""
    writer = csv.writer(fh)
    for row in rows:
        writer.writerow([neutralize(cell) for cell in row])


def to_string_safe(rows) -> str:
    buf = io.StringIO()
    write_csv_safe(rows, buf)
    return buf.getvalue()


if __name__ == "__main__":
    print(to_string_safe([["name", "note"], ["alice", "=HYPERLINK(\"http://evil\")"]]), end="")
