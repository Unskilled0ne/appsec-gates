from __future__ import annotations

import argparse
import json
import sys
from importlib import metadata
from pathlib import Path

from . import prove
from .catalogue import CATEGORIES, GUARDS
from .scanner import RULES, SEVERITIES, Finding, scan_paths

GUARD_DIR = Path(__file__).resolve().parent / "guards"


def _version() -> str:
    try:
        return metadata.version("appsec-gates")
    except metadata.PackageNotFoundError:
        return "0.0.0+local"


def _text(findings: list[Finding], nfiles: int) -> str:
    out = []
    for f in findings:
        r = f.meta
        g = GUARDS[r.guard]
        detail = f" ({f.detail})" if f.detail else ""
        out.append(f"{f.path}:{f.line}:{f.col}: {r.severity.upper():<6} {r.id} {r.title}{detail}")
        out.append(f"    fix: see guard '{r.guard}' (CWE-{g.cwe}), `gates show {r.guard}`")
    counts = {s: sum(1 for f in findings if f.meta.severity == s) for s in SEVERITIES}
    out.append(
        f"\n{len(findings)} finding(s) in {nfiles} file(s): "
        + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES))
    )
    return "\n".join(out)


def _json(findings: list[Finding]) -> str:
    return json.dumps(
        [
            {
                "rule": f.rule,
                "severity": f.meta.severity,
                "title": f.meta.title,
                "guard": f.meta.guard,
                "cwe": GUARDS[f.meta.guard].cwe,
                "path": f.path,
                "line": f.line,
                "column": f.col,
                "detail": f.detail,
            }
            for f in findings
        ],
        indent=2,
    )


def _uri(path: str) -> str:
    p = Path(path).resolve()
    try:
        return p.relative_to(Path.cwd()).as_posix()
    except ValueError:
        return p.as_uri()


def _sarif(findings: list[Finding]) -> str:
    level = {"high": "error", "medium": "warning", "low": "note"}
    used = sorted({f.rule for f in findings})
    rules = []
    for rid in used:
        r = RULES[rid]
        g = GUARDS[r.guard]
        rules.append({
            "id": rid,
            "name": r.guard,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": f"{r.title}. The '{r.guard}' guard stops {g.stops}."},
            "help": {"text": f"Run `gates show {r.guard}` for the safe pattern and its two-way proof."},
            "defaultConfiguration": {"level": level[r.severity]},
            "properties": {"tags": ["security", f"external/cwe/cwe-{g.cwe}"],
                           "security-severity": {"high": "8.0", "medium": "5.5", "low": "3.0"}[r.severity]},
        })
    results = [
        {
            "ruleId": f.rule,
            "ruleIndex": used.index(f.rule),
            "level": level[f.meta.severity],
            "message": {"text": f.meta.title + (f" ({f.detail})" if f.detail else "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(f.path)},
                    "region": {"startLine": f.line, "startColumn": f.col},
                }
            }],
        }
        for f in findings
    ]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "appsec-gates", "version": _version(),
                                "informationUri": "https://github.com/Unskilled0ne/appsec-gates", "rules": rules}},
            "results": results,
        }],
    }, indent=2)


def cmd_scan(a: argparse.Namespace) -> int:
    findings, nfiles = scan_paths(a.paths, a.exclude)
    if a.min_severity:
        floor = SEVERITIES.index(a.min_severity)
        findings = [f for f in findings if SEVERITIES.index(f.meta.severity) >= floor]
    if a.select:
        wanted = {r.strip() for r in a.select.split(",")}
        findings = [f for f in findings if f.rule in wanted]
    render = {"text": lambda: _text(findings, nfiles), "json": lambda: _json(findings), "sarif": lambda: _sarif(findings)}
    text = render[a.format]()
    if a.output:
        Path(a.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if a.fail_on == "never":
        return 0
    floor = SEVERITIES.index(a.fail_on)
    return 1 if any(SEVERITIES.index(f.meta.severity) >= floor for f in findings) else 0


def cmd_list(a: argparse.Namespace) -> int:
    if a.rules:
        for r in RULES.values():
            print(f"{r.id}  {r.severity:<6} {r.guard:<11} {r.title}")
        return 0
    for cat, title in CATEGORIES.items():
        if a.category and a.category != cat:
            continue
        print(title)
        for g in GUARDS.values():
            if g.category == cat:
                print(f"  {g.name:<12} CWE-{g.cwe:<5} {g.stops}")
        print()
    return 0


def cmd_show(a: argparse.Namespace) -> int:
    g = GUARDS.get(a.guard)
    if g is None:
        print(f"unknown guard: {a.guard}", file=sys.stderr)
        return 2
    path = GUARD_DIR / f"{g.name}.py"
    print(f"{g.name}: stops {g.stops} (CWE-{g.cwe})")
    print(f"import: from appsec_gates.guards import {g.name}")
    print(f"source: {path}\n")
    print(path.read_text(encoding="utf-8"))
    return 0


def cmd_prove(a: argparse.Namespace) -> int:
    return prove.run(a.guards or None, verbose=a.verbose)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gates", description="Find web/app security bugs and the guard that fixes each one.")
    p.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan source for bug patterns")
    s.add_argument("paths", nargs="*", default=["."])
    s.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("-o", "--output", help="write the report to a file")
    s.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="medium",
                   help="exit 1 if a finding at or above this severity exists (default: medium)")
    s.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    s.add_argument("--select", help="comma-separated rule ids to report, e.g. AG001,AG013")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    s.set_defaults(func=cmd_scan)

    ls = sub.add_parser("list", help="list guards, or scanner rules with --rules")
    ls.add_argument("--rules", action="store_true")
    ls.add_argument("--category", choices=list(CATEGORIES))
    ls.set_defaults(func=cmd_list)

    sh = sub.add_parser("show", help="print a guard's source")
    sh.add_argument("guard")
    sh.set_defaults(func=cmd_show)

    pr = sub.add_parser("prove", help="run the two-way proofs (source checkout only)")
    pr.add_argument("guards", nargs="*")
    pr.add_argument("-v", "--verbose", action="store_true")
    pr.set_defaults(func=cmd_prove)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
