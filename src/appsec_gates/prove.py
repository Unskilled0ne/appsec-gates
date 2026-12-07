"""Run the two-way proofs: each guard must let the attack through on the naive
path and stop it on the safe one."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

PROOF_DIR = Path(__file__).resolve().parents[2] / "tests" / "proofs"


@dataclass
class ProofResult:
    name: str
    ok: bool
    seconds: float
    output: str


def available() -> list[str]:
    if not PROOF_DIR.is_dir():
        return []
    return sorted(p.stem.removeprefix("test_") for p in PROOF_DIR.glob("test_*.py"))


def run_one(name: str, timeout: int = 300) -> ProofResult:
    script = PROOF_DIR / f"test_{name}.py"
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(script)],
            cwd=PROOF_DIR.parents[1],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        ok, out = proc.returncode == 0, proc.stdout + proc.stderr
    except subprocess.TimeoutExpired as exc:
        ok, out = False, f"timed out after {timeout}s\n{exc.stdout or ''}"
    return ProofResult(name, ok, time.monotonic() - start, out)


def run(names: list[str] | None = None, verbose: bool = False) -> int:
    if not PROOF_DIR.is_dir():
        print("proofs are only available from a source checkout", file=sys.stderr)
        return 2
    known = available()
    selected = names or known
    unknown = sorted(set(selected) - set(known))
    if unknown:
        print(f"unknown guard(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    # cloister asserts the default file mode, which depends on the umask.
    os.umask(0o022)
    failed = []
    for name in selected:
        res = run_one(name)
        print(f"{'PASS' if res.ok else 'FAIL'}  {name:<12} {res.seconds:5.1f}s")
        if verbose or not res.ok:
            print("    " + res.output.rstrip().replace("\n", "\n    "))
        if not res.ok:
            failed.append(name)

    print(f"\n{len(selected) - len(failed)}/{len(selected)} proofs hold")
    if failed:
        print("failed: " + ", ".join(failed))
    return 1 if failed else 0
