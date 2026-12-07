#!/usr/bin/env python3
"""Two-way proof for veil: a raw error handler leaks sensitive internals to the
client, while the safe handler returns a generic message with a reference and
keeps the detail in the server log."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("veil", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "veil.py"))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

SENSITIVE = "postgres://admin:s3cret@db.internal:5432/app"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    exc = RuntimeError(f"could not connect to {SENSITIVE}: password authentication failed")

    # 1) The attack is real: the raw handler returns the DSN/credentials.
    leaked = v.client_response_unsafe(exc)
    check("the attack is real: raw handler leaks the connection string to the client",
          SENSITIVE in leaked["error"])
    check("the attack is real: raw handler leaks the embedded password", "s3cret" in leaked["error"])

    # 2) The safe handler returns a generic message with no sensitive detail.
    logs: list[str] = []
    safe = v.client_response(exc, logs)
    check("safe client response is generic", safe["error"] == "An internal error occurred.")
    check("safe client response does not contain the connection string", SENSITIVE not in str(safe))
    check("safe client response does not contain the password", "s3cret" not in str(safe))
    check("safe client response includes a correlation reference", len(safe.get("reference", "")) >= 16)

    # 3) The real detail is captured server-side, keyed by the same reference.
    check("server log captured exactly one detailed entry", len(logs) == 1)
    check("server log contains the sensitive detail (for operators)", SENSITIVE in logs[0])
    check("server log is tagged with the client's reference id", safe["reference"] in logs[0])

    # 4) Two errors get distinct references (so clients can be correlated).
    r2 = v.client_response(exc, logs)
    check("each error gets a distinct reference", r2["reference"] != safe["reference"])

    print()
    print("=" * 46)
    print(f" veil verbose errors: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
