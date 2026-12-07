#!/usr/bin/env python3
"""Two-way proof for golem: the pickle RCE is real, and both safe paths refuse
the attacker's payload while round-tripping legitimate data."""
import importlib.util
import os
import pickle
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("golem", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "golem.py"))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    d = tempfile.mkdtemp()
    marker = os.path.join(d, "pwned")

    class Exploit:
        def __reduce__(self):
            return (os.system, (f"touch {marker}",))

    malicious = pickle.dumps(Exploit())

    # 1) The attack is real: raw pickle.loads runs the attacker's code.
    assert not os.path.exists(marker)
    g.UNSAFE_loads(malicious)
    check("the attack is real: pickle.loads executes attacker code", os.path.exists(marker))

    # 2) safe_loads (JSON) cannot execute code and refuses the pickle payload.
    marker2 = os.path.join(d, "pwned2")
    mal2 = pickle.dumps(type("E2", (), {"__reduce__": lambda self: (os.system, (f"touch {marker2}",))})())
    try:
        g.safe_loads(mal2)
        check("safe_loads refuses the pickle payload", False, "(parsed!)")
    except Exception:  # noqa: BLE001
        check("safe_loads refuses the pickle payload", True)
    check("safe_loads did not execute any code", not os.path.exists(marker2))

    # 3) signed_loads rejects an unsigned/attacker payload before unpickling.
    marker3 = os.path.join(d, "pwned3")
    mal3 = pickle.dumps(type("E3", (), {"__reduce__": lambda self: (os.system, (f"touch {marker3}",))})())
    key = b"server-held-signing-key"
    try:
        g.signed_loads(mal3, key)
        check("signed_loads rejects the unsigned attacker payload", False, "(accepted!)")
    except g.BadSignature:
        check("signed_loads rejects the unsigned attacker payload", True)
    check("signed_loads did not execute any code", not os.path.exists(marker3))

    # 4) signed_loads also rejects a payload signed with the wrong key.
    wrong = g.signed_dumps({"x": 1}, b"attacker-key")
    try:
        g.signed_loads(wrong, key)
        check("signed_loads rejects a wrong-key signature", False, "(accepted!)")
    except g.BadSignature:
        check("signed_loads rejects a wrong-key signature", True)

    # 5) Legitimate data round-trips through both safe paths.
    obj = {"user": "alice", "role": "viewer", "ids": [1, 2, 3]}
    check("safe_loads round-trips benign JSON", g.safe_loads(g.safe_dumps(obj)) == obj)
    check("signed_loads round-trips benign signed data", g.signed_loads(g.signed_dumps(obj, key), key) == obj)

    print()
    print("=" * 46)
    print(f" golem deserialization: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
