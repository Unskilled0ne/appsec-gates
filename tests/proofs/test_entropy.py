#!/usr/bin/env python3
"""Two-way proof for entropy: a Mersenne-Twister token stream can be cloned from
observed outputs and its future predicted, while a CSPRNG stream cannot; secure
tokens are well-formed and unique."""
import importlib.util
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("entropy", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "entropy.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: observe 624 MT outputs, clone, predict the next ones.
    victim = random.Random()
    observed = [e.insecure_word(victim) for _ in range(624)]
    clone = e.clone_from_outputs(observed)
    predicted = [clone.getrandbits(32) for _ in range(10)]
    actual = [e.insecure_word(victim) for _ in range(10)]
    check("the attack is real: cloned Mersenne Twister predicts the next 10 outputs exactly",
          predicted == actual)

    # 2) The same attack on a CSPRNG stream does NOT predict the next outputs.
    secure_stream = [secrets_word() for _ in range(624)]
    bogus_clone = e.clone_from_outputs(secure_stream)
    bogus_pred = [bogus_clone.getrandbits(32) for _ in range(10)]
    secure_next = [secrets_word() for _ in range(10)]
    check("CSPRNG stream is not predictable by the same clone attack",
          bogus_pred != secure_next)

    # 3) Secure tokens are well-formed hex of the requested length and unique.
    t = e.secure_token(32)
    check("secure_token returns 64 hex chars for 32 bytes", len(t) == 64 and all(c in "0123456789abcdef" for c in t))
    check("two secure tokens are distinct", e.secure_token(32) != e.secure_token(32))

    # 4) A clone attack needs a full 624-word window (shows what the attacker needs).
    try:
        e.clone_from_outputs(observed[:100])
        check("clone requires a full 624-output window", False, "(accepted short input!)")
    except ValueError:
        check("clone requires a full 624-output window", True)

    print()
    print("=" * 46)
    print(f" entropy csprng: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


def secrets_word():
    import secrets
    return secrets.randbits(32)


if __name__ == "__main__":
    sys.exit(main())
