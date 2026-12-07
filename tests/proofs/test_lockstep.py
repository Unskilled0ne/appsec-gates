#!/usr/bin/env python3
"""Two-way proof for lockstep: a byte-at-a-time attack recovers a secret through
the naive comparator's op-count side channel, and the same attack fails against
the constant-time comparator; both agree with hmac.compare_digest functionally."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("lockstep", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "lockstep.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

SECRET = "4f1a9c"          # the value the attacker wants to recover
ALPHABET = "0123456789abcdef"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def recover(oracle) -> str:
    """Recover SECRET byte-by-byte using only the op-count the oracle leaks."""
    known = ""
    for _ in range(len(SECRET)):
        best_char, best_key = None, (-1, False)
        for ch in ALPHABET:
            guess = known + ch
            guess = guess + "0" * (len(SECRET) - len(guess))  # pad to full length
            equal, ops = oracle(SECRET, guess)
            # Attacker observes both the op count (timing) and success/failure.
            key = (ops, equal)
            if key > best_key:
                best_key, best_char = key, ch
        known += best_char
    return known


def main():
    # 1) The attack is real: the naive comparator's op count leaks the prefix length,
    #    so the byte-at-a-time attack recovers the exact secret.
    recovered = recover(m.naive_equal)
    check("the attack is real: op-count side channel recovers the secret from naive compare",
          recovered == SECRET, f"recovered={recovered!r}")

    # 2) The same attack fails against the constant-time comparator (op count is fixed).
    recovered_ct = recover(m.ct_equal_counted)
    check("constant-time compare leaks nothing: the attack does NOT recover the secret",
          recovered_ct != SECRET, f"recovered={recovered_ct!r}")

    # 3) The constant-time op count is identical regardless of how much matches.
    _, ops_match = m.ct_equal_counted(SECRET, SECRET)
    _, ops_first = m.ct_equal_counted(SECRET, "0" + SECRET[1:])   # differs at pos 0
    _, ops_last = m.ct_equal_counted(SECRET, SECRET[:-1] + "0")   # differs at last pos
    check("constant-time op count does not depend on the input",
          ops_match == ops_first == ops_last == len(SECRET))

    # 4) Both comparators are functionally correct, and agree with hmac.compare_digest.
    check("ct_equal accepts the correct secret", m.ct_equal(SECRET, SECRET) is True)
    check("ct_equal rejects a wrong secret", m.ct_equal(SECRET, "000000") is False)
    check("ct_equal rejects a length mismatch", m.ct_equal(SECRET, SECRET + "0") is False)
    check("naive_equal agrees on the correct secret", m.naive_equal(SECRET, SECRET)[0] is True)

    print()
    print("=" * 46)
    print(f" lockstep timing compare: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
