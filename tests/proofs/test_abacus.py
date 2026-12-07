#!/usr/bin/env python3
"""Two-way proof for abacus: a negative/invalid quantity corrupts the total with
a naive pricer and is rejected by the validating one; benign carts price
correctly."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("abacus", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "abacus.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

PRICES = {"book": 1200, "pen": 150, "giftcard": 5000}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # A cart that uses a negative quantity to credit the attacker.
    abusive = [{"item": "book", "qty": 1}, {"item": "giftcard", "qty": -5}]

    # 1) The attack is real: the naive total goes negative (self-credit).
    total_unsafe = a.price_unsafe(abusive, PRICES)
    check("the attack is real: negative quantity drives the naive total negative",
          total_unsafe == 1200 - 25000 and total_unsafe < 0, f"({total_unsafe})")

    # 2) The validating pricer rejects the negative quantity.
    try:
        a.price_safe(abusive, PRICES)
        check("safe pricer rejects a negative quantity", False, "(it priced it!)")
    except a.InvalidQuantity:
        check("safe pricer rejects a negative quantity", True)

    # 3) Zero, fractional, boolean and over-limit quantities are rejected too.
    for bad in [0, 2.5, True, 10_000]:
        try:
            a.price_safe([{"item": "pen", "qty": bad}], PRICES)
            check(f"safe pricer rejects quantity {bad!r}", False, "(it priced it!)")
        except a.InvalidQuantity:
            check(f"safe pricer rejects quantity {bad!r}", True)

    # 4) A legitimate cart prices correctly on both paths.
    good = [{"item": "book", "qty": 2}, {"item": "pen", "qty": 3}]
    expected = 1200 * 2 + 150 * 3
    check("safe pricer totals a benign cart correctly", a.price_safe(good, PRICES) == expected)
    check("both pricers agree on a benign cart", a.price_unsafe(good, PRICES) == a.price_safe(good, PRICES))

    print()
    print("=" * 46)
    print(f" abacus negative quantity: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
