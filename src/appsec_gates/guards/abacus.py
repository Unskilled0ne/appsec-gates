#!/usr/bin/env python3
"""abacus - validate quantities before pricing a cart (stop negative-amount abuse).

A business-logic flaw: a checkout sums price x quantity without checking the
quantity. Submit a line with a negative quantity and the "total" drops - an
attacker adds ``{item: gift_card, qty: -5}`` to credit themselves, or drives the
charge to zero. Fractional or absurdly large quantities cause their own damage.
The fix is to require each quantity to be a positive integer within sane bounds
before any arithmetic.

  * price_safe(cart, prices, max_qty)   - rejects non-positive / non-integer /
        over-limit quantities, then totals. Use this.
  * price_unsafe(cart, prices)          - totals whatever is sent; included ONLY
        to demonstrate the abuse in the tests.
"""
from __future__ import annotations


class InvalidQuantity(Exception):
    """A line quantity is not a positive integer within bounds."""


def price_unsafe(cart: list[dict], prices: dict[str, int]) -> int:
    """DO NOT USE. Totals price x quantity with no validation of quantity."""
    return sum(prices[line["item"]] * line["qty"] for line in cart)


def price_safe(cart: list[dict], prices: dict[str, int], max_qty: int = 1000) -> int:
    """Total the cart after validating every quantity is a positive int <= max_qty."""
    total = 0
    for line in cart:
        qty = line["qty"]
        if isinstance(qty, bool) or not isinstance(qty, int):
            raise InvalidQuantity(f"quantity must be an integer: {qty!r}")
        if qty < 1:
            raise InvalidQuantity(f"quantity must be positive: {qty}")
        if qty > max_qty:
            raise InvalidQuantity(f"quantity {qty} exceeds limit {max_qty}")
        total += prices[line["item"]] * qty
    return total


if __name__ == "__main__":
    prices = {"book": 1200, "pen": 150}
    print("total:", price_safe([{"item": "book", "qty": 2}], prices))
