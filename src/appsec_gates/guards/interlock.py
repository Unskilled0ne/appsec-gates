#!/usr/bin/env python3
"""interlock - make check-then-act atomic, so concurrent requests can't race.

A time-of-check-to-time-of-use (TOCTOU) race: two requests each read a balance,
each sees "enough", and each then subtracts - so a single account is debited
twice (a double-spend / overdraft). The window between the *check* and the *act*
is the bug. The fix is to hold a lock (or use an atomic DB update) so the check
and the act happen as one indivisible step.

  * AccountSafe   - withdraw() takes a lock around check-and-act. Use this.
  * AccountUnsafe  - withdraw() checks then acts with a gap; included ONLY to
        demonstrate the race in the tests (which force the interleaving).
"""
from __future__ import annotations

import threading


class AccountUnsafe:
    """DO NOT USE under concurrency. Check and act are not atomic."""

    def __init__(self, balance: int) -> None:
        self.balance = balance

    def withdraw(self, amount: int, on_check=None) -> bool:
        if self.balance >= amount:          # check
            if on_check is not None:
                on_check()                  # test hook: widen the TOCTOU window
            self.balance -= amount          # act
            return True
        return False


class AccountSafe:
    """Withdraw with a lock, so check-and-act is atomic across threads."""

    def __init__(self, balance: int) -> None:
        self.balance = balance
        self._lock = threading.Lock()

    def withdraw(self, amount: int) -> bool:
        with self._lock:
            if self.balance >= amount:
                self.balance -= amount
                return True
            return False


if __name__ == "__main__":
    acct = AccountSafe(100)
    print("withdraw 60:", acct.withdraw(60), "balance:", acct.balance)
    print("withdraw 60:", acct.withdraw(60), "balance:", acct.balance)
