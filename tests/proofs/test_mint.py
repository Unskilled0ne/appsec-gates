#!/usr/bin/env python3
"""Two-way proof for mint: a UUIDv1 token leaks the host MAC and creation time and
is time-ordered, while a UUIDv4 token carries neither and is unpredictable."""
import importlib.util
import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mint", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "mint.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

HOST_MAC = 0x02AB_CD12_3456  # the server's MAC an attacker should never learn

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: a v1 token leaks the exact host MAC.
    t1 = m.token_unsafe(node=HOST_MAC)
    check("the attack is real: the host MAC is recoverable from the UUIDv1 token",
          m.recover_node(t1) == HOST_MAC)
    check("the attack is real: the recovered token is UUID version 1", m.version(t1) == 1)
    check("the attack is real: a creation timestamp is recoverable", m.recover_time(t1) > 0)

    # 2) The attack is real: v1 tokens are time-ordered (sequential issuance leaks order).
    ts = [uuid.UUID(m.token_unsafe(node=HOST_MAC)).time for _ in range(20)]
    check("the attack is real: successive UUIDv1 timestamps are non-decreasing (ordered)",
          all(ts[i] <= ts[i + 1] for i in range(len(ts) - 1)))

    # 3) The safe token is version 4.
    s = m.token_safe()
    check("safe token is UUID version 4", m.version(s) == 4)

    # 4) The safe token does NOT embed the host MAC - across many tokens, never.
    safe_nodes = {m.recover_node(m.token_safe()) for _ in range(200)}
    check("safe tokens never expose the real host MAC", HOST_MAC not in safe_nodes)
    check("safe tokens have varied node bits (random, not a fixed MAC)", len(safe_nodes) > 1)

    # 5) Safe tokens are unique and high-entropy (no two collide across many draws).
    many = [m.token_safe() for _ in range(5000)]
    check("safe tokens are all distinct across 5000 draws", len(set(many)) == 5000)

    print()
    print("=" * 46)
    print(f" mint uuid tokens: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
