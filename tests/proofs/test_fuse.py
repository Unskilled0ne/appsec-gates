#!/usr/bin/env python3
"""Two-way proof for fuse: a naive reset token is reusable and never expires,
while the safe one burns on first use and rejects expired tokens; a fresh token
works exactly once."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fuse", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "fuse.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the naive consumer accepts the same token repeatedly.
    store = m.ResetStore(ttl_seconds=900)
    tok = store.issue("alice", now=0)
    check("the attack is real: naive consume accepts the token the first time",
          store.consume_unsafe(tok) == "alice")
    check("the attack is real: naive consume accepts the SAME token again (replayable)",
          store.consume_unsafe(tok) == "alice")

    # 2) The safe consumer burns the token on first use.
    store2 = m.ResetStore(ttl_seconds=900)
    tok2 = store2.issue("bob", now=1000)
    check("safe consume accepts a fresh token once", store2.consume_safe(tok2, now=1001) == "bob")
    check("safe consume rejects the already-used token", store2.consume_safe(tok2, now=1002) is None)

    # 3) Expiry is enforced.
    store3 = m.ResetStore(ttl_seconds=900)
    tok3 = store3.issue("carol", now=0)
    check("the attack is real: naive consume ignores expiry (stale token still works)",
          store3.consume_unsafe(tok3) == "carol")
    check("safe consume rejects a token past its TTL", store3.consume_safe(tok3, now=901) is None)

    # 4) A token within the TTL is accepted.
    store4 = m.ResetStore(ttl_seconds=900)
    tok4 = store4.issue("dave", now=0)
    check("safe consume accepts a token within the TTL", store4.consume_safe(tok4, now=899) == "dave")

    # 5) An unknown token is rejected.
    check("safe consume rejects an unknown token", m.ResetStore().consume_safe("nope", now=0) is None)

    # 6) Tokens are unpredictable (distinct, long).
    s = m.ResetStore()
    a, b = s.issue("e", now=0), s.issue("f", now=0)
    check("issued tokens are distinct and long", a != b and len(a) >= 32)

    print()
    print("=" * 46)
    print(f" fuse reset token: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
