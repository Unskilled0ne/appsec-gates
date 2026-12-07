#!/usr/bin/env python3
"""Two-way proof for relay: a spoofed X-Forwarded-For impersonates an allowlisted
IP under the naive reader and is ignored by the trusted-proxy-aware one, which
still resolves the real client behind a legitimate proxy."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("relay", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "relay.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

ADMIN_ALLOWLIST = {"10.0.0.5"}
TRUSTED_PROXIES = {"10.1.1.1"}

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # Attacker connects directly (peer is their own IP) and forges XFF.
    attacker_peer = "203.0.113.9"
    forged = "10.0.0.5"  # the allowlisted admin IP

    # 1) The attack is real: the naive reader returns the forged allowlisted IP.
    spoofed = m.client_ip_unsafe(forged, attacker_peer)
    check("the attack is real: naive reader returns the forged X-Forwarded-For IP", spoofed == "10.0.0.5")
    check("the attack is real: forged IP passes the admin allowlist", spoofed in ADMIN_ALLOWLIST)

    # 2) The safe reader ignores XFF from an untrusted peer, using the real peer.
    real = m.client_ip_safe(forged, attacker_peer, TRUSTED_PROXIES)
    check("safe reader uses the real peer when XFF is unverifiable", real == attacker_peer)
    check("safe reader's result does NOT pass the admin allowlist", real not in ADMIN_ALLOWLIST)

    # 3) Behind a legitimate trusted proxy, the safe reader resolves the real client.
    legit = m.client_ip_safe("198.51.100.7, 10.1.1.1", peer="10.1.1.1", trusted_proxies=TRUSTED_PROXIES)
    check("safe reader resolves the real client behind a trusted proxy", legit == "198.51.100.7")

    # 4) A chain of trusted proxies is skipped to the first untrusted (real client).
    chain = m.client_ip_safe("198.51.100.7, 10.1.1.1, 10.1.1.2",
                             peer="10.1.1.2", trusted_proxies={"10.1.1.1", "10.1.1.2"})
    check("safe reader skips a chain of trusted proxies to the real client", chain == "198.51.100.7")

    # 5) A forged XFF prepended before the real client is still not trusted as client
    #    (attacker can inject into the chain, but can't move the untrusted boundary past the proxy).
    injected = m.client_ip_safe("10.0.0.5, 198.51.100.7, 10.1.1.1",
                                peer="10.1.1.1", trusted_proxies=TRUSTED_PROXIES)
    check("safe reader returns the right-most untrusted hop, not an injected left entry",
          injected == "198.51.100.7")

    print()
    print("=" * 46)
    print(f" relay x-forwarded-for: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
