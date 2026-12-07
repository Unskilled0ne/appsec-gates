#!/usr/bin/env python3
"""mint - mint security tokens from uuid4 / secrets, never uuid1.

A UUIDv1 is built from the host's MAC address and a high-resolution timestamp.
Use it as a password-reset id, an API key or a session token and you leak the
server's MAC and the exact creation time, and you make tokens *ordered* and
partly predictable - an attacker who sees one can narrow down others. A UUIDv4
(or secrets.token_hex) is 122 bits of randomness with none of that structure.

  * token_safe()                 - a random UUIDv4 token string. Use this.
  * token_unsafe(node)           - a UUIDv1 token embedding `node` (the host MAC);
        included ONLY to demonstrate the leakage in the tests.
  * recover_node / recover_time  - pull the MAC and timestamp back out of a v1
        token, as an attacker would.
"""
from __future__ import annotations

import uuid


def token_unsafe(node: int, clock_seq: int | None = None) -> str:
    """DO NOT USE for security tokens. UUIDv1: embeds the host MAC + timestamp."""
    return str(uuid.uuid1(node=node, clock_seq=clock_seq))


def token_safe() -> str:
    """A random UUIDv4 token - no MAC, no timestamp, 122 bits of entropy."""
    return str(uuid.uuid4())


def recover_node(token: str) -> int:
    """The node (MAC) embedded in a UUIDv1 token - trivially extractable."""
    return uuid.UUID(token).node


def recover_time(token: str) -> int:
    """The 60-bit timestamp embedded in a UUIDv1 token."""
    return uuid.UUID(token).time


def version(token: str) -> int:
    return uuid.UUID(token).version


if __name__ == "__main__":
    t = token_unsafe(node=0x001122334455)
    print("leaked MAC:", hex(recover_node(t)))
    print("safe token version:", version(token_safe()))
