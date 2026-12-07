#!/usr/bin/env python3
"""consign - verify a JWT's audience (aud), so a token is accepted only by its
intended service.

Several services often share one signing key (or one identity provider). If each
service verifies only the signature and expiry but not the ``aud`` claim, a token
minted for service A - a low-privilege analytics API, say - is accepted by
service B - the admin API - because the signature is valid everywhere. Verifying
that ``aud`` names *this* service stops that token-audience confusion.

  * verify_safe(token, key, audience)   - decode and require aud == audience.
        Use this.
  * verify_unsafe(token, key)           - decode without checking aud; included
        ONLY to demonstrate the cross-service acceptance in the tests.
"""
from __future__ import annotations

import jwt

_ALGS = ["HS256"]


def verify_unsafe(token: str, key: str) -> dict:
    """DO NOT USE. Ignores aud, so any service accepts any service's token."""
    return jwt.decode(token, key, algorithms=_ALGS, options={"verify_aud": False})


def verify_safe(token: str, key: str, audience: str) -> dict:
    """Decode and require the token's aud to equal this service's audience."""
    return jwt.decode(
        token, key, algorithms=_ALGS,
        audience=audience,
        options={"require": ["aud", "exp"]},
    )


if __name__ == "__main__":
    import datetime
    key = "shared-secret"
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    tok = jwt.encode({"sub": "svc", "aud": "service-a", "exp": exp}, key, algorithm="HS256")
    try:
        verify_safe(tok, key, audience="service-b")
    except jwt.InvalidAudienceError:
        print("service-b rejected a service-a token")
