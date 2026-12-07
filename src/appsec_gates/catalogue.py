"""Every guard in the package: what it stops, where it lives, and its CWE."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Guard:
    name: str
    category: str
    stops: str
    cwe: int


_G = [
    # Injection
    ("bind", "injection", "SQL injection, via bound parameters", 89),
    ("sortie", "injection", "blind-SQLi ordering oracle through ORDER BY", 89),
    ("ordinal", "injection", "ORDER BY injection, via a column allowlist", 89),
    ("sieve", "injection", "NoSQL operator injection, by type-checking input", 943),
    ("axis", "injection", "XPath injection, via bound variables", 643),
    ("distil", "injection", "LDAP filter injection, via RFC 4515 escaping", 90),
    ("cleave", "injection", "OS command injection through a shell", 78),
    ("operand", "injection", "argument injection, by passing input after --", 88),
    ("reckon", "injection", "eval() injection, via an AST allowlist", 95),
    ("inert", "injection", "server-side template injection", 1336),
    ("brace", "injection", "str.format injection that walks object attributes", 134),
    ("splice", "injection", "HTTP response splitting through CR/LF in headers", 113),
    ("postmark", "injection", "email header injection", 93),
    ("scribe", "injection", "log forging through untrusted newlines", 117),
    ("quill", "injection", "CSV formula injection on export", 1236),
    # Output encoding
    ("escapement", "xss", "reflected XSS, via output encoding", 79),
    ("lacquer", "xss", "XSS from Jinja2 templates with autoescape off", 79),
    ("launder", "xss", "stored XSS in rich text, via an nh3 allowlist", 79),
    # Authentication and sessions
    ("warden", "auth", "forged OIDC/JWT bearer tokens", 287),
    ("pinion", "auth", "unverified JWT signatures and alg confusion", 347),
    ("lapse", "auth", "expired JWTs being accepted", 613),
    ("consign", "auth", "JWT audience confusion between services", 287),
    ("keystone", "auth", "HS256 JWTs signed with a guessable secret", 521),
    ("rekey", "auth", "session fixation, by rotating the id on login", 384),
    ("countersign", "auth", "cross-site request forgery", 352),
    ("enclave", "auth", "session cookies leaking across subdomains", 1275),
    ("cadence", "auth", "replayed TOTP codes", 294),
    ("fuse", "auth", "replayable and non-expiring password-reset links", 640),
    ("mirror", "auth", "user enumeration through login and reset responses", 204),
    ("berth", "auth", "OAuth authorization-code theft via redirect_uri", 601),
    ("ticket", "auth", "tampering with signed capability URLs", 345),
    ("notary", "auth", "spoofed inbound webhooks", 345),
    # Access control and business logic
    ("warrant", "access", "IDOR, via object-level authorization", 639),
    ("facet", "access", "excessive data exposure in API responses", 213),
    ("stencil", "access", "mass assignment, via a field allowlist", 915),
    ("muster", "access", "unsafe reflection in dynamic dispatch", 470),
    ("abacus", "access", "negative-quantity pricing abuse", 840),
    ("interlock", "access", "TOCTOU double-spend in check-then-act", 367),
    # Crypto and secrets
    ("entropy", "crypto", "predictable tokens from the random module", 338),
    ("mint", "crypto", "UUIDv1 tokens leaking host MAC and time", 330),
    ("lockstep", "crypto", "timing attacks on secret comparison", 208),
    ("brine", "crypto", "weak password hashing, via Argon2id", 916),
    ("prehash", "crypto", "bcrypt's 72-byte truncation", 916),
    ("knead", "crypto", "unsalted keys derived from passwords", 759),
    ("obscura", "crypto", "AES-ECB pattern leakage and tampering", 327),
    ("winnow", "crypto", "passwords that appear in breach corpora", 521),
    ("shroud", "crypto", "credentials written to logs", 532),
    ("cloister", "crypto", "secret files readable by group or world", 732),
    # Files and archives
    ("bailey", "files", "path traversal out of a served root", 22),
    ("precinct", "files", "symlink escapes that beat a lexical path check", 59),
    ("vigil", "files", "symlink clobbering on write", 59),
    ("corral", "files", "Zip Slip on archive extraction", 22),
    ("holdfast", "files", "tar-slip, via the data extraction filter", 22),
    ("ration", "files", "decompression bombs", 409),
    ("assay", "files", "uploads with a disguised content type", 434),
    # Parsers and resource limits
    ("golem", "parsing", "pickle deserialization RCE", 502),
    ("decant", "parsing", "YAML deserialization through yaml.load", 502),
    ("cartouche", "parsing", "XML external entities (XXE)", 611),
    ("bellows", "parsing", "XML entity expansion (billion laughs)", 776),
    ("plumb", "parsing", "deeply nested JSON exhausting the parser", 674),
    ("fathom", "parsing", "abusively nested GraphQL queries", 770),
    ("backstop", "parsing", "catastrophic regex backtracking (ReDoS)", 1333),
    ("clamp", "parsing", "half-anchored validation regexes", 185),
    ("brim", "parsing", "unbounded request bodies", 770),
    ("tranche", "parsing", "client-controlled page sizes", 770),
    # HTTP and network
    ("moat", "network", "SSRF to metadata, loopback and private ranges", 918),
    ("tether", "network", "open redirects through ?next=", 601),
    ("attest", "network", "HTTPS without certificate verification", 295),
    ("relay", "network", "client IP spoofing via X-Forwarded-For", 348),
    ("anchor", "network", "password-reset poisoning via the Host header", 644),
    ("ephemera", "network", "sensitive responses stored in caches", 524),
    ("canon", "network", "HTTP parameter pollution", 235),
    ("veil", "network", "stack traces and internals in error responses", 209),
    # Integrity and supply chain
    ("touchstone", "integrity", "downloads not checked against a pinned hash", 494),
    ("imprint", "integrity", "third-party scripts without SRI", 353),
    ("vellum", "integrity", "undetected edits to an audit log", 117),
    ("reveal", "integrity", "Trojan Source bidi and invisible characters", 1007),
]

GUARDS: dict[str, Guard] = {n: Guard(n, c, s, w) for n, c, s, w in _G}

CATEGORIES = {
    "injection": "Injection",
    "xss": "Output encoding",
    "auth": "Authentication and sessions",
    "access": "Access control and business logic",
    "crypto": "Crypto and secrets",
    "files": "Files and archives",
    "parsing": "Parsers and resource limits",
    "network": "HTTP and network",
    "integrity": "Integrity and supply chain",
}
