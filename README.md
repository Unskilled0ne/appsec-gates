# appsec-gates

A scanner that finds web and app security bugs in Python code, and 77 small
guards that fix them. Each guard ships with a proof that runs the real attack
against the naive version and shows it failing against the safe one.

- **30 scanner rules**, each tied to the guard that fixes the bug it flags.
- **77 guards**, each proven both ways in CI: the exploit works on the naive
  path and is stopped on the safe path.
- **0 false positives** from the timing-comparison rule across the CPython 3.14
  standard library (605 files), checked while tuning the rules.
- **SARIF output** for GitHub code scanning, and a one-line GitHub Action.

## Scan a project

```
pip install git+https://github.com/Unskilled0ne/appsec-gates
gates scan path/to/project
```

```
app/views.py:41:12: HIGH   AG013 SQL built by string formatting
    fix: see guard 'bind' (CWE-89), `gates show bind`
app/auth.py:88:8: MEDIUM AG014 secret compared with == instead of compare_digest
    fix: see guard 'lockstep' (CWE-208), `gates show lockstep`

2 finding(s) in 57 file(s): 1 high, 1 medium, 0 low
```

`gates show <guard>` prints the guard's source: the unsafe version, the safe
version, and why. Guards can also be imported directly:

```python
from appsec_gates.guards import moat

allowed, reason = moat.is_allowed(user_supplied_url)
if not allowed:
    raise PermissionError(reason)
```

Options worth knowing:

| Flag | Effect |
|---|---|
| `-f sarif -o out.sarif` | SARIF 2.1.0 for code scanning (`json` and `text` also available) |
| `--fail-on high` | exit 1 only on high findings (default `medium`; `never` to report only) |
| `--select AG001,AG013` | report only these rules |
| `--exclude 'migrations/*'` | skip paths; virtualenvs, `node_modules`, build output and minified files are skipped already |

A finding can be silenced on its line with `# gates: ignore[AG013]`. A bare
`# gates: ignore` silences every rule on that line.

## In GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: Unskilled0ne/appsec-gates@v0.1.0
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: appsec-gates.sarif
```

Findings then show up inline on pull requests and in the Security tab.

## What the scanner flags

| Rule | Severity | Flags | Guard |
|---|---|---|---|
| AG001 | high | yaml.load without a safe loader | [`decant`](src/appsec_gates/guards/decant.py) |
| AG002 | high | deserializing with pickle or an equivalent | [`golem`](src/appsec_gates/guards/golem.py) |
| AG003 | high | TLS certificate verification disabled | [`attest`](src/appsec_gates/guards/attest.py) |
| AG004 | high | shell command built from a non-literal | [`cleave`](src/appsec_gates/guards/cleave.py) |
| AG005 | high | eval/exec of a non-literal | [`reckon`](src/appsec_gates/guards/reckon.py) |
| AG006 | medium | security value from the random module | [`entropy`](src/appsec_gates/guards/entropy.py) |
| AG007 | high | JWT decoded without signature or algorithm pinning | [`pinion`](src/appsec_gates/guards/pinion.py) |
| AG008 | high | lxml parser resolving external entities | [`cartouche`](src/appsec_gates/guards/cartouche.py) |
| AG009 | low | stdlib XML parser on possibly untrusted input | [`bellows`](src/appsec_gates/guards/bellows.py) |
| AG010 | medium | tar extraction without a filter | [`holdfast`](src/appsec_gates/guards/holdfast.py) |
| AG011 | medium | Jinja2 environment without autoescape | [`lacquer`](src/appsec_gates/guards/lacquer.py) |
| AG012 | high | template compiled from a non-literal string | [`inert`](src/appsec_gates/guards/inert.py) |
| AG013 | high | SQL built by string formatting | [`bind`](src/appsec_gates/guards/bind.py) |
| AG014 | medium | secret compared with == instead of compare_digest | [`lockstep`](src/appsec_gates/guards/lockstep.py) |
| AG015 | low | uuid1 leaks host MAC and timestamp | [`mint`](src/appsec_gates/guards/mint.py) |
| AG016 | high | AES in ECB mode | [`obscura`](src/appsec_gates/guards/obscura.py) |
| AG017 | high | password hashed with a fast digest | [`brine`](src/appsec_gates/guards/brine.py) |
| AG018 | medium | debug mode enabled on the web app | [`veil`](src/appsec_gates/guards/veil.py) |
| AG019 | medium | redirect target taken from the request | [`tether`](src/appsec_gates/guards/tether.py) |
| AG020 | medium | outbound request to a URL from the request | [`moat`](src/appsec_gates/guards/moat.py) |
| AG021 | medium | filesystem path built from the request | [`bailey`](src/appsec_gates/guards/bailey.py) |
| AG022 | medium | cookie scoped to a parent domain | [`enclave`](src/appsec_gates/guards/enclave.py) |
| AG023 | high | JWT signed with a short literal secret | [`keystone`](src/appsec_gates/guards/keystone.py) |
| AG024 | high | XPath built by string formatting | [`axis`](src/appsec_gates/guards/axis.py) |
| AG025 | high | LDAP filter built by string formatting | [`distil`](src/appsec_gates/guards/distil.py) |
| AG026 | high | bidi or invisible control character in source | [`reveal`](src/appsec_gates/guards/reveal.py) |
| AG027 | medium | secret-named value passed to a logger | [`shroud`](src/appsec_gates/guards/shroud.py) |
| AG028 | medium | request body passed straight into a NoSQL query | [`sieve`](src/appsec_gates/guards/sieve.py) |
| AG029 | medium | file made world-writable | [`cloister`](src/appsec_gates/guards/cloister.py) |
| AG030 | low | client IP read from X-Forwarded-For | [`relay`](src/appsec_gates/guards/relay.py) |

The rules are AST checks with shallow data flow: a value is followed through
straight-line assignments inside one function, and "comes from the request"
means it is read off `request.args`, `.form`, `.json`, `.GET`/`.POST`,
`.query_params`, `.headers` or `.cookies` in that same expression. That keeps the
output short enough to read. It also means the scanner misses bugs where
tainted data crosses function boundaries; use it alongside a full taint
analyser, not instead of one. AG026 (Trojan Source) runs on every text file;
the rest are Python only.

## The guards

`gates list` prints these; `gates show <name>` prints one.

**Injection**

| Guard | Stops | CWE |
|---|---|---|
| [`bind`](src/appsec_gates/guards/bind.py) | SQL injection, via bound parameters | [89](https://cwe.mitre.org/data/definitions/89.html) |
| [`sortie`](src/appsec_gates/guards/sortie.py) | blind-SQLi ordering oracle through ORDER BY | [89](https://cwe.mitre.org/data/definitions/89.html) |
| [`ordinal`](src/appsec_gates/guards/ordinal.py) | ORDER BY injection, via a column allowlist | [89](https://cwe.mitre.org/data/definitions/89.html) |
| [`sieve`](src/appsec_gates/guards/sieve.py) | NoSQL operator injection, by type-checking input | [943](https://cwe.mitre.org/data/definitions/943.html) |
| [`axis`](src/appsec_gates/guards/axis.py) | XPath injection, via bound variables | [643](https://cwe.mitre.org/data/definitions/643.html) |
| [`distil`](src/appsec_gates/guards/distil.py) | LDAP filter injection, via RFC 4515 escaping | [90](https://cwe.mitre.org/data/definitions/90.html) |
| [`cleave`](src/appsec_gates/guards/cleave.py) | OS command injection through a shell | [78](https://cwe.mitre.org/data/definitions/78.html) |
| [`operand`](src/appsec_gates/guards/operand.py) | argument injection, by passing input after -- | [88](https://cwe.mitre.org/data/definitions/88.html) |
| [`reckon`](src/appsec_gates/guards/reckon.py) | eval() injection, via an AST allowlist | [95](https://cwe.mitre.org/data/definitions/95.html) |
| [`inert`](src/appsec_gates/guards/inert.py) | server-side template injection | [1336](https://cwe.mitre.org/data/definitions/1336.html) |
| [`brace`](src/appsec_gates/guards/brace.py) | str.format injection that walks object attributes | [134](https://cwe.mitre.org/data/definitions/134.html) |
| [`splice`](src/appsec_gates/guards/splice.py) | HTTP response splitting through CR/LF in headers | [113](https://cwe.mitre.org/data/definitions/113.html) |
| [`postmark`](src/appsec_gates/guards/postmark.py) | email header injection | [93](https://cwe.mitre.org/data/definitions/93.html) |
| [`scribe`](src/appsec_gates/guards/scribe.py) | log forging through untrusted newlines | [117](https://cwe.mitre.org/data/definitions/117.html) |
| [`quill`](src/appsec_gates/guards/quill.py) | CSV formula injection on export | [1236](https://cwe.mitre.org/data/definitions/1236.html) |

**Output encoding**

| Guard | Stops | CWE |
|---|---|---|
| [`escapement`](src/appsec_gates/guards/escapement.py) | reflected XSS, via output encoding | [79](https://cwe.mitre.org/data/definitions/79.html) |
| [`lacquer`](src/appsec_gates/guards/lacquer.py) | XSS from Jinja2 templates with autoescape off | [79](https://cwe.mitre.org/data/definitions/79.html) |
| [`launder`](src/appsec_gates/guards/launder.py) | stored XSS in rich text, via an nh3 allowlist | [79](https://cwe.mitre.org/data/definitions/79.html) |

**Authentication and sessions**

| Guard | Stops | CWE |
|---|---|---|
| [`warden`](src/appsec_gates/guards/warden.py) | forged OIDC/JWT bearer tokens | [287](https://cwe.mitre.org/data/definitions/287.html) |
| [`pinion`](src/appsec_gates/guards/pinion.py) | unverified JWT signatures and alg confusion | [347](https://cwe.mitre.org/data/definitions/347.html) |
| [`lapse`](src/appsec_gates/guards/lapse.py) | expired JWTs being accepted | [613](https://cwe.mitre.org/data/definitions/613.html) |
| [`consign`](src/appsec_gates/guards/consign.py) | JWT audience confusion between services | [287](https://cwe.mitre.org/data/definitions/287.html) |
| [`keystone`](src/appsec_gates/guards/keystone.py) | HS256 JWTs signed with a guessable secret | [521](https://cwe.mitre.org/data/definitions/521.html) |
| [`rekey`](src/appsec_gates/guards/rekey.py) | session fixation, by rotating the id on login | [384](https://cwe.mitre.org/data/definitions/384.html) |
| [`countersign`](src/appsec_gates/guards/countersign.py) | cross-site request forgery | [352](https://cwe.mitre.org/data/definitions/352.html) |
| [`enclave`](src/appsec_gates/guards/enclave.py) | session cookies leaking across subdomains | [1275](https://cwe.mitre.org/data/definitions/1275.html) |
| [`cadence`](src/appsec_gates/guards/cadence.py) | replayed TOTP codes | [294](https://cwe.mitre.org/data/definitions/294.html) |
| [`fuse`](src/appsec_gates/guards/fuse.py) | replayable and non-expiring password-reset links | [640](https://cwe.mitre.org/data/definitions/640.html) |
| [`mirror`](src/appsec_gates/guards/mirror.py) | user enumeration through login and reset responses | [204](https://cwe.mitre.org/data/definitions/204.html) |
| [`berth`](src/appsec_gates/guards/berth.py) | OAuth authorization-code theft via redirect_uri | [601](https://cwe.mitre.org/data/definitions/601.html) |
| [`ticket`](src/appsec_gates/guards/ticket.py) | tampering with signed capability URLs | [345](https://cwe.mitre.org/data/definitions/345.html) |
| [`notary`](src/appsec_gates/guards/notary.py) | spoofed inbound webhooks | [345](https://cwe.mitre.org/data/definitions/345.html) |

**Access control and business logic**

| Guard | Stops | CWE |
|---|---|---|
| [`warrant`](src/appsec_gates/guards/warrant.py) | IDOR, via object-level authorization | [639](https://cwe.mitre.org/data/definitions/639.html) |
| [`facet`](src/appsec_gates/guards/facet.py) | excessive data exposure in API responses | [213](https://cwe.mitre.org/data/definitions/213.html) |
| [`stencil`](src/appsec_gates/guards/stencil.py) | mass assignment, via a field allowlist | [915](https://cwe.mitre.org/data/definitions/915.html) |
| [`muster`](src/appsec_gates/guards/muster.py) | unsafe reflection in dynamic dispatch | [470](https://cwe.mitre.org/data/definitions/470.html) |
| [`abacus`](src/appsec_gates/guards/abacus.py) | negative-quantity pricing abuse | [840](https://cwe.mitre.org/data/definitions/840.html) |
| [`interlock`](src/appsec_gates/guards/interlock.py) | TOCTOU double-spend in check-then-act | [367](https://cwe.mitre.org/data/definitions/367.html) |

**Crypto and secrets**

| Guard | Stops | CWE |
|---|---|---|
| [`entropy`](src/appsec_gates/guards/entropy.py) | predictable tokens from the random module | [338](https://cwe.mitre.org/data/definitions/338.html) |
| [`mint`](src/appsec_gates/guards/mint.py) | UUIDv1 tokens leaking host MAC and time | [330](https://cwe.mitre.org/data/definitions/330.html) |
| [`lockstep`](src/appsec_gates/guards/lockstep.py) | timing attacks on secret comparison | [208](https://cwe.mitre.org/data/definitions/208.html) |
| [`brine`](src/appsec_gates/guards/brine.py) | weak password hashing, via Argon2id | [916](https://cwe.mitre.org/data/definitions/916.html) |
| [`prehash`](src/appsec_gates/guards/prehash.py) | bcrypt's 72-byte truncation | [916](https://cwe.mitre.org/data/definitions/916.html) |
| [`knead`](src/appsec_gates/guards/knead.py) | unsalted keys derived from passwords | [759](https://cwe.mitre.org/data/definitions/759.html) |
| [`obscura`](src/appsec_gates/guards/obscura.py) | AES-ECB pattern leakage and tampering | [327](https://cwe.mitre.org/data/definitions/327.html) |
| [`winnow`](src/appsec_gates/guards/winnow.py) | passwords that appear in breach corpora | [521](https://cwe.mitre.org/data/definitions/521.html) |
| [`shroud`](src/appsec_gates/guards/shroud.py) | credentials written to logs | [532](https://cwe.mitre.org/data/definitions/532.html) |
| [`cloister`](src/appsec_gates/guards/cloister.py) | secret files readable by group or world | [732](https://cwe.mitre.org/data/definitions/732.html) |

**Files and archives**

| Guard | Stops | CWE |
|---|---|---|
| [`bailey`](src/appsec_gates/guards/bailey.py) | path traversal out of a served root | [22](https://cwe.mitre.org/data/definitions/22.html) |
| [`precinct`](src/appsec_gates/guards/precinct.py) | symlink escapes that beat a lexical path check | [59](https://cwe.mitre.org/data/definitions/59.html) |
| [`vigil`](src/appsec_gates/guards/vigil.py) | symlink clobbering on write | [59](https://cwe.mitre.org/data/definitions/59.html) |
| [`corral`](src/appsec_gates/guards/corral.py) | Zip Slip on archive extraction | [22](https://cwe.mitre.org/data/definitions/22.html) |
| [`holdfast`](src/appsec_gates/guards/holdfast.py) | tar-slip, via the data extraction filter | [22](https://cwe.mitre.org/data/definitions/22.html) |
| [`ration`](src/appsec_gates/guards/ration.py) | decompression bombs | [409](https://cwe.mitre.org/data/definitions/409.html) |
| [`assay`](src/appsec_gates/guards/assay.py) | uploads with a disguised content type | [434](https://cwe.mitre.org/data/definitions/434.html) |

**Parsers and resource limits**

| Guard | Stops | CWE |
|---|---|---|
| [`golem`](src/appsec_gates/guards/golem.py) | pickle deserialization RCE | [502](https://cwe.mitre.org/data/definitions/502.html) |
| [`decant`](src/appsec_gates/guards/decant.py) | YAML deserialization through yaml.load | [502](https://cwe.mitre.org/data/definitions/502.html) |
| [`cartouche`](src/appsec_gates/guards/cartouche.py) | XML external entities (XXE) | [611](https://cwe.mitre.org/data/definitions/611.html) |
| [`bellows`](src/appsec_gates/guards/bellows.py) | XML entity expansion (billion laughs) | [776](https://cwe.mitre.org/data/definitions/776.html) |
| [`plumb`](src/appsec_gates/guards/plumb.py) | deeply nested JSON exhausting the parser | [674](https://cwe.mitre.org/data/definitions/674.html) |
| [`fathom`](src/appsec_gates/guards/fathom.py) | abusively nested GraphQL queries | [770](https://cwe.mitre.org/data/definitions/770.html) |
| [`backstop`](src/appsec_gates/guards/backstop.py) | catastrophic regex backtracking (ReDoS) | [1333](https://cwe.mitre.org/data/definitions/1333.html) |
| [`clamp`](src/appsec_gates/guards/clamp.py) | half-anchored validation regexes | [185](https://cwe.mitre.org/data/definitions/185.html) |
| [`brim`](src/appsec_gates/guards/brim.py) | unbounded request bodies | [770](https://cwe.mitre.org/data/definitions/770.html) |
| [`tranche`](src/appsec_gates/guards/tranche.py) | client-controlled page sizes | [770](https://cwe.mitre.org/data/definitions/770.html) |

**HTTP and network**

| Guard | Stops | CWE |
|---|---|---|
| [`moat`](src/appsec_gates/guards/moat.py) | SSRF to metadata, loopback and private ranges | [918](https://cwe.mitre.org/data/definitions/918.html) |
| [`tether`](src/appsec_gates/guards/tether.py) | open redirects through ?next= | [601](https://cwe.mitre.org/data/definitions/601.html) |
| [`attest`](src/appsec_gates/guards/attest.py) | HTTPS without certificate verification | [295](https://cwe.mitre.org/data/definitions/295.html) |
| [`relay`](src/appsec_gates/guards/relay.py) | client IP spoofing via X-Forwarded-For | [348](https://cwe.mitre.org/data/definitions/348.html) |
| [`anchor`](src/appsec_gates/guards/anchor.py) | password-reset poisoning via the Host header | [644](https://cwe.mitre.org/data/definitions/644.html) |
| [`ephemera`](src/appsec_gates/guards/ephemera.py) | sensitive responses stored in caches | [524](https://cwe.mitre.org/data/definitions/524.html) |
| [`canon`](src/appsec_gates/guards/canon.py) | HTTP parameter pollution | [235](https://cwe.mitre.org/data/definitions/235.html) |
| [`veil`](src/appsec_gates/guards/veil.py) | stack traces and internals in error responses | [209](https://cwe.mitre.org/data/definitions/209.html) |

**Integrity and supply chain**

| Guard | Stops | CWE |
|---|---|---|
| [`touchstone`](src/appsec_gates/guards/touchstone.py) | downloads not checked against a pinned hash | [494](https://cwe.mitre.org/data/definitions/494.html) |
| [`imprint`](src/appsec_gates/guards/imprint.py) | third-party scripts without SRI | [353](https://cwe.mitre.org/data/definitions/353.html) |
| [`vellum`](src/appsec_gates/guards/vellum.py) | undetected edits to an audit log | [117](https://cwe.mitre.org/data/definitions/117.html) |
| [`reveal`](src/appsec_gates/guards/reveal.py) | Trojan Source bidi and invisible characters | [1007](https://cwe.mitre.org/data/definitions/1007.html) |

## Proofs

Every guard has a proof in `tests/proofs/`. A proof is not a unit test of the
happy path: it first shows the attack succeeding against the naive code (the
traversal escapes, the forged token is accepted, the pickle runs a command),
then shows the same input refused by the guard. If the attack stops working on
the naive path, the proof fails, so a proof can't silently pass by testing
nothing.

```
pip install -r requirements-proofs.txt -e .
gates prove            # all 77
gates prove moat bind  # just these
```

The scanner has the same kind of proof in `tests/test_scanner.py`: each rule
must fire on a vulnerable snippet and stay silent on the fixed one, and the
scanner must keep finding the deliberately unsafe half of 24 of the guards.

## History

The guards started as 77 separate repositories, one per bug class. They were
merged here so they can be installed, scanned for and maintained as one tool.

## License

MIT
