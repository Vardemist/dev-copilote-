# ARES Phase 3: reconnaissance and security analysis

## What is implemented

Phase 3 extends the existing ARES SQLite schema from version 4 to version 5.
Migrations are additive and retain existing program, scope, finding, evidence,
and report data.

| Module | Responsibility |
| --- | --- |
| `ares.phase3.scope` | Manual policy approval, current-scope fingerprints, exclusions, action allowlist, authorization audit, active confirmation and per-target throttling |
| `ares.phase3.assets` | Declared-scope inventory, scoped DNS answers, public Certificate Transparency names, provenance, confidence, and asset history |
| `ares.phase3.recon` | One approved HTTP `HEAD` or TLS handshake, metadata filtering, observation persistence, and network-boundary checks |
| `ares.phase3.analyzer` | Offline analysis of persisted HTTP/TLS observations into potential findings |
| `ares.phase3.evidence` | Local evidence persistence, sensitive-key filtering, size limits, and stable deduplication |
| `ares.phase3.risk` | Deterministic severity/confidence/exposure/impact/program-factor score and rationale |
| `ares.phase3.reports` | JSON, Markdown, and escaped HTML reports; no platform submission |

Phase 1/2 modules remain in place. The existing program feed synchronizer still
handles only local JSON sources and does not execute feed contents. Scope rules
are imported from those records. A changed scope invalidates the previously
approved fingerprint, and the synchronizer now updates declared assets without
deleting separately discovered assets.

The existing update manager remains a separate mechanism: it checks and installs
an attested ARES release under its existing confirmation/backup policy. It does
not treat program data as software, and does not install modules, connectors,
tools, databases, or AI models.

## Authorization model

1. Import a program using the existing `ares programs discover --file ...`.
2. Inspect its rules with `ares scope rules PROGRAM_ID`.
3. Check the current official program policy and record an explicit local
   approval using `ares scope authorize PROGRAM_ID --confirm-policy-review
   --note "..."`.
4. For a private program, also pass `--invitation-verified`.
5. Only if the current policy permits the limited active checks, also pass
   `--allow-active`.
6. Every active operation separately requires `--confirm-active`.

The approval records a fingerprint of the program state and scope rules. A
changed fingerprint, missing approval, inactive program, missing invitation,
malformed target, or exclusion causes a denial. Any matching exclusion wins.
Patterns support exact hostnames, explicit `*.domain` subdomains, IP literals,
CIDR ranges, HTTP(S) URLs, and URL paths/ports. An HTTP(S) URL scope without an
explicit port is limited to the scheme's default port (80 for HTTP, 443 for
HTTPS); an explicit port is matched exactly. Host-only rules retain hostname
matching independent of URL scheme and port. Wildcards do not include the
apex. Unsupported or malformed patterns do not grant access.

Target actions use a closed allowlist. Active checks require direct network
mode, a human confirmation, a program-level active approval, and a public
address. A target/port can receive at most one active request every 10 seconds;
failed requests consume that interval as well. `ares network set offline`
blocks active requests and suppresses passive network discovery. `tor` mode is
not implemented for these modules and therefore also blocks them rather than
silently using a direct connection.

## Commands

```text
ares scope rules PROGRAM_ID
ares scope authorize PROGRAM_ID --confirm-policy-review --note "Policy reviewed"
ares scope authorize PROGRAM_ID --confirm-policy-review --allow-active --note "Policy permits one-request checks"
ares scope authorize PROGRAM_ID --confirm-policy-review --invitation-verified --note "Policy and invitation checked"
ares scope check PROGRAM_ID TARGET
ares scope check PROGRAM_ID TARGET --active --confirm-active

ares assets discover PROGRAM_ID
ares assets discover PROGRAM_ID --skip-dns --skip-certificates
ares assets list PROGRAM_ID

ares recon headers PROGRAM_ID https://host.example/ --confirm-active
ares recon tls PROGRAM_ID https://host.example --confirm-active
ares analyze PROGRAM_ID
ares analyze PROGRAM_ID --impact-factor 1.2 --program-factor 1.0
ares analyze PROGRAM_ID --program-factor 1.2
ares report PROGRAM_ID --format json
ares report PROGRAM_ID --format markdown --output report.md
ares report PROGRAM_ID --format html --output report.html
```

`ares scope check` is an authorization decision only; it does not make a network
request. `ares assets discover` records declared assets and, unless skipped,
uses the local system resolver and queries the public crt.sh Certificate
Transparency service. Candidate certificate names are individually checked
against the reviewed scope before storage. DNS-returned IPs are marked
out-of-scope unless a literal or CIDR rule permits them.

`ares recon headers` sends one `HEAD` request. It does not follow redirects, read
response bodies, or accept query strings. Only a fixed set of response headers
is retained; cookies, location headers, and arbitrary response data are not.
`ares recon tls` sends one certificate-validating TLS handshake with protocol
negotiation enabled down to TLS 1.0 to detect legacy negotiation. It records
the negotiated version and certificate expiry, but not certificate subject or
issuer. Both active checks use pinned DNS addresses, refuse non-public/mixed
DNS answers, and have bounded timeouts.

`ares analyze` processes stored observations without contacting a target.
Findings are marked `potential`; they are not exploitability confirmations.
Missing response headers can be expected for some applications and routes and
must be interpreted in context. The optional program factor (0.25–2.0) is a
human-selected policy adjustment, and the optional impact factor (0.25–2.0) is
a human assessment. Both default to 1.0; ARES does not parse natural-language
bounty rules to infer a reward or impact modifier.

Evidence and observations are stored in the local database. Only allowlisted
metadata is collected; evidence filters sensitive-looking field names, caps
payload sizes, and deduplicates by a stable fingerprint. Reports include
severity estimate, risk score/rationale, confidence, method, evidence, and
remediation advice. Reports are written locally and never submitted.

## Deliberate limitations

- HackerOne, Bugcrowd, and Intigriti program-directory connectors remain
  disabled, as documented for phase 2. ARES does not scrape platform pages.
- Certificate Transparency lookups need direct network mode and the public crt.sh
  service. They are passive metadata queries, not proof that a returned asset is
  authorized.
- DNS uses the machine's configured resolver; ARES does not perform brute-force
  subdomain enumeration, zone transfers, DNSSEC validation, or active port
  discovery.
- HTTP checks are limited to one `HEAD` request and a fixed header allowlist.
  There is no crawler, directory/file probing, content download, authentication,
  exploit validation, or destructive testing.
- TLS analysis detects the version negotiated by one handshake and near-term
  certificate expiry. It does not enumerate cipher suites or probe arbitrary
  protocol combinations.
- Active probing is blocked for private, loopback, link-local, reserved, and
  mixed public/private DNS answers. Local active-target integration tests are
  therefore not available in this implementation.
- No passive dataset can establish ownership or program authorization; human
  policy review remains required.
- The update manager supports the verified ARES wheel only. Other component
  updates and model changes are reported or documented for manual handling.

## Offline validation

Run the complete test suite with:

```bash
python -m pytest -q
```

Tests use temporary SQLite databases, fictional domains, injected DNS/CT/HTTP
responses, and synthetic observations. They do not contact real targets or
public recon services.
