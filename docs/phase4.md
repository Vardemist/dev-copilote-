# ARES Phase 4: Vulnerability Intelligence

Phase 4 consumes locally stored Phase 3 observations and findings. It does not
send requests to discovered assets and does not validate or exploit CVEs.

## Commands

```text
ares intel search nginx [--limit 20]
ares intel cve CVE-2025-12345
ares intel cache
ares intel analyze PROGRAM_ID
ares intel analyze PROGRAM_ID --asset-importance 1.4 --program-factor 1.0
ares intel matches PROGRAM_ID
ares intel review MATCH_ID --status NEEDS_REVIEW --note "Version evidence is incomplete"
ares intel history [--program-id PROGRAM_ID]
ares report PROGRAM_ID --format json|markdown|html
```

`intel search` queries the NVD keyword API and caches returned advisories.
`intel cve` fetches one advisory from NVD, checks CVE.org's publication state,
and consults CISA KEV. CISA exploitation state is metadata for prioritization,
not proof that an ARES asset is vulnerable. Source requests use HTTPS, bounded
timeouts/response sizes, strict source host validation, and no credentials.
These requests require `ares network` mode `direct`; `offline` and `tor` fail
closed. No API key is required or persisted.

`intel analyze` is a local-only operation. It reads cached NVD data and stored
Phase 3 headers/findings after rechecking the program's approved scope. It will
not fetch advisories implicitly. A product-only banner can create a
`NEEDS_REVIEW` correlation; only a precise product and documented affected
version/range can yield `POTENTIAL`. A clearly non-affected version becomes a
system `FALSE_POSITIVE`. Rejected records and advisories cached for at least 30
days are not presented as potential vulnerabilities. Vendor-specific version
formats that cannot be compared safely require review.

## Interpretation and review

Every match records the system status, confidence, rationale, evidence,
advisory references, fetch time, and risk calculation. The status vocabulary is
`UNVERIFIED`, `POTENTIAL`, `NEEDS_REVIEW`, `VALIDATED`, and `FALSE_POSITIVE`.
Analysis does not overwrite a human decision. `intel review` requires a note;
each decision is retained in an append-only review history.

Official CVSS is stored separately from ARES priority. ARES priority factors
include detection confidence, exposure, asset importance, program context and
CISA KEV status, and are explicitly labelled as a contextual priority estimate,
not CVSS. When no official CVSS is available, no CVSS score is fabricated.
`--asset-importance` and `--program-factor` are human-provided adjustments
(0.25–2.0); both default to a neutral 1.0. Program rules are not parsed into an
inferred risk modifier.

The current CWE catalog is a small, explicit mapping for Phase 3 observation
categories, with a rationale for each association. These associations are
low-confidence hypotheses, not a complete import of MITRE CWE or proof of a
weakness. CVE-to-CWE relationships are emitted only when the NVD record
explicitly names that CWE; otherwise observations may be related only by their
shared asset, with no causal claim.

Phase 3 JSON, Markdown, and HTML reports now include saved intelligence
correlations. They distinguish system status from human review and always say
that correlation does not automatically confirm exploitability. Reports remain
local; ARES never submits them.

## Persistence

SQLite schema version 6 adds:

- `cve_intelligence`: normalized advisory, product/version, official CVSS,
  reference, CWE, CISA KEV and source-fetch metadata.
- `intelligence_runs`: fetch/search/analysis history, including failures.
- `intelligence_matches`: correlated CVE/CWE matches and human decision state.
- `intelligence_reviews`: append-only user review history.
- `intelligence_relations`: per-run, explained graph edges.

The migration is additive. Existing Phase 1–3 records and findings are retained.
The intelligence subsystem uses the existing SQLite audit log for operations.

## Limitations

- NVD keyword search is candidate discovery, not definitive product identity.
  Banner strings are sparse; vendor/product aliases are deliberately narrow.
- Version comparison follows standard version syntax where possible. Unknown
  vendor-specific ordering is never treated as proof of affected status.
- NVD product/version configuration parsing is limited to explicit vulnerable
  CPE entries and stated version bounds. Complex logical conditions are not
  evaluated as a full CPE applicability engine.
- CVE/CWE summaries, affected ranges, and remediation may be incomplete or
  stale. Confirm vendor advisories and current program policy before reporting.
- The CWE catalog is curated for current Phase 3 finding categories, not the
  full MITRE CWE database. It can be expanded using a verified local reference
  data import in a future change.
- A human `VALIDATED` state records the user's review decision; ARES does not
  turn that decision into independent technical confirmation.

## Offline tests

```bash
python -m pytest -q
```

Tests use fake NVD, CVE.org and CISA responses, temporary SQLite databases, and
fictional program assets. They make no external requests.
