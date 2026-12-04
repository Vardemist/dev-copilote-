# Phase 7 — Controlled Bug Bounty missions

## Purpose

The mission runner connects existing ARES capabilities into one auditable,
repeatable local workflow. It does not claim that a discovered program is
authorized, and it does not turn a recommendation into permission.

## Commands

Inspect a program and the steps ARES is able to run without making target
requests:

```text
ares mission plan PROGRAM_ID
```

Run the local analysis and produce a report:

```text
ares mission run PROGRAM_ID
ares mission run PROGRAM_ID --format json --output reports/program.json
```

To explicitly opt in to passive asset inventory using DNS and public
Certificate Transparency metadata:

```text
ares mission run PROGRAM_ID --confirm-passive-discovery
```

The passive-discovery option makes DNS and public CT lookups only for targets
permitted by the currently approved scope. It does not send requests to
discovered target services. Network mode must be `direct`; otherwise the
asset-discovery component reports that lookups were skipped. DNS and CT results
are inventory leads, not proof that a host is in scope; every candidate is
checked against the current scope before being retained as an in-scope asset.

## Preflight requirements

Before creating a mission run, ARES requires:

- the program exists and has status `active`;
- at least one included scope rule exists;
- a human has recorded review of the official program policy;
- the scope approval fingerprint still matches the current rules;
- a private program has a verified invitation flag.

Any failure stops the workflow before a run is created. A change to included or
excluded scope rules invalidates the approval and requires another human review.

## Execution

The mission uses persisted workflow records and records each stage:

1. `preflight`: verify program status, invitation, current policy approval,
   and scope fingerprint.
2. `asset_inventory` (optional): DNS and Certificate Transparency lookups
   explicitly enabled by `--confirm-passive-discovery`.
3. `analysis`: normalize and analyze evidence already stored in ARES using
   local intelligence and knowledge caches.
4. `report`: write a local JSON or Markdown report and record its SHA-256.

No automatic HTTP HEAD, TLS handshake, crawling, port scan, exploit check,
authentication, file retrieval, or submission is performed. Active checks
remain separate commands and require their own scope authorization and
per-command human confirmation. The workflow never runs active target probes.

An analysis report may contain zero observations if no reconnaissance evidence
has been collected or imported yet. Such a report is not a finding and must not
be interpreted as evidence that the program is secure.

## Program-source status and API integration

Official researcher APIs are documented for all three platforms:

- HackerOne Hacker API: `GET /v1/hackers/programs`, authenticated with the
  researcher's API username and token. Access depends on the account edition.
- Bugcrowd Hacker API: `GET /v1/engagements`, authenticated with a researcher
  token; Bugcrowd requires API access and verified identity.
- Intigriti Researcher API v1: token-authenticated and currently documented as
  beta.

The API references are available at
[HackerOne Hacker API](https://api.hackerone.com/getting-started-hacker-api/),
[Bugcrowd Hacker API](https://docs.bugcrowd.com/hacker-api/getting-started/),
and [Intigriti Researcher API](https://kb.intigriti.com/en/articles/8529303-intigriti-researcher-api).

ARES has not yet implemented these authenticated connectors. It does not scrape
platform websites or guess undocumented endpoints. Until the connector
implementation is completed and tested, the supported intake remains a
user-selected local JSON feed:

```text
ares programs discover --file programs.json --name reviewed-export
ares programs list
ares programs show PROGRAM_ID
```

The feed is an import source, not a proof of permission. Imported private
programs remain blocked until a valid invitation is explicitly verified and
recorded. Before enabling direct platform integration, ARES needs secure token storage,
endpoint and terms verification, pagination/rate-limit handling, response
normalization, and tests using mocked responses. Credentials must never be
placed in a feed file or committed.

## Current boundaries

This increment automates the local preflight, optional passive inventory,
analysis, and report pipeline for an already imported program. It does not yet
discover programs from Bug Bounty platforms automatically, schedule missions,
or autonomously choose and run active tests. Those are separate increments
requiring verified source access and explicit authorization design.
