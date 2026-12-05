# ARES

ARES (Autonomous Research & Ethical Security) is a local-first, authorization-controlled Bug Bounty research agent.

## Phase 1 status

Phase 1 provides:

- Python package and terminal entry point
- Local SQLite database and migrations
- Audit logging with secret redaction
- Local configuration
- Fail-safe network mode settings
- Ollama/Qwen health checks
- Platform keyring integration
- Installation verification

No external target or security test is executed by Phase 1.

## Phase 2 — Bounty discovery

The discovery subsystem normalizes imported program data, deduplicates entries,
stores source provenance and retrieval timestamps, and keeps a change history in
SQLite. It does not infer that a listed program authorizes any testing.

### Current source support and limitations

- Independent/local JSON feeds are supported for discovery and refresh.
- HackerOne, Bugcrowd, and Intigriti connectors are present but deliberately
  disabled. Publicly documented, authorized researcher-directory API endpoints
  could not be verified for this use. ARES does not scrape platform pages, use
  undocumented endpoints, or authenticate to a private program.
- Each platform has a separate fail-closed connector. Discovering with no
  enabled source reports the disabled sources and returns a non-zero exit code.
- `invitation_valid` is always fail-closed for imported data. A local file cannot
  prove a valid invitation.
- Feed refresh never deletes a program. Only a feed explicitly marked
  `complete_snapshot: true` can mark previously-listed entries `not_listed`;
  their historical data remains in the database.
- `ares start` performs a synchronization immediately and remains running,
  checking for the next scheduled cycle every minute (6 hours by default).
  `ares start --once` performs the startup synchronization and exits.
  `ares sync --watch` also starts an immediate synchronization before watching.
  Stop a foreground watcher with Ctrl+C.
- A failed attempt preserves existing program data and records its result and
  attempt time. The watcher waits for the configured interval before retrying;
  restarting ARES triggers a fresh startup attempt. Pausing suppresses automatic
  startup and scheduled synchronization, but not an explicit `ares sync`.
- Scope, exclusions, and access-rule changes are recorded as
  `scope_changed` history entries and reported prominently after synchronization.
  Always check the current official policy before acting on a program.
- Synchronization reads local files only. It does not make outbound requests,
  even when ARES network mode is `direct` or `tor`.

### Local JSON feed

Register and discover a feed:

```text
ares programs discover --file C:\path\to\programs.json --name my-feed
```

Feed shape:

```json
{
  "complete_snapshot": false,
  "programs": [
    {
      "external_id": "example-program-id",
      "name": "Example Program",
      "company": "Example Company",
      "platform": "independent",
      "official_url": "https://example.org/security",
      "description": "Program description",
      "status": "active",
      "program_type": "bug_bounty",
      "visibility": "public",
      "reward_type": "bounty",
      "min_reward": "100 USD",
      "max_reward": "5000 USD",
      "in_scope": ["app.example.org"],
      "out_of_scope": ["legacy.example.org"],
      "access_conditions": "See official policy",
      "invitation_valid": false,
      "created_at": "2025-01-01",
      "updated_at": "2025-02-01"
    }
  ]
}
```

`name`, `platform`, and `official_url` are required. The platform is one of
`hackerone`, `bugcrowd`, `intigriti`, or `independent`; `official_url` must be
HTTPS. Feeds are limited to 10 MiB and 10,000 entries. The whole feed is rejected
if any entry is malformed, leaving the last good database contents unchanged.
`complete_snapshot` defaults to false. Set it to true only when the feed is a
verified complete listing: missing entries are retained, but marked `not_listed`
and their invitation flag is cleared.

### Discovery and synchronization commands

```text
ares programs discover [--file PATH] [--name NAME]
ares programs list [--platform PLATFORM]
ares programs search QUERY [--platform PLATFORM]
ares programs show PROGRAM_ID
ares programs refresh
ares sync
ares sync status
ares sync history
ares sync config [--interval-hours HOURS]
ares sync pause
ares sync resume
ares sync --watch [--interval-hours HOURS]
ares start [--once]
```

Synchronization defaults to six hours. The interval can be set from 1 to 168
hours. A database lock prevents concurrent synchronizations. Unchanged local
feed content is hashed and skipped; failed imports preserve the last valid data.

Official documentation reviewed:

- [HackerOne API overview](https://api.hackerone.com/)
- [Bugcrowd API authentication and usage](https://docs.bugcrowd.com/api/getting-started/)
- [Intigriti researcher program directory](https://www.intigriti.com/researchers/bug-bounty-programs)

## Phase 3 — Authorized reconnaissance and analysis

Phase 3 adds a fail-closed authorization manager, scoped asset inventory, limited
reconnaissance, local security analysis, evidence storage, risk scoring, and
JSON/Markdown/HTML reports. The SQLite schema migrates to version 5 without
discarding earlier records.

An imported program or scope rule is **not** proof of permission. Review the
current official policy yourself and record that review before ARES will act on
any target:

```text
ares scope rules PROGRAM_ID
ares scope authorize PROGRAM_ID --confirm-policy-review --note "Policy reviewed on YYYY-MM-DD"
```

Private programs additionally require `--invitation-verified`. Active probes
additionally require `--allow-active` when recording the program approval and
`--confirm-active` for each command. These are explicit user attestations; ARES
cannot independently prove that a policy or invitation is valid. Any imported
scope/policy change invalidates the approval fingerprint until the policy is
reviewed and approved again. Exclusions always take priority. Exact host rules
match only that host; `*.example.org` matches subdomains, not the apex.
An HTTP(S) URL scope without an explicit port only authorizes the scheme's
default port; explicit ports are matched exactly.

```text
ares scope check PROGRAM_ID https://app.example.org
ares scope check PROGRAM_ID https://app.example.org --active --confirm-active
ares assets discover PROGRAM_ID
ares assets discover PROGRAM_ID --skip-dns --skip-certificates
ares assets list PROGRAM_ID
ares recon headers PROGRAM_ID https://app.example.org/ --confirm-active
ares recon tls PROGRAM_ID https://app.example.org --confirm-active
ares analyze PROGRAM_ID [--impact-factor FACTOR] [--program-factor FACTOR]
ares report PROGRAM_ID --format json
ares report PROGRAM_ID --format markdown --output report.md
ares report PROGRAM_ID --format html --output report.html
```

Asset discovery performs only scoped system-resolver lookups and public
Certificate Transparency queries (crt.sh); returned names are filtered through
the same authorization rules. DNS answers outside an explicit IP scope are
retained only as out-of-scope inventory and cannot be probed. HTTP inspection is
one `HEAD` request with an allowlist of response headers; it does not follow
redirects, read response bodies, or accept query strings. TLS inspection is one
certificate-validating handshake. Active probes are limited to globally
routable addresses and rate-limited to one request per target/port every
10 seconds. `ares network set offline` disables phase-three active checks and
passive network discovery. No crawling, port scanning, exploit checks,
authentication, file retrieval, data extraction, or destructive testing is
implemented.

Analysis reports possible misconfigurations and observations, not confirmed
vulnerabilities. It stores only selected header/TLS metadata, not response
bodies or cookies. Evidence is local, fingerprint-deduplicated, timestamped,
and linked to a program and asset. Risk scores are estimates from severity,
confidence, exposure, impact, and an explicit program factor; the report records
the rationale. Reports are local outputs only and are never submitted
automatically. See [docs/phase3.md](docs/phase3.md) for the module layout,
limitations, and safe offline test instructions.

## Phase 4 — Vulnerability intelligence

Phase 4 queries public NVD/CVE.org/CISA KEV advisory metadata and correlates it
with cached Phase 3 observations. It requires direct network mode for advisory
downloads; analysis itself is local and requires previously cached advisories.
Product banners alone do not establish vulnerability: only precise documented
product/version matches are marked potential, unknown versions need review, and
clearly non-affected versions are flagged as false positives. Official CVSS is
kept separate from ARES's contextual priority estimate. Human review decisions
are recorded and preserved; analysis never marks a vulnerability validated.

```text
ares intel search nginx [--limit 20]
ares intel cve CVE-2025-12345
ares intel cache
ares intel analyze PROGRAM_ID
ares intel analyze PROGRAM_ID --asset-importance 1.4 --program-factor 1.0
ares intel matches PROGRAM_ID
ares intel review MATCH_ID --status NEEDS_REVIEW --note "Explain the decision"
ares intel history [--program-id PROGRAM_ID]
```

The SQLite schema migrates additively to version 6. Findings remain integrated
with existing JSON/Markdown/HTML reports. See [docs/phase4.md](docs/phase4.md)
for data sources, status semantics, scoring, limitations, and offline tests.

## Phase 5 — collecte locale de connaissances et Knowledge Engine

ARES peut collecter explicitement des documents publics du NVD, CVE.org, CISA
KEV, MITRE ATT&CK et MITRE CWE, les normaliser, conserver leur provenance et
leur historique de versions, et mettre en quarantaine les enregistrements
invalides. Des pages de documentation officielle ou de projets open source
peuvent aussi être enregistrées une par une après vérification humaine de leurs
conditions; ARES vérifie `robots.txt` et ne parcourt pas les sites. La collecte
requiert le mode réseau `direct`; elle n'est pas lancée au démarrage.

```text
ares knowledge status
ares knowledge sources
ares knowledge add-source project-guide https://docs.example.org/security --terms-url https://docs.example.org/terms --terms-reviewed
ares knowledge collect nvd [--limit 100]
ares knowledge index [--source SOURCE]
ares knowledge search [QUERY] [--source SOURCE] [--document-type TYPE]
ares knowledge verify
ares knowledge history
ares knowledge versions DOCUMENT_ID
ares knowledge quarantine
ares knowledge schedule status|enable|disable|run-due
```

`--terms-reviewed` est une attestation explicite avant l'enregistrement;
elle ne prouve pas l'autorisation juridique. La confiance d'une source
personnalisée reste inconnue (`null`) sauf configuration explicite. Les
documents et leurs passages sont non fiables, même si leur origine est
officielle. L'indexation locale est lexicale par défaut et ne nécessite pas
Ollama. Voir [docs/phase5-knowledge-engine.md](docs/phase5-knowledge-engine.md)
pour l'architecture, la provenance, les limites et la configuration Ollama.

Le scheduler est opt-in et `run-due` est une exécution ponctuelle explicite.
Après une panne de collecte, les documents déjà enregistrés sont conservés;
consultez l'historique puis relancez la commande, qui réutilise les clés
d'identité et les hashes pour éviter les doublons. Les sources, limites réseau,
résultats partiels et étapes de récupération sont documentés dans
[docs/phase5-knowledge.md](docs/phase5-knowledge.md).

## Phase 5 — recherche RAG locale

L'index RAG s'appuie sur les documents déjà collectés et versionnés. Il propose
une recherche lexicale/hybride et des réponses avec citations vérifiées; sans
Ollama configuré, la recherche lexicale et les extraits cités restent
disponibles. L'indexation est explicite et ne collecte aucun document.

```text
ares rag status
ares rag index [--source SOURCE]
ares rag search "CVE-2025-12345"
ares rag ask "Question sur les documents locaux" [--no-generate]
ares rag verify
```

Les embeddings Ollama sont facultatifs et nécessitent une configuration
distincte via `ARES_OLLAMA_EMBEDDING_MODEL`. Voir
[docs/phase5-rag.md](docs/phase5-rag.md) pour le classement lexical/hybride,
la fraîcheur, les différences possibles entre sources, les citations et les
garanties de traitement des passages non fiables.

SQLite migrations v7–v11 and manual recovery behavior are documented in
[docs/sqlite-migration-recovery.md](docs/sqlite-migration-recovery.md).

## Phase 5, étape 4 — analyse et corrélation défensives

Le moteur d'analyse normalise les observations Phase 3 ou importées, préserve
leurs preuves, les rapproche des avis CVE en cache et des connaissances/RAG
locaux, puis produit une priorisation expliquée et un rapport traçable.
L'analyse n'effectue aucune requête réseau ni génération Ollama. Une CVE
documentée n'est pas une preuve d'applicabilité; une correspondance de
produit/version étaye une hypothèse sans confirmer l'exploitabilité. Voir
[docs/phase5-analysis.md](docs/phase5-analysis.md) pour le schéma JSON, les
statuts, la formule de risque et les migrations v10/v11.

```text
ares analysis status
ares analysis import PROGRAM_ID --file observations.json
ares analysis run PROGRAM_ID
ares analysis list PROGRAM_ID
ares analysis show OBSERVATION_ID
ares analysis report RUN_ID --format markdown
ares analysis verify
```

## ARES update manager

ARES checks the official repository's stable GitHub Releases on `ares start`
and every 24 hours by default. Change the interval with
`ares update config --interval-hours HOURS`. Checks can be disabled; automatic
installation is disabled unless explicitly enabled. Qwen models are never
replaced automatically.

```text
ares update check
ares update status
ares update download
ares update install
ares update history
ares update rollback
ares update config
ares update config --auto-check disable
ares update config --auto-install enable
```

Downloads are limited to a compatible ARES wheel published as a GitHub Release.
ARES checks the SHA-256 digest returned by GitHub and requires the official
GitHub CLI (`gh`) to verify the wheel's cryptographic provenance against this
repository and the release tag. The wheel is checked for package/version,
Python/platform compatibility, dependencies, and unsafe archive paths before
installation. Missing digests, absent/invalid attestations, incompatible wheels,
missing dependencies, or an unavailable `gh` executable stop the operation.
There is no fallback to unsigned files or unverified sources.

Installation requires an explicitly staged, attested update and a database
backup. `ares update install` asks for confirmation unless `--yes` is supplied.
Automatic installation can only be enabled explicitly; it follows the same
verification and backup checks. When an automatic installation succeeds, ARES
exits with a restart notice so the new code is not used by the old process.
Previous-version rollback is available only if
the currently installed version also has a compatible signed wheel in an
official GitHub Release. Rollback preserves current database data; the
pre-install database backup is retained for manual recovery and is not restored
automatically, to avoid overwriting data created since the update.

The configured repository currently has no published GitHub Release, so no
version is presently available to download or install. Component status reports
the Python dependencies, GitHub CLI, database schema, bundled modules, and local
Qwen model policy. Newer PyPI dependency or GitHub CLI versions are reported but
not installed automatically; update those with their official package manager.
Database migrations run through ARES on startup and are recorded by the schema
version. Qwen remains local and unchanged; check or replace it manually only
after verifying available disk space and compatibility.

## ARES Desktop

ARES Desktop is an optional PySide6 interface for viewing and navigating the
existing ARES data and controlled operations.

```bash
python3 -m pip install -e ".[gui]"
ares-gui
```

The GUI does not create a second database or store API secrets. SQLite is
consulted through read-only connections, and sensitive ARES actions retain the
engine's authorization and confirmation controls.

Documentation:

- [Architecture](docs/gui-architecture.md)
- [Installation](docs/gui-installation.md)
- [Usage](docs/gui-usage.md)
- [Integration](docs/gui-integration.md)

## Development setup

Requires Python 3.13 or newer.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[test]"
pytest
```

## Windows setup

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -e ".[test]"
ares doctor
```

## Commands

```text
ares start
ares status
ares doctor
ares network status
ares network set direct|tor|offline
ares config show
ares programs discover --file programs.json
ares programs list
ares programs search Example
ares programs show 1
ares programs refresh
ares sync
ares sync status
ares sync history
ares sync config --interval-hours 6
ares sync pause
ares sync resume
ares sync --watch
ares update check
ares update status
ares update download
ares update install
ares update history
ares update rollback
ares update config
```


## Phase 7 — intelligence adaptative et missions contrôlées

La Phase 7 ajoute un monitoring CVE public activable, un dashboard en lecture seule,
une mémoire d'expériences persistante, des métriques de retours humains et un
entraînement statistique expérimental. Elle ajoute aussi un premier orchestrateur
de missions Bug Bounty : vérification du programme et du périmètre, inventaire
passif facultatif, analyse locale des preuves existantes et rapport local.
Voir [docs/phase7-learning.md](docs/phase7-learning.md) et
[docs/phase7-missions.md](docs/phase7-missions.md).

```text
ares mission plan PROGRAM_ID
ares mission run PROGRAM_ID
ares mission run PROGRAM_ID --confirm-passive-discovery
```

La découverte passive DNS/Certificate Transparency exige une option explicite.
Aucun test actif de cible n'est lancé par une mission. Les contrôles actifs
restent des commandes séparées avec autorisation et confirmation humaines.
Les APIs chercheurs HackerOne, Bugcrowd et Intigriti sont documentées. Un premier
client Bugcrowd en lecture seule permet de vérifier le jeton et de prévisualiser
les engagements accessibles ; l'import/synchronisation vers le catalogue local et
la récupération des périmètres restent à intégrer. Les connecteurs HackerOne et
Intigriti restent à implémenter. Les jetons sont stockés dans le trousseau du
système d'exploitation, jamais dans le dépôt ou la base SQLite.

```text
ares credentials set bugcrowd
ares credentials status bugcrowd
ares programs api-preview bugcrowd --limit 100
ares credentials delete bugcrowd
```

La prévisualisation est strictement en lecture seule. Elle n'ajoute pas encore
les engagements à la base ARES et ne déclenche aucune reconnaissance.

    ares monitor cve add nginx
    ares monitor cve config --enabled enable --interval-hours 24
    ares monitor cve run-due
    ares dashboard
    ares learning experience list
    ares learning performance
    ares learning train
    ares learning model approve MODEL_VERSION_ID --confirm-human-review

Le monitoring est opt-in. Le modèle statistique reste candidat et n'influence
aucune décision ni action.

## Phase 7 — mémoire de retours et recommandations

La première brique de la Phase 7 ajoute un apprentissage consultatif, déterministe
et local. Les retours sont conservés dans la table SQLite existante
`learning_feedback` : ils ne modifient ni les modèles, ni les permissions, ni
les règles de périmètre.

Exemples :

```bash
ares learning feedback add 12 false_positive --origin analyst --details '{"observation_id":"obs_..."}'
ares learning feedback add 12 severity_correction --origin analyst --confirm-human-review --details '{"observation_id":"obs_...","corrected_severity":"medium"}'
ares learning feedback list --program-id 12
ares learning feedback add 12 recommendation_feedback --origin analyst --confirm-human-review --details '{"assessment":"not_helpful","recommendation_key":"review_conflicting_evidence"}'
ares learning recommend 12 --history-limit 10
ares learning history 12 --limit 10
```

Sans `--confirm-human-review`, un retour reste non validé et n'influence pas les
recommandations. Les recommandations combinent les derniers rapports d'analyse dont
l'empreinte est vérifiée, leurs tendances temporelles et les seuls retours
explicitement validés par un humain. ARES signale les rapports anciens, les
conflits récurrents et les hausses du volume d'observations. Le niveau de
confiance décrit uniquement la quantité et l'intégrité de l'historique disponible ;
ce n'est pas une probabilité qu'une vulnérabilité soit réelle.

Elles sont informatives : ARES n'exécute aucune action, ne modifie aucun périmètre
et ne transforme jamais une suggestion en autorisation.

## Phase 6 — Controlled local workflows (first increment)

The first Phase 6 increment adds a manual, local-only workflow that connects
existing capabilities without introducing new target-side actions:

1. **Preflight** verifies that the program is active, its policy has been
   explicitly reviewed, and the current scope fingerprint still matches.
2. **Analysis** runs the existing local analysis against observations already
   stored for that program.
3. **Report** writes a JSON or Markdown report locally and records its SHA-256
   digest.

Workflow runs and step states are persisted in SQLite schema version 13.
Every run is auditable and can be inspected later. This increment makes no
network requests to targets, does not launch reconnaissance, does not submit
reports, and does not schedule background execution.

Commands:

```text
ares workflow run PROGRAM_ID
ares workflow run PROGRAM_ID --format json --output C:\\reports\\ares.json
ares workflow list [--program-id PROGRAM_ID] [--limit 50]
ares workflow show RUN_ID
```

The program must have an active status and a current human-reviewed scope
approval. A scope change invalidates the approval and causes the workflow to
fail closed. The workflow report is an analysis of locally stored evidence;
it does not assert that a vulnerability is confirmed. Resume, cancellation,
and multi-step active operations are not part of this first increment.


### Bugcrowd Researcher API synchronization

Configure a Bugcrowd researcher token (the complete Authorization value, including its `Token ` prefix) in the operating-system keyring:

```bash
ares credentials set bugcrowd
ares programs api-preview bugcrowd --limit 100
ares programs api-sync bugcrowd
```

The synchronization imports up to 500 engagements and fetches each published scope using the read-only Hacker API. Included and excluded target values are stored separately; VRT exclusions and scope metadata are retained as policy metadata. Programs whose scope is unpublished or redacted are marked `scope_unavailable` and cannot pass ARES authorization checks. Unknown engagement states are not promoted to active. The API does not expose a reliable public/private visibility field, so Bugcrowd programs are imported with unknown visibility and require explicit access confirmation (`ares scope authorize PROGRAM_ID --confirm-policy-review --invitation-verified --note ...`) before they can be used. This is intentionally conservative. No reconnaissance, scanning, or submission is started by synchronization.

The Bugcrowd source is registered as an enabled discovery source after the explicit `api-sync` command, so the existing ARES synchronization watcher can refresh it on subsequent cycles. Synchronization is read-only and bounded to 500 engagements per run; unseen records are never automatically deleted or marked inactive based on a truncated snapshot.
