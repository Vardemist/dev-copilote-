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
```
