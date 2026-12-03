# SQLite migration recovery

## Version 7 migration guarantees

Migrations from versions 1 through 6 keep their existing steps. Before applying
version 7, ARES commits those steps and creates a uniquely named SQLite backup
in the database's `backups` directory. The backup is checked with SQLite's
`PRAGMA quick_check` before it is accepted, and its path is recorded in the
`migration.v7.backup_path` setting.

The version 7 schema statements and `PRAGMA user_version = 7` run inside one
`BEGIN IMMEDIATE` transaction. They are executed individually; `executescript()`
is not used for this migration because it implicitly commits a pending
transaction. If any statement fails, SQLite rolls the transaction back, the
database remains at version 6, the migration status is marked `failed` when
possible, and the original error is raised. A process interruption can leave
the status as `in_progress`; the schema transaction is still rolled back by
SQLite recovery. A successful migration marks the status `complete` in the
same transaction as the schema change.

ARES never restores a backup automatically. If version 7 failed but the
database has no version 7 tables and reports `user_version = 6`, retry the
migration normally:

```python
storage.migrate()
```

The retry creates a new pre-migration backup and reruns the complete v7
transaction. Earlier backups are retained.

## Explicit recovery for an incomplete schema

If a database has `user_version < 7` but already contains one or more v7
tables, ARES raises `MigrationRecoveryRequired` rather than guessing whether
those objects are safe to reuse or overwriting data. No restore is attempted.
Check the `migration.v7.backup_path` setting and verify that the referenced
backup is the intended pre-v7 database and has `PRAGMA quick_check` result
`ok`. Also verify its `PRAGMA user_version` is 6. Keep a separate copy of the
current database before manual recovery if it contains data that may not be in
that backup.

Only after confirming the current database is in this incomplete state and the
backup is the correct recovery point, explicitly restore it and retry:

```python
from pathlib import Path

backup_path = Path(storage.get_setting("migration.v7.backup_path"))
storage.restore(backup_path)
storage.migrate()
```

`restore()` checks the copied database with `PRAGMA quick_check` and replaces
the database file only after validation succeeds. An invalid backup therefore
does not replace the current file. If there is no verified pre-v7 backup, do
not restore an arbitrary file; preserve both files and investigate their
schema and version before proceeding.

## Version 8 to version 9

Before the v9 schema change, ARES commits the v8 database and creates a
uniquely named, `PRAGMA quick_check`-validated backup. Its path and the
`migration.v9.status=in_progress` marker are committed before migration starts.
The path is recorded in `migration.v9.backup_path`. The RAG tables, indexes,
FTS5 virtual table and triggers, `PRAGMA user_version=9`, and
`migration.v9.status=complete` are applied inside one `BEGIN IMMEDIATE`
transaction. The migration executes statements individually; it does not call
`executescript()` inside this transaction because `executescript()` can commit
pending work implicitly.

If a migration statement fails, ARES rolls back the transaction, records
`migration.v9.status=failed` when possible, and raises the original error. If
the process stops abruptly, SQLite rolls back the open schema transaction; the
status can remain `in_progress`. In either case, check `PRAGMA user_version`
and the v9 table list. A clean v8 state can be retried with `storage.migrate()`;
the retry makes a fresh backup and leaves earlier backup files in place. The
migration never restores a backup automatically. If FTS5 is unavailable, the
v9 schema can still complete without the optional FTS index; lexical search
uses its local fallback.

To confirm the retained recovery point, inspect the path in
`migration.v9.backup_path`, verify its `PRAGMA quick_check` result is `ok`,
and verify that it has `PRAGMA user_version = 8`. Existing knowledge source,
document, version, quarantine, and collection data are not rewritten by v9.
The migration can be retried directly when the active database is still a
valid v8 database with no partial v9 schema objects. If those conditions are
not met, first preserve a copy of the active database and inspect both its
schema and the backup; do not restore unless the active database is confirmed
to need recovery and the backup is confirmed to be the intended v8 recovery
point.

An explicitly verified restore may be performed as follows:

```python
from pathlib import Path

backup_path = Path(storage.get_setting("migration.v9.backup_path"))
storage.restore(backup_path)
storage.migrate()
```

`restore()` copies to a temporary database, checks SQLite integrity, and
replaces the live file only after validation succeeds. Restoring intentionally
returns the whole database to its v8 snapshot and therefore discards any writes
made after that snapshot; retain the current database separately before
restoring if those writes may matter.

## Version 9 to version 10

Version 10 is additive. It creates the analysis observation, evidence, and
immutable report-snapshot tables and their indexes; existing Phase 1–9 records
are not rewritten or deleted. Before applying the migration, ARES creates a
SQLite backup and validates it with `PRAGMA quick_check`. The backup path and
`migration.v10.status=in_progress` marker are persisted before the schema
transaction starts.

The v10 DDL and `PRAGMA user_version=10` execute in one `BEGIN IMMEDIATE`
transaction. If a statement fails, the transaction is rolled back and ARES
records `migration.v10.status=failed` when possible. A sudden process stop can
leave the status `in_progress`; SQLite still rolls back the uncommitted schema
transaction during recovery. ARES never restores a backup automatically.

For a retry, first verify that the active database is a valid v9 database and
that none of the v10 tables exists; then run `storage.migrate()`. A fresh
pre-v10 backup will be made and earlier backups retained. If `user_version < 10`
but one or more v10 tables exist, ARES raises `MigrationRecoveryRequired`
instead of reusing a potentially partial schema. Preserve a separate copy of
the current database, inspect its schema, and verify that the recorded backup
has `PRAGMA quick_check=ok` and `PRAGMA user_version=9`. Restore only if the
active database has been confirmed to require recovery and the backup is
confirmed as the intended v9 recovery point:

```python
from pathlib import Path

backup_path = Path(storage.get_setting("migration.v10.backup_path"))
storage.restore(backup_path)
storage.migrate()
```

`restore()` validates a temporary copy before replacing the active database.
The restore intentionally returns all data to that v9 snapshot; retain the
current database separately if it may contain later writes. If the active
database is a clean v9, prefer retrying the migration rather than restoring.

## Version 10 to version 11

Version 11 adds an observation `content_hash` and changes evidence hashes to
cover their persisted provenance, status, references, and canonical JSON
payload. The migration preserves observation and evidence values, computes
baseline hashes for the existing rows, and sets `user_version=11` in one
`BEGIN IMMEDIATE` transaction. A pre-v11 backup and migration status are
persisted before the transaction. A failure rolls back the added column and
hash updates and records `migration.v11.status=failed` when possible; ARES
never restores the backup automatically.

Before upgrading an existing database, retain its current file and verify the
pre-v11 backup if historical tampering is a concern. The migration must hash
the current stored values and cannot determine whether those values had
already been changed before a baseline existed. If the migration fails,
`migration.v11.status` and `migration.v11.backup_path` record the outcome and
recovery point. A `content_hash` column with `user_version < 11` is treated as
a partial migration and raises `MigrationRecoveryRequired`; preserve the
active database and inspect both it and the backup before any manual recovery.
