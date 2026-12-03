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
