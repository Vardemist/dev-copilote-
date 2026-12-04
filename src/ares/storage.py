from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    policy_url TEXT,
    invitation_valid INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'draft',
    retrieved_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    program_id INTEGER NOT NULL,
    asset TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    in_scope INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS scopes (
    id INTEGER PRIMARY KEY,
    program_id INTEGER NOT NULL,
    rule TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    source TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY,
    program_id INTEGER,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    network_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    task_id INTEGER NOT NULL,
    tool TEXT NOT NULL,
    status TEXT NOT NULL,
    authorization_verified INTEGER NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    program_id INTEGER,
    title TEXT NOT NULL,
    severity TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    created_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL,
    platform TEXT,
    status TEXT NOT NULL,
    submitted_at TEXT,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS rewards (
    id INTEGER PRIMARY KEY,
    submission_id INTEGER NOT NULL,
    amount TEXT,
    currency TEXT,
    awarded_at TEXT,
    FOREIGN KEY (submission_id) REFERENCES submissions(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS network_sessions (
    id INTEGER PRIMARY KEY,
    mode TEXT NOT NULL,
    proxy_address TEXT,
    proxy_port INTEGER,
    verified INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    task_id TEXT,
    program TEXT,
    asset TEXT,
    network_mode TEXT,
    tool TEXT,
    authorization_verified INTEGER,
    result TEXT,
    error TEXT
);
"""


class _ClosingConnection(sqlite3.Connection):
    """SQLite connection that releases its file handle after a with block."""

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


class Storage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.connect().close()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.db_path, factory=_ClosingConnection
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def migrate(self) -> int:
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 2:
                _migrate_to_v2(connection)
                version = 2
            if version < 3:
                _migrate_to_v3(connection)
                version = 3
            if version < 4:
                _migrate_to_v4(connection)
                version = 4
            if version < 5:
                _migrate_to_v5(connection)
                version = 5
            if version < 6:
                _migrate_to_v6(connection)
                version = 6
            if version < 7:
                partial_tables = _existing_v7_tables(connection)
                if partial_tables:
                    backup_path = self.get_setting("migration.v7.backup_path")
                    recovery_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        ("migration.v7.status", "recovery_required", recovery_at),
                    )
                    connection.commit()
                    raise MigrationRecoveryRequired(
                        "Found incomplete v7 schema objects "
                        f"({', '.join(partial_tables)}). No automatic restore was "
                        "performed. Verify the recorded pre-migration backup and "
                        "restore it explicitly before retrying"
                        + (f": {backup_path}" if backup_path else ".")
                    )

                # The backup must contain the fully committed v6 schema, not
                # uncommitted changes from the preceding migrations.
                connection.commit()
                backup_dir = self.db_path.parent / "backups"
                pre_migration = self.backup(backup_dir)
                now = datetime.now(timezone.utc).isoformat()
                connection.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET "
                    "value=excluded.value, updated_at=excluded.updated_at",
                    ("migration.v7.backup_path", str(pre_migration), now),
                )
                connection.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET "
                    "value=excluded.value, updated_at=excluded.updated_at",
                    ("migration.v7.status", "in_progress", now),
                )
                connection.commit()

                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v7(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value = ?, updated_at = ? WHERE key = ?",
                        ("complete", completed_at, "migration.v7.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value = ?, updated_at = ? "
                            "WHERE key = ?",
                            ("failed", failed_at, "migration.v7.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v7.status=failed: "
                            f"{status_error}"
                        )
                    raise
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 8:
                connection.commit()
                pre_migration = self.backup(self.db_path.parent / "backups")
                now = datetime.now(timezone.utc).isoformat()
                for key, value in (
                    ("migration.v8.backup_path", str(pre_migration)),
                    ("migration.v8.status", "in_progress"),
                ):
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, value, now),
                    )
                connection.commit()

                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v8(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value = ?, updated_at = ? WHERE key = ?",
                        ("complete", completed_at, "migration.v8.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value = ?, updated_at = ? "
                            "WHERE key = ?",
                            ("failed", failed_at, "migration.v8.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v8.status=failed: "
                            f"{status_error}"
                        )
                    raise
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 9:
                connection.commit()
                pre_migration = self.backup(self.db_path.parent / "backups")
                now = datetime.now(timezone.utc).isoformat()
                for key, value in (
                    ("migration.v9.backup_path", str(pre_migration)),
                    ("migration.v9.status", "in_progress"),
                ):
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, value, now),
                    )
                connection.commit()

                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v9(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value = ?, updated_at = ? WHERE key = ?",
                        ("complete", completed_at, "migration.v9.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value = ?, updated_at = ? "
                            "WHERE key = ?",
                            ("failed", failed_at, "migration.v9.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v9.status=failed: "
                            f"{status_error}"
                        )
                    raise
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 10:
                v10_tables = {
                    "analysis_observations",
                    "analysis_observation_evidence",
                    "analysis_run_snapshots",
                }
                existing_v10_tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                    if row[0] in v10_tables
                }
                if existing_v10_tables:
                    row = connection.execute(
                        "SELECT value FROM settings "
                        "WHERE key='migration.v10.backup_path'"
                    ).fetchone()
                    backup_path = row["value"] if row else None
                    recovery_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        ("migration.v10.status", "recovery_required", recovery_at),
                    )
                    connection.commit()
                    raise MigrationRecoveryRequired(
                        "Found incomplete v10 schema objects "
                        f"({', '.join(sorted(existing_v10_tables))}). No automatic "
                        "restore was performed. Preserve the active database and "
                        "verify the recorded v9 backup before manual recovery"
                        + (f": {backup_path}" if backup_path else ".")
                    )

                connection.commit()
                pre_migration = self.backup(self.db_path.parent / "backups")
                now = datetime.now(timezone.utc).isoformat()
                for key, value in (
                    ("migration.v10.backup_path", str(pre_migration)),
                    ("migration.v10.status", "in_progress"),
                ):
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, value, now),
                    )
                connection.commit()

                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v10(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value = ?, updated_at = ? WHERE key = ?",
                        ("complete", completed_at, "migration.v10.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value = ?, updated_at = ? "
                            "WHERE key = ?",
                            ("failed", failed_at, "migration.v10.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v10.status=failed: "
                            f"{status_error}"
                        )
                    raise
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 11:
                observation_columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(analysis_observations)"
                    )
                }
                if "content_hash" in observation_columns:
                    row = connection.execute(
                        "SELECT value FROM settings "
                        "WHERE key='migration.v11.backup_path'"
                    ).fetchone()
                    backup_path = row["value"] if row else None
                    recovery_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        ("migration.v11.status", "recovery_required", recovery_at),
                    )
                    connection.commit()
                    raise MigrationRecoveryRequired(
                        "Found an incomplete v11 observation integrity migration. "
                        "No automatic restore was performed. Preserve the active "
                        "database and verify the recorded v10 backup before manual "
                        "recovery"
                        + (f": {backup_path}" if backup_path else ".")
                    )

                connection.commit()
                pre_migration = self.backup(self.db_path.parent / "backups")
                now = datetime.now(timezone.utc).isoformat()
                for key, value in (
                    ("migration.v11.backup_path", str(pre_migration)),
                    ("migration.v11.status", "in_progress"),
                ):
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, value, now),
                    )
                connection.commit()

                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v11(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value = ?, updated_at = ? WHERE key = ?",
                        ("complete", completed_at, "migration.v11.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value = ?, updated_at = ? "
                            "WHERE key = ?",
                            ("failed", failed_at, "migration.v11.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v11.status=failed: "
                            f"{status_error}"
                        )
                    raise
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 12:
                source_columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(knowledge_sources)"
                    )
                }
                v12_columns = {"terms_url", "trust_score", "terms_reviewed_at"}
                if source_columns & v12_columns:
                    row = connection.execute(
                        "SELECT value FROM settings "
                        "WHERE key='migration.v12.backup_path'"
                    ).fetchone()
                    backup_path = row["value"] if row else None
                    recovery_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        ("migration.v12.status", "recovery_required", recovery_at),
                    )
                    connection.commit()
                    raise MigrationRecoveryRequired(
                        "Found an incomplete v12 knowledge source policy migration. "
                        "No automatic restore was performed. Preserve the active "
                        "database and verify the recorded v11 backup before manual "
                        "recovery"
                        + (f": {backup_path}" if backup_path else ".")
                    )

                connection.commit()
                pre_migration = self.backup(self.db_path.parent / "backups")
                now = datetime.now(timezone.utc).isoformat()
                for key, value in (
                    ("migration.v12.backup_path", str(pre_migration)),
                    ("migration.v12.status", "in_progress"),
                ):
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, value, now),
                    )
                connection.commit()

                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v12(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value = ?, updated_at = ? WHERE key = ?",
                        ("complete", completed_at, "migration.v12.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value = ?, updated_at = ? "
                            "WHERE key = ?",
                            ("failed", failed_at, "migration.v12.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v12.status=failed: "
                            f"{status_error}"
                        )
                    raise
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version < 13:
                workflow_tables = {"workflow_runs", "workflow_steps"}
                existing_workflow_tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                    if row[0] in workflow_tables
                }
                if existing_workflow_tables:
                    status_row = connection.execute(
                        "SELECT value FROM settings "
                        "WHERE key='migration.v13.status'"
                    ).fetchone()
                    migration_status = status_row["value"] if status_row else None
                    if existing_workflow_tables == workflow_tables and migration_status == "complete":
                        required_columns = {
                            "workflow_runs": {
                                "id", "program_id", "status", "plan_json",
                                "scope_fingerprint", "report_path", "report_hash",
                                "error", "created_at", "updated_at",
                            },
                            "workflow_steps": {
                                "id", "workflow_id", "step_key", "status",
                                "started_at", "completed_at", "result_json", "error",
                            },
                        }
                        schema_is_complete = all(
                            required <= {
                                row["name"] for row in connection.execute(
                                    f"PRAGMA table_info({table})"
                                )
                            }
                            for table, required in required_columns.items()
                        )
                        if schema_is_complete:
                            # A later migration may be retried after its version
                            # marker was deliberately reset for recovery/testing.
                            # Reuse the already completed, validated v13 schema.
                            connection.execute("PRAGMA user_version = 13")
                        else:
                            migration_status = "incomplete_schema"
                    if migration_status != "complete" or existing_workflow_tables != workflow_tables:
                        row = connection.execute(
                            "SELECT value FROM settings "
                            "WHERE key='migration.v13.backup_path'"
                        ).fetchone()
                        backup_path = row["value"] if row else None
                        recovery_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET "
                            "value=excluded.value, updated_at=excluded.updated_at",
                            ("migration.v13.status", "recovery_required", recovery_at),
                        )
                        connection.commit()
                        raise MigrationRecoveryRequired(
                            "Found incomplete v13 workflow schema objects "
                            f"({', '.join(sorted(existing_workflow_tables))}). "
                            "Preserve the active database and verify the recorded "
                            "v12 backup before manual recovery"
                            + (f": {backup_path}" if backup_path else ".")
                        )

                if int(connection.execute("PRAGMA user_version").fetchone()[0]) < 13:
                    connection.commit()
                pre_migration = self.backup(self.db_path.parent / "backups")
                now = datetime.now(timezone.utc).isoformat()
                for key, value in (
                    ("migration.v13.backup_path", str(pre_migration)),
                    ("migration.v13.status", "in_progress"),
                ):
                    connection.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, value, now),
                    )
                connection.commit()
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _migrate_to_v13(connection)
                    completed_at = datetime.now(timezone.utc).isoformat()
                    connection.execute(
                        "UPDATE settings SET value=?, updated_at=? WHERE key=?",
                        ("complete", completed_at, "migration.v13.status"),
                    )
                    connection.commit()
                except Exception as error:
                    if connection.in_transaction:
                        connection.rollback()
                    try:
                        failed_at = datetime.now(timezone.utc).isoformat()
                        connection.execute(
                            "UPDATE settings SET value=?, updated_at=? WHERE key=?",
                            ("failed", failed_at, "migration.v13.status"),
                        )
                        connection.commit()
                    except sqlite3.Error as status_error:
                        connection.rollback()
                        error.add_note(
                            "Could not persist migration.v13.status=failed: "
                            f"{status_error}"
                        )
                    raise
            return int(connection.execute("PRAGMA user_version").fetchone()[0])

    def set_setting(self, key: str, value: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET "
                "value=excluded.value, updated_at=excluded.updated_at",
                (key, value, now),
            )

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT value FROM settings WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else default

    def audit(self, **values: object) -> None:
        columns = (
            "timestamp", "task_id", "program", "asset", "network_mode", "tool",
            "authorization_verified", "result", "error",
        )
        record = {"timestamp": datetime.now(timezone.utc).isoformat(), **values}
        placeholders = ", ".join("?" for _ in columns)
        with self.connect() as connection:
            connection.execute(
                f"INSERT INTO audit_logs ({', '.join(columns)}) "
                f"VALUES ({placeholders})",
                tuple(record.get(column) for column in columns),
            )

    def backup(self, backup_dir: Path) -> Path:
        backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        destination = backup_dir / f"ares-{timestamp}-{uuid.uuid4().hex}.sqlite3"
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".tmp", dir=backup_dir
        )
        os.close(descriptor)
        temporary_path = Path(temporary_name)
        try:
            with closing(sqlite3.connect(self.db_path)) as source:
                with closing(sqlite3.connect(temporary_path)) as target:
                    source.backup(target)
                    target.commit()
                    _check_database_integrity(target)
            os.replace(temporary_path, destination)
        finally:
            temporary_path.unlink(missing_ok=True)
        return destination

    def restore(self, backup_path: Path) -> None:
        backup = backup_path.resolve()
        if not backup.is_file():
            raise FileNotFoundError(backup)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.db_path.name}.", suffix=".restore", dir=self.db_path.parent
        )
        os.close(descriptor)
        temporary_path = Path(temporary_name)
        try:
            with closing(sqlite3.connect(backup)) as source:
                with closing(sqlite3.connect(temporary_path)) as target:
                    source.backup(target)
                    target.commit()
                    _check_database_integrity(target)
            os.replace(temporary_path, self.db_path)
        finally:
            temporary_path.unlink(missing_ok=True)


class MigrationRecoveryRequired(RuntimeError):
    """Raised when an incomplete migration schema requires explicit recovery."""


_V7_TABLES = (
    "knowledge_sources",
    "knowledge_documents",
    "knowledge_chunks",
    "knowledge_embeddings",
    "learning_feedback",
    "learning_experiences",
    "training_datasets",
    "training_runs",
    "model_versions",
    "benchmark_runs",
    "benchmark_results",
    "phase_registry",
    "phase_criteria",
    "phase_test_runs",
    "phase_validations",
    "phase_releases",
    "release_artifacts",
    "release_history",
)


def _existing_v7_tables(connection: sqlite3.Connection) -> list[str]:
    existing = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    return [table for table in _V7_TABLES if table in existing]


def _check_database_integrity(connection: sqlite3.Connection) -> None:
    result = connection.execute("PRAGMA quick_check").fetchone()
    if result is None or result[0] != "ok":
        detail = result[0] if result is not None else "no result"
        raise sqlite3.DatabaseError(f"SQLite integrity check failed: {detail}")


def _execute_sql_script(connection: sqlite3.Connection, script: str) -> None:
    statement = ""
    for line in script.splitlines():
        statement += line + "\n"
        if sqlite3.complete_statement(statement):
            if statement.strip():
                connection.execute(statement)
            statement = ""
    if statement.strip():
        raise sqlite3.ProgrammingError("Incomplete SQL statement in migration script")


def _migrate_to_v2(connection: sqlite3.Connection) -> None:
    columns = {
        "external_id": "TEXT",
        "company": "TEXT",
        "description": "TEXT",
        "program_type": "TEXT",
        "visibility": "TEXT NOT NULL DEFAULT 'unknown'",
        "reward_type": "TEXT",
        "min_reward": "TEXT",
        "max_reward": "TEXT",
        "in_scope_json": "TEXT",
        "out_of_scope_json": "TEXT",
        "access_conditions": "TEXT",
        "source_created_at": "TEXT",
        "source_updated_at": "TEXT",
        "provenance": "TEXT",
        "source_connector": "TEXT",
        "program_key": "TEXT",
        "last_fetched_at": "TEXT",
        "last_successful_sync_at": "TEXT",
    }
    existing = {
        row[1] for row in connection.execute("PRAGMA table_info(programs)")
    }
    for column, declaration in columns.items():
        if column not in existing:
            connection.execute(
                f"ALTER TABLE programs ADD COLUMN {column} {declaration}"
            )
    connection.execute(
        "UPDATE programs SET program_key = 'legacy:' || id WHERE program_key IS NULL"
    )
    connection.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_programs_program_key "
        "ON programs(program_key)"
    )
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS discovery_sources (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_uri TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1,
            added_at TEXT NOT NULL,
            last_attempt_at TEXT,
            last_success_at TEXT,
            last_status TEXT,
            last_error TEXT,
            last_content_hash TEXT
        );
        CREATE TABLE IF NOT EXISTS program_history (
            id INTEGER PRIMARY KEY,
            program_id INTEGER NOT NULL,
            changed_at TEXT NOT NULL,
            change_type TEXT NOT NULL,
            snapshot_json TEXT NOT NULL,
            provenance TEXT NOT NULL,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE RESTRICT
        );
        CREATE INDEX IF NOT EXISTS idx_program_history_program_changed
            ON program_history(program_id, changed_at);
        CREATE TABLE IF NOT EXISTS source_programs (
            source_id INTEGER NOT NULL,
            program_id INTEGER NOT NULL,
            PRIMARY KEY(source_id, program_id),
            FOREIGN KEY (source_id) REFERENCES discovery_sources(id) ON DELETE CASCADE,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE RESTRICT
        );
        CREATE TABLE IF NOT EXISTS sync_runs (
            id INTEGER PRIMARY KEY,
            source_name TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            status TEXT NOT NULL,
            discovered INTEGER NOT NULL DEFAULT 0,
            inserted INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL DEFAULT 0,
            unchanged INTEGER NOT NULL DEFAULT 0,
            error TEXT
        );
        CREATE TABLE IF NOT EXISTS sync_locks (
            name TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            acquired_at TEXT NOT NULL
        );
        """
    )
    connection.execute("PRAGMA user_version = 2")


def _migrate_to_v3(connection: sqlite3.Connection) -> None:
    columns = {
        row[1] for row in connection.execute("PRAGMA table_info(sync_runs)")
    }
    if "scope_changes" not in columns:
        connection.execute(
            "ALTER TABLE sync_runs ADD COLUMN scope_changes INTEGER NOT NULL DEFAULT 0"
        )
    connection.execute("PRAGMA user_version = 3")


def _migrate_to_v4(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS update_history (
            id INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            current_version TEXT NOT NULL,
            target_version TEXT,
            status TEXT NOT NULL,
            release_url TEXT,
            changelog TEXT,
            asset_name TEXT,
            asset_path TEXT,
            digest TEXT,
            backup_path TEXT,
            error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_update_history_timestamp
            ON update_history(timestamp);
        """
    )
    connection.execute("PRAGMA user_version = 4")


def _migrate_to_v5(connection: sqlite3.Connection) -> None:
    asset_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(assets)")
    }
    for column, declaration in {
        "confidence": "REAL NOT NULL DEFAULT 1.0",
        "provenance": "TEXT",
        "first_seen_at": "TEXT",
        "last_seen_at": "TEXT",
        "metadata_json": "TEXT",
        "asset_state": "TEXT NOT NULL DEFAULT 'active'",
    }.items():
        if column not in asset_columns:
            connection.execute(
                f"ALTER TABLE assets ADD COLUMN {column} {declaration}"
            )
    connection.execute(
        "UPDATE assets SET first_seen_at=created_at "
        "WHERE first_seen_at IS NULL"
    )
    connection.execute(
        "UPDATE assets SET last_seen_at=created_at WHERE last_seen_at IS NULL"
    )

    finding_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(findings)")
    }
    for column, declaration in {
        "finding_key": "TEXT",
        "asset_id": "INTEGER REFERENCES assets(id) ON DELETE SET NULL",
        "category": "TEXT",
        "description": "TEXT",
        "detection_method": "TEXT",
        "confidence": "REAL",
        "recommendation": "TEXT",
        "risk_score": "REAL",
        "risk_level": "TEXT",
        "risk_rationale": "TEXT",
    }.items():
        if column not in finding_columns:
            connection.execute(
                f"ALTER TABLE findings ADD COLUMN {column} {declaration}"
            )

    evidence_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(evidence)")
    }
    for column, declaration in {
        "program_id": "INTEGER REFERENCES programs(id) ON DELETE SET NULL",
        "asset_id": "INTEGER REFERENCES assets(id) ON DELETE SET NULL",
        "source": "TEXT",
        "observed_at": "TEXT",
        "fingerprint": "TEXT",
    }.items():
        if column not in evidence_columns:
            connection.execute(
                f"ALTER TABLE evidence ADD COLUMN {column} {declaration}"
            )
    connection.executescript(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_finding_key
            ON findings(finding_key) WHERE finding_key IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_findings_program_asset
            ON findings(program_id, asset_id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_fingerprint
            ON evidence(finding_id, fingerprint) WHERE fingerprint IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_assets_program_asset
            ON assets(program_id, asset);
        CREATE TABLE IF NOT EXISTS program_authorizations (
            program_id INTEGER PRIMARY KEY,
            scope_fingerprint TEXT NOT NULL,
            approved_at TEXT NOT NULL,
            approved_by TEXT NOT NULL,
            policy_reviewed INTEGER NOT NULL,
            active_allowed INTEGER NOT NULL DEFAULT 0,
            invitation_verified INTEGER NOT NULL DEFAULT 0,
            note TEXT NOT NULL,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS asset_history (
            id INTEGER PRIMARY KEY,
            asset_id INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            provenance TEXT NOT NULL,
            details_json TEXT NOT NULL,
            FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_asset_history_asset_observed
            ON asset_history(asset_id, observed_at);
        CREATE TABLE IF NOT EXISTS recon_observations (
            id INTEGER PRIMARY KEY,
            program_id INTEGER NOT NULL,
            asset_id INTEGER NOT NULL,
            observation_type TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            source TEXT NOT NULL,
            data_json TEXT NOT NULL,
            fingerprint TEXT NOT NULL UNIQUE,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE,
            FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_recon_observations_program_asset
            ON recon_observations(program_id, asset_id, observed_at);
        CREATE TABLE IF NOT EXISTS active_probe_rate_limits (
            program_id INTEGER NOT NULL,
            target_key TEXT NOT NULL,
            last_started_at TEXT NOT NULL,
            PRIMARY KEY(program_id, target_key),
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE
        );
        """
    )
    connection.execute("PRAGMA user_version = 5")


def _migrate_to_v6(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS cve_intelligence (
            cve_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            description TEXT NOT NULL,
            published_at TEXT,
            modified_at TEXT,
            products_json TEXT NOT NULL,
            cvss_json TEXT NOT NULL,
            references_json TEXT NOT NULL,
            kev_json TEXT NOT NULL,
            weakness_ids_json TEXT NOT NULL,
            source_metadata_json TEXT NOT NULL DEFAULT '{}',
            fetched_at TEXT NOT NULL,
            source_hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cve_intelligence_modified
            ON cve_intelligence(modified_at);
        CREATE TABLE IF NOT EXISTS intelligence_runs (
            id INTEGER PRIMARY KEY,
            program_id INTEGER,
            operation TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            duration_ms INTEGER,
            status TEXT NOT NULL,
            records INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_intelligence_runs_program
            ON intelligence_runs(program_id, started_at);
        CREATE TABLE IF NOT EXISTS intelligence_matches (
            id INTEGER PRIMARY KEY,
            match_key TEXT NOT NULL UNIQUE,
            program_id INTEGER NOT NULL,
            asset_id INTEGER,
            finding_id INTEGER,
            cve_id TEXT,
            cwe_id TEXT,
            match_type TEXT NOT NULL,
            system_status TEXT NOT NULL,
            confidence REAL NOT NULL,
            rationale_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            risk_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            decision_status TEXT,
            reviewer_note TEXT,
            reviewed_at TEXT,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE,
            FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL,
            FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL,
            FOREIGN KEY (cve_id) REFERENCES cve_intelligence(cve_id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_intelligence_matches_program
            ON intelligence_matches(program_id, asset_id);
        CREATE TABLE IF NOT EXISTS intelligence_reviews (
            id INTEGER PRIMARY KEY,
            match_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            note TEXT NOT NULL,
            reviewed_at TEXT NOT NULL,
            FOREIGN KEY (match_id) REFERENCES intelligence_matches(id)
                ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_intelligence_reviews_match
            ON intelligence_reviews(match_id, reviewed_at);
        CREATE TABLE IF NOT EXISTS intelligence_relations (
            id INTEGER PRIMARY KEY,
            run_id INTEGER NOT NULL,
            source_match_id INTEGER NOT NULL,
            target_match_id INTEGER NOT NULL,
            relation_type TEXT NOT NULL,
            rationale TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES intelligence_runs(id) ON DELETE CASCADE,
            FOREIGN KEY (source_match_id) REFERENCES intelligence_matches(id)
                ON DELETE CASCADE,
            FOREIGN KEY (target_match_id) REFERENCES intelligence_matches(id)
                ON DELETE CASCADE,
            UNIQUE(run_id, source_match_id, target_match_id, relation_type)
        );
        """
    )
    run_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(intelligence_runs)")
    }
    if "duration_ms" not in run_columns:
        connection.execute("ALTER TABLE intelligence_runs ADD COLUMN duration_ms INTEGER")
    cve_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(cve_intelligence)")
    }
    if "source_metadata_json" not in cve_columns:
        connection.execute(
            "ALTER TABLE cve_intelligence ADD COLUMN source_metadata_json "
            "TEXT NOT NULL DEFAULT '{}'"
        )
    connection.execute("PRAGMA user_version = 6")


def _migrate_to_v7(connection: sqlite3.Connection) -> None:
    _execute_sql_script(
        connection,
        """
        CREATE TABLE IF NOT EXISTS knowledge_sources (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_uri TEXT NOT NULL,
            license TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            schedule TEXT,
            last_attempt_at TEXT,
            last_success_at TEXT,
            last_status TEXT,
            last_error TEXT,
            last_content_hash TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(name, source_uri)
        );
        CREATE TABLE IF NOT EXISTS knowledge_documents (
            id INTEGER PRIMARY KEY,
            source_id INTEGER,
            external_id TEXT,
            title TEXT,
            text TEXT NOT NULL,
            publication_at TEXT,
            retrieved_at TEXT NOT NULL,
            version TEXT,
            license TEXT,
            fingerprint TEXT NOT NULL UNIQUE,
            origin_uri TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            obsolete INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (source_id) REFERENCES knowledge_sources(id)
                ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS knowledge_chunks (
            id INTEGER PRIMARY KEY,
            document_id INTEGER NOT NULL,
            chunk_index INTEGER NOT NULL,
            text TEXT NOT NULL,
            category TEXT,
            technology TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (document_id) REFERENCES knowledge_documents(id)
                ON DELETE CASCADE,
            UNIQUE(document_id, chunk_index)
        );
        CREATE TABLE IF NOT EXISTS knowledge_embeddings (
            id INTEGER PRIMARY KEY,
            chunk_id INTEGER NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            dimensions INTEGER NOT NULL,
            vector_json TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (chunk_id) REFERENCES knowledge_chunks(id)
                ON DELETE CASCADE,
            UNIQUE(chunk_id, provider, model, fingerprint)
        );
        CREATE INDEX IF NOT EXISTS idx_knowledge_documents_external
            ON knowledge_documents(external_id);
        CREATE INDEX IF NOT EXISTS idx_knowledge_documents_fingerprint
            ON knowledge_documents(fingerprint);
        CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_category
            ON knowledge_chunks(category);

        CREATE TABLE IF NOT EXISTS learning_feedback (
            id INTEGER PRIMARY KEY,
            feedback_type TEXT NOT NULL,
            origin TEXT NOT NULL,
            validation_level TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS learning_experiences (
            id INTEGER PRIMARY KEY,
            experience_type TEXT NOT NULL,
            description TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            validated INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS training_datasets (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            fingerprint TEXT NOT NULL UNIQUE,
            manifest_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS training_runs (
            id INTEGER PRIMARY KEY,
            dataset_id INTEGER,
            run_type TEXT NOT NULL,
            base_model TEXT,
            status TEXT NOT NULL,
            configuration_json TEXT NOT NULL,
            metrics_json TEXT NOT NULL DEFAULT '{}',
            started_at TEXT NOT NULL,
            completed_at TEXT,
            error TEXT,
            FOREIGN KEY (dataset_id) REFERENCES training_datasets(id)
                ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS model_versions (
            id INTEGER PRIMARY KEY,
            identifier TEXT NOT NULL,
            version TEXT NOT NULL,
            provider TEXT NOT NULL,
            configuration_json TEXT NOT NULL,
            evaluation_json TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL,
            activated_at TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(identifier, version)
        );

        CREATE TABLE IF NOT EXISTS benchmark_runs (
            id INTEGER PRIMARY KEY,
            benchmark_key TEXT NOT NULL,
            model_identifier TEXT,
            model_version TEXT,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            report_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS benchmark_results (
            id INTEGER PRIMARY KEY,
            benchmark_run_id INTEGER NOT NULL,
            metric TEXT NOT NULL,
            value REAL,
            threshold REAL,
            passed INTEGER,
            details_json TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (benchmark_run_id) REFERENCES benchmark_runs(id)
                ON DELETE CASCADE,
            UNIQUE(benchmark_run_id, metric)
        );

        CREATE TABLE IF NOT EXISTS phase_registry (
            id INTEGER PRIMARY KEY,
            phase_key TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            description TEXT NOT NULL,
            dependencies_json TEXT NOT NULL DEFAULT '[]',
            features_json TEXT NOT NULL DEFAULT '[]',
            success_criteria_json TEXT NOT NULL DEFAULT '[]',
            associated_tests_json TEXT NOT NULL DEFAULT '[]',
            state TEXT NOT NULL,
            git_commit TEXT,
            published_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS phase_criteria (
            id INTEGER PRIMARY KEY,
            phase_id INTEGER NOT NULL,
            criterion_key TEXT NOT NULL,
            description TEXT NOT NULL,
            required INTEGER NOT NULL DEFAULT 1,
            UNIQUE(phase_id, criterion_key),
            FOREIGN KEY (phase_id) REFERENCES phase_registry(id)
                ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS phase_test_runs (
            id INTEGER PRIMARY KEY,
            phase_id INTEGER,
            test_suite TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            report_path TEXT,
            summary_json TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (phase_id) REFERENCES phase_registry(id)
                ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS phase_validations (
            id INTEGER PRIMARY KEY,
            phase_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            report_json TEXT NOT NULL,
            report_path TEXT,
            validated_at TEXT NOT NULL,
            validator TEXT NOT NULL,
            FOREIGN KEY (phase_id) REFERENCES phase_registry(id)
                ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS phase_releases (
            id INTEGER PRIMARY KEY,
            phase_id INTEGER NOT NULL,
            release_type TEXT NOT NULL,
            version TEXT NOT NULL,
            state TEXT NOT NULL,
            authorization TEXT,
            authorized_by TEXT,
            authorized_at TEXT,
            git_tag TEXT,
            changelog_path TEXT,
            manifest_path TEXT,
            test_report_path TEXT,
            created_at TEXT NOT NULL,
            published_at TEXT,
            FOREIGN KEY (phase_id) REFERENCES phase_registry(id)
                ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS release_artifacts (
            id INTEGER PRIMARY KEY,
            release_id INTEGER NOT NULL,
            artifact_path TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (release_id) REFERENCES phase_releases(id)
                ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS release_history (
            id INTEGER PRIMARY KEY,
            release_id INTEGER,
            event_type TEXT NOT NULL,
            event_data_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            FOREIGN KEY (release_id) REFERENCES phase_releases(id)
                ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_phase_registry_state
            ON phase_registry(state);
        CREATE INDEX IF NOT EXISTS idx_phase_test_runs_phase
            ON phase_test_runs(phase_id, started_at);
        CREATE INDEX IF NOT EXISTS idx_phase_validations_phase
            ON phase_validations(phase_id, validated_at);
        CREATE INDEX IF NOT EXISTS idx_phase_releases_phase
            ON phase_releases(phase_id, created_at);
        """
    )
    connection.execute("PRAGMA user_version = 7")


def _migrate_to_v8(connection: sqlite3.Connection) -> None:
    from .knowledge.hashing import normalized_content_hash

    columns = {
        row[1] for row in connection.execute("PRAGMA table_info(knowledge_documents)")
    }
    new_columns = {
        "document_type": "TEXT",
        "description": "TEXT",
        "canonical_url": "TEXT",
        "modified_at": "TEXT",
        "content_hash": "TEXT",
        "confidence": "REAL",
        "verification_status": "TEXT NOT NULL DEFAULT 'unverified'",
        "last_verified_at": "TEXT",
        "schema_version": "INTEGER NOT NULL DEFAULT 1",
    }
    for column, declaration in new_columns.items():
        if column not in columns:
            connection.execute(
                f"ALTER TABLE knowledge_documents ADD COLUMN {column} {declaration}"
            )

    connection.execute(
        "UPDATE knowledge_documents SET canonical_url = origin_uri "
        "WHERE canonical_url IS NULL"
    )
    connection.execute(
        "UPDATE knowledge_documents SET content_hash = fingerprint "
        "WHERE content_hash IS NULL"
    )
    _execute_sql_script(
        connection,
        """
        CREATE TABLE IF NOT EXISTS knowledge_document_versions (
            id INTEGER PRIMARY KEY,
            document_id INTEGER NOT NULL,
            version_number INTEGER NOT NULL,
            content_hash TEXT NOT NULL,
            snapshot_json TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            change_reason TEXT NOT NULL,
            FOREIGN KEY (document_id) REFERENCES knowledge_documents(id)
                ON DELETE CASCADE,
            UNIQUE(document_id, version_number)
        );
        CREATE TABLE IF NOT EXISTS knowledge_quarantine (
            id INTEGER PRIMARY KEY,
            source_id INTEGER,
            external_id TEXT,
            origin_uri TEXT,
            payload_hash TEXT NOT NULL,
            raw_payload TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (source_id) REFERENCES knowledge_sources(id)
                ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS knowledge_collection_runs (
            id INTEGER PRIMARY KEY,
            source_id INTEGER,
            source_name TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            status TEXT NOT NULL,
            retrieved INTEGER NOT NULL DEFAULT 0,
            inserted INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL DEFAULT 0,
            unchanged INTEGER NOT NULL DEFAULT 0,
            quarantined INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            FOREIGN KEY (source_id) REFERENCES knowledge_sources(id)
                ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_knowledge_documents_type_published
            ON knowledge_documents(document_type, publication_at);
        CREATE INDEX IF NOT EXISTS idx_knowledge_documents_source_external
            ON knowledge_documents(source_id, external_id);
        CREATE INDEX IF NOT EXISTS idx_knowledge_documents_verification
            ON knowledge_documents(verification_status, confidence);
        CREATE INDEX IF NOT EXISTS idx_knowledge_versions_document
            ON knowledge_document_versions(document_id, version_number DESC);
        CREATE INDEX IF NOT EXISTS idx_knowledge_quarantine_source
            ON knowledge_quarantine(source_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_knowledge_runs_source_started
            ON knowledge_collection_runs(source_id, started_at DESC);
        """
    )

    legacy_documents = connection.execute(
        "SELECT * FROM knowledge_documents"
    ).fetchall()
    for document in legacy_documents:
        if connection.execute(
            "SELECT 1 FROM knowledge_document_versions WHERE document_id = ? LIMIT 1",
            (document["id"],),
        ).fetchone():
            continue
        try:
            metadata = json.loads(document["metadata_json"])
        except (TypeError, json.JSONDecodeError):
            metadata = None
        if isinstance(metadata, dict):
            try:
                content_hash = normalized_content_hash(
                    document_type=document["document_type"],
                    title=document["title"],
                    description=document["description"],
                    content=document["text"],
                    canonical_url=document["canonical_url"] or document["origin_uri"],
                    published_at=document["publication_at"],
                    modified_at=document["modified_at"],
                    license=document["license"],
                    metadata=metadata,
                )
            except (TypeError, ValueError):
                content_hash = ""
            if content_hash:
                connection.execute(
                    "UPDATE knowledge_documents SET content_hash = ? WHERE id = ?",
                    (content_hash, document["id"]),
                )
                document = connection.execute(
                    "SELECT * FROM knowledge_documents WHERE id = ?",
                    (document["id"],),
                ).fetchone()
        snapshot = {
            key: document[key]
            for key in (
                "id",
                "source_id",
                "external_id",
                "title",
                "text",
                "publication_at",
                "retrieved_at",
                "version",
                "license",
                "fingerprint",
                "origin_uri",
                "metadata_json",
                "obsolete",
                "document_type",
                "description",
                "canonical_url",
                "modified_at",
                "content_hash",
                "confidence",
                "verification_status",
                "schema_version",
            )
        }
        connection.execute(
            "INSERT INTO knowledge_document_versions("
            "document_id, version_number, content_hash, snapshot_json, recorded_at, "
            "change_reason) VALUES (?, 1, ?, ?, ?, 'v8 migration baseline')",
            (
                document["id"],
                document["content_hash"] or document["fingerprint"],
                json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                document["updated_at"],
            ),
        )
    connection.execute("PRAGMA user_version = 8")


def _migrate_to_v9(connection: sqlite3.Connection) -> None:
    _execute_sql_script(
        connection,
        """
        CREATE TABLE IF NOT EXISTS rag_chunks (
            id INTEGER PRIMARY KEY,
            document_id INTEGER NOT NULL,
            document_version_id INTEGER NOT NULL,
            document_version INTEGER NOT NULL,
            chunker_profile TEXT NOT NULL,
            generation_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            title TEXT,
            section TEXT,
            content TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            FOREIGN KEY (document_id) REFERENCES knowledge_documents(id)
                ON DELETE CASCADE,
            FOREIGN KEY (document_version_id)
                REFERENCES knowledge_document_versions(id) ON DELETE CASCADE,
            UNIQUE(document_version_id, chunker_profile, generation_id, chunk_index)
        );
        CREATE TABLE IF NOT EXISTS rag_embeddings (
            id INTEGER PRIMARY KEY,
            chunk_id INTEGER NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            model_digest TEXT NOT NULL,
            dimensions INTEGER NOT NULL CHECK (dimensions > 0),
            vector_json TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (chunk_id) REFERENCES rag_chunks(id) ON DELETE CASCADE,
            UNIQUE(chunk_id, provider, model, model_digest, fingerprint)
        );
        CREATE TABLE IF NOT EXISTS rag_index_runs (
            id INTEGER PRIMARY KEY,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            status TEXT NOT NULL,
            source_filter TEXT,
            documents_scanned INTEGER NOT NULL DEFAULT 0,
            documents_indexed INTEGER NOT NULL DEFAULT 0,
            documents_unchanged INTEGER NOT NULL DEFAULT 0,
            chunks_indexed INTEGER NOT NULL DEFAULT 0,
            embeddings_created INTEGER NOT NULL DEFAULT 0,
            errors_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_rag_chunks_active_document
            ON rag_chunks(is_active, document_id);
        CREATE INDEX IF NOT EXISTS idx_rag_chunks_version
            ON rag_chunks(
                document_version_id, chunker_profile, generation_id, chunk_index
            );
        CREATE INDEX IF NOT EXISTS idx_rag_embeddings_model
            ON rag_embeddings(provider, model, model_digest, dimensions);
        CREATE INDEX IF NOT EXISTS idx_rag_embeddings_fingerprint
            ON rag_embeddings(fingerprint, model, model_digest);
        CREATE INDEX IF NOT EXISTS idx_rag_index_runs_started
            ON rag_index_runs(started_at DESC);
        """
    )
    try:
        _execute_sql_script(
            connection,
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5(
                title, section, content, metadata
            );
            CREATE TRIGGER IF NOT EXISTS rag_chunks_fts_insert
            AFTER INSERT ON rag_chunks BEGIN
                INSERT INTO rag_chunks_fts(rowid, title, section, content, metadata)
                VALUES (
                    new.id, new.title, new.section, new.content, new.metadata_json
                );
            END;
            CREATE TRIGGER IF NOT EXISTS rag_chunks_fts_update
            AFTER UPDATE ON rag_chunks BEGIN
                DELETE FROM rag_chunks_fts WHERE rowid = old.id;
                INSERT INTO rag_chunks_fts(rowid, title, section, content, metadata)
                VALUES (
                    new.id, new.title, new.section, new.content, new.metadata_json
                );
            END;
            CREATE TRIGGER IF NOT EXISTS rag_chunks_fts_delete
            AFTER DELETE ON rag_chunks BEGIN
                DELETE FROM rag_chunks_fts WHERE rowid = old.id;
            END;
            """
        )
    except sqlite3.OperationalError as exc:
        if "no such module: fts5" not in str(exc).lower():
            raise
    connection.execute("PRAGMA user_version = 9")


def _migrate_to_v10(connection: sqlite3.Connection) -> None:
    _execute_sql_script(
        connection,
        """
        CREATE TABLE IF NOT EXISTS analysis_observations (
            observation_id TEXT PRIMARY KEY,
            program_id INTEGER NOT NULL,
            fingerprint TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            target TEXT,
            product TEXT,
            product_version TEXT,
            reported_severity TEXT,
            asset_criticality REAL CHECK (
                asset_criticality IS NULL
                OR (asset_criticality >= 0.25 AND asset_criticality <= 2)
            ),
            exposure TEXT CHECK (
                exposure IS NULL OR exposure IN ('public', 'internal', 'unknown')
            ),
            cve_ids_json TEXT NOT NULL DEFAULT '[]',
            cwe_ids_json TEXT NOT NULL DEFAULT '[]',
            attack_ids_json TEXT NOT NULL DEFAULT '[]',
            source TEXT NOT NULL,
            collected_at TEXT,
            confidence REAL CHECK (
                confidence IS NULL OR (confidence >= 0 AND confidence <= 1)
            ),
            evidence_quality REAL CHECK (
                evidence_quality IS NULL
                OR (evidence_quality >= 0 AND evidence_quality <= 1)
            ),
            verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED'
                CHECK (verification_status IN (
                    'UNVERIFIED', 'POTENTIAL', 'DOCUMENTED',
                    'NEEDS_REVIEW', 'APPLICABILITY_SUPPORTED', 'CONFIRMED',
                    'FALSE_POSITIVE'
                )),
            references_json TEXT NOT NULL DEFAULT '[]',
            missing_fields_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(program_id, fingerprint),
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_analysis_observations_program_updated
            ON analysis_observations(program_id, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_analysis_observations_target
            ON analysis_observations(program_id, target);
        CREATE TABLE IF NOT EXISTS analysis_observation_evidence (
            id INTEGER PRIMARY KEY,
            observation_id TEXT NOT NULL,
            source TEXT NOT NULL,
            source_record_id TEXT,
            collected_at TEXT,
            confidence REAL CHECK (
                confidence IS NULL OR (confidence >= 0 AND confidence <= 1)
            ),
            verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
            evidence_json TEXT NOT NULL,
            evidence_hash TEXT NOT NULL,
            references_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            UNIQUE(observation_id, source, evidence_hash),
            FOREIGN KEY (observation_id)
                REFERENCES analysis_observations(observation_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_analysis_evidence_observation
            ON analysis_observation_evidence(observation_id, id);
        CREATE TABLE IF NOT EXISTS analysis_run_snapshots (
            run_id INTEGER PRIMARY KEY,
            program_id INTEGER NOT NULL,
            report_json TEXT NOT NULL,
            report_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES intelligence_runs(id) ON DELETE CASCADE,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_analysis_snapshots_program
            ON analysis_run_snapshots(program_id, created_at DESC);
        """
    )
    connection.execute("PRAGMA user_version = 10")


def _migrate_to_v11(connection: sqlite3.Connection) -> None:
    from .analysis.models import (
        observation_content_hash,
        observation_evidence_hash,
    )

    connection.execute(
        "ALTER TABLE analysis_observations ADD COLUMN content_hash TEXT"
    )
    rows = connection.execute("SELECT * FROM analysis_observations").fetchall()
    for row in rows:
        connection.execute(
            "UPDATE analysis_observations SET content_hash=? WHERE observation_id=?",
            (observation_content_hash(dict(row)), row["observation_id"]),
        )
    evidence_rows = connection.execute(
        "SELECT * FROM analysis_observation_evidence"
    ).fetchall()
    for row in evidence_rows:
        connection.execute(
            "UPDATE analysis_observation_evidence SET evidence_hash=? WHERE id=?",
            (observation_evidence_hash(dict(row)), row["id"]),
        )
    connection.execute("PRAGMA user_version = 11")


def _migrate_to_v12(connection: sqlite3.Connection) -> None:
    connection.execute(
        "ALTER TABLE knowledge_sources ADD COLUMN terms_url TEXT"
    )
    connection.execute(
        "ALTER TABLE knowledge_sources ADD COLUMN trust_score REAL "
        "CHECK (trust_score IS NULL OR (trust_score >= 0 AND trust_score <= 1))"
    )
    connection.execute(
        "ALTER TABLE knowledge_sources ADD COLUMN terms_reviewed_at TEXT"
    )
    connection.execute("PRAGMA user_version = 12")



def _migrate_to_v13(connection: sqlite3.Connection) -> None:
    _execute_sql_script(
        connection,
        """
        CREATE TABLE IF NOT EXISTS workflow_runs (
            id INTEGER PRIMARY KEY,
            program_id INTEGER NOT NULL,
            status TEXT NOT NULL CHECK (
                status IN ('running', 'completed', 'failed', 'cancelled')
            ),
            plan_json TEXT NOT NULL,
            scope_fingerprint TEXT NOT NULL,
            report_path TEXT,
            report_hash TEXT,
            error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (program_id) REFERENCES programs(id) ON DELETE RESTRICT
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_runs_program_created
            ON workflow_runs(program_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS workflow_steps (
            id INTEGER PRIMARY KEY,
            workflow_id INTEGER NOT NULL,
            step_key TEXT NOT NULL,
            status TEXT NOT NULL CHECK (
                status IN ('pending', 'running', 'completed', 'failed', 'skipped')
            ),
            started_at TEXT,
            completed_at TEXT,
            result_json TEXT NOT NULL DEFAULT '{}',
            error TEXT,
            UNIQUE(workflow_id, step_key),
            FOREIGN KEY (workflow_id) REFERENCES workflow_runs(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_steps_run
            ON workflow_steps(workflow_id, id);
        """
    )
    connection.execute("PRAGMA user_version = 13")
