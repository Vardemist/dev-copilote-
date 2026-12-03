from __future__ import annotations

import sqlite3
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


class Storage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.connect().close()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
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
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        destination = backup_dir / f"ares-{timestamp}.sqlite3"
        with sqlite3.connect(self.db_path) as source, sqlite3.connect(destination) as target:
            source.backup(target)
        return destination

    def restore(self, backup_path: Path) -> None:
        backup = backup_path.resolve()
        if not backup.is_file():
            raise FileNotFoundError(backup)
        with sqlite3.connect(backup) as source, sqlite3.connect(self.db_path) as target:
            source.backup(target)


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
