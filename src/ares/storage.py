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
                version = 4
            if version < 5:
                _migrate_to_v5(connection)
                version = 5
            if version < 6:
                _migrate_to_v6(connection)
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
