import sqlite3
from pathlib import Path

import pytest

from ares import storage as storage_module
from ares.ai import OllamaClient
from ares.config import load_settings
from ares.knowledge.models import KnowledgeSourceDefinition
from ares.knowledge.processor import KnowledgeProcessor
from ares.knowledge.repository import KnowledgeRepository
from ares.security import ActionLevel, authorize
from ares.storage import MigrationRecoveryRequired, Storage


def test_startup_creates_database(tmp_path: Path):
    storage = Storage(tmp_path / "data" / "ares.db")
    assert storage.migrate() == 13
    assert storage.db_path.is_file()


def test_network_mode_setting(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    storage.set_setting("network_mode", "offline")
    assert storage.get_setting("network_mode") == "offline"


def test_backup_and_restore(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    storage.set_setting("network_mode", "direct")
    backup = storage.backup(tmp_path / "backups")
    storage.set_setting("network_mode", "offline")
    storage.restore(backup)
    assert storage.get_setting("network_mode") == "direct"


def test_forbidden_actions_are_denied():
    assert not authorize("denial_of_service", ActionLevel.FORBIDDEN, True)
    assert not authorize("data_exfiltration", ActionLevel.SENSITIVE, True)


def test_sensitive_action_requires_scope():
    assert authorize("active_scan", ActionLevel.SENSITIVE, True)
    assert not authorize("active_scan", ActionLevel.SENSITIVE, False)


def test_passive_action_is_allowed(tmp_path: Path):
    assert authorize("local_analysis", ActionLevel.PASSIVE, False)


def test_ollama_unavailable_is_reported():
    client = OllamaClient("http://127.0.0.1:1", "qwen2.5:7b", timeout=0.1)
    healthy, detail = client.health()
    assert not healthy
    assert detail


def test_knowledge_migration_is_additive_and_backup_is_recorded(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    assert storage.migrate() == 13
    storage.set_setting("network_mode", "offline")

    assert storage.migrate() == 13
    assert storage.get_setting("network_mode") == "offline"
    assert storage.db_path.is_file()
    backup_path = storage.get_setting("migration.v7.backup_path")
    assert backup_path
    assert Path(backup_path).is_file()

    with storage.connect() as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    required = {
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
        "rag_chunks",
        "rag_embeddings",
        "rag_index_runs",
    }
    assert required <= tables
    assert storage.get_setting("migration.v9.status") == "complete"
    v9_backup = storage.get_setting("migration.v9.backup_path")
    assert v9_backup and Path(v9_backup).is_file()
    assert storage.get_setting("migration.v10.status") == "complete"
    v10_backup = storage.get_setting("migration.v10.backup_path")
    assert v10_backup and Path(v10_backup).is_file()


def test_v10_migration_failure_rolls_back_and_can_be_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    storage = Storage(tmp_path / "ares.db")
    assert storage.migrate() == 13
    storage.set_setting("migration_test.data", "preserve")
    with storage.connect() as connection:
        for table in (
            "analysis_observation_evidence",
            "analysis_run_snapshots",
            "analysis_observations",
        ):
            connection.execute(f'DROP TABLE "{table}"')
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("PRAGMA user_version = 9")

    execute_sql_script = storage_module._execute_sql_script

    def fail_after_observation_table(
        connection: sqlite3.Connection, script: str
    ) -> None:
        if "CREATE TABLE IF NOT EXISTS analysis_observations" not in script:
            execute_sql_script(connection, script)
            return
        statement = ""
        executed = 0
        for line in script.splitlines():
            statement += line + "\n"
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    connection.execute(statement)
                    executed += 1
                    if executed == 2:
                        raise sqlite3.OperationalError("simulated v10 failure")
                statement = ""

    monkeypatch.setattr(
        storage_module, "_execute_sql_script", fail_after_observation_table
    )
    with pytest.raises(sqlite3.OperationalError, match="simulated v10 failure"):
        storage.migrate()

    assert storage.get_setting("migration_test.data") == "preserve"
    assert storage.get_setting("migration.v10.status") == "failed"
    backup_path = Path(storage.get_setting("migration.v10.backup_path"))
    assert backup_path.is_file()
    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 9
    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 9
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert not (
        {
            "analysis_observations",
            "analysis_observation_evidence",
            "analysis_run_snapshots",
        }
        & tables
    )

    monkeypatch.setattr(storage_module, "_execute_sql_script", execute_sql_script)
    assert storage.migrate() == 13
    assert storage.get_setting("migration_test.data") == "preserve"


def _downgrade_to_v8(storage: Storage) -> None:
    storage.migrate()
    with storage.connect() as connection:
        for table in (
            "analysis_observation_evidence",
            "analysis_run_snapshots",
            "analysis_observations",
        ):
            connection.execute(f'DROP TABLE IF EXISTS "{table}"')
        for trigger in (
            "rag_chunks_fts_insert",
            "rag_chunks_fts_update",
            "rag_chunks_fts_delete",
        ):
            connection.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
        connection.execute("DROP TABLE IF EXISTS rag_chunks_fts")
        for table in ("rag_embeddings", "rag_chunks", "rag_index_runs"):
            connection.execute(f'DROP TABLE IF EXISTS "{table}"')
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("PRAGMA user_version = 8")


def test_v9_migration_failure_rolls_back_and_can_be_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    storage = Storage(tmp_path / "ares.db")
    _downgrade_to_v8(storage)
    storage.set_setting("migration_test.data", "preserve")
    execute_sql_script = storage_module._execute_sql_script

    def fail_midway(connection: sqlite3.Connection, script: str) -> None:
        if "CREATE TABLE IF NOT EXISTS rag_chunks" not in script:
            execute_sql_script(connection, script)
            return
        statement = ""
        executed = 0
        for line in script.splitlines():
            statement += line + "\n"
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    connection.execute(statement)
                    executed += 1
                    if executed == 4:
                        raise sqlite3.OperationalError("simulated v9 failure")
                statement = ""

    monkeypatch.setattr(storage_module, "_execute_sql_script", fail_midway)
    with pytest.raises(sqlite3.OperationalError, match="simulated v9 failure"):
        storage.migrate()

    assert storage.get_setting("migration_test.data") == "preserve"
    assert storage.get_setting("migration.v9.status") == "failed"
    backup_path = Path(storage.get_setting("migration.v9.backup_path"))
    assert backup_path.is_file()
    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 8
    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 8
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert not ({"rag_chunks", "rag_embeddings", "rag_index_runs"} & tables)

    monkeypatch.setattr(storage_module, "_execute_sql_script", execute_sql_script)
    assert storage.migrate() == 13
    assert storage.get_setting("migration_test.data") == "preserve"


def test_v9_fts_migration_interruption_rolls_back_virtual_table_and_triggers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    storage = Storage(tmp_path / "ares.db")
    _downgrade_to_v8(storage)
    execute_sql_script = storage_module._execute_sql_script

    def interrupt_after_fts_trigger(
        connection: sqlite3.Connection, script: str
    ) -> None:
        if "CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts" not in script:
            execute_sql_script(connection, script)
            return
        statement = ""
        executed = 0
        for line in script.splitlines():
            statement += line + "\n"
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    connection.execute(statement)
                    executed += 1
                    if executed == 2:
                        raise sqlite3.OperationalError("simulated FTS interruption")
                statement = ""

    monkeypatch.setattr(
        storage_module, "_execute_sql_script", interrupt_after_fts_trigger
    )
    with pytest.raises(sqlite3.OperationalError, match="FTS interruption"):
        storage.migrate()

    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 8
        objects = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE name LIKE 'rag_%' OR name LIKE 'idx_rag_%'"
            )
        }
    assert not objects
    assert storage.get_setting("migration.v9.status") == "failed"

    monkeypatch.setattr(
        storage_module, "_execute_sql_script", execute_sql_script
    )
    assert storage.migrate() == 13


def test_v9_migration_preserves_existing_v8_documents_and_backup(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    _downgrade_to_v8(storage)
    knowledge = KnowledgeRepository(storage)
    source = knowledge.ensure_sources(
        [
            KnowledgeSourceDefinition(
                "nvd", "api", "https://services.nvd.nist.gov"
            )
        ]
    )[0]
    normalized = KnowledgeProcessor().normalize(
        source["id"],
        "nvd",
        {
            "external_id": "CVE-2025-12345",
            "document_type": "cve",
            "title": "Stored v8 record",
            "description": "Existing migration fixture",
            "content": "Existing v8 content that must survive.",
            "canonical_url": "https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
            "published_at": "2025-01-02",
            "modified_at": None,
            "metadata": {"sentinel": "keep-me"},
        },
    )
    assert normalized.document is not None
    knowledge.upsert(normalized.document)
    before = knowledge.search("CVE-2025-12345", source="nvd")[0]
    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 8

    assert storage.migrate() == 13

    after = knowledge.search("CVE-2025-12345", source="nvd")[0]
    backup_path = Path(storage.get_setting("migration.v9.backup_path"))
    assert before["id"] == after["id"]
    assert before["content"] == after["content"] == "Existing v8 content that must survive."
    assert before["metadata"] == after["metadata"]
    assert after["verification_status"] == "format_validated"
    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 8
        assert backup.execute(
            "SELECT text FROM knowledge_documents WHERE external_id = ?",
            ("CVE-2025-12345",),
        ).fetchone()[0] == "Existing v8 content that must survive."


def _downgrade_to_v6(storage: Storage) -> None:
    storage.migrate()
    with storage.connect() as connection:
        for table in (
            "analysis_observation_evidence",
            "analysis_run_snapshots",
            "analysis_observations",
        ):
            connection.execute(f'DROP TABLE IF EXISTS "{table}"')
        for trigger in (
            "rag_chunks_fts_insert",
            "rag_chunks_fts_update",
            "rag_chunks_fts_delete",
        ):
            connection.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
        connection.execute("DROP TABLE IF EXISTS rag_chunks_fts")
        for table in ("rag_embeddings", "rag_chunks", "rag_index_runs"):
            connection.execute(f'DROP TABLE IF EXISTS "{table}"')
        for table in (
            "knowledge_collection_runs",
            "knowledge_quarantine",
            "knowledge_document_versions",
        ):
            connection.execute(f'DROP TABLE "{table}"')
        for table in reversed(storage_module._V7_TABLES):
            connection.execute(f'DROP TABLE "{table}"')
        connection.execute("PRAGMA user_version = 6")


def test_v7_migration_failure_rolls_back_and_can_be_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    storage = Storage(tmp_path / "ares.db")
    _downgrade_to_v6(storage)
    storage.set_setting("migration_test.data", "preserve")

    execute_sql_script = storage_module._execute_sql_script

    def fail_midway(connection: sqlite3.Connection, script: str) -> None:
        statement = ""
        executed = 0
        for line in script.splitlines():
            statement += line + "\n"
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    connection.execute(statement)
                    executed += 1
                    if executed == 8:
                        raise sqlite3.OperationalError("simulated v7 failure")
                statement = ""

    monkeypatch.setattr(storage_module, "_execute_sql_script", fail_midway)

    with pytest.raises(sqlite3.OperationalError, match="simulated v7 failure"):
        storage.migrate()

    assert storage.get_setting("migration_test.data") == "preserve"
    assert storage.get_setting("migration.v7.status") == "failed"
    backup_path = Path(storage.get_setting("migration.v7.backup_path"))
    assert backup_path.is_file()
    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 6
    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert not (set(storage_module._V7_TABLES) & tables)

    monkeypatch.setattr(storage_module, "_execute_sql_script", execute_sql_script)
    assert storage.migrate() == 13
    assert storage.get_setting("migration_test.data") == "preserve"
    assert storage.get_setting("migration.v7.status") == "complete"


def test_partial_v7_schema_requires_explicit_verified_restore(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    _downgrade_to_v6(storage)
    storage.set_setting("migration_test.data", "preserve")
    backup_path = storage.backup(tmp_path / "recovery-backups")
    storage.set_setting("migration.v7.backup_path", str(backup_path))

    with storage.connect() as connection:
        connection.execute("CREATE TABLE knowledge_sources (id INTEGER PRIMARY KEY)")

    with pytest.raises(MigrationRecoveryRequired, match="No automatic restore"):
        storage.migrate()

    assert storage.get_setting("migration.v7.status") == "recovery_required"
    with storage.connect() as connection:
        assert connection.execute(
            "SELECT name FROM sqlite_master WHERE name = 'knowledge_sources'"
        ).fetchone()
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6

    storage.restore(backup_path)
    assert storage.get_setting("migration_test.data") == "preserve"
    assert storage.migrate() == 13


def test_restore_rejects_invalid_backup_without_replacing_database(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    storage.set_setting("migration_test.data", "preserve")
    invalid_backup = tmp_path / "not-a-database.sqlite3"
    invalid_backup.write_bytes(b"not a sqlite database")

    with pytest.raises(sqlite3.DatabaseError):
        storage.restore(invalid_backup)

    assert storage.get_setting("migration_test.data") == "preserve"
