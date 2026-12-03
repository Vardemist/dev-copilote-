from pathlib import Path

from ares.ai import OllamaClient
from ares.config import load_settings
from ares.security import ActionLevel, authorize
from ares.storage import Storage


def test_startup_creates_database(tmp_path: Path):
    storage = Storage(tmp_path / "data" / "ares.db")
    assert storage.migrate() == 7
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


def test_phase5_migration_is_additive_and_backup_is_recorded(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    assert storage.migrate() == 7
    storage.set_setting("network_mode", "offline")

    assert storage.migrate() == 7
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
    }
    assert required <= tables
