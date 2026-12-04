from __future__ import annotations

import sqlite3
import zipfile
from pathlib import Path

import pytest

from ares.knowledge.processor import KnowledgeProcessor
from ares.storage import Storage
from ares.update import UpdateError, UpdateManager


def _storage(tmp_path: Path) -> Storage:
    storage = Storage(tmp_path / "ares.db")
    assert storage.migrate() == 13
    return storage


def _candidate(url: str) -> dict[str, object]:
    return {
        "external_id": "TEST-2026-0001",
        "document_type": "test-advisory",
        "title": "Test advisory",
        "content": "Safe fixture content",
        "canonical_url": url,
        "metadata": {},
    }


def _wheel_with_member(path: Path, member_name: str) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "ares-0.1.1.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: ares\nVersion: 0.1.1\n"
            "Requires-Python: >=3.13\n\n",
        )
        archive.writestr(
            "ares-0.1.1.dist-info/WHEEL",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        archive.writestr("ares/__init__.py", "__version__ = '0.1.1'\n")
        archive.writestr(member_name, "untrusted payload")
    return path


def test_storage_migration_is_idempotent_and_preserves_user_data(tmp_path: Path):
    storage = _storage(tmp_path)
    storage.set_setting("regression.marker", "preserve-me")

    assert storage.migrate() == 13
    assert storage.get_setting("regression.marker") == "preserve-me"

    with storage.connect() as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 13


def test_storage_connection_context_closes_connection(tmp_path: Path):
    storage = _storage(tmp_path)

    with storage.connect() as connection:
        assert connection.execute("SELECT 1").fetchone()[0] == 1

    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        connection.execute("SELECT 1")


def test_storage_backup_and_restore_round_trip(tmp_path: Path):
    storage = _storage(tmp_path)
    storage.set_setting("restore.marker", "before-backup")
    backup = storage.backup(tmp_path / "backups")

    storage.set_setting("restore.marker", "after-backup")
    storage.restore(backup)

    assert storage.get_setting("restore.marker") == "before-backup"
    with sqlite3.connect(storage.db_path) as connection:
        assert connection.execute("PRAGMA quick_check").fetchone()[0] == "ok"


def test_storage_restore_rejects_corrupt_backup_without_replacing_database(
    tmp_path: Path,
):
    storage = _storage(tmp_path)
    storage.set_setting("restore.marker", "keep-current")
    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_bytes(b"not a sqlite database")

    with pytest.raises(sqlite3.DatabaseError):
        storage.restore(corrupt)

    assert storage.get_setting("restore.marker") == "keep-current"


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test/advisory",
        "https://localhost/advisory",
        "https://service.local/advisory",
        "https://127.0.0.1/advisory",
        "https://10.0.0.8/advisory",
        "https://[::1]/advisory",
        "https://user:password@example.test/advisory",
        "https://example.test:8443/advisory",
        "https://example.test/advisory#fragment",
        "https://metadata.google.internal/latest",
    ],
)
def test_knowledge_processor_quarantines_unsafe_canonical_urls(url: str):
    result = KnowledgeProcessor().normalize(1, "test-source", _candidate(url))

    assert result.document is None
    assert result.quarantine is not None
    assert result.quarantine.reason


@pytest.mark.parametrize(
    "member_name",
    [
        "../outside.py",
        "ares/../../outside.py",
        "/absolute/path.py",
        r"C:\outside.py",
        r"ares\..\..\outside.py",
    ],
)
def test_update_manager_rejects_wheel_path_traversal(
    tmp_path: Path, member_name: str
):
    storage = _storage(tmp_path)
    manager = UpdateManager(storage, tmp_path / "cache", current_version="0.1.0")
    wheel = _wheel_with_member(
        tmp_path / "ares-0.1.1-py3-none-any.whl", member_name
    )

    with pytest.raises(UpdateError, match="unsafe archive path"):
        manager._validate_wheel(wheel, "0.1.1")


def test_update_manager_rejects_corrupt_wheel_archive(tmp_path: Path):
    storage = _storage(tmp_path)
    manager = UpdateManager(storage, tmp_path / "cache", current_version="0.1.0")
    corrupt = tmp_path / "ares-0.1.1-py3-none-any.whl"
    corrupt.write_bytes(b"not a zip archive")

    with pytest.raises(UpdateError, match="archive is invalid"):
        manager._validate_wheel(corrupt, "0.1.1")
