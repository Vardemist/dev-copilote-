from __future__ import annotations

import os
from pathlib import Path

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QThreadPool

from ares.gui.adapters.ares_adapter import AresAdapter
from ares.gui.components.table_page import TablePage
from ares.gui.windows.main_window import MainWindow
from ares.gui.services.workers import Worker
from ares.storage import Storage


@pytest.fixture(scope="module")
def qt_app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    yield app


def test_gui_startup_and_navigation(qt_app):
    window = MainWindow()
    assert window.windowTitle() == "ARES Desktop"
    assert window.stack.count() == 9
    window.nav.setCurrentRow(1)
    assert window.stack.currentIndex() == 1
    window.close()


def test_adapter_uses_temporary_database_read_only(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    adapter = AresAdapter(storage)
    dashboard = adapter.dashboard()
    assert dashboard["sqlite"]["ready"] is True
    assert dashboard["counts"]["programs"] == 0
    assert adapter.programs() == []
    assert adapter.missions() == []


def test_adapter_read_connection_cannot_write(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    adapter = AresAdapter(storage)
    with adapter._read_connection() as connection:
        with pytest.raises(Exception):
            connection.execute(
                "INSERT INTO settings(key, value, updated_at) "
                "VALUES ('forbidden', '1', 'now')"
            )


def test_missing_database_is_not_created_by_adapter(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "missing-home"))
    adapter = AresAdapter()
    assert adapter.storage is None
    assert adapter.programs() == []
    assert adapter.missions() == []
    assert not (tmp_path / "missing-home" / "data" / "ares.db").exists()


def test_existing_database_is_not_migrated_or_modified_by_adapter(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "data" / "ares.db"
    db_path.parent.mkdir(parents=True)
    db_path.write_bytes(b"not a sqlite database")
    original = db_path.read_bytes()
    monkeypatch.setenv("ARES_HOME", str(tmp_path))
    monkeypatch.setattr(
        "ares.config.resolve_home",
        lambda: tmp_path,
    )

    adapter = AresAdapter()
    assert adapter.storage is not None
    assert db_path.read_bytes() == original


def test_worker_reports_success_and_failure(qt_app):
    pool = QThreadPool.globalInstance()
    success = []
    failure = []

    good = Worker(lambda: 42)
    good.signals.succeeded.connect(success.append)
    pool.start(good)

    bad = Worker(lambda: (_ for _ in ()).throw(RuntimeError("worker failure")))
    bad.signals.failed.connect(failure.append)
    pool.start(bad)

    assert pool.waitForDone(5000)
    qt_app.processEvents()
    assert success == [42]
    assert failure == ["RuntimeError: worker failure"]


def test_table_page_search_filters_loaded_rows(qt_app):
    page = TablePage("Programs", ["name", "status"])
    page.set_rows([
        {"name": "Example", "status": "active"},
        {"name": "Another", "status": "paused"},
    ])

    page.search.setText("paused")

    assert page.table.rowCount() == 1
    assert page.table.item(0, 0).text() == "Another"

    page.search.clear()
    assert page.table.rowCount() == 2
    page.close()
