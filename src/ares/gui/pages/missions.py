from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QMessageBox

from ..components.table_page import TablePage


class MissionsPage(TablePage):
    def __init__(self, loader: Callable[[], list[dict]]) -> None:
        super().__init__(
            "Missions",
            ["id", "program_id", "status", "created_at", "updated_at",
             "scope_fingerprint", "report_path", "report_hash"],
        )
        self.loader = loader
        self.search.textChanged.connect(self._filter)
        self._rows = []

    def refresh(self) -> None:
        try:
            self._rows = self.loader()
            self._filter()
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))

    def _filter(self) -> None:
        query = self.search.text().casefold()
        rows = [
            row for row in self._rows
            if query in " ".join(str(value) for value in row.values()).casefold()
        ]
        self.set_rows(rows)
