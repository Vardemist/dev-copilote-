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

    def refresh(self) -> None:
        try:
            self.set_rows(self.loader())
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))
