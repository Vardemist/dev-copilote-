from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QMessageBox

from ..components.table_page import TablePage


class AnalysesPage(TablePage):
    def __init__(self, loader: Callable[..., list[dict]]) -> None:
        super().__init__(
            "Observations et analyses",
            ["observation_id", "program_id", "target", "category",
             "severity", "confidence", "verification_status", "created_at"],
        )
        self.loader = loader

    def refresh(self) -> None:
        try:
            rows = self.loader(None, 100)
            query = self.search.text().casefold()
            if query:
                rows = [
                    row for row in rows
                    if query in " ".join(str(value) for value in row.values()).casefold()
                ]
            self.set_rows(rows)
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))
