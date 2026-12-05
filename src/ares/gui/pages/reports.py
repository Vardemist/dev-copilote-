from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QMessageBox, QPushButton

from ..components.table_page import TablePage


class ReportsPage(TablePage):
    def __init__(self, loader: Callable[[], list[dict]], opener: Callable[[str], None]) -> None:
        super().__init__(
            "Rapports",
            ["id", "program_id", "program_name", "status", "created_at",
             "report_path", "report_hash"],
        )
        self.loader = loader
        self.opener = opener
        self.open_button = QPushButton("Ouvrir le rapport local")
        self.layout().insertWidget(3, self.open_button)
        self.open_button.clicked.connect(self.open_selected)

    def refresh(self) -> None:
        try:
            rows = self.loader()
            query = self.search.text().casefold()
            if query:
                rows = [
                    row for row in rows
                    if query in " ".join(str(value) for value in row.values()).casefold()
                ]
            self.set_rows(rows)
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))

    def open_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Rapport", "Sélectionnez un rapport.")
            return
        item = self.table.item(row, 5)
        if item is None:
            QMessageBox.warning(self, "Rapport", "Chemin local non disponible.")
            return
        try:
            self.opener(item.text())
        except Exception as exc:
            QMessageBox.critical(self, "Rapport", str(exc))
