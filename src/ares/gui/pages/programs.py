from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QComboBox, QLabel, QMessageBox

from ..components.table_page import TablePage


class ProgramsPage(TablePage):
    def __init__(self, loader: Callable[..., list[dict]]) -> None:
        super().__init__(
            "Programmes Bug Bounty",
            ["id", "name", "company", "platform", "status", "visibility",
             "official_url", "invitation_valid", "retrieved_at"],
        )
        self.loader = loader
        self.platform = QComboBox()
        self.platform.addItems(["Tous", "independent", "bugcrowd", "hackerone", "intigriti"])
        self.layout().insertWidget(2, self.platform)
        self.platform.currentTextChanged.connect(self.refresh)
        self.search.textChanged.connect(self.refresh)
        self.table.itemSelectionChanged.connect(self._show_detail)

    def refresh(self) -> None:
        platform = None if self.platform.currentText() == "Tous" else self.platform.currentText()
        try:
            rows = self.loader(self.search.text(), platform)
            self.set_rows(rows)
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))

    def _show_detail(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if item is None:
            return
        details = f"Programme #{item.text()}\n"
        for column in range(1, self.table.columnCount()):
            header = self.table.horizontalHeaderItem(column)
            value = self.table.item(row, column)
            details += f"{header.text() if header else column}: "
            details += f"{value.text() if value else 'Non disponible'}\n"
        QLabel(details, self).hide()
