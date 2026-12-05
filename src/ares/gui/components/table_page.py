from __future__ import annotations

from typing import Iterable

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QLineEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


class TablePage(QWidget):
    def __init__(self, title: str, columns: Iterable[str]) -> None:
        super().__init__()
        self.columns = list(columns)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        heading = QLabel(title)
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Rechercher...")
        self.search.textChanged.connect(self._apply_search)
        layout.addWidget(self.search)
        self.table = QTableWidget(0, len(self.columns))
        self.table.setHorizontalHeaderLabels(self.columns)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeToContents
        )
        layout.addWidget(self.table)
        self._rows: list[dict] = []

    def set_rows(self, rows: Iterable[dict]) -> None:
        self._rows = list(rows)
        self._apply_search()

    def _apply_search(self) -> None:
        query = self.search.text().casefold()
        rows = self._rows
        if query:
            rows = [
                row for row in rows
                if query in " ".join(str(value) for value in row.values()).casefold()
            ]
        self._render_rows(rows)

    def _render_rows(self, rows: Iterable[dict]) -> None:
        values = list(rows)
        self.table.setRowCount(len(values))
        for row_index, row in enumerate(values):
            for column_index, key in enumerate(self.columns):
                value = row.get(key, "Non disponible")
                if isinstance(value, (dict, list)):
                    value = str(value)
                if value is None:
                    value = "Non disponible"
                self.table.setItem(
                    row_index,
                    column_index,
                    QTableWidgetItem(str(value)),
                )
