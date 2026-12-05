from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QLabel
from PySide6.QtWidgets import QMessageBox

from ..components.table_page import TablePage


class MemoryPage(TablePage):
    def __init__(self, loader: Callable[[], dict]) -> None:
        super().__init__(
            "Mémoire et apprentissage",
            ["id", "feedback_type", "origin", "validation_level",
             "created_at"],
        )
        self.loader = loader
        self.status = QLabel("Chargement...")
        self.status.setWordWrap(True)
        self.layout().insertWidget(1, self.status)

    def refresh(self) -> None:
        try:
            data = self.loader()
            performance = data["performance"]
            model_status = data["model_status"]
            approved = sum(
                1 for model in model_status
                if str(model.get("status", "")).casefold() == "approved"
            )
            candidates = sum(
                1 for model in model_status
                if str(model.get("status", "")).casefold() == "candidate"
            )
            self.status.setText(
                f"Retours humains validés/total : "
                f"{performance.get('total_reviewed', 0)} / "
                f"{len(data['feedback'])} • "
                f"Expériences : {len(data['experiences'])} • "
                f"Modèles candidats : {candidates} • approuvés : {approved}"
            )
            rows = data["feedback"]
            query = self.search.text().casefold()
            if query:
                rows = [
                    row for row in rows
                    if query in " ".join(str(value) for value in row.values()).casefold()
                ]
            self.set_rows(rows)
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))
