from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QLabel, QMessageBox, QWidget
from PySide6.QtWidgets import QVBoxLayout


class SettingsPage(QWidget):
    def __init__(self, loader: Callable[[], dict]) -> None:
        super().__init__()
        self.loader = loader
        layout = QVBoxLayout(self)
        title = QLabel("Paramètres")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.status = QLabel("Chargement...")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

    def refresh(self) -> None:
        try:
            data = self.loader()
            lines = [
                f"Emplacement ARES : {data['home']}",
                f"Base SQLite : {data['database']}",
                f"Schéma SQLite : {data['schema']}",
                f"Journal : {data['log']}",
                f"Mode réseau : {data['network_mode']}",
                f"Ollama : {data['ollama_url']}",
                f"Modèle Qwen : {data['ollama_model']}",
                f"Modèle d'embeddings : {data['embedding_model']}",
            ]
            self.status.setText("\n".join(lines))
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))
