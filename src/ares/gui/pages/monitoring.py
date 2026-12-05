from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QLabel, QMessageBox, QWidget
from PySide6.QtWidgets import QVBoxLayout


class MonitoringPage(QWidget):
    def __init__(self, loader: Callable[[], dict]) -> None:
        super().__init__()
        self.loader = loader
        layout = QVBoxLayout(self)
        title = QLabel("Monitoring CVE")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.status = QLabel("Chargement...")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

    def refresh(self) -> None:
        try:
            data = self.loader()
            watchlist = ", ".join(data["watchlist"]) or "aucun mot-clé"
            self.status.setText(
                f"Surveillance : {'activée' if data['enabled'] else 'désactivée'}\n"
                f"Intervalle : {data['interval_hours']} heures\n"
                f"Dernière exécution : {data['last_run'] or 'Non disponible'}\n"
                f"Mode réseau : {data['network_mode']}\n"
                f"Mots-clés : {watchlist}\n"
                f"Planificateur : {data['scheduler']}"
            )
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))
