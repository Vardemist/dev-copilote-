from __future__ import annotations

from PySide6.QtWidgets import (
    QGridLayout,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


class DashboardPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)
        title = QLabel("Tableau de bord")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.cards = QGridLayout()
        layout.addLayout(self.cards)
        self.status = QLabel("Chargement...")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.recent = QTableWidget(0, 4)
        self.recent.setHorizontalHeaderLabels(
            ["Date", "Élément", "État", "Détails"]
        )
        layout.addWidget(self.recent)

    def render(self, data: dict) -> None:
        while self.cards.count():
            item = self.cards.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        counts = data["counts"]
        items = [
            ("Programmes", counts["programs"]),
            ("Actifs", counts["active_programs"]),
            ("Missions", counts["missions"]),
            ("Observations", counts["observations"]),
            ("CVE", counts["cves"]),
            ("Rapports", counts["reports"]),
        ]
        for index, (label, value) in enumerate(items):
            card = QLabel(f"<b>{value}</b><br>{label}")
            card.setObjectName("statCard")
            card.setMinimumHeight(82)
            self.cards.addWidget(card, index // 3, index % 3)
        sqlite = data["sqlite"]
        ollama = data["ollama"]
        self.status.setText(
            f"ARES {data['engine_version']} • "
            f"SQLite {'opérationnel' if sqlite['ready'] else 'indisponible'} "
            f"(schéma {sqlite['schema']}) • "
            f"Ollama {'joignable' if ollama['reachable'] else 'indisponible'} • "
            f"Qwen : {data['qwen_model']} • "
            f"Réseau : {data['network_mode']}"
        )
        recent = data["recent"]
        rows = []
        for workflow in recent.get("recent_workflows", []):
            rows.append({
                "Date": workflow.get("created_at", "Non disponible"),
                "Élément": f"Mission #{workflow.get('id')}",
                "État": workflow.get("status", "Non disponible"),
                "Détails": "Aucune action active",
            })
        for experience in recent.get("recent_experiences", []):
            rows.append({
                "Date": experience.get("created_at", "Non disponible"),
                "Élément": experience.get("experience_type", "Expérience"),
                "État": "Validée" if experience.get("validated") else "Non validée",
                "Détails": experience.get("description", "Non disponible"),
            })
        for sync in data.get("sync", {}).get("history", [])[:10]:
            rows.append({
                "Date": sync.get("started_at", "Non disponible"),
                "Élément": f"Synchronisation {sync.get('source_name', '')}".strip(),
                "État": sync.get("status", "Non disponible"),
                "Détails": (
                    f"découvertes={sync.get('discovered', 0)}, "
                    f"erreurs={sync.get('error') or 'aucune'}"
                ),
            })
        self.recent.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            for column_index, key in enumerate(["Date", "Élément", "État", "Détails"]):
                self.recent.setItem(
                    row_index, column_index,
                    QTableWidgetItem(str(row[key]))
                )
