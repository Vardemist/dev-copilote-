from __future__ import annotations

from PySide6.QtCore import QThreadPool
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from ..adapters.ares_adapter import AresAdapter
from ..pages.dashboard import DashboardPage
from ..pages.programs import ProgramsPage
from ..pages.missions import MissionsPage
from ..pages.analyses import AnalysesPage
from ..pages.intelligence import IntelligencePage
from ..pages.memory import MemoryPage
from ..pages.reports import ReportsPage
from ..pages.monitoring import MonitoringPage
from ..pages.settings import SettingsPage
from ..services.workers import Worker


STYLESHEET = """
QMainWindow, QWidget { background: #0b1220; color: #dbe7f7; font-family: Segoe UI, Ubuntu, sans-serif; }
QListWidget { background: #101a2b; border: none; padding: 10px; font-size: 14px; }
QListWidget::item { height: 42px; padding-left: 12px; border-radius: 6px; }
QListWidget::item:selected { background: #165dca; color: white; }
QLineEdit, QComboBox { background: #101a2b; border: 1px solid #263959; border-radius: 6px; padding: 8px; }
QTableWidget { background: #101a2b; alternate-background-color: #0d1727; border: 1px solid #263959; gridline-color: #263959; }
QHeaderView::section { background: #17243a; color: #dbe7f7; border: none; padding: 8px; }
QPushButton { background: #165dca; color: white; border: none; border-radius: 6px; padding: 8px 14px; }
QPushButton:hover { background: #2374ed; }
#pageTitle { font-size: 22px; font-weight: 700; color: #f4f8ff; }
#statCard { background: #101a2b; border: 1px solid #263959; border-radius: 8px; padding: 14px; font-size: 15px; }
QStatusBar { background: #101a2b; border-top: 1px solid #263959; }
"""


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.adapter = AresAdapter()
        self.pool = QThreadPool.globalInstance()
        self._workers = []
        self.setWindowTitle("ARES Desktop")
        self.resize(1280, 800)
        self.setStyleSheet(STYLESHEET)

        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        sidebar = QWidget()
        sidebar.setFixedWidth(230)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        brand = QLabel("  ARES")
        brand.setStyleSheet("font-size: 20px; font-weight: 700; padding: 18px;")
        sidebar_layout.addWidget(brand)
        self.nav = QListWidget()
        for label in [
            "Accueil",
            "Bug Bounty",
            "Missions",
            "Analyses",
            "Intelligence",
            "Mémoire",
            "Rapports",
            "Monitoring",
            "Paramètres",
        ]:
            QListWidgetItem(label, self.nav)
        sidebar_layout.addWidget(self.nav)

        refresh = QPushButton("Actualiser")
        refresh.clicked.connect(self.refresh_all)
        refresh.setContentsMargins(10, 10, 10, 10)
        sidebar_layout.addWidget(refresh)
        layout.addWidget(sidebar)

        self.stack = QStackedWidget()
        self.dashboard = DashboardPage()
        self.programs = ProgramsPage(
            lambda query, platform: self.adapter.programs(query, platform)
        )
        self.missions = MissionsPage(self.adapter.missions)
        self.analyses = AnalysesPage(self.adapter.analyses)
        self.intelligence = IntelligencePage(
            self.adapter.intelligence, self.adapter.rag_search
        )
        self.memory = MemoryPage(self.adapter.memory)
        self.reports = ReportsPage(self.adapter.reports, self.adapter.open_report)
        self.monitoring = MonitoringPage(self.adapter.monitoring)
        self.settings = SettingsPage(self.adapter.settings_status)

        for page in [
            self.dashboard,
            self.programs,
            self.missions,
            self.analyses,
            self.intelligence,
            self.memory,
            self.reports,
            self.monitoring,
            self.settings,
        ]:
            self.stack.addWidget(page)
        layout.addWidget(self.stack)
        self.setCentralWidget(root)

        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.status.showMessage("ARES Desktop prêt")
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        self.refresh_all()

    def refresh_all(self) -> None:
        self.status.showMessage("Actualisation des données...")
        worker = Worker(self.adapter.dashboard)
        worker.signals.succeeded.connect(self._dashboard_loaded)
        worker.signals.failed.connect(self._refresh_failed)
        self._workers.append(worker)
        worker.signals.succeeded.connect(
            lambda _result, worker=worker: self._release_worker(worker)
        )
        worker.signals.failed.connect(
            lambda _message, worker=worker: self._release_worker(worker)
        )
        self.pool.start(worker)
        for page in [
            self.programs,
            self.missions,
            self.analyses,
            self.intelligence,
            self.memory,
            self.reports,
            self.monitoring,
            self.settings,
        ]:
            try:
                page.refresh()
            except Exception as exc:
                self._refresh_failed(str(exc))

    def _dashboard_loaded(self, data: dict) -> None:
        self.dashboard.render(data)
        self.status.showMessage(
            f"ARES {data['engine_version']} • "
            f"SQLite {'prêt' if data['sqlite']['ready'] else 'indisponible'} • "
            f"Ollama {'joignable' if data['ollama']['reachable'] else 'indisponible'}",
        )

    def _refresh_failed(self, message: str) -> None:
        self.status.showMessage(f"Erreur: {message}", 8000)

    def _release_worker(self, worker: Worker) -> None:
        try:
            self._workers.remove(worker)
        except ValueError:
            pass

    def closeEvent(self, event: QCloseEvent) -> None:
        self.pool.waitForDone(5000)
        super().closeEvent(event)
