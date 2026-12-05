from __future__ import annotations

from PySide6.QtWidgets import QApplication

from .windows.main_window import MainWindow


def create_application(app: QApplication) -> MainWindow:
    app.setApplicationName("ARES Desktop")
    app.setOrganizationName("ARES")
    return MainWindow()
