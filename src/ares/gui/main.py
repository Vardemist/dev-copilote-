from __future__ import annotations

import sys


def main() -> int:
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        raise SystemExit(
            "ARES Desktop requires the optional GUI dependencies. "
            "Install with: pip install -e '.[gui]'"
        ) from exc

    from ares.gui.application import create_application

    app = QApplication.instance() or QApplication(sys.argv)
    window = create_application(app)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
