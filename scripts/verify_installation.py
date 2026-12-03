from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ares.config import load_settings
from ares.storage import Storage


def main() -> int:
    settings = load_settings()
    storage = Storage(settings.db_path)
    version = storage.migrate()
    print(f"ARES database schema version: {version}")
    print(f"Database: {settings.db_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
