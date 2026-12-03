from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class NetworkMode(str, Enum):
    DIRECT = "direct"
    TOR = "tor"
    OFFLINE = "offline"


@dataclass(frozen=True)
class Settings:
    home: Path
    db_path: Path
    log_path: Path
    backup_dir: Path
    ollama_url: str
    ollama_model: str
    ollama_embedding_model: str | None
    network_mode: NetworkMode


def resolve_home() -> Path:
    configured = os.environ.get("ARES_HOME")
    if configured:
        return Path(configured).expanduser().resolve()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return (Path(local_app_data) / "ARES").resolve()
    return (Path.home() / ".ares").resolve()


def load_settings() -> Settings:
    home = resolve_home()
    try:
        network_mode = NetworkMode(
            os.environ.get("ARES_NETWORK_MODE", "direct").lower()
        )
    except ValueError:
        network_mode = NetworkMode.DIRECT

    return Settings(
        home=home,
        db_path=home / "data" / "ares.db",
        log_path=home / "logs" / "ares.log",
        backup_dir=home / "backups",
        ollama_url=os.environ.get(
            "ARES_OLLAMA_URL", "http://127.0.0.1:11434"
        ).rstrip("/"),
        ollama_model=os.environ.get("ARES_OLLAMA_MODEL", "qwen2.5:7b"),
        ollama_embedding_model=os.environ.get("ARES_OLLAMA_EMBEDDING_MODEL"),
        network_mode=network_mode,
    )
