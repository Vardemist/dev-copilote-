from __future__ import annotations

import argparse

from .ai import OllamaClient
from .config import NetworkMode, load_settings
from .logging import configure_logging
from .storage import Storage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ares",
        description="ARES - Autonomous Research & Ethical Security",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("start", help="Initialize ARES")
    subparsers.add_parser("status", help="Show local status")
    subparsers.add_parser("doctor", help="Verify the installation")

    network = subparsers.add_parser("network", help="Manage network mode")
    network_sub = network.add_subparsers(dest="network_command", required=True)
    network_sub.add_parser("status", help="Show network mode")
    network_set = network_sub.add_parser("set", help="Set network mode")
    network_set.add_argument("mode", choices=["direct", "tor", "offline"])

    config = subparsers.add_parser("config", help="Manage configuration")
    config_sub = config.add_subparsers(dest="config_command", required=True)
    config_sub.add_parser("show", help="Show non-secret configuration")
    return parser


def initialize() -> tuple[object, Storage, object]:
    settings = load_settings()
    settings.home.mkdir(parents=True, exist_ok=True)
    storage = Storage(settings.db_path)
    storage.migrate()
    if storage.get_setting("network_mode") is None:
        storage.set_setting("network_mode", settings.network_mode.value)
    logger = configure_logging(settings.log_path)
    return settings, storage, logger


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings, storage, logger = initialize()

    if args.command == "start":
        print(f"ARES {__import__('ares').__version__} initialized")
        print(f"Data: {settings.home}")
        logger.info("ARES started")
        storage.audit(tool="cli", result="started")
        return 0

    if args.command == "status":
        ollama = OllamaClient(settings.ollama_url, settings.ollama_model)
        healthy, detail = ollama.health()
        mode = storage.get_setting("network_mode", settings.network_mode.value)
        print(f"Database: {settings.db_path}")
        print(f"Network mode: {mode}")
        print(f"Ollama: {'reachable' if healthy else 'unavailable'} ({detail})")
        return 0

    if args.command == "doctor":
        ollama = OllamaClient(settings.ollama_url, settings.ollama_model)
        healthy, detail = ollama.health()
        print(f"Python-compatible: yes")
        print(f"Database: {'ready' if settings.db_path.is_file() else 'missing'}")
        print(f"Ollama: {'ready' if healthy else 'unavailable'}")
        print(detail)
        print("Keyring: checking...")
        try:
            from .secrets import SecretStore

            SecretStore()
            print("Keyring: ready")
        except Exception as exc:
            print(f"Keyring: unavailable ({exc})")
        return 0

    if args.command == "network":
        if args.network_command == "status":
            print(storage.get_setting("network_mode", settings.network_mode.value))
            return 0
        mode = args.mode
        storage.set_setting("network_mode", mode)
        storage.audit(network_mode=mode, tool="cli", result="network_mode_changed")
        print(f"Network mode set to {mode}")
        return 0

    if args.command == "config":
        print(f"ARES_HOME={settings.home}")
        print(f"ARES_OLLAMA_URL={settings.ollama_url}")
        print(f"ARES_OLLAMA_MODEL={settings.ollama_model}")
        print(
            "ARES_NETWORK_MODE="
            f"{storage.get_setting('network_mode', settings.network_mode.value)}"
        )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
