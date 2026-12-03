from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from logging import Logger
from pathlib import Path
from typing import Sequence

from .ai import OllamaClient
from .config import Settings, load_settings
from .discovery import DiscoveryService
from .discovery.service import SyncAlreadyRunning, SyncResult
from .logging import configure_logging
from .storage import Storage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ares",
        description="ARES - Autonomous Research & Ethical Security",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    start = subparsers.add_parser(
        "start", help="Start ARES with automatic program synchronization"
    )
    start_sync = start.add_mutually_exclusive_group()
    start_sync.add_argument(
        "--watch-sync", dest="watch_sync", action="store_true",
        help="Run the startup sync and keep synchronizing on schedule (default)",
    )
    start_sync.add_argument(
        "--once", dest="watch_sync", action="store_false",
        help="Initialize and perform one startup synchronization, then exit",
    )
    start.set_defaults(watch_sync=True)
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

    programs = subparsers.add_parser("programs", help="Discover and manage programs")
    programs_sub = programs.add_subparsers(dest="programs_command", required=True)
    discover = programs_sub.add_parser("discover", help="Discover from registered feeds")
    discover.add_argument("--file", type=Path, help="Register and read a local JSON feed")
    discover.add_argument("--name", help="Name this local feed")
    listing = programs_sub.add_parser("list", help="List stored programs")
    listing.add_argument("--platform")
    search = programs_sub.add_parser("search", help="Search stored programs")
    search.add_argument("query")
    search.add_argument("--platform")
    show = programs_sub.add_parser("show", help="Show a stored program")
    show.add_argument("program_id", type=int)
    programs_sub.add_parser("refresh", help="Refresh all registered local feeds")

    sync = subparsers.add_parser("sync", help="Synchronize discovery sources")
    sync.add_argument("--watch", action="store_true", help="Run periodically until stopped")
    sync.add_argument(
        "--interval-hours",
        type=int,
        help="Override the saved interval for this watch process",
    )
    sync_sub = sync.add_subparsers(dest="sync_command")
    sync_sub.add_parser("status", help="Show source and synchronization status")
    sync_sub.add_parser("history", help="Show synchronization history")
    sync_config = sync_sub.add_parser("config", help="Show or set synchronization config")
    sync_config.add_argument("--interval-hours", type=int)
    sync_sub.add_parser("pause", help="Pause automatic synchronization")
    sync_sub.add_parser("resume", help="Resume automatic synchronization")
    return parser


def initialize() -> tuple[Settings, Storage, Logger]:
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
        service = DiscoveryService(storage)
        if args.watch_sync:
            return _watch_sync(service, logger)
        return int(not _print_sync_results(service.run_on_startup()))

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

    if args.command == "programs":
        service = DiscoveryService(storage)
        try:
            if args.programs_command == "discover":
                source_id = None
                if args.file:
                    source_id = service.register_local_feed(args.file, args.name)
                return int(not _print_sync_results(service.sync_all(source_id)))
            if args.programs_command == "refresh":
                return int(not _print_sync_results(service.sync_all()))
            if args.programs_command == "list":
                records = service.search_programs(platform=args.platform)
                _print_programs(records)
                return 0
            if args.programs_command == "search":
                records = service.search_programs(args.query, args.platform)
                _print_programs(records)
                return 0
            if args.programs_command == "show":
                record = service.get_program(args.program_id)
                if record is None:
                    print(f"Program {args.program_id} not found", file=sys.stderr)
                    return 1
                print(json.dumps(dict(record), indent=2, ensure_ascii=False))
                history = service.program_history(args.program_id)
                print(f"History entries: {len(history)}")
                return 0
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Discovery error: {exc}", file=sys.stderr)
            logger.error("Discovery operation failed: %s", exc)
            return 1

    if args.command == "sync":
        service = DiscoveryService(storage)
        if args.sync_command == "status":
            print(f"Configuration: {service.config()}")
            for source in service.list_sources():
                print(
                    f"{source['name']}: {source['last_status'] or 'not synchronized'} "
                    f"({source['source_uri']})"
                )
            for connector in service.history(10):
                if connector["status"] == "disabled":
                    print(f"{connector['source_name']}: disabled")
            return 0
        if args.sync_command == "history":
            for record in service.history():
                print(
                    f"{record['started_at']} {record['source_name']} "
                    f"{record['status']} discovered={record['discovered']} "
                    f"new={record['inserted']} updated={record['updated']} "
                    f"unchanged={record['unchanged']} "
                    f"scope_changes={record['scope_changes']}"
                    + (f" error={record['error']}" if record["error"] else "")
                )
            return 0
        if args.sync_command == "config":
            if args.interval_hours is not None:
                service.set_interval(args.interval_hours)
            print(service.config())
            return 0
        if args.sync_command == "pause":
            service.set_paused(True)
            print("Automatic synchronization paused")
            return 0
        if args.sync_command == "resume":
            service.set_paused(False)
            print("Automatic synchronization resumed")
            return 0
        if args.watch:
            if args.interval_hours is not None:
                service.set_interval(args.interval_hours)
            return _watch_sync(service, logger)
        return int(not _print_sync_results(service.sync_all()))

    return 2


def _print_sync_results(results: Sequence[SyncResult]) -> bool:
    if not results:
        print("No synchronization due or synchronization is paused")
        return True
    for result in results:
        print(
            f"{result.source_name}: {result.status} "
            f"discovered={result.discovered} new={result.inserted} "
            f"updated={result.updated} unchanged={result.unchanged}"
            f" scope_changes={result.scope_changes}"
            + (f" error={result.error}" if result.error else "")
        )
        if result.scope_changes:
            print(
                f"IMPORTANT: {result.scope_changes} program scope/rule change(s) "
                "detected; re-check the current official policy before any activity."
            )
    return (
        any(result.status == "success" for result in results)
        and not any(result.status == "failed" for result in results)
    )


def _print_programs(records: Sequence[sqlite3.Row]) -> None:
    if not records:
        print("No programs found")
        return
    for record in records:
        print(
            f"#{record['id']} {record['name']} [{record['platform']}] "
            f"visibility={record['visibility']} status={record['status']} "
            f"url={record['policy_url']}"
        )


def _watch_sync(service: DiscoveryService, logger: Logger) -> int:
    config = service.config()
    interval = int(config["interval_hours"])
    print(f"Automatic sync watcher active; interval={interval}h. Press Ctrl+C to stop.")
    try:
        try:
            _print_sync_results(service.run_on_startup())
        except SyncAlreadyRunning:
            print("Synchronization already active; startup cycle was skipped")
        except (OSError, sqlite3.Error) as exc:
            logger.error("Startup synchronization failed: %s", exc)
            print(f"Startup synchronization failed: {exc}", file=sys.stderr)
        while True:
            try:
                results = service.run_if_due()
                if results:
                    _print_sync_results(results)
            except SyncAlreadyRunning:
                print("Synchronization already active; this cycle was skipped")
            except (OSError, sqlite3.Error) as exc:
                logger.error("Scheduled synchronization failed: %s", exc)
                print(f"Scheduled synchronization failed: {exc}", file=sys.stderr)
            time.sleep(min(interval * 3600, 60))
    except KeyboardInterrupt:
        print("Synchronization watcher stopped")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
