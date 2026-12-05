from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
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
from .phase3.analyzer import SecurityAnalyzer
from .phase3.assets import AssetDiscovery
from .phase3.recon import HTTPObservation, ReconEngine, TLSObservation
from .phase3.reports import ReportGenerator, REPORT_FORMATS
from .phase3.scope import ScopeError, ScopeManager
from .phase4.models import AnalysisStatus
from .phase4.service import IntelligenceService
from .storage import Storage
from .update import UpdateError, UpdateManager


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

    scope = subparsers.add_parser("scope", help="Review and enforce program scope")
    scope_sub = scope.add_subparsers(dest="scope_command", required=True)
    scope_rules = scope_sub.add_parser("rules", help="List a program's scope rules")
    scope_rules.add_argument("program_id", type=int)
    scope_authorize = scope_sub.add_parser(
        "authorize", help="Record a human-reviewed program authorization"
    )
    scope_authorize.add_argument("program_id", type=int)
    scope_authorize.add_argument(
        "--confirm-policy-review",
        action="store_true",
        help="Confirm that the official policy was reviewed",
    )
    scope_authorize.add_argument(
        "--allow-active",
        action="store_true",
        help="Attest that the policy permits the limited active checks ARES provides",
    )
    scope_authorize.add_argument(
        "--invitation-verified",
        action="store_true",
        help="Confirm access; required for private or unknown-visibility programs",
    )
    scope_authorize.add_argument("--note", required=True)
    scope_check = scope_sub.add_parser("check", help="Check one target against scope")
    scope_check.add_argument("program_id", type=int)
    scope_check.add_argument("target")
    scope_check.add_argument("--active", action="store_true")
    scope_check.add_argument("--confirm-active", action="store_true")

    assets = subparsers.add_parser("assets", help="Inventory authorized assets")
    assets_sub = assets.add_subparsers(dest="assets_command", required=True)
    assets_discover = assets_sub.add_parser(
        "discover", help="Collect scoped DNS and certificate-transparency metadata"
    )
    assets_discover.add_argument("program_id", type=int)
    assets_discover.add_argument("--skip-dns", action="store_true")
    assets_discover.add_argument("--skip-certificates", action="store_true")
    assets_list = assets_sub.add_parser("list", help="List stored program assets")
    assets_list.add_argument("program_id", type=int)

    recon = subparsers.add_parser("recon", help="Run a controlled reconnaissance check")
    recon_sub = recon.add_subparsers(dest="recon_command", required=True)
    recon_headers = recon_sub.add_parser(
        "headers", help="Collect allowlisted headers with one authorized HEAD request"
    )
    recon_headers.add_argument("program_id", type=int)
    recon_headers.add_argument("url")
    recon_headers.add_argument("--confirm-active", action="store_true")
    recon_tls = recon_sub.add_parser(
        "tls", help="Inspect TLS protocol and certificate expiry with one handshake"
    )
    recon_tls.add_argument("program_id", type=int)
    recon_tls.add_argument("url")
    recon_tls.add_argument("--confirm-active", action="store_true")

    analyze = subparsers.add_parser(
        "analyze", help="Analyze locally stored reconnaissance observations"
    )
    analyze.add_argument("program_id", type=int)
    analyze.add_argument(
        "--program-factor",
        type=float,
        default=1.0,
        help="Policy-specific impact adjustment between 0.25 and 2.0",
    )
    analyze.add_argument(
        "--impact-factor",
        type=float,
        default=1.0,
        help="Human-assessed impact adjustment between 0.25 and 2.0",
    )

    report = subparsers.add_parser("report", help="Render local security findings")
    report.add_argument("program_id", type=int)
    report.add_argument("--format", choices=sorted(REPORT_FORMATS), default="json")
    report.add_argument("--output", type=Path)

    intel = subparsers.add_parser(
        "intel", help="Search public vulnerability intelligence and correlate locally"
    )
    intel_sub = intel.add_subparsers(dest="intel_command", required=True)
    intel_cve = intel_sub.add_parser("cve", help="Fetch one CVE from NVD/CVE.org and CISA KEV")
    intel_cve.add_argument("cve_id")
    intel_search = intel_sub.add_parser("search", help="Search NVD by product or keyword")
    intel_search.add_argument("keyword")
    intel_search.add_argument("--limit", type=int, default=20)
    intel_analyze = intel_sub.add_parser(
        "analyze", help="Correlate cached advisories with stored scoped observations"
    )
    intel_analyze.add_argument("program_id", type=int)
    intel_analyze.add_argument(
        "--asset-importance",
        type=float,
        default=1.0,
        help="Human-assessed asset importance factor, from 0.25 to 2.0",
    )
    intel_analyze.add_argument(
        "--program-factor",
        type=float,
        default=1.0,
        help="Human-assessed program-context factor, from 0.25 to 2.0",
    )
    intel_matches = intel_sub.add_parser(
        "matches", help="List stored intelligence matches for a program"
    )
    intel_matches.add_argument("program_id", type=int)
    intel_review = intel_sub.add_parser(
        "review", help="Record a human decision for an intelligence match"
    )
    intel_review.add_argument("match_id", type=int)
    intel_review.add_argument(
        "--status",
        required=True,
        choices=[status.value for status in AnalysisStatus],
    )
    intel_review.add_argument("--note", required=True)
    intel_history = intel_sub.add_parser(
        "history", help="Show intelligence fetch and analysis history"
    )
    intel_history.add_argument("--program-id", type=int)
    intel_cves = intel_sub.add_parser("cache", help="List locally cached CVE records")

    analysis = subparsers.add_parser(
        "analysis", help="Normalize, correlate, and report defensive observations"
    )
    analysis_sub = analysis.add_subparsers(dest="analysis_command", required=True)
    analysis_sub.add_parser("status", help="Show local analysis storage status")
    analysis_import = analysis_sub.add_parser(
        "import", help="Import observations from a local JSON file"
    )
    analysis_import.add_argument("program_id", type=int)
    analysis_import.add_argument("--file", type=Path, required=True)
    analysis_run = analysis_sub.add_parser(
        "run", help="Analyze stored observations using local sources only"
    )
    analysis_run.add_argument("program_id", type=int)
    analysis_run.add_argument("--asset-importance", type=float, default=1.0)
    analysis_run.add_argument("--program-factor", type=float, default=1.0)
    analysis_run.add_argument("--rag-limit", type=int, default=3)
    analysis_show = analysis_sub.add_parser(
        "show", help="Show one normalized observation and its evidence"
    )
    analysis_show.add_argument("observation_id")
    analysis_list = analysis_sub.add_parser(
        "list", help="List observations for a program"
    )
    analysis_list.add_argument("program_id", type=int)
    analysis_list.add_argument("--limit", type=int, default=100)
    analysis_report = analysis_sub.add_parser(
        "report", help="Render a saved analysis run"
    )
    analysis_report.add_argument("run_id", type=int)
    analysis_report.add_argument("--format", choices=["json", "markdown"], default="json")
    analysis_report.add_argument("--output", type=Path)
    analysis_sub.add_parser("verify", help="Verify analysis data and report integrity")

    knowledge = subparsers.add_parser(
        "knowledge", help="Collect and inspect public security knowledge locally"
    )
    knowledge_sub = knowledge.add_subparsers(
        dest="knowledge_command", required=True
    )
    knowledge_sub.add_parser("status", help="Show local Knowledge Engine status")
    knowledge_sub.add_parser("sources", help="List registered public sources")
    knowledge_register_source = knowledge_sub.add_parser(
        "add-source",
        help="Register one HTTPS documentation page after reviewing its terms",
    )
    knowledge_register_source.add_argument("name")
    knowledge_register_source.add_argument("url")
    knowledge_register_source.add_argument("--terms-url", required=True)
    knowledge_register_source.add_argument("--license")
    knowledge_register_source.add_argument("--trust-score", type=float)
    knowledge_register_source.add_argument(
        "--terms-reviewed",
        action="store_true",
        required=True,
        help="Confirm that the source terms permit this local collection",
    )
    knowledge_source = knowledge_sub.add_parser(
        "source", help="Enable or disable a public knowledge source"
    )
    knowledge_source.add_argument("name")
    knowledge_source.add_argument("state", choices=["enable", "disable"])
    knowledge_collect = knowledge_sub.add_parser(
        "collect", help="Collect records from one public source"
    )
    knowledge_collect.add_argument("source")
    knowledge_collect.add_argument("--limit", type=int, default=100)
    knowledge_collect.add_argument("--since")
    knowledge_index = knowledge_sub.add_parser(
        "index", help="Index stored Knowledge documents for local search"
    )
    knowledge_index.add_argument("--source")
    knowledge_index.add_argument("--document-id", type=int)
    knowledge_search = knowledge_sub.add_parser(
        "search", help="Search locally stored knowledge documents"
    )
    knowledge_search.add_argument("query", nargs="?", default="")
    knowledge_search.add_argument("--source")
    knowledge_search.add_argument("--document-type")
    knowledge_search.add_argument("--published-after")
    knowledge_search.add_argument("--published-before")
    knowledge_search.add_argument("--minimum-confidence", type=float)
    knowledge_search.add_argument("--verification-status")
    knowledge_search.add_argument("--include-obsolete", action="store_true")
    knowledge_search.add_argument("--limit", type=int, default=100)
    knowledge_history = knowledge_sub.add_parser(
        "history", help="List collection runs"
    )
    knowledge_history.add_argument("--limit", type=int, default=100)
    knowledge_versions = knowledge_sub.add_parser(
        "versions", help="Show the history of one document"
    )
    knowledge_versions.add_argument("document_id", type=int)
    knowledge_quarantine = knowledge_sub.add_parser(
        "quarantine", help="List records rejected by local validation"
    )
    knowledge_quarantine.add_argument("--limit", type=int, default=100)
    knowledge_verify = knowledge_sub.add_parser(
        "verify", help="Verify stored document content hashes"
    )
    knowledge_verify.add_argument("--limit", type=int, default=10_000)
    knowledge_schedule = knowledge_sub.add_parser(
        "schedule", help="Configure or run the opt-in due-source check"
    )
    knowledge_schedule_sub = knowledge_schedule.add_subparsers(
        dest="knowledge_schedule_command", required=True
    )
    knowledge_schedule_sub.add_parser("status", help="Show scheduler configuration")
    knowledge_schedule_enable = knowledge_schedule_sub.add_parser(
        "enable", help="Enable the explicit due-source check"
    )
    knowledge_schedule_enable.add_argument("--interval-hours", type=int)
    knowledge_schedule_sub.add_parser("disable", help="Disable the due-source check")
    knowledge_schedule_run = knowledge_schedule_sub.add_parser(
        "run-due", help="Run sources whose collection interval is due"
    )
    knowledge_schedule_run.add_argument("--limit", type=int, default=100)

    rag = subparsers.add_parser(
        "rag", help="Index and search versioned local knowledge"
    )
    rag_sub = rag.add_subparsers(dest="rag_command", required=True)
    rag_sub.add_parser("status", help="Show local RAG index status")
    rag_index = rag_sub.add_parser("index", help="Index new or changed documents")
    rag_index.add_argument("--source")
    rag_index.add_argument("--document-id", type=int)
    rag_rebuild = rag_sub.add_parser(
        "rebuild", help="Rebuild the RAG index from stored knowledge"
    )
    rag_rebuild.add_argument("--source")
    rag_rebuild.add_argument("--document-id", type=int)
    rag_search = rag_sub.add_parser("search", help="Search indexed passages")
    _add_rag_search_arguments(rag_search)
    rag_ask = rag_sub.add_parser("ask", help="Answer with cited local passages")
    rag_ask.add_argument("question")
    _add_rag_search_arguments(rag_ask, query_argument=False)
    rag_ask.add_argument(
        "--no-generate",
        action="store_true",
        help="Return cited source excerpts without asking Ollama to generate",
    )
    rag_sub.add_parser("verify", help="Verify indexed passages and embeddings")

    credentials = subparsers.add_parser(
        "credentials", help="Manage researcher API tokens in the operating-system keyring"
    )
    credentials_sub = credentials.add_subparsers(
        dest="credentials_command", required=True
    )
    credentials_set = credentials_sub.add_parser("set", help="Store a researcher API token securely")
    credentials_set.add_argument("platform", choices=["bugcrowd"])
    credentials_delete = credentials_sub.add_parser("delete", help="Delete a stored API token")
    credentials_delete.add_argument("platform", choices=["bugcrowd"])
    credentials_status = credentials_sub.add_parser("status", help="Check whether a token is configured")
    credentials_status.add_argument("platform", choices=["bugcrowd"])

    programs = subparsers.add_parser("programs", help="Discover and manage programs")
    programs_sub = programs.add_subparsers(dest="programs_command", required=True)
    discover = programs_sub.add_parser("discover", help="Discover from registered feeds")
    discover.add_argument("--file", type=Path, help="Register and read a local JSON feed")
    discover.add_argument("--name", help="Name this local feed")
    api_preview = programs_sub.add_parser(
        "api-preview", help="Preview engagements available through an authenticated researcher API"
    )
    api_preview.add_argument("platform", choices=["bugcrowd"])
    api_preview.add_argument("--limit", type=int, default=100)
    api_sync = programs_sub.add_parser(
        "api-sync", help="Synchronize authenticated researcher API programs and published scope"
    )
    api_sync.add_argument("platform", choices=["bugcrowd"])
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

    update = subparsers.add_parser("update", help="Check and manage ARES updates")
    update_sub = update.add_subparsers(dest="update_command", required=True)
    update_sub.add_parser("check", help="Check the official GitHub Releases source")
    update_sub.add_parser("status", help="Show update and component status")
    update_sub.add_parser("download", help="Download and verify the latest release")
    install = update_sub.add_parser("install", help="Install a verified staged release")
    install.add_argument(
        "--yes", action="store_true", help="Confirm installation without prompting"
    )
    update_sub.add_parser("history", help="Show update history")
    rollback = update_sub.add_parser("rollback", help="Restore the previous signed version")
    rollback.add_argument(
        "--yes", action="store_true", help="Confirm rollback without prompting"
    )
    update_config = update_sub.add_parser("config", help="Show or set update configuration")
    update_config.add_argument("--interval-hours", type=int)
    update_config.add_argument("--auto-check", choices=["enable", "disable"])
    update_config.add_argument("--auto-install", choices=["enable", "disable"])

    workflow = subparsers.add_parser(
        "workflow", help="Run and inspect controlled local workflows"
    )
    workflow_sub = workflow.add_subparsers(dest="workflow_command", required=True)
    workflow_run = workflow_sub.add_parser(
        "run", help="Run the local preflight, analysis, and report workflow"
    )
    workflow_run.add_argument("program_id", type=int)
    workflow_run.add_argument("--format", choices=["json", "markdown"], default="markdown")
    workflow_run.add_argument("--output", type=Path)
    workflow_list = workflow_sub.add_parser("list", help="List workflow runs")
    workflow_list.add_argument("--program-id", type=int)
    workflow_list.add_argument("--limit", type=int, default=50)
    workflow_show = workflow_sub.add_parser("show", help="Show one workflow run")
    workflow_show.add_argument("run_id", type=int)

    mission = subparsers.add_parser(
        "mission", help="Plan or run a controlled Bug Bounty analysis mission"
    )
    mission_sub = mission.add_subparsers(dest="mission_command", required=True)
    mission_plan = mission_sub.add_parser(
        "plan", help="Inspect readiness and planned steps without network activity"
    )
    mission_plan.add_argument("program_id", type=int)
    mission_run = mission_sub.add_parser(
        "run", help="Run local analysis and reporting for an approved program"
    )
    mission_run.add_argument("program_id", type=int)
    mission_run.add_argument("--format", choices=["json", "markdown"], default="markdown")
    mission_run.add_argument("--output", type=Path)
    mission_run.add_argument(
        "--confirm-passive-discovery",
        action="store_true",
        help="Explicitly allow scoped DNS and public certificate-transparency lookups",
    )

    learning = subparsers.add_parser(
        "learning", help="Store human feedback and inspect advisory recommendations"
    )
    learning_sub = learning.add_subparsers(dest="learning_command", required=True)
    learning_feedback = learning_sub.add_parser(
        "feedback", help="Record or list analyst feedback"
    )
    feedback_sub = learning_feedback.add_subparsers(
        dest="feedback_command", required=True
    )
    feedback_add = feedback_sub.add_parser("add", help="Record analyst feedback")
    feedback_add.add_argument("program_id", type=int)
    feedback_add.add_argument(
        "feedback_type",
        choices=[
            "false_positive", "severity_correction",
            "recommendation_feedback", "analyst_note",
        ],
    )
    feedback_add.add_argument("--origin", required=True)
    feedback_add.add_argument(
        "--details",
        default="{}",
        help=(
            'JSON metadata; recommendation_feedback may include '
            '"assessment": "helpful", "not_helpful", or "incorrect"'
        ),
    )
    feedback_add.add_argument(
        "--confirm-human-review", dest="human_validated", action="store_true",
        help="Mark this feedback as explicitly reviewed by a human",
    )
    feedback_list = feedback_sub.add_parser("list", help="List stored feedback")
    feedback_list.add_argument("--program-id", type=int)
    feedback_list.add_argument("--limit", type=int, default=100)
    learning_recommend = learning_sub.add_parser(
        "recommend", help="Generate deterministic advisory recommendations"
    )
    learning_recommend.add_argument("program_id", type=int)
    learning_recommend.add_argument("--history-limit", type=int, default=10)
    learning_history = learning_sub.add_parser(
        "history", help="Inspect verified local analysis history and trends"
    )
    learning_history.add_argument("program_id", type=int)
    learning_history.add_argument("--limit", type=int, default=10)

    learning_experience = learning_sub.add_parser("experience", help="Manage long-term experiences")
    experience_sub = learning_experience.add_subparsers(dest="experience_command", required=True)
    experience_add = experience_sub.add_parser("add")
    experience_add.add_argument("experience_type")
    experience_add.add_argument("description")
    experience_add.add_argument("--evidence", default="{}")
    experience_add.add_argument("--confirm-human-review", dest="human_validated", action="store_true")
    experience_list = experience_sub.add_parser("list")
    experience_list.add_argument("--validated-only", action="store_true")
    experience_list.add_argument("--limit", type=int, default=100)
    learning_sub.add_parser("performance")
    learning_sub.add_parser("train")
    learning_model = learning_sub.add_parser("model", help="Review a statistical candidate")
    model_sub = learning_model.add_subparsers(dest="model_command", required=True)
    model_approve = model_sub.add_parser("approve", help="Approve candidate for future evaluation only")
    model_approve.add_argument("model_version_id", type=int)
    model_approve.add_argument("--confirm-human-review", action="store_true", required=True)
    monitor = subparsers.add_parser("monitor", help="Monitor public CVE advisories")
    monitor_sub = monitor.add_subparsers(dest="monitor_command", required=True)
    monitor_cve = monitor_sub.add_parser("cve")
    monitor_cve_sub = monitor_cve.add_subparsers(dest="monitor_cve_command", required=True)
    monitor_cve_sub.add_parser("status")
    monitor_add = monitor_cve_sub.add_parser("add")
    monitor_add.add_argument("keyword")
    monitor_remove = monitor_cve_sub.add_parser("remove")
    monitor_remove.add_argument("keyword")
    monitor_config = monitor_cve_sub.add_parser("config")
    monitor_config.add_argument("--enabled", choices=["enable", "disable"])
    monitor_config.add_argument("--interval-hours", type=int)
    monitor_cve_sub.add_parser("run")
    monitor_cve_sub.add_parser("run-due")
    subparsers.add_parser("dashboard", help="Show the read-only Phase 7 dashboard")
    return parser


def _add_rag_search_arguments(
    parser: argparse.ArgumentParser, *, query_argument: bool = True
) -> None:
    if query_argument:
        parser.add_argument("query")
    parser.add_argument("--source")
    parser.add_argument("--document-type")
    parser.add_argument("--published-after")
    parser.add_argument("--published-before")
    parser.add_argument("--minimum-confidence", type=float)
    parser.add_argument("--product")
    parser.add_argument("--identifier")
    parser.add_argument("--cve-id")
    parser.add_argument("--cwe-id")
    parser.add_argument("--technique")
    parser.add_argument("--verification-status")
    parser.add_argument("--include-unverified", action="store_true")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument(
        "--lexical-only",
        action="store_true",
        help="Do not request embeddings for semantic retrieval",
    )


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
        updater = UpdateManager(storage, settings.home / "cache")
        if args.watch_sync:
            return _watch_sync(service, logger, updater)
        update_result = updater.run_on_startup()
        _print_update_result(update_result)
        if update_result and update_result.status == "installed":
            return 0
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
            "ARES_OLLAMA_EMBEDDING_MODEL="
            f"{settings.ollama_embedding_model or ''}"
        )
        print(
            "ARES_NETWORK_MODE="
            f"{storage.get_setting('network_mode', settings.network_mode.value)}"
        )
        return 0

    if args.command == "scope":
        scope_service = ScopeManager(storage)
        try:
            if args.scope_command == "rules":
                approval = scope_service.approval(args.program_id)
                print(
                    json.dumps(
                        {
                            "program_id": args.program_id,
                            "approved": bool(approval),
                            "approval": dict(approval) if approval else None,
                            "rules": [
                                dict(row) for row in scope_service.rules(args.program_id)
                            ],
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.scope_command == "authorize":
                fingerprint = scope_service.authorize_program(
                    args.program_id,
                    policy_reviewed=args.confirm_policy_review,
                    note=args.note,
                    active_allowed=args.allow_active,
                    invitation_verified=args.invitation_verified,
                )
                print(f"Program authorization recorded; scope fingerprint={fingerprint}")
                print("Scope changes invalidate this approval and require review again.")
                return 0
            decision = scope_service.check(
                args.program_id,
                args.target,
                active=args.active,
                human_approved=args.confirm_active,
            )
            print(f"{'AUTHORIZED' if decision.allowed else 'DENIED'}: {decision.reason}")
            return int(not decision.allowed)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Scope error: {exc}", file=sys.stderr)
            logger.error("Scope operation failed: %s", exc)
            return 1

    if args.command == "assets":
        assets_service = AssetDiscovery(storage)
        try:
            if args.assets_command == "list":
                records = assets_service.list_assets(args.program_id)
                print(json.dumps(records, indent=2, ensure_ascii=False))
                return 0
            result = assets_service.discover(
                args.program_id,
                include_dns=not args.skip_dns,
                include_certificates=not args.skip_certificates,
            )
            print(
                json.dumps(
                    {
                        "program_id": result.program_id,
                        "assets": list(result.discovered),
                        "issues": [issue.__dict__ for issue in result.issues],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return int(bool(result.issues))
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Asset discovery error: {exc}", file=sys.stderr)
            logger.error("Asset discovery failed: %s", exc)
            return 1

    if args.command == "recon":
        engine = ReconEngine(ScopeManager(storage))
        try:
            if args.recon_command == "headers":
                observation = engine.headers(
                    args.program_id,
                    args.url,
                    confirm_active=args.confirm_active,
                )
                print(
                    json.dumps(
                        {
                            "observation": "stored",
                            "type": "http",
                            "asset": observation.asset,
                            "method": observation.method,
                            "status_code": observation.status_code,
                            "headers": observation.headers,
                            "technologies": observation.technologies,
                            "observed_at": observation.observed_at,
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            observation = engine.tls(
                args.program_id,
                args.url,
                confirm_active=args.confirm_active,
            )
            print(
                json.dumps(
                    {
                        "observation": "stored",
                        "type": "tls",
                        "asset": observation.asset,
                        "negotiated_version": observation.negotiated_version,
                        "certificate_expires_at": observation.certificate_expires_at,
                        "verified": observation.verified,
                        "observed_at": observation.observed_at,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Recon error: {exc}", file=sys.stderr)
            logger.error("Reconnaissance failed: %s", exc)
            return 1

    if args.command == "analyze":
        engine = ReconEngine(ScopeManager(storage))
        analyzer = SecurityAnalyzer(storage)
        try:
            observations = engine.observations(args.program_id)
            if not observations:
                print("No stored observations found for this program", file=sys.stderr)
                return 1
            count = 0
            for row in observations:
                data = row["data"]
                if row["observation_type"] == "http":
                    observation = HTTPObservation(
                        program_id=args.program_id,
                        asset=str(row["asset"]),
                        status_code=int(data["status_code"]),
                        headers=dict(data["headers"]),
                        technologies=tuple(data.get("technologies", [])),
                        observed_at=str(row["observed_at"]),
                        method=str(data.get("method", "HEAD")),
                        source=str(row["source"]),
                    )
                    result = analyzer.analyze_http(
                        observation,
                        program_factor=args.program_factor,
                        impact_factor=args.impact_factor,
                    )
                elif row["observation_type"] == "tls":
                    observation = TLSObservation(
                        program_id=args.program_id,
                        asset=str(row["asset"]),
                        negotiated_version=str(data["negotiated_version"]),
                        certificate_expires_at=str(data["certificate_expires_at"]),
                        observed_at=str(row["observed_at"]),
                        verified=bool(data.get("verified", True)),
                        source=str(row["source"]),
                    )
                    result = analyzer.analyze_tls(
                        observation,
                        program_factor=args.program_factor,
                        impact_factor=args.impact_factor,
                    )
                else:
                    logger.warning(
                        "Ignoring unsupported observation type %s", row["observation_type"]
                    )
                    continue
                count += len(result.findings)
            print(f"Analysis complete; {count} potential finding(s) recorded")
            return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError, TypeError) as exc:
            print(f"Analysis error: {exc}", file=sys.stderr)
            logger.error("Security analysis failed: %s", exc)
            return 1

    if args.command == "report":
        generator = ReportGenerator(storage)
        try:
            if args.output:
                path = generator.save(args.program_id, args.format, args.output)
                print(f"Report saved locally: {path}")
            else:
                print(generator.render(args.program_id, args.format))
            return 0
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"Report error: {exc}", file=sys.stderr)
            logger.error("Report generation failed: %s", exc)
            return 1

    if args.command == "monitor":
        from .adaptive import AdaptiveService
        service = AdaptiveService(storage)
        try:
            command = args.monitor_cve_command
            if command == "status": result = service.monitor_status()
            elif command == "add": result = service.watch_keyword(args.keyword)
            elif command == "remove": result = service.watch_keyword(args.keyword, remove=True)
            elif command == "config":
                result = service.configure_monitor(
                    enabled=(args.enabled == "enable") if args.enabled is not None else None,
                    interval_hours=args.interval_hours)
            elif command == "run": result = service.run_cve_monitor(force=True)
            else: result = service.run_cve_monitor(force=False)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return int(result.get("status") == "partial")
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Monitor error: {exc}", file=sys.stderr)
            logger.error("CVE monitor failed: %s", exc)
            return 1

    if args.command == "dashboard":
        from .adaptive import AdaptiveService
        try:
            print(json.dumps(AdaptiveService(storage).dashboard(), indent=2, ensure_ascii=False))
            return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Dashboard error: {exc}", file=sys.stderr)
            logger.error("Dashboard failed: %s", exc)
            return 1

    if args.command == "learning":
        from .adaptive import AdaptiveService
        from .learning import LearningError, LearningService

        service = LearningService(storage)
        adaptive = AdaptiveService(storage)
        try:
            if args.learning_command == "experience":
                if args.experience_command == "add":
                    result = adaptive.add_experience(args.experience_type, args.description,
                        evidence=args.evidence, human_validated=args.human_validated)
                else:
                    result = adaptive.list_experiences(validated_only=args.validated_only, limit=args.limit)
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if args.learning_command == "performance":
                print(json.dumps(adaptive.recommendation_performance(), indent=2, ensure_ascii=False))
                return 0
            if args.learning_command == "train":
                result = adaptive.train_recommendation_model()
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return int(result.get("status") not in {"candidate_created", "insufficient_data", "insufficient_class_balance"})
            if args.learning_command == "model":
                result = adaptive.approve_candidate_model(args.model_version_id, confirmed=args.confirm_human_review)
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if args.learning_command == "feedback":
                if args.feedback_command == "add":
                    try:
                        details = json.loads(args.details)
                    except json.JSONDecodeError as exc:
                        raise LearningError("--details must be valid JSON") from exc
                    result = service.add_feedback(
                        args.program_id,
                        args.feedback_type,
                        origin=args.origin,
                        details=details,
                        human_validated=args.human_validated,
                    )
                else:
                    result = service.list_feedback(
                        program_id=args.program_id, limit=args.limit
                    )
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if args.learning_command == "recommend":
                print(json.dumps(
                    service.recommendations(
                        args.program_id, history_limit=args.history_limit
                    ),
                    indent=2,
                    ensure_ascii=False,
                ))
                return 0
            if args.learning_command == "history":
                print(json.dumps(
                    service.history(args.program_id, limit=args.limit),
                    indent=2,
                    ensure_ascii=False,
                ))
                return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Learning error: {exc}", file=sys.stderr)
            logger.error("Learning operation failed: %s", exc)
            return 1

    if args.command == "mission":
        from .workflows import WorkflowError, WorkflowService

        service = WorkflowService(storage, report_dir=settings.home / "reports")
        try:
            if args.mission_command == "plan":
                program = DiscoveryService(storage).get_program(args.program_id)
                if program is None:
                    raise ValueError(f"Unknown program id: {args.program_id}")
                approval = ScopeManager(storage).approval(args.program_id)
                with storage.connect() as connection:
                    scope_rows = connection.execute(
                        "SELECT rule FROM scopes WHERE program_id=? "
                        "AND rule_type='included' AND allowed=1 ORDER BY rule",
                        (args.program_id,),
                    ).fetchall()
                    included = len(scope_rows)
                    first_scope_rule = scope_rows[0]["rule"] if scope_rows else None
                invitation_verified = (
                    program["visibility"] != "private" or bool(program["invitation_valid"])
                )
                scope_current = bool(
                    approval and approval["policy_reviewed"] and first_scope_rule
                    and ScopeManager(storage).check(
                        args.program_id,
                        first_scope_rule,
                        action="passive_recon",
                        active=False,
                    ).allowed
                )
                connectors = [
                    {
                        "platform": "hackerone",
                        "status": "api_documented_credentials_required",
                        "endpoint": "GET https://api.hackerone.com/v1/hackers/programs",
                        "credentials": "Hacker API username and token",
                    },
                    {
                        "platform": "bugcrowd",
                        "status": "api_documented_credentials_required",
                        "endpoint": "GET https://hacker-api.bugcrowd.com/v1/engagements",
                        "credentials": "Hacker API token and verified researcher identity",
                    },
                    {
                        "platform": "intigriti",
                        "status": "researcher_api_beta_credentials_required",
                        "endpoint": "Researcher API v1",
                        "credentials": "Researcher personal access token",
                    },
                ]
                print(json.dumps({
                    "program_id": args.program_id,
                    "program": program["name"],
                    "status": program["status"],
                    "policy_url": program["policy_url"],
                    "included_scope_rules": included,
                    "policy_reviewed": bool(approval and approval["policy_reviewed"]),
                    "invitation_verified": invitation_verified,
                    "scope_approval_current": scope_current,
                    "platform_connectors": connectors,
                    "planned_steps": [
                        "preflight",
                        *(
                            ["passive_asset_inventory"]
                            if storage.get_setting("network_mode", "direct") == "direct"
                            else ["passive_asset_inventory_skipped_network_mode"]
                        ),
                        "local_analysis",
                        "local_report",
                    ],
                    "active_target_probes": "not part of automatic mission execution",
                    "ready_for_local_analysis": bool(
                        program["status"] == "active" and included > 0
                        and approval and approval["policy_reviewed"]
                        and invitation_verified and scope_current
                    ),
                }, indent=2, ensure_ascii=False))
                return 0
            result = service.run(
                args.program_id,
                report_format=args.format,
                output=args.output,
                discover_assets=args.confirm_passive_discovery,
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Mission error: {exc}", file=sys.stderr)
            logger.error("Mission operation failed: %s", exc)
            return 1

    if args.command == "workflow":
        from .workflows import WorkflowError, WorkflowService

        service = WorkflowService(storage, report_dir=settings.home / "reports")
        try:
            if args.workflow_command == "run":
                result = service.run(
                    args.program_id, report_format=args.format, output=args.output
                )
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if args.workflow_command == "list":
                print(
                    json.dumps(
                        service.list_runs(
                            program_id=args.program_id, limit=args.limit
                        ),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.workflow_command == "show":
                print(
                    json.dumps(
                        service.get_run(args.run_id),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Workflow error: {exc}", file=sys.stderr)
            logger.error("Workflow operation failed: %s", exc)
            return 1

    if args.command == "intel":
        intelligence = IntelligenceService(storage)
        try:
            if args.intel_command == "cve":
                record = intelligence.lookup_cve(args.cve_id)
                print(json.dumps(_cve_summary(record), indent=2, ensure_ascii=False))
                return 0
            if args.intel_command == "search":
                records = intelligence.search_cves(args.keyword, limit=args.limit)
                print(
                    json.dumps(
                        [_cve_summary(record) for record in records],
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.intel_command == "analyze":
                result = intelligence.analyze_program(
                    args.program_id,
                    asset_importance=args.asset_importance,
                    program_factor=args.program_factor,
                )
                print(
                    json.dumps(
                        {
                            "run_id": result.run_id,
                            "program_id": result.program_id,
                            "matches": list(result.matches),
                            "relations": list(result.relations),
                            "skipped_findings": result.skipped_findings,
                            "warning": "Potential matches are not confirmed vulnerabilities.",
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.intel_command == "matches":
                print(
                    json.dumps(
                        intelligence.matches_for_program(args.program_id),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.intel_command == "review":
                print(
                    json.dumps(
                        intelligence.review_match(
                            args.match_id, args.status, args.note
                        ),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.intel_command == "history":
                print(
                    json.dumps(
                        intelligence.runs(args.program_id),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.intel_command == "cache":
                print(
                    json.dumps(
                        intelligence.cached_cves(),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Intelligence error: {exc}", file=sys.stderr)
            logger.error("Vulnerability intelligence operation failed: %s", exc)
            return 1

    if args.command == "analysis":
        from .analysis import AnalysisService

        service = AnalysisService(storage)
        try:
            if args.analysis_command == "status":
                print(json.dumps(service.status(), indent=2, ensure_ascii=False))
                return 0
            if args.analysis_command == "import":
                result = service.import_file(args.program_id, args.file)
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if args.analysis_command == "run":
                result = service.run(
                    args.program_id,
                    asset_importance=args.asset_importance,
                    program_factor=args.program_factor,
                    rag_limit=args.rag_limit,
                )
                print(json.dumps(result.report, indent=2, ensure_ascii=False))
                return 0
            if args.analysis_command == "show":
                print(
                    json.dumps(
                        service.show(args.observation_id),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.analysis_command == "list":
                print(
                    json.dumps(
                        service.list(args.program_id, limit=args.limit),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.analysis_command == "report":
                if args.output:
                    path = service.save_report(
                        args.run_id, args.format, args.output
                    )
                    print(f"Report saved locally: {path}")
                else:
                    print(service.report(args.run_id, args.format))
                return 0
            if args.analysis_command == "verify":
                result = service.verify()
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return int(result["invalid"] > 0)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Analysis error: {exc}", file=sys.stderr)
            logger.error("Analysis operation failed")
            return 1

    if args.command == "knowledge":
        from dataclasses import asdict

        from .knowledge.collector import KnowledgeCollector
        from .knowledge.repository import KnowledgeRepository
        from .knowledge.scheduler import KnowledgeScheduler

        repository = KnowledgeRepository(storage)
        collector = KnowledgeCollector(storage, repository=repository)
        scheduler = KnowledgeScheduler(collector)
        try:
            if args.knowledge_command == "sources":
                print(json.dumps(collector.sources(), indent=2, ensure_ascii=False))
                return 0
            if args.knowledge_command == "status":
                sources = collector.sources()
                print(
                    json.dumps(
                        {
                            **repository.status(),
                            "network_mode": settings.network_mode.value,
                            "enabled_sources": sum(
                                bool(item["enabled"]) for item in sources
                            ),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.knowledge_command == "add-source":
                result = repository.register_documentation_source(
                    args.name,
                    args.url,
                    terms_url=args.terms_url,
                    terms_reviewed=args.terms_reviewed,
                    license=args.license,
                    trust_score=args.trust_score,
                )
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if args.knowledge_command == "source":
                collector.sources()
                repository.set_source_enabled(
                    args.name, args.state == "enable"
                )
                print(f"Knowledge source {args.name} {args.state}d")
                return 0
            if args.knowledge_command == "collect":
                result = collector.collect(
                    args.source, limit=args.limit, since=args.since
                )
                print(json.dumps(asdict(result), indent=2, ensure_ascii=False))
                return int(result.status != "success")
            if args.knowledge_command == "index":
                from .rag import (
                    OllamaEmbeddingProvider,
                    OllamaLocalClient,
                    RagIndexer,
                    RagRepository,
                )

                embedding_provider = None
                if settings.ollama_embedding_model:
                    embedding_provider = OllamaEmbeddingProvider(
                        OllamaLocalClient(settings.ollama_url),
                        settings.ollama_embedding_model,
                    )
                result = RagIndexer(
                    RagRepository(storage),
                    embedding_provider=embedding_provider,
                ).index(source=args.source, document_id=args.document_id)
                print(json.dumps(asdict(result), indent=2, ensure_ascii=False))
                return int(result.status != "success")
            if args.knowledge_command == "search":
                results = repository.search(
                    args.query,
                    source=args.source,
                    document_type=args.document_type,
                    published_after=args.published_after,
                    published_before=args.published_before,
                    minimum_confidence=args.minimum_confidence,
                    verification_status=args.verification_status,
                    include_obsolete=args.include_obsolete,
                    limit=args.limit,
                )
                print(json.dumps(results, indent=2, ensure_ascii=False))
                return 0
            if args.knowledge_command == "history":
                print(
                    json.dumps(
                        repository.history(args.limit), indent=2, ensure_ascii=False
                    )
                )
                return 0
            if args.knowledge_command == "versions":
                print(
                    json.dumps(
                        repository.document_versions(args.document_id),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.knowledge_command == "quarantine":
                print(
                    json.dumps(
                        repository.quarantine(args.limit),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.knowledge_command == "verify":
                result = repository.verify(args.limit)
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return int(result["invalid"] > 0)
            if args.knowledge_command == "schedule":
                if args.knowledge_schedule_command == "status":
                    print(
                        json.dumps(
                            {
                                "enabled": scheduler.enabled,
                                "interval_hours": scheduler.interval_hours,
                            },
                            indent=2,
                        )
                    )
                    return 0
                if args.knowledge_schedule_command == "enable":
                    scheduler.configure(
                        enabled=True, interval_hours=args.interval_hours
                    )
                    print(
                        f"Knowledge scheduler enabled; interval="
                        f"{scheduler.interval_hours}h"
                    )
                    return 0
                if args.knowledge_schedule_command == "disable":
                    scheduler.configure(enabled=False)
                    print("Knowledge scheduler disabled")
                    return 0
                results = scheduler.run_due(limit=args.limit)
                print(
                    json.dumps(
                        [asdict(result) for result in results],
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return int(
                    any(result.status != "success" for result in results)
                )
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"Knowledge error: {exc}", file=sys.stderr)
            logger.error("Knowledge operation failed: %s", exc)
            return 1

    if args.command == "rag":
        from dataclasses import asdict

        from .rag import (
            OllamaAnswerGenerator,
            OllamaEmbeddingProvider,
            OllamaLocalClient,
            OllamaRagError,
            RagAnswerer,
            RagIndexer,
            RagRepository,
            RagRetriever,
        )

        repository = RagRepository(storage)
        ollama_client: OllamaLocalClient | None = None
        try:
            if args.rag_command == "status":
                try:
                    ollama_client = OllamaLocalClient(settings.ollama_url)
                    installed_models = ollama_client.list_models()
                    ollama_status = {
                        "available": True,
                        "detail": "Ollama is available on the configured loopback endpoint",
                        "installed_models": [
                            str(item["name"]) for item in installed_models
                        ],
                    }
                except (OllamaRagError, OSError, ValueError) as exc:
                    ollama_status = {
                        "available": False,
                        "detail": str(exc),
                        "installed_models": [],
                    }
                print(
                    json.dumps(
                        {
                            **repository.index_status(),
                            "embedding_model_configured": (
                                settings.ollama_embedding_model
                            ),
                            "generation_model_configured": settings.ollama_model,
                            "ollama": ollama_status,
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            if args.rag_command in ("index", "rebuild"):
                embedding_provider = None
                if settings.ollama_embedding_model:
                    ollama_client = OllamaLocalClient(settings.ollama_url)
                    embedding_provider = OllamaEmbeddingProvider(
                        ollama_client, settings.ollama_embedding_model
                    )
                result = RagIndexer(
                    repository, embedding_provider=embedding_provider
                ).index(
                    source=args.source,
                    document_id=args.document_id,
                    rebuild=args.rag_command == "rebuild",
                )
                print(json.dumps(asdict(result), indent=2, ensure_ascii=False))
                return int(result.status != "success")
            if args.rag_command == "verify":
                result = repository.verify()
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return int(result["invalid"] > 0)

            search_options = {
                "source": args.source,
                "document_type": args.document_type,
                "published_after": args.published_after,
                "published_before": args.published_before,
                "minimum_confidence": args.minimum_confidence,
                "product": args.product,
                "identifier": args.identifier,
                "cve_id": args.cve_id,
                "cwe_id": args.cwe_id,
                "technique": args.technique,
                "verification_status": args.verification_status,
                "include_unverified": args.include_unverified,
                "limit": args.limit,
                "semantic": not args.lexical_only,
            }
            embedding_provider = None
            if not args.lexical_only and settings.ollama_embedding_model:
                ollama_client = OllamaLocalClient(settings.ollama_url)
                embedding_provider = OllamaEmbeddingProvider(
                    ollama_client, settings.ollama_embedding_model
                )
            retriever = RagRetriever(
                repository, embedding_provider=embedding_provider
            )
            if args.rag_command == "search":
                result = retriever.search(args.query, **search_options)
                print(
                    json.dumps(asdict(result), indent=2, ensure_ascii=False)
                )
                return 0
            if not args.no_generate:
                if ollama_client is None:
                    ollama_client = OllamaLocalClient(settings.ollama_url)
                generator = OllamaAnswerGenerator(
                    ollama_client, settings.ollama_model
                )
            else:
                generator = None
            answer = RagAnswerer(retriever, generator=generator).ask(
                args.question, **search_options
            )
            print(json.dumps(asdict(answer), indent=2, ensure_ascii=False))
            return 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"RAG error: {exc}", file=sys.stderr)
            logger.error("RAG operation failed: %s", exc)
            return 1

    if args.command == "credentials":
        from getpass import getpass
        from .secrets import SecretStore

        try:
            secret_name = f"researcher_api:{args.platform}:token"
            secrets = SecretStore()
            if args.credentials_command == "set":
                token = getpass(f"{args.platform.title()} researcher API token: ").strip()
                if not token:
                    raise ValueError("An empty API token cannot be stored")
                secrets.set(secret_name, token)
                print(f"{args.platform.title()} API token stored in the OS keyring")
            elif args.credentials_command == "delete":
                if secrets.get(secret_name) is None:
                    print(f"{args.platform.title()} API token was not configured")
                else:
                    secrets.delete(secret_name)
                    print(f"{args.platform.title()} API token deleted")
            else:
                print(
                    f"{args.platform.title()} API token: "
                    f"{'configured' if secrets.get(secret_name) else 'not configured'}"
                )
            return 0
        except Exception as exc:
            print(f"Credential error: {type(exc).__name__}: {exc}", file=sys.stderr)
            logger.error("Credential operation failed: %s", type(exc).__name__)
            return 1

    if args.command == "programs":
        service = DiscoveryService(storage)
        try:
            if args.programs_command == "api-sync":
                if args.platform != "bugcrowd":
                    raise ValueError("Unsupported researcher API platform")
                return int(not _print_sync_results(service.sync_bugcrowd()))
            if args.programs_command == "api-preview":
                from .discovery.api import BugcrowdResearcherAPI
                from .secrets import SecretStore

                token = SecretStore().get("researcher_api:bugcrowd:token")
                if not token:
                    raise ValueError(
                        "No Bugcrowd token configured. Run: ares credentials set bugcrowd"
                    )
                records = BugcrowdResearcherAPI(token).list_engagements(limit=args.limit)
                print(json.dumps(
                    {
                        "platform": "bugcrowd",
                        "mode": "read_only_preview",
                        "count": len(records),
                        "engagements": [
                            {
                                "id": item.external_id,
                                "name": item.name,
                                "code": item.code,
                                "state": item.state,
                                "type": item.engagement_type,
                                "updated_at": item.updated_at,
                                "scope_available": bool(item.scope_url),
                            }
                            for item in records
                        ],
                    },
                    indent=2,
                    ensure_ascii=False,
                ))
                return 0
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

    if args.command == "update":
        updater = UpdateManager(storage, settings.home / "cache")
        try:
            if args.update_command == "check":
                result = updater.check()
                _print_update_result(result)
                return int(result.status == "failed")
            if args.update_command == "status":
                print(json.dumps(updater.status(), indent=2, ensure_ascii=False))
                return 0
            if args.update_command == "download":
                path = updater.download()
                print(f"Downloaded and verified update: {path}")
                print("Verified using the GitHub release digest and repository attestation.")
                return 0
            if args.update_command == "install":
                if not _confirm_action("Install the verified ARES update?", args.yes):
                    print("Installation cancelled")
                    return 1
                version = updater.install(confirmed=True)
                print(f"ARES {version} installed. Restart ARES to use the new version.")
                return 0
            if args.update_command == "history":
                for row in updater.history():
                    print(
                        f"{row['timestamp']} {row['action']} {row['status']} "
                        f"{row['current_version']} -> {row['target_version'] or '-'}"
                        + (f" error={row['error']}" if row["error"] else "")
                    )
                return 0
            if args.update_command == "rollback":
                if not _confirm_action("Roll back to the previous verified ARES version?", args.yes):
                    print("Rollback cancelled")
                    return 1
                version = updater.rollback(confirmed=True)
                print(f"ARES rolled back to {version}. Restart ARES to use it.")
                return 0
            if args.update_command == "config":
                updater.set_config(
                    interval_hours=args.interval_hours,
                    auto_check=(
                        args.auto_check == "enable"
                        if args.auto_check is not None
                        else None
                    ),
                    auto_install=(
                        args.auto_install == "enable"
                        if args.auto_install is not None
                        else None
                    ),
                )
                print(updater.config())
                return 0
        except (OSError, ValueError, UpdateError, subprocess.SubprocessError) as exc:
            print(f"Update error: {exc}", file=sys.stderr)
            logger.error("Update operation failed: %s", exc)
            return 1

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


def _cve_summary(record: object) -> dict[str, object]:
    return {
        "cve_id": getattr(record, "cve_id"),
        "status": getattr(record, "status"),
        "description": getattr(record, "description"),
        "published_at": getattr(record, "published_at"),
        "modified_at": getattr(record, "modified_at"),
        "products": [
            product.__dict__ for product in getattr(record, "products")
        ],
        "cvss": {
            "version": getattr(record, "cvss_version"),
            "score": getattr(record, "cvss_score"),
            "severity": getattr(record, "cvss_severity"),
            "source": "official NVD data" if getattr(record, "cvss_score") is not None else None,
        },
        "references": list(getattr(record, "references")),
        "known_exploited": getattr(record, "known_exploited"),
        "kev_date_added": getattr(record, "kev_date_added"),
        "fetched_at": getattr(record, "fetched_at"),
        "source_metadata": getattr(record, "source_metadata"),
        "stale": getattr(record, "stale"),
    }


def _watch_sync(
    service: DiscoveryService, logger: Logger, updater: UpdateManager | None = None
) -> int:
    config = service.config()
    interval = int(config["interval_hours"])
    print(f"Automatic sync watcher active; interval={interval}h. Press Ctrl+C to stop.")
    try:
        if updater is not None:
            update_result = None
            try:
                update_result = updater.run_on_startup()
                _print_update_result(update_result)
            except (OSError, ValueError, UpdateError, subprocess.SubprocessError) as exc:
                logger.error("Startup update check failed: %s", exc)
                print(f"Startup update check failed: {exc}", file=sys.stderr)
            if update_result is not None and update_result.status == "installed":
                print("Restart ARES to complete the update.")
                return 0
        try:
            _print_sync_results(service.run_on_startup())
        except SyncAlreadyRunning:
            print("Synchronization already active; startup cycle was skipped")
        except (OSError, sqlite3.Error) as exc:
            logger.error("Startup synchronization failed: %s", exc)
            print(f"Startup synchronization failed: {exc}", file=sys.stderr)
        while True:
            if updater is not None:
                try:
                    update_result = updater.run_if_due()
                    if update_result is not None:
                        _print_update_result(update_result)
                        if update_result.status == "installed":
                            print("Restart ARES to complete the update.")
                            return 0
                except (OSError, ValueError, UpdateError, subprocess.SubprocessError) as exc:
                    logger.error("Scheduled update check failed: %s", exc)
                    print(f"Scheduled update check failed: {exc}", file=sys.stderr)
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


def _print_update_result(result: object | None) -> None:
    if result is None:
        return
    status = getattr(result, "status", "unknown")
    latest = getattr(result, "latest_version", None)
    message = getattr(result, "message", None)
    print(f"Update check: {status}; current={getattr(result, 'current_version', 'unknown')}")
    if latest:
        print(f"Latest version: {latest}")
    if message:
        print(message)
    changelog = getattr(result, "changelog", None)
    if status in {"available", "installed"} and changelog:
        print("Release notes:")
        print(changelog)
    component_updates = getattr(result, "component_updates", None)
    for name, message in (component_updates or {}).items():
        print(f"Component {name}: {message}")


def _confirm_action(prompt: str, confirmed: bool) -> bool:
    if confirmed:
        return True
    if not sys.stdin.isatty():
        raise UpdateError("Confirmation required; rerun with --yes to confirm explicitly")
    answer = input(f"{prompt} [y/N] ").strip().lower()
    return answer in {"y", "yes"}


if __name__ == "__main__":
    raise SystemExit(main())
