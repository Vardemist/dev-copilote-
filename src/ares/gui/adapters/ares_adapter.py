from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from ares import __version__
from ares.adaptive import AdaptiveService
from ares.ai import OllamaClient
from ares.analysis import AnalysisService
from ares.config import load_settings
from ares.discovery import DiscoveryService
from ares.knowledge.repository import KnowledgeRepository
from ares.learning import LearningService
from ares.rag import RagRepository, RagRetriever
from ares.storage import Storage
from ares.workflows import WorkflowService


class AresAdapterError(RuntimeError):
    pass


class _ClosingReadConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


class AresAdapter:
    """Read-oriented GUI adapter over public ARES services."""

    def __init__(self, storage: Storage | None = None) -> None:
        self.settings = load_settings()
        if storage is not None:
            self.storage: Storage | None = storage
        elif self.settings.db_path.is_file():
            self.storage = Storage(self.settings.db_path)
        else:
            self.storage = None

        self.discovery = (
            DiscoveryService(self.storage) if self.storage is not None else None
        )
        self.analysis = (
            AnalysisService(self.storage) if self.storage is not None else None
        )
        self.knowledge = (
            KnowledgeRepository(self.storage) if self.storage is not None else None
        )
        self.rag = (
            RagRepository(self.storage) if self.storage is not None else None
        )
        self.learning = (
            LearningService(self.storage) if self.storage is not None else None
        )
        self.adaptive = (
            AdaptiveService(self.storage) if self.storage is not None else None
        )
        self.workflows = (
            WorkflowService(self.storage) if self.storage is not None else None
        )

    def dashboard(self) -> dict[str, Any]:
        if self.storage is None:
            programs = []
            adaptive = {"recent_workflows": [], "recent_experiences": [], "counts": {}}
        else:
            programs = self.discovery.search_programs()
            adaptive = self.adaptive.dashboard()
        ollama = OllamaClient(
            self.settings.ollama_url, self.settings.ollama_model
        ).health()
        counts = adaptive.get("counts", {})
        active = sum(
            1 for program in programs
            if str(program["status"]).casefold() == "active"
        )
        try:
            schema = self._read_only_int(
                "PRAGMA user_version"
            )
            sqlite_ok = True
        except sqlite3.Error:
            schema = None
            sqlite_ok = False
        return {
            "engine_version": __version__,
            "engine_status": (
                "initialisé" if self.storage is not None else "base locale indisponible"
            ),
            "sqlite": {
                "ready": sqlite_ok,
                "path": str(
                    self.storage.db_path
                    if self.storage is not None
                    else self.settings.db_path
                ),
                "schema": schema,
                "space_bytes": self.settings.db_path.stat().st_size
                if self.settings.db_path.exists() else 0,
            },
            "ollama": {
                "reachable": ollama[0],
                "detail": ollama[1],
            },
            "qwen_model": self.settings.ollama_model,
            "network_mode": (
                self.storage.get_setting(
                    "network_mode", self.settings.network_mode.value
                )
                if self.storage is not None
                else self.settings.network_mode.value
            ),
            "counts": {
                "programs": len(programs),
                "active_programs": active,
                "missions": counts.get("workflow_runs", 0),
                "observations": counts.get("analysis_observations", 0),
                "analyses": counts.get("analysis_runs", 0),
                "cves": counts.get("cve_intelligence", 0),
                "cve_matches": counts.get("intelligence_matches", 0),
                "reports": self._count_table("reports"),
                "recommendations": self._count_table("learning_feedback"),
                "assets": counts.get("assets", 0),
            },
            "sync": self._sync_status(),
            "recent": adaptive,
        }

    def programs(self, query: str = "", platform: str | None = None) -> list[dict[str, Any]]:
        if self.discovery is None:
            return []
        return [dict(row) for row in self.discovery.search_programs(query, platform)]

    def program(self, program_id: int) -> dict[str, Any] | None:
        if self.discovery is None:
            return None
        row = self.discovery.get_program(program_id)
        if row is None:
            return None
        result = dict(row)
        result["history"] = [
            dict(item) for item in self.discovery.program_history(program_id)
        ]
        return result

    def missions(self) -> list[dict[str, Any]]:
        if self.workflows is None:
            return []
        return self.workflows.list_runs(limit=500)

    def mission(self, run_id: int) -> dict[str, Any]:
        if self.workflows is None:
            raise AresAdapterError("La base ARES locale n'est pas disponible")
        return self.workflows.get_run(run_id)

    def analyses(self, program_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if self.storage is None:
            return []
        if program_id is not None:
            if self.analysis is None:
                return []
            return self.analysis.list(program_id, limit=limit)
        with self._read_connection() as connection:
            rows = connection.execute(
                "SELECT * FROM analysis_observations "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def analysis_status(self) -> dict[str, Any]:
        if self.analysis is None:
            return {"status": "unavailable"}
        return self.analysis.status()

    def intelligence(self) -> dict[str, Any]:
        if self.knowledge is None or self.rag is None:
            return {
                "knowledge": {
                    "sources": 0,
                    "documents": 0,
                    "obsolete_documents": 0,
                    "unverified_documents": 0,
                    "last_collection": None,
                },
                "sources": [],
                "rag": {
                    "fts5_available": False,
                    "indexed_documents": 0,
                    "active_chunks": 0,
                    "stored_embeddings": 0,
                    "embedding_models": [],
                    "last_run": None,
                },
                "ollama": {
                    "url": self.settings.ollama_url,
                    "generation_model": self.settings.ollama_model,
                    "embedding_model": self.settings.ollama_embedding_model or "Non disponible",
                },
                "quarantine": [],
            }
        knowledge_status = self.knowledge.status()
        rag_status = self.rag.index_status()
        return {
            "knowledge": knowledge_status,
            "sources": self.knowledge.list_sources(),
            "rag": rag_status,
            "ollama": {
                "url": self.settings.ollama_url,
                "generation_model": self.settings.ollama_model,
                "embedding_model": self.settings.ollama_embedding_model or "Non disponible",
            },
            "quarantine": self.knowledge.quarantine(limit=100),
        }

    def rag_search(self, query: str, limit: int = 10) -> dict[str, Any]:
        if self.rag is None:
            return {"query": query, "results": []}
        from dataclasses import asdict
        return {
            "query": query,
            "results": [
                asdict(item)
                for item in RagRetriever(self.rag).search(query, limit=limit).results
            ],
        }

    def memory(self) -> dict[str, Any]:
        if self.storage is None:
            return {
                "feedback": [],
                "experiences": [],
                "performance": {
                    "source": "Non disponible",
                    "total_reviewed": 0,
                    "totals": {},
                    "positive_rate": None,
                    "by_recommendation": [],
                    "limitations": [],
                },
                "model_status": [],
            }
        return {
            "feedback": self.learning.list_feedback(limit=200),
            "experiences": self.adaptive.list_experiences(limit=200),
            "performance": self.adaptive.recommendation_performance(),
            "model_status": self._model_status(),
        }

    def reports(self) -> list[dict[str, Any]]:
        if self.storage is None:
            return []
        with self._read_connection() as connection:
            rows = connection.execute(
                "SELECT w.id, w.program_id, w.status, w.report_path, "
                "w.report_hash, w.created_at, w.updated_at, p.name AS program_name "
                "FROM workflow_runs w "
                "LEFT JOIN programs p ON p.id=w.program_id "
                "WHERE w.report_path IS NOT NULL "
                "ORDER BY w.created_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def monitoring(self) -> dict[str, Any]:
        if self.adaptive is None:
            return {
                "enabled": False,
                "interval_hours": 24,
                "watchlist": [],
                "last_run": None,
                "network_mode": self.settings.network_mode.value,
                "scheduler": "Non disponible",
            }
        return self.adaptive.monitor_status()

    def settings_status(self) -> dict[str, Any]:
        return {
            "home": str(self.settings.home),
            "database": str(
                self.storage.db_path
                if self.storage is not None
                else self.settings.db_path
            ),
            "log": str(self.settings.log_path),
            "ollama_url": self.settings.ollama_url,
            "ollama_model": self.settings.ollama_model,
            "embedding_model": self.settings.ollama_embedding_model or "Non disponible",
            "network_mode": (
                self.storage.get_setting(
                    "network_mode", self.settings.network_mode.value
                )
                if self.storage is not None
                else self.settings.network_mode.value
            ),
            "sqlite_ready": (
                self.storage.db_path.is_file()
                if self.storage is not None
                else False
            ),
            "schema": (
                self._read_only_int("PRAGMA user_version")
                if self.storage is not None
                else "Non disponible"
            ),
        }

    def open_report(self, path: str) -> None:
        import os
        from pathlib import Path

        target = Path(path).expanduser()
        if not target.is_file():
            raise AresAdapterError("Le rapport local est introuvable")
        os.startfile(str(target)) if hasattr(os, "startfile") else (
            _open_document(target)
        )

    def _read_connection(self) -> sqlite3.Connection:
        if self.storage is None:
            raise AresAdapterError(
                "La base ARES locale n'est pas disponible"
            )
        connection = sqlite3.connect(
            f"file:{self.storage.db_path}?mode=ro",
            uri=True,
            timeout=2.0,
            factory=_ClosingReadConnection,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        return connection

    def _read_only_int(self, sql: str) -> int:
        with self._read_connection() as connection:
            return int(connection.execute(sql).fetchone()[0])

    def _count_table(self, table: str) -> int:
        if self.storage is None:
            return 0
        allowed = {
            "reports", "learning_feedback", "analysis_observations",
            "workflow_runs", "programs",
        }
        if table not in allowed:
            return 0
        with self._read_connection() as connection:
            exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone()
            if not exists:
                return 0
            return int(connection.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0])

    def _sync_status(self) -> dict[str, Any]:
        if self.discovery is None:
            return {"sources": [], "history": [], "last": None}
        try:
            sources = [dict(row) for row in self.discovery.list_sources()]
            history = [dict(row) for row in self.discovery.history(20)]
        except sqlite3.Error:
            sources, history = [], []
        return {
            "sources": sources,
            "history": history,
            "last": history[0] if history else None,
        }

    def _model_status(self) -> list[dict[str, Any]]:
        if self.storage is None:
            return []
        with self._read_connection() as connection:
            table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='model_versions'"
            ).fetchone()
            if not table:
                return []
            rows = connection.execute(
                "SELECT * FROM model_versions ORDER BY id DESC LIMIT 100"
            ).fetchall()
        return [dict(row) for row in rows]


def _open_document(path: Path) -> None:
    import subprocess

    if Path(path).suffix:
        subprocess.Popen(["xdg-open", str(path)])
