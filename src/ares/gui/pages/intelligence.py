from __future__ import annotations

from typing import Callable

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QLabel, QMessageBox, QVBoxLayout

from ..components.table_page import TablePage
from ..services.workers import Worker


class IntelligencePage(TablePage):
    def __init__(self, loader: Callable[[], dict], search: Callable[..., dict]) -> None:
        super().__init__(
            "Knowledge Engine, RAG et mémoire",
            ["name", "source_uri", "enabled", "verification_status",
             "trust_score", "terms_reviewed_at"],
        )
        self.loader = loader
        self.rag_search = search
        self.pool = QThreadPool.globalInstance()
        self._workers = set()
        self.status_label = QLabel("Chargement...")
        self.status_label.setWordWrap(True)
        self.layout().insertWidget(1, self.status_label)
        self.search.textChanged.connect(self._search)
        self._sources = []

    def refresh(self) -> None:
        try:
            data = self.loader()
            knowledge = data["knowledge"]
            rag = data["rag"]
            ollama = data["ollama"]
            self.status_label.setText(
                f"Documents: {knowledge['documents']} • "
                f"Quarantaine: {len(data['quarantine'])} • "
                f"Changements indexés: {rag['indexed_documents']} • "
                f"Ollama: {ollama['generation_model']} • "
                f"Embeddings: {ollama['embedding_model']}"
            )
            self._sources = data["sources"]
            self.set_rows(self._sources)
        except Exception as exc:
            QMessageBox.critical(self, "Erreur", str(exc))

    def _search(self) -> None:
        query = self.search.text().strip()
        if not query:
            self.set_rows(self._sources)
            return
        worker = Worker(lambda: self.rag_search(query, 10))
        self._workers.add(worker)
        worker.signals.succeeded.connect(self._render_search)
        worker.signals.failed.connect(self._search_failed)
        worker.signals.succeeded.connect(
            lambda _result, worker=worker: self._workers.discard(worker)
        )
        worker.signals.failed.connect(
            lambda _message, worker=worker: self._workers.discard(worker)
        )
        self.pool.start(worker)

    def _render_search(self, result: dict) -> None:
        rows = []
        for item in result.get("results", []):
            rows.append({
                "name": item.get("title") or item.get("external_id") or "Résultat RAG",
                "source_uri": item.get("canonical_url") or item.get("source_uri") or "Non disponible",
                "enabled": "Oui",
                "verification_status": item.get("verification_status") or "Non disponible",
                "trust_score": str(item.get("source_authority_score") or "Non disponible"),
                "terms_reviewed_at": item.get("collected_at") or "Non disponible",
            })
        self.set_rows(rows)

    def _search_failed(self, message: str) -> None:
        QMessageBox.critical(self, "Erreur RAG", message)
