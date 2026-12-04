from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Mapping

from ..storage import Storage
from .connectors import (
    SOURCE_DEFINITIONS,
    DocumentationConnector,
    KnowledgeConnector,
    build_connectors,
)
from .models import CollectionSummary, KnowledgeSourceDefinition
from .processor import KnowledgeProcessor
from .repository import KnowledgeRepository
from .transport import KnowledgeHttpClient


_LOGGER = logging.getLogger("ares.knowledge")


class KnowledgeCollector:
    def __init__(
        self,
        storage: Storage,
        *,
        repository: KnowledgeRepository | None = None,
        processor: KnowledgeProcessor | None = None,
        connectors: dict[str, KnowledgeConnector] | None = None,
        client: KnowledgeHttpClient | None = None,
    ) -> None:
        self.storage = storage
        self.repository = repository or KnowledgeRepository(storage)
        self.processor = processor or KnowledgeProcessor()
        self.client = client or KnowledgeHttpClient()
        self.connectors = (
            connectors if connectors is not None else build_connectors(self.client)
        )

    def sources(self) -> list[dict[str, object]]:
        return self.repository.ensure_sources(SOURCE_DEFINITIONS)

    def collect(
        self,
        source_name: str,
        *,
        limit: int = 100,
        since: str | None = None,
    ) -> CollectionSummary:
        self.sources()
        source = self.repository.source(source_name)
        if source is None:
            raise ValueError(f"Unknown knowledge source: {source_name}")
        source_name = str(source["name"])
        if source_name not in self.connectors and source["source_type"] == "documentation":
            if not source["terms_url"] or not source["terms_reviewed_at"]:
                raise ValueError(
                    "Documentation source terms must be reviewed before collection"
                )
            definition = KnowledgeSourceDefinition(
                name=source_name,
                source_type="documentation",
                source_uri=str(source["source_uri"]),
                license=source["license"],
                terms_url=str(source["terms_url"]),
                trust_score=source["trust_score"],
            )
            self.connectors[source_name] = DocumentationConnector(
                self.client,
                definition,
                str(source["terms_reviewed_at"]),
            )
        if source_name not in self.connectors:
            raise ValueError(f"Unknown knowledge source: {source_name}")
        source_id = int(source["id"])
        run_id = self.repository.start_run(source_id, source_name)
        retrieved = inserted = updated = unchanged = quarantined = obsolete = 0
        try:
            if not source["enabled"]:
                raise RuntimeError(f"Knowledge source {source_name!r} is disabled")
            network_mode = self.storage.get_setting("network_mode", "direct")
            if network_mode != "direct":
                raise RuntimeError(
                    f"Knowledge downloads are disabled in network mode {network_mode!r}"
                )
            connector = self.connectors[source_name]
            effective_since = since
            if source_name == "nvd" and not effective_since and source["last_success_at"]:
                last_success = _parse_timestamp(str(source["last_success_at"]))
                effective_since = (
                    last_success - timedelta(minutes=5)
                ).isoformat()
            identifiers: tuple[str, ...] = ()
            if source_name == "cve-org":
                identifiers = tuple(self.repository.candidate_cve_ids("nvd", limit))
            batch = connector.collect(
                limit=limit,
                since=effective_since,
                identifiers=identifiers,
            )
            retrieved = len(batch.documents)
            seen_external_ids: set[str] = set()
            for candidate in batch.documents:
                if not isinstance(candidate, Mapping):
                    candidate = {"raw_payload": candidate}
                candidate = dict(candidate)
                metadata = candidate.get("metadata")
                if isinstance(metadata, Mapping):
                    candidate["metadata"] = {
                        **metadata,
                        "source_authority_score": source["trust_score"],
                        "terms_reviewed_at": source["terms_reviewed_at"],
                    }
                processed = self.processor.normalize(
                    source_id,
                    source_name,
                    candidate,
                    license=source.get("license"),
                )
                if processed.quarantine is not None:
                    self.repository.record_quarantine(processed.quarantine)
                    quarantined += 1
                    continue
                document = processed.document
                if document is None:
                    raise RuntimeError("Knowledge processor returned no result")
                result = self.repository.upsert(document)
                if result == "inserted":
                    inserted += 1
                elif result == "updated":
                    updated += 1
                else:
                    unchanged += 1
                seen_external_ids.add(document.external_id)

            status = "partial" if quarantined or batch.warnings else "success"
            if batch.complete_snapshot and status == "success":
                obsolete = self.repository.mark_missing_obsolete(
                    source_id, seen_external_ids
                )
            error = "; ".join(batch.warnings) if batch.warnings else None
            self.repository.finish_run(
                run_id,
                source_id,
                status=status,
                retrieved=retrieved,
                inserted=inserted,
                updated=updated,
                unchanged=unchanged,
                quarantined=quarantined,
                error=error,
            )
            return CollectionSummary(
                run_id=run_id,
                source_name=source_name,
                status=status,
                retrieved=retrieved,
                inserted=inserted,
                updated=updated,
                unchanged=unchanged,
                quarantined=quarantined,
                obsolete=obsolete,
                error=error,
            )
        except Exception as exc:
            error = str(exc)[:2_000]
            try:
                self.repository.finish_run(
                    run_id,
                    source_id,
                    status="failed",
                    retrieved=retrieved,
                    inserted=inserted,
                    updated=updated,
                    unchanged=unchanged,
                    quarantined=quarantined,
                    error=error,
                )
            except sqlite3.Error as status_error:
                exc.add_note(f"Could not persist failed collection status: {status_error}")
            _LOGGER.error(
                "Knowledge collection failed for source %s: %s", source_name, error
            )
            raise


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)
