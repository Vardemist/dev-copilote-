from __future__ import annotations

import hashlib
import json
import ipaddress
import math
import sqlite3
import re
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from ..storage import Storage
from .models import KnowledgeDocument, KnowledgeSourceDefinition, QuarantinedDocument
from .processor import normalized_content_hash


_SNAPSHOT_COLUMNS = (
    "source_id",
    "external_id",
    "document_type",
    "title",
    "description",
    "text",
    "canonical_url",
    "publication_at",
    "modified_at",
    "retrieved_at",
    "license",
    "content_hash",
    "confidence",
    "verification_status",
    "last_verified_at",
    "schema_version",
    "metadata_json",
    "obsolete",
)


class KnowledgeRepository:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def ensure_sources(
        self, definitions: Iterable[KnowledgeSourceDefinition]
    ) -> list[dict[str, Any]]:
        for definition in definitions:
            with self.storage.connect() as connection:
                columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(knowledge_sources)"
                    )
                }
                if {"terms_url", "trust_score"} <= columns:
                    connection.execute(
                        "INSERT INTO knowledge_sources("
                        "name, source_type, source_uri, license, terms_url, trust_score, "
                        "created_at, updated_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(name, source_uri) DO UPDATE SET "
                        "source_type=excluded.source_type, "
                        "license=COALESCE(excluded.license, knowledge_sources.license), "
                        "terms_url=COALESCE(excluded.terms_url, knowledge_sources.terms_url), "
                        "trust_score=COALESCE(excluded.trust_score, knowledge_sources.trust_score), "
                        "updated_at=excluded.updated_at",
                        (
                            definition.name,
                            definition.source_type,
                            definition.source_uri,
                            definition.license,
                            definition.terms_url,
                            definition.trust_score,
                            _now(),
                            _now(),
                        ),
                    )
                else:
                    connection.execute(
                        "INSERT INTO knowledge_sources("
                        "name, source_type, source_uri, license, created_at, updated_at"
                        ") VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(name, source_uri) DO UPDATE SET "
                        "source_type=excluded.source_type, "
                        "license=COALESCE(excluded.license, knowledge_sources.license), "
                        "updated_at=excluded.updated_at",
                        (
                            definition.name,
                            definition.source_type,
                            definition.source_uri,
                            definition.license,
                            _now(),
                            _now(),
                        ),
                    )
        return self.list_sources()

    def register_documentation_source(
        self,
        name: str,
        source_uri: str,
        *,
        terms_url: str,
        terms_reviewed: bool,
        license: str | None = None,
        trust_score: float | None = None,
    ) -> dict[str, Any]:
        normalized_name = name.strip().casefold()
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", normalized_name) is None:
            raise ValueError("Source name must use lowercase letters, digits, or hyphens")
        if not terms_reviewed:
            raise ValueError("Source terms must be reviewed before registration")
        if trust_score is not None and (
            isinstance(trust_score, bool)
            or not isinstance(trust_score, (int, float))
            or not math.isfinite(trust_score)
            or not 0 <= trust_score <= 1
        ):
            raise ValueError("trust_score must be between 0 and 1")
        normalized_uri = _public_https_url(source_uri, "source_uri")
        normalized_terms_url = _public_https_url(terms_url, "terms_url")
        now = _now()
        with self.storage.connect() as connection:
            existing = connection.execute(
                "SELECT 1 FROM knowledge_sources WHERE name=? COLLATE NOCASE",
                (normalized_name,),
            ).fetchone()
            if existing is not None:
                raise ValueError(f"Knowledge source name is already registered: {name}")
            cursor = connection.execute(
                "INSERT INTO knowledge_sources("
                "name, source_type, source_uri, license, terms_url, trust_score, "
                "terms_reviewed_at, created_at, updated_at"
                ") VALUES (?, 'documentation', ?, ?, ?, ?, ?, ?, ?)",
                (
                    normalized_name,
                    normalized_uri,
                    license.strip() if license and license.strip() else None,
                    normalized_terms_url,
                    float(trust_score) if trust_score is not None else None,
                    now,
                    now,
                    now,
                ),
            )
            row = connection.execute(
                "SELECT * FROM knowledge_sources WHERE id=?",
                (cursor.lastrowid,),
            ).fetchone()
        if row is None:
            raise sqlite3.DatabaseError("Registered knowledge source was not persisted")
        return dict(row)

    def list_sources(self) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_sources ORDER BY name"
            ).fetchall()
        return [dict(row) for row in rows]

    def status(self) -> dict[str, Any]:
        with self.storage.connect() as connection:
            source_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM knowledge_sources"
                ).fetchone()[0]
            )
            document_counts = connection.execute(
                "SELECT COUNT(*) AS documents, "
                "SUM(CASE WHEN obsolete=1 THEN 1 ELSE 0 END) AS obsolete, "
                "SUM(CASE WHEN verification_status IN "
                "('unverified', 'format_validated') THEN 1 ELSE 0 END) AS unverified "
                "FROM knowledge_documents"
            ).fetchone()
            last_run = connection.execute(
                "SELECT source_name, started_at, completed_at, status, retrieved, "
                "inserted, updated, quarantined, error "
                "FROM knowledge_collection_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return {
            "sources": source_count,
            "documents": int(document_counts["documents"] or 0),
            "obsolete_documents": int(document_counts["obsolete"] or 0),
            "unverified_documents": int(document_counts["unverified"] or 0),
            "last_collection": dict(last_run) if last_run else None,
        }

    def source(self, name: str) -> dict[str, Any] | None:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT * FROM knowledge_sources WHERE name = ? COLLATE NOCASE",
                (name,),
            ).fetchone()
        return dict(row) if row else None

    def set_source_enabled(self, name: str, enabled: bool) -> None:
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "UPDATE knowledge_sources SET enabled = ?, updated_at = ? "
                "WHERE name = ? COLLATE NOCASE",
                (int(enabled), _now(), name),
            )
        if cursor.rowcount == 0:
            raise ValueError(f"Unknown knowledge source: {name}")

    def candidate_cve_ids(self, source_name: str, limit: int) -> list[str]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT DISTINCT d.external_id FROM knowledge_documents d "
                "JOIN knowledge_sources s ON s.id = d.source_id "
                "WHERE s.name = ? COLLATE NOCASE AND d.document_type = 'cve' "
                "AND d.external_id IS NOT NULL AND d.obsolete = 0 "
                "ORDER BY d.external_id LIMIT ?",
                (source_name, limit),
            ).fetchall()
        return [str(row["external_id"]) for row in rows]

    def start_run(self, source_id: int, source_name: str) -> int:
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO knowledge_collection_runs("
                "source_id, source_name, started_at, status"
                ") VALUES (?, ?, ?, 'running')",
                (source_id, source_name, _now()),
            )
        return int(cursor.lastrowid)

    def finish_run(
        self,
        run_id: int,
        source_id: int,
        *,
        status: str,
        retrieved: int = 0,
        inserted: int = 0,
        updated: int = 0,
        unchanged: int = 0,
        quarantined: int = 0,
        error: str | None = None,
    ) -> None:
        completed_at = _now()
        with self.storage.connect() as connection:
            connection.execute(
                "UPDATE knowledge_collection_runs SET completed_at = ?, status = ?, "
                "retrieved = ?, inserted = ?, updated = ?, unchanged = ?, "
                "quarantined = ?, error = ? WHERE id = ?",
                (
                    completed_at,
                    status,
                    retrieved,
                    inserted,
                    updated,
                    unchanged,
                    quarantined,
                    error[:2_000] if error else None,
                    run_id,
                ),
            )
            connection.execute(
                "UPDATE knowledge_sources SET last_attempt_at = ?, last_status = ?, "
                "last_error = ?, last_success_at = CASE WHEN ? = 'success' "
                "THEN ? ELSE last_success_at END, updated_at = ? WHERE id = ?",
                (
                    completed_at,
                    status,
                    error[:2_000] if error else None,
                    status,
                    completed_at,
                    completed_at,
                    source_id,
                ),
            )

    def upsert(self, document: KnowledgeDocument) -> str:
        with self.storage.connect() as connection:
            current = connection.execute(
                "SELECT * FROM knowledge_documents "
                "WHERE source_id = ? AND external_id = ? "
                "ORDER BY id LIMIT 1",
                (document.source_id, document.external_id),
            ).fetchone()
            if current is None:
                cursor = connection.execute(
                    "INSERT INTO knowledge_documents("
                    "source_id, external_id, title, text, publication_at, retrieved_at, "
                    "version, license, fingerprint, origin_uri, metadata_json, obsolete, "
                    "created_at, updated_at, document_type, description, canonical_url, "
                    "modified_at, content_hash, confidence, verification_status, "
                    "last_verified_at, schema_version"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, "
                    "?, ?, ?, NULL, 1)",
                    self._document_values(document, _now(), _identity_fingerprint(document)),
                )
                inserted = connection.execute(
                    "SELECT * FROM knowledge_documents WHERE id = ?",
                    (cursor.lastrowid,),
                ).fetchone()
                self._record_version(connection, inserted, "initial collection")
                return "inserted"

            if current["content_hash"] == document.content_hash:
                connection.execute(
                    "UPDATE knowledge_documents SET retrieved_at = ?, "
                    "verification_status = ?, updated_at = ? WHERE id = ?",
                    (
                        document.collected_at,
                        document.verification_status,
                        _now(),
                        current["id"],
                    ),
                )
                return "unchanged"

            connection.execute(
                "UPDATE knowledge_documents SET title = ?, text = ?, publication_at = ?, "
                "retrieved_at = ?, version = ?, license = ?, fingerprint = ?, "
                "origin_uri = ?, metadata_json = ?, obsolete = 0, updated_at = ?, "
                "document_type = ?, description = ?, canonical_url = ?, modified_at = ?, "
                "content_hash = ?, confidence = ?, verification_status = ?, "
                "last_verified_at = NULL, schema_version = 1 WHERE id = ?",
                (
                    document.title,
                    document.content,
                    document.published_at,
                    document.collected_at,
                    _metadata_version(document.metadata),
                    document.license,
                    _identity_fingerprint(document),
                    document.canonical_url,
                    _metadata_json(document.metadata),
                    _now(),
                    document.document_type,
                    document.description,
                    document.canonical_url,
                    document.modified_at,
                    document.content_hash,
                    document.confidence,
                    document.verification_status,
                    current["id"],
                ),
            )
            updated = connection.execute(
                "SELECT * FROM knowledge_documents WHERE id = ?",
                (current["id"],),
            ).fetchone()
            self._record_version(connection, updated, "source content changed")
            return "updated"

    def _document_values(
        self, document: KnowledgeDocument, now: str, fingerprint: str
    ) -> tuple[object, ...]:
        return (
            document.source_id,
            document.external_id,
            document.title,
            document.content,
            document.published_at,
            document.collected_at,
            _metadata_version(document.metadata),
            document.license,
            fingerprint,
            document.canonical_url,
            _metadata_json(document.metadata),
            now,
            now,
            document.document_type,
            document.description,
            document.canonical_url,
            document.modified_at,
            document.content_hash,
            document.confidence,
            document.verification_status,
        )

    def _record_version(
        self,
        connection: sqlite3.Connection,
        row: sqlite3.Row,
        change_reason: str,
    ) -> None:
        next_version = int(
            connection.execute(
                "SELECT COALESCE(MAX(version_number), 0) + 1 "
                "FROM knowledge_document_versions WHERE document_id = ?",
                (row["id"],),
            ).fetchone()[0]
        )
        snapshot = {key: row[key] for key in _SNAPSHOT_COLUMNS}
        connection.execute(
            "INSERT INTO knowledge_document_versions("
            "document_id, version_number, content_hash, snapshot_json, recorded_at, "
            "change_reason) VALUES (?, ?, ?, ?, ?, ?)",
            (
                row["id"],
                next_version,
                row["content_hash"] or row["fingerprint"],
                json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                row["updated_at"],
                change_reason,
            ),
        )

    def record_quarantine(self, item: QuarantinedDocument) -> int:
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO knowledge_quarantine("
                "source_id, external_id, origin_uri, payload_hash, raw_payload, reason, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    item.source_id,
                    item.external_id,
                    item.origin_uri,
                    item.payload_hash,
                    item.raw_payload,
                    item.reason,
                    _now(),
                ),
            )
        return int(cursor.lastrowid)

    def mark_missing_obsolete(
        self, source_id: int, seen_external_ids: set[str]
    ) -> int:
        changed_at = _now()
        count = 0
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_documents WHERE source_id = ? AND obsolete = 0",
                (source_id,),
            ).fetchall()
            for row in rows:
                if row["external_id"] in seen_external_ids:
                    continue
                connection.execute(
                    "UPDATE knowledge_documents SET obsolete = 1, updated_at = ? "
                    "WHERE id = ?",
                    (changed_at, row["id"]),
                )
                updated = connection.execute(
                    "SELECT * FROM knowledge_documents WHERE id = ?",
                    (row["id"],),
                ).fetchone()
                self._record_version(connection, updated, "removed from complete source snapshot")
                count += 1
        return count

    def search(
        self,
        query: str = "",
        *,
        source: str | None = None,
        document_type: str | None = None,
        published_after: str | None = None,
        published_before: str | None = None,
        minimum_confidence: float | None = None,
        verification_status: str | None = None,
        include_obsolete: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 1_000:
            raise ValueError("Search limit must be between 1 and 1000")
        conditions: list[str] = []
        parameters: list[object] = []
        if query.strip():
            pattern = f"%{query.strip()}%"
            conditions.append(
                "(d.external_id LIKE ? COLLATE NOCASE OR d.title LIKE ? COLLATE NOCASE "
                "OR d.description LIKE ? COLLATE NOCASE OR d.text LIKE ? COLLATE NOCASE "
                "OR d.metadata_json LIKE ? COLLATE NOCASE)"
            )
            parameters.extend([pattern] * 5)
        if source:
            conditions.append("s.name = ? COLLATE NOCASE")
            parameters.append(source)
        if document_type:
            conditions.append("d.document_type = ? COLLATE NOCASE")
            parameters.append(document_type)
        if published_after:
            conditions.append("d.publication_at >= ?")
            parameters.append(published_after)
        if published_before:
            conditions.append("d.publication_at <= ?")
            parameters.append(published_before)
        if minimum_confidence is not None:
            if not 0 <= minimum_confidence <= 1:
                raise ValueError("minimum_confidence must be between 0 and 1")
            conditions.append("d.confidence >= ?")
            parameters.append(minimum_confidence)
        if verification_status:
            conditions.append("d.verification_status = ? COLLATE NOCASE")
            parameters.append(verification_status)
        if not include_obsolete:
            conditions.append("d.obsolete = 0")
        where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        parameters.append(limit)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT d.*, s.name AS source_name FROM knowledge_documents d "
                "LEFT JOIN knowledge_sources s ON s.id = d.source_id"
                f"{where} ORDER BY COALESCE(d.modified_at, d.publication_at, "
                "d.retrieved_at) DESC, d.id DESC LIMIT ?",
                parameters,
            ).fetchall()
        return [_document_result(row) for row in rows]

    def document_versions(self, document_id: int) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_document_versions WHERE document_id = ? "
                "ORDER BY version_number",
                (document_id,),
            ).fetchall()
        return [
            {
                **dict(row),
                "snapshot": json.loads(row["snapshot_json"]),
            }
            for row in rows
        ]

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        _validate_limit(limit)
        with self.storage.connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM knowledge_collection_runs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]

    def quarantine(self, limit: int = 100) -> list[dict[str, Any]]:
        _validate_limit(limit)
        with self.storage.connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    "SELECT q.*, s.name AS source_name FROM knowledge_quarantine q "
                    "LEFT JOIN knowledge_sources s ON s.id = q.source_id "
                    "ORDER BY q.id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]

    def verify(self, limit: int = 10_000) -> dict[str, int]:
        _validate_limit(limit, maximum=100_000)
        checked = valid = invalid = 0
        verified_at = _now()
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_documents ORDER BY id LIMIT ?", (limit,)
            ).fetchall()
            for row in rows:
                checked += 1
                try:
                    metadata = json.loads(row["metadata_json"])
                    if not isinstance(metadata, dict):
                        raise ValueError("metadata is not an object")
                    actual_hash = normalized_content_hash(
                        document_type=row["document_type"],
                        title=row["title"],
                        description=row["description"],
                        content=row["text"],
                        canonical_url=row["canonical_url"] or row["origin_uri"],
                        published_at=row["publication_at"],
                        modified_at=row["modified_at"],
                        license=row["license"],
                        metadata=metadata,
                    )
                except (TypeError, ValueError, json.JSONDecodeError):
                    actual_hash = ""
                is_valid = actual_hash == row["content_hash"]
                status = "integrity_validated" if is_valid else "integrity_failed"
                connection.execute(
                    "UPDATE knowledge_documents SET verification_status = ?, "
                    "last_verified_at = ? WHERE id = ?",
                    (status, verified_at, row["id"]),
                )
                if is_valid:
                    valid += 1
                else:
                    invalid += 1
                    payload = json.dumps(
                        {key: row[key] for key in _SNAPSHOT_COLUMNS},
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                    connection.execute(
                        "INSERT INTO knowledge_quarantine("
                        "source_id, external_id, origin_uri, payload_hash, raw_payload, "
                        "reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            row["source_id"],
                            row["external_id"],
                            row["canonical_url"] or row["origin_uri"],
                            hashlib.sha256(payload.encode("utf-8")).hexdigest(),
                            payload,
                            "Stored document content hash does not match normalized content",
                            verified_at,
                        ),
                    )
        return {"checked": checked, "valid": valid, "invalid": invalid}


def _document_result(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    result["content"] = result.pop("text")
    result["published_at"] = result.pop("publication_at")
    result["collected_at"] = result.pop("retrieved_at")
    result["metadata"] = json.loads(result.pop("metadata_json"))
    return result


def _identity_fingerprint(document: KnowledgeDocument) -> str:
    identity = f"{document.source_id}\0{document.external_id}\0{document.content_hash}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _metadata_json(metadata: dict[str, Any]) -> str:
    return json.dumps(metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _metadata_version(metadata: dict[str, Any]) -> str | None:
    version = metadata.get("version")
    return version if isinstance(version, str) else None


def _validate_limit(limit: int, *, maximum: int = 1_000) -> None:
    if not 1 <= limit <= maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _public_https_url(value: str, field: str) -> str:
    if not isinstance(value, str) or len(value) > 2_048:
        raise ValueError(f"{field} must be an HTTPS URL")
    try:
        parsed = urlsplit(value.strip())
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} is malformed") from exc
    if (
        parsed.scheme.casefold() != "https"
        or host is None
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.fragment
    ):
        raise ValueError(f"{field} must be HTTPS without credentials or fragments")
    normalized_host = host.casefold().rstrip(".")
    try:
        address = ipaddress.ip_address(normalized_host)
    except ValueError:
        if (
            len(normalized_host) > 253
            or "." not in normalized_host
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(char.isalnum() or char == "-" for char in label)
                for label in normalized_host.split(".")
            )
        ):
            raise ValueError(f"{field} must use a public hostname")
    else:
        if not address.is_global:
            raise ValueError(f"{field} cannot use a non-public IP address")
        normalized_host = (
            f"[{normalized_host}]" if address.version == 6 else normalized_host
        )
    return urlunsplit(
        ("https", normalized_host, parsed.path or "/", parsed.query, "")
    )
