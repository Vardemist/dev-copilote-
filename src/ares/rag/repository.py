from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from ..storage import Storage
_RETRIEVAL_COLUMNS = """
    c.id AS chunk_id,
    c.document_id,
    c.document_version_id,
    c.document_version,
    c.chunk_index,
    c.content,
    c.content_hash,
    c.title AS chunk_title,
    c.section,
    c.metadata_json AS chunk_metadata_json,
    d.external_id,
    d.document_type,
    d.content_hash AS document_content_hash,
    d.canonical_url,
    d.origin_uri,
    d.publication_at,
    d.modified_at,
    d.retrieved_at,
    d.confidence,
    d.verification_status,
    d.metadata_json AS document_metadata_json,
    s.name AS source_name,
    s.source_uri,
    s.trust_score AS source_authority_score
"""


class RagRepository:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    @property
    def fts_available(self) -> bool:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'rag_chunks_fts'"
            ).fetchone()
        return row is not None

    def start_index_run(self, source_filter: str | None) -> int:
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO rag_index_runs(started_at, status, source_filter) "
                "VALUES (?, 'running', ?)",
                (_now(), source_filter),
            )
        return int(cursor.lastrowid)

    def finish_index_run(
        self,
        run_id: int,
        *,
        status: str,
        documents_scanned: int,
        documents_indexed: int,
        documents_unchanged: int,
        chunks_indexed: int,
        embeddings_created: int,
        errors: Iterable[str],
    ) -> None:
        with self.storage.connect() as connection:
            connection.execute(
                "UPDATE rag_index_runs SET completed_at = ?, status = ?, "
                "documents_scanned = ?, documents_indexed = ?, "
                "documents_unchanged = ?, chunks_indexed = ?, "
                "embeddings_created = ?, errors_json = ? WHERE id = ?",
                (
                    _now(),
                    status,
                    documents_scanned,
                    documents_indexed,
                    documents_unchanged,
                    chunks_indexed,
                    embeddings_created,
                    json.dumps(list(errors), ensure_ascii=False),
                    run_id,
                ),
            )

    def documents_for_index(
        self,
        source_filter: str | None = None,
        document_id: int | None = None,
    ) -> list[dict[str, Any]]:
        parameters: list[object] = []
        conditions: list[str] = []
        if source_filter:
            conditions.append("s.name = ? COLLATE NOCASE")
            parameters.append(source_filter)
        if document_id is not None:
            conditions.append("d.id = ?")
            parameters.append(document_id)
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        with self.storage.connect() as connection:
            if source_filter:
                exists = connection.execute(
                    "SELECT 1 FROM knowledge_sources WHERE name = ? COLLATE NOCASE",
                    (source_filter,),
                ).fetchone()
                if exists is None:
                    raise ValueError(f"Unknown knowledge source: {source_filter}")
            rows = connection.execute(
                "SELECT d.*, s.name AS source_name, s.source_uri, "
                "v.id AS document_version_id, v.version_number AS document_version "
                "FROM knowledge_documents d "
                "LEFT JOIN knowledge_sources s ON s.id = d.source_id "
                "LEFT JOIN knowledge_document_versions v ON v.id = ("
                "SELECT v2.id FROM knowledge_document_versions v2 "
                "WHERE v2.document_id = d.id "
                "ORDER BY v2.version_number DESC LIMIT 1"
                f") {where} ORDER BY d.id",
                parameters,
            ).fetchall()
            if document_id is not None and not rows:
                raise ValueError(f"Unknown knowledge document: {document_id}")
        return [dict(row) for row in rows]

    def active_chunks(
        self, document_id: int, chunker_profile: str
    ) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM rag_chunks WHERE document_id = ? "
                "AND chunker_profile = ? AND is_active = 1 ORDER BY chunk_index",
                (document_id, chunker_profile),
            ).fetchall()
        return [dict(row) for row in rows]

    def deactivate_document(self, document_id: int) -> None:
        with self.storage.connect() as connection:
            connection.execute(
                "UPDATE rag_chunks SET is_active = 0 WHERE document_id = ? "
                "AND is_active = 1",
                (document_id,),
            )

    def cached_embedding(
        self,
        *,
        provider: str,
        model: str,
        model_digest: str,
        fingerprint: str,
    ) -> tuple[int, list[float]] | None:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT dimensions, vector_json FROM rag_embeddings "
                "WHERE provider = ? AND model = ? AND model_digest = ? "
                "AND fingerprint = ? LIMIT 2",
                (provider, model, model_digest, fingerprint),
            ).fetchall()
        if not rows:
            return None
        decoded = [
            (int(row["dimensions"]), _decode_vector(row["vector_json"]))
            for row in rows
        ]
        if len({dimensions for dimensions, _vector in decoded}) != 1:
            raise ValueError("Cached embedding dimensions conflict for one model")
        return decoded[0]

    def embedding_dimensions(
        self, *, provider: str, model: str, model_digest: str
    ) -> set[int]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT DISTINCT dimensions FROM rag_embeddings "
                "WHERE provider = ? AND model = ? AND model_digest = ?",
                (provider, model, model_digest),
            ).fetchall()
        return {int(row["dimensions"]) for row in rows}

    def has_embedding(
        self,
        chunk_id: int,
        *,
        provider: str,
        model: str,
        model_digest: str,
        fingerprint: str,
    ) -> bool:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM rag_embeddings WHERE chunk_id = ? "
                "AND provider = ? AND model = ? AND model_digest = ? "
                "AND fingerprint = ? LIMIT 1",
                (chunk_id, provider, model, model_digest, fingerprint),
            ).fetchone()
        return row is not None

    def replace_document_chunks(
        self,
        document_id: int,
        document_version_id: int,
        document_version: int,
        *,
        chunker_profile: str,
        generation_id: str,
        chunks: Iterable[Mapping[str, Any]],
    ) -> list[int]:
        chunk_ids: list[int] = []
        with self.storage.connect() as connection:
            connection.execute(
                "UPDATE rag_chunks SET is_active = 0 WHERE document_id = ? "
                "AND is_active = 1",
                (document_id,),
            )
            for item in chunks:
                cursor = connection.execute(
                    "INSERT INTO rag_chunks("
                    "document_id, document_version_id, document_version, "
                    "chunker_profile, generation_id, chunk_index, title, section, "
                    "content, content_hash, metadata_json, is_active, created_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    (
                        document_id,
                        document_version_id,
                        document_version,
                        chunker_profile,
                        generation_id,
                        item["chunk_index"],
                        item["title"],
                        item["section"],
                        item["content"],
                        item["content_hash"],
                        item["metadata_json"],
                        _now(),
                    ),
                )
                chunk_ids.append(int(cursor.lastrowid))
                embedding = item.get("embedding")
                if embedding is not None:
                    self._insert_embedding(connection, int(cursor.lastrowid), embedding)
        return chunk_ids

    def attach_embeddings(
        self, values: Iterable[tuple[int, Mapping[str, Any]]]
    ) -> int:
        inserted = 0
        with self.storage.connect() as connection:
            for chunk_id, embedding in values:
                cursor = self._insert_embedding(connection, chunk_id, embedding)
                inserted += max(0, cursor.rowcount)
        return inserted

    @staticmethod
    def _insert_embedding(
        connection: sqlite3.Connection,
        chunk_id: int,
        embedding: Mapping[str, Any],
    ) -> sqlite3.Cursor:
        return connection.execute(
            "INSERT OR IGNORE INTO rag_embeddings("
            "chunk_id, provider, model, model_digest, dimensions, vector_json, "
            "fingerprint, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                chunk_id,
                embedding["provider"],
                embedding["model"],
                embedding["model_digest"],
                embedding["dimensions"],
                json.dumps(
                    embedding["vector"],
                    separators=(",", ":"),
                    allow_nan=False,
                ),
                embedding["fingerprint"],
                _now(),
            ),
        )

    def lexical_search(
        self,
        query: str,
        fts_query: str,
        *,
        filters: Mapping[str, object],
        limit: int,
    ) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            if self.fts_available:
                where, parameters = _filter_sql(filters)
                rows = connection.execute(
                    "SELECT "
                    + _RETRIEVAL_COLUMNS
                    + ", bm25(rag_chunks_fts) AS fts_rank "
                    "FROM rag_chunks_fts "
                    "JOIN rag_chunks c ON c.id = rag_chunks_fts.rowid "
                    "JOIN knowledge_documents d ON d.id = c.document_id "
                    "LEFT JOIN knowledge_sources s ON s.id = d.source_id "
                    "WHERE rag_chunks_fts MATCH ? AND "
                    "c.document_version_id = (SELECT v.id "
                    "FROM knowledge_document_versions v WHERE v.document_id=d.id "
                    "ORDER BY v.version_number DESC LIMIT 1) "
                    + where
                    + " ORDER BY fts_rank ASC, c.id LIMIT ?",
                    [fts_query, *parameters, limit],
                ).fetchall()
            else:
                tokens = _search_tokens(query)
                if not tokens:
                    return []
                clauses = [
                    "(c.content LIKE ? COLLATE NOCASE OR "
                    "COALESCE(c.title, '') LIKE ? COLLATE NOCASE OR "
                    "COALESCE(c.section, '') LIKE ? COLLATE NOCASE OR "
                    "d.external_id LIKE ? COLLATE NOCASE OR "
                    "d.metadata_json LIKE ? COLLATE NOCASE OR "
                    "c.metadata_json LIKE ? COLLATE NOCASE)"
                    for _ in tokens
                ]
                search_parameters = [
                    value
                    for token in tokens
                    for value in (f"%{token}%",) * 6
                ]
                where, parameters = _filter_sql(filters)
                rows = connection.execute(
                    "SELECT "
                    + _RETRIEVAL_COLUMNS
                    + " FROM rag_chunks c "
                    "JOIN knowledge_documents d ON d.id = c.document_id "
                    "LEFT JOIN knowledge_sources s ON s.id = d.source_id "
                    "WHERE "
                    + " AND ".join(clauses)
                    + " AND c.document_version_id = (SELECT v.id "
                    "FROM knowledge_document_versions v WHERE v.document_id=d.id "
                    "ORDER BY v.version_number DESC LIMIT 1) "
                    + where
                    + " ORDER BY c.id LIMIT ?",
                    [*search_parameters, *parameters, limit],
                ).fetchall()
        return [_row_result(row) for row in rows]

    def exact_identifier_search(
        self,
        identifier: str,
        *,
        filters: Mapping[str, object],
        limit: int,
    ) -> list[dict[str, Any]]:
        where, parameters = _filter_sql(filters)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT "
                + _RETRIEVAL_COLUMNS
                + " FROM rag_chunks c "
                "JOIN knowledge_documents d ON d.id = c.document_id "
                "LEFT JOIN knowledge_sources s ON s.id = d.source_id "
                "WHERE (d.external_id = ? COLLATE NOCASE "
                "OR d.metadata_json LIKE ? COLLATE NOCASE "
                "OR c.metadata_json LIKE ? COLLATE NOCASE) "
                "AND c.document_version_id = (SELECT v.id "
                "FROM knowledge_document_versions v WHERE v.document_id=d.id "
                "ORDER BY v.version_number DESC LIMIT 1) "
                + where
                + " ORDER BY CASE WHEN d.external_id = ? COLLATE NOCASE THEN 0 "
                "ELSE 1 END, c.chunk_index LIMIT ?",
                [
                    identifier,
                    f'%"{identifier}"%',
                    f'%"{identifier}"%',
                    *parameters,
                    identifier,
                    limit,
                ],
            ).fetchall()
        return [_row_result(row) for row in rows]

    def semantic_candidates(
        self,
        *,
        provider: str,
        model: str,
        model_digest: str,
        dimensions: int,
        filters: Mapping[str, object],
        limit: int,
    ) -> list[tuple[dict[str, Any], list[float]]]:
        where, parameters = _filter_sql(filters)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT "
                + _RETRIEVAL_COLUMNS
                + ", e.vector_json "
                "FROM rag_embeddings e "
                "JOIN rag_chunks c ON c.id = e.chunk_id "
                "JOIN knowledge_documents d ON d.id = c.document_id "
                "LEFT JOIN knowledge_sources s ON s.id = d.source_id "
                "WHERE e.provider = ? AND e.model = ? AND e.model_digest = ? "
                "AND e.dimensions = ? AND "
                "c.document_version_id = (SELECT v.id "
                "FROM knowledge_document_versions v WHERE v.document_id=d.id "
                "ORDER BY v.version_number DESC LIMIT 1) "
                + where
                + " ORDER BY e.id DESC LIMIT ?",
                [
                    provider,
                    model,
                    model_digest,
                    dimensions,
                    *parameters,
                    limit,
                ],
            ).fetchall()
        return [
            (_row_result(row), _decode_vector(row["vector_json"]))
            for row in rows
        ]

    def index_status(self) -> dict[str, Any]:
        with self.storage.connect() as connection:
            chunks = int(
                connection.execute(
                    "SELECT COUNT(*) FROM rag_chunks WHERE is_active = 1"
                ).fetchone()[0]
            )
            indexed_documents = int(
                connection.execute(
                    "SELECT COUNT(DISTINCT document_id) FROM rag_chunks "
                    "WHERE is_active = 1"
                ).fetchone()[0]
            )
            embeddings = int(
                connection.execute("SELECT COUNT(*) FROM rag_embeddings").fetchone()[0]
            )
            models = [
                dict(row)
                for row in connection.execute(
                    "SELECT provider, model, model_digest, dimensions, "
                    "COUNT(*) AS vectors FROM rag_embeddings "
                    "GROUP BY provider, model, model_digest, dimensions "
                    "ORDER BY provider, model"
                ).fetchall()
            ]
            last_run = connection.execute(
                "SELECT * FROM rag_index_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return {
            "fts5_available": self.fts_available,
            "indexed_documents": indexed_documents,
            "active_chunks": chunks,
            "stored_embeddings": embeddings,
            "embedding_models": models,
            "last_run": dict(last_run) if last_run else None,
        }

    def verify(self) -> dict[str, Any]:
        errors: list[str] = []
        checked = valid = 0
        with self.storage.connect() as connection:
            chunks = connection.execute(
                "SELECT c.id, c.content, c.content_hash, c.document_version_id, "
                "c.is_active, "
                "(SELECT v.id FROM knowledge_document_versions v "
                "WHERE v.document_id = c.document_id "
                "ORDER BY v.version_number DESC LIMIT 1) AS latest_version_id "
                "FROM rag_chunks c ORDER BY c.id"
            ).fetchall()
            for row in chunks:
                checked += 1
                digest = hashlib.sha256(row["content"].encode("utf-8")).hexdigest()
                if (
                    digest != row["content_hash"]
                    or (
                        row["is_active"]
                        and row["document_version_id"] != row["latest_version_id"]
                    )
                ):
                    errors.append(f"Active chunk {row['id']} failed integrity checks")
                else:
                    valid += 1

            embeddings = connection.execute(
                "SELECT id, dimensions, vector_json FROM rag_embeddings ORDER BY id"
            ).fetchall()
            for row in embeddings:
                checked += 1
                try:
                    vector = _decode_vector(row["vector_json"])
                    if len(vector) != int(row["dimensions"]):
                        raise ValueError("stored dimension count does not match vector")
                    valid += 1
                except ValueError as exc:
                    errors.append(f"Embedding {row['id']} failed validation: {exc}")

            fts_exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'rag_chunks_fts'"
            ).fetchone()
            if fts_exists:
                checked += 1
                chunk_count = int(
                    connection.execute("SELECT COUNT(*) FROM rag_chunks").fetchone()[0]
                )
                fts_count = int(
                    connection.execute(
                        "SELECT COUNT(*) FROM rag_chunks_fts"
                    ).fetchone()[0]
                )
                if fts_count == chunk_count:
                    valid += 1
                else:
                    errors.append(
                        "FTS row count does not match stored RAG chunk count"
                    )

            foreign_key_errors = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()
            for row in foreign_key_errors:
                checked += 1
                errors.append(
                    f"Foreign key violation in {row['table']} row {row['rowid']}"
                )
        return {
            "checked": checked,
            "valid": valid,
            "invalid": checked - valid,
            "errors": errors,
        }

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        if not 1 <= limit <= 1_000:
            raise ValueError("history limit must be between 1 and 1000")
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM rag_index_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        values = [dict(row) for row in rows]
        for value in values:
            value["errors"] = json.loads(value.pop("errors_json"))
        return values


def _filter_sql(filters: Mapping[str, object]) -> tuple[str, list[object]]:
    conditions = [
        "c.is_active = 1",
        "d.obsolete = 0",
        "s.name IS NOT NULL",
        "s.source_uri IS NOT NULL",
    ]
    parameters: list[object] = []
    if not filters.get("include_unverified", False):
        conditions.append(
            "d.verification_status IN ('format_validated', 'integrity_validated')"
        )
    else:
        conditions.append("d.verification_status != 'integrity_failed'")
    for key, column in (
        ("source", "s.name"),
        ("document_type", "d.document_type"),
        ("verification_status", "d.verification_status"),
    ):
        value = filters.get(key)
        if value:
            conditions.append(f"{column} = ? COLLATE NOCASE")
            parameters.append(value)
    for key, operator in (
        ("published_after", ">="),
        ("published_before", "<="),
    ):
        value = filters.get(key)
        if value:
            conditions.append(f"d.publication_at {operator} ?")
            parameters.append(value)
    confidence = filters.get("minimum_confidence")
    if confidence is not None:
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise ValueError("minimum_confidence must be a number between 0 and 1")
        if not 0 <= confidence <= 1:
            raise ValueError("minimum_confidence must be between 0 and 1")
        conditions.append("d.confidence >= ?")
        parameters.append(confidence)
    for key in ("identifier", "cve_id", "cwe_id", "technique"):
        value = filters.get(key)
        if value:
            conditions.append(
                "(d.external_id = ? COLLATE NOCASE OR d.metadata_json LIKE ? "
                "COLLATE NOCASE OR c.metadata_json LIKE ? COLLATE NOCASE)"
            )
            parameters.extend((value, f'%"{value}"%', f'%"{value}"%'))
    product = filters.get("product")
    if product:
        pattern = f"%{product}%"
        conditions.append(
            "(d.metadata_json LIKE ? COLLATE NOCASE OR "
            "c.metadata_json LIKE ? COLLATE NOCASE)"
        )
        parameters.extend((pattern, pattern))
    return " AND " + " AND ".join(conditions), parameters


def _row_result(row: sqlite3.Row) -> dict[str, Any]:
    try:
        chunk_metadata = json.loads(row["chunk_metadata_json"])
        document_metadata = json.loads(row["document_metadata_json"])
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Indexed document metadata is malformed") from exc
    if not isinstance(chunk_metadata, dict) or not isinstance(document_metadata, dict):
        raise ValueError("Indexed document metadata must be JSON objects")
    return {
        "chunk_id": int(row["chunk_id"]),
        "document_id": int(row["document_id"]),
        "document_version_id": int(row["document_version_id"]),
        "document_version": int(row["document_version"]),
        "chunk_index": int(row["chunk_index"]),
        "content": row["content"],
        "content_hash": row["content_hash"],
        "title": row["chunk_title"],
        "section": row["section"],
        "source_name": row["source_name"],
        "source_uri": row["source_uri"],
        "external_id": row["external_id"],
        "canonical_url": row["canonical_url"] or row["origin_uri"],
        "document_type": row["document_type"],
        "document_content_hash": row["document_content_hash"],
        "published_at": row["publication_at"],
        "modified_at": row["modified_at"],
        "collected_at": row["retrieved_at"],
        "confidence": row["confidence"],
        "source_authority_score": row["source_authority_score"],
        "verification_status": row["verification_status"],
        "metadata": {**document_metadata, **chunk_metadata},
    }


def _decode_vector(value: str) -> list[float]:
    try:
        vector = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Stored embedding vector is invalid JSON") from exc
    if (
        not isinstance(vector, list)
        or not vector
        or any(
            isinstance(item, bool)
            or not isinstance(item, (int, float))
            or not math.isfinite(item)
            for item in vector
        )
        or not any(item != 0 for item in vector)
    ):
        raise ValueError("Stored embedding vector is malformed or zero")
    return [float(item) for item in vector]


def _search_tokens(value: str) -> list[str]:
    return re.findall(r"[\w.-]+", value, re.UNICODE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
