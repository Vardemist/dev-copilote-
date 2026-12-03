from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from .chunking import DocumentChunker
from .models import DocumentChunk, IndexSummary
from .ollama import (
    EmbeddingIdentity,
    EmbeddingProvider,
    OllamaRagError,
)
from .repository import RagRepository


_LOGGER = logging.getLogger("ares.rag")
_EMBED_BATCH_SIZE = 32


class RagIndexer:
    def __init__(
        self,
        repository: RagRepository,
        *,
        chunker: DocumentChunker | None = None,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> None:
        self.repository = repository
        self.chunker = chunker or DocumentChunker()
        self.embedding_provider = embedding_provider

    def index(
        self,
        *,
        source: str | None = None,
        document_id: int | None = None,
        rebuild: bool = False,
    ) -> IndexSummary:
        documents = self.repository.documents_for_index(source, document_id)
        run_id = self.repository.start_index_run(source)
        indexed = unchanged = chunks_indexed = embeddings_created = 0
        errors: list[str] = []
        identity = self._embedding_identity(errors)

        for document in documents:
            document_key = document.get("external_id") or document["id"]
            if document["obsolete"] or document["verification_status"] == "integrity_failed":
                self.repository.deactivate_document(int(document["id"]))
                continue
            try:
                document_chunks = self._document_chunks(document)
                if not document_chunks:
                    self.repository.deactivate_document(int(document["id"]))
                    continue
                current = self.repository.active_chunks(
                    int(document["id"]), self.chunker.profile
                )
                if not rebuild and _same_chunks(
                    current,
                    document_chunks,
                    int(document["document_version_id"]),
                ):
                    unchanged += 1
                    if identity is not None:
                        added = self._embed_existing(current, document_chunks, identity, errors)
                        embeddings_created += added
                    continue

                vectors = self._prepare_embeddings(
                    document_chunks, identity, errors
                )
                rows = [
                    self._chunk_row(document, chunk, vectors[index])
                    for index, chunk in enumerate(document_chunks)
                ]
                self.repository.replace_document_chunks(
                    int(document["id"]),
                    int(document["document_version_id"]),
                    int(document["document_version"]),
                    chunker_profile=self.chunker.profile,
                    generation_id=uuid.uuid4().hex,
                    chunks=rows,
                )
                indexed += 1
                chunks_indexed += len(rows)
                embeddings_created += sum(vector is not None for vector in vectors)
            except Exception as exc:
                message = f"Document {document_key}: {exc}"[:2_000]
                errors.append(message)
                _LOGGER.error("RAG indexing failed for %s: %s", document_key, exc)

        status = "partial" if errors else "success"
        self.repository.finish_index_run(
            run_id,
            status=status,
            documents_scanned=len(documents),
            documents_indexed=indexed,
            documents_unchanged=unchanged,
            chunks_indexed=chunks_indexed,
            embeddings_created=embeddings_created,
            errors=errors,
        )
        return IndexSummary(
            run_id=run_id,
            status=status,
            documents_scanned=len(documents),
            documents_indexed=indexed,
            documents_unchanged=unchanged,
            chunks_indexed=chunks_indexed,
            embeddings_created=embeddings_created,
            errors=tuple(errors),
        )

    def _embedding_identity(self, errors: list[str]) -> EmbeddingIdentity | None:
        if self.embedding_provider is None:
            return None
        try:
            return self.embedding_provider.model_identity()
        except (OllamaRagError, OSError, ValueError) as exc:
            errors.append(f"Semantic embeddings unavailable; indexed lexically: {exc}")
            return None

    def _document_chunks(
        self, document: Mapping[str, Any]
    ) -> tuple[DocumentChunk, ...]:
        content = document["text"]
        if not isinstance(content, str):
            raise ValueError("stored document content is not text")
        title = document["title"]
        description = document["description"]
        return self.chunker.chunk(
            content,
            title=title if isinstance(title, str) else None,
            description=description if isinstance(description, str) else None,
        )

    def _chunk_row(
        self,
        document: Mapping[str, Any],
        chunk: DocumentChunk,
        embedding: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        metadata = _document_metadata(document)
        metadata.update(chunk.metadata)
        return {
            "chunk_index": chunk.chunk_index,
            "title": chunk.title,
            "section": chunk.section,
            "content": chunk.content,
            "content_hash": chunk.content_hash,
            "metadata_json": json.dumps(
                metadata,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ),
            "embedding": embedding,
        }

    def _embed_existing(
        self,
        current: Sequence[Mapping[str, Any]],
        chunks: Sequence[DocumentChunk],
        identity: EmbeddingIdentity,
        errors: list[str],
    ) -> int:
        existing_ids = [int(item["id"]) for item in current]
        missing_indices = [
            index
            for index, chunk in enumerate(chunks)
            if not self.repository.has_embedding(
                existing_ids[index],
                provider=identity.provider,
                model=identity.model,
                model_digest=identity.model_digest,
                fingerprint=chunk.content_hash,
            )
        ]
        if not missing_indices:
            return 0
        vectors = self._prepare_embeddings(
            [chunks[index] for index in missing_indices], identity, errors
        )
        values = []
        for index, vector in zip(missing_indices, vectors, strict=True):
            if vector is not None:
                values.append(
                    (
                        existing_ids[index],
                        vector,
                    )
                )
        return self.repository.attach_embeddings(values)

    def _prepare_embeddings(
        self,
        chunks: Sequence[DocumentChunk],
        identity: EmbeddingIdentity | None,
        errors: list[str],
    ) -> list[dict[str, Any] | None]:
        if identity is None or self.embedding_provider is None:
            return [None] * len(chunks)

        prepared: list[dict[str, Any] | None] = [None] * len(chunks)
        missing: list[int] = []
        dimensions = self.repository.embedding_dimensions(
            provider=identity.provider,
            model=identity.model,
            model_digest=identity.model_digest,
        )
        if len(dimensions) > 1:
            errors.append(
                "Stored embedding dimensions conflict for this model; "
                "lexical index kept"
            )
            return prepared
        for index, chunk in enumerate(chunks):
            try:
                cached = self.repository.cached_embedding(
                    provider=identity.provider,
                    model=identity.model,
                    model_digest=identity.model_digest,
                    fingerprint=chunk.content_hash,
                )
            except ValueError as exc:
                errors.append(f"Invalid cached embedding; lexical index kept: {exc}")
                continue
            if cached is None:
                missing.append(index)
                continue
            dimension, vector = cached
            if dimension != len(vector) or (dimensions and dimension not in dimensions):
                errors.append(
                    "Cached embedding dimension conflicts with this model; "
                    "lexical index kept"
                )
                continue
            dimensions.add(dimension)
            prepared[index] = _embedding_row(identity, chunk, vector)

        if len(dimensions) > 1:
            errors.append(
                "Cached embedding dimensions conflict for this model; "
                "lexical index kept"
            )
            return [None] * len(chunks)
        for offset in range(0, len(missing), _EMBED_BATCH_SIZE):
            indices = missing[offset : offset + _EMBED_BATCH_SIZE]
            try:
                batch = self.embedding_provider.embed(
                    [chunks[index].content for index in indices],
                    expected_identity=identity,
                )
                if batch.identity != identity:
                    raise ValueError("Embedding provider returned a different model")
                if any(
                    not vector
                    or not any(value != 0 for value in vector)
                    or any(not _finite_number(value) for value in vector)
                    for vector in batch.vectors
                ):
                    raise ValueError(
                        "Embedding provider returned an empty, zero, or non-finite vector"
                    )
                batch_dimensions = {len(vector) for vector in batch.vectors}
                if len(batch_dimensions) != 1:
                    raise ValueError("Embedding provider returned mixed dimensions")
                batch_dimension = next(iter(batch_dimensions))
                if dimensions and batch_dimension not in dimensions:
                    raise ValueError(
                        "Embedding dimensions changed for the selected model"
                    )
                dimensions.add(batch_dimension)
                for index, vector in zip(indices, batch.vectors, strict=True):
                    if any(not _finite_number(value) for value in vector):
                        raise ValueError("Embedding provider returned non-finite values")
                    prepared[index] = _embedding_row(identity, chunks[index], vector)
            except (OllamaRagError, OSError, ValueError) as exc:
                errors.append(f"Semantic embeddings unavailable; lexical index kept: {exc}")
                break
        return prepared


def _same_chunks(
    current: Sequence[Mapping[str, Any]],
    expected: Sequence[DocumentChunk],
    document_version_id: int,
) -> bool:
    return len(current) == len(expected) and all(
        int(row["document_version_id"]) == document_version_id
        and int(row["chunk_index"]) == chunk.chunk_index
        and row["content_hash"] == chunk.content_hash
        and row["content"] == chunk.content
        and row["title"] == chunk.title
        and row["section"] == chunk.section
        for row, chunk in zip(current, expected, strict=True)
    )


def _document_metadata(document: Mapping[str, Any]) -> dict[str, Any]:
    try:
        raw = json.loads(document["metadata_json"])
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("stored document metadata is invalid JSON") from exc
    if not isinstance(raw, dict):
        raise ValueError("stored document metadata must be a JSON object")
    return {
        **raw,
        "source_name": document["source_name"],
        "source_uri": document["source_uri"],
        "external_id": document["external_id"],
        "canonical_url": document["canonical_url"] or document["origin_uri"],
        "document_type": document["document_type"],
        "published_at": document["publication_at"],
        "collected_at": document["retrieved_at"],
        "document_version": document["document_version"],
        "verification_status": document["verification_status"],
        "confidence": document["confidence"],
    }


def _embedding_row(
    identity: EmbeddingIdentity,
    chunk: DocumentChunk,
    vector: Sequence[float],
) -> dict[str, Any]:
    return {
        "provider": identity.provider,
        "model": identity.model,
        "model_digest": identity.model_digest,
        "dimensions": len(vector),
        "vector": list(vector),
        "fingerprint": chunk.content_hash,
    }


def _finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and abs(float(value)) != float("inf")
        and float(value) == float(value)
    )
