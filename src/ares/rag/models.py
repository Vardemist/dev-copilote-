from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DocumentChunk:
    chunk_index: int
    title: str | None
    section: str | None
    content: str
    content_hash: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IndexSummary:
    run_id: int
    status: str
    documents_scanned: int
    documents_indexed: int
    documents_unchanged: int
    chunks_indexed: int
    embeddings_created: int
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class SearchResult:
    chunk_id: int
    document_id: int
    document_version_id: int
    document_version: int
    chunk_index: int
    content: str
    content_hash: str
    title: str | None
    section: str | None
    source_name: str
    source_uri: str
    external_id: str | None
    canonical_url: str
    document_type: str | None
    published_at: str | None
    modified_at: str | None
    collected_at: str
    confidence: float | None
    verification_status: str
    metadata: dict[str, Any]
    lexical_score: float = 0.0
    semantic_score: float = 0.0
    hybrid_score: float = 0.0
    exact_identifier_match: bool = False
    source_authority_score: float | None = None
    freshness_score: float = 0.5
    stale: bool = False
    document_content_hash: str | None = None


@dataclass(frozen=True)
class RetrievalResult:
    results: tuple[SearchResult, ...]
    warnings: tuple[str, ...] = ()
    source_divergences: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class Citation:
    reference_id: str
    document_id: int
    document_version: int
    chunk_id: int
    source_name: str
    source_uri: str
    external_id: str | None
    canonical_url: str
    published_at: str | None
    modified_at: str | None
    collected_at: str
    verification_status: str
    passage: str
    source_authority_score: float | None = None
    freshness_score: float = 0.5
    stale: bool = False


@dataclass(frozen=True)
class BuiltContext:
    text: str
    citations: tuple[Citation, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class CitedClaim:
    text: str
    citations: tuple[str, ...]


@dataclass(frozen=True)
class RagAnswer:
    question: str
    answer: str | None
    generated: bool
    claims: tuple[CitedClaim, ...]
    citations: tuple[Citation, ...]
    results: tuple[SearchResult, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContextDocument:
    reference_id: str
    citation: Citation
    trust_note: str
    passage: str
