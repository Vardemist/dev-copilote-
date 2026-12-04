from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class KnowledgeSourceDefinition:
    name: str
    source_type: str
    source_uri: str
    license: str | None = None
    terms_url: str | None = None
    trust_score: float | None = None


@dataclass(frozen=True)
class KnowledgeDocument:
    source_id: int
    source_name: str
    external_id: str
    document_type: str
    title: str | None
    description: str | None
    content: str
    canonical_url: str
    published_at: str | None
    modified_at: str | None
    collected_at: str
    license: str | None
    confidence: float | None
    verification_status: str
    metadata: dict[str, Any] = field(default_factory=dict)
    content_hash: str = ""
    raw_payload: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class QuarantinedDocument:
    source_id: int
    external_id: str | None
    origin_uri: str | None
    payload_hash: str
    raw_payload: str
    reason: str


@dataclass(frozen=True)
class ProcessingResult:
    document: KnowledgeDocument | None = None
    quarantine: QuarantinedDocument | None = None


@dataclass(frozen=True)
class CollectionBatch:
    documents: tuple[Mapping[str, object], ...]
    complete_snapshot: bool = False
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class CollectionSummary:
    run_id: int
    source_name: str
    status: str
    retrieved: int
    inserted: int
    updated: int
    unchanged: int
    quarantined: int
    obsolete: int = 0
    error: str | None = None
