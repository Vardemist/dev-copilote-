from __future__ import annotations

import math
import re
from datetime import date, datetime, timezone
from typing import Any

from .models import RetrievalResult, SearchResult
from .ollama import EmbeddingProvider, OllamaRagError
from .repository import RagRepository


_CVE_IDENTIFIER = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE_IDENTIFIER = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_ATTACK_IDENTIFIER = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_IDENTIFIER_PATTERNS = (
    _CVE_IDENTIFIER,
    _CWE_IDENTIFIER,
    _ATTACK_IDENTIFIER,
)
_MAX_QUERY_CHARS = 4_000
_MAX_SEARCH_RESULTS = 100
_MAX_SEMANTIC_CANDIDATES = 20_000


class RagRetriever:
    def __init__(
        self,
        repository: RagRepository,
        *,
        embedding_provider: EmbeddingProvider | None = None,
        lexical_weight: float = 0.45,
        semantic_weight: float = 0.55,
    ) -> None:
        _validate_weights(lexical_weight, semantic_weight)
        self.repository = repository
        self.embedding_provider = embedding_provider
        self.lexical_weight = lexical_weight
        self.semantic_weight = semantic_weight

    def search(
        self,
        query: str,
        *,
        source: str | None = None,
        document_type: str | None = None,
        published_after: str | None = None,
        published_before: str | None = None,
        minimum_confidence: float | None = None,
        product: str | None = None,
        identifier: str | None = None,
        cve_id: str | None = None,
        cwe_id: str | None = None,
        technique: str | None = None,
        verification_status: str | None = None,
        include_unverified: bool = False,
        limit: int = 10,
        semantic: bool = True,
        lexical_weight: float | None = None,
        semantic_weight: float | None = None,
    ) -> RetrievalResult:
        if not isinstance(query, str) or len(query) > _MAX_QUERY_CHARS:
            raise ValueError("RAG query must be text of at most 4000 characters")
        if not 1 <= limit <= _MAX_SEARCH_RESULTS:
            raise ValueError("RAG result limit must be between 1 and 100")
        lexical_weight = (
            self.lexical_weight if lexical_weight is None else lexical_weight
        )
        semantic_weight = (
            self.semantic_weight if semantic_weight is None else semantic_weight
        )
        _validate_weights(lexical_weight, semantic_weight)

        detected_identifier = _extract_identifier(query)
        id_filters = {
            "identifier": identifier or detected_identifier,
            "cve_id": cve_id,
            "cwe_id": cwe_id,
            "technique": technique,
        }
        filters: dict[str, object] = {
            "source": source,
            "document_type": document_type,
            "published_after": published_after,
            "published_before": published_before,
            "minimum_confidence": minimum_confidence,
            "product": product,
            "verification_status": verification_status,
            "include_unverified": include_unverified,
            **id_filters,
        }
        warnings: list[str] = []
        exact_results: list[dict[str, Any]] = []
        if detected_identifier:
            exact_results = self.repository.exact_identifier_search(
                detected_identifier,
                filters=filters,
                limit=max(limit * 3, 20),
            )

        lexical_results: list[dict[str, Any]] = []
        fts_query = _fts_query(query)
        if fts_query:
            lexical_results = self.repository.lexical_search(
                query,
                fts_query,
                filters=filters,
                limit=max(limit * 5, 50),
            )

        semantic_results: list[tuple[dict[str, Any], float]] = []
        if semantic and self.embedding_provider is None:
            warnings.append(
                "Semantic search is not configured; returning lexical results"
            )
        elif semantic and self.embedding_provider is not None and query.strip():
            try:
                identity = self.embedding_provider.model_identity()
                batch = self.embedding_provider.embed(
                    [query], expected_identity=identity
                )
                if batch.identity != identity or len(batch.vectors) != 1:
                    raise ValueError("Embedding provider returned an invalid query vector")
                query_vector = batch.vectors[0]
                _validate_vector(query_vector)
                candidates = self.repository.semantic_candidates(
                    provider=identity.provider,
                    model=identity.model,
                    model_digest=identity.model_digest,
                    dimensions=len(query_vector),
                    filters=filters,
                    limit=_MAX_SEMANTIC_CANDIDATES,
                )
                for row, vector in candidates:
                    if len(vector) != len(query_vector):
                        warnings.append(
                            f"Skipped incompatible vector for chunk {row['chunk_id']}"
                        )
                        continue
                    semantic_results.append(
                        (row, _cosine_similarity(query_vector, vector))
                    )
                if not candidates:
                    warnings.append(
                        "No compatible semantic embeddings found; run rag index "
                        "with the configured embedding model"
                    )
            except (OllamaRagError, OSError, ValueError) as exc:
                warnings.append(f"Semantic search unavailable; lexical results kept: {exc}")

        exact_rank = {int(row["chunk_id"]): row for row in exact_results}
        lexical_rank = {
            int(row["chunk_id"]): (rank, row)
            for rank, row in enumerate(lexical_results, start=1)
        }
        semantic_rank = {
            int(row["chunk_id"]): (rank, row, score)
            for rank, (row, score) in enumerate(
                sorted(semantic_results, key=lambda item: (-item[1], item[0]["chunk_id"])),
                start=1,
            )
        }
        ids = set(exact_rank) | set(lexical_rank) | set(semantic_rank)
        ranked: list[SearchResult] = []
        has_semantic = bool(semantic_rank)
        active_lexical_weight = lexical_weight
        active_semantic_weight = semantic_weight if has_semantic else 0.0
        weight_total = active_lexical_weight + active_semantic_weight
        if weight_total == 0:
            active_lexical_weight, active_semantic_weight, weight_total = 1.0, 0.0, 1.0

        for chunk_id in ids:
            base = (
                exact_rank.get(chunk_id)
                or lexical_rank.get(chunk_id, (0, None))[1]
                or semantic_rank.get(chunk_id, (0, None, 0.0))[1]
            )
            if base is None:
                continue
            lexical_score = _rank_score(lexical_rank.get(chunk_id, (0, None))[0])
            semantic_score = (
                _unit_cosine_score(semantic_rank[chunk_id][2])
                if chunk_id in semantic_rank
                else 0.0
            )
            hybrid_score = (
                active_lexical_weight * lexical_score
                + active_semantic_weight * semantic_score
            ) / weight_total
            is_exact = chunk_id in exact_rank
            if is_exact:
                hybrid_score += 2.0
            authority = base.get("source_authority_score")
            authority = (
                float(authority)
                if isinstance(authority, (int, float)) and not isinstance(authority, bool)
                else None
            )
            freshness, stale = _freshness(
                base.get("modified_at") or base.get("published_at"),
                base.get("collected_at"),
            )
            hybrid_score *= 0.85 + 0.10 * freshness + 0.05 * (authority or 0.0)
            ranked.append(
                SearchResult(
                    chunk_id=int(base["chunk_id"]),
                    document_id=int(base["document_id"]),
                    document_version_id=int(base["document_version_id"]),
                    document_version=int(base["document_version"]),
                    chunk_index=int(base["chunk_index"]),
                    content=str(base["content"]),
                    content_hash=str(base["content_hash"]),
                    title=base["title"],
                    section=base["section"],
                    source_name=str(base["source_name"]),
                    source_uri=str(base["source_uri"]),
                    external_id=base["external_id"],
                    canonical_url=str(base["canonical_url"]),
                    document_type=base["document_type"],
                    published_at=base["published_at"],
                    modified_at=base["modified_at"],
                    collected_at=str(base["collected_at"]),
                    confidence=base["confidence"],
                    verification_status=str(base["verification_status"]),
                    metadata=dict(base["metadata"]),
                    lexical_score=lexical_score,
                    semantic_score=semantic_score,
                    hybrid_score=hybrid_score,
                    exact_identifier_match=is_exact,
                    source_authority_score=authority,
                    freshness_score=freshness,
                    stale=stale,
                    document_content_hash=base["document_content_hash"],
                )
            )
        ranked.sort(
            key=lambda result: (
                not result.exact_identifier_match,
                -result.hybrid_score,
                result.document_id,
                result.chunk_index,
            )
        )
        selected = tuple(ranked[:limit])
        divergences = _source_divergences(selected)
        if divergences:
            identifiers = ", ".join(item["identifier"] for item in divergences)
            warnings.append(
                "Possible differences between independent sources were found for "
                f"{identifiers}; compare the cited documents before drawing conclusions"
            )
        stale_count = sum(result.stale for result in selected)
        if stale_count:
            warnings.append(
                f"{stale_count} result(s) have source dates more than one year old"
            )
        return RetrievalResult(
            selected,
            tuple(dict.fromkeys(warnings)),
            divergences,
        )


def _extract_identifier(query: str) -> str | None:
    for pattern in _IDENTIFIER_PATTERNS:
        match = pattern.search(query)
        if match:
            return match.group(0).upper()
    return None


def _fts_query(query: str) -> str:
    phrases = [
        phrase.strip()
        for phrase in re.findall(r'"([^"]+)"', query)
        if phrase.strip()
    ]
    unquoted = re.sub(r'"[^"]+"', " ", query)
    tokens = re.findall(r"[\w.-]+", unquoted, re.UNICODE)
    terms = ['"' + phrase.replace('"', '""') + '"' for phrase in phrases]
    terms.extend('"' + token.replace('"', '""') + '"' for token in tokens)
    return " AND ".join(terms)


def _validate_weights(lexical: float, semantic: float) -> None:
    if (
        isinstance(lexical, bool)
        or isinstance(semantic, bool)
        or not isinstance(lexical, (int, float))
        or not isinstance(semantic, (int, float))
        or not math.isfinite(lexical)
        or not math.isfinite(semantic)
        or not 0 <= lexical <= 1
        or not 0 <= semantic <= 1
        or lexical + semantic == 0
    ):
        raise ValueError("RAG weights must be in [0, 1] and cannot both be zero")


def _validate_vector(vector: tuple[float, ...]) -> None:
    if not vector or any(
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        for value in vector
    ):
        raise ValueError("Embedding query vector is empty or non-finite")
    if not any(value != 0 for value in vector):
        raise ValueError("Embedding query vector is zero")


def _cosine_similarity(left: list[float] | tuple[float, ...], right: list[float]) -> float:
    if len(left) != len(right):
        raise ValueError("Embedding dimensions do not match")
    left_norm = math.sqrt(sum(value * value for value in left))
    right_norm = math.sqrt(sum(value * value for value in right))
    if left_norm == 0 or right_norm == 0:
        return 0.0
    return sum(a * b for a, b in zip(left, right, strict=True)) / (
        left_norm * right_norm
    )


def _rank_score(rank: int) -> float:
    return 1.0 / math.log2(rank + 1) if rank else 0.0


def _unit_cosine_score(score: float) -> float:
    return max(0.0, min(1.0, (score + 1.0) / 2.0))


def _freshness(
    source_date: object,
    collected_at: object,
) -> tuple[float, bool]:
    parsed = _parse_date(source_date) or _parse_date(collected_at)
    if parsed is None:
        return 0.5, False
    age_days = max(
        0.0,
        (datetime.now(timezone.utc) - parsed).total_seconds() / 86_400,
    )
    return math.exp(-age_days / 365), age_days > 365


def _parse_date(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.combine(date.fromisoformat(value), datetime.min.time())
        except ValueError:
            return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def _source_divergences(
    results: tuple[SearchResult, ...],
) -> tuple[dict[str, Any], ...]:
    by_identifier: dict[str, dict[str, SearchResult]] = {}
    for result in results:
        identifier = result.external_id
        document_hash = result.document_content_hash
        if not identifier or not isinstance(document_hash, str):
            continue
        source_key = result.source_uri
        by_source = by_identifier.setdefault(identifier, {})
        current = by_source.get(source_key)
        if current is None or result.hybrid_score > current.hybrid_score:
            by_source[source_key] = result

    divergences = []
    for identifier, by_source in sorted(by_identifier.items()):
        hashes = {result.document_content_hash for result in by_source.values()}
        if len(by_source) < 2 or len(hashes) < 2:
            continue
        sources = tuple(
            {
                "name": result.source_name,
                "url": result.canonical_url,
                "published_at": result.published_at,
                "collected_at": result.collected_at,
                "document_version": result.document_version,
                "verification_status": result.verification_status,
            }
            for result in sorted(by_source.values(), key=lambda item: item.source_uri)
        )
        divergences.append(
            {
                "identifier": identifier,
                "kind": "possible_cross_source_difference",
                "sources": sources,
            }
        )
    return tuple(divergences)
