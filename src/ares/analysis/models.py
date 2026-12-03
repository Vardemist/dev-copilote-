from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Mapping


_OBSERVATION_CONTENT_COLUMNS = (
    "observation_id",
    "program_id",
    "fingerprint",
    "category",
    "title",
    "description",
    "target",
    "product",
    "product_version",
    "reported_severity",
    "asset_criticality",
    "exposure",
    "cve_ids_json",
    "cwe_ids_json",
    "attack_ids_json",
    "source",
    "collected_at",
    "confidence",
    "evidence_quality",
    "verification_status",
    "references_json",
    "missing_fields_json",
)
_OBSERVATION_JSON_COLUMNS = frozenset(
    {
        "cve_ids_json",
        "cwe_ids_json",
        "attack_ids_json",
        "references_json",
        "missing_fields_json",
    }
)
_EVIDENCE_CONTENT_COLUMNS = (
    "observation_id",
    "source",
    "source_record_id",
    "collected_at",
    "confidence",
    "verification_status",
    "evidence_json",
    "references_json",
)
_EVIDENCE_JSON_COLUMNS = frozenset({"evidence_json", "references_json"})


def observation_content_hash(values: Mapping[str, object]) -> str:
    return _content_hash(
        values, _OBSERVATION_CONTENT_COLUMNS, _OBSERVATION_JSON_COLUMNS
    )


def observation_evidence_hash(values: Mapping[str, object]) -> str:
    return _content_hash(values, _EVIDENCE_CONTENT_COLUMNS, _EVIDENCE_JSON_COLUMNS)


def _content_hash(
    values: Mapping[str, object],
    columns: tuple[str, ...],
    json_columns: frozenset[str],
) -> str:
    content: dict[str, object] = {}
    for column in columns:
        value = values[column]
        if column in json_columns and isinstance(value, str):
            value = json.loads(value)
        content[column] = value
    encoded = json.dumps(
        content,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class VerificationStatus(StrEnum):
    UNVERIFIED = "UNVERIFIED"
    POTENTIAL = "POTENTIAL"
    DOCUMENTED = "DOCUMENTED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    APPLICABILITY_SUPPORTED = "APPLICABILITY_SUPPORTED"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


@dataclass(frozen=True)
class ObservationEvidence:
    source: str
    source_record_id: str | None
    collected_at: str | None
    confidence: float | None
    asserted_status: str | None
    value: Any
    references: tuple[str, ...]


@dataclass(frozen=True)
class SecurityObservation:
    observation_id: str
    program_id: int
    fingerprint: str
    category: str
    title: str
    description: str | None
    target: str | None
    product: str | None
    product_version: str | None
    reported_severity: str | None
    asset_criticality: float | None
    exposure: str | None
    cve_ids: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    attack_ids: tuple[str, ...]
    source: str
    collected_at: str | None
    confidence: float | None
    evidence_quality: float | None
    verification_status: VerificationStatus
    references: tuple[str, ...]
    missing_fields: tuple[str, ...]
    evidence: tuple[ObservationEvidence, ...]
