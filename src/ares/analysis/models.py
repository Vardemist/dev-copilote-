from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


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
