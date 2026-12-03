from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class AnalysisStatus(StrEnum):
    UNVERIFIED = "UNVERIFIED"
    POTENTIAL = "POTENTIAL"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    VALIDATED = "VALIDATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


@dataclass(frozen=True)
class AffectedProduct:
    vendor: str
    product: str
    version: str
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None


@dataclass(frozen=True)
class CVERecord:
    cve_id: str
    status: str
    description: str
    published_at: str | None
    modified_at: str | None
    products: tuple[AffectedProduct, ...]
    cvss_version: str | None
    cvss_score: float | None
    cvss_severity: str | None
    references: tuple[str, ...]
    known_exploited: bool
    kev_date_added: str | None
    kev_ransomware_use: str | None
    kev_due_date: str | None
    fetched_at: str
    raw: dict[str, Any]
    source_metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def stale(self) -> bool:
        try:
            fetched = datetime.fromisoformat(self.fetched_at)
        except ValueError:
            return True
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - fetched).days >= 30


@dataclass(frozen=True)
class VersionMatch:
    affected: bool | None
    reason: str
    confidence: float


def compare_version(version: str, product: AffectedProduct) -> VersionMatch:
    """Compare only explicit versions/ranges; unknown schemes never imply a match."""
    from packaging.version import InvalidVersion, Version

    if not version or version.strip() in {"", "*", "-"}:
        return VersionMatch(None, "No precise observed version is available.", 0.0)
    if product.version not in {"", "*", "-"}:
        if version.casefold() == product.version.casefold():
            return VersionMatch(True, f"Exact affected version {product.version}.", 0.98)
        try:
            same = Version(version) == Version(product.version)
        except InvalidVersion:
            same = False
        if same:
            return VersionMatch(True, f"Equivalent exact version {product.version}.", 0.95)
        return VersionMatch(False, f"Observed version differs from affected version {product.version}.", 0.95)

    boundaries = (
        product.version_start_including,
        product.version_start_excluding,
        product.version_end_including,
        product.version_end_excluding,
    )
    if not any(boundaries):
        return VersionMatch(None, "Advisory does not specify a precise affected version range.", 0.0)
    try:
        observed = Version(version)
        start_including = (
            Version(product.version_start_including)
            if product.version_start_including
            else None
        )
        start_excluding = (
            Version(product.version_start_excluding)
            if product.version_start_excluding
            else None
        )
        end_including = (
            Version(product.version_end_including)
            if product.version_end_including
            else None
        )
        end_excluding = (
            Version(product.version_end_excluding)
            if product.version_end_excluding
            else None
        )
    except InvalidVersion:
        return VersionMatch(None, "Version uses an unsupported vendor-specific scheme.", 0.0)

    affected = (
        (start_including is None or observed >= start_including)
        and (start_excluding is None or observed > start_excluding)
        and (end_including is None or observed <= end_including)
        and (end_excluding is None or observed < end_excluding)
    )
    return VersionMatch(
        affected,
        "Observed version is inside the documented affected range."
        if affected
        else "Observed version is outside the documented affected range.",
        0.9,
    )
