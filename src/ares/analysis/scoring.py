from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .models import SecurityObservation, VerificationStatus


_SEVERITY_BASE = {
    "INFORMATIONAL": 5.0,
    "LOW": 20.0,
    "MEDIUM": 45.0,
    "HIGH": 70.0,
    "CRITICAL": 95.0,
}
_EXPOSURE_FACTOR = {"public": 1.0, "unknown": 0.65, "internal": 0.4}
_APPLICABILITY_FACTOR = {
    VerificationStatus.UNVERIFIED: 0.35,
    VerificationStatus.POTENTIAL: 0.5,
    VerificationStatus.DOCUMENTED: 0.4,
    VerificationStatus.NEEDS_REVIEW: 0.35,
    VerificationStatus.APPLICABILITY_SUPPORTED: 0.8,
    VerificationStatus.CONFIRMED: 1.0,
    VerificationStatus.FALSE_POSITIVE: 0.0,
}


@dataclass(frozen=True)
class RiskAssessment:
    technical_severity: str | None
    official_cvss_score: float | None
    official_cvss_version: str | None
    operational_score: float | None
    operational_level: str
    confidence: float | None
    verification_status: str
    factors: dict[str, float | bool | str | None]
    missing_factors: tuple[str, ...]
    rationale: tuple[str, ...]


def assess_observation_risk(
    observation: SecurityObservation,
    *,
    cvss_score: float | None = None,
    cvss_version: str | None = None,
    cisa_kev: bool | None = None,
    verification_status: VerificationStatus | None = None,
    asset_importance: float = 1.0,
    program_factor: float = 1.0,
) -> RiskAssessment:
    if cvss_score is not None and not 0 <= cvss_score <= 10:
        raise ValueError("Official CVSS score must be between 0 and 10")
    if not 0.25 <= asset_importance <= 2.0:
        raise ValueError("asset_importance must be between 0.25 and 2.0")
    if not 0.25 <= program_factor <= 2.0:
        raise ValueError("program_factor must be between 0.25 and 2.0")
    status = verification_status or observation.verification_status
    technical_severity = (
        _cvss_severity(cvss_score)
        if cvss_score is not None
        else observation.reported_severity
    )
    base = (
        cvss_score * 10
        if cvss_score is not None
        else _SEVERITY_BASE.get(observation.reported_severity or "")
    )
    confidence_factor = observation.confidence if observation.confidence is not None else 0.5
    evidence_factor = (
        observation.evidence_quality
        if observation.evidence_quality is not None
        else 0.5
    )
    exposure = observation.exposure or "unknown"
    exposure_factor = _EXPOSURE_FACTOR[exposure]
    criticality = observation.asset_criticality or 1.0
    kev_factor = 1.25 if cisa_kev is True else 1.0
    age_days = _age_days(observation.collected_at)
    freshness_factor = (
        0.75
        if age_days is None
        else 1.0
        if age_days <= 30
        else 0.8
        if age_days <= 90
        else 0.6
        if age_days <= 365
        else 0.4
    )
    applicability_factor = _APPLICABILITY_FACTOR[status]
    score = (
        min(
            100.0,
            base
            * confidence_factor
            * evidence_factor
            * exposure_factor
            * criticality
            * asset_importance
            * program_factor
            * kev_factor
            * freshness_factor
            * applicability_factor,
        )
        if base is not None
        else None
    )
    missing: list[str] = []
    if base is None:
        missing.append("CVSS or source-reported severity")
    if observation.confidence is None:
        missing.append("confidence (0.50 neutral assumption used in score)")
    if observation.evidence_quality is None:
        missing.append("evidence quality (0.50 neutral assumption used in score)")
    if observation.exposure is None:
        missing.append("asset exposure (unknown factor used)")
    if observation.asset_criticality is None:
        missing.append("asset criticality (neutral factor 1.0 used)")
    if cisa_kev is None:
        missing.append("CISA KEV state")
    if age_days is None:
        missing.append("collection date")
    rationale = [
        (
            f"Official CVSS {cvss_version or 'unspecified'}: {cvss_score:.1f}"
            if cvss_score is not None
            else (
                f"Source-reported severity base: {technical_severity}"
                if technical_severity
                else "No CVSS or source-reported technical severity; operational score omitted."
            )
        ),
        f"Confidence factor: {confidence_factor:.2f}"
        + (" (neutral assumption; confidence is missing)." if observation.confidence is None else "."),
        f"Evidence-quality factor: {evidence_factor:.2f}"
        + (" (neutral assumption; evidence quality is missing)." if observation.evidence_quality is None else "."),
        f"Exposure factor: {exposure} ({exposure_factor:g})",
        f"Asset criticality factor: {criticality:g}",
        f"Human-assessed asset importance factor: {asset_importance:g}",
        f"Program-context factor: {program_factor:g}",
        f"Applicability factor: {status.value} ({applicability_factor:g})",
        f"CISA KEV factor: {kev_factor:g}"
        + (" (listed as known exploited)." if cisa_kev is True else "."),
        (
            f"Freshness factor: {freshness_factor:g} ({age_days} days old)."
            if age_days is not None
            else f"Freshness factor: {freshness_factor:g} (date unavailable)."
        ),
        "ARES operational priority is not CVSS and does not prove exploitability.",
    ]
    return RiskAssessment(
        technical_severity=technical_severity,
        official_cvss_score=cvss_score,
        official_cvss_version=cvss_version,
        operational_score=round(score, 2) if score is not None else None,
        operational_level=_level(score),
        confidence=observation.confidence,
        verification_status=status.value,
        factors={
            "confidence": confidence_factor,
            "confidence_assumed": observation.confidence is None,
            "evidence_quality": evidence_factor,
            "evidence_quality_assumed": observation.evidence_quality is None,
            "exposure": exposure,
            "exposure_factor": exposure_factor,
            "asset_criticality": criticality,
            "asset_importance": asset_importance,
            "program_factor": program_factor,
            "applicability_factor": applicability_factor,
            "cisa_kev": cisa_kev,
            "kev_factor": kev_factor,
            "age_days": age_days,
            "freshness_factor": freshness_factor,
        },
        missing_factors=tuple(missing),
        rationale=tuple(rationale),
    )


def _age_days(value: str | None) -> int | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - parsed.astimezone(timezone.utc)).days)


def _cvss_severity(score: float) -> str:
    if score == 0:
        return "INFORMATIONAL"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


def _level(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score < 10:
        return "INFORMATIONAL"
    if score < 25:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 75:
        return "HIGH"
    return "CRITICAL"
