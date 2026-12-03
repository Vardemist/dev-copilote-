from __future__ import annotations

from dataclasses import dataclass


PRIORITY_LEVELS = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_SEVERITY_BASE = {
    "INFORMATIONAL": 5.0,
    "LOW": 20.0,
    "MEDIUM": 45.0,
    "HIGH": 70.0,
    "CRITICAL": 95.0,
}


@dataclass(frozen=True)
class IntelligenceRisk:
    official_cvss_score: float | None
    official_cvss_version: str | None
    intrinsic_severity: str
    confidence: float
    priority_score: float
    priority_level: str
    rationale: tuple[str, ...]


def assess_intelligence_risk(
    *,
    cvss_score: float | None,
    cvss_version: str | None,
    severity: str | None,
    confidence: float,
    exposure: str = "unknown",
    asset_importance: float = 1.0,
    known_exploited: bool = False,
    program_factor: float = 1.0,
) -> IntelligenceRisk:
    if cvss_score is not None and not 0 <= cvss_score <= 10:
        raise ValueError("Official CVSS score must be between 0 and 10")
    if not 0 <= confidence <= 1:
        raise ValueError("Confidence must be between 0 and 1")
    if exposure not in {"public", "unknown", "internal"}:
        raise ValueError("Exposure must be public, unknown, or internal")
    if not 0.25 <= asset_importance <= 2 or not 0.25 <= program_factor <= 2:
        raise ValueError("Asset importance and program factor must be between 0.25 and 2")
    intrinsic = (severity or "").upper()
    if cvss_score is not None:
        intrinsic = _cvss_severity(cvss_score)
        base = cvss_score * 10
    elif intrinsic in _SEVERITY_BASE:
        base = _SEVERITY_BASE[intrinsic]
    else:
        intrinsic = "UNKNOWN"
        base = 0.0
    exposure_factor = {"public": 1.0, "unknown": 0.65, "internal": 0.4}[exposure]
    exploitation_factor = 1.25 if known_exploited else 1.0
    score = min(
        100.0,
        base * confidence * exposure_factor * asset_importance
        * program_factor * exploitation_factor,
    )
    level = _priority_level(score)
    rationale = [
        (
            f"Official CVSS {cvss_version or 'unknown'}: {cvss_score:.1f}"
            if cvss_score is not None
            else f"No official CVSS score; estimated severity base: {intrinsic}"
        ),
        f"Detection confidence: {confidence:.2f}",
        f"Asset exposure: {exposure} (factor {exposure_factor:g})",
        f"Asset importance factor: {asset_importance:g}",
        f"Program context factor: {program_factor:g}",
        f"Known exploited in CISA KEV: {'yes' if known_exploited else 'no'}"
        + (" (priority multiplier 1.25)" if known_exploited else ""),
        "Priority is ARES-calculated and is not an official CVSS score.",
        "Priority does not confirm that the asset is vulnerable.",
    ]
    return IntelligenceRisk(
        cvss_score,
        cvss_version,
        intrinsic,
        confidence,
        round(score, 2),
        level,
        tuple(rationale),
    )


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


def _priority_level(score: float) -> str:
    if score < 10:
        return "INFORMATIONAL"
    if score < 25:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 75:
        return "HIGH"
    return "CRITICAL"
