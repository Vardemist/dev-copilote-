from __future__ import annotations

from dataclasses import dataclass


SEVERITY_BASE = {
    "informational": 5.0,
    "low": 20.0,
    "medium": 45.0,
    "high": 70.0,
    "critical": 95.0,
}
RISK_LEVELS = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class RiskAssessment:
    estimated_severity: str
    score: float
    level: str
    confidence: float
    exposure: str
    impact_factor: float
    program_factor: float
    rationale: tuple[str, ...]


def score_risk(
    severity: str,
    *,
    confidence: float,
    exposure: str = "unknown",
    impact_factor: float = 1.0,
    program_factor: float = 1.0,
) -> RiskAssessment:
    normalized_severity = severity.casefold()
    if normalized_severity not in SEVERITY_BASE:
        raise ValueError(f"Unsupported severity: {severity}")
    if not 0 <= confidence <= 1:
        raise ValueError("Confidence must be between 0 and 1")
    if exposure not in {"public", "unknown", "internal"}:
        raise ValueError("Exposure must be public, unknown, or internal")
    if not 0.25 <= impact_factor <= 2 or not 0.25 <= program_factor <= 2:
        raise ValueError("Impact and program factors must be between 0.25 and 2")

    exposure_factor = {"public": 1.0, "unknown": 0.65, "internal": 0.4}[exposure]
    score = min(
        100.0,
        SEVERITY_BASE[normalized_severity]
        * confidence
        * exposure_factor
        * impact_factor
        * program_factor,
    )
    if score < 10:
        level = "INFORMATIONAL"
    elif score < 25:
        level = "LOW"
    elif score < 50:
        level = "MEDIUM"
    elif score < 75:
        level = "HIGH"
    else:
        level = "CRITICAL"
    return RiskAssessment(
        estimated_severity=normalized_severity.upper(),
        score=round(score, 2),
        level=level,
        confidence=confidence,
        exposure=exposure,
        impact_factor=impact_factor,
        program_factor=program_factor,
        rationale=(
            f"Base severity: {normalized_severity.upper()} "
            f"({SEVERITY_BASE[normalized_severity]:g})",
            f"Detection confidence: {confidence:.2f}",
            f"Exposure factor: {exposure} ({exposure_factor:g})",
            f"Impact factor: {impact_factor:g}",
            f"Program factor: {program_factor:g}",
            "Score is an estimate; it does not confirm exploitability.",
        ),
    )
