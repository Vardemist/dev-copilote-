from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ..storage import Storage
from .evidence import EvidenceManager
from .recon import HTTPObservation, TLSObservation
from .risk import RiskAssessment, score_risk
from .scope import ScopeManager


@dataclass(frozen=True)
class Finding:
    finding_id: int
    finding_key: str
    program_id: int
    asset_id: int
    asset: str
    title: str
    category: str
    description: str
    detection_method: str
    confidence: float
    estimated_severity: str
    risk: RiskAssessment
    recommendation: str
    status: str


@dataclass(frozen=True)
class AnalysisResult:
    program_id: int
    asset: str
    findings: tuple[Finding, ...]


class SecurityAnalyzer:
    """Analyze collected metadata only; does not send network requests."""

    def __init__(
        self,
        storage: Storage,
        scope: ScopeManager | None = None,
        evidence: EvidenceManager | None = None,
    ) -> None:
        self.storage = storage
        self.scope = scope or ScopeManager(storage)
        self.evidence = evidence or EvidenceManager(storage)

    def analyze_http(
        self,
        observation: HTTPObservation,
        *,
        program_factor: float = 1.0,
        impact_factor: float = 1.0,
    ) -> AnalysisResult:
        decision = self.scope.check(
            observation.program_id,
            observation.asset,
            action="analyze_http_observation",
        )
        if not decision.allowed:
            raise ValueError(f"Cannot analyze unauthorized asset: {decision.reason}")
        asset_id = self._asset_id(observation)
        headers = {key.casefold(): value for key, value in observation.headers.items()}
        scheme = urlsplit(observation.asset).scheme.casefold()
        candidates: list[tuple[str, str, str, float, str, str]] = []

        successful_response = 200 <= observation.status_code < 300
        if (
            successful_response
            and scheme == "https"
            and not headers.get("strict-transport-security")
        ):
            candidates.append(
                (
                    "http_security_header",
                    "Missing Strict-Transport-Security header",
                    "HTTPS response did not include Strict-Transport-Security.",
                    0.9,
                    "low",
                    "Configure an appropriate HSTS policy after confirming all subdomains support HTTPS.",
                )
            )
        content_type = headers.get("content-type", "").casefold()
        if (
            successful_response
            and "text/html" in content_type
            and not headers.get("content-security-policy")
        ):
            candidates.append(
                (
                    "http_security_header",
                    "Missing Content-Security-Policy header",
                    "HTML response did not include a Content-Security-Policy header.",
                    0.9,
                    "low",
                    "Define a restrictive Content-Security-Policy and validate it in report-only mode first.",
                )
            )
        if successful_response and not headers.get("x-content-type-options"):
            candidates.append(
                (
                    "http_security_header",
                    "Missing X-Content-Type-Options header",
                    "Response did not include X-Content-Type-Options.",
                    0.85,
                    "informational",
                    "Set X-Content-Type-Options: nosniff where compatible.",
                )
            )
        if successful_response and not headers.get(
            "x-frame-options"
        ) and "frame-ancestors" not in headers.get(
            "content-security-policy", ""
        ).casefold():
            candidates.append(
                (
                    "http_security_header",
                    "Missing clickjacking protection header",
                    "Response did not expose X-Frame-Options or a CSP frame-ancestors directive.",
                    0.8,
                    "low",
                    "Set an appropriate CSP frame-ancestors directive or X-Frame-Options policy.",
                )
            )
        if successful_response and not headers.get("referrer-policy"):
            candidates.append(
                (
                    "http_security_header",
                    "Missing Referrer-Policy header",
                    "Response did not include Referrer-Policy.",
                    0.8,
                    "informational",
                    "Set a Referrer-Policy appropriate to the application's link and privacy requirements.",
                )
            )
        for header in ("server", "x-powered-by"):
            if successful_response and headers.get(header):
                candidates.append(
                    (
                        "technology_disclosure",
                        f"Public technology header: {header}",
                        f"The response exposes the {header} header; this is an observation, not a vulnerability by itself.",
                        0.95,
                        "informational",
                        "Consider minimizing version details in public response headers.",
                    )
                )
        if not successful_response:
            candidates.append(
                (
                    "http_response",
                    f"Unexpected HTTP status {observation.status_code}",
                    "The metadata request returned a non-success status; verify the endpoint and policy before drawing conclusions.",
                    0.95,
                    "informational",
                    "Confirm the endpoint's intended behavior and avoid treating this status alone as a security defect.",
                )
            )

        findings = tuple(
            self._save_finding(
                observation,
                asset_id,
                category=category,
                title=title,
                description=description,
                method="single authorized HTTP HEAD response",
                confidence=confidence,
                severity=severity,
                recommendation=recommendation,
                program_factor=program_factor,
                impact_factor=impact_factor,
                evidence={
                    "status_code": observation.status_code,
                    "headers": headers,
                    "method": observation.method,
                    "observed_at": observation.observed_at,
                },
            )
            for category, title, description, confidence, severity, recommendation
            in candidates
        )
        return AnalysisResult(observation.program_id, observation.asset, findings)

    def analyze_tls(
        self,
        observation: TLSObservation,
        *,
        program_factor: float = 1.0,
        impact_factor: float = 1.0,
    ) -> AnalysisResult:
        decision = self.scope.check(
            observation.program_id,
            observation.asset,
            action="analyze_tls_observation",
        )
        if not decision.allowed:
            raise ValueError(f"Cannot analyze unauthorized asset: {decision.reason}")
        asset_id = self._asset_id(observation)
        candidates: list[tuple[str, str, str, float, str, str]] = []
        if observation.negotiated_version in {"TLSv1", "TLSv1.1"}:
            candidates.append(
                (
                    "tls_configuration",
                    f"Weak TLS protocol negotiated: {observation.negotiated_version}",
                    "A single authorized TLS handshake negotiated a legacy protocol version.",
                    0.98,
                    "medium",
                    "Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or newer.",
                )
            )
        try:
            expiry = datetime.fromisoformat(observation.certificate_expires_at)
            days_remaining = (expiry - datetime.now(timezone.utc)).total_seconds() / 86_400
        except ValueError:
            days_remaining = None
        if days_remaining is not None and 0 <= days_remaining <= 30:
            candidates.append(
                (
                    "tls_certificate",
                    "TLS certificate expires soon",
                    f"The verified peer certificate expires in approximately {int(days_remaining)} days.",
                    0.98,
                    "low",
                    "Renew and deploy the certificate before its expiry date.",
                )
            )
        findings = tuple(
            self._save_finding(
                observation,
                asset_id,
                category=category,
                title=title,
                description=description,
                method="single authorized TLS handshake with certificate validation",
                confidence=confidence,
                severity=severity,
                recommendation=recommendation,
                program_factor=program_factor,
                impact_factor=impact_factor,
                evidence={
                    "negotiated_version": observation.negotiated_version,
                    "certificate_expires_at": observation.certificate_expires_at,
                    "verified": observation.verified,
                    "observed_at": observation.observed_at,
                },
            )
            for category, title, description, confidence, severity, recommendation
            in candidates
        )
        return AnalysisResult(observation.program_id, observation.asset, findings)

    def findings_for_program(self, program_id: int) -> list[dict[str, object]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT f.*, a.asset AS asset FROM findings f "
                "LEFT JOIN assets a ON a.id=f.asset_id "
                "WHERE f.program_id=? ORDER BY f.id",
                (program_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _asset_id(self, observation: HTTPObservation | TLSObservation) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT id FROM assets WHERE program_id=? AND asset=? "
                "ORDER BY id LIMIT 1",
                (observation.program_id, observation.asset),
            ).fetchone()
            if row is not None:
                connection.execute(
                    "UPDATE assets SET last_seen_at=? WHERE id=?",
                    (now, row["id"]),
                )
                return int(row["id"])
            cursor = connection.execute(
                "INSERT INTO assets("
                "program_id, asset, asset_type, in_scope, created_at, confidence, "
                "provenance, first_seen_at, last_seen_at, metadata_json"
                ") VALUES (?, ?, 'web', 1, ?, 1.0, 'http-headers', ?, ?, '{}')",
                (
                    observation.program_id,
                    observation.asset,
                    now,
                    now,
                    now,
                ),
            )
            return int(cursor.lastrowid)

    def _save_finding(
        self,
        observation: HTTPObservation | TLSObservation,
        asset_id: int,
        *,
        category: str,
        title: str,
        description: str,
        method: str,
        confidence: float,
        severity: str,
        recommendation: str,
        program_factor: float,
        impact_factor: float,
        evidence: dict[str, object],
    ) -> Finding:
        risk = score_risk(
            severity,
            confidence=confidence,
            exposure="public",
            impact_factor=impact_factor,
            program_factor=program_factor,
        )
        finding_key = hashlib.sha256(
            f"{observation.program_id}\0{asset_id}\0{category}\0{title}".encode()
        ).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT id, finding_key FROM findings WHERE finding_key=?",
                (finding_key,),
            ).fetchone()
            if row is None:
                cursor = connection.execute(
                    "INSERT INTO findings("
                    "program_id, title, severity, status, created_at, finding_key, "
                    "asset_id, category, description, detection_method, confidence, "
                    "recommendation, risk_score, risk_level, risk_rationale"
                    ") VALUES (?, ?, ?, 'potential', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        observation.program_id,
                        title,
                        risk.estimated_severity,
                        now,
                        finding_key,
                        asset_id,
                        category,
                        description,
                        method,
                        confidence,
                        recommendation,
                        risk.score,
                        risk.level,
                        json.dumps(risk.rationale, ensure_ascii=False),
                    ),
                )
                finding_id = int(cursor.lastrowid)
            else:
                finding_id = int(row["id"])
                connection.execute(
                    "UPDATE findings SET severity=?, status='potential', "
                    "description=?, detection_method=?, confidence=?, "
                    "recommendation=?, risk_score=?, risk_level=?, risk_rationale=? "
                    "WHERE id=?",
                    (
                        risk.estimated_severity,
                        description,
                        method,
                        confidence,
                        recommendation,
                        risk.score,
                        risk.level,
                        json.dumps(risk.rationale, ensure_ascii=False),
                        finding_id,
                    ),
                )
        self.evidence.record(
            finding_id,
            "tls_metadata" if isinstance(observation, TLSObservation) else "http_headers",
            evidence,
            program_id=observation.program_id,
            asset_id=asset_id,
            source=observation.source,
            observed_at=observation.observed_at,
        )
        return Finding(
            finding_id=finding_id,
            finding_key=finding_key,
            program_id=observation.program_id,
            asset_id=asset_id,
            asset=observation.asset,
            title=title,
            category=category,
            description=description,
            detection_method=method,
            confidence=confidence,
            estimated_severity=risk.estimated_severity,
            risk=risk,
            recommendation=recommendation,
            status="potential",
        )
