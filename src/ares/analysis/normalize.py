from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from ..phase3.evidence import MAX_EVIDENCE_BYTES, sanitize_evidence
from .models import ObservationEvidence, SecurityObservation, VerificationStatus


MAX_OBSERVATIONS_PER_IMPORT = 1_000
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_EVIDENCE_REFERENCES = 100
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CWE_ID = re.compile(r"^CWE-\d+$", re.IGNORECASE)
_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_SEVERITIES = {
    "informational": "INFORMATIONAL",
    "info": "INFORMATIONAL",
    "low": "LOW",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}
_SENSITIVE_KEYS = (
    "authorization",
    "cookie",
    "password",
    "secret",
    "token",
    "personal",
    "email",
    "phone",
    "credential",
)


class ObservationNormalizer:
    def normalize(
        self, program_id: int, value: Mapping[str, object]
    ) -> SecurityObservation:
        if isinstance(program_id, bool) or program_id < 1:
            raise ValueError("program_id must be a positive integer")
        if not isinstance(value, Mapping):
            raise ValueError("Each observation must be a JSON object")

        missing: list[str] = []
        category = _text(value.get("category"), "category", 100)
        if category is None:
            category = "unspecified"
            missing.append("category")
        category = category.casefold().replace(" ", "_")

        title = _text(value.get("title"), "title", 1_000)
        if title is None:
            title = "Unspecified observation"
            missing.append("title")
        description = _text(value.get("description"), "description", 20_000)
        target = _text(
            value.get("target", value.get("asset", value.get("component"))),
            "target",
            2_048,
        )
        product = _text(value.get("product"), "product", 300)
        product_version = _text(value.get("product_version", value.get("version")), "product_version", 200)
        source = _text(value.get("source"), "source", 500)
        if source is None:
            source = "unknown"
            missing.append("source")
        collected_at = _timestamp(
            value.get("collected_at", value.get("observed_at")), "collected_at"
        )

        cve_ids = _identifiers(value.get("cve_ids", value.get("cve_id")), _CVE_ID, "CVE")
        cwe_ids = _identifiers(value.get("cwe_ids", value.get("cwe_id")), _CWE_ID, "CWE")
        attack_ids = _identifiers(
            value.get("attack_ids", value.get("attack_id", value.get("technique_ids"))),
            _ATTACK_ID,
            "ATT&CK technique",
        )
        if not any((cve_ids, cwe_ids, attack_ids)):
            missing.append("identifiers")
        if target is None:
            missing.append("target")
        if product_version is None:
            missing.append("product_version")
        if collected_at is None:
            missing.append("collected_at")

        reported_severity = _severity(value.get("severity"))
        confidence = _factor(value.get("confidence"), "confidence")
        evidence_quality = _factor(
            value.get("evidence_quality"), "evidence_quality"
        )
        asset_criticality = _factor(
            value.get("asset_criticality", value.get("criticality")),
            "asset_criticality",
            minimum=0.25,
            maximum=2.0,
        )
        exposure = _exposure(value.get("exposure"))

        source_status = _text(value.get("verification_status"), "verification_status", 40)
        if source_status and source_status.upper() == VerificationStatus.CONFIRMED.value:
            raise ValueError(
                "Imported data cannot assert CONFIRMED; use the authorized review workflow"
            )
        references = _references(value.get("references"))
        evidence = _evidence_items(
            value,
            default_source=source,
            default_collected_at=collected_at,
            default_confidence=confidence,
            default_references=references,
            source_status=source_status,
        )
        all_references = tuple(
            dict.fromkeys(
                (*references, *(reference for item in evidence for reference in item.references))
            )
        )

        identity = {
            "program_id": program_id,
            "category": category,
            "target": (target or "").casefold(),
            "product": (product or "").casefold(),
            "product_version": (product_version or "").casefold(),
            "cve_ids": cve_ids,
            "cwe_ids": cwe_ids,
            "attack_ids": attack_ids,
            "title": (
                ""
                if target and product and (cve_ids or cwe_ids or attack_ids)
                else title.casefold()
            ),
        }
        fingerprint = hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return SecurityObservation(
            observation_id=f"obs_{fingerprint}",
            program_id=program_id,
            fingerprint=fingerprint,
            category=category,
            title=title,
            description=description,
            target=target,
            product=product,
            product_version=product_version,
            reported_severity=reported_severity,
            asset_criticality=asset_criticality,
            exposure=exposure,
            cve_ids=cve_ids,
            cwe_ids=cwe_ids,
            attack_ids=attack_ids,
            source=source,
            collected_at=collected_at,
            confidence=confidence,
            evidence_quality=evidence_quality,
            verification_status=VerificationStatus.UNVERIFIED,
            references=all_references,
            missing_fields=tuple(dict.fromkeys(missing)),
            evidence=evidence,
        )


def _text(value: object, field: str, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    result = value.strip()
    if not result:
        return None
    if len(result) > limit:
        raise ValueError(f"{field} exceeds the {limit}-character limit")
    if any(ord(char) < 32 and char not in "\t\n\r" for char in result):
        raise ValueError(f"{field} contains control characters")
    return result.replace("\r\n", "\n").replace("\r", "\n")


def _timestamp(value: object, field: str) -> str | None:
    result = _text(value, field, 80)
    if result is None:
        return None
    try:
        datetime.fromisoformat(result.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO 8601 date or timestamp") from exc
    return result


def _identifiers(
    value: object, pattern: re.Pattern[str], label: str
) -> tuple[str, ...]:
    if value is None:
        return ()
    candidates = [value] if isinstance(value, str) else value
    if not isinstance(candidates, (list, tuple)) or len(candidates) > 100:
        raise ValueError(f"{label} identifiers must be a string or a list of at most 100")
    result: set[str] = set()
    for candidate in candidates:
        if not isinstance(candidate, str):
            raise ValueError(f"{label} identifiers must contain only strings")
        normalized = candidate.strip().upper()
        if not pattern.fullmatch(normalized):
            raise ValueError(f"Invalid {label} identifier: {candidate!r}")
        result.add(normalized)
    return tuple(sorted(result))


def _factor(
    value: object,
    field: str,
    *,
    minimum: float = 0.0,
    maximum: float = 1.0,
) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a number between {minimum:g} and {maximum:g}")
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be a number between {minimum:g} and {maximum:g}")
    return float(value)


def _severity(value: object) -> str | None:
    result = _text(value, "severity", 40)
    if result is None:
        return None
    normalized = _SEVERITIES.get(result.casefold())
    if normalized is None:
        raise ValueError("severity must be informational, low, medium, high, or critical")
    return normalized


def _exposure(value: object) -> str | None:
    result = _text(value, "exposure", 20)
    if result is None:
        return None
    normalized = result.casefold()
    if normalized not in {"public", "internal", "unknown"}:
        raise ValueError("exposure must be public, internal, or unknown")
    return normalized


def _references(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    candidates = [value] if isinstance(value, str) else value
    if not isinstance(candidates, (list, tuple)) or len(candidates) > MAX_EVIDENCE_REFERENCES:
        raise ValueError("references must contain at most 100 URLs")
    result: list[str] = []
    for candidate in candidates:
        url = _text(candidate, "reference", 2_048)
        if url is None:
            continue
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("references must be HTTP(S) URLs without credentials")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(
                "references must be HTTP(S) URLs without credentials"
            ) from exc
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("references must be HTTP(S) URLs without credentials")
        result.append(url)
    return tuple(dict.fromkeys(result))


def _evidence_items(
    raw: Mapping[str, object],
    *,
    default_source: str,
    default_collected_at: str | None,
    default_confidence: float | None,
    default_references: tuple[str, ...],
    source_status: str | None,
) -> tuple[ObservationEvidence, ...]:
    value = raw.get("evidence")
    entries = [value] if isinstance(value, Mapping) else value
    if value is None:
        entries = [dict(raw)]
    if not isinstance(entries, (list, tuple)) or len(entries) > 100:
        raise ValueError("evidence must be an object or a list of at most 100 objects")
    result: list[ObservationEvidence] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("each evidence item must be a JSON object")
        source = _text(entry.get("source"), "evidence.source", 500) or default_source
        source_record_id = _text(entry.get("source_record_id"), "source_record_id", 500)
        collected_at = _timestamp(
            entry.get("collected_at", entry.get("observed_at", default_collected_at)),
            "evidence.collected_at",
        )
        confidence = _factor(entry.get("confidence", default_confidence), "evidence.confidence")
        asserted_status = _text(
            entry.get("verification_status", source_status),
            "evidence.verification_status",
            40,
        )
        if asserted_status and asserted_status.upper() == VerificationStatus.CONFIRMED.value:
            raise ValueError(
                "Evidence cannot assert CONFIRMED without an authorized verification workflow"
            )
        references = _references(entry.get("references", default_references))
        payload = entry.get("value")
        if payload is None:
            payload = dict(entry)
        safe_payload = sanitize_evidence(payload)
        try:
            encoded = json.dumps(
                safe_payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("evidence must contain valid JSON values") from exc
        if len(encoded.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            raise ValueError("evidence exceeds the 100000-byte limit")
        result.append(
            ObservationEvidence(
                source=source,
                source_record_id=source_record_id,
                collected_at=collected_at,
                confidence=confidence,
                asserted_status=asserted_status.upper() if asserted_status else None,
                value=safe_payload,
                references=references,
            )
        )
    return tuple(result)
