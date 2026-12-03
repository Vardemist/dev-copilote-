from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from datetime import date, datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

from .hashing import normalized_content_hash
from .models import KnowledgeDocument, ProcessingResult, QuarantinedDocument


MAX_DOCUMENT_TEXT = 500_000
MAX_METADATA_BYTES = 1_000_000
MAX_QUARANTINE_BYTES = 1_000_000
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,511}$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class KnowledgeValidationError(ValueError):
    """Raised when an external knowledge record fails local validation."""


class KnowledgeProcessor:
    def normalize(
        self,
        source_id: int,
        source_name: str,
        candidate: Mapping[str, object],
        *,
        collected_at: str | None = None,
        license: str | None = None,
    ) -> ProcessingResult:
        timestamp = collected_at or datetime.now(timezone.utc).isoformat()
        try:
            document = self._normalize(
                source_id,
                source_name,
                candidate,
                timestamp,
                license,
            )
        except KnowledgeValidationError as exc:
            return ProcessingResult(
                quarantine=self._quarantine(source_id, candidate, str(exc))
            )
        return ProcessingResult(document=document)

    def _normalize(
        self,
        source_id: int,
        source_name: str,
        candidate: Mapping[str, object],
        collected_at: str,
        source_license: str | None,
    ) -> KnowledgeDocument:
        external_id = _required_text(candidate.get("external_id"), "external_id", 512)
        if not _SAFE_IDENTIFIER.fullmatch(external_id):
            raise KnowledgeValidationError("external_id contains unsupported characters")
        document_type = _required_text(
            candidate.get("document_type"), "document_type", 100
        ).lower()
        if not _SAFE_IDENTIFIER.fullmatch(document_type):
            raise KnowledgeValidationError("document_type contains unsupported characters")
        title = _optional_text(candidate.get("title"), "title", 1_000)
        description = _optional_text(
            candidate.get("description"), "description", MAX_DOCUMENT_TEXT
        )
        content = _required_text(
            candidate.get("content"), "content", MAX_DOCUMENT_TEXT
        ).replace("\r\n", "\n").replace("\r", "\n")
        canonical_url = _canonical_https_url(candidate.get("canonical_url"))
        published_at = _optional_timestamp(candidate.get("published_at"), "published_at")
        modified_at = _optional_timestamp(candidate.get("modified_at"), "modified_at")
        normalized_collected = _optional_timestamp(collected_at, "collected_at")
        if normalized_collected is None:
            raise KnowledgeValidationError("collected_at is required")
        document_license = _optional_text(
            candidate.get("license", source_license), "license", 500
        )
        confidence_value = candidate.get("confidence")
        confidence: float | None = None
        if confidence_value is not None:
            if (
                isinstance(confidence_value, bool)
                or not isinstance(confidence_value, (int, float))
                or not math.isfinite(confidence_value)
                or not 0 <= confidence_value <= 1
            ):
                raise KnowledgeValidationError("confidence must be between 0 and 1")
            confidence = float(confidence_value)

        raw_metadata = candidate.get("metadata", {})
        if not isinstance(raw_metadata, Mapping):
            raise KnowledgeValidationError("metadata must be a JSON object")
        try:
            metadata_json = json.dumps(
                raw_metadata,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise KnowledgeValidationError(f"metadata is not valid JSON: {exc}") from exc
        if len(metadata_json.encode("utf-8")) > MAX_METADATA_BYTES:
            raise KnowledgeValidationError("metadata exceeds the size limit")
        metadata = json.loads(metadata_json)
        content_hash = normalized_content_hash(
            document_type=document_type,
            title=title,
            description=description,
            content=content,
            canonical_url=canonical_url,
            published_at=published_at,
            modified_at=modified_at,
            license=document_license,
            metadata=metadata,
        )
        raw_payload = candidate.get("raw_payload", dict(candidate))
        return KnowledgeDocument(
            source_id=source_id,
            source_name=source_name,
            external_id=external_id,
            document_type=document_type,
            title=title,
            description=description,
            content=content,
            canonical_url=canonical_url,
            published_at=published_at,
            modified_at=modified_at,
            collected_at=normalized_collected,
            license=document_license,
            confidence=confidence,
            verification_status="format_validated",
            metadata=metadata,
            content_hash=content_hash,
            raw_payload=raw_payload,
        )

    def _quarantine(
        self,
        source_id: int,
        candidate: Mapping[str, object],
        reason: str,
    ) -> QuarantinedDocument:
        raw = candidate.get("raw_payload", dict(candidate))
        try:
            serialized = json.dumps(
                raw,
                ensure_ascii=False,
                sort_keys=True,
                default=_json_fallback,
                allow_nan=False,
            )
        except (TypeError, ValueError):
            serialized = repr(raw)
        payload_bytes = serialized.encode("utf-8", errors="replace")
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        if len(payload_bytes) > MAX_QUARANTINE_BYTES:
            serialized = payload_bytes[:MAX_QUARANTINE_BYTES].decode(
                "utf-8", errors="replace"
            )
            reason = f"{reason}; quarantined payload was truncated to the storage limit"
        external_id = candidate.get("external_id")
        origin_uri = candidate.get("canonical_url")
        return QuarantinedDocument(
            source_id=source_id,
            external_id=external_id.strip()[:512]
            if isinstance(external_id, str)
            else None,
            origin_uri=origin_uri[:2_048] if isinstance(origin_uri, str) else None,
            payload_hash=payload_hash,
            raw_payload=serialized,
            reason=reason[:2_000],
        )


def _required_text(value: object, field: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise KnowledgeValidationError(f"{field} is required")
    result = value.strip()
    if len(result) > limit:
        raise KnowledgeValidationError(f"{field} exceeds the {limit}-character limit")
    if any(ord(character) < 32 and character not in "\t\n" for character in result):
        raise KnowledgeValidationError(f"{field} contains control characters")
    return result


def _optional_text(value: object, field: str, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise KnowledgeValidationError(f"{field} must be a string")
    result = value.strip()
    if not result:
        return None
    if len(result) > limit:
        raise KnowledgeValidationError(f"{field} exceeds the {limit}-character limit")
    if any(ord(character) < 32 and character not in "\t\n" for character in result):
        raise KnowledgeValidationError(f"{field} contains control characters")
    return result


def _optional_timestamp(value: object, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 80:
        raise KnowledgeValidationError(f"{field} must be an ISO 8601 timestamp")
    normalized = value.strip()
    if _ISO_DATE.fullmatch(normalized):
        try:
            date.fromisoformat(normalized)
        except ValueError as exc:
            raise KnowledgeValidationError(
                f"{field} is not a valid ISO 8601 date"
            ) from exc
        return normalized
    try:
        parsed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
    except ValueError as exc:
        raise KnowledgeValidationError(f"{field} is not a valid ISO 8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise KnowledgeValidationError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def _canonical_https_url(value: object) -> str:
    if not isinstance(value, str) or len(value) > 2_048:
        raise KnowledgeValidationError("canonical_url must be an HTTPS URL")
    try:
        parsed = urlsplit(value.strip())
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise KnowledgeValidationError("canonical_url is malformed") from exc
    if (
        parsed.scheme.lower() != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.fragment
    ):
        raise KnowledgeValidationError(
            "canonical_url must use HTTPS without credentials, custom ports, or fragments"
        )
    normalized_host = host.lower().rstrip(".")
    if normalized_host == "localhost" or normalized_host.endswith(
        (".localhost", ".local", ".internal")
    ):
        raise KnowledgeValidationError("canonical_url cannot refer to a local host")
    try:
        address = ipaddress.ip_address(normalized_host)
    except ValueError:
        if "." not in normalized_host:
            raise KnowledgeValidationError("canonical_url host is not a public hostname")
        netloc = normalized_host
    else:
        if not address.is_global:
            raise KnowledgeValidationError("canonical_url cannot refer to a non-public IP")
        netloc = f"[{normalized_host}]" if address.version == 6 else normalized_host
    path = parsed.path or "/"
    return urlunsplit(("https", netloc, path, parsed.query, ""))


def _json_fallback(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    raise TypeError(f"Unsupported JSON value: {type(value).__name__}")
