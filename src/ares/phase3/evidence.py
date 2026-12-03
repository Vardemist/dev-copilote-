from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

from ..storage import Storage


MAX_EVIDENCE_BYTES = 100_000
SENSITIVE_KEY = re.compile(
    r"(authorization|cookie|password|secret|token|personal|email|phone|"
    r"credential|set-cookie)",
    re.IGNORECASE,
)


class EvidenceManager:
    """Persist small, deduplicated observations without bodies or secret fields."""

    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def record(
        self,
        finding_id: int,
        kind: str,
        value: object,
        *,
        program_id: int,
        asset_id: int | None,
        source: str,
        observed_at: str | None = None,
    ) -> tuple[int, bool]:
        if not kind.strip() or len(kind) > 100 or not source.strip() or len(source) > 500:
            raise ValueError("Evidence kind and source are required and size-limited")
        safe_value = sanitize_evidence(value)
        encoded = json.dumps(safe_value, ensure_ascii=False, sort_keys=True)
        if len(encoded.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            raise ValueError("Evidence exceeds the local storage limit")
        fingerprint = hashlib.sha256(
            f"{kind}\0{source}\0{encoded}".encode("utf-8")
        ).hexdigest()
        timestamp = observed_at or datetime.now(timezone.utc).isoformat()
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO evidence("
                "finding_id, kind, value, created_at, program_id, asset_id, source, "
                "observed_at, fingerprint"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding_id,
                    kind,
                    encoded,
                    timestamp,
                    program_id,
                    asset_id,
                    source,
                    timestamp,
                    fingerprint,
                ),
            )
            if cursor.rowcount:
                return int(cursor.lastrowid), True
            existing = connection.execute(
                "SELECT id FROM evidence WHERE finding_id=? AND fingerprint=?",
                (finding_id, fingerprint),
            ).fetchone()
            if existing is None:
                raise sqlite3.IntegrityError("Evidence insert was ignored unexpectedly")
            return int(existing["id"]), False

    def list_for_finding(self, finding_id: int) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence WHERE finding_id=? ORDER BY id",
                (finding_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["value"] = json.loads(item["value"])
            result.append(item)
        return result


def sanitize_evidence(value: object, *, depth: int = 0) -> Any:
    if depth > 8:
        raise ValueError("Evidence nesting exceeds the supported depth")
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:20_000]
    if isinstance(value, dict):
        return {
            str(key)[:100]: sanitize_evidence(item, depth=depth + 1)
            for key, item in value.items()
            if not SENSITIVE_KEY.search(str(key))
        }
    if isinstance(value, (list, tuple)):
        if len(value) > 1_000:
            raise ValueError("Evidence contains too many items")
        return [sanitize_evidence(item, depth=depth + 1) for item in value]
    raise ValueError(f"Unsupported evidence value type: {type(value).__name__}")
