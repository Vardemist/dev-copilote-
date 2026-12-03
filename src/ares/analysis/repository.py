from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Iterable

from ..storage import Storage
from .models import (
    SecurityObservation,
    observation_content_hash,
    observation_evidence_hash,
)


MAX_ANALYSIS_REPORT_BYTES = 10 * 1024 * 1024


class AnalysisRepository:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def upsert_observation(self, observation: SecurityObservation) -> bool:
        now = _now()
        with self.storage.connect() as connection:
            return self._upsert_observation(connection, observation, now)

    def import_observations(
        self, observations: Iterable[SecurityObservation]
    ) -> dict[str, int]:
        inserted = deduplicated = evidence = 0
        batch = tuple(observations)
        if not batch:
            return {
                "inserted": 0,
                "deduplicated": 0,
                "evidence_items_seen": 0,
            }
        program_ids = {observation.program_id for observation in batch}
        if len(program_ids) != 1:
            raise ValueError("An observation import must contain exactly one program")
        now = _now()
        with self.storage.connect() as connection:
            program_id = next(iter(program_ids))
            if connection.execute(
                "SELECT 1 FROM programs WHERE id=?", (program_id,)
            ).fetchone() is None:
                raise ValueError(f"Unknown program id: {program_id}")
            for observation in batch:
                if self._upsert_observation(connection, observation, now):
                    inserted += 1
                else:
                    deduplicated += 1
                evidence += len(observation.evidence)
        return {
            "inserted": inserted,
            "deduplicated": deduplicated,
            "evidence_items_seen": evidence,
        }

    def _upsert_observation(
        self,
        connection: sqlite3.Connection,
        observation: SecurityObservation,
        now: str,
    ) -> bool:
        content = _observation_content(observation)
        references = json.dumps(observation.references, ensure_ascii=False)
        existing = connection.execute(
            "SELECT * FROM analysis_observations WHERE observation_id=?",
            (observation.observation_id,),
        ).fetchone()
        if existing is None:
            content_hash = observation_content_hash(content)
            connection.execute(
                "INSERT INTO analysis_observations("
                "observation_id, program_id, fingerprint, category, title, "
                "description, target, product, product_version, reported_severity, "
                "asset_criticality, exposure, cve_ids_json, cwe_ids_json, "
                "attack_ids_json, source, collected_at, confidence, evidence_quality, "
                "verification_status, references_json, missing_fields_json, "
                "content_hash, created_at, updated_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                "?, ?, ?, ?, ?)",
                (
                    observation.observation_id,
                    observation.program_id,
                    observation.fingerprint,
                    observation.category,
                    observation.title,
                    observation.description,
                    observation.target,
                    observation.product,
                    observation.product_version,
                    observation.reported_severity,
                    observation.asset_criticality,
                    observation.exposure,
                    json.dumps(observation.cve_ids),
                    json.dumps(observation.cwe_ids),
                    json.dumps(observation.attack_ids),
                    observation.source,
                    observation.collected_at,
                    observation.confidence,
                    observation.evidence_quality,
                    observation.verification_status.value,
                    references,
                    json.dumps(observation.missing_fields),
                    content_hash,
                    now,
                    now,
                ),
            )
            inserted = True
        else:
            merged_references = tuple(
                dict.fromkeys(
                    (*json.loads(existing["references_json"]), *observation.references)
                )
            )
            updated_content = dict(existing)
            for column in (
                "description",
                "target",
                "product",
                "product_version",
                "reported_severity",
                "asset_criticality",
                "exposure",
                "confidence",
                "evidence_quality",
            ):
                if updated_content[column] is None:
                    updated_content[column] = content[column]
            updated_content["references_json"] = merged_references
            content_hash = observation_content_hash(updated_content)
            connection.execute(
                "UPDATE analysis_observations SET "
                "description=?, target=?, product=?, product_version=?, "
                "reported_severity=?, asset_criticality=?, exposure=?, confidence=?, "
                "evidence_quality=?, references_json=?, content_hash=?, updated_at=? "
                "WHERE observation_id=?",
                (
                    updated_content["description"],
                    updated_content["target"],
                    updated_content["product"],
                    updated_content["product_version"],
                    updated_content["reported_severity"],
                    updated_content["asset_criticality"],
                    updated_content["exposure"],
                    updated_content["confidence"],
                    updated_content["evidence_quality"],
                    json.dumps(merged_references, ensure_ascii=False),
                    content_hash,
                    now,
                    observation.observation_id,
                ),
            )
            inserted = False

        for item in observation.evidence:
            encoded = json.dumps(
                asdict(item),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            evidence_status = item.asserted_status or "UNVERIFIED"
            evidence_references = json.dumps(item.references, ensure_ascii=False)
            evidence_hash = observation_evidence_hash(
                {
                    "observation_id": observation.observation_id,
                    "source": item.source,
                    "source_record_id": item.source_record_id,
                    "collected_at": item.collected_at,
                    "confidence": item.confidence,
                    "verification_status": evidence_status,
                    "evidence_json": encoded,
                    "references_json": evidence_references,
                }
            )
            connection.execute(
                "INSERT OR IGNORE INTO analysis_observation_evidence("
                "observation_id, source, source_record_id, collected_at, confidence, "
                "verification_status, evidence_json, evidence_hash, references_json, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    observation.observation_id,
                    item.source,
                    item.source_record_id,
                    item.collected_at,
                    item.confidence,
                    evidence_status,
                    encoded,
                    evidence_hash,
                    evidence_references,
                    now,
                ),
            )
        return inserted

    def get_observation(self, observation_id: str) -> dict[str, Any]:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT * FROM analysis_observations WHERE observation_id=?",
                (observation_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Unknown observation id: {observation_id}")
            evidence_rows = connection.execute(
                "SELECT id, source, source_record_id, collected_at, confidence, "
                "verification_status, evidence_json, references_json "
                "FROM analysis_observation_evidence WHERE observation_id=? ORDER BY id",
                (observation_id,),
            ).fetchall()
        item = _observation_row(row)
        item["sources"] = list(dict.fromkeys(entry["source"] for entry in evidence_rows))
        item["evidence"] = [
            {
                **dict(entry),
                "evidence": json.loads(entry["evidence_json"]),
                "references": json.loads(entry["references_json"]),
            }
            for entry in evidence_rows
        ]
        return item

    def list_observations(
        self, program_id: int, *, limit: int = 500
    ) -> list[dict[str, Any]]:
        _validate_limit(limit)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT observation_id FROM analysis_observations "
                "WHERE program_id=? ORDER BY collected_at DESC, observation_id LIMIT ?",
                (program_id, limit),
            ).fetchall()
        return [self.get_observation(str(row["observation_id"])) for row in rows]

    def status(self) -> dict[str, Any]:
        with self.storage.connect() as connection:
            observations = int(
                connection.execute("SELECT COUNT(*) FROM analysis_observations").fetchone()[0]
            )
            evidence = int(
                connection.execute(
                    "SELECT COUNT(*) FROM analysis_observation_evidence"
                ).fetchone()[0]
            )
            runs = int(
                connection.execute("SELECT COUNT(*) FROM analysis_run_snapshots").fetchone()[0]
            )
            last_run = connection.execute(
                "SELECT r.id, r.program_id, r.started_at, r.completed_at, r.status, "
                "r.records, r.error, s.report_hash FROM intelligence_runs r "
                "LEFT JOIN analysis_run_snapshots s ON s.run_id=r.id "
                "WHERE r.operation='analysis:run' ORDER BY r.id DESC LIMIT 1"
            ).fetchone()
        return {
            "schema_version": 11,
            "observations": observations,
            "evidence_items": evidence,
            "completed_analysis_runs": runs,
            "last_run": dict(last_run) if last_run else None,
        }

    def start_run(self, program_id: int) -> int:
        now = _now()
        with self.storage.connect() as connection:
            if connection.execute(
                "SELECT 1 FROM programs WHERE id=?", (program_id,)
            ).fetchone() is None:
                raise ValueError(f"Unknown program id: {program_id}")
            cursor = connection.execute(
                "INSERT INTO intelligence_runs(program_id, operation, started_at, status) "
                "VALUES (?, 'analysis:run', ?, 'running')",
                (program_id, now),
            )
        return int(cursor.lastrowid)

    def complete_run(
        self,
        run_id: int,
        *,
        status: str,
        records: int,
        error: str | None = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT started_at FROM intelligence_runs WHERE id=?", (run_id,)
            ).fetchone()
            if row is None:
                raise ValueError(f"Unknown analysis run id: {run_id}")
            started = datetime.fromisoformat(row["started_at"].replace("Z", "+00:00"))
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            duration_ms = max(0, int((now - started).total_seconds() * 1_000))
            connection.execute(
                "UPDATE intelligence_runs SET completed_at=?, duration_ms=?, status=?, "
                "records=?, error=? WHERE id=?",
                (now.isoformat(), duration_ms, status, records, error, run_id),
            )

    def save_snapshot(self, run_id: int, program_id: int, report: dict[str, Any]) -> str:
        encoded = json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        if len(encoded.encode("utf-8")) > MAX_ANALYSIS_REPORT_BYTES:
            raise ValueError("Analysis report exceeds the 10 MiB storage limit")
        report_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO analysis_run_snapshots("
                "run_id, program_id, report_json, report_hash, created_at"
                ") VALUES (?, ?, ?, ?, ?)",
                (run_id, program_id, encoded, report_hash, _now()),
            )
        return report_hash

    def list_runs(self, program_id: int, *, limit: int = 100) -> list[dict[str, Any]]:
        _validate_limit(limit, maximum=500)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT r.id AS run_id, r.program_id, r.started_at, r.completed_at, "
                "r.duration_ms, r.status, r.records, r.error, s.report_hash, s.created_at "
                "FROM intelligence_runs r LEFT JOIN analysis_run_snapshots s ON s.run_id=r.id "
                "WHERE r.program_id=? AND r.operation='analysis:run' "
                "ORDER BY r.id DESC LIMIT ?",
                (program_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_snapshot(self, run_id: int) -> dict[str, Any]:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT report_json, report_hash FROM analysis_run_snapshots "
                "WHERE run_id=?",
                (run_id,),
            ).fetchone()
        if row is None:
            raise ValueError(f"Unknown analysis run id: {run_id}")
        report = json.loads(row["report_json"])
        if hashlib.sha256(row["report_json"].encode("utf-8")).hexdigest() != row["report_hash"]:
            raise sqlite3.DatabaseError(f"Analysis report snapshot {run_id} failed hash verification")
        report["report_hash"] = row["report_hash"]
        return report

    def verify(self) -> dict[str, Any]:
        errors: list[str] = []
        with self.storage.connect() as connection:
            integrity = connection.execute("PRAGMA quick_check").fetchall()
            observations = connection.execute(
                "SELECT * FROM analysis_observations"
            ).fetchall()
            evidence_rows = connection.execute(
                "SELECT id, observation_id, source, source_record_id, collected_at, "
                "confidence, verification_status, evidence_json, evidence_hash, "
                "references_json FROM analysis_observation_evidence"
            ).fetchall()
            snapshots = connection.execute(
                "SELECT run_id, report_json, report_hash FROM analysis_run_snapshots"
            ).fetchall()
            foreign_key_errors = connection.execute("PRAGMA foreign_key_check").fetchall()
        checked = len(observations) + len(evidence_rows) + len(snapshots)
        errors.extend(
            f"SQLite integrity check: {row[0]}"
            for row in integrity
            if row[0] != "ok"
        )
        for row in observations:
            if row["observation_id"] != f"obs_{row['fingerprint']}":
                errors.append(f"observation identity mismatch: {row['observation_id']}")
            try:
                digest = observation_content_hash(dict(row))
            except (TypeError, ValueError, json.JSONDecodeError):
                digest = None
            if digest != row["content_hash"]:
                errors.append(
                    f"observation content hash mismatch: {row['observation_id']}"
                )
        for row in evidence_rows:
            try:
                digest = observation_evidence_hash(dict(row))
            except (TypeError, ValueError, json.JSONDecodeError):
                digest = None
            if digest != row["evidence_hash"]:
                errors.append(f"evidence hash mismatch: {row['id']}")
        for row in snapshots:
            digest = hashlib.sha256(row["report_json"].encode("utf-8")).hexdigest()
            if digest != row["report_hash"]:
                errors.append(f"report snapshot hash mismatch: {row['run_id']}")
        errors.extend(
            f"foreign key violation: {tuple(row)}" for row in foreign_key_errors
        )
        return {"checked": checked, "invalid": len(errors), "errors": errors}


def _observation_content(observation: SecurityObservation) -> dict[str, object]:
    return {
        "observation_id": observation.observation_id,
        "program_id": observation.program_id,
        "fingerprint": observation.fingerprint,
        "category": observation.category,
        "title": observation.title,
        "description": observation.description,
        "target": observation.target,
        "product": observation.product,
        "product_version": observation.product_version,
        "reported_severity": observation.reported_severity,
        "asset_criticality": observation.asset_criticality,
        "exposure": observation.exposure,
        "cve_ids_json": observation.cve_ids,
        "cwe_ids_json": observation.cwe_ids,
        "attack_ids_json": observation.attack_ids,
        "source": observation.source,
        "collected_at": observation.collected_at,
        "confidence": observation.confidence,
        "evidence_quality": observation.evidence_quality,
        "verification_status": observation.verification_status.value,
        "references_json": observation.references,
        "missing_fields_json": observation.missing_fields,
    }


def _observation_row(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    for column in (
        "cve_ids_json",
        "cwe_ids_json",
        "attack_ids_json",
        "references_json",
        "missing_fields_json",
    ):
        result[column.removesuffix("_json")] = json.loads(result.pop(column))
    return result


def _validate_limit(limit: int, *, maximum: int = 1_000) -> None:
    if isinstance(limit, bool) or not 1 <= limit <= maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
