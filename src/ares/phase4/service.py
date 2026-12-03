from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from ..storage import Storage
from .correlation import Correlation, correlate_signal, extract_technology_signals
from .cwe import associate_category
from .models import AnalysisStatus, AffectedProduct, CVERecord
from .remediation import remediation_for_cve
from .risk import assess_intelligence_risk
from .sources import PublicIntelligenceSources, cve_id


_CWE_ID = re.compile(r"^CWE-[0-9]+$")
_ALLOWED_REVIEW_STATUSES = frozenset(AnalysisStatus)
_MAX_REVIEW_NOTE = 2_000
_MAX_STORED_JSON = 5 * 1024 * 1024


@dataclass(frozen=True)
class IntelligenceAnalysis:
    run_id: int
    program_id: int
    matches: tuple[dict[str, Any], ...]
    relations: tuple[dict[str, Any], ...]
    skipped_findings: int = 0


class IntelligenceService:
    """Fetch public advisory metadata and correlate it with stored observations."""

    def __init__(
        self,
        storage: Storage,
        sources: PublicIntelligenceSources | None = None,
    ) -> None:
        self.storage = storage
        self.sources = sources or PublicIntelligenceSources()

    def lookup_cve(self, identifier: str) -> CVERecord:
        identifier = cve_id(identifier)
        run_id = self._start_run(None, f"cve:{identifier}")
        try:
            self._require_direct_network()
            record = self.sources.lookup(identifier)
            if record is None:
                raise ValueError(f"No NVD record found for {identifier}")
            self._store_cve(record)
            self._complete_run(run_id, "success", 1)
            self.storage.audit(
                tool="intel:cve",
                result=f"record_fetched:{identifier}:{record.status}",
            )
            return record
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self._complete_run(run_id, "failed", error=str(exc)[:2_000])
            self.storage.audit(
                tool="intel:cve",
                authorization_verified=0,
                result=f"record_fetch_failed:{identifier}",
                error=str(exc)[:2_000],
            )
            raise

    def search_cves(self, keyword: str, *, limit: int = 20) -> tuple[CVERecord, ...]:
        run_id = self._start_run(None, f"search:{keyword[:200]}")
        try:
            self._require_direct_network()
            records = self.sources.search(keyword, limit=limit)
            for record in records:
                self._store_cve(record)
            self._complete_run(run_id, "success", len(records))
            self.storage.audit(
                tool="intel:search",
                result=f"search_completed:results={len(records)}",
            )
            return records
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self._complete_run(run_id, "failed", error=str(exc)[:2_000])
            self.storage.audit(
                tool="intel:search",
                authorization_verified=0,
                result="search_failed",
                error=str(exc)[:2_000],
            )
            raise

    def cached_cves(self) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT cve_id, status, description, published_at, modified_at, "
                "products_json, cvss_json, references_json, kev_json, "
                "weakness_ids_json, source_metadata_json, fetched_at "
                "FROM cve_intelligence ORDER BY cve_id"
            ).fetchall()
        return [
            {
                **dict(row),
                "products": json.loads(row["products_json"]),
                "cvss": json.loads(row["cvss_json"]),
                "references": json.loads(row["references_json"]),
                "known_exploited": json.loads(row["kev_json"]),
                "weakness_ids": json.loads(row["weakness_ids_json"]),
                "source_metadata": json.loads(row["source_metadata_json"]),
                "stale": (
                    datetime.now(timezone.utc)
                    - _parse_timestamp(row["fetched_at"])
                ).days
                >= 30,
            }
            for row in rows
        ]

    def cached_records(self) -> tuple[CVERecord, ...]:
        """Return normalized cached advisories without making network requests."""
        return self._cached_records()

    def analyze_program(
        self,
        program_id: int,
        *,
        asset_importance: float = 1.0,
        program_factor: float = 1.0,
    ) -> IntelligenceAnalysis:
        run_id = self._start_run(program_id, "analyze")
        try:
            observations = self._observations(program_id)
            findings = self._findings(program_id)
            if not observations and not findings:
                raise ValueError("No stored observations or findings exist for this program")
            records = self._cached_records()
            match_ids: set[int] = set()
            for observation in observations:
                self._assert_authorized_observation(program_id, observation)
                signals = extract_technology_signals(observation["data"].get("headers"))
                for signal in signals:
                    for record in records:
                        for correlation in correlate_signal(signal, record):
                            match_ids.add(
                                self._save_cve_correlation(
                                    program_id,
                                    observation,
                                    correlation,
                                    asset_importance=asset_importance,
                                    program_factor=program_factor,
                                )
                            )

            skipped_findings = 0
            for finding in findings:
                if not self._assert_authorized_finding(program_id, finding):
                    skipped_findings += 1
                    continue
                association = associate_category(finding["category"])
                if association is None:
                    continue
                match_ids.add(
                    self._save_cwe_association(program_id, finding, association)
                )

            relations = self._create_relations(run_id, match_ids)
            self._complete_run(run_id, "success", len(match_ids))
            results = tuple(self.matches_for_program(program_id))
            self.storage.audit(
                program=str(program_id),
                tool="intel:analyze",
                authorization_verified=1,
                result=(
                    f"analysis_completed:matches={len(match_ids)}:"
                    f"skipped_findings={skipped_findings}"
                ),
            )
            return IntelligenceAnalysis(
                run_id,
                program_id,
                results,
                tuple(relations),
                skipped_findings,
            )
        except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError, TypeError) as exc:
            self._complete_run(run_id, "failed", error=str(exc)[:2_000])
            self.storage.audit(
                program=str(program_id),
                tool="intel:analyze",
                authorization_verified=0,
                result="analysis_failed",
                error=str(exc)[:2_000],
            )
            raise

    def matches_for_program(self, program_id: int) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT m.*, c.status AS cve_status, c.description AS cve_description, "
                "c.cvss_json, c.references_json, c.kev_json, c.products_json, "
                "c.fetched_at AS cve_fetched_at "
                "FROM intelligence_matches m LEFT JOIN cve_intelligence c "
                "ON c.cve_id=m.cve_id WHERE m.program_id=? ORDER BY m.id",
                (program_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            for key, source in (
                ("rationale", "rationale_json"),
                ("evidence", "evidence_json"),
                ("risk", "risk_json"),
                ("cvss", "cvss_json"),
                ("references", "references_json"),
                ("known_exploited", "kev_json"),
                ("products", "products_json"),
            ):
                value = item.pop(source, None)
                item[key] = json.loads(value) if value else None
            item["status"] = item["decision_status"] or item["system_status"]
            result.append(item)
        return result

    def review_match(
        self, match_id: int, status: str, note: str
    ) -> dict[str, Any]:
        try:
            normalized = AnalysisStatus(status.upper())
        except ValueError as exc:
            raise ValueError(
                "Review status must be UNVERIFIED, POTENTIAL, NEEDS_REVIEW, "
                "VALIDATED, or FALSE_POSITIVE"
            ) from exc
        if not note.strip() or len(note) > _MAX_REVIEW_NOTE:
            raise ValueError("A review note is required and limited to 2,000 characters")
        now = datetime.now(timezone.utc).isoformat()
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT id, program_id, cve_id, cwe_id FROM intelligence_matches WHERE id=?",
                (match_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Unknown intelligence match id: {match_id}")
            connection.execute(
                "UPDATE intelligence_matches SET decision_status=?, reviewer_note=?, "
                "reviewed_at=?, updated_at=? WHERE id=?",
                (normalized.value, note.strip(), now, now, match_id),
            )
            connection.execute(
                "INSERT INTO intelligence_reviews(match_id, status, note, reviewed_at) "
                "VALUES (?, ?, ?, ?)",
                (match_id, normalized.value, note.strip(), now),
            )
        self.storage.audit(
            program=str(row["program_id"]),
            tool="intel:review",
            authorization_verified=1,
            result=f"match:{match_id}:decision:{normalized.value}",
        )
        return next(
            item
            for item in self.matches_for_program(int(row["program_id"]))
            if item["id"] == match_id
        )

    def review_history(self, match_id: int) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT status, note, reviewed_at FROM intelligence_reviews "
                "WHERE match_id=? ORDER BY id",
                (match_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def runs(self, program_id: int | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("History limit must be between 1 and 500")
        query = "SELECT * FROM intelligence_runs"
        params: list[object] = []
        if program_id is not None:
            query += " WHERE program_id=?"
            params.append(program_id)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.storage.connect() as connection:
            return [dict(row) for row in connection.execute(query, params)]

    def _cached_records(self) -> tuple[CVERecord, ...]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM cve_intelligence ORDER BY cve_id"
            ).fetchall()
        return tuple(_record_from_row(row) for row in rows)

    def _observations(self, program_id: int) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT id FROM programs WHERE id=?", (program_id,)
            ).fetchone()
            if program is None:
                raise ValueError(f"Unknown program id: {program_id}")
            rows = connection.execute(
                "SELECT o.*, a.asset, a.id AS related_asset_id FROM recon_observations o "
                "JOIN assets a ON a.id=o.asset_id WHERE o.program_id=? "
                "ORDER BY o.observed_at, o.id",
                (program_id,),
            ).fetchall()
        return [
            {**dict(row), "data": json.loads(row["data_json"])}
            for row in rows
        ]

    def _findings(self, program_id: int) -> list[dict[str, Any]]:
        with self.storage.connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    "SELECT f.*, a.asset, a.id AS related_asset_id FROM findings f "
                    "LEFT JOIN assets a ON a.id=f.asset_id WHERE f.program_id=? "
                    "ORDER BY f.id",
                    (program_id,),
                )
            ]

    def _assert_authorized_observation(
        self, program_id: int, observation: dict[str, Any]
    ) -> None:
        from ..phase3.scope import ScopeManager

        if observation["observation_type"] not in {"http", "tls"}:
            raise ValueError(
                f"Unsupported stored observation type: {observation['observation_type']}"
            )
        decision = ScopeManager(self.storage).check(
            program_id,
            observation["asset"],
            action=(
                "analyze_http_observation"
                if observation["observation_type"] == "http"
                else "analyze_tls_observation"
            ),
        )
        if not decision.allowed:
            raise ValueError(
                f"Cannot correlate unauthorized or unreviewed asset: {decision.reason}"
            )

    def _assert_authorized_finding(
        self, program_id: int, finding: dict[str, Any]
    ) -> bool:
        from ..phase3.scope import ScopeManager

        if not finding.get("asset"):
            self.storage.audit(
                program=str(program_id),
                tool="intel:analyze",
                authorization_verified=0,
                result=f"finding_skipped_without_asset:{finding['id']}",
            )
            return False
        decision = ScopeManager(self.storage).check(
            program_id,
            finding["asset"],
            action="analyze_http_observation",
        )
        if not decision.allowed:
            self.storage.audit(
                program=str(program_id),
                asset=str(finding["asset"]),
                tool="intel:analyze",
                authorization_verified=0,
                result=f"finding_skipped_out_of_scope:{finding['id']}:{decision.reason}",
            )
            return False
        return True

    def _save_cve_correlation(
        self,
        program_id: int,
        observation: dict[str, Any],
        correlation: Correlation,
        *,
        asset_importance: float,
        program_factor: float,
    ) -> int:
        record = correlation.cve
        asset_id = int(observation["related_asset_id"])
        related_findings = [
            finding
            for finding in self._findings(program_id)
            if finding["related_asset_id"] == asset_id
        ]
        finding_id = int(related_findings[0]["id"]) if related_findings else None
        confidence = (
            0.9 * correlation.version_match.confidence
            if correlation.version_match.affected is True
            else 0.6
            if correlation.version_match.affected is None
            else 0.95
        )
        risk = assess_intelligence_risk(
            cvss_score=record.cvss_score,
            cvss_version=record.cvss_version,
            severity=record.cvss_severity,
            confidence=confidence,
            exposure="public",
            asset_importance=asset_importance,
            known_exploited=record.known_exploited,
            program_factor=program_factor,
        )
        remediation = remediation_for_cve(record, correlation.product)
        weakness_ids = _weakness_ids(record.raw)
        rationale = list(correlation.rationale)
        rationale.append(
            "CVE-linked weaknesses: " + (", ".join(weakness_ids) or "not specified")
        )
        evidence = {
            "technology": asdict(correlation.signal),
            "affected_product": asdict(correlation.product),
            "version_comparison": asdict(correlation.version_match),
            "advisory_status": record.status,
            "fetched_at": record.fetched_at,
            "known_exploited": record.known_exploited,
            "remediation": asdict(remediation),
        }
        key = _match_key(
            program_id,
            asset_id,
            record.cve_id,
            correlation.signal.product,
            correlation.signal.version or "",
        )
        return self._upsert_match(
            key=key,
            program_id=program_id,
            asset_id=asset_id,
            finding_id=finding_id,
            cve_id=record.cve_id,
            cwe_id=None,
            match_type=correlation.match_kind,
            system_status=correlation.status.value,
            confidence=confidence,
            rationale=rationale,
            evidence=evidence,
            risk=asdict(risk),
        )

    def _save_cwe_association(
        self, program_id: int, finding: dict[str, Any], association: Any
    ) -> int:
        weakness = association.weakness
        rationale = [
            association.justification,
            "This is a category-level association, not confirmation that the CWE is present.",
        ]
        evidence = {
            "finding_id": finding["id"],
            "finding_category": finding["category"],
            "finding_title": finding["title"],
            "cwe": asdict(weakness),
        }
        key = _match_key(program_id, finding.get("related_asset_id"), f"cwe:{weakness.identifier}", finding["id"])
        return self._upsert_match(
            key=key,
            program_id=program_id,
            asset_id=finding.get("related_asset_id"),
            finding_id=int(finding["id"]),
            cve_id=None,
            cwe_id=weakness.identifier,
            match_type="cwe_category_association",
            system_status=AnalysisStatus.NEEDS_REVIEW.value,
            confidence=association.confidence,
            rationale=rationale,
            evidence=evidence,
            risk={},
        )

    def _upsert_match(
        self,
        *,
        key: str,
        program_id: int,
        asset_id: int | None,
        finding_id: int | None,
        cve_id: str | None,
        cwe_id: str | None,
        match_type: str,
        system_status: str,
        confidence: float,
        rationale: list[str],
        evidence: dict[str, Any],
        risk: dict[str, Any],
    ) -> int:
        encoded = (
            json.dumps(rationale, ensure_ascii=False),
            json.dumps(evidence, ensure_ascii=False, sort_keys=True),
            json.dumps(risk, ensure_ascii=False, sort_keys=True),
        )
        if any(len(value.encode("utf-8")) > _MAX_STORED_JSON for value in encoded):
            raise ValueError("Intelligence match exceeds the local storage size limit")
        now = datetime.now(timezone.utc).isoformat()
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO intelligence_matches("
                "match_key, program_id, asset_id, finding_id, cve_id, cwe_id, "
                "match_type, system_status, confidence, rationale_json, evidence_json, "
                "risk_json, created_at, updated_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(match_key) DO UPDATE SET "
                "system_status=excluded.system_status, confidence=excluded.confidence, "
                "rationale_json=excluded.rationale_json, evidence_json=excluded.evidence_json, "
                "risk_json=excluded.risk_json, updated_at=excluded.updated_at",
                (
                    key,
                    program_id,
                    asset_id,
                    finding_id,
                    cve_id,
                    cwe_id,
                    match_type,
                    system_status,
                    confidence,
                    *encoded,
                    now,
                    now,
                ),
            )
            row = connection.execute(
                "SELECT id FROM intelligence_matches WHERE match_key=?", (key,)
            ).fetchone()
        return int(row["id"])

    def _create_relations(
        self, run_id: int, match_ids: set[int]
    ) -> list[dict[str, Any]]:
        if not match_ids:
            return []
        ids = sorted(match_ids)
        placeholders = ",".join("?" for _ in ids)
        with self.storage.connect() as connection:
            rows = connection.execute(
                f"SELECT m.id, m.asset_id, m.cve_id, m.cwe_id, "
                f"c.weakness_ids_json FROM intelligence_matches m "
                f"LEFT JOIN cve_intelligence c ON c.cve_id=m.cve_id "
                f"WHERE m.id IN ({placeholders}) ORDER BY m.id",
                ids,
            ).fetchall()
            relations = []
            for index, left in enumerate(rows):
                for right in rows[index + 1 :]:
                    if left["asset_id"] is None or left["asset_id"] != right["asset_id"]:
                        continue
                    cve_match = left if left["cve_id"] else right if right["cve_id"] else None
                    cwe_match = left if left["cwe_id"] else right if right["cwe_id"] else None
                    weakness_ids = (
                        json.loads(cve_match["weakness_ids_json"] or "[]")
                        if cve_match is not None
                        else []
                    )
                    if (
                        cve_match is not None
                        and cwe_match is not None
                        and cwe_match["cwe_id"] in weakness_ids
                    ):
                        kind = "cve_cwe_reference"
                        reason = (
                            "The NVD CVE record explicitly references this CWE, and "
                            "both intelligence observations share the same asset."
                        )
                    else:
                        kind = "same_asset"
                        reason = "Observations refer to the same stored asset; this alone does not establish causality."
                    connection.execute(
                        "INSERT OR IGNORE INTO intelligence_relations("
                        "run_id, source_match_id, target_match_id, relation_type, rationale"
                        ") VALUES (?, ?, ?, ?, ?)",
                        (run_id, left["id"], right["id"], kind, reason),
                    )
                    relations.append(
                        {
                            "source_match_id": left["id"],
                            "target_match_id": right["id"],
                            "type": kind,
                            "rationale": reason,
                        }
                    )
        return relations

    def _store_cve(self, record: CVERecord) -> None:
        products = [asdict(item) for item in record.products]
        cvss = {
            "version": record.cvss_version,
            "score": record.cvss_score,
            "severity": record.cvss_severity,
        }
        kev = {
            "known_exploited": record.known_exploited,
            "date_added": record.kev_date_added,
            "ransomware_use": record.kev_ransomware_use,
            "due_date": record.kev_due_date,
        }
        weaknesses = _weakness_ids(record.raw)
        source_metadata = json.dumps(
            record.source_metadata, ensure_ascii=False, sort_keys=True
        )
        fields = (
            record.cve_id,
            record.status,
            record.description,
            record.published_at,
            record.modified_at,
            json.dumps(products, ensure_ascii=False, sort_keys=True),
            json.dumps(cvss, ensure_ascii=False, sort_keys=True),
            json.dumps(record.references, ensure_ascii=False),
            json.dumps(kev, ensure_ascii=False, sort_keys=True),
            json.dumps(weaknesses),
            source_metadata,
            record.fetched_at,
        )
        source_hash = hashlib.sha256(
            json.dumps(fields, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO cve_intelligence("
                "cve_id, status, description, published_at, modified_at, products_json, "
                "cvss_json, references_json, kev_json, weakness_ids_json, "
                "source_metadata_json, fetched_at, source_hash"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(cve_id) DO UPDATE SET status=excluded.status, "
                "description=excluded.description, published_at=excluded.published_at, "
                "modified_at=excluded.modified_at, products_json=excluded.products_json, "
                "cvss_json=excluded.cvss_json, references_json=excluded.references_json, "
                "kev_json=excluded.kev_json, weakness_ids_json=excluded.weakness_ids_json, "
                "source_metadata_json=excluded.source_metadata_json, "
                "fetched_at=excluded.fetched_at, source_hash=excluded.source_hash",
                (*fields, source_hash),
            )

    def _require_direct_network(self) -> None:
        mode = self.storage.get_setting("network_mode", "direct")
        if mode != "direct":
            raise RuntimeError(
                f"Public intelligence downloads are disabled in network mode {mode!r}"
            )

    def _start_run(self, program_id: int | None, operation: str) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO intelligence_runs(program_id, operation, started_at, status) "
                "VALUES (?, ?, ?, 'running')",
                (program_id, operation[:250], now),
            )
        return int(cursor.lastrowid)

    def _complete_run(
        self,
        run_id: int,
        status: str,
        records: int = 0,
        *,
        error: str | None = None,
    ) -> None:
        completed_at = datetime.now(timezone.utc)
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT started_at FROM intelligence_runs WHERE id=?", (run_id,)
            ).fetchone()
            started_at = _parse_timestamp(row["started_at"])
            duration_ms = max(
                0, int((completed_at - started_at).total_seconds() * 1_000)
            )
            connection.execute(
                "UPDATE intelligence_runs SET completed_at=?, duration_ms=?, "
                "status=?, records=?, error=? "
                "WHERE id=?",
                (
                    completed_at.isoformat(),
                    duration_ms,
                    status,
                    records,
                    error,
                    run_id,
                ),
            )


def _record_from_row(row: sqlite3.Row) -> CVERecord:
    products = tuple(
        AffectedProduct(**item) for item in json.loads(row["products_json"])
    )
    cvss = json.loads(row["cvss_json"])
    kev = json.loads(row["kev_json"])
    return CVERecord(
        cve_id=row["cve_id"],
        status=row["status"],
        description=row["description"],
        published_at=row["published_at"],
        modified_at=row["modified_at"],
        products=products,
        cvss_version=cvss.get("version"),
        cvss_score=cvss.get("score"),
        cvss_severity=cvss.get("severity"),
        references=tuple(json.loads(row["references_json"])),
        known_exploited=bool(kev.get("known_exploited")),
        kev_date_added=kev.get("date_added"),
        kev_ransomware_use=kev.get("ransomware_use"),
        kev_due_date=kev.get("due_date"),
        fetched_at=row["fetched_at"],
        raw={"weaknesses": [{"description": [{"value": value}]} for value in json.loads(row["weakness_ids_json"])]},
        source_metadata=json.loads(row["source_metadata_json"]),
    )


def _weakness_ids(raw: dict[str, Any]) -> tuple[str, ...]:
    result: set[str] = set()
    weaknesses = raw.get("weaknesses", [])
    if isinstance(weaknesses, list):
        for entry in weaknesses:
            if not isinstance(entry, dict):
                continue
            for description in entry.get("description", []):
                if not isinstance(description, dict):
                    continue
                value = description.get("value")
                if isinstance(value, str) and _CWE_ID.fullmatch(value):
                    result.add(value.upper())
    return tuple(sorted(result))


def _match_key(*parts: object) -> str:
    normalized = "\0".join(str(part or "") for part in parts)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _parse_timestamp(value: str) -> datetime:
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    return timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp
