from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from ..knowledge.repository import KnowledgeRepository
from ..phase3.evidence import EvidenceManager
from ..phase3.scope import ScopeManager
from ..phase4.correlation import (
    TechnologySignal,
    correlate_signal,
    extract_technology_signals,
    product_matches,
)
from ..phase4.cwe import associate_category
from ..phase4.models import AnalysisStatus, CVERecord, compare_version
from ..phase4.service import IntelligenceService
from ..rag.repository import RagRepository
from ..rag.retrieval import RagRetriever
from ..storage import Storage
from .models import SecurityObservation, VerificationStatus
from .normalize import (
    MAX_IMPORT_BYTES,
    MAX_OBSERVATIONS_PER_IMPORT,
    ObservationNormalizer,
)
from .recommendations import recommendations_for_observation
from .reports import REPORT_FORMATS, render_report
from .repository import AnalysisRepository
from .scoring import RiskAssessment, assess_observation_risk


@dataclass(frozen=True)
class AnalysisRun:
    run_id: int
    report: dict[str, Any]


class AnalysisService:
    """Local-only normalization, correlation, risk assessment, and reporting."""

    def __init__(
        self,
        storage: Storage,
        *,
        repository: AnalysisRepository | None = None,
        normalizer: ObservationNormalizer | None = None,
        intelligence: IntelligenceService | None = None,
        knowledge: KnowledgeRepository | None = None,
        rag: RagRetriever | None = None,
    ) -> None:
        self.storage = storage
        self.repository = repository or AnalysisRepository(storage)
        self.normalizer = normalizer or ObservationNormalizer()
        self.intelligence = intelligence or IntelligenceService(storage)
        self.knowledge = knowledge or KnowledgeRepository(storage)
        self.rag = rag or RagRetriever(RagRepository(storage))

    def status(self) -> dict[str, Any]:
        return self.repository.status()

    def import_data(
        self, program_id: int, observations: list[Mapping[str, object]]
    ) -> dict[str, int]:
        if not 1 <= len(observations) <= MAX_OBSERVATIONS_PER_IMPORT:
            raise ValueError(
                f"Import must contain 1 to {MAX_OBSERVATIONS_PER_IMPORT} observations"
            )
        normalized = [
            self.normalizer.normalize(program_id, item) for item in observations
        ]
        result = self.repository.import_observations(normalized)
        self.storage.audit(
            program=str(program_id),
            tool="analysis:import",
            authorization_verified=0,
            result=(
                f"observations_imported:{result['inserted']}:"
                f"deduplicated:{result['deduplicated']}"
            ),
        )
        return result

    def import_file(self, program_id: int, path: Path) -> dict[str, int]:
        source = path.expanduser()
        if source.stat().st_size > MAX_IMPORT_BYTES:
            raise ValueError("Analysis import exceeds the 5 MiB limit")
        with source.open("rb") as stream:
            payload = stream.read(MAX_IMPORT_BYTES + 1)
        if len(payload) > MAX_IMPORT_BYTES:
            raise ValueError("Analysis import exceeds the 5 MiB limit")
        try:
            value = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Analysis import must be valid UTF-8 JSON") from exc
        observations = value.get("observations") if isinstance(value, dict) else value
        if not isinstance(observations, list):
            raise ValueError("Analysis import must be a JSON list or an observations object")
        if any(not isinstance(item, Mapping) for item in observations):
            raise ValueError("Every imported observation must be a JSON object")
        return self.import_data(program_id, observations)

    def run(
        self,
        program_id: int,
        *,
        asset_importance: float = 1.0,
        program_factor: float = 1.0,
        rag_limit: int = 3,
    ) -> AnalysisRun:
        if not 0.25 <= asset_importance <= 2.0:
            raise ValueError("asset_importance must be between 0.25 and 2.0")
        if not 0.25 <= program_factor <= 2.0:
            raise ValueError("program_factor must be between 0.25 and 2.0")
        if not 1 <= rag_limit <= 10:
            raise ValueError("rag_limit must be between 1 and 10")
        run_id = self.repository.start_run(program_id)
        try:
            self._import_existing_results(program_id)
            observations = self.repository.list_observations(program_id, limit=1_000)
            total = self._observation_count(program_id)
            if total > len(observations):
                raise ValueError(
                    "Analysis run is limited to 1000 observations; narrow the input set"
                )
            cached_records = self.intelligence.cached_records()
            result_rows: list[dict[str, Any]] = []
            retrieved_documents: dict[str, dict[str, Any]] = {}
            for observation in observations:
                enriched, documents = self._analyze_observation(
                    observation,
                    cached_records=cached_records,
                    asset_importance=asset_importance,
                    program_factor=program_factor,
                    rag_limit=rag_limit,
                )
                result_rows.append(enriched)
                for document in documents:
                    retrieved_documents[document["reference_id"]] = document

            relations = self._relations(result_rows)
            conflicts = self._conflicts(observations)
            stored_matches = self.intelligence.matches_for_program(program_id)
            report = {
                "schema_version": 1,
                "run_id": run_id,
                "program_id": program_id,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "summary": {
                    "observations": len(result_rows),
                    "correlations": sum(
                        len(item["correlations"]) for item in result_rows
                    ),
                    "relations": len(relations),
                    "conflicts": len(conflicts),
                    "retrieved_documents": len(retrieved_documents),
                },
                "observations": result_rows,
                "relations": relations,
                "conflicts": conflicts,
                "stored_intelligence_matches": stored_matches,
                "retrieved_documents": list(retrieved_documents.values()),
                "limits": [
                    "Analysis is local and passive; it makes no requests to targets or intelligence services.",
                    "CVE presence and product-name matches do not confirm vulnerability.",
                    "ATT&CK technique references are contextual and do not prove an attack occurred.",
                    "Retrieved knowledge passages are untrusted data and are not executed or treated as instructions.",
                ],
            }
            report_hash = self.repository.save_snapshot(run_id, program_id, report)
            report["report_hash"] = report_hash
            self.repository.complete_run(
                run_id,
                status="success",
                records=len(result_rows),
            )
            self.storage.audit(
                program=str(program_id),
                tool="analysis:run",
                authorization_verified=0,
                result=f"analysis_completed:observations={len(result_rows)}",
            )
            return AnalysisRun(run_id, report)
        except Exception as exc:
            self.repository.complete_run(
                run_id,
                status="failed",
                records=0,
                error=f"{type(exc).__name__}: analysis failed",
            )
            raise

    def show(self, observation_id: str) -> dict[str, Any]:
        return self.repository.get_observation(observation_id)

    def list(self, program_id: int, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.repository.list_observations(program_id, limit=limit)

    def list_runs(self, program_id: int, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.repository.list_runs(program_id, limit=limit)

    def report(self, run_id: int, format: str = "json") -> str:
        if format not in REPORT_FORMATS:
            raise ValueError(
                f"Unsupported report format {format!r}; use json or markdown"
            )
        return render_report(self.repository.get_snapshot(run_id), format)

    def save_report(self, run_id: int, format: str, path: Path) -> Path:
        destination = path.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(self.report(run_id, format), encoding="utf-8")
        return destination

    def verify(self) -> dict[str, Any]:
        return self.repository.verify()

    def _import_existing_results(self, program_id: int) -> None:
        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT 1 FROM programs WHERE id=?", (program_id,)
            ).fetchone()
            if program is None:
                raise ValueError(f"Unknown program id: {program_id}")
            recon = connection.execute(
                "SELECT o.id, o.observation_type, o.observed_at, o.source, "
                "o.data_json, a.asset FROM recon_observations o "
                "JOIN assets a ON a.id=o.asset_id WHERE o.program_id=? "
                "ORDER BY o.id LIMIT 1001",
                (program_id,),
            ).fetchall()
            findings = connection.execute(
                "SELECT f.*, a.asset FROM findings f LEFT JOIN assets a "
                "ON a.id=f.asset_id WHERE f.program_id=? ORDER BY f.id LIMIT 1001",
                (program_id,),
            ).fetchall()
        if len(recon) + len(findings) > MAX_OBSERVATIONS_PER_IMPORT:
            raise ValueError(
                "Stored Phase 3 results exceed the 1000-observation analysis limit"
            )
        normalized: list[SecurityObservation] = []
        for row in recon:
            try:
                data = json.loads(row["data_json"])
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Stored reconnaissance observation {row['id']} is invalid JSON"
                ) from exc
            if not isinstance(data, dict):
                raise ValueError(
                    f"Stored reconnaissance observation {row['id']} is not an object"
                )
            signals = extract_technology_signals(data.get("headers"))
            if signals:
                for signal in signals:
                    normalized.append(
                        self.normalizer.normalize(
                            program_id,
                            {
                                "category": "technology_disclosure",
                                "title": f"Observed {signal.product} response banner",
                                "target": row["asset"],
                                "product": signal.product,
                                "product_version": signal.version,
                                "source": row["source"],
                                "observed_at": row["observed_at"],
                                "evidence": {
                                    "source": row["source"],
                                    "source_record_id": f"recon:{row['id']}",
                                    "collected_at": row["observed_at"],
                                    "value": data,
                                },
                            },
                        )
                    )
            else:
                normalized.append(
                    self.normalizer.normalize(
                        program_id,
                        {
                            "category": f"recon_{row['observation_type']}",
                            "title": f"Stored {row['observation_type']} metadata",
                            "target": row["asset"],
                            "source": row["source"],
                            "observed_at": row["observed_at"],
                            "evidence": {
                                "source": row["source"],
                                "source_record_id": f"recon:{row['id']}",
                                "collected_at": row["observed_at"],
                                "value": data,
                            },
                        },
                    )
                )
        evidence_manager = EvidenceManager(self.storage)
        for row in findings:
            evidence_rows = evidence_manager.list_for_finding(int(row["id"]))
            evidence = [
                {
                    "source": item.get("source") or "phase3.evidence",
                    "source_record_id": f"evidence:{item['id']}",
                    "collected_at": item.get("observed_at") or item.get("created_at"),
                    "value": item["value"],
                }
                for item in evidence_rows
            ]
            if not evidence:
                evidence = [
                    {
                        "source": "phase3.findings",
                        "source_record_id": f"finding:{row['id']}",
                        "collected_at": row["created_at"],
                        "value": {
                            "finding_id": row["id"],
                            "category": row["category"],
                            "title": row["title"],
                            "description": row["description"],
                            "detection_method": row["detection_method"],
                        },
                    }
                ]
            normalized.append(
                self.normalizer.normalize(
                    program_id,
                    {
                        "category": row["category"] or "unspecified",
                        "title": row["title"],
                        "description": row["description"],
                        "target": row["asset"],
                        "severity": row["severity"],
                        "confidence": row["confidence"],
                        "source": "phase3.findings",
                        "collected_at": row["created_at"],
                        "evidence": evidence,
                    },
                )
            )
        if normalized:
            self.repository.import_observations(normalized)

    def _observation_count(self, program_id: int) -> int:
        with self.storage.connect() as connection:
            return int(
                connection.execute(
                    "SELECT COUNT(*) FROM analysis_observations WHERE program_id=?",
                    (program_id,),
                ).fetchone()[0]
            )

    def _analyze_observation(
        self,
        observation: dict[str, Any],
        *,
        cached_records: tuple[CVERecord, ...],
        asset_importance: float,
        program_factor: float,
        rag_limit: int,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        target = observation.get("target")
        target_in_scope = self._target_is_authorized(
            int(observation["program_id"]), target
        )
        normalized = _as_observation(observation)
        candidates = [
            record
            for record in cached_records
            if record.cve_id in normalized.cve_ids
            or (
                normalized.product is not None
                and any(
                    product_matches(normalized.product, item)
                    for item in record.products
                )
            )
        ]
        correlations: list[dict[str, Any]] = []
        risks: list[RiskAssessment] = []
        referenced_cves: set[str] = set()
        referenced_cwes: set[str] = set()
        risk_records: list[tuple[RiskAssessment, CVERecord]] = []
        for record in candidates:
            signal = (
                TechnologySignal(
                    normalized.product.casefold(),
                    normalized.product_version,
                    normalized.source,
                )
                if normalized.product
                else None
            )
            matches = correlate_signal(signal, record) if signal else ()
            matched_products = (
                [
                    item
                    for item in record.products
                    if normalized.product
                    and product_matches(normalized.product, item)
                ]
                if normalized.product
                else []
            )
            explicit = record.cve_id in normalized.cve_ids
            knowledge_refs = self._knowledge_references(
                record.cve_id, source="nvd", exact_identifier=record.cve_id
            )
            source_refs = list(
                dict.fromkeys(
                    (
                        *(
                            value
                            for value in record.references
                            if _safe_http_url(value)
                        ),
                        *(
                            value
                            for value in record.source_metadata.values()
                            if _safe_http_url(value)
                        ),
                        *(
                            item["url"]
                            for item in knowledge_refs
                            if item.get("url") is not None
                        ),
                    )
                )
            )
            if matches:
                version_comparisons = [
                    compare_version(normalized.product_version or "", item)
                    for item in matched_products
                ]
                outcomes = {
                    item.affected
                    for item in version_comparisons
                    if item.affected is not None
                }
                conflicting = outcomes == {True, False}
                match = matches[0]
                status = (
                    VerificationStatus.NEEDS_REVIEW
                    if conflicting
                    else _verification_status(match.status)
                )
                rationale = list(match.rationale)
                if conflicting:
                    rationale.append(
                        "The same advisory contains affected-version entries with "
                        "conflicting outcomes for this observed version."
                    )
                if record.stale:
                    status = VerificationStatus.NEEDS_REVIEW
                    rationale.append(
                        "The cached advisory is at least 30 days old and should be refreshed."
                    )
                if target is None or not target_in_scope:
                    if status in {
                        VerificationStatus.POTENTIAL,
                        VerificationStatus.APPLICABILITY_SUPPORTED,
                    }:
                        status = VerificationStatus.DOCUMENTED
                    rationale.append(
                        "No authorized in-scope target was established; this is "
                        "documentary correlation only."
                    )
                confidence = min(item.version_match.confidence for item in matches)
                evidence = {
                    "observed_product": normalized.product,
                    "observed_version": normalized.product_version,
                    "affected_products": [
                        asdict(item) for item in matched_products
                    ],
                    "version_comparisons": [
                        asdict(item) for item in version_comparisons
                    ],
                    "cve_source_metadata": record.source_metadata,
                    "kev_date_added": record.kev_date_added,
                    "kev_due_date": record.kev_due_date,
                }
                kind = "CVE"
                referenced_cves.add(record.cve_id)
            elif explicit:
                status = (
                    VerificationStatus.NEEDS_REVIEW
                    if record.stale
                    else VerificationStatus.DOCUMENTED
                )
                confidence = normalized.confidence
                rationale = [
                    "A locally cached advisory documents this CVE identifier.",
                    "No matching product/version applicability was established.",
                ]
                if record.stale:
                    rationale.append("The cached advisory is at least 30 days old.")
                evidence = {
                    "advisory_status": record.status,
                    "cvss": {
                        "score": record.cvss_score,
                        "version": record.cvss_version,
                        "severity": record.cvss_severity,
                    },
                    "known_exploited": record.known_exploited,
                    "source_metadata": record.source_metadata,
                }
                kind = "CVE"
                referenced_cves.add(record.cve_id)
            else:
                continue
            weakness_ids = _weakness_ids(record.raw)
            evidence["cwe_ids"] = list(weakness_ids)
            for weakness_id in weakness_ids:
                referenced_cwes.add(weakness_id)
                weakness_docs = self._knowledge_references(
                    weakness_id,
                    source="mitre-cwe",
                    exact_identifier=weakness_id,
                )
                correlations.append(
                    {
                        "kind": "CWE",
                        "identifier": weakness_id,
                        "status": VerificationStatus.DOCUMENTED.value,
                        "confidence": None,
                        "rationale": (
                            f"The cached NVD advisory for {record.cve_id} lists "
                            f"{weakness_id}; this linkage does not prove that the "
                            "weakness is present on the target."
                        ),
                        "evidence": {"linked_cve": record.cve_id},
                        "sources": list(
                            dict.fromkeys(
                                [
                                    *source_refs,
                                    *(
                                        item["url"]
                                        for item in weakness_docs
                                        if item.get("url") is not None
                                    ),
                                ]
                            )
                        ),
                        "risk": None,
                        "related_to": record.cve_id,
                    }
                )
            risk = assess_observation_risk(
                normalized,
                cvss_score=record.cvss_score,
                cvss_version=record.cvss_version,
                cisa_kev=record.known_exploited,
                verification_status=status,
                asset_importance=asset_importance,
                program_factor=program_factor,
            )
            risks.append(risk)
            risk_records.append((risk, record))
            correlations.append(
                {
                    "kind": kind,
                    "identifier": record.cve_id,
                    "status": status.value,
                    "confidence": confidence,
                    "rationale": " ".join(rationale),
                    "evidence": evidence,
                    "sources": source_refs,
                    "official_cvss": {
                        "score": record.cvss_score,
                        "version": record.cvss_version,
                        "severity": record.cvss_severity,
                    },
                    "cisa_kev": record.known_exploited,
                    "risk": asdict(risk),
                }
            )
        for identifier in normalized.cve_ids:
            if identifier in referenced_cves:
                continue
            docs = self._knowledge_references(
                identifier, source="nvd", exact_identifier=identifier
            )
            if docs:
                correlations.append(
                    {
                        "kind": "CVE",
                        "identifier": identifier,
                        "status": VerificationStatus.DOCUMENTED.value,
                        "confidence": None,
                        "rationale": (
                            "A locally collected NVD document contains this identifier; "
                            "no cached structured advisory is available to assess applicability."
                        ),
                        "evidence": {},
                        "sources": [item["url"] for item in docs],
                        "official_cvss": None,
                        "cisa_kev": None,
                        "risk": asdict(
                            assess_observation_risk(
                                normalized,
                                verification_status=VerificationStatus.DOCUMENTED,
                                asset_importance=asset_importance,
                                program_factor=program_factor,
                            )
                        ),
                    }
                )
            else:
                correlations.append(
                    {
                        "kind": "CVE",
                        "identifier": identifier,
                        "status": VerificationStatus.UNVERIFIED.value,
                        "confidence": None,
                        "rationale": (
                            "The identifier was supplied, but no matching local advisory "
                            "was found. An identifier alone is not evidence of applicability."
                        ),
                        "evidence": {},
                        "sources": [],
                        "official_cvss": None,
                        "cisa_kev": None,
                        "risk": asdict(
                            assess_observation_risk(
                                normalized,
                                verification_status=VerificationStatus.UNVERIFIED,
                                asset_importance=asset_importance,
                                program_factor=program_factor,
                            )
                        ),
                    }
                )

        for identifier in normalized.cwe_ids:
            if identifier in referenced_cwes:
                continue
            docs = self._knowledge_references(
                identifier, source="mitre-cwe", exact_identifier=identifier
            )
            correlations.append(
                {
                    "kind": "CWE",
                    "identifier": identifier,
                    "status": VerificationStatus.DOCUMENTED.value if docs else VerificationStatus.UNVERIFIED.value,
                    "confidence": normalized.confidence,
                    "rationale": (
                        "The observation explicitly references this CWE; the weakness "
                        "is not confirmed on the target."
                    ),
                    "evidence": {},
                    "sources": [item["url"] for item in docs],
                    "source_reference_ids": [
                        item["reference_id"] for item in docs
                    ],
                    "risk": None,
                }
            )
        category_association = associate_category(normalized.category)
        if category_association is not None and not normalized.cwe_ids:
            refs = self._knowledge_references(
                category_association.weakness.identifier,
                source="mitre-cwe",
                exact_identifier=category_association.weakness.identifier,
            )
            correlations.append(
                {
                    "kind": "CWE",
                    "identifier": category_association.weakness.identifier,
                    "status": VerificationStatus.NEEDS_REVIEW.value,
                    "confidence": category_association.confidence,
                    "rationale": category_association.justification,
                    "evidence": {"mapping": "phase4.category_map"},
                    "sources": [
                        category_association.weakness.reference,
                        *(item["url"] for item in refs),
                    ],
                    "risk": None,
                }
            )

        for identifier in normalized.attack_ids:
            docs = self._knowledge_references(
                identifier,
                source="mitre-attack",
                exact_identifier=identifier,
            )
            correlations.append(
                {
                    "kind": "ATT&CK technique",
                    "identifier": identifier,
                    "status": VerificationStatus.DOCUMENTED.value if docs else VerificationStatus.UNVERIFIED.value,
                    "confidence": normalized.confidence,
                    "rationale": (
                        "This technique identifier is an observation/document reference, "
                        "not evidence that the technique was used in an attack."
                    ),
                    "evidence": {"attack_occurred": False},
                    "sources": [item["url"] for item in docs],
                    "risk": None,
                }
            )

        related_documents = self._retrieve_documents(normalized, rag_limit)
        document_references = {
            str(item["external_id"]).casefold(): item["reference_id"]
            for item in related_documents
            if item.get("external_id")
        }
        for correlation in correlations:
            reference = document_references.get(
                str(correlation.get("identifier") or "").casefold()
            )
            correlation["retrieved_reference_ids"] = (
                [reference] if reference is not None else []
            )
        base_risk = max(
            risks,
            key=lambda item: item.operational_score or 0,
            default=assess_observation_risk(
                normalized,
                asset_importance=asset_importance,
                program_factor=program_factor,
            ),
        )
        selected_record = next(
            (record for risk, record in risk_records if risk is base_risk),
            None,
        )
        source_urls = tuple(
            dict.fromkeys(
                source
                for correlation in correlations
                for source in correlation.get("sources", [])
            )
        )
        recommendations = recommendations_for_observation(
            normalized,
            base_risk,
            cve=selected_record,
            sources=source_urls,
        )
        missing = list(normalized.missing_fields)
        if normalized.cve_ids and not referenced_cves:
            missing.append("structured CVE advisory is not available locally")
        if normalized.product and not normalized.product_version:
            missing.append("precise product version is required for applicability analysis")
        if target is not None and not target_in_scope:
            missing.append("target authorization or scope could not be verified")
        if not related_documents:
            missing.append("no indexed RAG passages matched this observation")
        enriched = {
            **observation,
            "verification_status": (
                VerificationStatus.UNVERIFIED.value
                if not correlations
                else _overall_status(correlations)
            ),
            "target_in_scope": target_in_scope,
            "correlations": correlations,
            "risk": asdict(base_risk),
            "recommendations": list(recommendations),
            "missing_information": list(dict.fromkeys(missing)),
            "retrieved_reference_ids": [
                item["reference_id"] for item in related_documents
            ],
        }
        return enriched, related_documents

    def _target_is_authorized(self, program_id: int, target: object) -> bool | None:
        if target is None:
            return None
        if not isinstance(target, str) or not target.strip():
            return False
        decision = ScopeManager(self.storage).check(
            program_id,
            target,
            action="analyze_http_observation",
        )
        return decision.allowed

    def _knowledge_references(
        self,
        identifier: str,
        *,
        source: str,
        exact_identifier: str,
    ) -> list[dict[str, Any]]:
        rows = self.knowledge.search(
            identifier,
            source=source,
            include_obsolete=False,
            limit=50,
        )
        return [
            {
                "reference_id": f"KNOWLEDGE-{row['id']}-V{row.get('version') or 1}",
                "document_id": row["id"],
                "external_id": row["external_id"],
                "source_name": row.get("source_name") or source,
                "url": _safe_http_url(
                    row.get("canonical_url") or row.get("origin_uri")
                ),
                "verification_status": row.get("verification_status"),
            }
            for row in rows
            if str(row.get("external_id") or "").casefold()
            == exact_identifier.casefold()
        ]

    def _retrieve_documents(
        self, observation: SecurityObservation, limit: int
    ) -> list[dict[str, Any]]:
        terms = [
            *observation.cve_ids,
            *observation.cwe_ids,
            *observation.attack_ids,
            observation.product or "",
            observation.title,
        ]
        query = " ".join(item for item in terms if item).strip()[:4_000]
        if not query:
            return []
        result = self.rag.search(
            query,
            limit=limit,
            semantic=False,
            include_unverified=False,
        )
        return [
            {
                "reference_id": f"RAG-{item.chunk_id}",
                "document_id": item.document_id,
                "document_version": item.document_version,
                "chunk_id": item.chunk_id,
                "source_name": item.source_name,
                "source_uri": item.source_uri,
                "external_id": item.external_id,
                "title": item.title,
                "canonical_url": item.canonical_url,
                "verification_status": item.verification_status,
                "content_hash": item.content_hash,
                "passage": item.content,
                "collected_at": item.collected_at,
            }
            for item in result.results
        ]

    def _relations(self, observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
        relations: list[dict[str, Any]] = []
        seen_advisory_links: set[tuple[str, str]] = set()
        for index, left in enumerate(observations):
            for correlation in left.get("correlations", []):
                if correlation.get("kind") != "CWE":
                    continue
                cve_id = correlation.get("related_to")
                cwe_id = correlation.get("identifier")
                if not isinstance(cve_id, str) or not isinstance(cwe_id, str):
                    continue
                pair = (cve_id, cwe_id)
                if pair in seen_advisory_links:
                    continue
                seen_advisory_links.add(pair)
                relations.append(
                    {
                        "source": cve_id,
                        "target": cwe_id,
                        "type": "advisory_to_weakness",
                        "identifiers": [cve_id, cwe_id],
                        "confidence": None,
                        "rationale": (
                            "The cached NVD record lists this CWE. The association is "
                            "documentary and does not establish a weakness on the target."
                        ),
                        "references": correlation.get("sources", []),
                    }
                )
            left_ids = set(left.get("cve_ids", [])) | set(left.get("cwe_ids", [])) | set(
                left.get("attack_ids", [])
            )
            for right in observations[index + 1 :]:
                right_ids = set(right.get("cve_ids", [])) | set(right.get("cwe_ids", [])) | set(
                    right.get("attack_ids", [])
                )
                shared = sorted(left_ids & right_ids)
                same_target = bool(left.get("target")) and (
                    str(left["target"]).casefold()
                    == str(right.get("target") or "").casefold()
                )
                if shared:
                    relations.append(
                        {
                            "source": left["observation_id"],
                            "target": right["observation_id"],
                            "type": "shared_identifier",
                            "identifiers": shared,
                            "confidence": 0.9,
                            "rationale": (
                                "Observations cite one or more identical security identifiers; "
                                "this does not establish a causal or attack relationship."
                            ),
                        }
                    )
                elif same_target:
                    relations.append(
                        {
                            "source": left["observation_id"],
                            "target": right["observation_id"],
                            "type": "same_target",
                            "identifiers": [],
                            "confidence": 0.5,
                            "rationale": (
                                "Observations share a target; proximity alone does not establish "
                                "causality or exploitability."
                            ),
                        }
                    )
        return relations

    def _conflicts(self, observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = {}
        for observation in observations:
            if not (
                observation.get("target")
                and observation.get("product")
                and observation.get("product_version")
            ):
                continue
            provenance = [
                (
                    str(item.get("source") or observation.get("source") or "unknown"),
                    item.get("collected_at") or observation.get("collected_at"),
                )
                for item in observation.get("evidence", [])
            ]
            if not provenance:
                provenance = [
                    (
                        str(observation.get("source") or "unknown"),
                        observation.get("collected_at"),
                    )
                ]
            for source, collected_at in provenance:
                if collected_at is None:
                    continue
                key = (
                    str(observation["target"]).casefold(),
                    str(observation["product"]).casefold(),
                    _collection_identity(collected_at),
                )
                source_key = source.casefold()
                source_group = groups.setdefault(key, {}).setdefault(
                    source_key,
                    {
                        "source": source,
                        "collected_at": str(collected_at),
                        "versions": {},
                        "observation_ids": [],
                    },
                )
                version = str(observation["product_version"])
                source_group["versions"].setdefault(version.casefold(), version)
                source_group["observation_ids"].append(observation["observation_id"])

        conflicts: list[dict[str, Any]] = []
        for source_groups in groups.values():
            divergent_sources = [
                source_group
                for source_group in source_groups.values()
                if len(source_group["versions"]) > 1
            ]
            if divergent_sources:
                for source_group in divergent_sources:
                    versions = sorted(source_group["versions"].values())
                    conflicts.append(
                        {
                            "observation_ids": list(
                                dict.fromkeys(source_group["observation_ids"])
                            ),
                            "type": "conflicting_version_evidence",
                            "confidence": 0.9,
                            "rationale": (
                                "The same source reported different versions for the "
                                "same target and collection time; resolve this "
                                "contradictory evidence before assessing applicability."
                            ),
                            "sources": [source_group["source"]],
                            "collected_at": source_group["collected_at"],
                            "versions": versions,
                        }
                    )
                continue

            versions_by_source = [
                (source_group, next(iter(source_group["versions"].values())))
                for source_group in sorted(
                    source_groups.values(),
                    key=lambda item: item["source"].casefold(),
                )
                if source_group["versions"]
            ]
            distinct_versions = {
                version.casefold() for _source_group, version in versions_by_source
            }
            if len(versions_by_source) > 1 and len(distinct_versions) > 1:
                conflicts.append(
                    {
                        "observation_ids": list(
                            dict.fromkeys(
                                observation_id
                                for source_group, _version in versions_by_source
                                for observation_id in source_group["observation_ids"]
                            )
                        ),
                        "type": "cross_source_version_divergence",
                        "confidence": 0.5,
                        "rationale": (
                            "Independent sources report different versions for the "
                            "same target and collection time. This is a divergence, "
                            "not by itself corruption or a contradiction."
                        ),
                        "sources": [
                            source_group["source"]
                            for source_group, _version in versions_by_source
                        ],
                        "collected_at": versions_by_source[0][0]["collected_at"],
                        "source_versions": [
                            {
                                "source": source_group["source"],
                                "collected_at": source_group["collected_at"],
                                "version": version,
                            }
                            for source_group, version in versions_by_source
                        ],
                    }
                )
        return conflicts


def _as_observation(value: dict[str, Any]) -> SecurityObservation:
    from .models import ObservationEvidence

    evidence = tuple(
        ObservationEvidence(
            source=item["evidence"]["source"],
            source_record_id=item["evidence"].get("source_record_id"),
            collected_at=item["evidence"].get("collected_at"),
            confidence=item["evidence"].get("confidence"),
            asserted_status=item["evidence"].get("asserted_status"),
            value=item["evidence"].get("value"),
            references=tuple(item["evidence"].get("references", [])),
        )
        for item in value.get("evidence", [])
    )
    return SecurityObservation(
        observation_id=value["observation_id"],
        program_id=int(value["program_id"]),
        fingerprint=value["fingerprint"],
        category=value["category"],
        title=value["title"],
        description=value.get("description"),
        target=value.get("target"),
        product=value.get("product"),
        product_version=value.get("product_version"),
        reported_severity=value.get("reported_severity"),
        asset_criticality=value.get("asset_criticality"),
        exposure=value.get("exposure"),
        cve_ids=tuple(value["cve_ids"]),
        cwe_ids=tuple(value["cwe_ids"]),
        attack_ids=tuple(value["attack_ids"]),
        source=value["source"],
        collected_at=value.get("collected_at"),
        confidence=value.get("confidence"),
        evidence_quality=value.get("evidence_quality"),
        verification_status=VerificationStatus(value["verification_status"]),
        references=tuple(value["references"]),
        missing_fields=tuple(value["missing_fields"]),
        evidence=evidence,
    )


def _verification_status(value: AnalysisStatus) -> VerificationStatus:
    return {
        AnalysisStatus.UNVERIFIED: VerificationStatus.UNVERIFIED,
        AnalysisStatus.POTENTIAL: VerificationStatus.APPLICABILITY_SUPPORTED,
        AnalysisStatus.NEEDS_REVIEW: VerificationStatus.NEEDS_REVIEW,
        AnalysisStatus.VALIDATED: VerificationStatus.APPLICABILITY_SUPPORTED,
        AnalysisStatus.FALSE_POSITIVE: VerificationStatus.FALSE_POSITIVE,
    }[value]


def _overall_status(correlations: list[dict[str, Any]]) -> str:
    statuses = {item["status"] for item in correlations}
    for status in (
        VerificationStatus.CONFIRMED.value,
        VerificationStatus.APPLICABILITY_SUPPORTED.value,
        VerificationStatus.NEEDS_REVIEW.value,
        VerificationStatus.POTENTIAL.value,
        VerificationStatus.DOCUMENTED.value,
        VerificationStatus.FALSE_POSITIVE.value,
    ):
        if status in statuses:
            return status
    return VerificationStatus.UNVERIFIED.value


def _safe_http_url(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and not 1 <= port <= 65535)
    ):
        return None
    return value


def _collection_identity(value: object) -> str:
    if not isinstance(value, str):
        return str(value)
    try:
        collected = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if collected.tzinfo is None:
        collected = collected.replace(tzinfo=timezone.utc)
    return collected.astimezone(timezone.utc).isoformat()


def _weakness_ids(raw: dict[str, Any]) -> tuple[str, ...]:
    result: set[str] = set()
    weaknesses = raw.get("weaknesses", [])
    if not isinstance(weaknesses, list):
        return ()
    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            continue
        descriptions = weakness.get("description", [])
        if not isinstance(descriptions, list):
            continue
        for description in descriptions:
            if not isinstance(description, dict):
                continue
            value = description.get("value")
            if isinstance(value, str) and re.fullmatch(r"CWE-\d+", value, re.IGNORECASE):
                result.add(value.upper())
    return tuple(sorted(result))
