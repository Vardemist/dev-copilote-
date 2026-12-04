from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ares.analysis import AnalysisService, ObservationNormalizer
from ares.analysis.models import observation_evidence_hash
from ares.analysis.repository import AnalysisRepository
from ares.cli import build_parser, main
from ares.knowledge.models import KnowledgeSourceDefinition
from ares.knowledge.processor import KnowledgeProcessor
from ares.knowledge.repository import KnowledgeRepository
from ares.phase3.evidence import EvidenceManager
from ares.phase3.scope import ScopeManager
from ares.phase4.service import IntelligenceService
from ares.phase4.sources import CISA_KEV_URL, CVEORG_API, NVD_API, PublicIntelligenceSources
from ares.rag.indexing import RagIndexer
from ares.rag.repository import RagRepository
from ares.storage import MigrationRecoveryRequired, Storage


def _nvd_payload() -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "id": "CVE-2025-12345",
        "vulnStatus": "Analyzed",
        "published": now,
        "lastModified": now,
        "descriptions": [{"lang": "en", "value": "A test nginx vulnerability."}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": 8.8,
                        "baseSeverity": "HIGH",
                    }
                }
            ]
        },
        "weaknesses": [
            {"description": [{"lang": "en", "value": "CWE-787"}]}
        ],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [
            {"url": "https://vendor.example/security/CVE-2025-12345"}
        ],
    }


def _program(storage: Storage, *, authorized: bool) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        cursor = connection.execute(
            "INSERT INTO programs(name, platform, policy_url, status, visibility, "
            "created_at, updated_at) VALUES ('Analysis Test', 'independent', "
            "'https://policy.example.test', 'active', 'public', ?, ?)",
            (now, now),
        )
        program_id = int(cursor.lastrowid)
        connection.execute(
            "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
            "VALUES (?, 'https://example.test', 'included', 1, 'test', ?)",
            (program_id, now),
        )
    if authorized:
        ScopeManager(storage).authorize_program(
            program_id,
            policy_reviewed=True,
            active_allowed=False,
            note="Reviewed test scope",
        )
    return program_id


def _knowledge_and_index(storage: Storage) -> None:
    repository = KnowledgeRepository(storage)
    definitions = (
        KnowledgeSourceDefinition("nvd", "api", "https://nvd.nist.gov"),
        KnowledgeSourceDefinition(
            "mitre-cwe", "xml", "https://cwe.mitre.org"
        ),
        KnowledgeSourceDefinition(
            "mitre-attack", "stix", "https://attack.mitre.org"
        ),
    )
    sources = {
        item["name"]: item for item in repository.ensure_sources(definitions)
    }
    processor = KnowledgeProcessor()
    for source_name, external_id, title, content, url, document_type in (
        (
            "nvd",
            "CVE-2025-12345",
            "Nginx advisory",
            "CVE-2025-12345 affects nginx 1.24.0. Review vendor mitigations.",
            "https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
            "cve",
        ),
        (
            "mitre-cwe",
            "CWE-787",
            "Out-of-bounds Write",
            "CWE-787 describes an out-of-bounds write weakness.",
            "https://cwe.mitre.org/data/definitions/787.html",
            "cwe_weakness",
        ),
        (
            "mitre-attack",
            "T1059",
            "Command and Scripting Interpreter",
            "T1059 describes command and scripting interpreter techniques.",
            "https://attack.mitre.org/techniques/T1059/",
            "attack_attack_pattern",
        ),
    ):
        normalized = processor.normalize(
            int(sources[source_name]["id"]),
            source_name,
            {
                "external_id": external_id,
                "document_type": document_type,
                "title": title,
                "content": content,
                "canonical_url": url,
            },
        )
        assert normalized.document is not None
        repository.upsert(normalized.document)
    quarantined = processor.normalize(
        int(sources["nvd"]["id"]),
        "nvd",
        {
            "external_id": "CVE-2025-99999",
            "document_type": "cve",
            "title": "Quarantined test record",
            "content": "This content must not enter the analysis report.",
            "canonical_url": "http://invalid.example/advisory",
        },
    )
    assert quarantined.quarantine is not None
    repository.record_quarantine(quarantined.quarantine)
    result = RagIndexer(RagRepository(storage)).index()
    assert result.documents_indexed == 3


def _service(storage: Storage, *, with_advisory: bool = True) -> AnalysisService:
    intelligence = IntelligenceService(storage)
    if with_advisory:
        payload = _nvd_payload()

        def fetcher(url: str, _timeout: float):
            if url.startswith(NVD_API):
                return {"vulnerabilities": [{"cve": payload}]}
            if url.startswith(CVEORG_API):
                return {"cveMetadata": {"state": "PUBLISHED"}}
            if url == CISA_KEV_URL:
                return {"vulnerabilities": []}
            raise AssertionError(f"Unexpected URL: {url}")

        intelligence = IntelligenceService(
            storage, PublicIntelligenceSources(fetcher=fetcher)
        )
        intelligence.lookup_cve("CVE-2025-12345")
    return AnalysisService(storage, intelligence=intelligence)


def test_observation_normalization_deduplicates_without_losing_evidence(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    first = {
        "category": "vulnerability",
        "title": "Possible issue",
        "target": "example.test",
        "product": "nginx",
        "version": "1.24.0",
        "cve_id": "cve-2025-12345",
        "source": "scanner-a",
        "evidence": {"source_record_id": "record-a", "value": {"banner": "nginx"}},
    }
    second = {
        **first,
        "source": "scanner-b",
        "evidence": {
            "source": "scanner-b",
            "source_record_id": "record-b",
            "value": {"banner": "nginx"},
        },
    }

    result = service.import_data(program_id, [first, second])
    observations = service.list(program_id)

    assert result == {
        "inserted": 1,
        "deduplicated": 1,
        "evidence_items_seen": 2,
    }
    assert observations[0]["cve_ids"] == ["CVE-2025-12345"]
    assert set(observations[0]["sources"]) == {"scanner-a", "scanner-b"}
    assert len(observations[0]["evidence"]) == 2
    with pytest.raises(ValueError, match="cannot assert CONFIRMED"):
        service.import_data(
            program_id,
            [{"title": "invalid", "verification_status": "CONFIRMED"}],
        )


def test_import_batch_rolls_back_if_an_observation_fails(tmp_path: Path, monkeypatch):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    repository = AnalysisRepository(storage)
    normalizer = ObservationNormalizer()
    items = [
        normalizer.normalize(
            program_id,
            {
                "title": f"Observation {index}",
                "source": "test",
                "evidence": {"value": {"index": index}},
            },
        )
        for index in range(2)
    ]
    upsert = repository._upsert_observation
    calls = 0

    def fail_second(connection, observation, now):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("simulated mid-import failure")
        return upsert(connection, observation, now)

    monkeypatch.setattr(repository, "_upsert_observation", fail_second)
    with pytest.raises(RuntimeError, match="mid-import"):
        repository.import_observations(items)

    assert repository.status()["observations"] == 0
    assert repository.status()["evidence_items"] == 0


def test_analysis_correlates_locally_cites_documents_and_saves_verified_report(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=True)
    _knowledge_and_index(storage)
    service = _service(storage)
    service.import_data(
        program_id,
        [
            {
                "category": "software_vulnerability",
                "title": "Nginx version requires review",
                "description": "A local observation supplied the version and identifiers.",
                "target": "https://example.test/",
                "product": "nginx",
                "product_version": "1.24.0",
                "cve_id": "CVE-2025-12345",
                "cwe_id": "CWE-787",
                "attack_id": "T1059",
                "severity": "high",
                "confidence": 0.9,
                "evidence_quality": 0.8,
                "exposure": "public",
                "source": "test-import",
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "evidence": {
                    "source_record_id": "local-1",
                    "value": {"version_source": "approved inventory"},
                },
            }
        ],
    )

    result = service.run(program_id)

    observation = result.report["observations"][0]
    cve = next(
        item
        for item in observation["correlations"]
        if item["identifier"] == "CVE-2025-12345"
    )
    assert observation["target_in_scope"] is True
    assert cve["status"] == "APPLICABILITY_SUPPORTED"
    assert cve["official_cvss"]["score"] == 8.8
    assert cve["cisa_kev"] is False
    assert any(item["kind"] == "CWE" for item in observation["correlations"])
    assert any(
        item["type"] == "advisory_to_weakness"
        for item in result.report["relations"]
    )
    attack = next(
        item for item in observation["correlations"] if item["kind"] == "ATT&CK technique"
    )
    assert attack["status"] == "DOCUMENTED"
    assert attack["evidence"]["attack_occurred"] is False
    assert observation["risk"]["operational_score"] != 8.8
    assert observation["recommendations"][0]["sources"]
    refs = observation["retrieved_reference_ids"]
    assert refs
    assert all(
        reference["reference_id"] in refs
        for reference in result.report["retrieved_documents"]
        if reference["external_id"] in {"CVE-2025-12345", "CWE-787", "T1059"}
    )
    assert all(
        item["external_id"] != "CVE-2025-99999"
        for item in result.report["retrieved_documents"]
    )
    assert service.verify()["invalid"] == 0
    assert service.repository.get_snapshot(result.run_id)["report_hash"] == result.report["report_hash"]
    markdown = service.report(result.run_id, "markdown")
    assert "Retrieved documents (untrusted source data)" in markdown
    assert "APPLICABILITY\\_SUPPORTED" in markdown


def test_missing_advisory_is_unverified_and_does_not_trigger_network_access(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    storage.set_setting("network_mode", "offline")
    program_id = _program(storage, authorized=False)
    service = _service(storage, with_advisory=False)
    service.import_data(
        program_id,
        [
            {
                "title": "Uncached CVE reference",
                "source": "test",
                "cve_id": "CVE-2025-99999",
            }
        ],
    )

    result = service.run(program_id)

    cve = result.report["observations"][0]["correlations"][0]
    assert cve["status"] == "UNVERIFIED"
    assert cve["official_cvss"] is None
    assert cve["risk"]["operational_score"] is None
    observation = result.report["observations"][0]
    assert observation["verification_status"] == "UNVERIFIED"
    assert "product_version" in observation["missing_information"]


def test_same_source_version_disagreement_is_reported_as_a_conflict(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    collected_at = datetime.now(timezone.utc).isoformat()
    service.import_data(
        program_id,
        [
            {
                "title": f"Inventory version {version}",
                "target": "https://example.test/",
                "product": "nginx",
                "product_version": version,
                "source": "same-inventory",
                "collected_at": collected_at,
                "evidence": {"value": {"version": version}},
            }
            for version in ("1.24.0", "1.25.0")
        ],
    )

    report = service.run(program_id).report

    assert len(report["conflicts"]) == 1
    assert report["conflicts"][0]["type"] == "conflicting_version_evidence"
    assert report["conflicts"][0]["sources"] == ["same-inventory"]
    assert report["conflicts"][0]["collected_at"] == collected_at
    assert set(report["conflicts"][0]["versions"]) == {"1.24.0", "1.25.0"}


def test_cross_source_version_divergence_is_not_reported_as_a_conflict(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    collected_at = datetime.now(timezone.utc).isoformat()
    service.import_data(
        program_id,
        [
            {
                "title": f"Inventory version {version}",
                "target": "https://example.test/",
                "product": "nginx",
                "product_version": version,
                "source": source,
                "collected_at": collected_at,
                "evidence": {
                    "source": source,
                    "value": {"version": version},
                },
            }
            for source, version in (
                ("scanner-a", "1.24.0"),
                ("scanner-b", "1.25.0"),
            )
        ],
    )

    report = service.run(program_id).report

    assert len(report["conflicts"]) == 1
    divergence = report["conflicts"][0]
    assert divergence["type"] == "cross_source_version_divergence"
    assert divergence["sources"] == ["scanner-a", "scanner-b"]
    assert divergence["collected_at"] == collected_at
    assert divergence["source_versions"] == [
        {
            "source": "scanner-a",
            "collected_at": collected_at,
            "version": "1.24.0",
        },
        {
            "source": "scanner-b",
            "collected_at": collected_at,
            "version": "1.25.0",
        },
    ]


def test_different_collection_times_are_not_reported_as_a_conflict(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    first_collected = datetime.now(timezone.utc)
    service.import_data(
        program_id,
        [
            {
                "title": f"Inventory version {version}",
                "target": "https://example.test/",
                "product": "nginx",
                "product_version": version,
                "source": "same-inventory",
                "collected_at": collected_at.isoformat(),
                "evidence": {"value": {"version": version}},
            }
            for version, collected_at in (
                ("1.24.0", first_collected),
                ("1.25.0", first_collected + timedelta(seconds=1)),
            )
        ],
    )

    report = service.run(program_id).report

    assert report["conflicts"] == []


def test_verify_detects_tampering_with_multiple_observation_fields(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    service.import_data(
        program_id,
        [
            {
                "category": "vulnerability",
                "title": "Original title",
                "description": "Original description",
                "target": "https://example.test/",
                "product": "nginx",
                "product_version": "1.24.0",
                "severity": "high",
                "criticality": 1.5,
                "exposure": "public",
                "cve_id": "CVE-2025-12345",
                "cwe_id": "CWE-787",
                "attack_id": "T1059",
                "source": "test-source",
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "confidence": 0.8,
                "evidence_quality": 0.7,
                "references": ["https://vendor.example/advisory"],
                "evidence": {"value": {"version": "1.24.0"}},
            }
        ],
    )
    observation_id = service.list(program_id)[0]["observation_id"]
    with storage.connect() as connection:
        connection.execute(
            "UPDATE analysis_observations SET category='changed', title='Tampered', "
            "description='Tampered description', target='https://outside.example/', "
            "product_version='9.9.9', reported_severity='LOW', confidence=0.1, "
            "verification_status='CONFIRMED', references_json='[]', "
            "missing_fields_json='[\"tampered\"]' WHERE observation_id=?",
            (observation_id,),
        )

    result = service.verify()

    assert result["invalid"] == 1
    assert any("observation content hash mismatch" in error for error in result["errors"])


def test_legitimate_observation_merge_updates_content_hash_atomically(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    identity = {
        "category": "vulnerability",
        "title": "Nginx advisory",
        "target": "https://example.test/",
        "product": "nginx",
        "product_version": "1.24.0",
        "cve_id": "CVE-2025-12345",
    }
    service.import_data(program_id, [{**identity, "source": "scanner-a"}])
    service.import_data(
        program_id,
        [
            {
                **identity,
                "source": "scanner-b",
                "description": "Additional details",
                "references": ["https://vendor.example/advisory"],
            }
        ],
    )

    observation = service.list(program_id)[0]

    assert observation["description"] == "Additional details"
    assert observation["references"] == ["https://vendor.example/advisory"]
    assert service.verify()["invalid"] == 0


def test_observation_integrity_migration_backfills_without_changing_content(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    service.import_data(
        program_id,
        [{"title": "Legacy observation", "source": "legacy"}],
    )
    observation_id = service.list(program_id)[0]["observation_id"]
    with storage.connect() as connection:
        before = dict(
            connection.execute(
                "SELECT * FROM analysis_observations WHERE observation_id=?",
                (observation_id,),
            ).fetchone()
        )
        connection.execute("ALTER TABLE analysis_observations DROP COLUMN content_hash")
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("PRAGMA user_version=10")

    assert storage.migrate() == 13

    with storage.connect() as connection:
        after = dict(
            connection.execute(
                "SELECT * FROM analysis_observations WHERE observation_id=?",
                (observation_id,),
            ).fetchone()
        )
    before.pop("content_hash")
    after.pop("content_hash")
    assert after == before
    assert service.verify()["invalid"] == 0
    assert storage.get_setting("migration.v11.status") == "complete"


def test_observation_integrity_migration_rolls_back_and_records_failure(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    AnalysisService(storage).import_data(
        program_id,
        [{"title": "Malformed legacy content", "source": "legacy"}],
    )
    with storage.connect() as connection:
        connection.execute("ALTER TABLE analysis_observations DROP COLUMN content_hash")
        connection.execute(
            "UPDATE analysis_observations SET cve_ids_json='not-json'"
        )
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("PRAGMA user_version=10")

    with pytest.raises(json.JSONDecodeError):
        storage.migrate()

    with storage.connect() as connection:
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(analysis_observations)"
            )
        }
    assert "content_hash" not in columns
    assert storage.get_setting("migration.v11.status") == "failed"
    assert storage.get_setting("migration.v11.backup_path")


def test_partial_observation_integrity_migration_requires_manual_recovery(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    with storage.connect() as connection:
        connection.execute("PRAGMA user_version=10")

    with pytest.raises(MigrationRecoveryRequired, match="No automatic restore"):
        storage.migrate()

    assert storage.get_setting("migration.v11.status") == "recovery_required"
    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 10
        assert "content_hash" in {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(analysis_observations)"
            )
        }


def test_scope_exclusions_and_changed_scope_invalidate_authorization(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        connection.execute(
            "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
            "VALUES (?, 'https://example.test/private', 'excluded', 0, 'test', ?)",
            (program_id, now),
        )
    manager = ScopeManager(storage)
    manager.authorize_program(
        program_id,
        policy_reviewed=True,
        active_allowed=False,
        note="Reviewed test scope",
    )

    assert not manager.check(
        program_id, "https://example.test/private", action="analyze_http_observation"
    ).allowed
    with storage.connect() as connection:
        connection.execute(
            "UPDATE scopes SET rule='https://changed.example' WHERE program_id=? "
            "AND rule_type='included'",
            (program_id,),
        )
    changed = manager.check(
        program_id, "https://example.test/", action="analyze_http_observation"
    )
    assert not changed.allowed
    assert changed.reason == "program scope changed since policy approval"


def test_out_of_scope_import_is_retained_but_not_authorized_in_report(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=True)
    service = _service(storage, with_advisory=False)
    service.import_data(
        program_id,
        [
            {
                "title": "Out-of-scope observation",
                "target": "https://outside.example/",
                "source": "import",
            }
        ],
    )

    observation = service.run(program_id).report["observations"][0]

    assert observation["target_in_scope"] is False
    assert "target authorization or scope could not be verified" in observation[
        "missing_information"
    ]


def test_import_rejects_malformed_reference_ports_and_sanitizes_evidence(
    tmp_path: Path,
):
    normalizer = ObservationNormalizer()
    with pytest.raises(ValueError, match="HTTP\\(S\\) URLs"):
        normalizer.normalize(
            1,
            {"title": "Invalid URL", "references": ["https://example.test:99999"]},
        )

    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    service.import_data(
        program_id,
        [
            {
                "title": "Sanitized evidence",
                "source": "test",
                "evidence": {
                    "value": {
                        "authorization": "secret-value",
                        "public": "safe-value",
                    }
                },
            }
        ],
    )
    evidence = service.list(program_id)[0]["evidence"][0]["evidence"]["value"]
    assert evidence == {"public": "safe-value"}


def test_snapshot_tampering_is_reported_and_never_returned(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = _service(storage, with_advisory=False)
    run = service.run(program_id)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE analysis_run_snapshots SET report_json='{}' WHERE run_id=?",
            (run.run_id,),
        )

    assert service.verify()["invalid"] == 1
    with pytest.raises(sqlite3.DatabaseError, match="failed hash verification"):
        service.report(run.run_id)


def test_verify_detects_tampering_with_evidence_provenance(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    service.import_data(
        program_id,
        [
            {
                "title": "Evidence provenance",
                "source": "trusted-import-label",
                "evidence": {
                    "source": "scanner-a",
                    "source_record_id": "record-1",
                    "value": {"banner": "nginx"},
                },
            }
        ],
    )
    with storage.connect() as connection:
        connection.execute(
            "UPDATE analysis_observation_evidence SET source='scanner-b'"
        )

    result = service.verify()

    assert result["invalid"] == 1
    assert any("evidence hash mismatch" in error for error in result["errors"])


def test_evidence_content_hash_is_independent_of_json_object_key_order():
    common = {
        "observation_id": "obs-test",
        "source": "scanner-a",
        "source_record_id": "record-1",
        "collected_at": "2025-01-01T00:00:00+00:00",
        "confidence": 0.8,
        "verification_status": "UNVERIFIED",
        "references_json": "[]",
    }
    first = {
        **common,
        "evidence_json": '{"value":{"alpha":1,"beta":2}}',
    }
    reordered = {
        **common,
        "evidence_json": '{"value":{"beta":2,"alpha":1}}',
    }

    assert observation_evidence_hash(first) == observation_evidence_hash(reordered)


def test_analysis_does_not_retrieve_unverified_rag_documents(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    _knowledge_and_index(storage)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE knowledge_documents SET verification_status='unverified'"
        )
    service = AnalysisService(storage)
    observation = ObservationNormalizer().normalize(
        program_id,
        {
            "title": "Nginx version review",
            "product": "nginx",
            "cve_id": "CVE-2025-12345",
        },
    )

    assert service._retrieve_documents(observation, 3) == []


def test_import_file_rejects_malformed_and_oversized_json(tmp_path: Path):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=False)
    service = AnalysisService(storage)
    import_path = tmp_path / "observations.json"

    import_path.write_text("{invalid", encoding="utf-8")
    with pytest.raises(ValueError, match="valid UTF-8 JSON"):
        service.import_file(program_id, import_path)

    import_path.write_bytes(b" " * (5 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="5 MiB"):
        service.import_file(program_id, import_path)


def test_analysis_imports_existing_phase3_recon_findings_and_evidence(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "analysis.db")
    storage.migrate()
    program_id = _program(storage, authorized=True)
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        cursor = connection.execute(
            "INSERT INTO assets(program_id, asset, asset_type, in_scope, created_at, "
            "confidence, provenance, first_seen_at, last_seen_at, metadata_json) "
            "VALUES (?, 'https://example.test/', 'web', 1, ?, 1.0, 'test', ?, ?, '{}')",
            (program_id, now, now, now),
        )
        asset_id = int(cursor.lastrowid)
        connection.execute(
            "INSERT INTO recon_observations(program_id, asset_id, observation_type, "
            "observed_at, source, data_json, fingerprint) "
            "VALUES (?, ?, 'http', ?, 'http-headers', "
            "'{\"headers\":{\"server\":\"nginx/1.24.0\"}}', 'recon-test')",
            (program_id, asset_id, now),
        )
        cursor = connection.execute(
            "INSERT INTO findings(program_id, title, severity, status, created_at, "
            "asset_id, category, description, detection_method, confidence) "
            "VALUES (?, 'Missing security header', 'LOW', 'potential', ?, ?, "
            "'http_security_header', 'Header was absent.', 'authorized HTTP response', 0.8)",
            (program_id, now, asset_id),
        )
        finding_id = int(cursor.lastrowid)
    EvidenceManager(storage).record(
        finding_id,
        "http_headers",
        {"headers": {"content-type": "text/html"}},
        program_id=program_id,
        asset_id=asset_id,
        source="phase3-test",
        observed_at=now,
    )

    report = AnalysisService(storage).run(program_id).report

    assert report["summary"]["observations"] == 2
    sources = {
        evidence["source"]
        for observation in report["observations"]
        for evidence in observation["evidence"]
    }
    assert "http-headers" in sources
    assert "phase3-test" in sources


def test_analysis_cli_commands_are_local_and_validate_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))
    assert build_parser().parse_args(
        ["analysis", "import", "1", "--file", "observations.json"]
    ).analysis_command == "import"
    assert main(["analysis", "status"]) == 0
    home_db = tmp_path / "ares-home" / "data" / "ares.db"
    storage = Storage(home_db)
    with storage.connect() as connection:
        now = datetime.now(timezone.utc).isoformat()
        cursor = connection.execute(
            "INSERT INTO programs(name, platform, policy_url, status, visibility, "
            "created_at, updated_at) VALUES ('CLI Test', 'independent', "
            "'https://policy.example.test', 'active', 'public', ?, ?)",
            (now, now),
        )
        program_id = int(cursor.lastrowid)
    import_path = tmp_path / "observations.json"
    import_path.write_text(
        json.dumps(
            [
                {
                    "title": "CLI observation",
                    "source": "local-cli",
                    "evidence": {"value": {"note": "local"}},
                }
            ]
        ),
        encoding="utf-8",
    )

    assert main(
        ["analysis", "import", str(program_id), "--file", str(import_path)]
    ) == 0
    imported = capsys.readouterr().out
    assert '"inserted": 1' in imported
    assert main(["analysis", "run", str(program_id)]) == 0
    report_output = capsys.readouterr().out
    run_id = json.loads(report_output)["run_id"]
    assert main(["analysis", "list", str(program_id)]) == 0
    assert "CLI observation" in capsys.readouterr().out
    assert main(["analysis", "report", str(run_id), "--format", "markdown"]) == 0
    assert "ARES security analysis" in capsys.readouterr().out
    assert main(["analysis", "verify"]) == 0
    assert '"invalid": 0' in capsys.readouterr().out
    assert main(["analysis", "list", str(program_id), "--limit", "0"]) == 1
    assert "Analysis error" in capsys.readouterr().err
