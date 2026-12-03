from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ares.analysis import AnalysisService, ObservationNormalizer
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
from ares.storage import Storage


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
