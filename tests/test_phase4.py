from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from ares.phase3.scope import ScopeManager
from ares.phase4.correlation import TechnologySignal, correlate_signal
from ares.phase4.models import (
    AffectedProduct,
    AnalysisStatus,
    CVERecord,
    compare_version,
)
from ares.phase4.risk import assess_intelligence_risk
from ares.phase4.service import IntelligenceService
from ares.phase4.sources import (
    CISA_KEV_URL,
    CVEORG_API,
    NVD_API,
    PublicIntelligenceSources,
)
from ares.storage import Storage


def _nvd_record(
    *,
    cve_id: str = "CVE-2025-12345",
    version: str = "1.24.0",
    status: str = "Analyzed",
) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "id": cve_id,
        "vulnStatus": status,
        "published": now,
        "lastModified": now,
        "descriptions": [{"lang": "en", "value": "A test vulnerability."}],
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
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:f5:nginx:"
                                    f"{version}:*:*:*:*:*:*:*"
                                ),
                            }
                        ]
                    }
                ]
            }
        ],
        "references": [
            {"url": "https://vendor.example/security/advisory"}
        ],
    }


def _public_sources(*, cve: dict | None = None, kev: list[dict] | None = None):
    payload = cve or _nvd_record()

    def fetcher(url: str, _timeout: float):
        parsed = urlsplit(url)
        if url.startswith(NVD_API):
            return {"vulnerabilities": [{"cve": payload}]}
        if url.startswith(CVEORG_API):
            return {"cveMetadata": {"state": "PUBLISHED"}}
        if url == CISA_KEV_URL:
            return {"vulnerabilities": kev or []}
        raise AssertionError(f"Unexpected intelligence URL: {url}")

    return PublicIntelligenceSources(fetcher=fetcher)


def _authorized_program(tmp_path: Path) -> tuple[Storage, int]:
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        cursor = connection.execute(
            "INSERT INTO programs(name, platform, policy_url, status, visibility, "
            "created_at, updated_at) VALUES ('Test', 'independent', "
            "'https://policy.example.test', 'active', 'public', ?, ?)",
            (now, now),
        )
        program_id = int(cursor.lastrowid)
        connection.execute(
            "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
            "VALUES (?, 'https://example.test', 'included', 1, 'test', ?)",
            (program_id, now),
        )
        connection.execute(
            "INSERT INTO assets(program_id, asset, asset_type, in_scope, created_at, "
            "confidence, provenance, first_seen_at, last_seen_at, metadata_json) "
            "VALUES (?, 'https://example.test/', 'web', 1, ?, 1.0, 'test', ?, ?, '{}')",
            (program_id, now, now, now),
        )
        asset_id = int(connection.execute("SELECT last_insert_rowid()").fetchone()[0])
        connection.execute(
            "INSERT INTO recon_observations(program_id, asset_id, observation_type, "
            "observed_at, source, data_json, fingerprint) "
            "VALUES (?, ?, 'http', ?, 'http-headers', "
            "'{\"headers\":{\"server\":\"nginx/1.24.0\"}}', 'test-observation')",
            (program_id, asset_id, now),
        )
    ScopeManager(storage).authorize_program(
        program_id,
        policy_reviewed=True,
        active_allowed=False,
        note="Reviewed test scope",
    )
    return storage, program_id


def test_nvd_cve_org_and_cisa_data_are_parsed_and_persisted(tmp_path: Path):
    kev = [
        {
            "cveID": "CVE-2025-12345",
            "dateAdded": "2025-01-01",
            "knownRansomwareCampaignUse": "Known",
            "dueDate": "2025-01-20",
        }
    ]
    sources = _public_sources(kev=kev)
    storage = Storage(tmp_path / "intel.db")
    storage.migrate()
    service = IntelligenceService(storage, sources)

    record = service.lookup_cve("cve-2025-12345")

    assert record.cve_id == "CVE-2025-12345"
    assert record.status == "PUBLISHED"
    assert record.cvss_score == 8.8
    assert record.known_exploited
    assert record.products[0].product == "nginx"
    assert record.references == ("https://vendor.example/security/advisory",)
    assert record.source_metadata["cve_org_state"] == "PUBLISHED"
    assert service.cached_cves()[0]["known_exploited"]["known_exploited"] is True
    assert "nvd_api" in service.cached_cves()[0]["source_metadata"]
    assert service.runs()[0]["status"] == "success"


def test_product_version_correlation_needs_precise_match_and_rejects_mismatch(
    tmp_path: Path,
):
    storage, program_id = _authorized_program(tmp_path)
    service = IntelligenceService(storage, _public_sources())
    service.lookup_cve("CVE-2025-12345")

    result = service.analyze_program(program_id)

    cve_matches = [item for item in result.matches if item["cve_id"]]
    assert len(cve_matches) == 1
    assert cve_matches[0]["match_type"] == "version_match"
    assert cve_matches[0]["system_status"] == AnalysisStatus.POTENTIAL.value
    assert cve_matches[0]["risk"]["official_cvss_score"] == 8.8
    assert cve_matches[0]["risk"]["priority_score"] != 8.8
    assert "not an official CVSS" in " ".join(cve_matches[0]["risk"]["rationale"])

    mismatch = _public_sources(cve=_nvd_record(version="1.25.0"))
    other_storage, other_program = _authorized_program(tmp_path / "other")
    other = IntelligenceService(other_storage, mismatch)
    other.lookup_cve("CVE-2025-12345")
    mismatched = other.analyze_program(other_program)
    cve_result = next(item for item in mismatched.matches if item["cve_id"])
    assert cve_result["system_status"] == AnalysisStatus.FALSE_POSITIVE.value
    assert cve_result["match_type"] == "version_not_affected"


def test_version_ranges_are_inclusive_exclusive_and_unknown_fails_safe():
    product = AffectedProduct(
        "vendor",
        "product",
        "*",
        version_start_including="2.0",
        version_end_excluding="2.5",
    )

    assert compare_version("2.0", product).affected is True
    assert compare_version("2.4.9", product).affected is True
    assert compare_version("2.5", product).affected is False
    assert compare_version("vendor-build", product).affected is None
    assert compare_version("", product).affected is None


def test_unversioned_match_is_review_only_and_stale_record_cannot_be_potential():
    record = CVERecord(
        cve_id="CVE-2025-12345",
        status="PUBLISHED",
        description="test",
        published_at=None,
        modified_at=None,
        products=(AffectedProduct("vendor", "nginx", "*"),),
        cvss_version="3.1",
        cvss_score=8.0,
        cvss_severity="HIGH",
        references=(),
        known_exploited=False,
        kev_date_added=None,
        kev_ransomware_use=None,
        kev_due_date=None,
        fetched_at=(datetime.now(timezone.utc) - timedelta(days=31)).isoformat(),
        raw={},
    )

    product_only = CVERecord(
        **{
            **record.__dict__,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    theoretical = correlate_signal(
        TechnologySignal("nginx", None, "server"), product_only
    )[0]
    stale = correlate_signal(TechnologySignal("nginx", "1.2", "server"), record)[0]

    assert theoretical.status == AnalysisStatus.NEEDS_REVIEW
    assert theoretical.match_kind == "theoretical_match"
    assert stale.status == AnalysisStatus.NEEDS_REVIEW
    assert stale.match_kind == "stale_intelligence"


def test_human_review_is_audited_and_not_overwritten_by_new_analysis(tmp_path: Path):
    storage, program_id = _authorized_program(tmp_path)
    service = IntelligenceService(storage, _public_sources())
    service.lookup_cve("CVE-2025-12345")
    first = service.analyze_program(program_id)
    match = next(item for item in first.matches if item["cve_id"])

    reviewed = service.review_match(
        int(match["id"]), "VALIDATED", "Manually confirmed in an authorized review."
    )
    second = service.analyze_program(program_id)
    retained = next(item for item in second.matches if item["id"] == match["id"])

    assert reviewed["status"] == "VALIDATED"
    assert retained["status"] == "VALIDATED"
    assert len(service.review_history(int(match["id"]))) == 1
    assert service.runs(program_id)[0]["status"] == "success"


def test_offline_mode_blocks_public_fetch_and_records_failure(tmp_path: Path):
    storage = Storage(tmp_path / "intel.db")
    storage.migrate()
    storage.set_setting("network_mode", "offline")
    service = IntelligenceService(storage, _public_sources())

    with pytest.raises(RuntimeError, match="offline"):
        service.lookup_cve("CVE-2025-12345")

    assert service.runs()[0]["status"] == "failed"


def test_intelligence_cli_commands_parse():
    from ares.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["intel", "cve", "CVE-2025-12345"]).intel_command == "cve"
    assert parser.parse_args(
        ["intel", "review", "1", "--status", "FALSE_POSITIVE", "--note", "checked"]
    ).status == "FALSE_POSITIVE"


def test_phase3_reports_include_intelligence_and_human_review_context(tmp_path: Path):
    from ares.phase3.reports import ReportGenerator

    storage, program_id = _authorized_program(tmp_path)
    with storage.connect() as connection:
        connection.execute(
            "INSERT INTO findings(program_id, title, severity, status, created_at, "
            "asset_id, category, description, detection_method, confidence, recommendation) "
            "VALUES (?, 'Banner observed', 'INFORMATIONAL', 'potential', 'now', "
            "(SELECT id FROM assets WHERE program_id=? LIMIT 1), "
            "'technology_disclosure', 'A banner was observed.', 'HTTP HEAD', 0.9, "
            "'Review necessity.')",
            (program_id, program_id),
        )
    service = IntelligenceService(storage, _public_sources())
    service.lookup_cve("CVE-2025-12345")
    analysis = service.analyze_program(program_id)
    cve_match = next(item for item in analysis.matches if item["cve_id"])
    service.review_match(
        int(cve_match["id"]), "VALIDATED", "Human review completed."
    )
    with storage.connect() as connection:
        connection.execute(
            "UPDATE cve_intelligence SET references_json=? WHERE cve_id=?",
            (
                '["javascript:alert(1)", "https://vendor.example/advisory"]',
                "CVE-2025-12345",
            ),
        )

    generator = ReportGenerator(storage)
    report = generator.build(program_id)
    markdown = generator.render(program_id, "markdown")
    html = generator.render(program_id, "html")

    assert len(report["intelligence_matches"]) == 2
    reviewed = next(
        item for item in report["intelligence_matches"] if item["cve_id"]
    )
    assert reviewed["status"] == "VALIDATED"
    assert reviewed["is_confirmed"] is False
    assert "Human review completed." == reviewed["reviewer_note"]
    assert reviewed["advisory"]["source_metadata"]["cve_org_state"] == "PUBLISHED"
    assert reviewed["remediation"]["summary"]
    assert reviewed["system_status"] == AnalysisStatus.POTENTIAL.value
    cwe_match = next(
        item for item in report["intelligence_matches"] if item["cwe_id"]
    )
    assert cwe_match["prevention"]
    assert cwe_match["advisory"]["references"][0].startswith(
        "https://cwe.mitre.org/"
    )
    assert "CVE-2025-12345" in markdown
    assert "Remediation:" in markdown
    assert "Prevention:" in markdown
    assert "Official CVSS" in markdown
    assert "ARES priority estimate" in markdown
    assert "CVE-2025-12345" in html
    assert "Prevent" in html
    assert "not CVSS" in html
    assert "not automatically confirmed" in html
    assert 'href="javascript:' not in html
    assert "<javascript:alert" not in markdown
