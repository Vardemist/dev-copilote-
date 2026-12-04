from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ares.discovery.service import DiscoveryService
from ares.phase3.analyzer import SecurityAnalyzer
from ares.phase3.assets import AssetDiscovery
from ares.phase3.evidence import EvidenceManager
from ares.phase3.recon import (
    AuthorizationError,
    HTTPObservation,
    ReconEngine,
    TLSObservation,
)
from ares.phase3.reports import ReportGenerator
from ares.phase3.risk import score_risk
from ares.phase3.scope import ScopeError, ScopeManager
from ares.storage import Storage


def _database(
    tmp_path: Path,
    *,
    name: str = "Example",
    visibility: str = "public",
    includes: tuple[str, ...] = ("https://example.test",),
    excludes: tuple[str, ...] = ("https://blocked.example.test",),
) -> tuple[Storage, int]:
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        cursor = connection.execute(
            "INSERT INTO programs(name, platform, policy_url, status, visibility, "
            "created_at, updated_at) VALUES (?, 'independent', ?, 'active', ?, ?, ?)",
            (name, "https://policy.example.test", visibility, now, now),
        )
        program_id = int(cursor.lastrowid)
        for rule in includes:
            connection.execute(
                "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
                "VALUES (?, ?, 'included', 1, 'test', ?)",
                (program_id, rule, now),
            )
        for rule in excludes:
            connection.execute(
                "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
                "VALUES (?, ?, 'excluded', 0, 'test', ?)",
                (program_id, rule, now),
            )
    return storage, program_id


def _approve(
    storage: Storage, program_id: int, *, active: bool = True
) -> ScopeManager:
    scope = ScopeManager(storage)
    scope.authorize_program(
        program_id,
        policy_reviewed=True,
        active_allowed=active,
        note="Reviewed the current official policy for this test program.",
    )
    return scope


def test_scope_is_default_deny_and_exclusions_take_precedence(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    scope = ScopeManager(storage)

    assert not scope.check(program_id, "https://example.test").allowed
    scope = _approve(storage, program_id)

    assert scope.check(program_id, "https://example.test").allowed
    assert not scope.check(program_id, "https://blocked.example.test").allowed
    assert not scope.check(program_id, "https://outside.test").allowed
    with storage.connect() as connection:
        audit = connection.execute(
            "SELECT result, authorization_verified FROM audit_logs "
            "WHERE tool='scope' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert audit["authorization_verified"] == 0
    assert audit["result"].startswith("deny:")


def test_scope_reapproval_required_after_imported_rules_change(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    scope = _approve(storage, program_id)
    assert scope.check(program_id, "https://example.test").allowed

    with storage.connect() as connection:
        connection.execute(
            "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
            "VALUES (?, 'new.example.test', 'excluded', 0, 'feed', 'now')",
            (program_id,),
        )

    decision = scope.check(program_id, "https://example.test")
    assert not decision.allowed
    assert "changed" in decision.reason


def test_private_program_requires_explicit_invitation_confirmation(tmp_path: Path):
    storage, program_id = _database(tmp_path, visibility="private")
    scope = ScopeManager(storage)

    with pytest.raises(ScopeError, match="invitation"):
        scope.authorize_program(
            program_id,
            policy_reviewed=True,
            note="Policy checked",
        )

    scope.authorize_program(
        program_id,
        policy_reviewed=True,
        invitation_verified=True,
        note="Policy and invitation checked",
    )
    assert scope.check(program_id, "https://example.test").allowed


def test_wildcard_url_scope_respects_scheme_path_and_apex(tmp_path: Path):
    storage, program_id = _database(
        tmp_path,
        includes=("https://*.example.test/private",),
        excludes=(),
    )
    scope = _approve(storage, program_id)

    assert scope.check(
        program_id, "https://app.example.test/private/dashboard"
    ).allowed
    assert not scope.check(
        program_id, "http://app.example.test/private/dashboard"
    ).allowed
    assert not scope.check(
        program_id, "https://app.example.test/public"
    ).allowed
    assert not scope.check(
        program_id, "https://example.test/private/dashboard"
    ).allowed


def test_url_scope_defaults_to_the_scheme_port(tmp_path: Path):
    storage, program_id = _database(
        tmp_path,
        includes=("https://example.test",),
        excludes=(),
    )
    scope = _approve(storage, program_id)

    assert scope.check(program_id, "example.test").allowed
    assert scope.check(
        program_id,
        "https://example.test/",
        action="http_head",
        active=True,
        human_approved=True,
    ).allowed
    assert not scope.check(
        program_id,
        "https://example.test:8443/",
        action="http_head",
        active=True,
        human_approved=True,
    ).allowed


def test_active_recon_requires_program_permission_and_per_operation_confirmation(
    tmp_path: Path,
):
    storage, program_id = _database(tmp_path)
    scope = _approve(storage, program_id, active=False)
    contacted: list[str] = []
    engine = ReconEngine(
        scope,
        fetcher=lambda url, _timeout: (
            contacted.append(url) or 200,
            {"server": "test"},
        ),
    )

    with pytest.raises(AuthorizationError):
        engine.headers(program_id, "https://example.test/", confirm_active=True)
    assert not contacted

    scope.authorize_program(
        program_id,
        policy_reviewed=True,
        active_allowed=True,
        note="Policy checked",
    )
    with pytest.raises(AuthorizationError):
        engine.headers(program_id, "https://example.test/")
    assert not contacted

    observation = engine.headers(
        program_id, "https://example.test/", confirm_active=True
    )
    assert observation.status_code == 200
    assert contacted == ["https://example.test/"]
    assert len(engine.observations(program_id)) == 1
    with pytest.raises(AuthorizationError, match="rate limit"):
        engine.headers(program_id, "https://example.test/", confirm_active=True)
    assert contacted == ["https://example.test/"]


def test_offline_mode_is_an_emergency_stop_for_active_requests(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    scope = _approve(storage, program_id)
    storage.set_setting("network_mode", "offline")
    contacted: list[str] = []
    engine = ReconEngine(
        scope,
        fetcher=lambda url, _timeout: (
            contacted.append(url) or 200,
            {},
        ),
    )

    with pytest.raises(AuthorizationError, match="offline"):
        engine.headers(
            program_id,
            "https://example.test/",
            confirm_active=True,
        )
    assert not contacted


def test_active_recon_rejects_out_of_scope_without_network_call(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    scope = _approve(storage, program_id)
    contacted: list[str] = []
    engine = ReconEngine(
        scope,
        fetcher=lambda url, _timeout: (
            contacted.append(url) or 200,
            {},
        ),
    )

    with pytest.raises(AuthorizationError):
        engine.headers(
            program_id,
            "https://outside.test/",
            confirm_active=True,
        )
    assert contacted == []


def test_dns_errors_are_reported_and_ct_candidates_are_scope_filtered(
    tmp_path: Path,
):
    storage, program_id = _database(
        tmp_path,
        includes=("*.example.test",),
        excludes=("blocked.example.test",),
    )
    _approve(storage, program_id)
    resolver_calls: list[str] = []

    def resolver(host: str):
        resolver_calls.append(host)
        raise socket.gaierror("temporary DNS failure")

    discovery = AssetDiscovery(
        storage,
        resolver=resolver,
        certificate_source=lambda host, _timeout: (
            "safe.example.test",
            "blocked.example.test",
            "outside.invalid",
        ),
    )
    first = discovery.discover(program_id)
    second = discovery.discover(program_id)

    assert resolver_calls == []
    assert [item["asset"] for item in first.discovered] == ["safe.example.test"]
    assert len(first.issues) == 0
    assert len(second.discovered) == 1
    assert len(discovery.list_assets(program_id)) == 1
    assert len(discovery.history(int(first.discovered[0]["id"]))) == 1


def test_dns_lookup_failure_is_visible_and_not_silently_reported_as_success(
    tmp_path: Path,
):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    discovery = AssetDiscovery(
        storage,
        resolver=lambda _host: (_ for _ in ()).throw(socket.gaierror("DNS failed")),
        certificate_source=lambda _host, _timeout: (),
    )

    result = discovery.discover(program_id, include_certificates=False)

    assert len(result.issues) == 1
    assert result.issues[0].source == "dns"
    assert "DNS failed" in result.issues[0].error


def test_offline_mode_suppresses_passive_network_discovery(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    storage.set_setting("network_mode", "offline")
    contacted: list[str] = []
    discovery = AssetDiscovery(
        storage,
        resolver=lambda host: contacted.append(host) or (),
        certificate_source=lambda host, _timeout: contacted.append(host) or (),
    )

    result = discovery.discover(program_id)

    assert not contacted
    assert len(result.discovered) == 1
    assert result.issues[0].source == "network"


def test_asset_inventory_preserves_provenance_and_deduplicates(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    discovery = AssetDiscovery(
        storage,
        resolver=lambda _host: ("203.0.113.20", "203.0.113.20"),
        certificate_source=lambda _host, _timeout: (),
    )

    first = discovery.discover(program_id, include_certificates=False)
    second = discovery.discover(program_id, include_certificates=False)

    assert len(first.discovered) == 2
    assert len(second.discovered) == 2
    assert len(discovery.list_assets(program_id)) == 2
    assert {
        row["provenance"] for row in discovery.list_assets(program_id)
    } == {"program-scope", "dns:example.test"}
    assert sum(
        len(discovery.history(int(row["id"])))
        for row in discovery.list_assets(program_id)
    ) == 2


def test_dns_address_changes_are_historic_and_reappearance_is_detected(
    tmp_path: Path,
):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    answers = iter(
        [
            ("203.0.113.20",),
            ("203.0.113.21",),
            ("203.0.113.20",),
        ]
    )
    discovery = AssetDiscovery(
        storage,
        resolver=lambda _host: next(answers),
        certificate_source=lambda _host, _timeout: (),
    )

    discovery.discover(program_id, include_certificates=False)
    discovery.discover(program_id, include_certificates=False)
    assets = discovery.list_assets(program_id)
    old_asset = next(row for row in assets if row["asset"] == "203.0.113.20")
    assert old_asset["asset_state"] == "not_seen"
    assert discovery.history(int(old_asset["id"]))[-1]["event_type"] == "no_longer_resolved"

    discovery.discover(program_id, include_certificates=False)

    old_asset = next(
        row for row in discovery.list_assets(program_id) if row["asset"] == "203.0.113.20"
    )
    assert old_asset["asset_state"] == "active"
    assert discovery.history(int(old_asset["id"]))[-1]["event_type"] == "reappeared"


def test_http_analysis_persists_findings_and_deduplicated_safe_evidence(
    tmp_path: Path,
):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    analyzer = SecurityAnalyzer(storage)
    observation = HTTPObservation(
        program_id=program_id,
        asset="https://example.test/",
        status_code=200,
        headers={
            "server": "test-server/1.2",
            "set-cookie": "must-not-be-recorded",
            "x-content-type-options": "",
        },
        technologies=("server: test-server/1.2",),
        observed_at="2026-01-01T00:00:00+00:00",
    )

    first = analyzer.analyze_http(observation)
    second = analyzer.analyze_http(observation)

    assert first.findings
    assert all(finding.status == "potential" for finding in first.findings)
    assert len(second.findings) == len(first.findings)
    records = analyzer.findings_for_program(program_id)
    assert len(records) == len(first.findings)
    evidence = EvidenceManager(storage).list_for_finding(first.findings[0].finding_id)
    assert len(evidence) == 1
    assert "set-cookie" not in json.dumps(evidence[0]["value"]).casefold()
    with storage.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == len(
            first.findings
        )


def test_unexpected_http_status_is_not_misreported_as_header_vulnerabilities(
    tmp_path: Path,
):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    result = SecurityAnalyzer(storage).analyze_http(
        HTTPObservation(
            program_id=program_id,
            asset="https://example.test/",
            status_code=405,
            headers={},
            technologies=(),
            observed_at="2026-01-01T00:00:00+00:00",
        )
    )

    assert len(result.findings) == 1
    assert result.findings[0].category == "http_response"
    assert result.findings[0].estimated_severity == "INFORMATIONAL"


def test_tls_analysis_uses_risk_assessment_without_claiming_confirmation(
    tmp_path: Path,
):
    storage, program_id = _database(tmp_path)
    _approve(storage, program_id)
    expiry = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    result = SecurityAnalyzer(storage).analyze_tls(
        TLSObservation(
            program_id=program_id,
            asset="https://example.test/",
            negotiated_version="TLSv1.1",
            certificate_expires_at=expiry,
            observed_at=datetime.now(timezone.utc).isoformat(),
        )
    )

    assert {finding.category for finding in result.findings} == {
        "tls_configuration",
        "tls_certificate",
    }
    assert all(finding.status == "potential" for finding in result.findings)
    assert any(finding.estimated_severity == "MEDIUM" for finding in result.findings)
    evidence = EvidenceManager(storage).list_for_finding(
        result.findings[0].finding_id
    )
    assert evidence[0]["kind"] == "tls_metadata"


def test_risk_score_is_explainable_and_fails_invalid_inputs():
    risk = score_risk(
        "high",
        confidence=0.8,
        exposure="public",
        impact_factor=1.2,
        program_factor=1.0,
    )

    assert risk.level == "HIGH"
    assert risk.score == 67.2
    assert any("confidence" in line.casefold() for line in risk.rationale)
    assert "not confirm" in risk.rationale[-1]
    with pytest.raises(ValueError, match="Confidence"):
        score_risk("high", confidence=1.1)


def test_report_formats_escape_html_and_never_submit(tmp_path: Path):
    storage, program_id = _database(tmp_path, name="<script>alert(1)</script>")
    _approve(storage, program_id)
    analyzer = SecurityAnalyzer(storage)
    analyzer.analyze_http(
        HTTPObservation(
            program_id=program_id,
            asset="https://example.test/",
            status_code=200,
            headers={"content-type": "text/html"},
            technologies=(),
            observed_at="2026-01-01T00:00:00+00:00",
        )
    )
    generator = ReportGenerator(storage)

    json_report = json.loads(generator.render(program_id, "json"))
    markdown_report = generator.render(program_id, "markdown")
    html_report = generator.render(program_id, "html")
    saved = generator.save(program_id, "json", tmp_path / "report.json")

    assert json_report["program"]["name"] == "<script>alert(1)</script>"
    assert json_report["submission"]["status"] == "not_submitted"
    assert "does not verify exploitability" in json_report["findings"][0]["severity"][
        "interpretation"
    ]
    assert json_report["findings"][0]["severity"]["rationale"]
    assert "Security observations" in markdown_report
    assert "&lt;script&gt;" in html_report
    assert "<script>alert(1)</script>" not in html_report
    assert json.loads(saved.read_text(encoding="utf-8"))["findings"]
    with storage.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1


def test_program_feed_refresh_keeps_discovered_assets_and_stable_ids(
    tmp_path: Path,
):
    storage = Storage(tmp_path / "sync.db")
    storage.migrate()
    feed = tmp_path / "programs.json"
    program = {
        "name": "Example",
        "platform": "independent",
        "official_url": "https://policy.example.test",
        "status": "active",
        "description": "First version",
        "in_scope": ["https://example.test"],
    }
    feed.write_text(json.dumps({"programs": [program]}), encoding="utf-8")
    service = DiscoveryService(storage)
    source_id = service.register_local_feed(feed)
    service.sync_all(source_id)
    program["description"] = "Updated description"
    feed.write_text(json.dumps({"programs": [program]}), encoding="utf-8")
    service.sync_all(source_id)
    with storage.connect() as connection:
        program_id = int(
            connection.execute("SELECT id FROM programs").fetchone()["id"]
        )
        connection.execute(
            "INSERT INTO assets(program_id, asset, asset_type, in_scope, created_at) "
            "VALUES (?, 'extra.example.test', 'subdomain', 1, 'now')",
            (program_id,),
        )
        before = {
            row["asset"]: row["id"]
            for row in connection.execute(
                "SELECT id, asset FROM assets WHERE program_id=?", (program_id,)
            )
        }

    program["description"] = "Second update"
    feed.write_text(json.dumps({"programs": [program]}), encoding="utf-8")
    service.sync_all(source_id)

    with storage.connect() as connection:
        after = {
            row["asset"]: row["id"]
            for row in connection.execute(
                "SELECT id, asset FROM assets WHERE program_id=?", (program_id,)
            )
        }
    assert after == before


def test_active_actions_require_active_mode_and_explicit_confirmation(tmp_path: Path):
    storage, program_id = _database(tmp_path)
    scope = _approve(storage, program_id, active=True)

    for action in ("http_head", "tls_handshake", "active_scan"):
        passive_decision = scope.check(
            program_id,
            "https://example.test/",
            action=action,
            active=False,
        )
        assert not passive_decision.allowed
        assert "requires active authorization" in passive_decision.reason

        unconfirmed_decision = scope.check(
            program_id,
            "https://example.test/",
            action=action,
            active=True,
            human_approved=False,
        )
        assert not unconfirmed_decision.allowed
        assert "explicit confirmation" in unconfirmed_decision.reason

        confirmed_decision = scope.check(
            program_id,
            "https://example.test/",
            action=action,
            active=True,
            human_approved=True,
        )
        assert confirmed_decision.allowed
