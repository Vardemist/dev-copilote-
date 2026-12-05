import json
import sqlite3
from pathlib import Path

from ares.cli import build_parser, main
from ares.discovery.connectors import platform_connectors
from ares.discovery.models import FeedValidationError, parse_feed
from ares.discovery.service import DiscoveryService
from ares.storage import SCHEMA, Storage


def _feed(path: Path, programs: list[dict]) -> None:
    path.write_text(json.dumps({"programs": programs}), encoding="utf-8")


def _program(**overrides) -> dict:
    data = {
        "external_id": "acme-public",
        "name": "Acme Security",
        "company": "Acme",
        "platform": "hackerone",
        "official_url": "https://hackerone.com/acme",
        "description": "Public vulnerability disclosure program",
        "status": "active",
        "program_type": "bug_bounty",
        "visibility": "public",
        "reward_type": "bounty",
        "min_reward": "100 USD",
        "max_reward": "5000 USD",
        "in_scope": ["https://app.acme.example"],
        "out_of_scope": ["*.internal.acme.example"],
        "access_conditions": "Follow published policy",
    }
    return data | overrides


def test_local_feed_discovery_deduplicates_and_persists(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    item = _program()
    _feed(feed_path, [item, item | {"name": "Duplicate"}])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)

    results = discovery.sync_all(source_id)

    assert results[0].status == "success"
    assert (results[0].discovered, results[0].inserted) == (1, 1)
    programs = discovery.search_programs("acme")
    assert len(programs) == 1
    program = programs[0]
    assert program["visibility"] == "public"
    assert program["provenance"] == str(feed_path.resolve())
    assert json.loads(program["in_scope_json"]) == ["https://app.acme.example"]
    assert len(discovery.program_history(program["id"])) == 1


def test_refresh_updates_changed_fields_but_preserves_missing_data(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)

    _feed(feed_path, [_program(description="Updated description", in_scope=None)])
    result = discovery.sync_all(source_id)[0]

    assert result.updated == 1
    program = discovery.search_programs("Acme")[0]
    assert program["description"] == "Updated description"
    assert json.loads(program["in_scope_json"]) == ["https://app.acme.example"]
    assert len(discovery.program_history(program["id"])) == 2


def test_scope_changes_are_recorded_and_reported(tmp_path: Path, capsys):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)

    _feed(
        feed_path,
        [_program(in_scope=["https://new.acme.example"], access_conditions="New rules")],
    )
    result = discovery.sync_all(source_id)[0]

    assert result.scope_changes == 1
    assert discovery.program_history(1)[0]["change_type"] == "scope_changed"
    from ares.cli import _print_sync_results

    _print_sync_results([result])
    assert "IMPORTANT:" in capsys.readouterr().out


def test_invalid_refresh_preserves_last_good_program(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)

    feed_path.write_text("{invalid", encoding="utf-8")
    result = discovery.sync_all(source_id)[0]

    assert result.status == "failed"
    assert discovery.search_programs("Acme")[0]["name"] == "Acme Security"
    assert discovery.list_sources()[0]["last_status"] == "failed"


def test_private_program_is_not_assumed_invited(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "private.json"
    _feed(feed_path, [_program(visibility="private", invitation_valid=False)])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)

    discovery.sync_all(source_id)

    record = discovery.search_programs("Acme")[0]
    assert record["visibility"] == "private"
    assert record["invitation_valid"] == 0


def test_feed_cannot_claim_a_verified_private_invitation(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "private.json"
    _feed(feed_path, [_program(visibility="private", invitation_valid=True)])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)

    result = discovery.sync_all(source_id)[0]

    assert result.status == "failed"
    assert not discovery.search_programs()


def test_complete_feed_marks_missing_program_without_deleting_it(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)

    feed_path.write_text(
        json.dumps({"complete_snapshot": True, "programs": []}), encoding="utf-8"
    )
    result = discovery.sync_all(source_id)[0]

    assert result.updated == 1
    program = discovery.search_programs("Acme")[0]
    assert program["status"] == "not_listed"
    assert program["invitation_valid"] == 0
    assert len(discovery.program_history(program["id"])) == 2


def test_identical_feed_is_not_reprocessed(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)

    result = discovery.sync_all(source_id)[0]

    assert result.status == "success"
    assert result.discovered == result.inserted == result.updated == 0
    assert len(discovery.program_history(1)) == 1


def test_unverified_platform_connectors_are_disabled():
    connectors = platform_connectors()
    assert {connector.name for connector in connectors} == {
        "hackerone",
        "bugcrowd",
        "intigriti",
    }
    assert all(not connector.enabled for connector in connectors)
    assert len({type(connector) for connector in connectors}) == 3


def test_feed_deduplicates_external_ids_without_folding_url_paths():
    feed = parse_feed(
        [
            _program(
                external_id="same-id",
                official_url="https://example.org/program/one",
            ),
            _program(
                external_id="same-id",
                official_url="https://example.org/program/two",
            ),
            _program(
                external_id="upper",
                official_url="https://example.org/Case",
            ),
            _program(
                external_id="lower",
                official_url="https://example.org/case",
            ),
        ],
        source_name="test",
        provenance="test",
    )

    assert len(feed.programs) == 3


def test_program_storage_keeps_case_sensitive_url_paths_distinct(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(
        feed_path,
        [
            _program(external_id="upper", official_url="https://example.org/Case"),
            _program(external_id="lower", official_url="https://example.org/case"),
        ],
    )
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)

    result = discovery.sync_all(source_id)[0]

    assert result.discovered == result.inserted == 2
    assert len(discovery.search_programs("Acme")) == 2


def test_url_with_password_only_is_rejected():
    try:
        parse_feed(
            [_program(official_url="https://:password@example.org/program")],
            source_name="test",
            provenance="test",
        )
    except FeedValidationError as exc:
        assert "without credentials" in str(exc)
    else:
        raise AssertionError("Credential-bearing URL was accepted")


def test_refresh_matches_same_url_when_external_id_changes(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program(external_id="old-id")])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)

    _feed(feed_path, [_program(external_id="new-id")])
    result = discovery.sync_all(source_id)[0]

    assert result.inserted == 0
    assert result.updated == 1
    assert len(discovery.search_programs("Acme")) == 1
    assert discovery.search_programs("Acme")[0]["external_id"] == "new-id"


def test_migration_preserves_existing_phase1_programs(tmp_path: Path):
    database_path = tmp_path / "phase1.db"
    with sqlite3.connect(database_path) as connection:
        connection.executescript(SCHEMA)
        connection.execute("PRAGMA user_version = 1")
        connection.execute(
            "INSERT INTO programs(name, platform, policy_url, created_at, updated_at) "
            "VALUES ('Existing', 'independent', 'https://example.org/policy', 'old', 'old')"
        )

    database = Storage(database_path)

    assert database.migrate() == 13
    with database.connect() as connection:
        row = connection.execute(
            "SELECT name, visibility, program_key FROM programs"
        ).fetchone()
    assert row["name"] == "Existing"
    assert row["visibility"] == "unknown"
    assert row["program_key"] == "legacy:1"

    feed_path = tmp_path / "existing.json"
    _feed(
        feed_path,
        [
            _program(
                name="Existing",
                company=None,
                platform="independent",
                official_url="https://example.org/policy",
                external_id=None,
            )
        ],
    )
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    result = discovery.sync_all(source_id)[0]
    assert result.inserted == 0
    assert result.updated == 1
    assert len(discovery.search_programs("Existing")) == 1


def test_failed_attempt_is_throttled_but_not_marked_successful(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    feed_path.write_text("{invalid", encoding="utf-8")

    result = discovery.sync_all(source_id)[0]

    assert result.status == "failed"
    config = discovery.config()
    assert "last_attempt_at" in config
    assert "last_successful_sync_at" not in config
    assert discovery.run_if_due() == []
    assert len(discovery.history()) == 1


def test_startup_sync_is_immediate_and_respects_pause(tmp_path: Path):
    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])
    discovery = DiscoveryService(database)
    discovery.register_local_feed(feed_path)
    discovery.set_interval(168)
    discovery.set_paused(True)

    assert discovery.run_on_startup() == []
    assert not discovery.history()

    discovery.set_paused(False)
    first = discovery.run_on_startup()
    second = discovery.run_on_startup()

    assert first[0].inserted == 1
    assert second[0].status == "success"
    assert sum(record["status"] == "success" for record in discovery.history()) == 2


def test_start_command_defaults_to_running_scheduler_and_allows_one_shot():
    parser = build_parser()

    assert parser.parse_args(["start"]).watch_sync is True
    assert parser.parse_args(["start", "--once"]).watch_sync is False

def test_program_cli_discovers_lists_and_controls_sync(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))
    feed_path = tmp_path / "programs.json"
    _feed(feed_path, [_program()])

    assert main(["programs", "discover", "--file", str(feed_path)]) == 0
    assert "discovered=1 new=1" in capsys.readouterr().out
    assert main(["programs", "search", "Acme"]) == 0
    assert "Acme Security" in capsys.readouterr().out
    assert main(["sync", "config", "--interval-hours", "8"]) == 0
    assert "'interval_hours': '8'" in capsys.readouterr().out
    assert main(["sync", "pause"]) == 0
    assert "paused" in capsys.readouterr().out
    assert main(["sync", "resume"]) == 0
    assert "resumed" in capsys.readouterr().out


def test_program_cli_reports_failed_import(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))
    feed_path = tmp_path / "invalid.json"
    feed_path.write_text("{invalid", encoding="utf-8")

    assert main(["programs", "discover", "--file", str(feed_path)]) == 1
    assert "failed" in capsys.readouterr().out


def test_program_cli_does_not_report_disabled_sources_as_success(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))

    assert main(["programs", "discover"]) == 1
    output = capsys.readouterr().out
    assert output.count(": disabled") == 3


def test_bugcrowd_api_sync_imports_programs_and_scope(monkeypatch, tmp_path: Path):
    from types import SimpleNamespace
    import ares.secrets
    import ares.discovery.service as discovery_module

    database = Storage(tmp_path / "ares.db")
    database.migrate()
    monkeypatch.setattr(ares.secrets, "SecretStore", lambda: SimpleNamespace(
        get=lambda name: "Token test-secret"
    ))

    class FakeAPI:
        def __init__(self, token):
            assert token == "Token test-secret"
        def list_engagements(self, *, limit):
            assert limit == 500
            return (SimpleNamespace(
                external_id="bc-1", name="Example Bugcrowd", code="example",
                state="in_progress", engagement_type="bug_bounty", updated_at="2026-12-04T10:00:00Z",
                created_at="2026-11-01T10:00:00Z", tagline="Test program",
                safe_harbor_status="active", industry="Technology",
            ),)
        def get_engagement_scope(self, engagement_id):
            assert engagement_id == "bc-1"
            return {
                "engagement_id": "bc-1", "vrt_version": "1.14",
                "last_updated_at": "2026-12-04T10:00:00Z",
                "in_scope": [{"type": "website", "value": "app.example.com"}],
                "out_of_scope": [{"type": "website", "value": "admin.example.com"}],
                "vrt_exclusions": [{"id": "xss", "notes": "Conditional"}],
            }
    monkeypatch.setattr(discovery_module, "now_utc", discovery_module.now_utc)
    monkeypatch.setattr("ares.discovery.api.BugcrowdResearcherAPI", FakeAPI)

    result = DiscoveryService(database).sync_bugcrowd()[0]
    assert result.status == "success"
    assert (result.discovered, result.inserted) == (1, 1)
    program = DiscoveryService(database).search_programs(platform="bugcrowd")[0]
    assert program["status"] == "active"
    assert program["source_connector"] == "bugcrowd-api"
    assert json.loads(program["in_scope_json"]) == ["app.example.com"]
    assert json.loads(program["out_of_scope_json"]) == ["admin.example.com"]
    assert "vrt_exclusions" in program["access_conditions"]
    with database.connect() as connection:
        rules = connection.execute(
            "SELECT rule, rule_type, allowed FROM scopes WHERE program_id=?",
            (program["id"],),
        ).fetchall()
    assert {(row["rule"], row["rule_type"], row["allowed"]) for row in rules} == {
        ("app.example.com", "included", 1),
        ("admin.example.com", "excluded", 0),
    }


def test_bugcrowd_scope_unavailable_is_not_authorizable(monkeypatch, tmp_path: Path):
    from types import SimpleNamespace
    import ares.secrets
    import ares.discovery.service as discovery_module

    database = Storage(tmp_path / "ares.db")
    database.migrate()
    monkeypatch.setattr(ares.secrets, "SecretStore", lambda: SimpleNamespace(get=lambda name: "Token secret"))
    class FakeAPI:
        def __init__(self, token): pass
        def list_engagements(self, *, limit):
            return (SimpleNamespace(
                external_id="bc-2", name="No Scope Yet", code="no-scope", state="in_progress",
                engagement_type="bug_bounty", updated_at=None, created_at=None,
                tagline=None, safe_harbor_status=None, industry=None,
            ),)
        def get_engagement_scope(self, engagement_id): return None
    monkeypatch.setattr("ares.discovery.api.BugcrowdResearcherAPI", FakeAPI)
    result = DiscoveryService(database).sync_bugcrowd()[0]
    assert result.status == "success"
    program = DiscoveryService(database).search_programs(platform="bugcrowd")[0]
    assert program["status"] == "scope_unavailable"
    assert json.loads(program["in_scope_json"]) == []
    assert json.loads(program["out_of_scope_json"]) == []
    assert "Scope is unpublished" in program["access_conditions"]
    with database.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM scopes WHERE program_id=?", (program["id"],)
        ).fetchone()[0] == 0


def test_cli_accepts_bugcrowd_api_sync():
    args = build_parser().parse_args(["programs", "api-sync", "bugcrowd"])
    assert args.programs_command == "api-sync"
    assert args.platform == "bugcrowd"


def test_bugcrowd_unknown_visibility_requires_explicit_access_confirmation(tmp_path: Path):
    from ares.phase3.scope import ScopeError, ScopeManager

    database = Storage(tmp_path / "ares.db")
    database.migrate()
    feed_path = tmp_path / "bugcrowd.json"
    _feed(feed_path, [_program(
        external_id="bc-access", platform="bugcrowd",
        official_url="https://bugcrowd.com/example", visibility="unknown",
        in_scope=["app.example.com"], out_of_scope=[],
    )])
    discovery = DiscoveryService(database)
    source_id = discovery.register_local_feed(feed_path)
    discovery.sync_all(source_id)
    manager = ScopeManager(database)

    try:
        manager.authorize_program(
            1, policy_reviewed=True, note="Reviewed official program policy"
        )
    except ScopeError as exc:
        assert "unknown-visibility" in str(exc)
    else:
        raise AssertionError("Bugcrowd access was approved without explicit confirmation")

    manager.authorize_program(
        1, policy_reviewed=True, note="Reviewed official program policy",
        invitation_verified=True,
    )
    decision = manager.check(1, "app.example.com")
    assert decision.allowed is True
