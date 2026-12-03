import json
import sqlite3
from pathlib import Path

from ares.cli import main
from ares.discovery.connectors import platform_connectors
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

    assert database.migrate() == 2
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
