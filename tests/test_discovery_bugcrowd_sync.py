"""Focused tests for safe Bugcrowd synchronization behavior."""

import json
from pathlib import Path
from types import SimpleNamespace

import ares.secrets
from ares.discovery.service import DiscoveryService
from ares.storage import Storage


def test_redacted_scope_is_imported_as_unavailable(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        ares.secrets, "SecretStore",
        lambda: SimpleNamespace(get=lambda _name: "Token secret"),
    )

    class FakeAPI:
        def __init__(self, _token):
            pass

        def list_engagements(self, *, limit):
            return (SimpleNamespace(
                external_id="redacted-1", name="Paused Program", code="paused",
                state="in_progress_paused", engagement_type="bug_bounty",
                updated_at=None, created_at=None, tagline=None,
                safe_harbor_status=None, industry=None,
            ),)

        def get_engagement_scope(self, _engagement_id):
            return {
                "engagement_id": "redacted-1", "vrt_version": "1.14",
                "last_updated_at": None,
                "in_scope": [{"type": "website", "value": "REDACTED"}],
                "out_of_scope": [{"type": "website", "value": "admin.example.com"}],
                "vrt_exclusions": [],
            }

    monkeypatch.setattr("ares.discovery.api.BugcrowdResearcherAPI", FakeAPI)
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()

    result = DiscoveryService(storage).sync_bugcrowd()[0]
    assert result.status == "success"
    program = DiscoveryService(storage).search_programs(platform="bugcrowd")[0]
    assert program["status"] == "scope_unavailable"
    assert json.loads(program["in_scope_json"]) == []
    assert json.loads(program["out_of_scope_json"]) == []


def test_bug_crowd_sync_does_not_remove_unseen_programs(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        ares.secrets, "SecretStore",
        lambda: SimpleNamespace(get=lambda _name: "Token secret"),
    )

    class FakeAPI:
        records = []
        def __init__(self, _token):
            pass
        def list_engagements(self, *, limit):
            return tuple(self.records)
        def get_engagement_scope(self, engagement_id):
            return {
                "engagement_id": engagement_id, "vrt_version": "1.14",
                "last_updated_at": None,
                "in_scope": [{"type": "website", "value": "app.example.com"}],
                "out_of_scope": [], "vrt_exclusions": [],
            }

    monkeypatch.setattr("ares.discovery.api.BugcrowdResearcherAPI", FakeAPI)
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    FakeAPI.records = [SimpleNamespace(
        external_id="seen-1", name="Seen", code="seen", state="in_progress",
        engagement_type="bug_bounty", updated_at=None, created_at=None,
        tagline=None, safe_harbor_status=None, industry=None,
    )]
    discovery = DiscoveryService(storage)
    assert discovery.sync_bugcrowd()[0].inserted == 1

    FakeAPI.records = []
    second = discovery.sync_bugcrowd()[0]
    assert second.status == "success"
    program = discovery.search_programs(platform="bugcrowd")[0]
    assert program["status"] == "active"


def test_unpublished_scope_clears_previously_imported_targets(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        ares.secrets, "SecretStore",
        lambda: SimpleNamespace(get=lambda _name: "Token secret"),
    )

    class FakeAPI:
        scope = {
            "engagement_id": "scope-change", "vrt_version": "1.14",
            "last_updated_at": None,
            "in_scope": [{"type": "website", "value": "app.example.com"}],
            "out_of_scope": [{"type": "website", "value": "admin.example.com"}],
            "vrt_exclusions": [],
        }

        def __init__(self, _token):
            pass

        def list_engagements(self, *, limit):
            return (SimpleNamespace(
                external_id="scope-change", name="Scope Change", code="scope-change",
                state="in_progress", engagement_type="bug_bounty", updated_at=None,
                created_at=None, tagline=None, safe_harbor_status=None, industry=None,
            ),)

        def get_engagement_scope(self, _engagement_id):
            return self.scope

    monkeypatch.setattr("ares.discovery.api.BugcrowdResearcherAPI", FakeAPI)
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    discovery = DiscoveryService(storage)

    assert discovery.sync_bugcrowd()[0].inserted == 1
    program = discovery.search_programs(platform="bugcrowd")[0]
    with storage.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM scopes WHERE program_id=?", (program["id"],)
        ).fetchone()[0] == 2

    FakeAPI.scope = None
    result = discovery.sync_bugcrowd()[0]
    assert result.status == "success"
    refreshed = discovery.get_program(program["id"])
    assert refreshed["status"] == "scope_unavailable"
    assert json.loads(refreshed["in_scope_json"]) == []
    assert json.loads(refreshed["out_of_scope_json"]) == []
    with storage.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM scopes WHERE program_id=?", (program["id"],)
        ).fetchone()[0] == 0


def test_redacted_scope_clears_previously_imported_targets(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        ares.secrets, "SecretStore",
        lambda: SimpleNamespace(get=lambda _name: "Token secret"),
    )

    class FakeAPI:
        scope = {
            "engagement_id": "scope-redacted", "vrt_version": "1.14",
            "last_updated_at": None,
            "in_scope": [{"type": "website", "value": "app.example.com"}],
            "out_of_scope": [], "vrt_exclusions": [],
        }

        def __init__(self, _token):
            pass

        def list_engagements(self, *, limit):
            return (SimpleNamespace(
                external_id="scope-redacted", name="Redacted Scope", code="redacted",
                state="in_progress", engagement_type="bug_bounty", updated_at=None,
                created_at=None, tagline=None, safe_harbor_status=None, industry=None,
            ),)

        def get_engagement_scope(self, _engagement_id):
            return self.scope

    monkeypatch.setattr("ares.discovery.api.BugcrowdResearcherAPI", FakeAPI)
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    discovery = DiscoveryService(storage)
    assert discovery.sync_bugcrowd()[0].inserted == 1
    program = discovery.search_programs(platform="bugcrowd")[0]

    FakeAPI.scope = {
        "engagement_id": "scope-redacted", "vrt_version": "1.14",
        "last_updated_at": None,
        "in_scope": [{"type": "website", "value": "REDACTED"}],
        "out_of_scope": [], "vrt_exclusions": [],
    }
    assert discovery.sync_bugcrowd()[0].status == "success"
    refreshed = discovery.get_program(program["id"])
    assert refreshed["status"] == "scope_unavailable"
    assert json.loads(refreshed["in_scope_json"]) == []
    with storage.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM scopes WHERE program_id=?", (program["id"],)
        ).fetchone()[0] == 0
