from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from ares.adaptive import AdaptiveError, AdaptiveService
from ares.storage import Storage


@pytest.fixture
def storage(tmp_path):
    database = Storage(tmp_path / "ares.db")
    assert database.migrate() == 13
    return database


def test_monitor_is_disabled_by_default_and_requires_watchlist(storage):
    service = AdaptiveService(storage)

    assert service.monitor_status()["enabled"] is False
    assert service.run_cve_monitor()["status"] == "empty_watchlist"

    service.watch_keyword("nginx")
    assert service.run_cve_monitor()["status"] == "disabled"


def test_watchlist_is_case_insensitive_and_bounded(storage):
    service = AdaptiveService(storage)

    service.watch_keyword("nginx")
    service.watch_keyword("NGINX")
    assert service.monitor_status()["watchlist"] == ["nginx"]

    service.watch_keyword("nginx", remove=True)
    assert service.monitor_status()["watchlist"] == []


def test_monitor_stores_public_alert_as_unvalidated_experience(storage, monkeypatch):
    record = SimpleNamespace(
        cve_id="CVE-2026-12345",
        published_at="2026-12-01",
        modified_at="2026-12-02",
        cvss_score=8.1,
        cvss_severity="HIGH",
        known_exploited=False,
        fetched_at="2026-12-04T00:00:00+00:00",
    )

    class FakeIntelligenceService:
        def __init__(self, _storage):
            self.known = set()

        def cached_cves(self):
            return [{"cve_id": value} for value in self.known]

        def search_cves(self, keyword, *, limit):
            assert keyword == "nginx"
            assert limit == 100
            self.known.add(record.cve_id)
            return (record,)

    monkeypatch.setattr("ares.adaptive.IntelligenceService", FakeIntelligenceService)
    service = AdaptiveService(storage)
    service.watch_keyword("nginx")

    result = service.run_cve_monitor(force=True)

    assert result["status"] == "success"
    assert result["target_actions"] == 0
    assert len(result["alerts"]) == 1
    experiences = service.list_experiences(limit=10)
    assert len(experiences) == 1
    assert experiences[0]["experience_type"] == "cve_monitor_alert"
    assert experiences[0]["validated"] is False


def test_experience_validation_and_evidence_limits(storage):
    service = AdaptiveService(storage)

    saved = service.add_experience(
        "analyst_observation",
        "Cross-check the evidence",
        evidence={"source": "manual-review"},
        human_validated=True,
    )
    assert saved["validated"] is True
    assert len(service.list_experiences(validated_only=True)) == 1

    with pytest.raises(AdaptiveError, match="8 KiB"):
        service.add_experience(
            "analyst_observation",
            "Oversized evidence",
            evidence={"payload": "x" * 9000},
        )


def test_recommendation_performance_uses_only_validated_human_feedback(storage):
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as db:
        db.execute(
            "INSERT INTO learning_feedback(feedback_type, origin, validation_level, "
            "payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                "recommendation_feedback",
                "analyst",
                "human_validated",
                json.dumps({
                    "human_validated": True,
                    "recommendation_key": "review_conflicts",
                    "assessment": "helpful",
                }),
                now,
            ),
        )
        db.execute(
            "INSERT INTO learning_feedback(feedback_type, origin, validation_level, "
            "payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                "recommendation_feedback",
                "analyst",
                "unvalidated",
                json.dumps({
                    "human_validated": False,
                    "recommendation_key": "review_conflicts",
                    "assessment": "incorrect",
                }),
                now,
            ),
        )

    result = AdaptiveService(storage).recommendation_performance()

    assert result["total_reviewed"] == 1
    assert result["totals"] == {"helpful": 1, "not_helpful": 0, "incorrect": 0}
    assert result["by_recommendation"][0]["positive_rate"] == 1.0


def test_training_creates_candidate_and_human_approval_never_activates_it(storage):
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as db:
        for index in range(20):
            label = "helpful" if index % 2 == 0 else "not_helpful"
            payload = {
                "human_validated": True,
                "recommendation_key": f"recommendation-{index % 2}",
                "assessment": label,
            }
            db.execute(
                "INSERT INTO learning_feedback(feedback_type, origin, validation_level, "
                "payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (
                    "recommendation_feedback",
                    "analyst",
                    "human_validated",
                    json.dumps(payload),
                    now,
                ),
            )

    service = AdaptiveService(storage)
    trained = service.train_recommendation_model()

    assert trained["status"] == "candidate_created"
    assert trained["human_review_required"] is True
    assert trained["model_used_for_recommendations"] is False

    with storage.connect() as db:
        model = db.execute(
            "SELECT id FROM model_versions WHERE version = ?",
            (trained["model"]["version"],),
        ).fetchone()
    model_id = int(model["id"])
    approved = service.approve_candidate_model(model_id, confirmed=True)

    assert approved["status"] == "approved"
    assert approved["active"] is False
    with storage.connect() as db:
        row = db.execute(
            "SELECT status, activated_at FROM model_versions WHERE id = ?",
            (model_id,),
        ).fetchone()
    assert row["status"] == "approved"
    assert row["activated_at"] is None


def test_monitor_alerts_when_an_existing_advisory_is_updated(storage, monkeypatch):
    record = SimpleNamespace(
        cve_id="CVE-2026-12345",
        published_at="2026-12-01",
        modified_at="2026-12-04",
        cvss_score=9.1,
        cvss_severity="CRITICAL",
        known_exploited=True,
        fetched_at="2026-12-04T12:00:00+00:00",
    )

    class FakeIntelligenceService:
        def __init__(self, _storage):
            self.cache = [{
                "cve_id": record.cve_id,
                "modified_at": "2026-12-02",
            }]

        def cached_cves(self):
            return list(self.cache)

        def search_cves(self, _keyword, *, limit):
            self.cache = [{
                "cve_id": record.cve_id,
                "modified_at": record.modified_at,
            }]
            return (record,)

    monkeypatch.setattr("ares.adaptive.IntelligenceService", FakeIntelligenceService)
    service = AdaptiveService(storage)
    service.watch_keyword("nginx")

    result = service.run_cve_monitor(force=True)

    assert result["status"] == "success"
    assert len(result["alerts"]) == 1
    assert result["alerts"][0]["change_type"] == "updated"
    assert result["alerts"][0]["previous_modified_at"] == "2026-12-02"
