from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ares.learning import LearningError, LearningService
from ares.storage import Storage


def _program(storage: Storage) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        cursor = connection.execute(
            "INSERT INTO programs(name, platform, status, created_at, updated_at) "
            "VALUES ('Learning test', 'local', 'active', ?, ?)",
            (now, now),
        )
    return int(cursor.lastrowid)


def test_feedback_is_persisted_but_unvalidated_feedback_is_not_learned(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    assert storage.migrate() == 13
    program_id = _program(storage)
    service = LearningService(storage)

    saved = service.add_feedback(
        program_id,
        "false_positive",
        origin="analyst",
        details={"observation_id": "obs_demo"},
    )
    assert saved["validation_level"] == "unvalidated"
    result = service.recommendations(program_id)
    assert result["validated_feedback_count"] == 0
    assert result["validated_feedback_by_type"] == {}
    assert result["safety"]["actions_executed"] is False


def test_only_explicitly_human_validated_feedback_informs_suggestions(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    service = LearningService(storage)

    service.add_feedback(
        program_id, "false_positive", origin="analyst",
        details={"note": "Reviewed"}, human_validated=True,
    )
    service.add_feedback(
        program_id, "severity_correction", origin="analyst",
        details={"note": "Not reviewed"}, human_validated=False,
    )
    result = service.recommendations(program_id)

    assert result["validated_feedback_count"] == 1
    assert result["validated_feedback_by_type"] == {"false_positive": 1}
    assert [item["key"] for item in result["suggestions"]] == [
        "run_local_analysis", "review_false_positive_patterns"
    ]


def test_recommendations_use_latest_local_analysis_snapshot(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    with storage.connect() as connection:
        connection.execute(
            "INSERT INTO intelligence_runs(program_id, operation, started_at, status) "
            "VALUES (?, 'analysis:run', ?, 'success')",
            (program_id, datetime.now(timezone.utc).isoformat()),
        )
        run_id = int(connection.execute("SELECT last_insert_rowid()").fetchone()[0])
        report = {"summary": {"observations": 4, "conflicts": 2}}
        report_json = json.dumps(report, sort_keys=True, separators=(",", ":"))
        report_hash = hashlib.sha256(report_json.encode("utf-8")).hexdigest()
        connection.execute(
            "INSERT INTO analysis_run_snapshots("
            "run_id, program_id, report_json, report_hash, created_at"
            ") VALUES (?, ?, ?, ?, ?)",
            (
                run_id, program_id, report_json, report_hash,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
    result = LearningService(storage).recommendations(program_id)
    assert result["analysis_run_id"] == run_id
    assert [item["key"] for item in result["suggestions"]] == [
        "review_conflicting_evidence"
    ]
    assert all(
        item["action_required"] == "human_decision"
        for item in result["suggestions"]
    )


def test_feedback_rejects_unknown_program_and_oversized_details(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    service = LearningService(storage)

    with pytest.raises(LearningError, match="Unknown program"):
        service.add_feedback(999, "analyst_note", origin="analyst")

    program_id = _program(storage)
    with pytest.raises(LearningError, match="8 KiB"):
        service.add_feedback(
            program_id, "analyst_note", origin="analyst",
            details={"note": "x" * 9000},
        )


def test_learning_cli_parser_supports_feedback_and_recommendations():
    from ares.cli import build_parser

    parser = build_parser()
    add = parser.parse_args([
        "learning", "feedback", "add", "3", "false_positive",
        "--origin", "analyst", "--confirm-human-review",
    ])
    listing = parser.parse_args(["learning", "feedback", "list", "--program-id", "3"])
    recommend = parser.parse_args(["learning", "recommend", "3"])

    assert (add.learning_command, add.feedback_command, add.program_id) == (
        "feedback", "add", 3
    )
    assert add.human_validated is True
    assert listing.feedback_command == "list"
    assert (recommend.learning_command, recommend.program_id) == ("recommend", 3)



def test_recommendations_ignore_analysis_snapshot_with_invalid_hash(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    with storage.connect() as connection:
        connection.execute(
            "INSERT INTO intelligence_runs(program_id, operation, started_at, status) "
            "VALUES (?, 'analysis:run', ?, 'success')",
            (program_id, datetime.now(timezone.utc).isoformat()),
        )
        run_id = int(connection.execute("SELECT last_insert_rowid()").fetchone()[0])
        connection.execute(
            "INSERT INTO analysis_run_snapshots("
            "run_id, program_id, report_json, report_hash, created_at"
            ") VALUES (?, ?, ?, 'tampered-hash', ?)",
            (
                run_id, program_id, json.dumps({"summary": {"observations": 99}}),
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    result = LearningService(storage).recommendations(program_id)
    assert result["analysis_summary"] is None
    assert result["suggestions"][0]["key"] == "verify_analysis_snapshot_integrity"
