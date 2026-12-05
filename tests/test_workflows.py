from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ares.phase3.scope import ScopeManager
from ares.storage import Storage
from ares.workflows import WorkflowError, WorkflowService


def _program(storage: Storage, *, approved: bool = True) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with storage.connect() as connection:
        cursor = connection.execute(
            "INSERT INTO programs(name, platform, policy_url, status, visibility, "
            "created_at, updated_at) VALUES ('Workflow test', 'independent', "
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
            "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
            "VALUES (?, 'https://blocked.example.test', 'excluded', 0, 'test', ?)",
            (program_id, now),
        )
    if approved:
        ScopeManager(storage).authorize_program(
            program_id,
            policy_reviewed=True,
            active_allowed=False,
            note="Reviewed for local workflow tests",
        )
    return program_id


def test_workflow_requires_approved_current_scope(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage, approved=False)
    service = WorkflowService(storage, report_dir=tmp_path / "reports")

    with pytest.raises(WorkflowError, match="policy is not approved"):
        service.run(program_id)

    assert service.list_runs(program_id=program_id) == []


def test_workflow_runs_local_steps_and_writes_integrity_hashed_report(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    service = WorkflowService(storage, report_dir=tmp_path / "reports")

    result = service.run(program_id)

    assert result["status"] == "completed"
    assert [step["step_key"] for step in result["steps"]] == [
        "preflight", "analysis", "report"
    ]
    assert all(step["status"] == "completed" for step in result["steps"])
    scope_snapshot = result["steps"][0]["result"]["approved_scope_rules"]
    assert {item["rule_type"] for item in scope_snapshot} == {"included", "excluded"}
    report = Path(result["report_path"])
    assert report.is_file()
    assert hashlib.sha256(report.read_bytes()).hexdigest() == result["report_hash"]
    assert "summary" in result["steps"][1]["result"]
    assert service.get_run(result["id"])["status"] == "completed"


def test_workflow_rechecks_scope_fingerprint_before_execution(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    with storage.connect() as connection:
        connection.execute(
            "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
            "VALUES (?, 'other.example.test', 'excluded', 0, 'test', 'now')",
            (program_id,),
        )
    service = WorkflowService(storage, report_dir=tmp_path / "reports")

    with pytest.raises(WorkflowError, match="scope controls"):
        service.run(program_id)


def test_workflow_history_limit_is_bounded(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    service = WorkflowService(storage)

    with pytest.raises(ValueError, match="history limit"):
        service.list_runs(limit=501)



def test_workflow_cli_parser_exposes_manual_commands():
    from ares.cli import build_parser

    parser = build_parser()
    run = parser.parse_args(["workflow", "run", "7", "--format", "json"])
    listing = parser.parse_args(["workflow", "list", "--program-id", "7"])
    show = parser.parse_args(["workflow", "show", "12"])

    assert (run.workflow_command, run.program_id, run.format) == ("run", 7, "json")
    assert (listing.workflow_command, listing.program_id) == ("list", 7)
    assert (show.workflow_command, show.run_id) == ("show", 12)


def test_workflow_can_opt_in_to_passive_asset_inventory(tmp_path: Path):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    calls = []

    class FakeAssetDiscovery:
        def discover(self, requested_program_id, *, include_dns, include_certificates):
            calls.append((requested_program_id, include_dns, include_certificates))
            return type(
                "Inventory",
                (),
                {
                    "discovered": ({"asset": "example.test", "in_scope": True},),
                    "issues": (),
                },
            )()

    service = WorkflowService(
        storage,
        report_dir=tmp_path / "reports",
        asset_discovery=FakeAssetDiscovery(),
    )

    result = service.run(program_id, discover_assets=True)

    assert calls == [(program_id, True, True)]
    assert result["plan"]["network_actions"] == "passive_dns_and_certificate_transparency"
    assert result["plan"]["active_target_probes"] is False
    assert [step["step_key"] for step in result["steps"]] == [
        "preflight", "asset_inventory", "analysis", "report"
    ]
    inventory = result["steps"][1]["result"]
    assert inventory["discovered_count"] == 1
    assert inventory["active_target_probes"] == 0
    report_text = Path(result["report_path"]).read_text(encoding="utf-8")
    assert "Passive asset inventory" in report_text
    assert "example.test" in report_text


def test_mission_cli_requires_explicit_passive_discovery_flag():
    from ares.cli import build_parser

    parser = build_parser()
    plan = parser.parse_args(["mission", "plan", "7"])
    run = parser.parse_args(["mission", "run", "7", "--confirm-passive-discovery"])

    assert (plan.mission_command, plan.program_id) == ("plan", 7)
    assert run.confirm_passive_discovery is True


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"status": "paused"}, "program is not active"),
        ({"visibility": "private", "invitation_valid": 0}, "invitation is not verified"),
    ],
)
def test_workflow_fails_closed_for_inactive_or_uninvited_programs(
    tmp_path: Path, updates: dict[str, object], message: str
):
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    program_id = _program(storage)
    assignments = ", ".join(f"{key}=?" for key in updates)
    with storage.connect() as connection:
        connection.execute(
            f"UPDATE programs SET {assignments} WHERE id=?",
            (*updates.values(), program_id),
        )

    service = WorkflowService(storage, report_dir=tmp_path / "reports")
    with pytest.raises(WorkflowError, match=message):
        service.run(program_id)

    assert service.list_runs(program_id=program_id) == []
