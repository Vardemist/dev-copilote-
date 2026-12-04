from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analysis import AnalysisService
from .phase3.scope import ScopeManager
from .storage import Storage


WORKFLOW_STEPS = ("preflight", "analysis", "report")
MISSION_STEPS = ("preflight", "asset_inventory", "analysis", "report")
MAX_WORKFLOW_HISTORY = 500


class WorkflowError(RuntimeError):
    """Raised when a controlled workflow cannot safely proceed."""


class WorkflowService:
    """Manual, local-only orchestration of existing defensive capabilities."""

    def __init__(
        self,
        storage: Storage,
        *,
        report_dir: Path | None = None,
        analysis: AnalysisService | None = None,
        asset_discovery: Any | None = None,
    ) -> None:
        self.storage = storage
        self.report_dir = (
            report_dir or storage.db_path.parent / "reports"
        ).expanduser().resolve()
        self.analysis = analysis or AnalysisService(storage)
        if asset_discovery is None:
            from .phase3.assets import AssetDiscovery
            asset_discovery = AssetDiscovery(storage)
        self.asset_discovery = asset_discovery

    def run(
        self,
        program_id: int,
        *,
        report_format: str = "markdown",
        output: Path | None = None,
        discover_assets: bool = False,
    ) -> dict[str, Any]:
        if report_format not in {"json", "markdown"}:
            raise ValueError("Workflow report format must be json or markdown")
        if output is not None:
            destination = output.expanduser().resolve()
        else:
            destination = None

        program, fingerprint = self._preflight(program_id)
        now = _now()
        steps = MISSION_STEPS if discover_assets else WORKFLOW_STEPS
        plan = {
            "version": 2 if discover_assets else 1,
            "steps": list(steps),
            "execution": "manual",
            "network_actions": (
                "passive_dns_and_certificate_transparency"
                if discover_assets else "none"
            ),
            "active_target_probes": False,
            "report_format": report_format,
        }
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO workflow_runs("
                "program_id, status, plan_json, scope_fingerprint, created_at, updated_at"
                ") VALUES (?, 'running', ?, ?, ?, ?)",
                (
                    program_id,
                    json.dumps(plan, sort_keys=True),
                    fingerprint,
                    now,
                    now,
                ),
            )
            run_id = int(cursor.lastrowid)
            for step in steps:
                connection.execute(
                    "INSERT INTO workflow_steps(workflow_id, step_key, status) "
                    "VALUES (?, ?, 'pending')",
                    (run_id, step),
                )

        self.storage.audit(
            program=program["name"],
            tool="workflow",
            authorization_verified=1,
            result=f"workflow_started:{run_id}",
        )
        analysis_run_id: int | None = None
        report_path: Path | None = None
        inventory_result: Any | None = None
        try:
            self._complete_step(run_id, "preflight", {
                "program_id": program_id,
                "scope_fingerprint": fingerprint,
                "approved_scope_rules": program["scope_rules"],
            })

            if discover_assets:
                self._start_step(run_id, "asset_inventory")
                inventory = self.asset_discovery.discover(
                    program_id,
                    include_dns=True,
                    include_certificates=True,
                )
                inventory_result = inventory
                self._complete_step(
                    run_id,
                    "asset_inventory",
                    {
                        "discovered_count": len(inventory.discovered),
                        "issues": [
                            {
                                "target": issue.target,
                                "source": issue.source,
                                "error": issue.error,
                            }
                            for issue in inventory.issues
                        ],
                        "assets": list(inventory.discovered),
                        "active_target_probes": 0,
                    },
                )

            self._start_step(run_id, "analysis")
            analysis_result = self.analysis.run(program_id)
            analysis_run_id = analysis_result.run_id
            self._complete_step(
                run_id,
                "analysis",
                {
                    "analysis_run_id": analysis_run_id,
                    "summary": analysis_result.report.get("summary", {}),
                    "report_hash": analysis_result.report.get("report_hash"),
                },
            )

            self._start_step(run_id, "report")
            if destination is None:
                suffix = "json" if report_format == "json" else "md"
                destination = self.report_dir / (
                    f"ares-workflow-{run_id}.{suffix}"
                )
            report_path = self.analysis.save_report(
                analysis_run_id, report_format, destination
            )
            if inventory_result is not None:
                inventory_summary = {
                    "discovered_count": len(inventory_result.discovered),
                    "assets": list(inventory_result.discovered),
                    "issues": [
                        {
                            "target": issue.target,
                            "source": issue.source,
                            "error": issue.error,
                        }
                        for issue in inventory_result.issues
                    ],
                    "active_target_probes": 0,
                }
                if report_format == "json":
                    report_document = json.loads(report_path.read_text(encoding="utf-8"))
                    report_document["mission"] = {
                        "asset_inventory": inventory_summary,
                        "active_target_probes": 0,
                    }
                    report_path.write_text(
                        json.dumps(report_document, indent=2, ensure_ascii=False) + "\\n",
                        encoding="utf-8",
                    )
                else:
                    asset_lines = [
                        "",
                        "## Passive asset inventory",
                        "",
                        f"Discovered assets: {inventory_summary['discovered_count']}",
                        "",
                        "Active target probes: 0",
                    ]
                    for asset in inventory_summary["assets"]:
                        asset_lines.append(
                            f"- {asset.get('asset', 'unknown')} "
                            f"({'in scope' if asset.get('in_scope') else 'out of scope'})"
                        )
                    for issue in inventory_summary["issues"]:
                        asset_lines.append(
                            f"- Lookup issue for {issue['target']} ({issue['source']}): {issue['error']}"
                        )
                    with report_path.open("a", encoding="utf-8") as stream:
                        stream.write("\\n".join(asset_lines) + "\\n")
            report_hash = hashlib.sha256(
                report_path.read_bytes()
            ).hexdigest()
            self._complete_step(
                run_id,
                "report",
                {
                    "path": str(report_path),
                    "sha256": report_hash,
                    "format": report_format,
                },
            )
            completed_at = _now()
            with self.storage.connect() as connection:
                connection.execute(
                    "UPDATE workflow_runs SET status='completed', report_path=?, "
                    "report_hash=?, updated_at=? WHERE id=? AND status='running'",
                    (str(report_path), report_hash, completed_at, run_id),
                )
            self.storage.audit(
                program=program["name"],
                tool="workflow",
                authorization_verified=1,
                result=f"workflow_completed:{run_id}",
            )
            return self.get_run(run_id)
        except Exception as exc:
            failed_at = _now()
            with self.storage.connect() as connection:
                connection.execute(
                    "UPDATE workflow_steps SET status='failed', completed_at=?, "
                    "error=? WHERE workflow_id=? AND status='running'",
                    (failed_at, type(exc).__name__, run_id),
                )
                connection.execute(
                    "UPDATE workflow_runs SET status='failed', error=?, updated_at=? "
                    "WHERE id=? AND status='running'",
                    (type(exc).__name__, failed_at, run_id),
                )
            self.storage.audit(
                program=program["name"],
                tool="workflow",
                authorization_verified=0,
                result=f"workflow_failed:{run_id}:{type(exc).__name__}",
            )
            raise WorkflowError(
                f"Workflow {run_id} failed during an existing local processing step"
            ) from exc

    def list_runs(
        self, *, program_id: int | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= MAX_WORKFLOW_HISTORY:
            raise ValueError(
                f"Workflow history limit must be between 1 and {MAX_WORKFLOW_HISTORY}"
            )
        query = "SELECT * FROM workflow_runs"
        parameters: list[object] = []
        if program_id is not None:
            query += " WHERE program_id=?"
            parameters.append(program_id)
        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)
        with self.storage.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]

    def get_run(self, run_id: int) -> dict[str, Any]:
        with self.storage.connect() as connection:
            run = connection.execute(
                "SELECT * FROM workflow_runs WHERE id=?", (run_id,)
            ).fetchone()
            if run is None:
                raise ValueError(f"Unknown workflow run id: {run_id}")
            steps = connection.execute(
                "SELECT step_key, status, started_at, completed_at, "
                "result_json, error FROM workflow_steps "
                "WHERE workflow_id=? ORDER BY id",
                (run_id,),
            ).fetchall()
        result = dict(run)
        result["plan"] = json.loads(result.pop("plan_json"))
        result["steps"] = [
            {
                **{key: row[key] for key in (
                    "step_key", "status", "started_at", "completed_at", "error"
                )},
                "result": json.loads(row["result_json"]),
            }
            for row in steps
        ]
        return result

    def _preflight(
        self, program_id: int
    ) -> tuple[dict[str, Any], str]:
        with self.storage.connect() as connection:
            program_row = connection.execute(
                "SELECT id, name, status, visibility, invitation_valid FROM programs WHERE id=?",
                (program_id,),
            ).fetchone()
            if program_row is None:
                raise ValueError(f"Unknown program id: {program_id}")
            scope_rows = connection.execute(
                "SELECT rule, rule_type, allowed FROM scopes WHERE program_id=? "
                "ORDER BY rule_type, rule",
                (program_id,),
            ).fetchall()
        if program_row["status"] != "active":
            raise WorkflowError("Workflow denied: program is not active")
        if program_row["visibility"] == "private" and not program_row["invitation_valid"]:
            raise WorkflowError("Workflow denied: private program invitation is not verified")
        included_rules = [
            row for row in scope_rows
            if row["rule_type"] == "included" and row["allowed"]
        ]
        if not included_rules:
            raise WorkflowError("Workflow denied: no approved included scope rule")
        scope = ScopeManager(self.storage)
        approval = scope.approval(program_id)
        if approval is None or not approval["policy_reviewed"]:
            raise WorkflowError("Workflow denied: program policy is not approved")
        target = str(included_rules[0]["rule"])
        decision = scope.check(
            program_id, target, action="passive_recon", active=False
        )
        if not decision.allowed:
            raise WorkflowError(
                f"Workflow denied by current scope controls: {decision.reason}"
            )
        program = dict(program_row)
        program["scope_rules"] = [
            {
                "rule": str(row["rule"]),
                "rule_type": str(row["rule_type"]),
                "allowed": bool(row["allowed"]),
            }
            for row in scope_rows
        ]
        return program, str(approval["scope_fingerprint"])

    def _start_step(self, run_id: int, step: str) -> None:
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "UPDATE workflow_steps SET status='running', started_at=? "
                "WHERE workflow_id=? AND step_key=? AND status='pending'",
                (_now(), run_id, step),
            )
            if cursor.rowcount != 1:
                raise WorkflowError(f"Workflow step {step!r} is not pending")

    def _complete_step(
        self, run_id: int, step: str, result: dict[str, Any]
    ) -> None:
        with self.storage.connect() as connection:
            connection.execute(
                "UPDATE workflow_steps SET status='completed', "
                "started_at=COALESCE(started_at, ?), completed_at=?, result_json=? "
                "WHERE workflow_id=? AND step_key=? AND status IN ('pending','running')",
                (
                    _now(),
                    _now(),
                    json.dumps(result, ensure_ascii=False, sort_keys=True),
                    run_id,
                    step,
                ),
            )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
