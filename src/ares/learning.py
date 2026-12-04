from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from .storage import Storage


FEEDBACK_TYPES = {
    "false_positive",
    "severity_correction",
    "recommendation_feedback",
    "analyst_note",
}
MAX_FEEDBACK_BYTES = 8 * 1024


class LearningError(ValueError):
    """Raised when learning feedback or recommendation input is invalid."""


class LearningService:
    """Persistent, human-gated feedback and deterministic local recommendations.

    This service stores feedback as data only. It never changes scope, permissions,
    security policy, model weights, or execution state.
    """

    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def add_feedback(
        self,
        program_id: int,
        feedback_type: str,
        *,
        origin: str,
        details: dict[str, Any] | None = None,
        human_validated: bool = False,
    ) -> dict[str, Any]:
        if isinstance(program_id, bool) or program_id < 1:
            raise LearningError("program_id must be a positive integer")
        if feedback_type not in FEEDBACK_TYPES:
            raise LearningError(
                "Unsupported feedback type; choose one of: "
                + ", ".join(sorted(FEEDBACK_TYPES))
            )
        if not isinstance(origin, str) or not origin.strip() or len(origin) > 120:
            raise LearningError("origin must contain 1 to 120 characters")
        if not isinstance(human_validated, bool):
            raise LearningError("human_validated must be a boolean")
        payload = details if details is not None else {}
        if not isinstance(payload, dict):
            raise LearningError("feedback details must be a JSON object")
        payload = dict(payload)
        payload["program_id"] = program_id
        payload["human_validated"] = human_validated
        try:
            encoded = json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise LearningError("feedback details must be JSON-serializable") from exc
        if len(encoded.encode("utf-8")) > MAX_FEEDBACK_BYTES:
            raise LearningError("feedback details exceed the 8 KiB limit")

        now = _now()
        level = "human_validated" if human_validated else "unvalidated"
        with self.storage.connect() as connection:
            if connection.execute(
                "SELECT 1 FROM programs WHERE id=?", (program_id,)
            ).fetchone() is None:
                raise LearningError(f"Unknown program id: {program_id}")
            cursor = connection.execute(
                "INSERT INTO learning_feedback("
                "feedback_type, origin, validation_level, payload_json, created_at"
                ") VALUES (?, ?, ?, ?, ?)",
                (feedback_type, origin.strip(), level, encoded, now),
            )
            feedback_id = int(cursor.lastrowid)
        self.storage.audit(
            program=str(program_id),
            tool="learning:feedback",
            authorization_verified=0,
            result=(
                f"feedback_recorded:{feedback_id}:"
                f"{'human_validated' if human_validated else 'unvalidated'}"
            ),
        )
        return {
            "id": feedback_id,
            "program_id": program_id,
            "feedback_type": feedback_type,
            "origin": origin.strip(),
            "validation_level": level,
            "created_at": now,
        }

    def list_feedback(
        self, *, program_id: int | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        _validate_limit(limit)
        query = (
            "SELECT id, feedback_type, origin, validation_level, payload_json, created_at "
            "FROM learning_feedback"
        )
        parameters: list[object] = []
        if program_id is not None:
            if isinstance(program_id, bool) or program_id < 1:
                raise LearningError("program_id must be a positive integer")
            query += (
                " WHERE CASE WHEN json_valid(payload_json) "
                "THEN json_extract(payload_json, '$.program_id') END = ?"
            )
            parameters.append(program_id)
        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)
        with self.storage.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        results = []
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                payload = {"invalid_payload": True}
            results.append({
                "id": row["id"],
                "feedback_type": row["feedback_type"],
                "origin": row["origin"],
                "validation_level": row["validation_level"],
                "details": payload,
                "created_at": row["created_at"],
            })
        return results

    def recommendations(self, program_id: int) -> dict[str, Any]:
        if isinstance(program_id, bool) or program_id < 1:
            raise LearningError("program_id must be a positive integer")
        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT id, name, status FROM programs WHERE id=?", (program_id,)
            ).fetchone()
            if program is None:
                raise LearningError(f"Unknown program id: {program_id}")
            snapshot = connection.execute(
                "SELECT s.run_id, s.report_json, s.report_hash, s.created_at "
                "FROM analysis_run_snapshots s "
                "WHERE s.program_id=? ORDER BY s.run_id DESC LIMIT 1",
                (program_id,),
            ).fetchone()
            feedback_rows = connection.execute(
                "SELECT id, feedback_type, payload_json FROM learning_feedback "
                "WHERE validation_level='human_validated' ORDER BY id DESC LIMIT 500"
            ).fetchall()

        validated_feedback: list[dict[str, Any]] = []
        for row in feedback_rows:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            if (
                isinstance(payload, dict)
                and payload.get("program_id") == program_id
                and payload.get("human_validated") is True
            ):
                validated_feedback.append({
                    "id": row["id"],
                    "feedback_type": row["feedback_type"],
                })

        suggestions: list[dict[str, Any]] = []
        analysis_summary: dict[str, Any] | None = None
        analysis_run_id: int | None = None
        if snapshot is None:
            suggestions.append({
                "key": "run_local_analysis",
                "priority": "normal",
                "reason": "Aucun rapport d'analyse locale n'est encore enregistré.",
                "basis": "absence_of_analysis_snapshot",
                "action_required": "human_decision",
            })
        else:
            analysis_run_id = int(snapshot["run_id"])
            snapshot_text = str(snapshot["report_json"])
            snapshot_hash = hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()
            if snapshot_hash != snapshot["report_hash"]:
                suggestions.append({
                    "key": "verify_analysis_snapshot_integrity",
                    "priority": "high",
                    "reason": (
                        "L'empreinte du dernier rapport d'analyse est invalide ; "
                        "ses données sont ignorées."
                    ),
                    "basis": f"analysis_run:{analysis_run_id}:hash_mismatch",
                    "action_required": "human_decision",
                })
            else:
                report = _decode_snapshot(snapshot_text)
                raw_summary = report.get("summary", {})
                analysis_summary = raw_summary if isinstance(raw_summary, dict) else {}
                observations = _safe_count(analysis_summary.get("observations"))
                conflicts = _safe_count(analysis_summary.get("conflicts"))
                if observations == 0:
                    suggestions.append({
                        "key": "review_observation_sources",
                        "priority": "normal",
                        "reason": "Le dernier rapport ne contient aucune observation.",
                        "basis": f"analysis_run:{analysis_run_id}",
                        "action_required": "human_decision",
                    })
                if conflicts:
                    suggestions.append({
                        "key": "review_conflicting_evidence",
                        "priority": "high",
                        "reason": (
                            f"Le dernier rapport signale {conflicts} conflit(s) "
                            "à examiner manuellement."
                        ),
                        "basis": f"analysis_run:{analysis_run_id}",
                        "action_required": "human_decision",
                    })
                if observations and not conflicts:
                    suggestions.append({
                        "key": "validate_high_value_observations",
                        "priority": "normal",
                        "reason": (
                            f"{observations} observation(s) sont disponibles ; "
                            "vérifier leur preuve et leur statut avant toute conclusion."
                        ),
                        "basis": f"analysis_run:{analysis_run_id}",
                        "action_required": "human_decision",
                    })

        feedback_counts: dict[str, int] = {}
        for item in validated_feedback:
            kind = item["feedback_type"]
            feedback_counts[kind] = feedback_counts.get(kind, 0) + 1
        if feedback_counts.get("false_positive", 0):
            suggestions.append({
                "key": "review_false_positive_patterns",
                "priority": "normal",
                "reason": (
                    f"{feedback_counts['false_positive']} retour(s) humain(s) "
                    "validé(s) signalent de faux positifs."
                ),
                "basis": "validated_human_feedback",
                "action_required": "human_decision",
            })
        if feedback_counts.get("severity_correction", 0):
            suggestions.append({
                "key": "review_severity_calibration",
                "priority": "normal",
                "reason": (
                    f"{feedback_counts['severity_correction']} correction(s) "
                    "de sévérité validée(s) sont disponibles pour revue."
                ),
                "basis": "validated_human_feedback",
                "action_required": "human_decision",
            })

        return {
            "program": {"id": int(program["id"]), "name": program["name"]},
            "analysis_run_id": analysis_run_id,
            "analysis_summary": analysis_summary,
            "validated_feedback_count": len(validated_feedback),
            "validated_feedback_by_type": feedback_counts,
            "suggestions": suggestions,
            "autonomy": "advisory_only",
            "safety": {
                "scope_modified": False,
                "permissions_modified": False,
                "security_policy_modified": False,
                "actions_executed": False,
                "human_approval_required": True,
            },
        }


def _decode_snapshot(encoded: str) -> dict[str, Any]:
    try:
        value = json.loads(encoded)
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _safe_count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _validate_limit(limit: int) -> None:
    if isinstance(limit, bool) or not 1 <= limit <= 500:
        raise LearningError("history limit must be between 1 and 500")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
