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

    def history(
        self, program_id: int, *, limit: int = 10
    ) -> dict[str, Any]:
        if isinstance(program_id, bool) or program_id < 1:
            raise LearningError("program_id must be a positive integer")
        if isinstance(limit, bool) or not 1 <= limit <= 50:
            raise LearningError("history limit must be between 1 and 50")

        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT id, name FROM programs WHERE id=?", (program_id,)
            ).fetchone()
            if program is None:
                raise LearningError(f"Unknown program id: {program_id}")
            rows = connection.execute(
                "SELECT run_id, report_json, report_hash, created_at "
                "FROM analysis_run_snapshots WHERE program_id=? "
                "ORDER BY run_id DESC LIMIT ?",
                (program_id, limit),
            ).fetchall()

        runs: list[dict[str, Any]] = []
        invalid_count = 0
        for row in rows:
            encoded = str(row["report_json"])
            digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            if digest != row["report_hash"]:
                invalid_count += 1
                runs.append({
                    "run_id": int(row["run_id"]),
                    "created_at": row["created_at"],
                    "integrity": "invalid",
                    "summary": None,
                })
                continue
            report = _decode_snapshot(encoded)
            raw_summary = report.get("summary", {})
            summary = raw_summary if isinstance(raw_summary, dict) else {}
            runs.append({
                "run_id": int(row["run_id"]),
                "created_at": row["created_at"],
                "integrity": "verified",
                "summary": {
                    "observations": _safe_count(summary.get("observations")),
                    "conflicts": _safe_count(summary.get("conflicts")),
                    "correlations": _safe_count(summary.get("correlations")),
                    "relations": _safe_count(summary.get("relations")),
                    "retrieved_documents": _safe_count(
                        summary.get("retrieved_documents")
                    ),
                },
            })

        verified = [item for item in runs if item["integrity"] == "verified"]
        chronological = list(reversed(verified))
        trend: dict[str, Any] = {
            "runs_considered": len(verified),
            "invalid_snapshots": invalid_count,
            "observations": "insufficient_history",
            "conflicts": "insufficient_history",
            "conflicts_persist": False,
        }
        if len(chronological) >= 2:
            first = chronological[0]["summary"]
            latest = chronological[-1]["summary"]
            observation_delta = latest["observations"] - first["observations"]
            conflict_delta = latest["conflicts"] - first["conflicts"]
            trend.update({
                "observations": _trend_direction(observation_delta),
                "observation_delta": observation_delta,
                "conflicts": _trend_direction(conflict_delta),
                "conflict_delta": conflict_delta,
                "conflicts_persist": (
                    invalid_count == 0
                    and len(runs) >= 2
                    and all(
                        item["summary"]["conflicts"] > 0
                        for item in list(reversed(runs))[-min(3, len(runs)):]
                    )
                ),
            })

        return {
            "program": {"id": int(program["id"]), "name": program["name"]},
            "limit": limit,
            "runs": runs,
            "trend": trend,
        }

    def recommendations(
        self, program_id: int, *, history_limit: int = 10
    ) -> dict[str, Any]:
        if isinstance(program_id, bool) or program_id < 1:
            raise LearningError("program_id must be a positive integer")
        history = self.history(program_id, limit=history_limit)
        runs = history["runs"]
        latest = runs[0] if runs else None

        with self.storage.connect() as connection:
            feedback_rows = connection.execute(
                "SELECT id, feedback_type, payload_json, created_at "
                "FROM learning_feedback "
                "WHERE validation_level='human_validated' "
                "AND CASE WHEN json_valid(payload_json) "
                "THEN json_extract(payload_json, '$.program_id') END = ? "
                "ORDER BY id DESC LIMIT 500",
                (program_id,),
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
                # add_feedback stores caller details at the payload root.
                assessment = payload.get("assessment")
                if assessment not in {"helpful", "not_helpful", "incorrect"}:
                    assessment = None
                validated_feedback.append({
                    "id": int(row["id"]),
                    "feedback_type": row["feedback_type"],
                    "assessment": assessment,
                    "created_at": row["created_at"],
                })

        suggestions: list[dict[str, Any]] = []
        analysis_summary: dict[str, Any] | None = None
        analysis_run_id: int | None = None
        freshness: dict[str, Any] = {
            "status": "missing",
            "age_days": None,
            "created_at": None,
        }
        if latest is None:
            suggestions.append({
                "key": "run_local_analysis",
                "priority": "normal",
                "reason": "Aucun rapport d'analyse locale n'est encore enregistré.",
                "basis": "absence_of_analysis_snapshot",
                "action_required": "human_decision",
            })
        elif latest["integrity"] != "verified":
            suggestions.append({
                "key": "verify_analysis_snapshot_integrity",
                "priority": "high",
                "reason": (
                    "L'empreinte du dernier rapport est invalide ; ses données "
                    "ne sont pas utilisées pour les recommandations."
                ),
                "basis": f"analysis_run:{latest['run_id']}:hash_mismatch",
                "action_required": "human_decision",
            })
            freshness["status"] = "unverified"
            analysis_run_id = latest["run_id"]
        else:
            analysis_run_id = latest["run_id"]
            analysis_summary = latest["summary"]
            freshness = _freshness(latest["created_at"])
            observations = analysis_summary["observations"]
            conflicts = analysis_summary["conflicts"]
            basis = f"analysis_run:{analysis_run_id}"
            if freshness["status"] == "stale":
                suggestions.append({
                    "key": "refresh_analysis",
                    "priority": "normal",
                    "reason": (
                        f"Le dernier rapport date de {freshness['age_days']} jour(s) ; "
                        "une nouvelle analyse locale permettrait de vérifier si le contexte a évolué."
                    ),
                    "basis": basis,
                    "action_required": "human_decision",
                })
            if observations == 0:
                suggestions.append({
                    "key": "review_observation_sources",
                    "priority": "normal",
                    "reason": "Le dernier rapport ne contient aucune observation.",
                    "basis": basis,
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
                    "basis": basis,
                    "action_required": "human_decision",
                })
            if observations and not conflicts:
                suggestions.append({
                    "key": "validate_high_value_observations",
                    "priority": "normal",
                    "reason": (
                        f"{observations} observation(s) sont disponibles ; "
                        "vérifier leurs preuves et leur statut avant toute conclusion."
                    ),
                    "basis": basis,
                    "action_required": "human_decision",
                })

        trend = history["trend"]
        if trend["conflicts_persist"]:
            suggestions.append({
                "key": "investigate_recurring_conflicts",
                "priority": "high",
                "reason": (
                    "Des conflits apparaissent dans plusieurs analyses successives ; "
                    "un examen humain des sources et de leur chronologie est conseillé."
                ),
                "basis": "verified_analysis_history",
                "action_required": "human_decision",
            })
        if trend["observations"] == "increasing":
            suggestions.append({
                "key": "review_new_observation_volume",
                "priority": "normal",
                "reason": (
                    "Le volume d'observations augmente dans l'historique vérifié ; "
                    "contrôler les nouvelles entrées et leur provenance."
                ),
                "basis": "verified_analysis_history",
                "action_required": "human_decision",
            })

        feedback_counts: dict[str, int] = {}
        assessment_counts: dict[str, int] = {}
        for item in validated_feedback:
            kind = item["feedback_type"]
            feedback_counts[kind] = feedback_counts.get(kind, 0) + 1
            assessment = item["assessment"]
            if assessment:
                assessment_counts[assessment] = (
                    assessment_counts.get(assessment, 0) + 1
                )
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
        if feedback_counts.get("recommendation_feedback", 0):
            negative_assessments = (
                assessment_counts.get("not_helpful", 0)
                + assessment_counts.get("incorrect", 0)
            )
            if negative_assessments:
                reason = (
                    f"{negative_assessments} retour(s) humain(s) validé(s) "
                    "jugent certaines recommandations peu utiles ou incorrectes."
                )
                priority = "high" if assessment_counts.get("incorrect", 0) else "normal"
            else:
                reason = (
                    f"{feedback_counts['recommendation_feedback']} retour(s) "
                    "validé(s) sur les recommandations sont disponibles pour revue."
                )
                priority = "normal"
            suggestions.append({
                "key": "review_recommendation_quality",
                "priority": priority,
                "reason": reason,
                "basis": "validated_human_feedback",
                "action_required": "human_decision",
            })

        verified_runs = trend["runs_considered"]
        if latest is None or latest["integrity"] != "verified":
            confidence = "low"
        elif verified_runs >= 3 and trend["invalid_snapshots"] == 0:
            confidence = "high"
        elif verified_runs >= 2 and trend["invalid_snapshots"] == 0:
            confidence = "medium"
        else:
            confidence = "low"

        return {
            "program": history["program"],
            "analysis_run_id": analysis_run_id,
            "analysis_summary": analysis_summary,
            "analysis_freshness": freshness,
            "analysis_trend": trend,
            "validated_feedback_count": len(validated_feedback),
            "validated_feedback_by_type": feedback_counts,
            "validated_recommendation_assessments": assessment_counts,
            "recommendation_confidence": {
                "level": confidence,
                "basis": (
                    "Number and integrity of available analysis snapshots; "
                    "this is not a probability that a finding is true."
                ),
            },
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




def _trend_direction(delta: int) -> str:
    if delta > 0:
        return "increasing"
    if delta < 0:
        return "decreasing"
    return "stable"


def _freshness(created_at: str) -> dict[str, Any]:
    try:
        timestamp = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        age_seconds = (datetime.now(timezone.utc) - timestamp.astimezone(timezone.utc)).total_seconds()
        if age_seconds < 0:
            return {"status": "unknown", "age_days": None, "created_at": created_at}
        age_days = int(age_seconds // 86400)
        return {
            "status": "stale" if age_days > 30 else "current",
            "age_days": age_days,
            "created_at": created_at,
        }
    except (AttributeError, TypeError, ValueError):
        return {"status": "unknown", "age_days": None, "created_at": created_at}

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
