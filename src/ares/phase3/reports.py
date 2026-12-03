from __future__ import annotations

import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..storage import Storage
from .evidence import EvidenceManager


REPORT_FORMATS = frozenset({"json", "markdown", "html"})


class ReportGenerator:
    """Render local program findings; reports are never submitted automatically."""

    def __init__(
        self, storage: Storage, evidence: EvidenceManager | None = None
    ) -> None:
        self.storage = storage
        self.evidence = evidence or EvidenceManager(storage)

    def build(self, program_id: int) -> dict[str, Any]:
        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT id, name, platform, policy_url FROM programs WHERE id=?",
                (program_id,),
            ).fetchone()
            if program is None:
                raise ValueError(f"Unknown program id: {program_id}")
            findings = connection.execute(
                "SELECT f.*, a.asset AS asset FROM findings f "
                "LEFT JOIN assets a ON a.id=f.asset_id "
                "WHERE f.program_id=? ORDER BY f.id",
                (program_id,),
            ).fetchall()
        return {
            "program": {
                "id": program["id"],
                "name": program["name"],
                "platform": program["platform"],
                "policy_url": program["policy_url"],
            },
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "findings": [
                self._finding(dict(row)) for row in findings
            ],
            "submission": {
                "status": "not_submitted",
                "note": "ARES does not submit reports automatically.",
            },
        }

    def render(self, program_id: int, format: str) -> str:
        normalized = format.casefold()
        if normalized not in REPORT_FORMATS:
            raise ValueError(f"Unsupported report format: {format}")
        report = self.build(program_id)
        if normalized == "json":
            return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
        if normalized == "markdown":
            return _render_markdown(report)
        return _render_html(report)

    def save(self, program_id: int, format: str, path: Path) -> Path:
        normalized = format.casefold()
        if normalized not in REPORT_FORMATS:
            raise ValueError(f"Unsupported report format: {format}")
        destination = path.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        content = self.render(program_id, normalized)
        destination.write_text(content, encoding="utf-8")
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO reports(finding_id, format, path, created_at) "
                "VALUES (NULL, ?, ?, ?)",
                (
                    normalized,
                    str(destination),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
        return destination

    def _finding(self, row: dict[str, Any]) -> dict[str, Any]:
        finding_id = int(row["id"])
        try:
            rationale = json.loads(row.get("risk_rationale") or "[]")
        except (json.JSONDecodeError, TypeError):
            rationale = []
        risk = {
            "estimated_severity": row.get("severity"),
            "score": row.get("risk_score"),
            "level": row.get("risk_level") or row.get("severity"),
            "rationale": rationale,
            "is_confirmed": False,
            "status": "potential",
            "record_status": row.get("status", "draft"),
            "interpretation": (
                "ARES does not verify exploitability; manual validation is required."
            ),
        }
        return {
            "id": row.get("finding_key") or str(finding_id),
            "asset": row.get("asset"),
            "summary": row.get("title"),
            "category": row.get("category") or "unspecified",
            "description": row.get("description") or row.get("title"),
            "evidence": self.evidence.list_for_finding(finding_id),
            "severity": risk,
            "confidence": row.get("confidence"),
            "detection_method": row.get("detection_method"),
            "recommendation": row.get("recommendation"),
        }


def _render_markdown(report: dict[str, Any]) -> str:
    program = report["program"]
    lines = [
        f"# Security observations: {_md(program['name'])}",
        "",
        f"- Program: {_md(program['name'])}",
        f"- Platform: {_md(program['platform'])}",
        f"- Generated: {_md(report['generated_at'])}",
        "- Submission: not submitted",
        "",
    ]
    for finding in report["findings"]:
        severity = finding["severity"]
        lines.extend(
            [
                f"## {_md(finding['summary'])}",
                "",
                f"- Asset: `{_md(finding['asset'] or 'unknown')}`",
                f"- Category: {_md(finding['category'])}",
                f"- Estimated severity: {severity['estimated_severity']} "
                f"(risk {severity['level']}, score {severity['score']})",
                f"- Confidence: {_md(finding['confidence'])}",
                f"- Detection: {_md(finding['detection_method'])}",
                f"- Status: {_md(severity['status'])}; not a confirmed vulnerability",
                "",
                _md(finding["description"]),
                "",
                f"Recommendation: {_md(finding['recommendation'])}",
                "",
                "Evidence:",
            ]
        )
        for item in finding["evidence"]:
            value = json.dumps(item["value"], ensure_ascii=False, sort_keys=True)
            lines.append(f"- `{_md(item['kind'])}` from `{_md(item['source'])}`: `{_md(value)}`")
        if not finding["evidence"]:
            lines.append("- No evidence recorded.")
        lines.append("")
    if not report["findings"]:
        lines.extend(["No findings are currently recorded.", ""])
    return "\n".join(lines)


def _render_html(report: dict[str, Any]) -> str:
    program = report["program"]
    sections = []
    for finding in report["findings"]:
        evidence = "".join(
            "<li><strong>"
            + html.escape(str(item["kind"]))
            + "</strong> from <code>"
            + html.escape(str(item["source"]))
            + "</code>: <pre>"
            + html.escape(
                json.dumps(item["value"], ensure_ascii=False, sort_keys=True)
            )
            + "</pre></li>"
            for item in finding["evidence"]
        ) or "<li>No evidence recorded.</li>"
        severity = finding["severity"]
        sections.append(
            "<section><h2>"
            + html.escape(str(finding["summary"]))
            + "</h2><dl><dt>Asset</dt><dd><code>"
            + html.escape(str(finding["asset"] or "unknown"))
            + "</code></dd><dt>Category</dt><dd>"
            + html.escape(str(finding["category"]))
            + "</dd><dt>Estimated severity</dt><dd>"
            + html.escape(str(severity["estimated_severity"]))
            + " ("
            + html.escape(str(severity["level"]))
            + ", score "
            + html.escape(str(severity["score"]))
            + ")</dd><dt>Confidence</dt><dd>"
            + html.escape(str(finding["confidence"]))
            + "</dd><dt>Detection</dt><dd>"
            + html.escape(str(finding["detection_method"]))
            + "</dd></dl><p>"
            + html.escape(str(finding["description"]))
            + "</p><p><strong>Recommendation:</strong> "
            + html.escape(str(finding["recommendation"]))
            + "</p><p>Estimated risk only; not a confirmed vulnerability.</p>"
            + "<h3>Evidence</h3><ul>"
            + evidence
            + "</ul></section>"
        )
    body = "".join(sections) or "<p>No findings are currently recorded.</p>"
    return (
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>ARES report - "
        + html.escape(str(program["name"]))
        + "</title><body><h1>Security observations: "
        + html.escape(str(program["name"]))
        + "</h1><p>Generated: "
        + html.escape(str(report["generated_at"]))
        + "</p><p>Not submitted automatically.</p>"
        + body
        + "</body></html>"
    )


def _md(value: object) -> str:
    return (
        str(value if value is not None else "unknown")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("\n", " ")
    )
