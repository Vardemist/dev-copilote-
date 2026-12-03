from __future__ import annotations

import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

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
            intelligence_rows = connection.execute(
                "SELECT m.*, a.asset AS asset, c.status AS cve_status, "
                "c.description AS cve_description, c.cvss_json, c.references_json, "
                "c.kev_json, c.source_metadata_json FROM intelligence_matches m "
                "LEFT JOIN assets a ON a.id=m.asset_id "
                "LEFT JOIN cve_intelligence c ON c.cve_id=m.cve_id "
                "WHERE m.program_id=? ORDER BY m.id",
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
            "intelligence_matches": [
                self._intelligence_match(dict(row)) for row in intelligence_rows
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

    def _intelligence_match(self, row: dict[str, Any]) -> dict[str, Any]:
        try:
            rationale = json.loads(row.get("rationale_json") or "[]")
            evidence = json.loads(row.get("evidence_json") or "{}")
            risk = json.loads(row.get("risk_json") or "{}")
            cvss = json.loads(row.get("cvss_json") or "{}")
            references = json.loads(row.get("references_json") or "[]")
            kev = json.loads(row.get("kev_json") or "{}")
            source_metadata = json.loads(row.get("source_metadata_json") or "{}")
        except (json.JSONDecodeError, TypeError):
            rationale, evidence, risk, cvss, references, kev, source_metadata = (
                [],
                {},
                {},
                {},
                [],
                {},
                {},
            )
        cwe = (
            evidence.get("cwe", {})
            if isinstance(evidence, dict) and isinstance(evidence.get("cwe"), dict)
            else {}
        )
        if not references and cwe.get("reference"):
            references = [cwe["reference"]]
        return {
            "id": row.get("id"),
            "asset": row.get("asset"),
            "cve_id": row.get("cve_id"),
            "cwe_id": row.get("cwe_id"),
            "match_type": row.get("match_type"),
            "status": row.get("decision_status") or row.get("system_status"),
            "system_status": row.get("system_status"),
            "human_decision": row.get("decision_status"),
            "reviewer_note": row.get("reviewer_note"),
            "confidence": row.get("confidence"),
            "rationale": rationale,
            "evidence": evidence,
            "causes": (
                evidence.get("cwe", {}).get("causes", [])
                if isinstance(evidence, dict)
                and isinstance(evidence.get("cwe"), dict)
                else []
            ),
            "consequences": (
                evidence.get("cwe", {}).get("consequences", [])
                if isinstance(evidence, dict)
                and isinstance(evidence.get("cwe"), dict)
                else []
            ),
            "prevention": (
                evidence.get("cwe", {}).get("prevention", [])
                if isinstance(evidence, dict)
                and isinstance(evidence.get("cwe"), dict)
                else []
            ),
            "remediation": (
                evidence.get("remediation")
                if isinstance(evidence, dict)
                and isinstance(evidence.get("remediation"), dict)
                else None
            ),
            "risk": risk,
            "advisory": {
                "status": row.get("cve_status"),
                "description": row.get("cve_description") or cwe.get("description"),
                "official_cvss": cvss,
                "known_exploited": kev,
                "references": references,
                "source_metadata": source_metadata,
            },
            "is_confirmed": False,
            "interpretation": (
                "ARES does not verify exploitability. A manual VALIDATED decision "
                "records a reviewer decision, not automated confirmation."
            ),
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
    if report.get("intelligence_matches"):
        lines.extend(["# Vulnerability intelligence correlations", ""])
        for item in report["intelligence_matches"]:
            lines.extend(
                [
                    f"## {item['cve_id'] or item['cwe_id'] or 'Intelligence match'}",
                    "",
                    f"- Asset: `{_md(item['asset'] or 'unknown')}`",
                    f"- Status: {_md(item['status'])} "
                    "(a correlation is not automated confirmation)",
                    f"- Type: {_md(item['match_type'])}",
                    f"- Confidence: {_md(item['confidence'])}",
                ]
            )
            if item.get("system_status") != item.get("status"):
                lines.append(f"- System status: {_md(item['system_status'])}")
            if item.get("human_decision"):
                lines.append(f"- Human decision: {_md(item['human_decision'])}")
            cvss = item["advisory"].get("official_cvss") or {}
            if cvss.get("score") is not None:
                lines.append(
                    f"- Official CVSS {cvss.get('version')}: {cvss['score']} "
                    f"({cvss.get('severity') or 'severity not supplied'})"
                )
            priority = item.get("risk") or {}
            if priority.get("priority_score") is not None:
                lines.append(
                    f"- ARES priority estimate: {priority['priority_level']} "
                    f"({priority['priority_score']}; not CVSS)"
                )
            if item["advisory"].get("known_exploited", {}).get("known_exploited"):
                lines.append("- CISA KEV: listed as known exploited")
            evidence = item.get("evidence") or {}
            if evidence:
                lines.extend(["", "Correlation evidence:"])
                for key in ("technology", "affected_product", "version_comparison"):
                    if key in evidence:
                        lines.append(
                            f"- {key.replace('_', ' ').title()}: "
                            f"`{_md(json.dumps(evidence[key], sort_keys=True))}`"
                        )
            lines.extend(["", "Rationale:"])
            lines.extend(f"- {_md(reason)}" for reason in item["rationale"])
            description = item["advisory"].get("description")
            if description:
                lines.extend(["", _md(description)])
            if item.get("remediation"):
                advice = item["remediation"]
                lines.extend(["", f"Remediation: {_md(advice.get('summary'))}"])
                if advice.get("corrected_version"):
                    lines.append(
                        f"- Candidate version boundary: "
                        f"{_md(advice['corrected_version'])} (verify with vendor)"
                    )
                lines.extend(
                    f"- {_md(note)}" for note in advice.get("uncertainty", [])
                )
            for label, key in (
                ("Possible causes", "causes"),
                ("Potential consequences", "consequences"),
                ("Prevention", "prevention"),
            ):
                if item.get(key):
                    lines.extend(["", f"{label}:"])
                    lines.extend(f"- {_md(value)}" for value in item[key])
            references = item["advisory"].get("references", [])
            if references:
                lines.extend(["", "References:"])
                lines.extend(
                    f"- <{_md(reference)}>"
                    if _is_http_url(str(reference))
                    else f"- `{_md(reference)}`"
                    for reference in references
                )
            sources = item["advisory"].get("source_metadata", {})
            if sources:
                lines.extend(["", "Intelligence provenance:"])
                lines.extend(
                    f"- {_md(name)}: <{_md(value)}>"
                    for name, value in sources.items()
                )
            lines.append("")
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
    intelligence_sections = []
    for item in report.get("intelligence_matches", []):
        cvss = item["advisory"].get("official_cvss") or {}
        official_cvss = (
            f"<p>Official CVSS {html.escape(str(cvss.get('version')))}: "
            f"{html.escape(str(cvss.get('score')))} "
            f"({html.escape(str(cvss.get('severity') or 'severity not supplied'))})</p>"
            if cvss.get("score") is not None
            else ""
        )
        priority = item.get("risk") or {}
        priority_html = (
            "<p>ARES priority estimate: "
            + html.escape(str(priority.get("priority_level")))
            + " ("
            + html.escape(str(priority.get("priority_score")))
            + "; not CVSS)</p>"
            if priority.get("priority_score") is not None
            else ""
        )
        kev_html = (
            "<p>CISA KEV: listed as known exploited.</p>"
            if item["advisory"].get("known_exploited", {}).get("known_exploited")
            else ""
        )
        references = "".join(
            (
                "<li><a href=\""
                + html.escape(str(reference), quote=True)
                + "\">"
                + html.escape(str(reference))
                + "</a></li>"
                if _is_http_url(str(reference))
                else "<li>" + html.escape(str(reference)) + "</li>"
            )
            for reference in item["advisory"].get("references", [])
        )
        description_html = (
            "<p>"
            + html.escape(str(item["advisory"]["description"]))
            + "</p>"
            if item["advisory"].get("description")
            else ""
        )
        remediation = item.get("remediation") or {}
        remediation_html = (
            "<p><strong>Remediation:</strong> "
            + html.escape(str(remediation.get("summary")))
            + "</p><ul>"
            + (
                "<li>Candidate version boundary: "
                + html.escape(str(remediation["corrected_version"]))
                + " (verify with vendor)</li>"
                if remediation.get("corrected_version")
                else ""
            )
            + "".join(
                "<li>" + html.escape(str(note)) + "</li>"
                for note in remediation.get("uncertainty", [])
            )
            + "</ul>"
            if remediation
            else ""
        )
        cwe_guidance = "".join(
            "<h3>"
            + html.escape(label)
            + "</h3><ul>"
            + "".join(
                "<li>" + html.escape(str(value)) + "</li>"
                for value in item.get(key, [])
            )
            + "</ul>"
            for label, key in (
                ("Possible causes", "causes"),
                ("Potential consequences", "consequences"),
                ("Prevention", "prevention"),
            )
            if item.get(key)
        )
        provenance = "".join(
            "<li>"
            + html.escape(str(name))
            + ": "
            + html.escape(str(value))
            + "</li>"
            for name, value in item["advisory"].get("source_metadata", {}).items()
        )
        correlation_evidence = "".join(
            "<li>"
            + html.escape(key.replace("_", " ").title())
            + ": <code>"
            + html.escape(json.dumps(item["evidence"][key], sort_keys=True))
            + "</code></li>"
            for key in ("technology", "affected_product", "version_comparison")
            if key in item.get("evidence", {})
        )
        intelligence_sections.append(
            "<section><h2>"
            + html.escape(str(item["cve_id"] or item["cwe_id"] or "Intelligence match"))
            + "</h2><p>Asset: <code>"
            + html.escape(str(item["asset"] or "unknown"))
            + "</code></p><p>Status: "
            + html.escape(str(item["status"]))
            + " — correlation only; not automatically confirmed.</p>"
            + (
                "<p>System status: "
                + html.escape(str(item["system_status"]))
                + "</p>"
                if item.get("system_status") != item.get("status")
                else ""
            )
            + (
                "<p>Human decision: "
                + html.escape(str(item["human_decision"]))
                + "</p>"
                if item.get("human_decision")
                else ""
            )
            + "<p>Type: "
            + html.escape(str(item["match_type"]))
            + "; confidence: "
            + html.escape(str(item["confidence"]))
            + "</p>"
            + official_cvss
            + priority_html
            + kev_html
            + description_html
            + (
                "<h3>Correlation evidence</h3><ul>"
                + correlation_evidence
                + "</ul>"
                if correlation_evidence
                else ""
            )
            + "<ul>"
            + "".join(
                "<li>" + html.escape(str(reason)) + "</li>"
                for reason in item["rationale"]
            )
            + "</ul>"
            + remediation_html
            + cwe_guidance
            + "<ul>"
            + references
            + "</ul><ul>"
            + provenance
            + "</ul></section>"
        )
    intelligence_body = (
        "<h1>Vulnerability intelligence correlations</h1>"
        + "".join(intelligence_sections)
        if intelligence_sections
        else ""
    )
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
        + intelligence_body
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


def _is_http_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme.casefold() in {"http", "https"} and bool(parsed.hostname)
