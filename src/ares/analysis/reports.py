from __future__ import annotations

import html
import json
import re
from typing import Any
from urllib.parse import urlsplit


REPORT_FORMATS = frozenset({"json", "markdown"})
_MARKDOWN_META = re.compile(r"([\\`*_{}\[\]()#+.!|>-])")


def render_report(report: dict[str, Any], format: str) -> str:
    normalized = format.casefold()
    if normalized not in REPORT_FORMATS:
        raise ValueError(f"Unsupported analysis report format: {format}")
    if normalized == "json":
        return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    return _render_markdown(report)


def _render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# ARES security analysis — run {report['run_id']}",
        "",
        f"- Program ID: {report['program_id']}",
        f"- Generated: {_md(report['generated_at'])}",
        f"- Observations: {report['summary']['observations']}",
        f"- Correlations: {report['summary']['correlations']}",
        f"- Relations: {report['summary']['relations']}",
        "- Analysis is passive; hypotheses are not confirmed vulnerabilities.",
        "",
    ]
    for observation in report.get("observations", []):
        risk = observation.get("risk") or {}
        lines.extend(
            [
                f"## {_md(observation['title'])}",
                "",
                f"- ID: `{_md(observation['observation_id'])}`",
                f"- Category: {_md(observation['category'])}",
                f"- Target: `{_md(observation.get('target') or 'unknown')}`",
                f"- Verification: {_md(observation['verification_status'])}",
                (
                    f"- Technical severity: {_md(risk.get('technical_severity') or 'unknown')}; "
                    f"official CVSS: {_md(risk.get('official_cvss_score') if risk.get('official_cvss_score') is not None else 'not available')}"
                ),
                (
                    f"- Operational priority: {_md(risk.get('operational_level') or 'unknown')} "
                    f"({_md(risk.get('operational_score') if risk.get('operational_score') is not None else 'not scored')})"
                ),
                f"- Confidence: {_md(observation.get('confidence') if observation.get('confidence') is not None else 'not supplied')}",
                "",
                _md(observation.get("description") or "No description supplied."),
                "",
            ]
        )
        if observation.get("missing_information"):
            lines.append("Missing or stale information:")
            lines.extend(
                f"- {_md(item)}" for item in observation["missing_information"]
            )
            lines.append("")
        if observation.get("correlations"):
            lines.append("Correlations:")
            for item in observation["correlations"]:
                lines.append(
                    f"- {_md(item['kind'])} {_md(item['identifier'])}: "
                    f"{_md(item['status'])}; confidence "
                    f"{_md(item.get('confidence') if item.get('confidence') is not None else 'unknown')}. "
                    f"{_md(item.get('rationale', ''))}"
                )
            lines.append("")
        if observation.get("recommendations"):
            lines.append("Defensive recommendations:")
            for recommendation in observation["recommendations"]:
                lines.append(
                    f"- [{_md(recommendation['priority'])}] "
                    f"{_md(recommendation['justification'])}"
                )
                lines.extend(
                    f"  - Condition: {_md(condition)}"
                    for condition in recommendation["conditions"]
                )
            lines.append("")
    if report.get("relations"):
        lines.extend(["## Relations", ""])
        lines.extend(
            f"- `{_md(edge['source'])}` → `{_md(edge['target'])}` "
            f"({_md(edge['type'])}, confidence {_md(edge['confidence'])}): "
            f"{_md(edge['rationale'])}"
            for edge in report["relations"]
        )
        lines.append("")
    if report.get("retrieved_documents"):
        lines.extend(["## Retrieved documents (untrusted source data)", ""])
        for document in report["retrieved_documents"]:
            lines.extend(
                [
                    f"### {_md(document.get('title') or document['reference_id'])}",
                    "",
                    f"- Reference: `{_md(document['reference_id'])}`",
                    f"- Source: {_md(document['source_name'])}",
                    f"- URL: {_safe_link(document.get('canonical_url'))}",
                    f"- Verification: {_md(document['verification_status'])}",
                    "",
                    "> " + _md(document["passage"]).replace("\n", "\n> "),
                    "",
                ]
            )
    if report.get("limits"):
        lines.extend(["## Analysis limits", ""])
        lines.extend(f"- {_md(item)}" for item in report["limits"])
    return "\n".join(lines)


def _md(value: object) -> str:
    return _MARKDOWN_META.sub(r"\\\1", html.escape(str(value), quote=False))


def _safe_link(value: object) -> str:
    if not isinstance(value, str):
        return "`unavailable`"
    try:
        parsed = urlsplit(value)
    except ValueError:
        return "`unavailable`"
    try:
        port = parsed.port
    except ValueError:
        return "`unavailable`"
    if (
        parsed.scheme not in {"https", "http"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and not 1 <= port <= 65535)
    ):
        return "`unavailable`"
    return f"<{html.escape(value, quote=True)}>"
