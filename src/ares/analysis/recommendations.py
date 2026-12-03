from __future__ import annotations

from typing import Any

from ..phase4.models import CVERecord
from ..phase4.remediation import remediation_for_cve
from .models import SecurityObservation
from .scoring import RiskAssessment


def recommendations_for_observation(
    observation: SecurityObservation,
    risk: RiskAssessment,
    *,
    cve: CVERecord | None = None,
    sources: tuple[str, ...] = (),
) -> tuple[dict[str, Any], ...]:
    priority = risk.operational_level
    if cve is not None and observation.product:
        product = next(
            (
                item
                for item in cve.products
                if item.product.casefold() == observation.product.casefold()
            ),
            None,
        )
        if product is not None:
            advice = remediation_for_cve(cve, product)
            return (
                {
                    "problem": observation.title,
                    "justification": advice.summary,
                    "priority": priority,
                    "conditions": [
                        "Confirm the deployed vendor, product, and version against the vendor advisory.",
                        "Apply a change only through the organization's approved change process.",
                    ],
                    "limitations": [
                        advice.uncertainty,
                        "A product/version correlation does not confirm exploitability.",
                    ],
                    "sources": list(dict.fromkeys((*sources, *advice.references))),
                    "action": "documentation_and_manual_review",
                },
            )

    return (
        {
            "problem": observation.title,
            "justification": (
                "The observation is incomplete or not mapped to a verified remediation "
                "source; gather vendor documentation and validate the affected component."
            ),
            "priority": priority,
            "conditions": [
                "Confirm the component and its deployment context before selecting a control."
            ],
            "limitations": [
                "This is a defensive review suggestion, not an instruction to modify a system.",
                "No vulnerability is confirmed by this recommendation.",
            ],
            "sources": list(sources),
            "action": "documentation_and_manual_review",
        },
    )
