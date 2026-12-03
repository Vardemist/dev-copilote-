from __future__ import annotations

from dataclasses import dataclass

from .models import AffectedProduct, CVERecord


@dataclass(frozen=True)
class RemediationAdvice:
    summary: str
    corrected_version: str | None
    references: tuple[str, ...]
    uncertainty: str


def remediation_for_cve(
    cve: CVERecord, product: AffectedProduct
) -> RemediationAdvice:
    fixed_boundary = product.version_end_excluding
    summary = (
        f"Review the vendor advisory for {product.vendor} {product.product} and "
        "upgrade to a vendor-supported version outside the affected range."
    )
    if cve.references:
        summary += " Validate deployment-specific guidance in the linked references."
    return RemediationAdvice(
        summary,
        fixed_boundary,
        cve.references,
        (
            "The NVD version boundary may not identify a fixed release. Confirm the "
            "vendor advisory and release notes before choosing an upgrade."
        ),
    )
