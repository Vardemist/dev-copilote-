from __future__ import annotations

import re
from dataclasses import dataclass

from .models import AffectedProduct, AnalysisStatus, CVERecord, VersionMatch, compare_version


_TECHNOLOGY = re.compile(
    r"^\s*(?P<product>[A-Za-z][A-Za-z0-9._ +()/-]{0,80}?)"
    r"(?:[/ ]v?(?P<version>[0-9][A-Za-z0-9.+_~-]{0,79}))?\s*$",
    re.IGNORECASE,
)
_PRODUCT_ALIASES = {
    "apache": {"apache", "apache_http_server", "http_server"},
    "nginx": {"nginx"},
    "php": {"php"},
    "openssl": {"openssl"},
    "tomcat": {"tomcat"},
    "jetty": {"jetty"},
    "microsoft_iis": {"iis", "internet_information_services"},
}


@dataclass(frozen=True)
class TechnologySignal:
    product: str
    version: str | None
    source: str


@dataclass(frozen=True)
class Correlation:
    cve: CVERecord
    signal: TechnologySignal
    product: AffectedProduct
    version_match: VersionMatch
    status: AnalysisStatus
    match_kind: str
    rationale: tuple[str, ...]


def extract_technology_signals(headers: object) -> tuple[TechnologySignal, ...]:
    if not isinstance(headers, dict):
        return ()
    result: dict[tuple[str, str | None], TechnologySignal] = {}
    for key in ("server", "x-powered-by"):
        value = headers.get(key)
        if not isinstance(value, str) or len(value) > 500:
            continue
        match = _TECHNOLOGY.fullmatch(value)
        if not match:
            continue
        product = match.group("product").strip().casefold()
        version = match.group("version")
        signal = TechnologySignal(product, version, key)
        result[(product, version)] = signal
    return tuple(result.values())


def product_matches(observed: str, affected: AffectedProduct) -> bool:
    observed_key = _normalize_product(observed)
    product_key = _normalize_product(affected.product)
    if observed_key == product_key:
        return True
    aliases = _PRODUCT_ALIASES.get(product_key, set())
    return observed_key in {_normalize_product(value) for value in aliases}


def correlate_signal(signal: TechnologySignal, cve: CVERecord) -> tuple[Correlation, ...]:
    candidates = [
        (
            product,
            compare_version(signal.version, product)
            if signal.version
            else VersionMatch(None, "The banner did not disclose a version.", 0.0),
        )
        for product in cve.products
        if product_matches(signal.product, product)
    ]
    if not candidates:
        return ()
    product, comparison = max(
        candidates,
        key=lambda item: (
            item[1].affected is True,
            item[1].affected is None,
            item[1].confidence,
        ),
    )
    if cve.status in {"REJECTED", "REJECT"}:
        status = AnalysisStatus.FALSE_POSITIVE
        kind = "rejected_advisory"
        rationale = ("CVE.org marks this record as rejected.",)
    elif cve.stale:
        status = AnalysisStatus.NEEDS_REVIEW
        kind = "stale_intelligence"
        rationale = ("Cached advisory is at least 30 days old and should be refreshed.",)
    elif comparison.affected is False:
        status = AnalysisStatus.FALSE_POSITIVE
        kind = "version_not_affected"
        rationale = (
            "The product identity matches, but the observed version is outside "
            "all matching documented affected version/ranges.",
            comparison.reason,
        )
    elif comparison.affected is True and cve.status in {"PUBLISHED", "ANALYZED", "MODIFIED"}:
        status = AnalysisStatus.POTENTIAL
        kind = "version_match"
        rationale = (
            "Product identity and observed version match documented NVD affected-version data.",
            comparison.reason,
            "This is an advisory match, not confirmation of the vulnerable code path or exploitability.",
        )
    elif comparison.affected is None:
        status = AnalysisStatus.NEEDS_REVIEW
        kind = "theoretical_match"
        rationale = (
            "The product banner is a candidate for this advisory, but no precise version match is established.",
            comparison.reason,
        )
    else:
        status = AnalysisStatus.NEEDS_REVIEW
        kind = "version_unknown"
        rationale = (
            "Product identity is plausible, but publication state or affected-version applicability is unresolved.",
            comparison.reason,
        )
    return (
        Correlation(
            cve,
            signal,
            product,
            comparison,
            status,
            kind,
            rationale,
        ),
    )


def _normalize_product(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())
