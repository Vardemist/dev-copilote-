from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Callable

from .models import AffectedProduct, CVERecord


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVEORG_API = "https://cveawg.mitre.org/api/cve"
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT = 15
_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)


class IntelligenceSourceError(RuntimeError):
    """Raised when an authoritative intelligence source cannot be verified."""


FetchJson = Callable[[str, float], object | None]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_json(url: str, timeout: float = DEFAULT_TIMEOUT) -> object | None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in {
        "services.nvd.nist.gov",
        "cveawg.mitre.org",
        "www.cisa.gov",
    }:
        raise IntelligenceSourceError("Intelligence URL is not an approved HTTPS source")
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "ARES-vulnerability-intelligence/1.0",
        },
    )
    try:
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(request, timeout=timeout) as response:
            final_url = urllib.parse.urlsplit(response.geturl())
            if (
                final_url.scheme != "https"
                or final_url.hostname != parsed.hostname
                or final_url.username is not None
                or final_url.password is not None
                or final_url.port not in (None, 443)
            ):
                raise IntelligenceSourceError(
                    "Intelligence source redirected to an unapproved host"
                )
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise IntelligenceSourceError(
            f"Intelligence source returned HTTP {exc.code}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise IntelligenceSourceError(f"Intelligence source request failed: {exc}") from exc
    if len(body) > MAX_RESPONSE_BYTES:
        raise IntelligenceSourceError("Intelligence response exceeded the size limit")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntelligenceSourceError(f"Intelligence source returned invalid JSON: {exc}") from exc


def cve_id(value: str) -> str:
    normalized = value.strip().upper()
    if not _CVE_ID.fullmatch(normalized):
        raise ValueError("CVE identifier must match CVE-YYYY-NNNN...")
    return normalized


class PublicIntelligenceSources:
    def __init__(
        self,
        *,
        fetcher: FetchJson = fetch_json,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if timeout <= 0 or timeout > 60:
            raise ValueError("Intelligence timeout must be between 0 and 60 seconds")
        self.fetcher = fetcher
        self.timeout = timeout

    def lookup(self, identifier: str) -> CVERecord | None:
        identifier = cve_id(identifier)
        query = urllib.parse.urlencode({"cveId": identifier})
        nvd = self.fetcher(f"{NVD_API}?{query}", self.timeout)
        if nvd is None:
            return None
        if not isinstance(nvd, dict) or not isinstance(nvd.get("vulnerabilities"), list):
            raise IntelligenceSourceError("NVD returned an invalid CVE response shape")
        vulnerabilities = nvd["vulnerabilities"]
        if not vulnerabilities:
            return None
        item = vulnerabilities[0]
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or cve.get("id", "").upper() != identifier:
            raise IntelligenceSourceError("NVD response did not match the requested CVE")
        kev_record = self._kev().get(identifier)
        record = _parse_nvd(cve, kev_record)
        registry_url = f"{CVEORG_API}/{identifier}"
        registry = self.fetcher(registry_url, self.timeout)
        registry_state = None
        if isinstance(registry, dict):
            metadata = registry.get("cveMetadata")
            state = metadata.get("state") if isinstance(metadata, dict) else None
            if isinstance(state, str):
                registry_state = state.upper()
                record = _with_status(record, registry_state)
        return replace(
            record,
            source_metadata={
                "nvd_api": f"{NVD_API}?{query}",
                "cve_org": registry_url,
                "cve_org_state": registry_state or "not_found_or_unavailable",
                "cisa_kev_feed": CISA_KEV_URL,
            },
        )

    def search(self, keyword: str, *, limit: int = 20) -> tuple[CVERecord, ...]:
        value = keyword.strip()
        if not value or len(value) > 200:
            raise ValueError("Search term is required and limited to 200 characters")
        if not 1 <= limit <= 100:
            raise ValueError("Search limit must be between 1 and 100")
        query = urllib.parse.urlencode({"keywordSearch": value, "resultsPerPage": limit})
        payload = self.fetcher(f"{NVD_API}?{query}", self.timeout)
        if not isinstance(payload, dict) or not isinstance(
            payload.get("vulnerabilities"), list
        ):
            raise IntelligenceSourceError("NVD returned an invalid search response shape")
        vulnerabilities = payload["vulnerabilities"]
        kev = self._kev()
        results = []
        for item in vulnerabilities[:limit]:
            cve = item.get("cve") if isinstance(item, dict) else None
            if isinstance(cve, dict) and isinstance(cve.get("id"), str):
                record = _parse_nvd(cve, kev.get(cve["id"].upper()))
                results.append(
                    replace(
                        record,
                        source_metadata={
                            "nvd_api": f"{NVD_API}?{query}",
                            "cisa_kev_feed": CISA_KEV_URL,
                            "cve_org_state": "not_checked_by_keyword_search",
                        },
                    )
                )
        return tuple(results)

    def _kev(self) -> dict[str, dict[str, Any]]:
        payload = self.fetcher(CISA_KEV_URL, self.timeout)
        if not isinstance(payload, dict):
            raise IntelligenceSourceError("CISA KEV feed is unavailable or invalid")
        vulnerabilities = payload.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise IntelligenceSourceError("CISA KEV feed has an invalid vulnerabilities list")
        return {
            entry["cveID"].upper(): entry
            for entry in vulnerabilities
            if isinstance(entry, dict)
            and isinstance(entry.get("cveID"), str)
            and _CVE_ID.fullmatch(entry["cveID"].upper())
        }


def _parse_nvd(cve: dict[str, Any], kev: dict[str, Any] | None) -> CVERecord:
    descriptions = cve.get("descriptions", [])
    if not isinstance(descriptions, list):
        raise IntelligenceSourceError("NVD CVE descriptions are not a list")
    description = next(
        (
            item["value"]
            for item in descriptions
            if isinstance(item, dict)
            and item.get("lang") == "en"
            and isinstance(item.get("value"), str)
        ),
        "",
    )
    products: dict[tuple[str, ...], AffectedProduct] = {}
    configurations = cve.get("configurations", [])
    if not isinstance(configurations, list):
        raise IntelligenceSourceError("NVD CVE configurations are not a list")
    for configuration in configurations:
        _collect_products(configuration, products)
    metrics = cve.get("metrics", {})
    cvss = _select_cvss(metrics)
    raw_references = cve.get("references", [])
    if not isinstance(raw_references, list):
        raise IntelligenceSourceError("NVD CVE references are not a list")
    references = tuple(
        dict.fromkeys(
            item["url"]
            for item in raw_references
            if isinstance(item, dict)
            and isinstance(item.get("url"), str)
            and item["url"].startswith("https://")
        )
    )
    fetched = datetime.now(timezone.utc).isoformat()
    raw_identifier = cve.get("id")
    if not isinstance(raw_identifier, str):
        raise IntelligenceSourceError("NVD CVE identifier is missing or invalid")
    identifier = cve_id(raw_identifier)
    return CVERecord(
        cve_id=identifier,
        status=str(cve.get("vulnStatus") or "UNKNOWN").upper(),
        description=description[:20_000],
        published_at=_optional_text(cve.get("published")),
        modified_at=_optional_text(cve.get("lastModified")),
        products=tuple(products.values()),
        cvss_version=cvss[0],
        cvss_score=cvss[1],
        cvss_severity=cvss[2],
        references=references,
        known_exploited=kev is not None,
        kev_date_added=_optional_text(kev.get("dateAdded")) if kev else None,
        kev_ransomware_use=_optional_text(kev.get("knownRansomwareCampaignUse")) if kev else None,
        kev_due_date=_optional_text(kev.get("dueDate")) if kev else None,
        fetched_at=fetched,
        raw=cve,
    )


def parse_nvd_record(cve: dict[str, Any]) -> CVERecord:
    """Parse one NVD CVE object without enriching it from CISA KEV."""
    return _parse_nvd(cve, None)


def _collect_products(value: object, products: dict[tuple[str, ...], AffectedProduct]) -> None:
    if isinstance(value, list):
        for item in value:
            _collect_products(item, products)
    elif isinstance(value, dict):
        cpe_matches = value.get("cpeMatch", [])
        if isinstance(cpe_matches, list):
            for match in cpe_matches:
                if not isinstance(match, dict) or match.get("vulnerable") is not True:
                    continue
                criteria = match.get("criteria")
                if not isinstance(criteria, str):
                    continue
                parts = _split_cpe(criteria)
                if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
                    continue
                vendor, product, version = (_unescape_cpe(item) for item in parts[3:6])
                affected = AffectedProduct(
                    vendor=vendor,
                    product=product,
                    version=version,
                    version_start_including=_optional_text(match.get("versionStartIncluding")),
                    version_start_excluding=_optional_text(match.get("versionStartExcluding")),
                    version_end_including=_optional_text(match.get("versionEndIncluding")),
                    version_end_excluding=_optional_text(match.get("versionEndExcluding")),
                )
                products[tuple(affected.__dict__.values())] = affected
        for key in ("nodes", "children"):
            child = value.get(key)
            if child is not None:
                _collect_products(child, products)


def _select_cvss(metrics: object) -> tuple[str | None, float | None, str | None]:
    if not isinstance(metrics, dict):
        return None, None, None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        data = entries[0].get("cvssData") if isinstance(entries[0], dict) else None
        if not isinstance(data, dict):
            continue
        score = data.get("baseScore")
        if isinstance(score, (int, float)) and 0 <= score <= 10:
            return (
                str(data.get("version") or key.removeprefix("cvssMetricV")),
                float(score),
                str(data.get("baseSeverity") or "").upper() or None,
            )
    return None, None, None


def _with_status(record: CVERecord, status: str) -> CVERecord:
    return CVERecord(
        **{
            **record.__dict__,
            "status": status.upper(),
        }
    )


def _optional_text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _unescape_cpe(value: str) -> str:
    return value.replace(r"\:", ":").replace(r"\-", "-").replace(r"\\", "\\")


def _split_cpe(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if character == ":" and not escaped:
            parts.append("".join(current))
            current.clear()
            continue
        current.append(character)
        if character == "\\":
            escaped = not escaped
        else:
            escaped = False
    parts.append("".join(current))
    return parts
