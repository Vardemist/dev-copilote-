from __future__ import annotations

import io
import hashlib
import html
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser
from typing import Protocol
from urllib.parse import urlencode

from ..phase4.models import CVERecord
from ..phase4.sources import (
    CISA_KEV_URL,
    CVEORG_API,
    NVD_API,
    IntelligenceSourceError,
    cve_id,
    parse_nvd_record,
)
from .models import CollectionBatch, KnowledgeSourceDefinition
from .transport import KnowledgeHttpClient, KnowledgeSourceError


NVD_HOST = "services.nvd.nist.gov"
CVEORG_HOST = "cveawg.mitre.org"
CISA_HOST = "www.cisa.gov"
ATTACK_HOST = "raw.githubusercontent.com"
CWE_HOST = "cwe.mitre.org"
ATTACK_DATA_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
CWE_XML_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
ATTACK_LICENSE = "https://attack.mitre.org/resources/terms-of-use/"

SOURCE_DEFINITIONS = (
    KnowledgeSourceDefinition("nvd", "api", NVD_API, trust_score=0.95),
    KnowledgeSourceDefinition("cve-org", "api", CVEORG_API, trust_score=0.95),
    KnowledgeSourceDefinition("cisa-kev", "json-feed", CISA_KEV_URL, trust_score=0.95),
    KnowledgeSourceDefinition(
        "mitre-attack",
        "stix-json",
        ATTACK_DATA_URL,
        ATTACK_LICENSE,
        trust_score=0.95,
    ),
    KnowledgeSourceDefinition(
        "mitre-cwe", "xml-zip", CWE_XML_URL, trust_score=0.95
    ),
)

ATTACK_MAX_BYTES = 64 * 1024 * 1024
CWE_MAX_COMPRESSED_BYTES = 20 * 1024 * 1024
CWE_MAX_XML_BYTES = 64 * 1024 * 1024
MAX_DOCUMENTATION_BYTES = 2 * 1024 * 1024
MAX_RECORD_LIMIT = 10_000
_CWE_DOCTYPE = re.compile(br"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CWE_ID = re.compile(r"^[0-9]{1,6}$")
_ATTACK_ID = re.compile(r"^[A-Z]{1,4}[0-9]{4}(?:\.[0-9]{3})?$")


class KnowledgeConnector(Protocol):
    definition: KnowledgeSourceDefinition

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch: ...


@dataclass(frozen=True)
class NVDConnector:
    client: KnowledgeHttpClient
    page_size: int = 2_000
    definition: KnowledgeSourceDefinition = SOURCE_DEFINITIONS[0]

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch:
        _validate_limit(limit)
        if self.page_size < 1:
            raise ValueError("NVD page size must be positive")
        query_base: dict[str, str] = {}
        if since:
            start = _parse_since(since)
            end = datetime.now(timezone.utc)
            if end - start > timedelta(days=120):
                raise ValueError("NVD modified-since window cannot exceed 120 days")
            query_base["lastModStartDate"] = start.isoformat(timespec="milliseconds")
            query_base["lastModEndDate"] = end.isoformat(timespec="milliseconds")

        documents: list[dict[str, object]] = []
        start_index = 0
        total_results: int | None = None
        page_size = min(self.page_size, limit)
        while len(documents) < limit and (total_results is None or start_index < total_results):
            page_limit = min(page_size, limit - len(documents))
            query = urlencode(
                {
                    **query_base,
                    "startIndex": start_index,
                    "resultsPerPage": page_limit,
                }
            )
            payload = self.client.fetch_json(
                f"{NVD_API}?{query}",
                allowed_host=NVD_HOST,
                max_bytes=20 * 1024 * 1024,
            )
            if not isinstance(payload, dict):
                raise KnowledgeSourceError("NVD returned an invalid response")
            vulnerabilities = payload.get("vulnerabilities")
            result_total = payload.get("totalResults")
            if (
                not isinstance(vulnerabilities, list)
                or isinstance(result_total, bool)
                or not isinstance(result_total, int)
                or result_total < 0
            ):
                raise KnowledgeSourceError("NVD response has an invalid pagination shape")
            total_results = result_total
            if not vulnerabilities:
                break
            for item in vulnerabilities[:page_limit]:
                cve = item.get("cve") if isinstance(item, dict) else None
                documents.append(_nvd_candidate(cve))
            start_index += min(len(vulnerabilities), page_limit)
            if len(vulnerabilities) < page_limit:
                break
        return CollectionBatch(tuple(documents), complete_snapshot=False)


@dataclass(frozen=True)
class CVEOrgConnector:
    client: KnowledgeHttpClient
    definition: KnowledgeSourceDefinition = SOURCE_DEFINITIONS[1]

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch:
        _validate_limit(limit)
        if not identifiers:
            raise ValueError(
                "Collect NVD first; CVE.org enrichment uses the locally cached CVE IDs"
            )
        documents: list[dict[str, object]] = []
        for value in dict.fromkeys(identifiers[:limit]):
            identifier = cve_id(value)
            payload = self.client.fetch_json(
                f"{CVEORG_API}/{identifier}",
                allowed_host=CVEORG_HOST,
                allow_not_found=True,
            )
            if payload is None:
                continue
            if not isinstance(payload, dict):
                raise KnowledgeSourceError("CVE.org returned an invalid record")
            metadata = payload.get("cveMetadata")
            if not isinstance(metadata, dict) or metadata.get("cveId") != identifier:
                raise KnowledgeSourceError("CVE.org record did not match the requested ID")
            documents.append(_cveorg_candidate(payload, identifier))
        return CollectionBatch(tuple(documents), complete_snapshot=False)


@dataclass(frozen=True)
class CISAKEVConnector:
    client: KnowledgeHttpClient
    definition: KnowledgeSourceDefinition = SOURCE_DEFINITIONS[2]

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch:
        _validate_limit(limit)
        payload = self.client.fetch_json(
            CISA_KEV_URL,
            allowed_host=CISA_HOST,
            max_bytes=20 * 1024 * 1024,
        )
        if not isinstance(payload, dict) or not isinstance(
            payload.get("vulnerabilities"), list
        ):
            raise KnowledgeSourceError("CISA KEV response has an invalid schema")
        entries = payload["vulnerabilities"]
        documents = tuple(_kev_candidate(item) for item in entries[:limit])
        return CollectionBatch(
            documents,
            complete_snapshot=len(entries) <= limit,
        )


@dataclass(frozen=True)
class MITREAttackConnector:
    client: KnowledgeHttpClient
    definition: KnowledgeSourceDefinition = SOURCE_DEFINITIONS[3]

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch:
        _validate_limit(limit)
        payload = self.client.fetch_json(
            ATTACK_DATA_URL,
            allowed_host=ATTACK_HOST,
            max_bytes=ATTACK_MAX_BYTES,
            accepted_mime=("application/json", "text/plain"),
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("objects"), list):
            raise KnowledgeSourceError("MITRE ATT&CK STIX response has an invalid schema")
        relevant = [
            item
            for item in payload["objects"]
            if isinstance(item, dict)
            and isinstance(item.get("type"), str)
        ]
        documents = tuple(_attack_candidate(item) for item in relevant[:limit])
        return CollectionBatch(
            documents,
            complete_snapshot=len(relevant) <= limit,
        )


@dataclass(frozen=True)
class MITRECWEConnector:
    client: KnowledgeHttpClient
    definition: KnowledgeSourceDefinition = SOURCE_DEFINITIONS[4]

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch:
        _validate_limit(limit)
        payload = self.client.fetch_bytes(
            CWE_XML_URL,
            allowed_host=CWE_HOST,
            accepted_mime=("application/zip", "application/x-zip-compressed"),
            max_bytes=CWE_MAX_COMPRESSED_BYTES,
        )
        if payload is None:
            raise KnowledgeSourceError("MITRE CWE catalog is unavailable")
        xml_data = _read_cwe_xml(payload)
        if _CWE_DOCTYPE.search(xml_data):
            raise KnowledgeSourceError("CWE XML with DTD/entities is not accepted")
        try:
            root = ET.fromstring(xml_data)
        except ET.ParseError as exc:
            raise KnowledgeSourceError("MITRE CWE catalog is malformed XML") from exc
        candidates = [
            _cwe_candidate(element)
            for element in root.iter()
            if _local_name(element.tag) in {"Weakness", "Category", "View"}
        ]
        return CollectionBatch(
            tuple(candidates[:limit]),
            complete_snapshot=len(candidates) <= limit,
        )


@dataclass
class DocumentationConnector:
    client: KnowledgeHttpClient
    definition: KnowledgeSourceDefinition
    terms_reviewed_at: str
    _robots: RobotFileParser | None = None

    def collect(
        self,
        *,
        limit: int,
        since: str | None = None,
        identifiers: tuple[str, ...] = (),
    ) -> CollectionBatch:
        _validate_limit(limit)
        if not self.terms_reviewed_at:
            raise KnowledgeSourceError(
                "Documentation source terms must be reviewed before collection"
            )
        parsed = urlsplit(self.definition.source_uri)
        host = parsed.hostname
        if host is None:
            raise KnowledgeSourceError("Documentation source URL has no hostname")
        self.client.allow_host(host)
        robots_url = urlunsplit(("https", host, "/robots.txt", "", ""))
        if self._robots is None:
            robots_text = self.client.fetch_bytes(
                robots_url,
                allowed_host=host,
                accepted_mime=("text/plain",),
                max_bytes=256 * 1024,
                allow_not_found=True,
            )
            robots = RobotFileParser(robots_url)
            if robots_text is not None:
                try:
                    robots_lines = robots_text.decode("utf-8").splitlines()
                except UnicodeDecodeError as exc:
                    raise KnowledgeSourceError(
                        "Documentation robots.txt is not valid UTF-8"
                    ) from exc
                robots.parse(robots_lines)
            else:
                robots.parse([])
            self._robots = robots
        if not self._robots.can_fetch("ARES-Knowledge-Collector", self.definition.source_uri):
            raise KnowledgeSourceError(
                "Documentation source disallows collection in robots.txt"
            )

        payload = self.client.fetch_bytes(
            self.definition.source_uri,
            allowed_host=host,
            accepted_mime=(
                "text/html",
                "application/xhtml+xml",
                "text/plain",
                "text/markdown",
            ),
            max_bytes=MAX_DOCUMENTATION_BYTES,
        )
        if payload is None:
            raise KnowledgeSourceError("Documentation source returned no content")
        if len(payload) > MAX_DOCUMENTATION_BYTES:
            raise KnowledgeSourceError(
                "Documentation response exceeded the size limit"
            )
        try:
            source_text = payload.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise KnowledgeSourceError(
                "Documentation source is not valid UTF-8"
            ) from exc

        page = _DocumentationParser()
        page.feed(source_text)
        page.close()
        content = page.text() if page.saw_html else source_text
        if not content.strip():
            return CollectionBatch(
                (),
                warnings=("Documentation page contained no extractable text",),
            )
        collected_at = datetime.now(timezone.utc).isoformat()
        canonical_url = urlunsplit(
            (
                "https",
                host.lower(),
                parsed.path or "/",
                parsed.query,
                "",
            )
        )
        digest = hashlib.sha256(payload).hexdigest()
        title = page.title or self.definition.name
        candidate = {
            "external_id": "DOC-"
            + hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()[:32],
            "document_type": "technical_documentation",
            "title": title,
            "description": page.description,
            "content": content,
            "canonical_url": canonical_url,
            "published_at": page.published_at,
            "modified_at": page.modified_at,
            "metadata": {
                "version": page.version,
                "original_content_sha256": digest,
                "robots_txt_url": robots_url,
                "robots_checked_at": collected_at,
                "terms_url": self.definition.terms_url,
                "terms_reviewed_at": self.terms_reviewed_at,
                "document_source_type": self.definition.source_type,
            },
            "raw_payload": {
                "canonical_url": canonical_url,
                "original_content_sha256": digest,
                "size_bytes": len(payload),
            },
        }
        return CollectionBatch((candidate,), complete_snapshot=True)


class _DocumentationParser(HTMLParser):
    _IGNORED_TAGS = frozenset({"script", "style", "noscript", "svg", "nav"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_depth = 0
        self._parts: list[str] = []
        self._title_parts: list[str] = []
        self._in_title = False
        self._meta: dict[str, str] = {}
        self.saw_html = False

    @property
    def title(self) -> str | None:
        value = " ".join(self._title_parts).strip()
        return value[:1_000] or None

    @property
    def description(self) -> str | None:
        return self._meta.get("description")

    @property
    def published_at(self) -> str | None:
        return _first_metadata(
            self._meta, "article:published_time", "datepublished", "date"
        )

    @property
    def modified_at(self) -> str | None:
        return _first_metadata(
            self._meta, "article:modified_time", "last-modified", "datemodified"
        )

    @property
    def version(self) -> str | None:
        return _first_metadata(self._meta, "version", "software_version")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        normalized_tag = tag.casefold()
        self.saw_html = True
        attributes = {
            key.casefold(): value for key, value in attrs if value is not None
        }
        if normalized_tag in self._IGNORED_TAGS:
            self._ignored_depth += 1
        if normalized_tag == "title":
            self._in_title = True
        if normalized_tag == "meta":
            key = (
                attributes.get("property")
                or attributes.get("name")
                or attributes.get("itemprop")
                or ""
            ).casefold()
            content = attributes.get("content")
            if key and content:
                self._meta[key] = html.unescape(content.strip())[:2_048]
        if normalized_tag in {"p", "br", "div", "li", "h1", "h2", "h3", "h4"}:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        normalized_tag = tag.casefold()
        if normalized_tag in self._IGNORED_TAGS and self._ignored_depth:
            self._ignored_depth -= 1
        if normalized_tag == "title":
            self._in_title = False
        if normalized_tag in {"p", "br", "div", "li", "h1", "h2", "h3", "h4"}:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._ignored_depth:
            return
        normalized = " ".join(data.split())
        if not normalized:
            return
        if self._in_title:
            self._title_parts.append(normalized)
            return
        self._parts.append(normalized)

    def text(self) -> str:
        return re.sub(r"\n{3,}", "\n\n", "\n".join(self._parts)).strip()


def _first_metadata(values: dict[str, str], *keys: str) -> str | None:
    return next((values[key] for key in keys if values.get(key)), None)


def build_connectors(client: KnowledgeHttpClient) -> dict[str, KnowledgeConnector]:
    return {
        "nvd": NVDConnector(client),
        "cve-org": CVEOrgConnector(client),
        "cisa-kev": CISAKEVConnector(client),
        "mitre-attack": MITREAttackConnector(client),
        "mitre-cwe": MITRECWEConnector(client),
    }


def _nvd_candidate(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {"raw_payload": value}
    try:
        record: CVERecord = parse_nvd_record(value)
    except (IntelligenceSourceError, ValueError, TypeError):
        return {
            "external_id": value.get("id"),
            "document_type": "cve",
            "canonical_url": _nvd_url(value.get("id")),
            "raw_payload": value,
        }
    return {
        "external_id": record.cve_id,
        "document_type": "cve",
        "title": record.cve_id,
        "description": record.description or None,
        "content": _cve_content(record),
        "canonical_url": _nvd_url(record.cve_id),
        "published_at": record.published_at,
        "modified_at": record.modified_at,
        "metadata": {
            "status": record.status,
            "cvss": {
                "version": record.cvss_version,
                "score": record.cvss_score,
                "severity": record.cvss_severity,
            },
            "affected_products": [asdict(item) for item in record.products],
            "weakness_ids": _weakness_ids(record.raw),
            "references": list(record.references),
            "source_record": record.raw,
        },
        "raw_payload": value,
    }


def _cveorg_candidate(
    payload: dict[str, object], identifier: str
) -> dict[str, object]:
    metadata = payload.get("cveMetadata")
    containers = payload.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    cna = cna if isinstance(cna, dict) else {}
    descriptions = cna.get("descriptions")
    description = ""
    if isinstance(descriptions, list):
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
    title = cna.get("title")
    if not isinstance(title, str):
        title = identifier
    content = description or json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return {
        "external_id": identifier,
        "document_type": "cve_registry",
        "title": title,
        "description": description or None,
        "content": content,
        "canonical_url": f"https://www.cve.org/CVERecord?id={identifier}",
        "published_at": metadata.get("datePublished"),
        "modified_at": metadata.get("dateUpdated"),
        "metadata": {
            "state": metadata.get("state"),
            "assigner": metadata.get("assignerShortName"),
            "source_record": payload,
        },
        "raw_payload": payload,
    }


def _kev_candidate(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {"raw_payload": value}
    identifier = value.get("cveID")
    if not isinstance(identifier, str):
        return {"raw_payload": value}
    try:
        normalized_id = cve_id(identifier)
    except ValueError:
        return {"external_id": identifier, "raw_payload": value}
    fields = {
        "vendor": value.get("vendorProject"),
        "product": value.get("product"),
        "vulnerability_name": value.get("vulnerabilityName"),
        "date_added": value.get("dateAdded"),
        "due_date": value.get("dueDate"),
        "required_action": value.get("requiredAction"),
        "ransomware_use": value.get("knownRansomwareCampaignUse"),
        "notes": value.get("notes"),
    }
    content = "\n".join(
        f"{key.replace('_', ' ').title()}: {item}"
        for key, item in fields.items()
        if isinstance(item, str) and item.strip()
    )
    return {
        "external_id": normalized_id,
        "document_type": "cisa_kev",
        "title": f"{fields['vendor'] or 'Unknown vendor'} "
        f"{fields['product'] or 'product'} — {normalized_id}",
        "description": fields["vulnerability_name"],
        "content": content or normalized_id,
        "canonical_url": f"https://nvd.nist.gov/vuln/detail/{normalized_id}",
        "published_at": fields["date_added"],
        "modified_at": None,
        "metadata": {**fields, "source_record": value},
        "raw_payload": value,
    }


def _attack_candidate(value: dict[str, object]) -> dict[str, object]:
    object_type = str(value["type"])
    external_id = _attack_external_id(value)
    name = value.get("name")
    if not isinstance(name, str):
        name = external_id
    description = value.get("description")
    if not isinstance(description, str):
        description = None
    details = [
        description,
        value.get("x_mitre_detection")
        if isinstance(value.get("x_mitre_detection"), str)
        else None,
    ]
    relationship = ""
    if object_type == "relationship":
        relationship = (
            f"{value.get('source_ref', '')} "
            f"{value.get('relationship_type', '')} {value.get('target_ref', '')}"
        ).strip()
    content = "\n\n".join(item for item in [*details, relationship] if item)
    if not content:
        content = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return {
        "external_id": external_id,
        "document_type": f"attack_{object_type.replace('-', '_')}",
        "title": name,
        "description": description,
        "content": content,
        "canonical_url": _attack_url(value, external_id),
        "published_at": value.get("created"),
        "modified_at": value.get("modified"),
        "license": ATTACK_LICENSE,
        "metadata": {
            "stix_id": value.get("id"),
            "object_type": object_type,
            "external_ids": _external_ids(value),
            "source_record": value,
        },
        "raw_payload": value,
    }


def _cwe_candidate(element: ET.Element) -> dict[str, object]:
    kind = _local_name(element.tag).lower()
    number = element.get("ID")
    external_id = f"CWE-{number}" if number and _CWE_ID.fullmatch(number) else None
    name = element.get("Name")
    description = _first_xml_text(element, "Description")
    extended = _first_xml_text(element, "Extended_Description")
    consequences = _xml_items(element, "Consequence")
    mitigations = _xml_items(element, "Mitigation")
    relationships = [
        {
            "nature": item.get("Nature"),
            "cwe_id": item.get("CWE_ID"),
        }
        for item in element.iter()
        if _local_name(item.tag) == "Related_Weakness"
    ]
    content_parts = [description, extended]
    content_parts.extend(
        f"Consequence: {value}" for value in consequences if value
    )
    content_parts.extend(f"Mitigation: {value}" for value in mitigations if value)
    raw_payload = ET.tostring(element, encoding="unicode")
    canonical_url = (
        f"https://cwe.mitre.org/data/definitions/{number}.html"
        if external_id
        else None
    )
    return {
        "external_id": external_id,
        "document_type": f"cwe_{kind}",
        "title": name,
        "description": description or None,
        "content": "\n\n".join(part for part in content_parts if part),
        "canonical_url": canonical_url,
        "published_at": None,
        "modified_at": None,
        "metadata": {
            "relationships": relationships,
            "attributes": dict(element.attrib),
            "source_record": raw_payload,
        },
        "raw_payload": raw_payload,
    }


def _cve_content(record: CVERecord) -> str:
    parts = [record.description]
    if record.cvss_score is not None:
        parts.append(
            f"CVSS {record.cvss_version or 'unknown'}: {record.cvss_score} "
            f"{record.cvss_severity or ''}".strip()
        )
    if record.products:
        parts.append(
            "Affected products: "
            + ", ".join(
                " ".join(
                    part
                    for part in (item.vendor, item.product, item.version)
                    if part and part not in {"*", "-"}
                )
                for item in record.products
            )
        )
    weaknesses = _weakness_ids(record.raw)
    if weaknesses:
        parts.append("Weaknesses: " + ", ".join(weaknesses))
    if record.references:
        parts.append("References: " + ", ".join(record.references))
    return "\n\n".join(part for part in parts if part)


def _weakness_ids(record: dict[str, object]) -> list[str]:
    found: set[str] = set()
    weaknesses = record.get("weaknesses")
    if isinstance(weaknesses, list):
        for weakness in weaknesses:
            if not isinstance(weakness, dict):
                continue
            descriptions = weakness.get("description")
            if not isinstance(descriptions, list):
                continue
            for item in descriptions:
                if isinstance(item, dict) and isinstance(item.get("value"), str):
                    found.update(re.findall(r"\bCWE-[0-9]+\b", item["value"].upper()))
    return sorted(found)


def _nvd_url(identifier: object) -> str | None:
    if not isinstance(identifier, str):
        return None
    try:
        normalized = cve_id(identifier)
    except ValueError:
        return None
    return f"https://nvd.nist.gov/vuln/detail/{normalized}"


def _parse_since(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("since must be an ISO 8601 date or timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_limit(limit: int) -> None:
    if isinstance(limit, bool) or not 1 <= limit <= MAX_RECORD_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_RECORD_LIMIT}")


def _read_cwe_xml(payload: bytes) -> bytes:
    if len(payload) > CWE_MAX_COMPRESSED_BYTES:
        raise KnowledgeSourceError("CWE archive exceeds the compressed size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            files = [item for item in archive.infolist() if not item.is_dir()]
            xml_files = [
                item for item in files
                if item.filename.lower().endswith(".xml")
                and "/" not in item.filename
                and "\\" not in item.filename
                and not item.filename.startswith(".")
            ]
            if len(files) != 1 or len(xml_files) != 1:
                raise KnowledgeSourceError(
                    "CWE archive must contain exactly one top-level XML file"
                )
            info = xml_files[0]
            if info.file_size > CWE_MAX_XML_BYTES or info.file_size < 1:
                raise KnowledgeSourceError("CWE XML exceeds the uncompressed size limit")
            if info.file_size > max(1, info.compress_size) * 200:
                raise KnowledgeSourceError("CWE archive compression ratio is excessive")
            with archive.open(info) as xml_file:
                data = xml_file.read(CWE_MAX_XML_BYTES + 1)
            if len(data) != info.file_size or len(data) > CWE_MAX_XML_BYTES:
                raise KnowledgeSourceError("CWE XML size does not match archive metadata")
            return data
    except zipfile.BadZipFile as exc:
        raise KnowledgeSourceError("MITRE CWE response is not a valid ZIP archive") from exc


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _first_xml_text(element: ET.Element, name: str) -> str:
    for child in element.iter():
        if _local_name(child.tag) == name and child.text and child.text.strip():
            return " ".join(child.itertext()).strip()
    return ""


def _xml_items(element: ET.Element, name: str) -> list[str]:
    return [
        " ".join(child.itertext()).strip()
        for child in element.iter()
        if _local_name(child.tag) == name and " ".join(child.itertext()).strip()
    ]


def _external_ids(value: dict[str, object]) -> list[str]:
    refs = value.get("external_references")
    if not isinstance(refs, list):
        return []
    return [
        item["external_id"]
        for item in refs
        if isinstance(item, dict)
        and item.get("source_name") == "mitre-attack"
        and isinstance(item.get("external_id"), str)
    ]


def _attack_external_id(value: dict[str, object]) -> str:
    external_ids = _external_ids(value)
    stix_id = value.get("id")
    return external_ids[0] if external_ids else (
        stix_id if isinstance(stix_id, str) else "missing-stix-id"
    )


def _attack_url(value: dict[str, object], external_id: str) -> str:
    object_type = value.get("type")
    if _ATTACK_ID.fullmatch(external_id):
        if object_type == "attack-pattern":
            path = (
                "subtechniques"
                if "." in external_id
                else "techniques"
            )
            return f"https://attack.mitre.org/{path}/{external_id}/"
        paths = {
            "intrusion-set": "groups",
            "malware": "software",
            "tool": "software",
            "course-of-action": "mitigations",
            "campaign": "campaigns",
            "x-mitre-tactic": "tactics",
        }
        if object_type in paths:
            return f"https://attack.mitre.org/{paths[object_type]}/{external_id}/"
    return "https://attack.mitre.org/"
