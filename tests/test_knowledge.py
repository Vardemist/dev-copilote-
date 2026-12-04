from __future__ import annotations

import io
import urllib.error
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from ares.cli import main
from ares.knowledge.collector import KnowledgeCollector
from ares.knowledge.connectors import (
    ATTACK_DATA_URL,
    CWE_XML_URL,
    CISAKEVConnector,
    CVEOrgConnector,
    DocumentationConnector,
    MAX_DOCUMENTATION_BYTES,
    MITREAttackConnector,
    MITRECWEConnector,
    NVDConnector,
)
from ares.knowledge.models import (
    CollectionBatch,
    KnowledgeSourceDefinition,
)
from ares.knowledge.processor import KnowledgeProcessor
from ares.knowledge.repository import KnowledgeRepository
from ares.knowledge.scheduler import KnowledgeScheduler
from ares.knowledge.transport import (
    HostRateLimiter,
    KnowledgeHttpClient,
    KnowledgeSourceError,
)
from ares.storage import MigrationRecoveryRequired, Storage


def _candidate(*, content: str = "Example content", published_at: str | None = None):
    return {
        "external_id": "CVE-2025-12345",
        "document_type": "cve",
        "title": "Example CVE",
        "description": "A test record",
        "content": content,
        "canonical_url": "https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
        "published_at": published_at,
        "modified_at": None,
        "metadata": {"status": "Analyzed"},
    }


def _storage(tmp_path: Path) -> Storage:
    storage = Storage(tmp_path / "ares.db")
    assert storage.migrate() == 12
    return storage


def test_processor_preserves_date_only_values_without_inventing_timezone():
    result = KnowledgeProcessor().normalize(
        1,
        "cisa-kev",
        {
            **_candidate(published_at="2025-01-02"),
            "modified_at": None,
            "metadata": {"due_date": "2025-02-01"},
        },
    )

    assert result.document is not None
    assert result.document.published_at == "2025-01-02"
    assert result.document.metadata["due_date"] == "2025-02-01"


def test_processor_quarantines_invalid_dates_and_non_public_urls():
    processor = KnowledgeProcessor()

    invalid_date = processor.normalize(
        1,
        "nvd",
        _candidate(published_at="2025-02-30"),
    )
    private_url = processor.normalize(
        1,
        "nvd",
        {
            **_candidate(),
            "canonical_url": "https://127.0.0.1/private",
        },
    )

    assert invalid_date.quarantine is not None
    assert "ISO 8601 date" in invalid_date.quarantine.reason
    assert private_url.quarantine is not None
    assert "non-public IP" in private_url.quarantine.reason


def test_repository_tracks_versions_and_verifies_normalized_content(tmp_path: Path):
    storage = _storage(tmp_path)
    repository = KnowledgeRepository(storage)
    source = repository.ensure_sources(
        [KnowledgeSourceDefinition("nvd", "api", "https://services.nvd.nist.gov")]
    )[0]
    processor = KnowledgeProcessor()

    first = processor.normalize(source["id"], "nvd", _candidate()).document
    assert first is not None
    assert repository.upsert(first) == "inserted"

    unchanged = processor.normalize(source["id"], "nvd", _candidate()).document
    assert unchanged is not None
    assert repository.upsert(unchanged) == "unchanged"

    changed = processor.normalize(
        source["id"], "nvd", _candidate(content="Updated content")
    ).document
    assert changed is not None
    assert repository.upsert(changed) == "updated"

    documents = repository.search("Updated content", source="nvd")
    assert len(documents) == 1
    assert documents[0]["content"] == "Updated content"
    assert len(repository.document_versions(documents[0]["id"])) == 2
    assert repository.verify() == {"checked": 1, "valid": 1, "invalid": 0}


def test_collector_records_failed_run_without_marking_source_success(tmp_path: Path):
    storage = _storage(tmp_path)

    class BrokenConnector:
        def collect(self, **_kwargs):
            raise RuntimeError("simulated source failure")

    collector = KnowledgeCollector(storage, connectors={"nvd": BrokenConnector()})
    collector.sources()

    with pytest.raises(RuntimeError, match="simulated source failure"):
        collector.collect("nvd")

    source = collector.repository.source("nvd")
    run = collector.repository.history(1)[0]
    assert source is not None
    assert source["last_status"] == "failed"
    assert source["last_success_at"] is None
    assert run["status"] == "failed"
    assert run["error"] == "simulated source failure"


def test_collector_blocks_network_sources_outside_direct_mode(tmp_path: Path):
    storage = _storage(tmp_path)
    storage.set_setting("network_mode", "offline")
    called = False

    class ForbiddenConnector:
        def collect(self, **_kwargs):
            nonlocal called
            called = True
            return CollectionBatch(())

    collector = KnowledgeCollector(storage, connectors={"nvd": ForbiddenConnector()})
    collector.sources()

    with pytest.raises(RuntimeError, match="downloads are disabled"):
        collector.collect("nvd")

    assert not called
    assert collector.repository.history(1)[0]["status"] == "failed"


def test_partial_collection_does_not_advance_last_success(tmp_path: Path):
    storage = _storage(tmp_path)

    class OneInvalidRecordConnector:
        def collect(self, **_kwargs):
            return CollectionBatch(({"external_id": "invalid"},))

    collector = KnowledgeCollector(
        storage, connectors={"nvd": OneInvalidRecordConnector()}
    )
    collector.sources()
    result = collector.collect("nvd")

    source = collector.repository.source("nvd")
    assert source is not None
    assert result.status == "partial"
    assert result.quarantined == 1
    assert source["last_success_at"] is None


def test_collection_can_be_retried_after_a_mid_batch_failure(tmp_path: Path):
    storage = _storage(tmp_path)
    repository = KnowledgeRepository(storage)
    original_upsert = repository.upsert
    upsert_count = 0
    should_fail = True

    def fail_on_second_document(document):
        nonlocal upsert_count, should_fail
        upsert_count += 1
        if should_fail and upsert_count == 2:
            should_fail = False
            raise RuntimeError("simulated mid-batch failure")
        return original_upsert(document)

    repository.upsert = fail_on_second_document

    class TwoRecordsConnector:
        def collect(self, **_kwargs):
            return CollectionBatch(
                (
                    _candidate(),
                    {
                        **_candidate(),
                        "external_id": "CVE-2025-67890",
                    },
                )
            )

    collector = KnowledgeCollector(
        storage,
        repository=repository,
        connectors={"nvd": TwoRecordsConnector()},
    )
    collector.sources()

    with pytest.raises(RuntimeError, match="mid-batch failure"):
        collector.collect("nvd")

    repository.upsert = original_upsert
    result = collector.collect("nvd")

    documents = repository.search(source="nvd")
    assert result.status == "success"
    assert result.inserted == 1
    assert result.unchanged == 1
    assert len(documents) == 2
    assert [len(repository.document_versions(item["id"])) for item in documents] == [
        1,
        1,
    ]
    assert [run["status"] for run in repository.history(2)] == ["success", "failed"]


def test_scheduler_uses_collector_overlap_for_nvd_and_is_opt_in(tmp_path: Path):
    storage = _storage(tmp_path)
    since_values: list[str | None] = []

    class EmptyConnector:
        def collect(self, *, since=None, **_kwargs):
            since_values.append(since)
            return CollectionBatch(())

    collector = KnowledgeCollector(storage, connectors={"nvd": EmptyConnector()})
    sources = collector.sources()
    for source in sources:
        collector.repository.set_source_enabled(source["name"], source["name"] == "nvd")
    last_success = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    with storage.connect() as connection:
        connection.execute(
            "UPDATE knowledge_sources SET last_success_at = ? WHERE name = 'nvd'",
            (last_success,),
        )

    scheduler = KnowledgeScheduler(collector)
    assert scheduler.run_due() == []
    scheduler.configure(enabled=True, interval_hours=1)
    summaries = scheduler.run_due()

    expected_since = datetime.fromisoformat(last_success) - timedelta(minutes=5)
    actual_since = datetime.fromisoformat(since_values[0])
    assert len(summaries) == 1
    assert abs((actual_since - expected_since).total_seconds()) < 2


def test_nvd_connector_pages_without_skipping_records():
    class PagedClient:
        def __init__(self):
            self.starts: list[int] = []

        def fetch_json(self, url: str, **_kwargs):
            query = parse_qs(urlsplit(url).query)
            start = int(query["startIndex"][0])
            size = int(query["resultsPerPage"][0])
            self.starts.append(start)
            records = [
                {"cve": {"id": f"CVE-2025-{index:04d}"}}
                for index in range(start, min(start + size, 5))
            ]
            return {"totalResults": 5, "vulnerabilities": records}

    client = PagedClient()
    batch = NVDConnector(client, page_size=2).collect(limit=3)

    assert client.starts == [0, 2]
    assert [item["external_id"] for item in batch.documents] == [
        "CVE-2025-0000",
        "CVE-2025-0001",
        "CVE-2025-0002",
    ]


def test_cisa_kev_date_only_fields_are_collected_and_searchable(tmp_path: Path):
    class KevClient:
        def fetch_json(self, *_args, **_kwargs):
            return {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-12345",
                        "vendorProject": "Example",
                        "product": "Widget",
                        "vulnerabilityName": "Example issue",
                        "dateAdded": "2025-01-02",
                        "dueDate": "2025-02-01",
                        "requiredAction": "Apply the vendor update",
                    }
                ]
            }

    storage = Storage(tmp_path / "kev.db")
    storage.migrate()
    connector = CISAKEVConnector(KevClient())
    collector = KnowledgeCollector(
        storage, connectors={"cisa-kev": connector}
    )
    result = collector.collect("cisa-kev")

    record = collector.repository.search(
        source="cisa-kev", document_type="cisa_kev"
    )[0]
    assert result.status == "success"
    assert record["published_at"] == "2025-01-02"
    assert record["metadata"]["due_date"] == "2025-02-01"


def test_cve_org_enrichment_uses_cached_nvd_identifiers(tmp_path: Path):
    storage = _storage(tmp_path)
    repository = KnowledgeRepository(storage)
    nvd_source = repository.ensure_sources(
        [KnowledgeSourceDefinition("nvd", "api", "https://services.nvd.nist.gov")]
    )[0]
    nvd_document = KnowledgeProcessor().normalize(
        nvd_source["id"], "nvd", _candidate()
    ).document
    assert nvd_document is not None
    repository.upsert(nvd_document)

    class RegistryClient:
        requested: list[str] = []

        def fetch_json(self, url: str, **_kwargs):
            self.requested.append(url)
            return {
                "cveMetadata": {
                    "cveId": "CVE-2025-12345",
                    "state": "PUBLISHED",
                    "assignerShortName": "Example CNA",
                },
                "containers": {
                    "cna": {
                        "title": "Registry title",
                        "descriptions": [
                            {"lang": "en", "value": "Registry description"}
                        ],
                    }
                },
            }

    client = RegistryClient()
    storage.set_setting("network_mode", "direct")
    collector = KnowledgeCollector(
        storage,
        repository=repository,
        connectors={"cve-org": CVEOrgConnector(client)},
    )
    result = collector.collect("cve-org")

    documents = repository.search(source="cve-org")
    assert result.inserted == 1
    assert documents[0]["title"] == "Registry title"
    assert "CVE-2025-12345" in client.requested[0]


def test_attack_and_cwe_connectors_normalize_mitre_records():
    class AttackClient:
        def fetch_json(self, url: str, **_kwargs):
            assert url == ATTACK_DATA_URL
            return {
                "objects": [
                    {
                        "id": "attack-pattern--example",
                        "type": "attack-pattern",
                        "name": "Command and Scripting Interpreter",
                        "description": "Execute commands.",
                        "external_references": [
                            {
                                "source_name": "mitre-attack",
                                "external_id": "T1059",
                            }
                        ],
                    }
                ]
            }

    attack_batch = MITREAttackConnector(AttackClient()).collect(limit=10)
    attack_result = KnowledgeProcessor().normalize(
        1, "mitre-attack", attack_batch.documents[0]
    )
    assert attack_result.document is not None
    assert attack_result.document.external_id == "T1059"
    assert attack_result.document.canonical_url.endswith("/techniques/T1059/")

    xml = (
        b'<Weaknesses xmlns="http://cwe.mitre.org/cwe-7">'
        b'<Weakness ID="79" Name="Improper Neutralization">'
        b"<Description>Untrusted input is not neutralized.</Description>"
        b"</Weakness></Weaknesses>"
    )
    archive_stream = io.BytesIO()
    with zipfile.ZipFile(archive_stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("cwec.xml", xml)

    class CweClient:
        def fetch_bytes(self, url: str, **_kwargs):
            assert url == CWE_XML_URL
            return archive_stream.getvalue()

    cwe_batch = MITRECWEConnector(CweClient()).collect(limit=10)
    cwe_result = KnowledgeProcessor().normalize(1, "mitre-cwe", cwe_batch.documents[0])
    assert cwe_result.document is not None
    assert cwe_result.document.external_id == "CWE-79"
    assert "Untrusted input" in cwe_result.document.content


class _Response:
    status = 200

    def __init__(
        self,
        body: bytes,
        *,
        content_type: str = "application/json",
        final_url: str = "https://services.nvd.nist.gov/ok",
    ):
        self.body = body
        self.final_url = final_url
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self.headers["Content-Length"] = str(len(body))

    def geturl(self):
        return self.final_url

    def read(self, size: int):
        return self.body[:size]

    def close(self):
        pass


def test_http_client_bounds_payload_and_checks_final_host_and_mime():
    resolver = lambda *_args, **_kwargs: [
        (None, None, None, None, ("8.8.8.8", 443))
    ]
    client = KnowledgeHttpClient(
        resolver=resolver,
        requester=lambda *_args: _Response(b'{"ok":true}'),
        max_retries=0,
    )
    assert client.fetch_json(
        "https://services.nvd.nist.gov/ok",
        allowed_host="services.nvd.nist.gov",
    ) == {"ok": True}

    redirected = KnowledgeHttpClient(
        resolver=resolver,
        requester=lambda *_args: _Response(
            b"{}", final_url="https://example.com/redirect"
        ),
        max_retries=0,
    )
    with pytest.raises(KnowledgeSourceError, match="approved HTTPS URL"):
        redirected.fetch_json(
            "https://services.nvd.nist.gov/ok",
            allowed_host="services.nvd.nist.gov",
        )

    wrong_mime = KnowledgeHttpClient(
        resolver=resolver,
        requester=lambda *_args: _Response(b"{}", content_type="text/html"),
        max_retries=0,
    )
    with pytest.raises(KnowledgeSourceError, match="MIME type"):
        wrong_mime.fetch_json(
            "https://services.nvd.nist.gov/ok",
            allowed_host="services.nvd.nist.gov",
        )


def test_http_client_rejects_private_dns_before_request():
    requested = False

    def requester(*_args):
        nonlocal requested
        requested = True
        return _Response(b"{}")

    client = KnowledgeHttpClient(
        resolver=lambda *_args, **_kwargs: [
            (None, None, None, None, ("127.0.0.1", 443))
        ],
        requester=requester,
        max_retries=0,
    )

    with pytest.raises(KnowledgeSourceError, match="non-public IP"):
        client.fetch_json(
            "https://services.nvd.nist.gov/ok",
            allowed_host="services.nvd.nist.gov",
        )
    assert not requested


def test_http_client_retries_rate_limited_responses_with_retry_after():
    calls = 0
    delays: list[float] = []
    retry_headers = Message()
    retry_headers["Retry-After"] = "0.25"

    def requester(*_args):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise urllib.error.HTTPError(
                "https://services.nvd.nist.gov/ok",
                429,
                "rate limited",
                retry_headers,
                None,
            )
        return _Response(b'{"ok":true}')

    client = KnowledgeHttpClient(
        resolver=lambda *_args, **_kwargs: [
            (None, None, None, None, ("8.8.8.8", 443))
        ],
        requester=requester,
        max_retries=1,
        sleeper=delays.append,
        rate_limiter=HostRateLimiter({"services.nvd.nist.gov": 0}),
    )

    assert client.fetch_json(
        "https://services.nvd.nist.gov/ok",
        allowed_host="services.nvd.nist.gov",
    ) == {"ok": True}
    assert calls == 2
    assert delays == [0.25]


def test_documentation_connector_checks_robots_and_extracts_provenance():
    class DocumentationClient:
        def allow_host(self, _host):
            return None

        def fetch_bytes(self, url, **_kwargs):
            if url.endswith("/robots.txt"):
                return b"User-agent: *\nAllow: /\n"
            return (
                b'<html><head><title>Project guide</title>'
                b'<meta name="description" content="Official guide">'
                b'<meta name="version" content="2.4">'
                b'<meta property="article:modified_time" '
                b'content="2025-01-02T00:00:00Z">'
                b'</head><body><nav>Navigation</nav><main>'
                b'<p>Install the project safely.</p>'
                b'<script>ignored_script()</script></main></body></html>'
            )

    connector = DocumentationConnector(
        DocumentationClient(),
        KnowledgeSourceDefinition(
            "project-guide",
            "documentation",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
        ),
        "2025-01-01T00:00:00+00:00",
    )

    batch = connector.collect(limit=1)
    candidate = batch.documents[0]

    assert candidate["title"] == "Project guide"
    assert candidate["content"] == "Install the project safely."
    assert candidate["canonical_url"] == "https://docs.example.org/security"
    assert candidate["modified_at"] == "2025-01-02T00:00:00Z"
    assert candidate["metadata"]["version"] == "2.4"
    assert candidate["metadata"]["terms_reviewed_at"] == "2025-01-01T00:00:00+00:00"
    assert len(candidate["metadata"]["original_content_sha256"]) == 64
    assert candidate["raw_payload"]["size_bytes"] <= MAX_DOCUMENTATION_BYTES



def test_documentation_connector_rechecks_robots_policy_for_each_collection():
    class DocumentationClient:
        robots_requests = 0

        def allow_host(self, _host):
            return None

        def fetch_bytes(self, url, **_kwargs):
            if url.endswith("/robots.txt"):
                self.robots_requests += 1
                if self.robots_requests == 1:
                    return b"User-agent: *\\nAllow: /\\n"
                return b"User-agent: *\\nDisallow: /\\n"
            return b"<html><title>Guide</title><p>Public guidance</p></html>"

    client = DocumentationClient()
    connector = DocumentationConnector(
        client,
        KnowledgeSourceDefinition(
            "project-guide",
            "documentation",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
        ),
        "reviewed",
    )

    assert connector.collect(limit=1).documents
    assert client.robots_requests == 1

    with pytest.raises(KnowledgeSourceError, match="disallows collection"):
        connector.collect(limit=1)
    assert client.robots_requests == 2


def test_documentation_connector_fails_closed_for_robots_and_bad_content():
    class DocumentationClient:
        body = b"User-agent: *\nDisallow: /"

        def allow_host(self, _host):
            return None

        def fetch_bytes(self, url, **_kwargs):
            return self.body

    client = DocumentationClient()
    connector = DocumentationConnector(
        client,
        KnowledgeSourceDefinition(
            "project-guide",
            "documentation",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
        ),
        "reviewed",
    )
    with pytest.raises(KnowledgeSourceError, match="disallows collection"):
        connector.collect(limit=1)

    valid_client = DocumentationClient()
    valid_client.body = b"User-agent: *\nAllow: /\n"

    def invalid_utf8(url, **_kwargs):
        return b"User-agent: *\nAllow: /\n" if url.endswith("/robots.txt") else b"\xff"

    valid_client.fetch_bytes = invalid_utf8
    invalid_connector = DocumentationConnector(
        valid_client,
        KnowledgeSourceDefinition(
            "project-guide",
            "documentation",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
        ),
        "reviewed",
    )
    with pytest.raises(KnowledgeSourceError, match="not valid UTF-8"):
        invalid_connector.collect(limit=1)

    oversized_client = DocumentationClient()
    oversized_client.body = b"User-agent: *\nAllow: /\n"
    oversized_client.fetch_bytes = (
        lambda url, **_kwargs: oversized_client.body
        if url.endswith("/robots.txt")
        else b"x" * (MAX_DOCUMENTATION_BYTES + 1)
    )
    oversized_connector = DocumentationConnector(
        oversized_client,
        KnowledgeSourceDefinition(
            "project-guide",
            "documentation",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
        ),
        "reviewed",
    )
    with pytest.raises(KnowledgeSourceError, match="size limit"):
        oversized_connector.collect(limit=1)


def test_documentation_source_registration_and_updates_are_versioned(tmp_path: Path):
    storage = _storage(tmp_path)
    repository = KnowledgeRepository(storage)
    with pytest.raises(ValueError, match="terms must be reviewed"):
        repository.register_documentation_source(
            "project-guide",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
            terms_reviewed=False,
        )
    with pytest.raises(ValueError, match="non-public"):
        repository.register_documentation_source(
            "project-guide",
            "https://127.0.0.1/security",
            terms_url="https://docs.example.org/terms",
            terms_reviewed=True,
        )
    with pytest.raises(ValueError, match="trust_score"):
        repository.register_documentation_source(
            "project-guide",
            "https://docs.example.org/security",
            terms_url="https://docs.example.org/terms",
            terms_reviewed=True,
            trust_score=float("nan"),
        )
    source = repository.register_documentation_source(
        "project-guide",
        "https://docs.example.org/security",
        terms_url="https://docs.example.org/terms",
        terms_reviewed=True,
    )
    assert source["trust_score"] is None

    class DocumentationClient:
        page = b"<html><title>Guide</title><p>First version</p></html>"

        def allow_host(self, _host):
            return None

        def fetch_bytes(self, url, **_kwargs):
            if url.endswith("/robots.txt"):
                return b"User-agent: *\nAllow: /\n"
            return self.page

    client = DocumentationClient()
    collector = KnowledgeCollector(storage, repository=repository, client=client)
    first = collector.collect("project-guide")
    client.page = b"<html><title>Guide</title><p>Updated version</p></html>"
    second = collector.collect("project-guide")

    documents = repository.search(source="project-guide")
    assert first.inserted == 1
    assert second.updated == 1
    assert len(documents) == 1
    assert documents[0]["content"] == "Updated version"
    assert len(repository.document_versions(documents[0]["id"])) == 2
    assert repository.verify()["invalid"] == 0


def test_v8_migration_preserves_existing_v7_documents(tmp_path: Path):
    storage = _storage(tmp_path)
    repository = KnowledgeRepository(storage)
    source = repository.ensure_sources(
        [KnowledgeSourceDefinition("nvd", "api", "https://services.nvd.nist.gov")]
    )[0]
    document = KnowledgeProcessor().normalize(
        source["id"], "nvd", _candidate()
    ).document
    assert document is not None
    assert repository.upsert(document) == "inserted"

    with storage.connect() as connection:
        for table in (
            "analysis_observation_evidence",
            "analysis_run_snapshots",
            "analysis_observations",
        ):
            connection.execute(f'DROP TABLE "{table}"')
        for trigger in (
            "rag_chunks_fts_insert",
            "rag_chunks_fts_update",
            "rag_chunks_fts_delete",
        ):
            connection.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
        connection.execute("DROP TABLE IF EXISTS rag_chunks_fts")
        for table in ("rag_embeddings", "rag_chunks", "rag_index_runs"):
            connection.execute(f'DROP TABLE IF EXISTS "{table}"')
        for index in (
            "idx_knowledge_documents_type_published",
            "idx_knowledge_documents_source_external",
            "idx_knowledge_documents_verification",
            "idx_knowledge_versions_document",
            "idx_knowledge_quarantine_source",
            "idx_knowledge_runs_source_started",
        ):
            connection.execute(f'DROP INDEX "{index}"')
        for table in (
            "knowledge_collection_runs",
            "knowledge_quarantine",
            "knowledge_document_versions",
        ):
            connection.execute(f'DROP TABLE "{table}"')
        for column in (
            "last_verified_at",
            "schema_version",
            "verification_status",
            "confidence",
            "content_hash",
            "modified_at",
            "canonical_url",
            "description",
            "document_type",
        ):
            connection.execute(
                f'ALTER TABLE knowledge_documents DROP COLUMN "{column}"'
            )
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("PRAGMA user_version = 7")

    assert storage.migrate() == 12
    documents = repository.search(source="nvd")
    assert len(documents) == 1
    assert documents[0]["external_id"] == "CVE-2025-12345"
    assert documents[0]["content"] == "Example content"
    assert len(repository.document_versions(documents[0]["id"])) == 1


def test_v12_migration_adds_source_policy_columns_without_losing_sources(tmp_path: Path):
    storage = _storage(tmp_path)
    repository = KnowledgeRepository(storage)
    source = repository.ensure_sources(
        [
            KnowledgeSourceDefinition(
                "nvd", "api", "https://services.nvd.nist.gov"
            )
        ]
    )[0]
    with storage.connect() as connection:
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("PRAGMA user_version=11")

    assert storage.migrate() == 12
    upgraded = repository.source("nvd")
    assert upgraded is not None
    assert upgraded["id"] == source["id"]
    assert upgraded["source_uri"] == "https://services.nvd.nist.gov"
    assert upgraded["terms_url"] is None
    assert upgraded["trust_score"] is None
    assert storage.get_setting("migration.v12.status") == "complete"
    assert storage.get_setting("migration.v12.backup_path")


def test_v12_migration_requires_manual_recovery_for_partial_schema(tmp_path: Path):
    storage = _storage(tmp_path)
    with storage.connect() as connection:
        for column in ("terms_reviewed_at", "trust_score", "terms_url"):
            connection.execute(
                f'ALTER TABLE knowledge_sources DROP COLUMN "{column}"'
            )
        connection.execute("ALTER TABLE knowledge_sources ADD COLUMN terms_url TEXT")
        connection.execute("PRAGMA user_version=11")

    with pytest.raises(MigrationRecoveryRequired, match="No automatic restore"):
        storage.migrate()

    assert storage.get_setting("migration.v12.status") == "recovery_required"
    with storage.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 11


def test_knowledge_cli_exposes_sources_and_opt_in_scheduler(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))

    assert main(["knowledge", "sources"]) == 0
    assert '"nvd"' in capsys.readouterr().out
    assert main(["knowledge", "status"]) == 0
    assert '"documents": 0' in capsys.readouterr().out
    assert main(["knowledge", "index"]) == 0
    assert '"status": "success"' in capsys.readouterr().out
    assert main(
        [
            "knowledge",
            "add-source",
            "project-guide",
            "https://docs.example.org/security",
            "--terms-url",
            "https://docs.example.org/terms",
            "--terms-reviewed",
        ]
    ) == 0
    assert '"trust_score": null' in capsys.readouterr().out
    assert main(["knowledge", "schedule", "status"]) == 0
    assert '"enabled": false' in capsys.readouterr().out
    assert main(
        ["knowledge", "schedule", "enable", "--interval-hours", "12"]
    ) == 0
    assert "interval=12h" in capsys.readouterr().out
    assert main(["knowledge", "schedule", "disable"]) == 0
    assert "disabled" in capsys.readouterr().out
