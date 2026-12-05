import io
import json
from unittest.mock import patch

import pytest

from ares.discovery.api import (
    BugcrowdResearcherAPI,
    ResearcherAPIError,
)


class _Response:
    status = 200

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, size=-1):
        return self.payload[:size]


def _engagement(identifier="eng-1", **attributes):
    return {
        "id": identifier,
        "type": "engagement",
        "attributes": {
            "name": "Example Program",
            "code": "example",
            "state": "ongoing",
            "engagement_type": "bug_bounty",
            "updated_at": "2026-12-01T10:00:00Z",
            **attributes,
        },
        "links": {
            "scope": "https://hacker-api.bugcrowd.com/v1/engagements/eng-1/scope"
        },
    }


def test_bugcrowd_client_reads_and_normalizes_engagements():
    payload = {
        "data": [_engagement()],
        "pagination": {"offset": 0, "limit": 100, "total_count": 1, "has_more": False},
    }
    class _RecordingOpener:
        request = None

        def open(self, request, timeout):
            self.request = request
            return _Response(payload)

    opener = _RecordingOpener()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener) as mocked:
        records = BugcrowdResearcherAPI("Token example-secret").list_engagements()

    assert len(records) == 1
    assert records[0].external_id == "eng-1"
    assert records[0].name == "Example Program"
    assert records[0].scope_url.endswith("/scope")
    assert isinstance(mocked.call_args.args[0], __import__("ares.discovery.api", fromlist=["_NoRedirectHandler"])._NoRedirectHandler)
    assert opener.request.get_header("Authorization") == "Token example-secret"
    assert opener.request.get_method() == "GET"


def test_bugcrowd_client_follows_pagination():
    first = {
        "data": [_engagement("one")],
        "pagination": {"offset": 0, "limit": 1, "total_count": 2, "has_more": True},
    }
    second = {
        "data": [_engagement("two")],
        "pagination": {"offset": 1, "limit": 1, "total_count": 2, "has_more": False},
    }
    class _PaginatedOpener:
        def __init__(self):
            self.responses = iter([_Response(first), _Response(second)])
            self.requests = []

        def open(self, request, timeout):
            self.requests.append(request)
            return next(self.responses)

    opener = _PaginatedOpener()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        records = BugcrowdResearcherAPI("Token secret").list_engagements(limit=2)

    assert [item.external_id for item in records] == ["one", "two"]
    assert len(opener.requests) == 2
    assert "offset=1" in opener.requests[1].full_url


@pytest.mark.parametrize("limit", [0, -1, 501, True, "10"])
def test_bugcrowd_client_rejects_invalid_limits(limit):
    with pytest.raises(ValueError):
        BugcrowdResearcherAPI("Token secret").list_engagements(limit=limit)


def test_bugcrowd_client_rejects_missing_token():
    with pytest.raises(ValueError):
        BugcrowdResearcherAPI(" ")


def test_bugcrowd_client_rejects_untrusted_scope_url():
    payload = {
        "data": [_engagement()],
        "pagination": {"offset": 0, "limit": 100, "total_count": 1, "has_more": False},
    }
    payload["data"][0]["links"]["scope"] = "https://attacker.example/steal"
    opener = type("Opener", (), {"open": lambda self, request, timeout: _Response(payload)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError, match="untrusted scope URL"):
            BugcrowdResearcherAPI("Token secret").list_engagements()


def test_bugcrowd_client_rejects_invalid_pagination_schema():
    payload = {"data": [], "pagination": {"has_more": "false"}}
    opener = type("Opener", (), {"open": lambda self, request, timeout: _Response(payload)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError, match="pagination"):
            BugcrowdResearcherAPI("Token secret").list_engagements()


def test_bugcrowd_client_does_not_expose_http_error_body():
    import urllib.error

    error = urllib.error.HTTPError(
        "https://hacker-api.bugcrowd.com/v1/engagements",
        401,
        "Unauthorized",
        {},
        io.BytesIO(b"Token secret must not appear"),
    )
    opener = type("Opener", (), {"open": lambda self, request, timeout: (_ for _ in ()).throw(error)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError) as captured:
            BugcrowdResearcherAPI("Token secret").list_engagements()

    assert "Token secret" not in str(captured.value)


def test_cli_exposes_secure_bugcrowd_credentials_and_read_only_preview():
    from ares.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["credentials", "set", "bugcrowd"]).platform == "bugcrowd"
    preview = parser.parse_args(["programs", "api-preview", "bugcrowd", "--limit", "25"])
    assert preview.programs_command == "api-preview"
    assert preview.limit == 25


@pytest.mark.parametrize("timeout", [0, -1, 61, True, float("nan"), float("inf"), "15"])
def test_bugcrowd_client_rejects_invalid_timeouts(timeout):
    with pytest.raises(ValueError, match="timeout"):
        BugcrowdResearcherAPI("Token secret", timeout=timeout)


@pytest.mark.parametrize(
    "url",
    [
        "https://hacker-api.bugcrowd.com:invalid/v1/engagements",
        "https://[broken/v1/engagements",
        "http://hacker-api.bugcrowd.com/v1/engagements",
        "https://hacker-api.bugcrowd.com.attacker.example/v1/engagements",
        "https://user@hacker-api.bugcrowd.com/v1/engagements",
    ],
)
def test_bugcrowd_client_rejects_malformed_or_untrusted_urls(url):
    from ares.discovery.api import _trusted_api_url

    assert _trusted_api_url(url) is False


def test_bugcrowd_client_fetches_structured_engagement_scope():
    payload = {
        "engagement_id": "eng-1",
        "vrt_version": "1.14",
        "last_updated_at": "2026-12-01T10:00:00Z",
        "in_scope": [{"type": "website", "value": "app.example.com", "description": "App"}],
        "out_of_scope": [{"type": "website", "value": "admin.example.com", "reason": "Excluded"}],
        "vrt_exclusions": [{"id": "rule-1", "exclusion_type": "conditional", "notes": "Review"}],
    }
    opener = type("Opener", (), {"open": lambda self, request, timeout: _Response(payload)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        scope = BugcrowdResearcherAPI("Token secret").get_engagement_scope("eng-1")
    assert scope["in_scope"][0]["value"] == "app.example.com"
    assert scope["out_of_scope"][0]["value"] == "admin.example.com"
    assert scope["vrt_exclusions"][0]["id"] == "rule-1"


def test_bugcrowd_client_treats_scope_not_published_as_unavailable():
    import urllib.error
    body = json.dumps({"errors": [{"code": "scope_not_published"}]}).encode()
    error = urllib.error.HTTPError(
        "https://hacker-api.bugcrowd.com/v1/engagements/eng-1/scope",
        404, "Not Found", {}, io.BytesIO(body),
    )
    opener = type("Opener", (), {"open": lambda self, request, timeout: (_ for _ in ()).throw(error)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        assert BugcrowdResearcherAPI("Token secret").get_engagement_scope("eng-1") is None


def test_bugcrowd_client_rejects_mismatched_scope_id():
    payload = {
        "engagement_id": "other", "in_scope": [], "out_of_scope": [], "vrt_exclusions": [],
    }
    opener = type("Opener", (), {"open": lambda self, request, timeout: _Response(payload)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError, match="mismatched"):
            BugcrowdResearcherAPI("Token secret").get_engagement_scope("eng-1")


def test_bugcrowd_client_retries_rate_limit_using_retry_after():
    import urllib.error

    from email.message import Message

    payload = {"data": [], "pagination": {"offset": 0, "limit": 100, "total_count": 0, "has_more": False}}
    calls = {"count": 0}
    headers = Message()
    headers["Retry-After"] = "2"
    rate_error = urllib.error.HTTPError(
        "https://hacker-api.bugcrowd.com/v1/engagements",
        429, "Too Many Requests", headers, io.BytesIO(b"rate limited"),
    )

    class _RateLimitOpener:
        def open(self, request, timeout):
            calls["count"] += 1
            if calls["count"] == 1:
                raise rate_error
            return _Response(payload)

    opener = _RateLimitOpener()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with patch("ares.discovery.api.time.sleep") as sleep:
            records = BugcrowdResearcherAPI("Token secret").list_engagements()

    assert records == ()
    assert calls["count"] == 2
    sleep.assert_called_once_with(2.0)


def test_bugcrowd_client_parses_http_date_retry_after():
    import urllib.error
    from email.utils import format_datetime
    from datetime import datetime, timedelta, timezone

    body = {"data": [], "pagination": {"offset": 0, "limit": 100, "total_count": 0, "has_more": False}}
    calls = {"count": 0}
    headers = {"Retry-After": format_datetime(
        datetime(2015, 10, 21, 7, 28, tzinfo=timezone.utc), usegmt=True
    )}
    error = urllib.error.HTTPError(
        "https://hacker-api.bugcrowd.com/v1/engagements",
        429, "Too Many Requests", headers, io.BytesIO(b"rate limited"),
    )

    class _RetryOpener:
        def open(self, request, timeout):
            calls["count"] += 1
            if calls["count"] == 1:
                raise error
            return _Response(body)

    with patch("ares.discovery.api.urllib.request.build_opener", return_value=_RetryOpener()):
        with patch("ares.discovery.api.time.sleep") as sleep:
            assert BugcrowdResearcherAPI("Token secret").list_engagements() == ()
    assert calls["count"] == 2
    sleep.assert_called_once_with(1.0)


def test_bugcrowd_client_stops_after_bounded_rate_limit_retries():
    import urllib.error

    error = urllib.error.HTTPError(
        "https://hacker-api.bugcrowd.com/v1/engagements",
        429, "Too Many Requests", {"Retry-After": "1"}, io.BytesIO(b"rate limited"),
    )

    class _AlwaysLimited:
        calls = 0
        def open(self, request, timeout):
            self.calls += 1
            raise error

    opener = _AlwaysLimited()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with patch("ares.discovery.api.time.sleep") as sleep:
            with pytest.raises(ResearcherAPIError, match="HTTP 429"):
                BugcrowdResearcherAPI("Token secret").list_engagements()
    assert opener.calls == 3
    assert sleep.call_count == 2


@pytest.mark.parametrize(
    "scope_payload",
    [
        {"engagement_id": "eng-1", "in_scope": None, "out_of_scope": [], "vrt_exclusions": []},
        {"engagement_id": "eng-1", "in_scope": ["app.example.com"], "out_of_scope": [], "vrt_exclusions": []},
        {"engagement_id": "eng-1", "in_scope": [{"value": " " }], "out_of_scope": [], "vrt_exclusions": []},
        {"engagement_id": "eng-1", "in_scope": [{"value": "x" * 2049}], "out_of_scope": [], "vrt_exclusions": []},
    ],
)
def test_bugcrowd_client_rejects_malformed_scope_payloads(scope_payload):
    opener = type("Opener", (), {"open": lambda self, request, timeout: _Response(scope_payload)})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError):
            BugcrowdResearcherAPI("Token secret").get_engagement_scope("eng-1")


def test_bugcrowd_client_rejects_redirect_without_following_it():
    import urllib.error

    redirect = urllib.error.HTTPError(
        "https://hacker-api.bugcrowd.com/v1/engagements",
        302, "Found", {"Location": "https://attacker.example/collect"}, io.BytesIO(b""),
    )

    class _RedirectOpener:
        calls = 0
        def open(self, request, timeout):
            self.calls += 1
            raise redirect

    opener = _RedirectOpener()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError, match="HTTP 302"):
            BugcrowdResearcherAPI("Token secret").list_engagements()
    assert opener.calls == 1


def test_bugcrowd_client_rejects_oversized_response():
    from ares.discovery.api import MAX_RESPONSE_BYTES

    class _LargeResponse(_Response):
        def read(self, size=-1):
            return b"x" * (MAX_RESPONSE_BYTES + 1)

    opener = type("Opener", (), {"open": lambda self, request, timeout: _LargeResponse({})})()
    with patch("ares.discovery.api.urllib.request.build_opener", return_value=opener):
        with pytest.raises(ResearcherAPIError, match="size limit"):
            BugcrowdResearcherAPI("Token secret").list_engagements()
