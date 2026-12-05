from __future__ import annotations

import json
import math
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


BASE_URL = "https://hacker-api.bugcrowd.com/v1/engagements"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024


class ResearcherAPIError(RuntimeError):
    """Raised when an authenticated researcher API request fails."""


@dataclass(frozen=True)
class EngagementSummary:
    external_id: str
    name: str
    code: str | None
    state: str | None
    engagement_type: str | None
    updated_at: str | None
    scope_url: str | None
    tagline: str | None = None
    safe_harbor_status: str | None = None
    industry: str | None = None
    created_at: str | None = None


class BugcrowdResearcherAPI:
    """Read-only Bugcrowd Hacker API client.

    The API token is accepted only in memory and is never logged or persisted
    by this class. Callers should load it from the OS keyring.
    """

    def __init__(self, token: str, *, timeout: float = 15.0) -> None:
        if not isinstance(token, str) or not token.strip():
            raise ValueError("A Bugcrowd Hacker API token is required")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
            or timeout > 60
        ):
            raise ValueError("API timeout must be a finite number between 0 and 60 seconds")
        self.token = token.strip()
        self.timeout = timeout

    def list_engagements(self, *, limit: int = 100) -> tuple[EngagementSummary, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("Engagement limit must be between 1 and 500")

        results: list[EngagementSummary] = []
        offset = 0
        while len(results) < limit:
            page_size = min(100, limit - len(results))
            query = urllib.parse.urlencode({"limit": page_size, "offset": offset})
            payload = self._get(f"{BASE_URL}?{query}")
            data = payload.get("data")
            pagination = payload.get("pagination")
            if not isinstance(data, list) or not isinstance(pagination, dict):
                raise ResearcherAPIError("Bugcrowd returned an invalid engagements schema")

            for item in data:
                if not isinstance(item, dict):
                    raise ResearcherAPIError("Bugcrowd returned an invalid engagement")
                identifier = item.get("id")
                attributes = item.get("attributes")
                links = item.get("links")
                if not isinstance(identifier, str) or not identifier:
                    raise ResearcherAPIError("Engagement is missing its identifier")
                if not isinstance(attributes, dict):
                    raise ResearcherAPIError("Engagement is missing its attributes")
                name = attributes.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise ResearcherAPIError("Engagement is missing its name")
                scope_url = links.get("scope") if isinstance(links, dict) else None
                if scope_url is not None and not _trusted_api_url(scope_url):
                    raise ResearcherAPIError("Bugcrowd returned an untrusted scope URL")
                results.append(
                    EngagementSummary(
                        external_id=identifier,
                        name=name.strip(),
                        code=_optional_string(attributes.get("code")),
                        state=_optional_string(attributes.get("state")),
                        engagement_type=_optional_string(attributes.get("engagement_type")),
                        updated_at=_optional_string(attributes.get("updated_at")),
                        scope_url=scope_url,
                        tagline=_optional_string(attributes.get("tagline")),
                        safe_harbor_status=_optional_string(attributes.get("safe_harbor_status")),
                        industry=_optional_string(attributes.get("industry")),
                        created_at=_optional_string(attributes.get("created_at")),
                    )
                )
                if len(results) >= limit:
                    break

            has_more = pagination.get("has_more")
            if not isinstance(has_more, bool):
                raise ResearcherAPIError("Bugcrowd pagination metadata is invalid")
            if not has_more or not data:
                break
            offset += len(data)
        return tuple(results)

    def get_engagement_scope(self, engagement_id: str) -> dict[str, Any] | None:
        """Fetch one published scope; None means Bugcrowd has not published it."""
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise ValueError("Engagement ID is required")
        if len(engagement_id) > 100 or any(
            character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
            for character in engagement_id
        ):
            raise ValueError("Engagement ID contains unsupported characters")
        url = f"{BASE_URL}/{urllib.parse.quote(engagement_id, safe='')}/scope"
        payload = self._get(url, allow_scope_not_published=True)
        if payload is None:
            return None
        if payload.get("engagement_id") != engagement_id:
            raise ResearcherAPIError("Bugcrowd returned a mismatched engagement scope")
        for field in ("in_scope", "out_of_scope", "vrt_exclusions"):
            if not isinstance(payload.get(field), list):
                raise ResearcherAPIError(f"Bugcrowd scope field {field} is invalid")
        for field in ("in_scope", "out_of_scope"):
            for item in payload[field]:
                if not isinstance(item, dict) or not isinstance(item.get("value"), str):
                    raise ResearcherAPIError(f"Bugcrowd scope field {field} contains an invalid target")
                if not item["value"].strip() or len(item["value"]) > 2048:
                    raise ResearcherAPIError(f"Bugcrowd scope field {field} contains an invalid target")
        return payload

    def _get(
        self,
        url: str,
        *,
        allow_scope_not_published: bool = False,
        _rate_retries: int = 0,
    ) -> dict[str, Any] | None:
        if not _trusted_api_url(url):
            raise ResearcherAPIError("Refusing to send credentials to an untrusted host")
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": self.token,
                "User-Agent": "ARES-Bug-Bounty-Assistant/1.0",
            },
            method="GET",
        )
        try:
            # Do not follow redirects: urllib's default redirect handler may
            # forward Authorization headers to a different host.
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise ResearcherAPIError(
                        f"Bugcrowd API returned HTTP {response.status}"
                    )
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and _rate_retries < 2:
                retry_after = None
                if exc.headers is not None:
                    retry_after = exc.headers.get("Retry-After")
                try:
                    delay = float(retry_after) if retry_after is not None else 60.0
                except (TypeError, ValueError):
                    try:
                        retry_at = parsedate_to_datetime(retry_after)
                        if retry_at.tzinfo is None:
                            retry_at = retry_at.replace(tzinfo=timezone.utc)
                        delay = (retry_at - datetime.now(timezone.utc)).total_seconds()
                    except (TypeError, ValueError, OverflowError):
                        delay = 60.0
                if not math.isfinite(delay) or delay < 0:
                    delay = 1.0
                # Bugcrowd documents a shared read limit of 60 requests/minute.
                # Honor Retry-After rather than failing an otherwise valid sync.
                time.sleep(min(max(delay, 1.0), 120.0))
                return self._get(
                    url,
                    allow_scope_not_published=allow_scope_not_published,
                    _rate_retries=_rate_retries + 1,
                )
            # The scope endpoint uses a structured 404 code when no scope is published.
            # Inspect it without ever copying the response body into an exception.
            if allow_scope_not_published and exc.code == 404:
                try:
                    error_payload = json.loads(exc.read(MAX_RESPONSE_BYTES + 1).decode("utf-8"))
                    errors = error_payload.get("errors", []) if isinstance(error_payload, dict) else []
                    if any(
                        isinstance(item, dict) and item.get("code") == "scope_not_published"
                        for item in errors
                    ):
                        return None
                except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                    pass
            # Never include response bodies or request headers: they may contain secrets.
            raise ResearcherAPIError(
                f"Bugcrowd API request failed with HTTP {exc.code}"
            ) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ResearcherAPIError(
                f"Bugcrowd API is unreachable: {type(exc).__name__}"
            ) from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ResearcherAPIError("Bugcrowd API response exceeded the size limit")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ResearcherAPIError("Bugcrowd API returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise ResearcherAPIError("Bugcrowd API returned an invalid response")
        return payload


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _trusted_api_url(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
        return (
            parsed.scheme == "https"
            and parsed.hostname == "hacker-api.bugcrowd.com"
            and parsed.port in (None, 443)
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        # urlsplit may raise for malformed IPv6 authorities or invalid ports.
        return False


def _optional_string(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None
