from __future__ import annotations

import json
import math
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

    def _get(self, url: str) -> dict[str, Any]:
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
