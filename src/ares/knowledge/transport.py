from __future__ import annotations

import ipaddress
import json
import random
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from threading import Lock
from typing import Callable


MAX_JSON_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT = 15.0
ALLOWED_HOSTS = frozenset(
    {
        "services.nvd.nist.gov",
        "cveawg.mitre.org",
        "www.cisa.gov",
        "raw.githubusercontent.com",
        "cwe.mitre.org",
    }
)


class KnowledgeSourceError(RuntimeError):
    """Raised when an external knowledge source cannot be safely read."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HostRateLimiter:
    def __init__(
        self,
        intervals: dict[str, float] | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.intervals = intervals or {}
        self.clock = clock
        self.sleeper = sleeper
        self._next_request: dict[str, float] = {}
        self._lock = Lock()

    def wait(self, host: str) -> None:
        interval = self.intervals.get(host, 1.0)
        if interval <= 0:
            return
        with self._lock:
            now = self.clock()
            delay = max(0.0, self._next_request.get(host, now) - now)
            self._next_request[host] = now + delay + interval
        if delay:
            self.sleeper(delay)


class KnowledgeHttpClient:
    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = 3,
        sleeper: Callable[[float], None] = time.sleep,
        jitter: Callable[[float, float], float] = random.uniform,
        resolver: Callable[..., object] = socket.getaddrinfo,
        requester: Callable[[urllib.request.Request, float], object] | None = None,
        rate_limiter: HostRateLimiter | None = None,
        allowed_hosts: frozenset[str] | set[str] = frozenset(),
    ) -> None:
        if not 0 < timeout <= 60:
            raise ValueError("Knowledge HTTP timeout must be between 0 and 60 seconds")
        if not 0 <= max_retries <= 5:
            raise ValueError("Knowledge HTTP retries must be between 0 and 5")
        self.timeout = timeout
        self.max_retries = max_retries
        self.sleeper = sleeper
        self.jitter = jitter
        self.resolver = resolver
        self.requester = requester
        self.allowed_hosts = frozenset((*ALLOWED_HOSTS, *allowed_hosts))
        self.rate_limiter = rate_limiter or HostRateLimiter(
            {"services.nvd.nist.gov": 6.0, "cveawg.mitre.org": 1.0}
        )

    def allow_host(self, host: str) -> None:
        normalized = host.casefold().rstrip(".")
        if (
            not normalized
            or len(normalized) > 253
            or re.fullmatch(r"[a-z0-9.-]+", normalized) is None
            or any(
                not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                for label in normalized.split(".")
            )
        ):
            raise KnowledgeSourceError("Knowledge source host is invalid")
        self.allowed_hosts = frozenset((*self.allowed_hosts, normalized))

    def fetch_json(
        self,
        url: str,
        *,
        allowed_host: str,
        max_bytes: int = MAX_JSON_BYTES,
        allow_not_found: bool = False,
        accepted_mime: tuple[str, ...] = ("application/json",),
    ) -> object | None:
        body = self.fetch_bytes(
            url,
            allowed_host=allowed_host,
            accepted_mime=accepted_mime,
            max_bytes=max_bytes,
            allow_not_found=allow_not_found,
        )
        if body is None:
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KnowledgeSourceError("Source returned invalid UTF-8 JSON") from exc

    def fetch_bytes(
        self,
        url: str,
        *,
        allowed_host: str,
        accepted_mime: tuple[str, ...],
        max_bytes: int,
        allow_not_found: bool = False,
    ) -> bytes | None:
        host = _validate_source_url(url, allowed_host, self.allowed_hosts)
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self._assert_public_dns(host)
        request = urllib.request.Request(
            url,
            headers={
                "Accept": ", ".join(accepted_mime),
                "User-Agent": "ARES-Knowledge-Collector/1.0",
            },
            method="GET",
        )
        for attempt in range(self.max_retries + 1):
            self.rate_limiter.wait(host)
            try:
                response = self._open(request)
                with closing(response):
                    status = int(getattr(response, "status", 200))
                    if status != 200:
                        raise KnowledgeSourceError(
                            f"Source returned unexpected HTTP status {status}"
                        )
                    final_url = str(response.geturl())
                    if (
                        _validate_source_url(
                            final_url, allowed_host, self.allowed_hosts
                        )
                        != host
                    ):
                        raise KnowledgeSourceError(
                            "Source response resolved to an unapproved host"
                        )
                    headers = response.headers
                    content_type = headers.get_content_type().lower()
                    if content_type not in accepted_mime:
                        raise KnowledgeSourceError(
                            f"Source returned unsupported MIME type {content_type}"
                        )
                    raw_length = headers.get("Content-Length")
                    if raw_length:
                        try:
                            if int(raw_length) > max_bytes:
                                raise KnowledgeSourceError(
                                    "Source response exceeded the size limit"
                                )
                        except ValueError as exc:
                            raise KnowledgeSourceError(
                                "Source returned an invalid Content-Length"
                            ) from exc
                    body = response.read(max_bytes + 1)
                    if len(body) > max_bytes:
                        raise KnowledgeSourceError(
                            "Source response exceeded the size limit"
                        )
                    return body
            except urllib.error.HTTPError as exc:
                if exc.code == 404 and allow_not_found:
                    return None
                retryable = exc.code == 429 or 500 <= exc.code <= 599
                if not retryable or attempt == self.max_retries:
                    raise KnowledgeSourceError(
                        f"Source returned HTTP {exc.code}"
                    ) from exc
                delay = _retry_after(exc.headers.get("Retry-After"))
                self.sleeper(
                    delay
                    if delay is not None
                    else min(30.0, 0.5 * (2**attempt) + self.jitter(0.0, 0.25))
                )
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt == self.max_retries:
                    raise KnowledgeSourceError("Knowledge source request failed") from exc
                self.sleeper(
                    min(30.0, 0.5 * (2**attempt) + self.jitter(0.0, 0.25))
                )
        raise KnowledgeSourceError("Knowledge source request exhausted retries")

    def _open(self, request: urllib.request.Request):
        if self.requester is not None:
            return self.requester(request, self.timeout)
        opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.ProxyHandler({}),
        )
        return opener.open(request, timeout=self.timeout)

    def _assert_public_dns(self, host: str) -> None:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if host not in self.allowed_hosts:
                raise KnowledgeSourceError("Knowledge source host is not allowlisted")
            try:
                results = self.resolver(host, 443, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise KnowledgeSourceError("Knowledge source hostname did not resolve") from exc
            addresses = [result[4][0].split("%", 1)[0] for result in results]
        else:
            addresses = [str(address)]
        if not addresses:
            raise KnowledgeSourceError("Knowledge source hostname has no address")
        for value in addresses:
            try:
                resolved = ipaddress.ip_address(value)
            except ValueError as exc:
                raise KnowledgeSourceError("Knowledge source resolved to an invalid IP") from exc
            if not resolved.is_global:
                raise KnowledgeSourceError(
                    "Knowledge source resolved to a non-public IP address"
                )


def _validate_source_url(
    url: str, allowed_host: str, allowed_hosts: frozenset[str] = ALLOWED_HOSTS
) -> str:
    if allowed_host not in allowed_hosts:
        raise KnowledgeSourceError("Knowledge source host is not allowlisted")
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise KnowledgeSourceError("Knowledge source URL is malformed") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname != allowed_host
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.fragment
    ):
        raise KnowledgeSourceError("Knowledge source URL is not an approved HTTPS URL")
    return parsed.hostname


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, min(30.0, float(value)))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(
            0.0,
            min(30.0, (parsed - datetime.now(timezone.utc)).total_seconds()),
        )
