from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable
from urllib.parse import urlsplit

from .scope import ScopeManager


DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 15.0
OBSERVED_HEADERS = frozenset(
    {
        "server",
        "x-powered-by",
        "content-type",
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    }
)


class ReconError(RuntimeError):
    """Raised when an authorized reconnaissance request cannot be completed."""


class AuthorizationError(ReconError):
    """Raised when the target or operation is not explicitly authorized."""


@dataclass(frozen=True)
class HTTPObservation:
    program_id: int
    asset: str
    status_code: int
    headers: dict[str, str]
    technologies: tuple[str, ...]
    observed_at: str
    method: str = "HEAD"
    source: str = "http-headers"


@dataclass(frozen=True)
class TLSObservation:
    program_id: int
    asset: str
    negotiated_version: str
    certificate_expires_at: str
    observed_at: str
    verified: bool = True
    source: str = "tls-handshake"


def _resolve_public_address(host: str, port: int) -> str:
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            addresses = [
                ipaddress.ip_address(record[4][0])
                for record in socket.getaddrinfo(
                    host, port, type=socket.SOCK_STREAM
                )
            ]
        except OSError as exc:
            raise ReconError(f"DNS resolution failed: {exc}") from exc
    unique = list(dict.fromkeys(addresses))
    if not unique or any(not address.is_global for address in unique):
        raise ReconError("Active requests to non-public or mixed DNS addresses are blocked")
    return unique[0].compressed


def _fetch_headers(url: str, timeout: float) -> tuple[int, dict[str, str]]:
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ReconError("A valid http(s) URL without credentials or fragments is required")
    host = parsed.hostname
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ReconError("Invalid target port") from exc
    address = _resolve_public_address(host, port)
    raw_socket: socket.socket | None = None
    connection: http.client.HTTPConnection | None = None
    try:
        raw_socket = socket.create_connection((address, port), timeout=timeout)
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            connection = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=context
            )
            connection.sock = context.wrap_socket(raw_socket, server_hostname=host)
            raw_socket = None
        else:
            connection = http.client.HTTPConnection(host, port, timeout=timeout)
            connection.sock = raw_socket
            raw_socket = None

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        authority = f"[{host}]" if ":" in host else host
        if port != (443 if parsed.scheme == "https" else 80):
            authority = f"{authority}:{port}"
        connection.request(
            "HEAD",
            path,
            headers={
                "Host": authority,
                "User-Agent": "ARES-authorized-recon/1.0",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        headers: dict[str, str] = {}
        for name, value in response.getheaders():
            lowered = name.casefold()
            if lowered in OBSERVED_HEADERS:
                headers[lowered] = value[:1_000]
        return response.status, headers
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise ReconError(f"HTTP header check failed: {exc}") from exc
    finally:
        if connection is not None:
            connection.close()
        if raw_socket is not None:
            raw_socket.close()


class ReconEngine:
    """Only performs a single, explicitly approved HEAD request per invocation."""

    def __init__(
        self,
        scope: ScopeManager,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        fetcher: Callable[[str, float], tuple[int, dict[str, str]]] = _fetch_headers,
    ) -> None:
        if timeout <= 0 or timeout > MAX_TIMEOUT:
            raise ValueError(f"Recon timeout must be between 0 and {MAX_TIMEOUT} seconds")
        self.scope = scope
        self.timeout = timeout
        self.fetcher = fetcher

    def headers(
        self,
        program_id: int,
        url: str,
        *,
        confirm_active: bool = False,
    ) -> HTTPObservation:
        parsed = urlsplit(url)
        if parsed.query or parsed.fragment:
            raise ReconError("HTTP header checks do not accept query strings or fragments")
        decision = self.scope.check(
            program_id,
            url,
            action="http_head",
            active=True,
            human_approved=confirm_active,
            reserve_active=True,
        )
        if not decision.allowed:
            raise AuthorizationError(decision.reason)
        status, headers = self.fetcher(url, self.timeout)
        safe_headers = {
            key.casefold(): str(value)[:1_000]
            for key, value in headers.items()
            if key.casefold() in OBSERVED_HEADERS
        }
        technologies = tuple(
            f"{name}: {safe_headers[name]}"
            for name in ("server", "x-powered-by")
            if safe_headers.get(name)
        )
        observation = HTTPObservation(
            program_id=program_id,
            asset=url,
            status_code=int(status),
            headers=safe_headers,
            technologies=technologies,
            observed_at=datetime.now(timezone.utc).isoformat(),
        )
        self._persist_observation(
            program_id,
            url,
            "http",
            observation.source,
            observation.observed_at,
            {
                "status_code": observation.status_code,
                "headers": observation.headers,
                "technologies": observation.technologies,
                "method": observation.method,
            },
        )
        return observation

    def tls(
        self,
        program_id: int,
        url: str,
        *,
        confirm_active: bool = False,
    ) -> TLSObservation:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ReconError("TLS checks require an https origin URL without a path")
        decision = self.scope.check(
            program_id,
            url,
            action="tls_handshake",
            active=True,
            human_approved=confirm_active,
            reserve_active=True,
        )
        if not decision.allowed:
            raise AuthorizationError(decision.reason)
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise ReconError("Invalid target port") from exc
        address = _resolve_public_address(parsed.hostname, port)
        raw_socket: socket.socket | None = None
        try:
            raw_socket = socket.create_connection((address, port), timeout=self.timeout)
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1
            with context.wrap_socket(
                raw_socket, server_hostname=parsed.hostname
            ) as tls_socket:
                raw_socket = None
                version = tls_socket.version()
                certificate = tls_socket.getpeercert()
                expires = certificate.get("notAfter")
                if not version or not expires:
                    raise ReconError("TLS peer certificate metadata is incomplete")
                expires_at = parsedate_to_datetime(expires).astimezone(
                    timezone.utc
                ).isoformat()
        except (OSError, ssl.SSLError, ValueError) as exc:
            if isinstance(exc, ReconError):
                raise
            raise ReconError(f"TLS handshake failed: {exc}") from exc
        finally:
            if raw_socket is not None:
                raw_socket.close()
        observation = TLSObservation(
            program_id=program_id,
            asset=url,
            negotiated_version=version,
            certificate_expires_at=expires_at,
            observed_at=datetime.now(timezone.utc).isoformat(),
        )
        self._persist_observation(
            program_id,
            url,
            "tls",
            observation.source,
            observation.observed_at,
            {
                "negotiated_version": observation.negotiated_version,
                "certificate_expires_at": observation.certificate_expires_at,
                "verified": observation.verified,
            },
        )
        return observation

    def observations(self, program_id: int) -> list[dict[str, object]]:
        with self.scope.storage.connect() as connection:
            rows = connection.execute(
                "SELECT o.*, a.asset AS asset FROM recon_observations o "
                "JOIN assets a ON a.id=o.asset_id "
                "WHERE o.program_id=? ORDER BY o.observed_at, o.id",
                (program_id,),
            ).fetchall()
        return [
            {**dict(row), "data": json.loads(row["data_json"])}
            for row in rows
        ]

    def _persist_observation(
        self,
        program_id: int,
        asset: str,
        kind: str,
        source: str,
        observed_at: str,
        data: dict[str, object],
    ) -> None:
        encoded = json.dumps(data, ensure_ascii=False, sort_keys=True)
        fingerprint = hashlib.sha256(
            f"{program_id}\0{kind}\0{asset}\0{encoded}".encode("utf-8")
        ).hexdigest()
        with self.scope.storage.connect() as connection:
            asset_row = connection.execute(
                "SELECT id FROM assets WHERE program_id=? AND asset=? "
                "ORDER BY id LIMIT 1",
                (program_id, asset),
            ).fetchone()
            if asset_row is None:
                cursor = connection.execute(
                    "INSERT INTO assets("
                    "program_id, asset, asset_type, in_scope, created_at, confidence, "
                    "provenance, first_seen_at, last_seen_at, metadata_json"
                    ") VALUES (?, ?, ?, 1, ?, 1.0, ?, ?, ?, '{}')",
                    (
                        program_id,
                        asset,
                        "web" if kind == "http" else "tls",
                        observed_at,
                        source,
                        observed_at,
                        observed_at,
                    ),
                )
                asset_id = int(cursor.lastrowid)
            else:
                asset_id = int(asset_row["id"])
                connection.execute(
                    "UPDATE assets SET last_seen_at=? WHERE id=?",
                    (observed_at, asset_id),
                )
            connection.execute(
                "INSERT OR IGNORE INTO recon_observations("
                "program_id, asset_id, observation_type, observed_at, source, "
                "data_json, fingerprint"
                ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    program_id,
                    asset_id,
                    kind,
                    observed_at,
                    source,
                    encoded,
                    fingerprint,
                ),
            )
        self.scope.storage.audit(
            program=str(program_id),
            asset=asset,
            tool=f"recon:{kind}",
            authorization_verified=1,
            result="observation_recorded",
        )
