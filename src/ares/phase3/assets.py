from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Sequence

from ..storage import Storage
from .scope import ScopeManager, _parse_rule


MAX_CT_RESPONSE_BYTES = 1_000_000
DEFAULT_TIMEOUT = 8.0


@dataclass(frozen=True)
class AssetDiscoveryIssue:
    target: str
    source: str
    error: str


@dataclass(frozen=True)
class AssetDiscoveryResult:
    program_id: int
    discovered: tuple[dict[str, object], ...]
    issues: tuple[AssetDiscoveryIssue, ...]


def _resolve_addresses(host: str) -> Sequence[str]:
    records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return tuple(dict.fromkeys(record[4][0] for record in records))


def _certificate_names(host: str, timeout: float) -> Sequence[str]:
    query = urllib.parse.urlencode({"q": f"%.{host}", "output": "json"})
    request = urllib.request.Request(
        f"https://crt.sh/?{query}",
        headers={"Accept": "application/json", "User-Agent": "ARES-passive-recon"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read(MAX_CT_RESPONSE_BYTES + 1)
    if len(body) > MAX_CT_RESPONSE_BYTES:
        raise ValueError("Certificate transparency response exceeds size limit")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid certificate transparency response: {exc}") from exc
    if not isinstance(payload, list):
        raise ValueError("Certificate transparency response must be a JSON list")
    names: set[str] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        value = row.get("name_value")
        if not isinstance(value, str):
            continue
        for name in value.splitlines():
            candidate = name.strip().removeprefix("*.")
            if candidate and len(candidate) <= 253:
                names.add(candidate)
    return tuple(sorted(names))


class AssetDiscovery:
    """Collect declared assets, DNS answers, and public CT names with provenance."""

    def __init__(
        self,
        storage: Storage,
        scope: ScopeManager | None = None,
        *,
        resolver: Callable[[str], Sequence[str]] = _resolve_addresses,
        certificate_source: Callable[[str, float], Sequence[str]] = _certificate_names,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if timeout <= 0 or timeout > 30:
            raise ValueError("Discovery timeout must be between 0 and 30 seconds")
        self.storage = storage
        self.scope = scope or ScopeManager(storage)
        self.resolver = resolver
        self.certificate_source = certificate_source
        self.timeout = timeout

    def discover(
        self,
        program_id: int,
        *,
        include_dns: bool = True,
        include_certificates: bool = True,
    ) -> AssetDiscoveryResult:
        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT id, name FROM programs WHERE id=?", (program_id,)
            ).fetchone()
            if program is None:
                raise ValueError(f"Unknown program id: {program_id}")
            rules = connection.execute(
                "SELECT rule FROM scopes WHERE program_id=? "
                "AND rule_type='included' AND allowed=1 ORDER BY rule",
                (program_id,),
            ).fetchall()
        if not rules:
            raise ValueError("Program has no included scope rules")

        discovered: dict[str, dict[str, object]] = {}
        issues: list[AssetDiscoveryIssue] = []
        if (include_dns or include_certificates) and self.storage.get_setting(
            "network_mode", "direct"
        ) != "direct":
            issues.append(
                AssetDiscoveryIssue(
                    "*",
                    "network",
                    "DNS and certificate-transparency lookups are disabled unless "
                    "network mode is direct; no proxy transport is configured.",
                )
            )
            include_dns = include_certificates = False
        seen_hosts: set[str] = set()
        for row in rules:
            rule = str(row["rule"])
            parsed = _parse_rule(rule)
            if parsed is None:
                continue
            kind, value, _, _, _ = parsed
            if kind == "network":
                decision = self.scope.check(
                    program_id, value, action="asset_inventory"
                )
                if decision.allowed:
                    item = self._record(
                        program_id,
                        value,
                        "network",
                        confidence=1.0,
                        provenance="program-scope",
                    )
                    discovered[value] = item
                continue

            if kind == "wildcard":
                guard_target = f"ares-scope-check.{value}"
                decision = self.scope.check(
                    program_id, guard_target, action="passive_certificate_lookup"
                )
                if not decision.allowed:
                    continue
                host = value
            else:
                decision = self.scope.check(
                    program_id, rule, action="asset_inventory"
                )
                if not decision.allowed:
                    continue
                host = value

            if kind != "wildcard":
                item = self._record(
                    program_id,
                    rule,
                    "declared",
                    confidence=1.0,
                    provenance="program-scope",
                )
                discovered[rule] = item

            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if (
                include_dns
                and kind != "wildcard"
                and not is_ip
                and host not in seen_hosts
            ):
                seen_hosts.add(host)
                try:
                    current_dns_assets: set[str] = set()
                    for address in self.resolver(host):
                        canonical = ipaddress.ip_address(address).compressed.lower()
                        current_dns_assets.add(canonical)
                        in_scope = self.scope.check(
                            program_id, canonical, action="asset_inventory"
                        ).allowed
                        item = self._record(
                            program_id,
                            canonical,
                            "ipv6" if ":" in canonical else "ipv4",
                            confidence=0.9,
                            provenance=f"dns:{host}",
                            in_scope=in_scope,
                        )
                        discovered[canonical] = item
                    self._mark_dns_changes(
                        program_id, host, current_dns_assets
                    )
                except (OSError, ValueError) as exc:
                    issues.append(
                        AssetDiscoveryIssue(host, "dns", str(exc)[:500])
                    )

            if include_certificates and not is_ip:
                try:
                    names = self.certificate_source(host, self.timeout)
                    for candidate in names:
                        canonical_host = candidate.strip().removeprefix("*.")
                        candidate_decision = self.scope.check(
                            program_id,
                            canonical_host,
                            action="passive_certificate_lookup",
                        )
                        if not candidate_decision.allowed:
                            continue
                        item = self._record(
                            program_id,
                            canonical_host,
                            "subdomain",
                            confidence=0.8,
                            provenance=f"certificate-transparency:{host}",
                            in_scope=True,
                        )
                        discovered[canonical_host] = item
                except (OSError, ValueError, urllib.error.URLError) as exc:
                    issues.append(
                        AssetDiscoveryIssue(
                            host, "certificate-transparency", str(exc)[:500]
                        )
                    )

        return AssetDiscoveryResult(
            program_id, tuple(discovered.values()), tuple(issues)
        )

    def list_assets(self, program_id: int) -> list[dict[str, object]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM assets WHERE program_id=? ORDER BY asset",
                (program_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def history(self, asset_id: int) -> list[dict[str, object]]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM asset_history WHERE asset_id=? ORDER BY id",
                (asset_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _record(
        self,
        program_id: int,
        asset: str,
        asset_type: str,
        *,
        confidence: float,
        provenance: str,
        in_scope: bool = True,
    ) -> dict[str, object]:
        now = datetime.now(timezone.utc).isoformat()
        metadata = {"confidence": confidence, "provenance": provenance}
        encoded = json.dumps(metadata, sort_keys=True)
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT * FROM assets WHERE program_id=? AND asset=? "
                "ORDER BY id LIMIT 1",
                (program_id, asset),
            ).fetchone()
            if row is None:
                cursor = connection.execute(
                    "INSERT INTO assets("
                    "program_id, asset, asset_type, in_scope, created_at, confidence, "
                    "provenance, first_seen_at, last_seen_at, metadata_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        program_id,
                        asset,
                        asset_type,
                        int(in_scope),
                        now,
                        confidence,
                        provenance,
                        now,
                        now,
                        encoded,
                    ),
                )
                asset_id = int(cursor.lastrowid)
                event = "discovered"
            else:
                asset_id = int(row["id"])
                reappeared = row["asset_state"] != "active"
                changed = reappeared or (
                    row["asset_type"] != asset_type
                    or row["provenance"] != provenance
                    or bool(row["in_scope"]) != in_scope
                )
                connection.execute(
                    "UPDATE assets SET asset_type=?, in_scope=?, confidence=?, "
                    "provenance=?, last_seen_at=?, metadata_json=?, asset_state='active' "
                    "WHERE id=?",
                    (
                        asset_type,
                        int(in_scope),
                        confidence,
                        provenance,
                        now,
                        encoded,
                        asset_id,
                    ),
                )
                event = (
                    "reappeared"
                    if reappeared
                    else "changed" if changed else None
                )
            if event:
                connection.execute(
                    "INSERT INTO asset_history("
                    "asset_id, event_type, observed_at, provenance, details_json"
                    ") VALUES (?, ?, ?, ?, ?)",
                    (asset_id, event, now, provenance, encoded),
                )
            result = connection.execute(
                "SELECT * FROM assets WHERE id=?", (asset_id,)
            ).fetchone()
        return dict(result)

    def _mark_dns_changes(
        self, program_id: int, host: str, current_assets: set[str]
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        provenance = f"dns:{host}"
        with self.storage.connect() as connection:
            previous = connection.execute(
                "SELECT id, asset FROM assets WHERE program_id=? "
                "AND provenance=? AND asset_type IN ('ipv4', 'ipv6') "
                "AND asset_state='active'",
                (program_id, provenance),
            ).fetchall()
            for row in previous:
                address = str(row["asset"])
                if address in current_assets:
                    continue
                connection.execute(
                    "UPDATE assets SET asset_state='not_seen' WHERE id=?",
                    (row["id"],),
                )
                connection.execute(
                    "INSERT INTO asset_history("
                    "asset_id, event_type, observed_at, provenance, details_json"
                    ") VALUES (?, 'no_longer_resolved', ?, ?, ?)",
                    (
                        row["id"],
                        now,
                        provenance,
                        json.dumps({"address": address, "host": host}),
                    ),
                )
