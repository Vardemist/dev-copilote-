from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from ..security import ActionLevel, authorize
from ..storage import Storage

SAFE_TARGET_ACTIONS = frozenset(
    {
        "passive_recon",
        "asset_inventory",
        "passive_certificate_lookup",
        "analyze_http_observation",
        "analyze_tls_observation",
        "http_head",
        "tls_handshake",
        "active_scan",
    }
)

ACTIVE_TARGET_ACTIONS = frozenset({"http_head", "tls_handshake", "active_scan"})


class ScopeError(ValueError):
    """Raised when a scope policy cannot be safely approved or evaluated."""


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    program_id: int
    target: str
    action: str


@dataclass(frozen=True)
class _Target:
    host: str
    port: int | None
    path: str
    scheme: str | None


class ScopeManager:
    """Fail-closed scope checks backed by a human-reviewed policy snapshot."""

    ACTIVE_PROBE_INTERVAL = timedelta(seconds=10)

    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def authorize_program(
        self,
        program_id: int,
        *,
        policy_reviewed: bool,
        note: str,
        approved_by: str = "local-user",
        active_allowed: bool = False,
        invitation_verified: bool = False,
    ) -> str:
        if not policy_reviewed:
            raise ScopeError("Explicit confirmation of the official policy is required")
        if not note.strip() or len(note) > 2_000:
            raise ScopeError("A short policy-review note is required")
        if not approved_by.strip() or len(approved_by) > 200:
            raise ScopeError("Approver name is invalid")
        with self.storage.connect() as connection:
            program = connection.execute(
                "SELECT id, name, status, visibility, platform FROM programs WHERE id=?",
                (program_id,),
            ).fetchone()
            if program is None:
                raise ScopeError(f"Unknown program id: {program_id}")
            if str(program["status"]).casefold() != "active":
                raise ScopeError("Only programs with an active status can be approved")
            requires_access_confirmation = (
                str(program["visibility"]).casefold() == "private"
                or (
                    str(program["platform"]).casefold() == "bugcrowd"
                    and str(program["visibility"]).casefold() != "public"
                )
            )
            if requires_access_confirmation and not invitation_verified:
                raise ScopeError(
                    "Private-program invitation or unknown-visibility access must be explicitly verified"
                )
            rules = connection.execute(
                "SELECT rule, rule_type, allowed FROM scopes WHERE program_id=? "
                "ORDER BY rule_type, rule",
                (program_id,),
            ).fetchall()
            if any(
                row["rule_type"] not in {"included", "excluded"}
                or _parse_rule(row["rule"]) is None
                or (row["rule_type"] == "included" and not row["allowed"])
                or (row["rule_type"] == "excluded" and row["allowed"])
                for row in rules
            ):
                raise ScopeError("A scope rule is malformed or internally inconsistent")
            includes = [
                row
                for row in rules
                if row["rule_type"] == "included" and row["allowed"]
            ]
            if not includes or not any(_parse_rule(row["rule"]) for row in includes):
                raise ScopeError("No valid included scope rules are available")
            fingerprint = self._fingerprint(connection, program_id)
            now = datetime.now(timezone.utc).isoformat()
            connection.execute(
                "INSERT INTO program_authorizations("
                "program_id, scope_fingerprint, approved_at, approved_by, "
                "policy_reviewed, active_allowed, invitation_verified, note"
                ") VALUES (?, ?, ?, ?, 1, ?, ?, ?) "
                "ON CONFLICT(program_id) DO UPDATE SET "
                "scope_fingerprint=excluded.scope_fingerprint, "
                "approved_at=excluded.approved_at, approved_by=excluded.approved_by, "
                "policy_reviewed=1, active_allowed=excluded.active_allowed, "
                "invitation_verified=excluded.invitation_verified, note=excluded.note",
                (
                    program_id,
                    fingerprint,
                    now,
                    approved_by.strip() or "local-user",
                    int(active_allowed),
                    int(invitation_verified),
                    note.strip(),
                ),
            )
        self.storage.audit(
            program=program["name"],
            tool="scope",
            authorization_verified=1,
            result="program_policy_approved",
        )
        return fingerprint

    def check(
        self,
        program_id: int,
        target: str,
        *,
        action: str = "passive_recon",
        active: bool = False,
        human_approved: bool = False,
        reserve_active: bool = False,
    ) -> ScopeDecision:
        reason = "authorization could not be verified"
        allowed = False
        program_name: str | None = None
        normalized_target = str(program_id)
        try:
            if action not in SAFE_TARGET_ACTIONS:
                reason = "action is not in the supported target-operation allowlist"
                raise ScopeError(reason)
            if action in ACTIVE_TARGET_ACTIONS and not active:
                reason = "this action requires active authorization"
                raise ScopeError(reason)
            parsed_target = _parse_target(target)
            normalized_target = parsed_target.host
            if parsed_target.port is not None:
                normalized_target = f"{normalized_target}:{parsed_target.port}"
            if active and parsed_target.scheme not in {"http", "https"}:
                reason = "active HTTP checks require an explicit http(s) URL"
                raise ScopeError(reason)
            with self.storage.connect() as connection:
                program = connection.execute(
                    "SELECT id, name, status, visibility, platform FROM programs WHERE id=?",
                    (program_id,),
                ).fetchone()
                if program is None:
                    reason = "unknown program"
                else:
                    program_name = str(program["name"])
                    approval = connection.execute(
                        "SELECT * FROM program_authorizations WHERE program_id=?",
                        (program_id,),
                    ).fetchone()
                    if str(program["status"]).casefold() != "active":
                        reason = "program is not active"
                    elif approval is None or not approval["policy_reviewed"]:
                        reason = "program policy has not been explicitly reviewed"
                    elif approval["scope_fingerprint"] != self._fingerprint(
                        connection, program_id
                    ):
                        reason = "program scope changed since policy approval"
                    elif (
                        (
                            str(program["visibility"]).casefold() == "private"
                            or (
                                str(program["platform"]).casefold() == "bugcrowd"
                                and str(program["visibility"]).casefold() != "public"
                            )
                        )
                        and not approval["invitation_verified"]
                    ):
                        reason = "private-program invitation or unknown-visibility access is not verified"
                    else:
                        rules = connection.execute(
                            "SELECT rule, rule_type, allowed FROM scopes "
                            "WHERE program_id=?",
                            (program_id,),
                        ).fetchall()
                        included = [
                            row
                            for row in rules
                            if row["rule_type"] == "included" and row["allowed"]
                        ]
                        excluded = [
                            row
                            for row in rules
                            if row["rule_type"] == "excluded" or not row["allowed"]
                        ]
                        is_included = any(
                            _matches(row["rule"], parsed_target) for row in included
                        )
                        is_excluded = any(
                            _matches(row["rule"], parsed_target) for row in excluded
                        )
                        if is_excluded:
                            reason = "target matches an explicit exclusion"
                        elif not is_included:
                            reason = "target is not covered by an included rule"
                        elif active and not approval["active_allowed"]:
                            reason = "active reconnaissance is not approved for program"
                        elif active and not human_approved:
                            reason = "active operation requires explicit confirmation"
                        elif not authorize(
                            action,
                            ActionLevel.SENSITIVE if active else ActionLevel.PASSIVE,
                            scope_verified=True,
                        ):
                            reason = "action is forbidden by the authorization policy"
                        else:
                            allowed = True
                            reason = "authorized by reviewed program scope"
            if active and allowed:
                network_mode = self.storage.get_setting("network_mode", "direct")
                if network_mode != "direct":
                    allowed = False
                    reason = (
                        f"active reconnaissance is disabled in network mode "
                        f"{network_mode!r}; only direct mode is implemented"
                    )
                elif reserve_active and not self._reserve_active(
                    program_id, parsed_target
                ):
                    allowed = False
                    reason = (
                        "per-target active probe rate limit: wait at least "
                        f"{self.ACTIVE_PROBE_INTERVAL.total_seconds():g} seconds"
                    )
        except ScopeError as exc:
            reason = str(exc)
        except (TypeError, ValueError):
            reason = "target or scope could not be safely verified"

        self.storage.audit(
            program=program_name or str(program_id),
            asset=normalized_target,
            tool="scope",
            authorization_verified=int(allowed),
            result=f"{'allow' if allowed else 'deny'}:{action}:{reason}",
        )
        return ScopeDecision(allowed, reason, program_id, normalized_target, action)

    def _reserve_active(self, program_id: int, target: _Target) -> bool:
        target_key = target.host + (
            f":{target.port}" if target.port is not None else ""
        )
        now = datetime.now(timezone.utc)
        threshold = (now - self.ACTIVE_PROBE_INTERVAL).isoformat()
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO active_probe_rate_limits("
                "program_id, target_key, last_started_at"
                ") VALUES (?, ?, ?) "
                "ON CONFLICT(program_id, target_key) DO UPDATE SET "
                "last_started_at=excluded.last_started_at "
                "WHERE active_probe_rate_limits.last_started_at <= ?",
                (program_id, target_key, now.isoformat(), threshold),
            )
        return cursor.rowcount == 1

    def rules(self, program_id: int) -> list[sqlite3.Row]:
        with self.storage.connect() as connection:
            return list(
                connection.execute(
                    "SELECT rule, rule_type, allowed, source, created_at "
                    "FROM scopes WHERE program_id=? ORDER BY rule_type, rule",
                    (program_id,),
                ).fetchall()
            )

    def approval(self, program_id: int) -> sqlite3.Row | None:
        with self.storage.connect() as connection:
            return connection.execute(
                "SELECT * FROM program_authorizations WHERE program_id=?",
                (program_id,),
            ).fetchone()

    def _fingerprint(
        self, connection: sqlite3.Connection, program_id: int
    ) -> str:
        program = connection.execute(
            "SELECT status, visibility, policy_url, access_conditions "
            "FROM programs WHERE id=?",
            (program_id,),
        ).fetchone()
        rules = connection.execute(
            "SELECT rule, rule_type, allowed FROM scopes WHERE program_id=? "
            "ORDER BY rule_type, rule, allowed",
            (program_id,),
        ).fetchall()
        payload = {
            "program": tuple(program) if program is not None else None,
            "rules": [tuple(row) for row in rules],
        }
        return hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()


def _parse_target(value: str) -> _Target:
    if not isinstance(value, str) or not value.strip() or len(value) > 2_048:
        raise ScopeError("Target is empty or too long")
    candidate = value.strip()
    try:
        address = ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        address = None
    if address is not None:
        return _Target(address.compressed.lower(), None, "/", None)
    parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
    if (
        parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
        or parsed.port is not None and not 1 <= parsed.port <= 65535
    ):
        raise ScopeError("Malformed target")
    port = parsed.port
    if port is None and parsed.scheme in {"http", "https"}:
        port = 80 if parsed.scheme == "http" else 443
    return _Target(
        _normalize_host(parsed.hostname),
        port,
        parsed.path or "/",
        parsed.scheme or None,
    )


def _parse_rule(value: str) -> tuple[str, str, int | None, str, str | None] | None:
    if not isinstance(value, str) or not value.strip() or len(value) > 2_048:
        return None
    raw = value.strip()
    wildcard = raw.startswith("*.")
    if "://*." in raw:
        scheme, remainder = raw.split("://*.", 1)
        raw = f"{scheme}://{remainder}"
        wildcard = True
    elif wildcard:
        raw = raw[2:]
    try:
        network = ipaddress.ip_network(raw, strict=False)
        return "network", str(network), None, "/", None
    except ValueError:
        pass
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    if parsed.scheme and parsed.scheme not in {"http", "https"}:
        return None
    if (
        parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
    ):
        return None
    host = _normalize_host(parsed.hostname)
    try:
        ipaddress.ip_address(host)
        kind = "ip"
    except ValueError:
        kind = "wildcard" if wildcard else "domain"
    if wildcard and kind == "ip":
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = {"http": 80, "https": 443}.get(parsed.scheme)
    if port is not None and not 1 <= port <= 65535:
        return None
    return kind, host, port, parsed.path or "/", parsed.scheme or None


def _matches(rule: str, target: _Target) -> bool:
    parsed = _parse_rule(rule)
    if parsed is None:
        return False
    kind, value, port, path, scheme = parsed
    if kind == "network":
        try:
            return ipaddress.ip_address(target.host) in ipaddress.ip_network(value)
        except ValueError:
            return False
    if scheme is not None and target.scheme is not None and target.scheme != scheme:
        return False
    if target.scheme is not None and port is not None and target.port != port:
        return False
    if not target.path.startswith(path.rstrip("/") or "/"):
        return False
    if path != "/" and len(target.path) > len(path.rstrip("/")):
        if not target.path[len(path.rstrip("/")) :].startswith("/"):
            return False
    if kind == "wildcard":
        return target.host.endswith(f".{value}") and target.host != value
    return target.host == value


def _normalize_host(value: str) -> str:
    host = value.rstrip(".").lower()
    try:
        return ipaddress.ip_address(host).compressed.lower()
    except ValueError:
        try:
            normalized = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeError("Invalid internationalized domain name") from exc
        if (
            len(normalized) > 253
            or not normalized
            or any(not part or len(part) > 63 for part in normalized.split("."))
            or any(
                not all(character.isalnum() or character == "-" for character in part)
                or part.startswith("-")
                or part.endswith("-")
                for part in normalized.split(".")
            )
        ):
            raise ScopeError("Invalid domain name")
        return normalized
