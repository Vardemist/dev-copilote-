from __future__ import annotations

import json
import hashlib
import os
import sqlite3
import threading
import uuid
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .connectors import LocalJsonConnector, platform_connectors
from .models import FeedResult, Program, now_utc
from ..storage import Storage


DEFAULT_INTERVAL_HOURS = 6
STALE_LOCK_AFTER = timedelta(hours=1)
BUGCROWD_SOURCE_URI = "bugcrowd-api://engagements"
_PROCESS_LOCK = threading.Lock()


class SyncAlreadyRunning(RuntimeError):
    pass


@dataclass(frozen=True)
class SyncResult:
    source_name: str
    status: str
    discovered: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    scope_changes: int = 0
    error: str | None = None


class DiscoveryService:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def register_local_feed(self, path: Path, name: str | None = None) -> int:
        connector = LocalJsonConnector(path, name)
        if not connector.path.is_file():
            raise FileNotFoundError(f"Program feed not found: {connector.path}")
        source_name = name or connector.path.stem
        now = now_utc()
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO discovery_sources(name, source_type, source_uri, added_at) "
                "VALUES (?, 'local-json', ?, ?) "
                "ON CONFLICT(source_uri) DO UPDATE SET "
                "name=excluded.name, enabled=1",
                (source_name, str(connector.path), now),
            )
            row = connection.execute(
                "SELECT id FROM discovery_sources WHERE source_uri = ?",
                (str(connector.path),),
            ).fetchone()
        return int(row["id"])

    def register_bugcrowd_source(self) -> int:
        """Register the opt-in authenticated Bugcrowd researcher API source."""
        now = now_utc()
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO discovery_sources(name, source_type, source_uri, added_at) "
                "VALUES ('Bugcrowd Researcher API', 'bugcrowd-api', ?, ?) "
                "ON CONFLICT(source_uri) DO UPDATE SET enabled=1, name=excluded.name",
                (BUGCROWD_SOURCE_URI, now),
            )
            row = connection.execute(
                "SELECT id FROM discovery_sources WHERE source_uri=?",
                (BUGCROWD_SOURCE_URI,),
            ).fetchone()
        return int(row["id"])

    def sync_bugcrowd(self) -> list[SyncResult]:
        """Enable and immediately synchronize the authenticated Bugcrowd source."""
        source_id = self.register_bugcrowd_source()
        return self.sync_all(source_id)

    def list_sources(self) -> list[sqlite3.Row]:
        with self.storage.connect() as connection:
            return list(
                connection.execute(
                    "SELECT * FROM discovery_sources ORDER BY name"
                ).fetchall()
            )

    def sync_all(self, source_id: int | None = None) -> list[SyncResult]:
        with self._sync_lock():
            try:
                sources = self.list_sources()
                if source_id is not None:
                    sources = [row for row in sources if row["id"] == source_id]
                    if not sources:
                        raise ValueError(f"Unknown discovery source id: {source_id}")

                results: list[SyncResult] = []
                for source in sources:
                    if not source["enabled"]:
                        continue
                    if source["source_type"] == "bugcrowd-api":
                        results.append(self._sync_bugcrowd_source(source))
                    else:
                        connector = LocalJsonConnector(
                            Path(source["source_uri"]), source["name"]
                        )
                        results.append(self._sync_local_source(source, connector))

                if source_id is None:
                    enabled_sources = {
                        row["source_type"] for row in self.list_sources() if row["enabled"]
                    }
                    for connector in platform_connectors():
                        if connector.name == "bugcrowd" and "bugcrowd-api" in enabled_sources:
                            continue
                        results.append(
                            self._record_disabled_connector(
                                connector.name, connector.reason
                            )
                        )

                if any(result.status == "success" for result in results):
                    self._set_config("last_successful_sync_at", now_utc())
                return results
            finally:
                self._set_config("last_attempt_at", now_utc())

    def run_on_startup(self) -> list[SyncResult]:
        if self.config()["paused"] == "true":
            return []
        return self.sync_all()

    def run_if_due(self) -> list[SyncResult]:
        config = self.config()
        if config["paused"] == "true":
            return []
        last_attempt = config.get(
            "last_attempt_at", config.get("last_successful_sync_at")
        )
        interval = int(config.get("interval_hours", DEFAULT_INTERVAL_HOURS))
        if last_attempt:
            try:
                last = datetime.fromisoformat(last_attempt)
            except ValueError:
                last = datetime.min.replace(tzinfo=timezone.utc)
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) - last < timedelta(hours=interval):
                return []
        return self.sync_all()

    def set_paused(self, paused: bool) -> None:
        self._set_config("paused", "true" if paused else "false")

    def set_interval(self, hours: int) -> None:
        if not 1 <= hours <= 168:
            raise ValueError("Sync interval must be between 1 and 168 hours")
        self._set_config("interval_hours", str(hours))

    def config(self) -> dict[str, str]:
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT key, value FROM settings WHERE key LIKE 'sync.%'"
            ).fetchall()
        values = {row["key"][5:]: row["value"] for row in rows}
        return {
            "paused": values.get("paused", "false"),
            "interval_hours": values.get(
                "interval_hours", str(DEFAULT_INTERVAL_HOURS)
            ),
            **(
                {"last_successful_sync_at": values["last_successful_sync_at"]}
                if "last_successful_sync_at" in values
                else {}
            ),
            **(
                {"last_attempt_at": values["last_attempt_at"]}
                if "last_attempt_at" in values
                else {}
            ),
        }

    def history(self, limit: int = 50) -> list[sqlite3.Row]:
        with self.storage.connect() as connection:
            return list(
                connection.execute(
                    "SELECT * FROM sync_runs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            )

    def search_programs(self, query: str = "", platform: str | None = None) -> list[sqlite3.Row]:
        conditions: list[str] = []
        params: list[str] = []
        if query.strip():
            pattern = f"%{query.strip()}%"
            conditions.append(
                "(name LIKE ? COLLATE NOCASE OR company LIKE ? COLLATE NOCASE "
                "OR description LIKE ? COLLATE NOCASE)"
            )
            params.extend((pattern, pattern, pattern))
        if platform:
            conditions.append("platform = ? COLLATE NOCASE")
            params.append(platform.strip())
        where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        with self.storage.connect() as connection:
            return list(
                connection.execute(
                    f"SELECT * FROM programs{where} ORDER BY name COLLATE NOCASE",
                    params,
                ).fetchall()
            )

    def get_program(self, program_id: int) -> sqlite3.Row | None:
        with self.storage.connect() as connection:
            return connection.execute(
                "SELECT * FROM programs WHERE id = ?", (program_id,)
            ).fetchone()

    def program_history(self, program_id: int) -> list[sqlite3.Row]:
        with self.storage.connect() as connection:
            return list(
                connection.execute(
                    "SELECT * FROM program_history WHERE program_id = ? "
                    "ORDER BY id DESC",
                    (program_id,),
                ).fetchall()
            )

    def _sync_bugcrowd_source(self, source: sqlite3.Row) -> SyncResult:
        from .api import BugcrowdResearcherAPI
        from ..secrets import SecretStore

        started = now_utc()
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO sync_runs(source_name, started_at, status) "
                "VALUES (?, ?, 'running')",
                (source["name"], started),
            )
            run_id = int(cursor.lastrowid)
        try:
            token = SecretStore().get("researcher_api:bugcrowd:token")
            if not token:
                raise ValueError(
                    "No Bugcrowd API token configured; run: ares credentials set bugcrowd"
                )
            client = BugcrowdResearcherAPI(token)
            engagements = client.list_engagements(limit=500)
            programs: list[Program] = []
            for engagement in engagements:
                scope = client.get_engagement_scope(engagement.external_id)
                state = (engagement.state or "").strip().casefold()
                if state in {"launched", "in_progress"}:
                    program_status = "active"
                elif state in {"launch_paused", "in_progress_paused", "paused"}:
                    program_status = "paused"
                else:
                    program_status = "unknown"

                in_scope: tuple[str, ...] | None = None
                out_of_scope: tuple[str, ...] | None = None
                scope_available = scope is not None
                if scope is not None:
                    raw_in = scope["in_scope"]
                    raw_out = scope["out_of_scope"]
                    redacted = any(
                        str(item.get("value", "")).strip().casefold() == "redacted"
                        for item in (*raw_in, *raw_out)
                    )
                    if not redacted:
                        in_scope = tuple(item["value"].strip() for item in raw_in)
                        out_of_scope = tuple(item["value"].strip() for item in raw_out)
                    else:
                        # A partially redacted policy is not a usable authorization
                        # snapshot. Do not mix fresh rules with stale stored rules.
                        scope_available = False
                        program_status = "scope_unavailable"
                    if not scope_available:
                        program_status = "scope_unavailable"
                else:
                    program_status = "scope_unavailable"

                # An unpublished or redacted policy is an explicit absence of
                # usable authorization data. Clear previously imported rules
                # instead of leaving stale targets visible in the scope catalog.
                if not scope_available:
                    in_scope = ()
                    out_of_scope = ()

                slug = engagement.code.strip() if engagement.code else ""
                path_part = urllib.parse.quote(slug or engagement.external_id, safe="")
                official_url = f"https://bugcrowd.com/{path_part}"
                policy_metadata = {
                    "source": "Bugcrowd Hacker API v1",
                    "scope_available": scope_available,
                    "scope_last_updated_at": scope.get("last_updated_at") if scope else None,
                    "vrt_version": scope.get("vrt_version") if scope else None,
                    "vrt_exclusions": scope.get("vrt_exclusions", []) if scope else [],
                    "safe_harbor_status": engagement.safe_harbor_status,
                    "engagement_state": engagement.state,
                    "industry": engagement.industry,
                    "scope_note": (
                        "Scope is unpublished or redacted; authorization is blocked."
                        if not scope_available else None
                    ),
                }
                programs.append(
                    Program(
                        external_id=engagement.external_id,
                        name=engagement.name,
                        company=engagement.industry,
                        platform="bugcrowd",
                        official_url=official_url,
                        description=engagement.tagline,
                        status=program_status,
                        program_type=engagement.engagement_type,
                        visibility="unknown",
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                        access_conditions=json.dumps(
                            policy_metadata, ensure_ascii=False, sort_keys=True
                        ),
                        invitation_valid=False,
                        source_created_at=engagement.created_at,
                        source_updated_at=engagement.updated_at,
                        provenance=BUGCROWD_SOURCE_URI,
                    )
                )

            feed = FeedResult(
                programs=tuple(programs),
                source_name=source["name"],
                provenance=BUGCROWD_SOURCE_URI,
                # The API is capped at 500 records here. Never infer that unseen
                # programs were removed from the account based on a partial snapshot.
                complete_snapshot=False,
            )
            counts = self._apply_feed(feed, source_id=int(source["id"]))
            completed = now_utc()
            with self.storage.connect() as connection:
                connection.execute(
                    "UPDATE sync_runs SET completed_at=?, status='success', "
                    "discovered=?, inserted=?, updated=?, unchanged=?, scope_changes=? "
                    "WHERE id=?",
                    (completed, len(programs), *counts, run_id),
                )
                connection.execute(
                    "UPDATE discovery_sources SET last_attempt_at=?, last_success_at=?, "
                    "last_status='success', last_error=NULL WHERE id=?",
                    (completed, completed, source["id"]),
                )
            return SyncResult(
                source_name=source["name"], status="success", discovered=len(programs),
                inserted=counts[0], updated=counts[1], unchanged=counts[2],
                scope_changes=counts[3],
            )
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            completed = now_utc()
            error = str(exc)[:2_000]
            with self.storage.connect() as connection:
                connection.execute(
                    "UPDATE sync_runs SET completed_at=?, status='failed', error=? WHERE id=?",
                    (completed, error, run_id),
                )
                connection.execute(
                    "UPDATE discovery_sources SET last_attempt_at=?, last_status='failed', "
                    "last_error=? WHERE id=?",
                    (completed, error, source["id"]),
                )
            return SyncResult(source_name=source["name"], status="failed", error=error)

    def _sync_local_source(
        self, source: sqlite3.Row, connector: LocalJsonConnector
    ) -> SyncResult:
        started = now_utc()
        with self.storage.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO sync_runs(source_name, started_at, status) "
                "VALUES (?, ?, 'running')",
                (source["name"], started),
            )
            run_id = int(cursor.lastrowid)

        try:
            if not connector.path.is_file():
                raise FileNotFoundError(f"Program feed not found: {connector.path}")
            if connector.path.stat().st_size > 10 * 1024 * 1024:
                raise ValueError("Feed exceeds the 10485760-byte size limit")
            raw = connector.path.read_bytes()
            content_hash = hashlib.sha256(raw).hexdigest()
            if source["last_content_hash"] == content_hash:
                completed = now_utc()
                with self.storage.connect() as connection:
                    connection.execute(
                        "UPDATE sync_runs SET completed_at=?, status='success' WHERE id=?",
                        (completed, run_id),
                    )
                    connection.execute(
                        "UPDATE discovery_sources SET last_attempt_at=?, "
                        "last_success_at=?, last_status='success', last_error=NULL "
                        "WHERE id=?",
                        (completed, completed, source["id"]),
                    )
                return SyncResult(source_name=source["name"], status="success")

            feed = connector.discover(raw)
            counts = self._apply_feed(feed, source_id=int(source["id"]))
            completed = now_utc()
            with self.storage.connect() as connection:
                connection.execute(
                    "UPDATE sync_runs SET completed_at=?, status='success', "
                    "discovered=?, inserted=?, updated=?, unchanged=?, "
                    "scope_changes=? WHERE id=?",
                    (completed, len(feed.programs), *counts, run_id),
                )
                connection.execute(
                    "UPDATE discovery_sources SET last_attempt_at=?, "
                    "last_success_at=?, last_status='success', last_error=NULL, "
                    "last_content_hash=? "
                    "WHERE id=?",
                    (completed, completed, content_hash, source["id"]),
                )
            return SyncResult(
                source_name=source["name"],
                status="success",
                discovered=len(feed.programs),
                inserted=counts[0],
                updated=counts[1],
                unchanged=counts[2],
                scope_changes=counts[3],
            )
        except (OSError, ValueError, sqlite3.Error) as exc:
            completed = now_utc()
            error = str(exc)[:2_000]
            with self.storage.connect() as connection:
                connection.execute(
                    "UPDATE sync_runs SET completed_at=?, status='failed', error=? "
                    "WHERE id=?",
                    (completed, error, run_id),
                )
                connection.execute(
                    "UPDATE discovery_sources SET last_attempt_at=?, "
                    "last_status='failed', last_error=? WHERE id=?",
                    (completed, error, source["id"]),
                )
            return SyncResult(
                source_name=source["name"], status="failed", error=error
            )

    def _apply_feed(
        self, feed: FeedResult, *, source_id: int
    ) -> tuple[int, int, int, int]:
        inserted = updated = unchanged = scope_changes = 0
        fetched_at = now_utc()
        with self.storage.connect() as connection:
            seen_program_ids: set[int] = set()
            for program in feed.programs:
                result, program_id = _upsert_program(
                    connection,
                    program,
                    source_uri=feed.provenance,
                    source_id=source_id,
                    fetched_at=fetched_at,
                )
                seen_program_ids.add(program_id)
                if feed.provenance == BUGCROWD_SOURCE_URI:
                    connection.execute(
                        "UPDATE programs SET source_connector='bugcrowd-api' WHERE id=?",
                        (program_id,),
                    )
                if result == "inserted":
                    inserted += 1
                elif result == "updated":
                    updated += 1
                elif result == "scope_changed":
                    updated += 1
                    scope_changes += 1
                else:
                    unchanged += 1
            if feed.complete_snapshot:
                updated += _mark_missing_programs(
                    connection,
                    source_id=source_id,
                    seen_program_ids=seen_program_ids,
                    provenance=feed.provenance,
                    changed_at=fetched_at,
                )
        return inserted, updated, unchanged, scope_changes

    def _record_disabled_connector(self, name: str, reason: str) -> SyncResult:
        timestamp = now_utc()
        error = f"disabled: {reason}"
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO sync_runs(source_name, started_at, completed_at, status, error) "
                "VALUES (?, ?, ?, 'disabled', ?)",
                (name, timestamp, timestamp, error[:2_000]),
            )
        return SyncResult(source_name=name, status="disabled", error=reason)

    def _set_config(self, key: str, value: str) -> None:
        self.storage.set_setting(f"sync.{key}", value)

    class _Lock:
        def __init__(self, service: DiscoveryService) -> None:
            self.service = service
            self.owner = f"{os.getpid()}:{uuid.uuid4()}"

        def __enter__(self) -> None:
            if not _PROCESS_LOCK.acquire(blocking=False):
                raise SyncAlreadyRunning("A synchronization is already running")
            try:
                with self.service.storage.connect() as connection:
                    existing = connection.execute(
                        "SELECT acquired_at FROM sync_locks WHERE name='discovery'"
                    ).fetchone()
                    if existing is not None:
                        try:
                            acquired = datetime.fromisoformat(existing["acquired_at"])
                        except ValueError:
                            acquired = datetime.min.replace(tzinfo=timezone.utc)
                        if acquired.tzinfo is None:
                            acquired = acquired.replace(tzinfo=timezone.utc)
                        if datetime.now(timezone.utc) - acquired > STALE_LOCK_AFTER:
                            connection.execute(
                                "DELETE FROM sync_locks WHERE name='discovery'"
                            )
                    connection.execute(
                        "INSERT INTO sync_locks(name, owner, acquired_at) "
                        "VALUES ('discovery', ?, ?)",
                        (self.owner, now_utc()),
                    )
            except sqlite3.IntegrityError as exc:
                _PROCESS_LOCK.release()
                raise SyncAlreadyRunning(
                    "A synchronization is already running in another process"
                ) from exc
            except sqlite3.Error:
                _PROCESS_LOCK.release()
                raise
            return None

        def __exit__(self, *_: object) -> None:
            try:
                with self.service.storage.connect() as connection:
                    connection.execute(
                        "DELETE FROM sync_locks WHERE name='discovery' AND owner=?",
                        (self.owner,),
                    )
            finally:
                _PROCESS_LOCK.release()

    def _sync_lock(self) -> DiscoveryService._Lock:
        return self._Lock(self)


def _upsert_program(
    connection: sqlite3.Connection,
    program: Program,
    *,
    source_uri: str,
    source_id: int,
    fetched_at: str,
) -> tuple[str, int]:
    old = connection.execute(
        "SELECT * FROM programs WHERE program_key = ? OR "
        "(platform=? COLLATE NOCASE AND external_id=? COLLATE NOCASE "
        "AND external_id IS NOT NULL) OR "
        "(platform=? COLLATE NOCASE AND "
        "rtrim(policy_url, '/')=rtrim(?, '/')) "
        "ORDER BY CASE WHEN program_key=? THEN 0 ELSE 1 END LIMIT 1",
        (
            program.identity_key,
            program.platform,
            program.external_id,
            program.platform,
            program.official_url,
            program.identity_key,
        ),
    ).fetchone()
    incoming = program.snapshot()
    if old is None:
        merged: dict[str, Any] = incoming
        cursor = connection.execute(
            "INSERT INTO programs("
            "name, platform, policy_url, invitation_valid, status, retrieved_at, "
            "created_at, updated_at, external_id, company, description, program_type, "
            "visibility, reward_type, min_reward, max_reward, in_scope_json, "
            "out_of_scope_json, access_conditions, source_created_at, source_updated_at, "
            "provenance, source_connector, program_key, last_fetched_at, "
            "last_successful_sync_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
            "?, 'independent-json', ?, ?, ?)",
            _insert_values(program, source_uri, fetched_at),
        )
        program_id = int(cursor.lastrowid)
        change_type = "discovered"
        result = "inserted"
    else:
        old_snapshot = _snapshot_from_row(old)
        merged = dict(old_snapshot)
        for key, value in incoming.items():
            if key == "invitation_valid":
                merged[key] = value
            elif value is not None:
                merged[key] = value
        if old["status"] == "not_listed" and incoming["status"] is None:
            merged["status"] = "unknown"
        scope_changed = any(
            incoming[key] is not None and incoming[key] != old_snapshot[key]
            for key in ("in_scope", "out_of_scope", "access_conditions")
        )
        program_id = int(old["id"])
        connection.execute(
            "UPDATE programs SET name=?, platform=?, policy_url=?, invitation_valid=?, "
            "status=?, updated_at=?, program_key=?, external_id=?, company=?, description=?, "
            "program_type=?, visibility=?, reward_type=?, min_reward=?, max_reward=?, "
            "in_scope_json=?, out_of_scope_json=?, access_conditions=?, "
            "source_created_at=?, source_updated_at=?, provenance=?, "
            "source_connector='independent-json', retrieved_at=?, last_fetched_at=?, "
            "last_successful_sync_at=? WHERE id=?",
            _update_values(merged, fetched_at, program.identity_key, program_id),
        )
        changed = _snapshot_json(merged) != _snapshot_json(old_snapshot)
        result = (
            "scope_changed"
            if changed and scope_changed
            else "updated" if changed
            else "unchanged"
        )
        change_type = result

    if result != "unchanged":
        connection.execute(
            "INSERT INTO program_history(program_id, changed_at, change_type, "
            "snapshot_json, provenance) VALUES (?, ?, ?, ?, ?)",
            (
                program_id,
                fetched_at,
                change_type,
                _snapshot_json(merged),
                source_uri,
            ),
        )

    if program.in_scope is not None:
        connection.execute(
            "DELETE FROM scopes WHERE program_id=? AND rule_type='included'",
            (program_id,),
        )
        declared = connection.execute(
            "SELECT id, asset FROM assets WHERE program_id=? AND asset_type='declared' "
            "ORDER BY id",
            (program_id,),
        ).fetchall()
        desired_assets = set(program.in_scope)
        retained: set[str] = set()
        for row in declared:
            if row["asset"] not in desired_assets or row["asset"] in retained:
                connection.execute("DELETE FROM assets WHERE id=?", (row["id"],))
            else:
                retained.add(row["asset"])
        for asset in program.in_scope:
            if asset not in retained:
                connection.execute(
                    "INSERT INTO assets("
                    "program_id, asset, asset_type, in_scope, created_at, confidence, "
                    "provenance, first_seen_at, last_seen_at"
                    ") VALUES (?, ?, 'declared', 1, ?, 1.0, ?, ?, ?)",
                    (
                        program_id,
                        asset,
                        fetched_at,
                        source_uri,
                        fetched_at,
                        fetched_at,
                    ),
                )
            connection.execute(
                "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
                "VALUES (?, ?, 'included', 1, ?, ?)",
                (program_id, asset, source_uri, fetched_at),
            )
    if program.out_of_scope is not None:
        connection.execute(
            "DELETE FROM scopes WHERE program_id=? AND rule_type='excluded'",
            (program_id,),
        )
        for rule in program.out_of_scope:
            connection.execute(
                "INSERT INTO scopes(program_id, rule, rule_type, allowed, source, created_at) "
                "VALUES (?, ?, 'excluded', 0, ?, ?)",
                (program_id, rule, source_uri, fetched_at),
            )
    connection.execute(
        "INSERT OR IGNORE INTO source_programs(source_id, program_id) VALUES (?, ?)",
        (source_id, program_id),
    )
    return result, program_id


def _mark_missing_programs(
    connection: sqlite3.Connection,
    *,
    source_id: int,
    seen_program_ids: set[int],
    provenance: str,
    changed_at: str,
) -> int:
    previously_seen = connection.execute(
        "SELECT p.* FROM source_programs sp JOIN programs p ON p.id=sp.program_id "
        "WHERE sp.source_id=?",
        (source_id,),
    ).fetchall()
    changed = 0
    for row in previously_seen:
        program_id = int(row["id"])
        if program_id in seen_program_ids or row["status"] == "not_listed":
            continue
        previous = _snapshot_from_row(row)
        updated = dict(previous)
        updated["status"] = "not_listed"
        updated["visibility"] = "unknown"
        updated["invitation_valid"] = False
        connection.execute(
            "UPDATE programs SET status='not_listed', visibility='unknown', "
            "invitation_valid=0, updated_at=? WHERE id=?",
            (changed_at, program_id),
        )
        connection.execute(
            "INSERT INTO program_history(program_id, changed_at, change_type, "
            "snapshot_json, provenance) VALUES (?, ?, 'not_listed', ?, ?)",
            (program_id, changed_at, _snapshot_json(updated), provenance),
        )
        changed += 1
    return changed


def _insert_values(program: Program, source_uri: str, now: str) -> tuple[Any, ...]:
    values = program.snapshot()
    return (
        values["name"],
        values["platform"],
        values["official_url"],
        int(values["invitation_valid"]),
        values["status"] or "unknown",
        now,
        now,
        now,
        values["external_id"],
        values["company"],
        values["description"],
        values["program_type"],
        values["visibility"] or "unknown",
        values["reward_type"],
        values["min_reward"],
        values["max_reward"],
        json_value(values["in_scope"]),
        json_value(values["out_of_scope"]),
        values["access_conditions"],
        values["source_created_at"],
        values["source_updated_at"],
        source_uri,
        program.identity_key,
        now,
        now,
    )


def _update_values(
    values: dict[str, Any], now: str, program_key: str, program_id: int
) -> tuple[Any, ...]:
    return (
        values["name"],
        values["platform"],
        values["official_url"],
        int(values["invitation_valid"]),
        values["status"] or "unknown",
        now,
        program_key,
        values["external_id"],
        values["company"],
        values["description"],
        values["program_type"],
        values["visibility"] or "unknown",
        values["reward_type"],
        values["min_reward"],
        values["max_reward"],
        json_value(values["in_scope"]),
        json_value(values["out_of_scope"]),
        values["access_conditions"],
        values["source_created_at"],
        values["source_updated_at"],
        values["provenance"],
        now,
        now,
        now,
        program_id,
    )


def _snapshot_from_row(row: sqlite3.Row) -> dict[str, Any]:
    def parse_list(value: str | None) -> list[str] | None:
        return json.loads(value) if value is not None else None

    return {
        "external_id": row["external_id"],
        "name": row["name"],
        "company": row["company"],
        "platform": row["platform"],
        "official_url": row["policy_url"],
        "description": row["description"],
        "status": row["status"],
        "program_type": row["program_type"],
        "visibility": row["visibility"],
        "reward_type": row["reward_type"],
        "min_reward": row["min_reward"],
        "max_reward": row["max_reward"],
        "in_scope": parse_list(row["in_scope_json"]),
        "out_of_scope": parse_list(row["out_of_scope_json"]),
        "access_conditions": row["access_conditions"],
        "invitation_valid": bool(row["invitation_valid"]),
        "source_created_at": row["source_created_at"],
        "source_updated_at": row["source_updated_at"],
        "provenance": row["provenance"],
    }


def _snapshot_json(snapshot: dict[str, Any]) -> str:
    return json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def json_value(value: Any) -> str | None:
    return json.dumps(value, ensure_ascii=False) if value is not None else None
