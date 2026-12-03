from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .collector import KnowledgeCollector, _parse_timestamp
from .models import CollectionSummary


DEFAULT_INTERVAL_HOURS = 24


class KnowledgeScheduler:
    """Opt-in due-check helper; it is deliberately not started by ARES startup."""

    def __init__(
        self,
        collector: KnowledgeCollector,
    ) -> None:
        self.collector = collector
        self.storage = collector.storage

    @property
    def enabled(self) -> bool:
        value = self.storage.get_setting("knowledge.scheduler_enabled", "false")
        if value not in {"true", "false"}:
            raise ValueError("Knowledge scheduler enabled setting is invalid")
        return value == "true"

    @property
    def interval_hours(self) -> int:
        value = self.storage.get_setting("knowledge.scheduler_interval_hours")
        if value is None:
            return DEFAULT_INTERVAL_HOURS
        try:
            interval = int(value)
        except ValueError:
            raise ValueError("Knowledge scheduler interval setting is invalid") from None
        if not 1 <= interval <= 720:
            raise ValueError("Knowledge scheduler interval setting is out of range")
        return interval

    def configure(self, *, enabled: bool, interval_hours: int | None = None) -> None:
        if interval_hours is not None and not 1 <= interval_hours <= 720:
            raise ValueError("Knowledge schedule interval must be between 1 and 720 hours")
        self.storage.set_setting(
            "knowledge.scheduler_enabled", "true" if enabled else "false"
        )
        if interval_hours is not None:
            self.storage.set_setting(
                "knowledge.scheduler_interval_hours", str(interval_hours)
            )

    def run_due(self, *, limit: int = 100) -> list[CollectionSummary]:
        if not self.enabled:
            return []
        now = datetime.now(timezone.utc)
        due: list[CollectionSummary] = []
        for source in self.collector.sources():
            if not source["enabled"]:
                continue
            last_success = source["last_success_at"]
            if last_success:
                if now - _parse_timestamp(str(last_success)) < timedelta(
                    hours=self.interval_hours
                ):
                    continue
            due.append(
                self.collector.collect(
                    str(source["name"]),
                    limit=limit,
                )
            )
        return due
