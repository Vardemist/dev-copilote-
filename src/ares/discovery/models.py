from __future__ import annotations

import re
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit


MAX_PROGRAMS_PER_FEED = 10_000
PLATFORMS = frozenset({"hackerone", "bugcrowd", "intigriti", "independent"})


class FeedValidationError(ValueError):
    """Raised when an imported program feed is not valid or complete enough."""


@dataclass(frozen=True)
class Program:
    external_id: str | None
    name: str
    company: str | None
    platform: str
    official_url: str
    description: str | None = None
    status: str | None = None
    program_type: str | None = None
    visibility: str | None = None
    reward_type: str | None = None
    min_reward: str | None = None
    max_reward: str | None = None
    in_scope: tuple[str, ...] | None = None
    out_of_scope: tuple[str, ...] | None = None
    access_conditions: str | None = None
    invitation_valid: bool = False
    source_created_at: str | None = None
    source_updated_at: str | None = None
    provenance: str | None = None

    @classmethod
    def from_mapping(cls, value: object, *, provenance: str) -> Program:
        if not isinstance(value, dict):
            raise FeedValidationError("Each program must be a JSON object")
        name = _required_text(value, "name", limit=300)
        platform = _required_text(value, "platform", limit=40).lower()
        if platform not in PLATFORMS:
            raise FeedValidationError(f"Unsupported platform: {platform}")
        official_url = _validate_https_url(
            _required_text(value, "official_url", limit=2048)
        )
        invitation_valid = value.get("invitation_valid", False)
        if not isinstance(invitation_valid, bool):
            raise FeedValidationError("invitation_valid must be a boolean")
        if invitation_valid:
            raise FeedValidationError(
                "Local feeds cannot verify private-program invitations; "
                "invitation_valid must be false"
            )

        return cls(
            external_id=_optional_text(value.get("external_id"), 300),
            name=name,
            company=_optional_text(value.get("company"), 300),
            platform=platform,
            official_url=official_url,
            description=_optional_text(value.get("description"), 20_000),
            status=_optional_text(value.get("status"), 80),
            program_type=_optional_text(value.get("program_type"), 100),
            visibility=_optional_visibility(value.get("visibility")),
            reward_type=_optional_text(value.get("reward_type"), 100),
            min_reward=_optional_text(value.get("min_reward"), 80),
            max_reward=_optional_text(value.get("max_reward"), 80),
            in_scope=_optional_list(value, "in_scope"),
            out_of_scope=_optional_list(value, "out_of_scope"),
            access_conditions=_optional_text(value.get("access_conditions"), 4_000),
            invitation_valid=invitation_valid,
            source_created_at=_optional_text(value.get("created_at"), 80),
            source_updated_at=_optional_text(value.get("updated_at"), 80),
            provenance=provenance,
        )

    def snapshot(self) -> dict[str, object]:
        return {
            "external_id": self.external_id,
            "name": self.name,
            "company": self.company,
            "platform": self.platform,
            "official_url": self.official_url,
            "description": self.description,
            "status": self.status,
            "program_type": self.program_type,
            "visibility": self.visibility,
            "reward_type": self.reward_type,
            "min_reward": self.min_reward,
            "max_reward": self.max_reward,
            "in_scope": list(self.in_scope) if self.in_scope is not None else None,
            "out_of_scope": (
                list(self.out_of_scope) if self.out_of_scope is not None else None
            ),
            "access_conditions": self.access_conditions,
            "invitation_valid": self.invitation_valid,
            "source_created_at": self.source_created_at,
            "source_updated_at": self.source_updated_at,
            "provenance": self.provenance,
        }

    @property
    def identity_key(self) -> str:
        identity = f"{self.platform}:{_canonical_url(self.official_url)}"
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FeedResult:
    programs: tuple[Program, ...]
    source_name: str
    provenance: str
    complete_snapshot: bool = False


def parse_feed(payload: object, *, source_name: str, provenance: str) -> FeedResult:
    if isinstance(payload, dict):
        raw_programs = payload.get("programs")
        complete_snapshot = payload.get("complete_snapshot", False)
    else:
        raw_programs = payload
        complete_snapshot = False
    if not isinstance(complete_snapshot, bool):
        raise FeedValidationError("complete_snapshot must be a boolean")
    if not isinstance(raw_programs, list):
        raise FeedValidationError("Feed must be a list or an object with 'programs'")
    if len(raw_programs) > MAX_PROGRAMS_PER_FEED:
        raise FeedValidationError(
            f"Feed exceeds the {MAX_PROGRAMS_PER_FEED} program limit"
        )

    by_identity: dict[str, Program] = {}
    by_external_id: dict[tuple[str, str], str] = {}
    for raw in raw_programs:
        program = Program.from_mapping(raw, provenance=provenance)
        identity = program.identity_key
        external_identity = (
            (program.platform, program.external_id.casefold())
            if program.external_id is not None
            else None
        )
        existing_identity = (
            by_identity.get(identity)
            or (
                by_identity.get(by_external_id[external_identity])
                if external_identity in by_external_id
                else None
            )
        )
        if existing_identity is None:
            by_identity[identity] = program
            existing_identity = program
        else:
            by_identity.setdefault(identity, existing_identity)
        if external_identity is not None:
            by_external_id[external_identity] = existing_identity.identity_key
    return FeedResult(
        programs=tuple(dict.fromkeys(by_identity.values())),
        source_name=source_name,
        provenance=provenance,
        complete_snapshot=complete_snapshot,
    )


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _required_text(mapping: dict[str, object], key: str, *, limit: int) -> str:
    return _optional_text(mapping.get(key), limit) or _raise_required(key)


def _raise_required(key: str) -> str:
    raise FeedValidationError(f"{key} is required")


def _optional_text(value: object, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise FeedValidationError("Text fields must be strings")
    result = value.strip()
    if not result:
        return None
    if len(result) > limit:
        raise FeedValidationError(f"Text field exceeds {limit} characters")
    return result


def _optional_list(
    mapping: dict[str, object], key: str
) -> tuple[str, ...] | None:
    if key not in mapping:
        return None
    value = mapping[key]
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise FeedValidationError(f"{key} must be a list of strings")
    items = tuple(item.strip() for item in value if item.strip())
    if len(items) > 5_000 or any(len(item) > 2_048 for item in items):
        raise FeedValidationError(f"{key} exceeds the supported size")
    return items


def _optional_visibility(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise FeedValidationError("visibility must be a string")
    visibility = value.strip().lower()
    if visibility not in {"public", "private", "unknown"}:
        raise FeedValidationError("visibility must be public, private, or unknown")
    return visibility


def _validate_https_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise FeedValidationError("official_url must be an HTTPS URL without credentials")
    if parsed.port not in (None, 443):
        raise FeedValidationError("official_url must use the standard HTTPS port")
    return urlunsplit(("https", parsed.netloc.lower(), parsed.path or "/", parsed.query, ""))


def _canonical_url(value: str) -> str:
    parsed = urlsplit(value)
    host = parsed.hostname.lower() if parsed.hostname else ""
    netloc = f"[{host}]" if ":" in host else host
    path = re.sub(r"/+$", "", parsed.path)
    return urlunsplit(("", netloc, path, parsed.query, ""))
