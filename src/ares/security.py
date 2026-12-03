from __future__ import annotations

from enum import IntEnum


class ActionLevel(IntEnum):
    PASSIVE = 1
    SENSITIVE = 2
    FORBIDDEN = 3


FORBIDDEN_ACTIONS = frozenset({
    "denial_of_service",
    "data_destruction",
    "data_exfiltration",
    "unauthorized_persistence",
    "out_of_scope_testing",
})

TARGETLESS_PASSIVE_ACTIONS = frozenset({
    "local_analysis",
    "report_generation",
})


def authorize(action: str, level: ActionLevel, scope_verified: bool) -> bool:
    """Deterministic permission guard. AI decisions never reach this function."""
    if action in FORBIDDEN_ACTIONS or level is ActionLevel.FORBIDDEN:
        return False
    if level is ActionLevel.PASSIVE:
        return action in TARGETLESS_PASSIVE_ACTIONS or scope_verified
    if level is ActionLevel.SENSITIVE:
        return scope_verified
    return False
