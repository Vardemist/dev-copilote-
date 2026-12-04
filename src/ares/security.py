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

# Operations that may target an explicitly authorized program asset.
# Active scans are sensitive: they are allowed only after scope verification.
SCOPED_ACTIONS = frozenset({
    "passive_recon",
    "asset_inventory",
    "passive_certificate_lookup",
    "analyze_http_observation",
    "analyze_tls_observation",
    "http_head",
    "tls_handshake",
    "active_scan",
})


def authorize(action: str, level: ActionLevel, scope_verified: bool) -> bool:
    """Deterministic, fail-closed permission guard; AI decisions never reach here."""
    if not isinstance(action, str) or action in FORBIDDEN_ACTIONS:
        return False
    if level is ActionLevel.FORBIDDEN:
        return False
    if level is ActionLevel.PASSIVE:
        if action in TARGETLESS_PASSIVE_ACTIONS:
            return True
        return action in SCOPED_ACTIONS and scope_verified
    if level is ActionLevel.SENSITIVE:
        return action in SCOPED_ACTIONS and scope_verified
    return False
