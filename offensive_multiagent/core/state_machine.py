"""Phase-based engagement state machine.

``EngagementStateMachine.advance(state, result)`` inspects the shared engagement
state (asset flags, completed actions, attack paths) and moves the engagement to
the next phase when the current phase's goals are met. Every phase except
``REPORT``/``COMPLETE`` is monotonic: state never moves backwards unexpectedly,
and budgets are enforced by the orchestrator.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from typing import Any

from offensive_multiagent.core.models import (
    EngagementPhase,
    EngagementState,
)
from offensive_multiagent.tools.safety import ScopePolicy, normalize_target

ALLOWED_TRANSITIONS: dict[EngagementPhase, set[EngagementPhase]] = {
    EngagementPhase.INIT: {EngagementPhase.INIT, EngagementPhase.RECON},
    EngagementPhase.RECON: {EngagementPhase.RECON, EngagementPhase.ANALYZE},
    EngagementPhase.ANALYZE: {
        EngagementPhase.ANALYZE,
        EngagementPhase.EXPLOIT,
        EngagementPhase.MAP_PATHS,
    },
    EngagementPhase.EXPLOIT: {EngagementPhase.EXPLOIT, EngagementPhase.MAP_PATHS},
    EngagementPhase.MAP_PATHS: {
        EngagementPhase.MAP_PATHS,
        EngagementPhase.ITERATE,
        EngagementPhase.REPORT,
    },
    EngagementPhase.ITERATE: {
        EngagementPhase.ITERATE,
        EngagementPhase.MAP_PATHS,
        EngagementPhase.REPORT,
    },
    EngagementPhase.REPORT: {EngagementPhase.REPORT, EngagementPhase.COMPLETE},
    EngagementPhase.COMPLETE: {EngagementPhase.COMPLETE},
}

WEB_SERVICES = {"http", "https", "http-alt", "https-alt"}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def scope_root_domains(
    scope: Iterable[str] | None, out_of_scope: Iterable[str] | None = None
) -> list[str]:
    """Return scannable root domains from a scope list.

    Only plain domain entries (or URL hosts) are returned; wildcards and
    IP/CIDR entries are skipped. Each candidate is validated against the scope
    policy so an excluded domain is never scheduled.
    """
    scope_list = [str(entry) for entry in (scope or []) if str(entry or "").strip()]
    excluded = [
        str(entry) for entry in (out_of_scope or []) if str(entry or "").strip()
    ]
    if not scope_list:
        return []
    policy = ScopePolicy(scope=scope_list, out_of_scope=excluded)
    domains: list[str] = []
    for entry in scope_list:
        raw = entry.strip()
        if not raw or "*" in raw or "/" in raw:
            continue
        if "://" in raw:
            host = normalize_target(raw)
            if not host or _is_ip(host):
                continue
        else:
            host = normalize_target(raw)
            if not host or _is_ip(host) or "." not in host:
                continue
        if not policy.validate(host)[0]:
            continue
        if host not in domains:
            domains.append(host)
    return sorted(domains)


def entry_points_for_state(state: EngagementState) -> list[str]:
    """Compromised assets if any, otherwise every asset in the inventory."""
    compromised: list[str] = []
    for compromise in state.compromises or []:
        asset_id = str((compromise or {}).get("asset_id") or "").strip()
        if asset_id and asset_id in state.assets and asset_id not in compromised:
            compromised.append(asset_id)
    if compromised:
        return compromised
    return sorted(state.assets)


def reachable_jewels(state: EngagementState) -> list[str]:
    """Crown jewels that appear as the destination of a mapped attack path."""
    jewels: set[str] = set()
    for path in state.attack_paths or []:
        if not isinstance(path, Mapping):
            continue
        jewel = str(path.get("crown_jewel") or "").strip()
        if not jewel:
            nodes = path.get("path") or []
            if nodes:
                jewel = str(nodes[-1])
        if jewel:
            jewels.add(jewel)
    return sorted(jewels)


def asset_is_web(asset: Mapping[str, Any]) -> bool:
    services = {str(s).strip().lower() for s in (asset.get("services") or [])}
    raw_service = str(asset.get("service") or "").strip().lower()
    if raw_service:
        services.add(raw_service)
    return bool(services & WEB_SERVICES)


def asset_needs_analysis(asset: Mapping[str, Any]) -> bool:
    return bool(
        asset.get("services")
        or asset.get("service")
        or asset.get("technologies")
        or asset.get("service_versions")
    )


def asset_is_exploitable(asset: Mapping[str, Any]) -> bool:
    return bool(
        asset.get("services") or asset.get("service") or asset.get("technologies")
    )


def recon_complete(state: EngagementState) -> bool:
    for asset in state.assets.values():
        if not asset.get("scanned"):
            return False
    for domain in scope_root_domains(state.brief.scope, state.brief.out_of_scope):
        if f"scan_subdomains:{domain}" not in state.completed_actions:
            return False
    return True


def analysis_complete(state: EngagementState) -> bool:
    for asset in state.assets.values():
        if asset_is_web(asset) and not asset.get("tech_analyzed"):
            return False
        if asset_needs_analysis(asset) and not asset.get("analyzed"):
            return False
    return "build_attack_graph" in state.completed_actions


def exploit_complete(state: EngagementState) -> bool:
    jewels = set(state.brief.crown_jewels or [])
    for asset_id, asset in state.assets.items():
        if asset_id in jewels:
            continue
        if asset_is_exploitable(asset) and not state.has_compromised(asset_id):
            return False
    return True


def path_analysis_complete(state: EngagementState) -> bool:
    required = {
        "build_attack_graph",
        "find_attack_paths",
        "identify_pivot_points",
        "map_lateral_movement",
        "calculate_asset_importance",
    }
    if not required.issubset(state.completed_actions):
        return False
    for entry in entry_points_for_state(state):
        if f"find_shortest_path_to_crown_jewel:{entry}" not in state.completed_actions:
            return False
    return True


def should_iterate(state: EngagementState) -> bool:
    return any(not state.has_compromised(jewel) for jewel in reachable_jewels(state))


def iteration_complete(state: EngagementState) -> bool:
    for jewel in reachable_jewels(state):
        if not state.has_compromised(jewel):
            return False
        if f"capture_flag_or_proof:{jewel}" not in state.completed_actions:
            return False
    return True


class EngagementStateMachine:
    """Computes and applies phase transitions for the engagement state."""

    @staticmethod
    def next_phase(state: EngagementState, result: Any = None) -> EngagementPhase:
        """Return the next phase without mutating the state."""
        del result  # phase progress is derived from state, not the raw result
        current = state.phase
        if not isinstance(current, EngagementPhase):
            try:
                current = EngagementPhase(current)
            except ValueError:
                current = EngagementPhase.INIT

        if current == EngagementPhase.INIT:
            return EngagementPhase.RECON
        if current == EngagementPhase.RECON:
            return (
                EngagementPhase.ANALYZE
                if recon_complete(state)
                else EngagementPhase.RECON
            )
        if current == EngagementPhase.ANALYZE:
            if not analysis_complete(state):
                return EngagementPhase.ANALYZE
            jewels = set(state.brief.crown_jewels or [])
            non_crown_exploitable = any(
                asset_id not in jewels and asset_is_exploitable(asset)
                for asset_id, asset in state.assets.items()
            )
            return (
                EngagementPhase.EXPLOIT
                if non_crown_exploitable
                else EngagementPhase.MAP_PATHS
            )
        if current == EngagementPhase.EXPLOIT:
            return (
                EngagementPhase.MAP_PATHS
                if exploit_complete(state)
                else EngagementPhase.EXPLOIT
            )
        if current == EngagementPhase.MAP_PATHS:
            if not path_analysis_complete(state):
                return EngagementPhase.MAP_PATHS
            if not state.attack_paths and state.assets:
                # Wait for path enumeration to populate paths for discovered
                # assets (an empty inventory has nothing to enumerate).
                return EngagementPhase.MAP_PATHS
            return (
                EngagementPhase.ITERATE
                if should_iterate(state)
                else EngagementPhase.REPORT
            )
        if current == EngagementPhase.ITERATE:
            return (
                EngagementPhase.REPORT
                if iteration_complete(state)
                else EngagementPhase.ITERATE
            )
        if current == EngagementPhase.REPORT:
            return EngagementPhase.COMPLETE
        return EngagementPhase.COMPLETE

    @classmethod
    def advance(cls, state: EngagementState, result: Any = None) -> EngagementPhase:
        """Advance ``state.phase`` when ready and return the new phase."""
        current = state.phase
        if not isinstance(current, EngagementPhase):
            try:
                current = EngagementPhase(current)
            except ValueError:
                current = EngagementPhase.INIT
        candidate = cls.next_phase(state, result)
        if candidate != current and candidate not in ALLOWED_TRANSITIONS.get(
            current, {candidate}
        ):
            candidate = current
        state.phase = candidate
        return state.phase
