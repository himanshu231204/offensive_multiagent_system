"""Reward calculation for executed actions."""

from __future__ import annotations

from enum import Enum
from typing import Any

from offensive_multiagent.core.models import ActionOutcome, DecisionOption

_OUTCOME_BASE: dict[str, float] = {
    "full_success": 0.60,
    "partial_success": 0.30,
    "no_progress": -0.10,
    "failure": -0.50,
}

# Aliases that may arrive from other modules/agents.
_OUTCOME_ALIASES: dict[str, str] = {
    "success": "full_success",
    "complete": "full_success",
    "completed": "full_success",
    "partial": "partial_success",
    "no-progress": "no_progress",
    "none": "no_progress",
    "failed": "failure",
    "error": "failure",
}


def _clamp(
    value: Any, low: float = 0.0, high: float = 1.0, default: float = 0.0
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return max(low, min(high, number))


def _outcome_key(outcome: Any) -> str:
    if outcome is None:
        return "no_progress"
    if isinstance(outcome, Enum):
        value = str(outcome.value)
    elif isinstance(outcome, ActionOutcome):
        value = str(outcome.value)
    else:
        value = str(outcome)
    key = value.strip().lower().replace(" ", "_")
    key = key.rsplit(".", 1)[-1]
    return _OUTCOME_ALIASES.get(key, key)


class RewardSystem:
    """Maps an action outcome plus engagement progress to a reward in ``[-1, 1]``."""

    def calculate(
        self,
        action: DecisionOption | str,
        outcome: ActionOutcome | str | None = None,
        findings_count: int = 0,
        progress_made: float = 0.0,
        new_assets: int = 0,
        new_vulns: int = 0,
        credentials_found: bool = False,
        crown_jewel_proximity: float = 0.0,
        **_: Any,
    ) -> float:
        """Return a bounded scalar reward.

        Baseline by outcome: full success ``+0.6``, partial ``+0.3``, no progress
        ``-0.1``, failure ``-0.5``. Bonuses are capped so the final reward never
        leaves ``[-1, 1]``.
        """
        del action  # action metadata is recorded by the caller
        key = _outcome_key(outcome)
        base = _OUTCOME_BASE.get(key, _OUTCOME_BASE["no_progress"])

        def _count(name: str) -> int:
            try:
                return max(0, int(name))
            except (TypeError, ValueError):
                return 0

        bonus = 0.0
        bonus += min(_count(findings_count), 5) * 0.04
        bonus += _clamp(progress_made) * 0.20
        bonus += min(_count(new_assets), 5) * 0.04
        bonus += min(_count(new_vulns), 5) * 0.06
        if credentials_found:
            bonus += 0.25
        bonus += _clamp(crown_jewel_proximity) * 0.20

        return round(max(-1.0, min(1.0, base + bonus)), 6)
