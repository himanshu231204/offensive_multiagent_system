"""Online policy-weight learning from rewarded experiences.

Weights are updated by gradient-like signal:

    delta_c = learning_rate * reward * (utility_c - 0.5) * 2

so positively rewarded actions increase the weight of criteria that scored high,
and negatively rewarded actions decrease it. Weights are projected back onto the
bounded simplex after every update.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from offensive_multiagent.decision_model.scoring_matrix import (
    CRITERIA,
    DEFAULT_WEIGHTS,
    project_weights,
)


def _clamp_signal(value: Any, default: float = 0.5) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return max(0.0, min(1.0, number))


class PolicyLearner:
    """Adaptive criterion weights bounded and normalized after each update."""

    def __init__(
        self,
        learning_rate: float = 0.1,
        initial_weights: Mapping[str, float] | None = None,
        *,
        min_weight: float = 0.02,
        max_weight: float = 0.5,
    ) -> None:
        self.learning_rate = float(learning_rate)
        self.min_weight = float(min_weight)
        self.max_weight = float(max_weight)
        source = dict(DEFAULT_WEIGHTS)
        if initial_weights:
            source.update({str(k): float(v) for k, v in initial_weights.items()})
        self._weights = project_weights(
            {key: source.get(key, 0.0) for key in CRITERIA},
            min_weight=self.min_weight,
            max_weight=self.max_weight,
        )
        self.update_count = 0

    def get_weights(self) -> dict[str, float]:
        return dict(self._weights)

    def set_weights(self, weights: Mapping[str, float]) -> dict[str, float]:
        merged = dict(self._weights)
        merged.update({str(k): float(v) for k, v in weights.items() if k in merged})
        self._weights = project_weights(
            merged, min_weight=self.min_weight, max_weight=self.max_weight
        )
        return self.get_weights()

    def update(
        self,
        state_signature: str,
        action_taken: str,
        reward: float,
        options_considered: Iterable[Any] | None = None,
        selected_breakdown: Mapping[str, float] | None = None,
    ) -> dict[str, float]:
        """Adjust weights using the selected action's criterion utilities."""
        del (
            state_signature,
            action_taken,
            options_considered,
        )  # context for callers/logs
        if not selected_breakdown:
            return self.get_weights()
        try:
            reward_value = max(-1.0, min(1.0, float(reward)))
        except (TypeError, ValueError):
            return self.get_weights()

        updated: dict[str, float] = {}
        for criterion in CRITERIA:
            current = self._weights.get(criterion, 0.0)
            if criterion not in selected_breakdown:
                updated[criterion] = current
                continue
            utility = _clamp_signal(selected_breakdown.get(criterion))
            signal = (utility - 0.5) * 2.0
            updated[criterion] = current + self.learning_rate * reward_value * signal

        self._weights = project_weights(
            updated, min_weight=self.min_weight, max_weight=self.max_weight
        )
        self.update_count += 1
        return self.get_weights()

    def initialize_from_history(
        self, experiences: Iterable[Mapping[str, Any]]
    ) -> dict[str, float]:
        """Replay historical experiences through ``update`` in order."""
        for experience in experiences or []:
            if not isinstance(experience, Mapping):
                continue
            breakdown = (
                experience.get("selected_breakdown")
                or experience.get("criteria_scores")
                or experience.get("breakdown")
            )
            if not isinstance(breakdown, Mapping):
                continue
            try:
                reward = float(experience.get("reward", 0.0))
            except (TypeError, ValueError):
                continue
            self.update(
                state_signature=str(experience.get("state_signature", "")),
                action_taken=str(experience.get("action", "")),
                reward=reward,
                selected_breakdown=breakdown,
            )
        return self.get_weights()

    def should_adjust_weights(self, experience_count: int, interval: int = 5) -> bool:
        """Return True once at least ``interval`` experiences are available."""
        try:
            return int(experience_count) >= max(1, int(interval))
        except (TypeError, ValueError):
            return False
