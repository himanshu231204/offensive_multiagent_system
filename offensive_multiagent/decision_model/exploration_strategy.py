"""Exploration strategies over scored decision options."""

from __future__ import annotations

import math
import random
from collections.abc import Sequence
from typing import Any

from offensive_multiagent.core.models import DecisionOption

ScoredOption = tuple[DecisionOption, float]

MODES = ("greedy", "epsilon_greedy", "softmax", "thompson")


class ExplorationStrategy:
    """Chooses among scored options using greedy or exploratory policies."""

    def __init__(
        self,
        mode: str = "epsilon_greedy",
        *,
        epsilon: float = 0.3,
        epsilon_min: float = 0.05,
        epsilon_decay: float = 0.995,
        temperature: float = 2.0,
        temperature_min: float = 0.1,
        temperature_decay: float = 0.99,
        rng: random.Random | None = None,
    ) -> None:
        self.mode = mode
        self.epsilon = max(0.0, min(1.0, float(epsilon)))
        self.epsilon_min = max(0.0, float(epsilon_min))
        self.epsilon_decay = float(epsilon_decay)
        self.temperature = max(0.01, float(temperature))
        self.temperature_min = max(0.01, float(temperature_min))
        self.temperature_decay = float(temperature_decay)
        self.rng = rng or random.Random()
        self._initial_epsilon = self.epsilon
        self._initial_temperature = self.temperature

    # -- selection --------------------------------------------------------- #
    def select_action(self, scored_options: Sequence[ScoredOption]) -> DecisionOption:
        """Pick one option from ``[(option, score), ...]``."""
        if not scored_options:
            raise ValueError("Cannot select an action from an empty option list")
        mode = str(self.mode or "").lower()
        if mode not in MODES:
            raise ValueError(
                f"Unknown exploration mode '{self.mode}'. Expected one of {MODES}"
            )
        options = [option for option, _ in scored_options]
        scores = [float(score) for _, score in scored_options]

        if mode == "greedy":
            best = max(range(len(scores)), key=lambda i: scores[i])
            return options[best]
        if mode == "epsilon_greedy":
            if self.rng.random() < self.epsilon:
                return self.rng.choice(options)
            best = max(range(len(scores)), key=lambda i: scores[i])
            return options[best]
        if mode == "softmax":
            return self._softmax_pick(options, scores)
        return self._thompson_pick(options, scores)

    def _softmax_pick(
        self, options: list[DecisionOption], scores: list[float]
    ) -> DecisionOption:
        temperature = max(0.01, self.temperature)
        peak = max(scores)
        weights = [
            math.exp(max(-700.0, (score - peak) / temperature)) for score in scores
        ]
        total = sum(weights)
        if total <= 0 or not math.isfinite(total):
            return options[0]
        return self.rng.choices(options, weights=weights, k=1)[0]

    def _thompson_pick(
        self, options: list[DecisionOption], scores: list[float]
    ) -> DecisionOption:
        best_index = 0
        best_sample = -1.0
        for index, score in enumerate(scores):
            p = max(0.0001, min(0.9999, score))
            alpha = 1.0 + 5.0 * p
            beta = 1.0 + 5.0 * (1.0 - p)
            sample = self.rng.betavariate(alpha, beta)
            if sample > best_sample:
                best_sample = sample
                best_index = index
        return options[best_index]

    # -- schedule ---------------------------------------------------------- #
    def decay_exploration(self) -> None:
        """Decay epsilon and temperature toward their minimums."""
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)
        if self.epsilon > 1.0:
            self.epsilon = 1.0
        self.temperature = max(
            self.temperature_min, self.temperature * self.temperature_decay
        )

    def reset(self) -> None:
        self.epsilon = self._initial_epsilon
        self.temperature = self._initial_temperature

    def state_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "epsilon": self.epsilon,
            "temperature": self.temperature,
        }
