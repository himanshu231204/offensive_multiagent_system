"""Weighted multi-criteria scoring with bounded, normalized weights."""

from __future__ import annotations

from collections.abc import Mapping

CRITERIA = (
    "success_probability",
    "impact_score",
    "effort_cost",
    "exploration_bonus",
    "detection_risk",
    "tool_reliability",
)

DEFAULT_WEIGHTS: dict[str, float] = {
    "success_probability": 0.30,
    "impact_score": 0.25,
    "effort_cost": 0.15,
    "exploration_bonus": 0.10,
    "detection_risk": 0.10,
    "tool_reliability": 0.10,
}


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def project_weights(
    weights: Mapping[str, float],
    *,
    min_weight: float = 0.0,
    max_weight: float = 1.0,
) -> dict[str, float]:
    """Project weights onto the simplex intersected with ``[min_weight, max_weight]``.

    Falls back to uniform weights when the bounds are infeasible for the number of
    criteria (e.g. ``min_weight * n > 1``).
    """
    if not weights:
        return {}
    keys = list(weights)
    n = len(keys)
    low = max(0.0, float(min_weight))
    high = max(low, float(max_weight))
    if low * n > 1.0 or high * n < 1.0:
        return dict.fromkeys(keys, 1.0 / n)

    values = {key: max(0.0, float(weights.get(key, 0.0))) for key in keys}
    total = sum(values.values())
    if total <= 0:
        values = dict.fromkeys(keys, 1.0 / n)
    else:
        values = {key: value / total for key, value in values.items()}

    projected = {key: _clamp(value, low, high) for key, value in values.items()}
    for _ in range(100):
        total = sum(projected.values())
        diff = 1.0 - total
        if abs(diff) < 1e-12:
            break
        if diff > 0:
            free = [key for key in keys if projected[key] < high - 1e-15]
        else:
            free = [key for key in keys if projected[key] > low + 1e-15]
        if not free:
            break
        share = diff / len(free)
        for key in free:
            projected[key] = _clamp(projected[key] + share, low, high)
    return projected


class ScoringMatrix:
    """Weighted sum of per-criterion utility scores (each expected in ``[0, 1]``)."""

    def __init__(
        self,
        weights: Mapping[str, float] | None = None,
        *,
        criteria: tuple[str, ...] | None = None,
        min_weight: float = 0.0,
        max_weight: float = 1.0,
    ) -> None:
        if weights:
            # Explicit weights define the criterion set (unknown keys are kept so
            # experiments with custom criteria remain possible).
            source = {str(k): float(v) for k, v in weights.items()}
            default_criteria = tuple(source)
        else:
            source = dict(DEFAULT_WEIGHTS)
            default_criteria = CRITERIA
        self.criteria = tuple(criteria) if criteria else default_criteria
        self.min_weight = min_weight
        self.max_weight = max_weight
        self._weights = project_weights(
            {key: source.get(key, 0.0) for key in self.criteria},
            min_weight=min_weight,
            max_weight=max_weight,
        )

    @property
    def weights(self) -> dict[str, float]:
        """Copy of the currently normalized weights."""
        return dict(self._weights)

    def set_weights(self, weights: Mapping[str, float]) -> dict[str, float]:
        """Replace weights and re-normalize within bounds."""
        unknown_present = any(k not in self._weights for k in weights)
        if unknown_present and self.criteria == CRITERIA:
            # Keep the known criteria; extra user weights are ignored.
            weights = {k: v for k, v in weights.items() if k in self._weights}
        self._weights = project_weights(
            {key: float(weights.get(key, 0.0)) for key in self._weights},
            min_weight=self.min_weight,
            max_weight=self.max_weight,
        )
        return dict(self._weights)

    def normalize(self) -> dict[str, float]:
        """Normalize the current weights in place and return them."""
        self._weights = project_weights(
            self._weights, min_weight=self.min_weight, max_weight=self.max_weight
        )
        return dict(self._weights)

    def score(self, criterion_scores: Mapping[str, float]) -> float:
        """Return the weighted sum of the supplied criterion utilities."""
        return float(
            sum(
                weight * float(criterion_scores.get(name, 0.0))
                for name, weight in self._weights.items()
            )
        )
