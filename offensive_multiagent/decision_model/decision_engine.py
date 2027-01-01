"""Multi-criteria decision engine.

Each candidate action is converted into six *utility* scores in ``[0, 1]`` where
higher is always better. In particular ``detection_risk`` is stored as
``1 - risk`` (a "quietness" utility) so that the weighted sum has a consistent
direction. Raw risk is preserved in ``ScoreBreakdown.raw``.

Criteria:
- ``success_probability``: historical success rate of the tool, or a prior.
- ``impact_score``: agent/action impact plus proximity to crown jewels.
- ``effort_cost``: ``1 - cost`` so cheap actions score higher.
- ``exploration_bonus``: high for rarely-used tools.
- ``detection_risk``: ``1 - risk`` (stealth mode raises effective risk).
- ``tool_reliability``: prior or context-supplied reliability.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from offensive_multiagent.core.models import (
    DecisionOption,
    EngagementState,
)
from offensive_multiagent.decision_model.scoring_matrix import (
    CRITERIA,
    ScoringMatrix,
)

AGENT_IMPACT: dict[str, float] = {
    "recon": 0.35,
    "exploit": 0.75,
    "exploitation": 0.75,
    "attack_path": 0.70,
    "reporting": 0.30,
    "orchestrator": 0.40,
}

DEFAULT_COST = 0.30
DEFAULT_DETECTION_RISK = 0.50
DEFAULT_RELIABILITY = 0.70
DEFAULT_SUCCESS_PRIOR = 0.50
DEFAULT_EXPLORATION_PRIOR = 0.50


class PerformanceStore(Protocol):
    def get_tool_performance(self, tool: str) -> dict[str, Any]: ...


def _clamp(
    value: Any, low: float = 0.0, high: float = 1.0, default: float = 0.0
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:  # NaN
        return default
    return max(low, min(high, number))


@dataclass
class ScoreBreakdown:
    """Detailed scoring for one candidate action."""

    option: DecisionOption
    criteria: dict[str, float] = field(default_factory=dict)
    raw: dict[str, float] = field(default_factory=dict)
    weights: dict[str, float] = field(default_factory=dict)
    total: float = 0.0
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.option.action,
            "agent": self.option.agent_name,
            "criteria": dict(self.criteria),
            "raw": dict(self.raw),
            "weights": dict(self.weights),
            "total": self.total,
            "explanation": self.explanation,
        }


class DecisionEngine:
    """Scores candidate actions using adaptive weights and experience history."""

    def __init__(
        self,
        policy_weights: Mapping[str, float] | None = None,
        *,
        experience_store: PerformanceStore | None = None,
        min_weight: float = 0.0,
        max_weight: float = 1.0,
    ) -> None:
        self.experience_store = experience_store
        self.min_weight = min_weight
        self.max_weight = max_weight
        self.matrix = ScoringMatrix(
            dict(policy_weights) if policy_weights else None,
            min_weight=min_weight,
            max_weight=max_weight,
        )

    # -- public API -------------------------------------------------------- #
    def score(
        self,
        action: DecisionOption,
        state: EngagementState,
        experience_store: PerformanceStore | None = None,
        policy_weights: Mapping[str, float] | None = None,
    ) -> float:
        """Return the weighted score for ``action`` in ``state``."""
        return self.get_score_breakdown(
            action,
            state,
            experience_store=experience_store,
            policy_weights=policy_weights,
        ).total

    def rank_options(
        self,
        options: list[DecisionOption],
        state: EngagementState,
        experience_store: PerformanceStore | None = None,
        policy_weights: Mapping[str, float] | None = None,
    ) -> list[tuple[DecisionOption, ScoreBreakdown]]:
        """Return ``(option, breakdown)`` pairs sorted by descending total."""
        ranked = [
            (
                option,
                self.get_score_breakdown(
                    option,
                    state,
                    experience_store=experience_store,
                    policy_weights=policy_weights,
                ),
            )
            for option in options
        ]
        ranked.sort(key=lambda pair: pair[1].total, reverse=True)
        return ranked

    def get_score_breakdown(
        self,
        action: DecisionOption,
        state: EngagementState,
        experience_store: PerformanceStore | None = None,
        policy_weights: Mapping[str, float] | None = None,
    ) -> ScoreBreakdown:
        """Compute all criterion utilities and the weighted total."""
        store = (
            experience_store if experience_store is not None else self.experience_store
        )
        context = action.context or {}
        tool = str(context.get("tool") or action.action)
        target = str(context.get("target") or "")

        perf = self._tool_performance(store, tool)
        count = int(perf.get("count", perf.get("total_uses", 0)) or 0)

        if count > 0:
            success = _clamp(perf.get("success_rate", DEFAULT_SUCCESS_PRIOR))
            exploration = 1.0 / (1.0 + count)
        else:
            success = _clamp(context.get("success_probability", DEFAULT_SUCCESS_PRIOR))
            exploration = _clamp(
                context.get("exploration_bonus", DEFAULT_EXPLORATION_PRIOR)
            )

        agent_key = action.agent_name.lower()
        base_impact = context.get("impact")
        if base_impact is None:
            base_impact = AGENT_IMPACT.get(agent_key, 0.4)
        proximity = 0.0
        if target:
            try:
                proximity = _clamp(state.crown_jewel_proximity(target))
            except Exception:
                proximity = 0.0
        impact = _clamp(float(base_impact) + 0.25 * proximity)

        cost = _clamp(context.get("cost", DEFAULT_COST))
        effort = 1.0 - cost

        risk = _clamp(context.get("detection_risk", DEFAULT_DETECTION_RISK))
        if getattr(state.brief, "stealth_mode", False):
            risk = _clamp(risk + 0.2)
        quietness = 1.0 - risk

        reliability = _clamp(context.get("reliability", DEFAULT_RELIABILITY))

        criteria = {
            "success_probability": success,
            "impact_score": impact,
            "effort_cost": effort,
            "exploration_bonus": exploration,
            "detection_risk": quietness,
            "tool_reliability": reliability,
        }
        raw = {
            "cost": cost,
            "risk": risk,
            "crown_jewel_proximity": proximity,
            "uses": float(count),
        }

        matrix = (
            ScoringMatrix(
                policy_weights,
                min_weight=self.min_weight,
                max_weight=self.max_weight,
            )
            if policy_weights is not None
            else self.matrix
        )
        total = _clamp(matrix.score({k: criteria.get(k, 0.0) for k in CRITERIA}))
        explanation = (
            f"{action.action} via {action.agent_name}: "
            f"success={success:.2f} impact={impact:.2f} effort={effort:.2f} "
            f"explore={exploration:.2f} quiet={quietness:.2f} "
            f"reliability={reliability:.2f} -> {total:.3f}"
        )
        return ScoreBreakdown(
            option=action,
            criteria=criteria,
            raw=raw,
            weights=matrix.weights,
            total=total,
            explanation=explanation,
        )

    # -- internals --------------------------------------------------------- #
    @staticmethod
    def _tool_performance(store: PerformanceStore | None, tool: str) -> dict[str, Any]:
        if store is None:
            return {}
        try:
            perf = store.get_tool_performance(tool)
        except Exception:
            return {}
        return perf if isinstance(perf, dict) else {}
