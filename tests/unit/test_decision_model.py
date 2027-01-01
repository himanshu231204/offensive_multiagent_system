"""Tests for the decision model: scoring, rewards, policy learning, exploration."""

from __future__ import annotations

import random

import pytest

from offensive_multiagent.core.models import (
    ActionOutcome,
    DecisionOption,
    EngagementBrief,
    EngagementState,
)
from offensive_multiagent.decision_model.decision_engine import DecisionEngine
from offensive_multiagent.decision_model.exploration_strategy import ExplorationStrategy
from offensive_multiagent.decision_model.policy_learner import PolicyLearner
from offensive_multiagent.decision_model.reward_system import RewardSystem
from offensive_multiagent.decision_model.scoring_matrix import ScoringMatrix

CRITERIA = (
    "success_probability",
    "impact_score",
    "effort_cost",
    "exploration_bonus",
    "detection_risk",
    "tool_reliability",
)


def make_state(**brief_overrides) -> EngagementState:
    brief_fields = {
        "name": "Test",
        "scope": ["192.0.2.0/24", "*.example.com"],
        "crown_jewels": ["dc01.example.com"],
        "authorized": False,
        "live_tools": False,
    }
    brief_fields.update(brief_overrides)
    return EngagementState(brief=EngagementBrief(**brief_fields))


def make_option(**context) -> DecisionOption:
    base = {"tool": "scan_ports", "target": "192.0.2.10"}
    base.update(context)
    return DecisionOption(
        action="scan_ports",
        agent_name="recon",
        context=base,
        description="Port scan",
    )


# --------------------------------------------------------------------------- #
# ScoringMatrix
# --------------------------------------------------------------------------- #
def test_scoring_matrix_normalizes_weights() -> None:
    matrix = ScoringMatrix({"success_probability": 2.0, "impact_score": 1.0})
    weights = matrix.normalize()

    assert weights["success_probability"] == pytest.approx(2 / 3)
    assert weights["impact_score"] == pytest.approx(1 / 3)
    assert sum(weights.values()) == pytest.approx(1.0)


def test_scoring_matrix_scores_weighted_sum() -> None:
    matrix = ScoringMatrix({"success_probability": 2.0, "impact_score": 1.0})

    score = matrix.score({"success_probability": 0.6, "impact_score": 0.3})

    assert score == pytest.approx((2 / 3) * 0.6 + (1 / 3) * 0.3)


def test_scoring_matrix_handles_empty_and_zero_weights() -> None:
    matrix = ScoringMatrix({})

    assert matrix.score({}) == 0.0
    assert sum(matrix.normalize().values()) == pytest.approx(1.0)


def test_scoring_matrix_clamps_weights_to_bounds() -> None:
    matrix = ScoringMatrix({"a": 1.0, "b": 0.0}, min_weight=0.1, max_weight=0.9)
    weights = matrix.normalize()

    assert all(0.1 - 1e-9 <= w <= 0.9 + 1e-9 for w in weights.values())
    assert sum(weights.values()) == pytest.approx(1.0)


def test_scoring_matrix_ignores_unknown_criteria_when_scoring() -> None:
    matrix = ScoringMatrix({"a": 1.0})

    assert matrix.score({"a": 1.0, "b": 5.0}) == pytest.approx(1.0)


# --------------------------------------------------------------------------- #
# DecisionEngine
# --------------------------------------------------------------------------- #
def test_decision_engine_score_is_bounded_and_breakdown_complete() -> None:
    engine = DecisionEngine()
    state = make_state()

    breakdown = engine.get_score_breakdown(make_option(), state)

    assert set(breakdown.criteria) == set(CRITERIA)
    assert all(0.0 <= v <= 1.0 for v in breakdown.criteria.values())
    assert 0.0 <= breakdown.total <= 1.0
    assert 0.0 <= engine.score(make_option(), state) <= 1.0


def test_decision_engine_prefers_high_impact_near_crown_jewel() -> None:
    engine = DecisionEngine()
    state = make_state()

    near = make_option(
        tool="test_sql_injection",
        target="dc01.example.com",
        agent="exploit",
        impact=0.9,
    )
    far = make_option(tool="scan_ports", target="192.0.2.10")

    assert engine.score(near, state) > engine.score(far, state)


def test_decision_engine_stealth_mode_penalizes_noisy_actions() -> None:
    state = make_state(stealth_mode=True)
    noisy = make_option(tool="brute_force_login", detection_risk=0.9)
    quiet = make_option(tool="scan_subdomains", detection_risk=0.1)

    stealth_engine = DecisionEngine()
    assert (
        stealth_engine.get_score_breakdown(quiet, state).criteria["detection_risk"]
        > stealth_engine.get_score_breakdown(noisy, state).criteria["detection_risk"]
    )


def test_decision_engine_uses_experience_store_for_tool_reliability() -> None:
    class FakeStore:
        def get_tool_performance(self, tool: str) -> dict:
            return {
                "tool": tool,
                "total_uses": 10,
                "success_rate": 0.95,
                "avg_reward": 0.8,
                "count": 10,
            }

    engine = DecisionEngine()
    state = make_state()
    no_history = engine.get_score_breakdown(make_option(), state)
    with_history = engine.get_score_breakdown(
        make_option(), state, experience_store=FakeStore()
    )

    assert (
        with_history.criteria["success_probability"]
        > no_history.criteria["success_probability"]
    )
    assert (
        with_history.criteria["exploration_bonus"]
        < no_history.criteria["exploration_bonus"]
    )


def test_decision_engine_accepts_explicit_weights_override() -> None:
    engine = DecisionEngine()
    state = make_state()
    option = make_option(tool="test_sql_injection", agent="exploit", impact=1.0)

    low_impact = engine.get_score_breakdown(
        option,
        state,
        policy_weights={
            "success_probability": 0.0,
            "impact_score": 0.0,
            "effort_cost": 1.0,
            "exploration_bonus": 0.0,
            "detection_risk": 0.0,
            "tool_reliability": 0.0,
        },
    )

    assert low_impact.total == pytest.approx(low_impact.criteria["effort_cost"])


# --------------------------------------------------------------------------- #
# RewardSystem
# --------------------------------------------------------------------------- #
def test_reward_system_outcome_baselines() -> None:
    rewards = RewardSystem()
    full = rewards.calculate("scan_ports", outcome=ActionOutcome.FULL_SUCCESS)
    partial = rewards.calculate("scan_ports", outcome=ActionOutcome.PARTIAL_SUCCESS)
    none = rewards.calculate("scan_ports", outcome=ActionOutcome.NO_PROGRESS)
    failed = rewards.calculate("scan_ports", outcome=ActionOutcome.FAILURE)

    assert full > partial > none > failed
    assert -1.0 <= failed <= 1.0
    assert 0.0 < full <= 1.0


def test_reward_system_bonuses_are_clamped() -> None:
    rewards = RewardSystem()
    huge = rewards.calculate(
        "test_sql_injection",
        outcome=ActionOutcome.FULL_SUCCESS,
        findings_count=100,
        progress_made=1.0,
        new_assets=100,
        new_vulns=100,
        credentials_found=True,
        crown_jewel_proximity=1.0,
    )

    assert huge == pytest.approx(1.0)


def test_reward_system_accepts_string_outcome_and_decision_option() -> None:
    rewards = RewardSystem()
    option = make_option()

    from_string = rewards.calculate(option, outcome="full_success")
    from_enum = rewards.calculate(option, outcome=ActionOutcome.FULL_SUCCESS)

    assert from_string == pytest.approx(from_enum)


def test_reward_system_default_no_progress_without_evidence_is_negative() -> None:
    rewards = RewardSystem()

    assert rewards.calculate("scan_ports") < 0.0


def test_reward_system_more_progress_is_monotonic() -> None:
    rewards = RewardSystem()
    low = rewards.calculate(
        "scan_ports", outcome=ActionOutcome.PARTIAL_SUCCESS, findings_count=1
    )
    high = rewards.calculate(
        "scan_ports",
        outcome=ActionOutcome.PARTIAL_SUCCESS,
        findings_count=3,
        new_assets=2,
    )

    assert high > low


# --------------------------------------------------------------------------- #
# PolicyLearner
# --------------------------------------------------------------------------- #
BALANCED = {name: 1 / len(CRITERIA) for name in CRITERIA}


def test_policy_learner_weights_start_normalized() -> None:
    learner = PolicyLearner()

    weights = learner.get_weights()

    assert set(weights) == set(CRITERIA)
    assert sum(weights.values()) == pytest.approx(1.0)
    assert all(0.0 < w < 1.0 for w in weights.values())


def test_positive_reward_increases_weight_of_high_scoring_criteria() -> None:
    learner = PolicyLearner(learning_rate=0.2)
    before = learner.get_weights()
    breakdown = {
        "success_probability": 1.0,
        "impact_score": 0.0,
        "effort_cost": 0.5,
        "exploration_bonus": 0.5,
        "detection_risk": 0.5,
        "tool_reliability": 0.5,
    }

    learner.update(
        state_signature="recon",
        action_taken="scan_ports",
        reward=1.0,
        selected_breakdown=breakdown,
    )
    after = learner.get_weights()

    assert after["success_probability"] > before["success_probability"]
    assert after["impact_score"] < before["impact_score"]
    assert sum(after.values()) == pytest.approx(1.0)


def test_negative_reward_decreases_weight_of_high_scoring_criteria() -> None:
    learner = PolicyLearner(learning_rate=0.2)
    before = learner.get_weights()
    breakdown = dict(BALANCED, impact_score=1.0)

    learner.update(
        state_signature="exploit",
        action_taken="brute_force_login",
        reward=-1.0,
        selected_breakdown=breakdown,
    )
    after = learner.get_weights()

    assert after["impact_score"] < before["impact_score"]
    assert sum(after.values()) == pytest.approx(1.0)


def test_policy_learner_keeps_weights_within_bounds() -> None:
    learner = PolicyLearner(learning_rate=0.9, min_weight=0.05, max_weight=0.4)
    breakdown = dict(BALANCED, success_probability=1.0)

    for _ in range(100):
        learner.update("s", "a", 1.0, selected_breakdown=breakdown)

    weights = learner.get_weights()
    assert all(0.05 - 1e-9 <= w <= 0.4 + 1e-9 for w in weights.values())
    assert sum(weights.values()) == pytest.approx(1.0)


def test_policy_learner_update_without_breakdown_is_noop_normalized() -> None:
    learner = PolicyLearner()
    before = learner.get_weights()

    learner.update("s", "a", 0.5)

    assert learner.get_weights() == pytest.approx(before)


def test_initialize_from_history_learns_from_experiences() -> None:
    learner = PolicyLearner(learning_rate=0.2)
    before = learner.get_weights()
    history = [
        {
            "reward": 1.0,
            "selected_breakdown": dict(BALANCED, tool_reliability=1.0),
        }
        for _ in range(5)
    ]

    learner.initialize_from_history(history)

    assert learner.get_weights()["tool_reliability"] > before["tool_reliability"]


def test_should_adjust_weights_respects_interval() -> None:
    learner = PolicyLearner()

    assert learner.should_adjust_weights(experience_count=3, interval=5) is False
    assert learner.should_adjust_weights(experience_count=5, interval=5) is True


# --------------------------------------------------------------------------- #
# ExplorationStrategy
# --------------------------------------------------------------------------- #
def scored_options(n: int = 4):
    return [(make_option(tool=f"tool_{i}"), 0.9 - i * 0.2) for i in range(n)]


def test_greedy_always_picks_best() -> None:
    strategy = ExplorationStrategy(mode="greedy")

    for _ in range(20):
        assert strategy.select_action(scored_options()).action == "scan_ports"
        assert strategy.select_action(scored_options()).context["tool"] == "tool_0"


def test_epsilon_greedy_explores_with_rng() -> None:
    strategy = ExplorationStrategy(
        mode="epsilon_greedy", epsilon=1.0, rng=random.Random(7)
    )

    picks = {
        strategy.select_action(scored_options()).context["tool"] for _ in range(40)
    }

    assert len(picks) > 1


def test_softmax_returns_valid_option_and_handles_ties() -> None:
    strategy = ExplorationStrategy(mode="softmax", rng=random.Random(1))
    tied = [(make_option(tool="a"), 0.5), (make_option(tool="b"), 0.5)]

    for _ in range(15):
        chosen = strategy.select_action(tied)
        assert chosen.context["tool"] in {"a", "b"}

    chosen = strategy.select_action(scored_options())
    assert chosen in [opt for opt, _ in scored_options()]


def test_thompson_returns_valid_option() -> None:
    strategy = ExplorationStrategy(mode="thompson", rng=random.Random(3))

    for _ in range(15):
        chosen = strategy.select_action(scored_options())
        assert chosen.context["tool"].startswith("tool_")


def test_select_action_requires_non_empty_options() -> None:
    strategy = ExplorationStrategy()

    with pytest.raises(ValueError):
        strategy.select_action([])


def test_decay_exploration_lowers_epsilon_and_temperature() -> None:
    strategy = ExplorationStrategy(
        mode="epsilon_greedy",
        epsilon=0.5,
        epsilon_min=0.1,
        epsilon_decay=0.5,
        temperature=2.0,
        temperature_decay=0.5,
    )

    strategy.decay_exploration()
    assert strategy.epsilon == pytest.approx(0.25)
    assert strategy.temperature == pytest.approx(1.0)

    for _ in range(10):
        strategy.decay_exploration()
    assert strategy.epsilon == pytest.approx(0.1)
    assert strategy.temperature >= 0.1


def test_unknown_mode_raises() -> None:
    strategy = ExplorationStrategy(mode="does_not_exist")

    with pytest.raises(ValueError, match="mode"):
        strategy.select_action(scored_options())
