"""Tests for JSON-backed experience persistence."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from offensive_multiagent.decision_model.experience_store import ExperienceStore


def make_experience(**overrides) -> dict:
    base = {
        "engagement_id": "eng-1",
        "state_signature": "recon:initial",
        "action": "scan_ports",
        "agent": "recon",
        "outcome": "full_success",
        "reward": 0.75,
        "criteria_scores": {"success_probability": 0.8},
    }
    base.update(overrides)
    return base


def test_store_creates_file_and_roundtrips(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)

    record = store.store(make_experience())

    assert record["id"]
    assert record["timestamp"]
    assert store.count() == 1
    assert store.load_all()[0]["action"] == "scan_ports"
    assert (tmp_path / "eng-1_experiences.json").exists()


def test_store_reloads_from_existing_file(tmp_path: Path) -> None:
    ExperienceStore("eng-1", tmp_path).store(make_experience(action="a"))
    ExperienceStore("eng-1", tmp_path).store(make_experience(action="b"))

    reopened = ExperienceStore("eng-1", tmp_path)

    assert [e["action"] for e in reopened.load_all()] == ["a", "b"]


def test_recall_filters_by_action_agent_and_limit(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)
    store.store(make_experience(action="scan_ports", reward=0.1))
    store.store(make_experience(action="scan_ports", reward=0.2))
    store.store(make_experience(action="enum_shares", agent="exploit"))

    assert len(store.recall(action="scan_ports")) == 2
    assert len(store.recall(action="scan_ports", limit=1)) == 1
    assert len(store.recall(agent="exploit")) == 1
    assert store.recall(action="missing") == []


def test_get_tool_performance_empty_returns_neutral_default(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)

    perf = store.get_tool_performance("scan_ports")

    assert perf["count"] == 0
    assert perf["success_rate"] == 0.5
    assert perf["avg_reward"] == 0.0


def test_get_tool_performance_computes_rates(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)
    store.store(
        make_experience(action="scan_ports", outcome="full_success", reward=1.0)
    )
    store.store(
        make_experience(action="scan_ports", outcome="partial_success", reward=0.5)
    )
    store.store(make_experience(action="scan_ports", outcome="failure", reward=-1.0))
    store.store(
        make_experience(action="enum_shares", outcome="full_success", reward=0.9)
    )

    perf = store.get_tool_performance("scan_ports")

    assert perf["count"] == 3
    assert perf["success_rate"] == 2 / 3
    assert perf["avg_reward"] == 0.5 / 3


def test_get_statistics_summarizes_store(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)
    store.store(make_experience(reward=1.0))
    store.store(make_experience(action="enum_shares", reward=-1.0))

    stats = store.get_statistics()

    assert stats["total_experiences"] == 2
    assert stats["unique_actions"] == 2
    assert stats["avg_reward"] == 0.0
    assert stats["positive_reward_rate"] == 0.5


def test_corrupt_json_is_tolerated(tmp_path: Path) -> None:
    (tmp_path / "eng-1_experiences.json").write_text(
        "{not valid json", encoding="utf-8"
    )

    store = ExperienceStore("eng-1", tmp_path)

    assert store.load_all() == []
    store.store(make_experience())
    assert store.count() == 1


def test_non_list_json_is_tolerated(tmp_path: Path) -> None:
    (tmp_path / "eng-1_experiences.json").write_text('{"foo": 1}', encoding="utf-8")

    store = ExperienceStore("eng-1", tmp_path)

    assert store.load_all() == []


def test_load_historical_excludes_current_engagement(tmp_path: Path) -> None:
    store_other = ExperienceStore("other", tmp_path)
    store_other.store(make_experience(engagement_id="other", action="other_action"))
    store = ExperienceStore("eng-1", tmp_path)
    store.store(make_experience(action="scan_ports"))

    historical = store.load_historical()

    assert [e["action"] for e in historical] == ["other_action"]


def test_decay_old_experiences_reduces_reward_of_old_entries(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)
    old_ts = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    store.store(make_experience(reward=1.0, timestamp=old_ts))
    store.store(make_experience(reward=1.0))

    changed = store.decay_old_experiences(decay_factor=0.5, max_age_days=30)

    assert changed == 1
    rewards = sorted(e["reward"] for e in store.load_all())
    assert rewards == [0.5, 1.0]


def test_load_all_is_a_copy(tmp_path: Path) -> None:
    store = ExperienceStore("eng-1", tmp_path)
    store.store(make_experience())

    loaded = store.load_all()
    loaded.clear()

    assert store.count() == 1


def test_invalid_records_are_skipped_on_load(tmp_path: Path) -> None:
    path = tmp_path / "eng-1_experiences.json"
    path.write_text(
        json.dumps([{"action": "valid"}, "nonsense", 42, {"no_action": True}]),
        encoding="utf-8",
    )

    store = ExperienceStore("eng-1", tmp_path)

    assert [e["action"] for e in store.load_all()] == ["valid"]
