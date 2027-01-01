"""Tests for the state machine, offline executor, and orchestrator loop."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from offensive_multiagent.core.executor import OfflineExecutor
from offensive_multiagent.core.models import (
    ActionOutcome,
    DecisionOption,
    EngagementBrief,
    EngagementPhase,
    EngagementState,
)
from offensive_multiagent.core.orchestrator import OffensiveOrchestrator
from offensive_multiagent.core.state_machine import EngagementStateMachine
from offensive_multiagent.decision_model.scoring_matrix import CRITERIA
from offensive_multiagent.persistence.database import EngagementRepository

GREEDY_DECISION_CONFIG = {
    "initial_epsilon": 0.0,
    "min_epsilon": 0.0,
    "exploration_mode": "greedy",
    "learning_rate": 0.1,
    "initial_weights": {
        "success_probability": 0.30,
        "impact_score": 0.25,
        "effort_cost": 0.15,
        "exploration_bonus": 0.10,
        "detection_risk": 0.10,
        "tool_reliability": 0.10,
    },
}


def make_brief(tmp_path: Path, **overrides) -> EngagementBrief:
    base = {
        "name": "Orchestrator E2E",
        "client": "Acme",
        "scope": ["192.0.2.0/24", "*.example.com", "example.com"],
        "out_of_scope": ["192.0.2.200", "production-db.example.com"],
        "crown_jewels": [
            "dc01.example.com",
            "fileserver01.example.com",
            "crm-db.example.com",
        ],
        "max_actions": 80,
        "time_limit_hours": 8.0,
        "authorized": False,
        "live_tools": False,
        "experience_dir": str(tmp_path / "experience"),
        "evidence_dir": str(tmp_path / "evidence"),
        "report_dir": str(tmp_path / "reports"),
        "db_path": str(tmp_path / "data" / "engagements.db"),
        "decision_config": dict(GREEDY_DECISION_CONFIG),
    }
    base.update(overrides)
    return EngagementBrief(**base)


# --------------------------------------------------------------------------- #
# State machine
# --------------------------------------------------------------------------- #
def test_state_machine_init_to_recon_and_report_to_complete(tmp_path: Path) -> None:
    brief = make_brief(tmp_path)
    state = EngagementState(brief=brief)

    assert EngagementStateMachine.advance(state, None) == EngagementPhase.RECON
    assert state.phase == EngagementPhase.RECON

    state.phase = EngagementPhase.REPORT
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.COMPLETE
    assert state.phase == EngagementPhase.COMPLETE
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.COMPLETE


def test_state_machine_recon_waits_for_scans_and_subdomains(tmp_path: Path) -> None:
    brief = make_brief(tmp_path)
    state = EngagementState(brief=brief)
    state.phase = EngagementPhase.RECON
    state.assets = {"app.example.com": {"id": "app.example.com"}}

    assert EngagementStateMachine.advance(state, None) == EngagementPhase.RECON

    state.assets["app.example.com"]["scanned"] = True
    # Root domain "example.com" still needs a subdomain scan.
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.RECON

    state.completed_actions.add("scan_subdomains:example.com")
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.ANALYZE


def test_state_machine_empty_state_progresses_without_crashing(tmp_path: Path) -> None:
    brief = make_brief(tmp_path, scope=[], crown_jewels=[])
    state = EngagementState(brief=brief, phase=EngagementPhase.RECON)

    assert EngagementStateMachine.advance(state, None) == EngagementPhase.ANALYZE
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.ANALYZE

    state.completed_actions.add("build_attack_graph")
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.MAP_PATHS


def test_state_machine_exploit_to_map_paths_and_iterate(tmp_path: Path) -> None:
    brief = make_brief(tmp_path)
    state = EngagementState(brief=brief, phase=EngagementPhase.EXPLOIT)
    state.assets = {
        "app.example.com": {"id": "app.example.com", "services": ["http"]},
        "dc01.example.com": {
            "id": "dc01.example.com",
            "services": ["smb"],
            "crown_jewel": True,
        },
    }
    state.relationships = [{"source": "app.example.com", "target": "dc01.example.com"}]

    assert EngagementStateMachine.advance(state, None) == EngagementPhase.EXPLOIT

    state.compromises.append({"asset_id": "app.example.com", "method": "simulated"})
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.MAP_PATHS

    required = [
        "build_attack_graph",
        "find_attack_paths",
        "identify_pivot_points",
        "map_lateral_movement",
        "calculate_asset_importance",
        "find_shortest_path_to_crown_jewel:app.example.com",
    ]
    for key in required:
        state.completed_actions.add(key)
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.MAP_PATHS

    state.attack_paths = [
        {
            "path": ["app.example.com", "dc01.example.com"],
            "crown_jewel": "dc01.example.com",
        }
    ]
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.ITERATE

    state.compromises.append({"asset_id": "dc01.example.com", "method": "simulated"})
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.ITERATE

    state.completed_actions.add("capture_flag_or_proof:dc01.example.com")
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.REPORT

    state.completed_actions.add("some_action")
    assert state.phase == EngagementPhase.REPORT
    assert EngagementStateMachine.advance(state, None) == EngagementPhase.COMPLETE


# --------------------------------------------------------------------------- #
# Offline executor
# --------------------------------------------------------------------------- #
def test_offline_executor_scan_ports_returns_asset_updates(tmp_path: Path) -> None:
    brief = make_brief(tmp_path)
    state = EngagementState(brief=brief)
    state.assets["app.example.com"] = {"id": "app.example.com"}
    executor = OfflineExecutor()

    result = executor.execute(
        DecisionOption(
            action="scan_ports",
            agent_name="recon",
            context={"target": "app.example.com", "tool": "scan_ports"},
        ),
        state,
    )

    assert result.status is ActionOutcome.FULL_SUCCESS
    updates = result.metadata["asset_updates"]
    assert updates["scanned"] is True
    assert 80 in updates["ports"]
    assert "http" in updates["services"]


def test_offline_executor_capture_flag_writes_evidence(tmp_path: Path) -> None:
    brief = make_brief(tmp_path)
    state = EngagementState(brief=brief)
    executor = OfflineExecutor()

    result = executor.execute(
        DecisionOption(
            action="capture_flag_or_proof",
            agent_name="exploit",
            context={
                "target": "dc01.example.com",
                "proof": "flag{offline-test}",
                "tool": "capture_flag_or_proof",
            },
        ),
        state,
    )

    assert result.status is ActionOutcome.FULL_SUCCESS
    assert result.metadata["saved"] is True
    path = Path(result.metadata["path"])
    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8"))["proof"] == "flag{offline-test}"


# --------------------------------------------------------------------------- #
# Orchestrator end-to-end
# --------------------------------------------------------------------------- #
def test_offline_end_to_end_reaches_complete_with_report(tmp_path: Path) -> None:
    brief = make_brief(tmp_path)
    orchestrator = OffensiveOrchestrator(brief, rng=random.Random(7))

    summary = orchestrator.run_engagement()

    assert summary["phase"] == "complete"
    assert summary["status"] == "completed"
    assert orchestrator.state.phase is EngagementPhase.COMPLETE
    assert summary["engagement_id"] == "orchestrator-e2e"
    assert summary["action_count"] > 0
    assert summary["action_count"] == orchestrator.state.action_count
    assert summary["total_reward"] > 0
    assert summary["summary"]["compromises"] >= 1
    assert summary["summary"]["crown_jewel_compromises"], (
        "expected crown jewel compromise"
    )
    assert summary["summary"]["vulnerabilities"] >= 1
    assert summary["summary"]["attack_paths"] >= 1

    report_path = Path(summary["report_path"])
    assert report_path.exists()
    markdown = report_path.read_text(encoding="utf-8")
    assert brief.name in markdown
    assert "Executive Summary" in markdown
    assert "dc01.example.com" in markdown
    assert summary["report_markdown"] == markdown

    # Experience was stored and weights remain a normalized bounded policy.
    store_file = tmp_path / "experience" / "orchestrator-e2e_experiences.json"
    assert store_file.exists()
    records = json.loads(store_file.read_text(encoding="utf-8"))
    assert len(records) == summary["action_count"]
    assert summary["experience_count"] == summary["action_count"]
    assert all(record.get("action") for record in records)
    weights = summary["weights"]
    assert set(weights) == set(CRITERIA)
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-6)
    assert all(0.02 - 1e-9 <= value <= 0.5 + 1e-9 for value in weights.values())
    assert summary["weights"] != summary["initial_weights"], "policy should learn"

    # SQLite run + findings persisted.
    repo = EngagementRepository(tmp_path / "data" / "engagements.db")
    run = repo.get_run("orchestrator-e2e")
    assert run is not None
    assert run["status"] == "completed"
    assert run["phase"] == "complete"
    assert run["report_path"] == str(report_path)
    assert run["action_count"] == summary["action_count"]
    assert run["total_reward"] == pytest.approx(summary["total_reward"])
    findings = repo.get_findings("orchestrator-e2e")
    assert findings
    assert any(f["type"] == "vulnerability" for f in findings)
    assert any(f["type"] == "compromise" for f in findings)

    # Evidence files for crown jewel proofs exist.
    evidence_files = list((tmp_path / "evidence").glob("proof_*.json"))
    assert evidence_files, "expected proof evidence files"
    proof = json.loads(evidence_files[0].read_text(encoding="utf-8"))
    assert "flag{" in proof["proof"]

    # All work stayed in scope (no excluded or out-of-scope assets).
    assert "production-db.example.com" not in orchestrator.state.assets
    assert "192.0.2.200" not in orchestrator.state.assets
    assert orchestrator.state.completed_actions


def test_budget_exhaustion_still_writes_report(tmp_path: Path) -> None:
    brief = make_brief(tmp_path, name="Budget Run", max_actions=2)
    orchestrator = OffensiveOrchestrator(brief, rng=random.Random(1))

    summary = orchestrator.run_engagement()

    assert summary["status"] == "budget_exhausted"
    assert summary["phase"] == "complete"
    assert summary["action_count"] == 2
    assert orchestrator.state.phase is EngagementPhase.COMPLETE
    report_path = Path(summary["report_path"])
    assert report_path.exists()
    assert "Executive Summary" in report_path.read_text(encoding="utf-8")

    repo = EngagementRepository(tmp_path / "data" / "engagements.db")
    run = repo.get_run("budget-run")
    assert run is not None
    assert run["status"] == "budget_exhausted"
    assert run["action_count"] == 2


def test_repeated_run_reuses_adapted_weights(tmp_path: Path) -> None:
    brief = make_brief(tmp_path, name="Repeatable Engagement")
    first = OffensiveOrchestrator(brief, rng=random.Random(3)).run_engagement()
    second_orchestrator = OffensiveOrchestrator(brief, rng=random.Random(3))

    starting_weights = {
        name: second_orchestrator.policy_learner.get_weights()[name]
        for name in CRITERIA
    }
    second = second_orchestrator.run_engagement()

    assert first["initial_weights"] != first["weights"]
    assert starting_weights == pytest.approx(first["weights"])
    assert second["initial_weights"] == pytest.approx(first["weights"])
    assert set(second["weights"]) == set(CRITERIA)
    assert sum(second["weights"].values()) == pytest.approx(1.0, abs=1e-6)
    assert (
        second["experience_count"] == first["experience_count"] + second["action_count"]
    )
    assert second["status"] == "completed"


def test_empty_scope_runs_cleanly_and_reports(tmp_path: Path) -> None:
    brief = make_brief(
        tmp_path,
        name="Empty Scope",
        scope=[],
        out_of_scope=[],
        crown_jewels=[],
    )
    orchestrator = OffensiveOrchestrator(brief, rng=random.Random(0))

    summary = orchestrator.run_engagement()

    assert summary["status"] in ("completed", "no_options")
    assert summary["phase"] == "complete"
    assert summary["action_count"] <= brief.max_actions
    assert Path(summary["report_path"]).exists()
    assert summary["summary"]["assets"] == 0


def test_corrupt_experience_file_does_not_crash_startup(tmp_path: Path) -> None:
    brief = make_brief(tmp_path, name="Corrupt History", max_actions=1)
    experience_dir = tmp_path / "experience"
    experience_dir.mkdir(parents=True, exist_ok=True)
    (experience_dir / "corrupt-history_experiences.json").write_text(
        "{not valid json", encoding="utf-8"
    )

    summary = OffensiveOrchestrator(brief).run_engagement()

    assert summary["status"] == "budget_exhausted"
    assert Path(summary["report_path"]).exists()


def test_decision_log_and_messages_recorded(tmp_path: Path) -> None:
    brief = make_brief(tmp_path, name="Logged Run", max_actions=3)
    orchestrator = OffensiveOrchestrator(brief, rng=random.Random(2))

    orchestrator.run_engagement()

    assert len(orchestrator.state.decision_log) == 3
    entry = orchestrator.state.decision_log[0]
    assert {"action", "agent", "status", "reward", "score"} <= set(entry)
    assert orchestrator.bus.history
    event_types = {event.type_key for event in orchestrator.bus.history}
    assert "decision_made" in event_types
    assert "report_generated" in event_types
    assert "engagement_completed" in event_types
