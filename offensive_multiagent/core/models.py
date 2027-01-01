"""Shared data models for the engagement orchestrator and sub-agents."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class EngagementPhase(StrEnum):
    """Lifecycle phases of an engagement."""

    INIT = "init"
    RECON = "recon"
    ANALYZE = "analyze"
    EXPLOIT = "exploit"
    MAP_PATHS = "map_paths"
    ITERATE = "iterate"
    REPORT = "report"
    COMPLETE = "complete"


class ActionOutcome(StrEnum):
    """Outcome classification used by the reward system."""

    FULL_SUCCESS = "full_success"
    PARTIAL_SUCCESS = "partial_success"
    NO_PROGRESS = "no_progress"
    FAILURE = "failure"


@dataclass
class EngagementBrief:
    """Engagement scope, authorization, budget, and artifact locations."""

    name: str
    scope: list[str]
    crown_jewels: list[str]
    client: str = ""
    out_of_scope: list[str] = field(default_factory=list)
    max_actions: int = 500
    time_limit_hours: float = 8.0
    stealth_mode: bool = False
    authorized: bool = False
    live_tools: bool = False
    allowed_binaries: list[str] = field(
        default_factory=lambda: [
            "nmap",
            "subfinder",
            "sqlmap",
            "hydra",
            "netexec",
            "nxc",
        ]
    )
    experience_dir: str = "./experience_data"
    evidence_dir: str = "./evidence"
    report_dir: str = "./reports"
    db_path: str = "./data/engagements.db"
    model: str = "gemini-3.8-flash"
    decision_config: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentResult:
    """Structured result returned by an execution backend for one action."""

    agent_name: str
    task_description: str
    status: ActionOutcome = ActionOutcome.NO_PROGRESS
    findings: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    raw_output: str = ""
    suggestions: list[str] = field(default_factory=list)
    new_assets: list[dict[str, Any]] = field(default_factory=list)
    new_vulns: list[dict[str, Any]] = field(default_factory=list)
    credentials_found: list[dict[str, Any]] = field(default_factory=list)
    relationships: list[dict[str, Any]] = field(default_factory=list)
    crown_jewel_proximity: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class DecisionOption:
    """A candidate action evaluated by the decision engine."""

    action: str
    agent_name: str
    context: dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class EngagementState:
    """Shared in-memory state for one engagement."""

    brief: EngagementBrief
    phase: EngagementPhase = EngagementPhase.INIT
    assets: dict[str, dict[str, Any]] = field(default_factory=dict)
    relationships: list[dict[str, Any]] = field(default_factory=list)
    compromises: list[dict[str, Any]] = field(default_factory=list)
    attack_graph: dict[str, Any] = field(default_factory=dict)
    attack_paths: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    credentials: list[dict[str, Any]] = field(default_factory=list)
    decision_log: list[dict[str, Any]] = field(default_factory=list)
    completed_actions: set[str] = field(default_factory=set)
    action_count: int = 0
    total_reward: float = 0.0
    learning: dict[str, Any] = field(
        default_factory=lambda: {
            "epsilon": 0.3,
            "policy_weights": {},
            "experience_count": 0,
        }
    )
    report: dict[str, Any] = field(default_factory=dict)
    report_markdown: str = ""
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def has_compromised(self, asset_id: str) -> bool:
        """Return True when the asset already appears in the compromise list."""
        return any(c.get("asset_id") == asset_id for c in self.compromises)

    def crown_jewel_proximity(self, target: str) -> float:
        """Rough proximity of a target to a crown jewel (0.0 to 1.0)."""
        if not target:
            return 0.0
        if target in self.brief.crown_jewels:
            return 1.0
        for jewel in self.brief.crown_jewels:
            if target == jewel or target.endswith("." + jewel):
                return 0.9
            if jewel.split(".")[0] in target:
                return 0.6
        return 0.0
