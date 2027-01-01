"""Typed record shapes for persistence callers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RunRecord:
    """A serializable summary row for one engagement run."""

    engagement_id: str
    name: str = ""
    phase: str = ""
    status: str = ""
    started_at: str | None = None
    completed_at: str | None = None
    action_count: int = 0
    total_reward: float = 0.0
    report_path: str | None = None
    weights: dict[str, float] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "name": self.name,
            "phase": self.phase,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "action_count": self.action_count,
            "total_reward": self.total_reward,
            "report_path": self.report_path,
            "weights": dict(self.weights),
            "summary": dict(self.summary),
        }


@dataclass
class FindingRecord:
    """A single finding persisted for an engagement."""

    engagement_id: str
    finding_type: str = "finding"
    target: str = ""
    title: str = ""
    severity: str = "info"
    details: dict[str, Any] = field(default_factory=dict)
    discovered_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = {
            "type": self.finding_type,
            "target": self.target,
            "title": self.title,
            "severity": self.severity,
            "details": dict(self.details),
        }
        if self.discovered_at:
            data["discovered_at"] = self.discovered_at
        return data
