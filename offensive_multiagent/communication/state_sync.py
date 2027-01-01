"""Shared-state snapshots for coordination and JSON export."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from offensive_multiagent.core.models import EngagementState


def _jsonable(value: Any) -> Any:
    """Convert pseudo-JSON structures (sets, enums, dataclasses) into JSON types."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(_jsonable(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if is_dataclass(value):
        return _jsonable(asdict(value))
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def engagement_to_dict(state: EngagementState) -> dict[str, Any]:
    """Return a JSON-safe snapshot of an ``EngagementState``."""
    return _jsonable(
        {
            "phase": state.phase,
            "brief": state.brief,
            "assets": state.assets,
            "relationships": state.relationships,
            "compromises": state.compromises,
            "attack_graph": state.attack_graph,
            "attack_paths": state.attack_paths,
            "findings": state.findings,
            "credentials": state.credentials,
            "decision_log": state.decision_log,
            "completed_actions": sorted(state.completed_actions),
            "action_count": state.action_count,
            "total_reward": state.total_reward,
            "learning": state.learning,
            "report": state.report,
            "report_markdown": state.report_markdown,
            "started_at": state.started_at,
        }
    )


class StateSync:
    """Holds a versioned, JSON-safe snapshot of shared engagement state."""

    def __init__(
        self, initial: Mapping[str, Any] | EngagementState | None = None
    ) -> None:
        self._version = 0
        if initial is None:
            self._state: dict[str, Any] = {}
        elif isinstance(initial, EngagementState):
            self._state = engagement_to_dict(initial)
        elif isinstance(initial, Mapping):
            self._state = _jsonable(dict(initial))
        else:
            raise TypeError("initial state must be a mapping, EngagementState, or None")

    @property
    def version(self) -> int:
        return self._version

    def snapshot(self) -> dict[str, Any]:
        """Return an isolated deep copy of the current state."""
        return copy.deepcopy(self._state)

    def update(self, changes: Mapping[str, Any]) -> dict[str, Any]:
        """Merge top-level changes into the state and increment the version."""
        if not isinstance(changes, Mapping):
            raise TypeError("changes must be a mapping")
        for key, value in changes.items():
            self._state[str(key)] = _jsonable(value)
        self._version += 1
        return self.snapshot()

    def export(self) -> str:
        return json.dumps(self._state, indent=2, sort_keys=True)

    @classmethod
    def from_export(cls, text: str) -> StateSync:
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("Exported state must be a JSON object")
        return cls(data)
