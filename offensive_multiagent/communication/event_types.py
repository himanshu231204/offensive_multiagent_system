"""Event types and event envelope for inter-agent communication."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class EventType(StrEnum):
    """Lifecycle and decision events published on the message bus."""

    ENGAGEMENT_STARTED = "engagement_started"
    ENGAGEMENT_COMPLETED = "engagement_completed"
    PHASE_CHANGED = "phase_changed"
    AGENT_STARTED = "agent_started"
    AGENT_COMPLETED = "agent_completed"
    DECISION_MADE = "decision_made"
    ACTION_EXECUTED = "action_executed"
    ASSET_DISCOVERED = "asset_discovered"
    VULNERABILITY_FOUND = "vulnerability_found"
    CREDENTIAL_FOUND = "credential_found"
    COMPROMISE_ACHIEVED = "compromise_achieved"
    ATTACK_PATH_FOUND = "attack_path_found"
    EXPERIENCE_STORED = "experience_stored"
    POLICY_UPDATED = "policy_updated"
    REPORT_GENERATED = "report_generated"
    ERROR = "error"


@dataclass
class Event:
    """A single event published to the message bus."""

    event_type: EventType | str
    source: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def __post_init__(self) -> None:
        if isinstance(self.event_type, str) and not isinstance(
            self.event_type, EventType
        ):
            try:
                self.event_type = EventType(self.event_type.lower())
            except ValueError:
                pass
        if not isinstance(self.payload, dict):
            self.payload = {"value": self.payload}

    @property
    def type_key(self) -> str:
        value = self.event_type
        return str(value.value if isinstance(value, StrEnum) else value).lower()

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.type_key,
            "source": self.source,
            "payload": dict(self.payload),
            "timestamp": self.timestamp,
        }
