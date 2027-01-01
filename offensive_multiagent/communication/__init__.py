"""Inter-agent communication primitives."""

from offensive_multiagent.communication.event_types import Event, EventType
from offensive_multiagent.communication.message_bus import MessageBus
from offensive_multiagent.communication.state_sync import StateSync, engagement_to_dict

__all__ = ["Event", "EventType", "MessageBus", "StateSync", "engagement_to_dict"]
