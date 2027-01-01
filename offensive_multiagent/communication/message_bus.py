"""In-process publish/subscribe message bus."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from enum import Enum
from typing import Any

from offensive_multiagent.communication.event_types import Event, EventType

logger = logging.getLogger(__name__)

Handler = Callable[[Event], Any]


def _key(event_type: EventType | str | None) -> str:
    if event_type is None:
        return "*"
    text = event_type.value if isinstance(event_type, Enum) else str(event_type)
    text = text.strip().lower()
    return "*" if text in ("", "*", "all") else text


class MessageBus:
    """Synchronous pub/sub bus with isolated handlers and bounded history."""

    def __init__(self, history_limit: int = 10_000) -> None:
        self._subscribers: dict[str, list[Handler]] = {}
        self._history: list[Event] = []
        self._history_limit = max(1, int(history_limit))
        self._lock = threading.RLock()

    # -- subscriptions ----------------------------------------------------- #
    def subscribe(self, event_type: EventType | str | None, handler: Handler) -> None:
        """Subscribe ``handler`` to one event type, or all events with ``*``/None."""
        if not callable(handler):
            raise TypeError("handler must be callable")
        key = _key(event_type)
        with self._lock:
            handlers = self._subscribers.setdefault(key, [])
            if handler not in handlers:
                handlers.append(handler)

    def unsubscribe(self, handler: Handler) -> None:
        """Remove ``handler`` from every subscription."""
        with self._lock:
            for key in list(self._subscribers):
                handlers = self._subscribers[key]
                if handler in handlers:
                    self._subscribers[key] = [h for h in handlers if h != handler]
                if not self._subscribers[key]:
                    del self._subscribers[key]

    # -- publishing -------------------------------------------------------- #
    def publish(
        self,
        event: Event | EventType | str,
        source: str = "",
        payload: dict[str, Any] | None = None,
    ) -> Event:
        """Publish an event, append it to history, and notify matching handlers."""
        if isinstance(event, Event):
            published = event
        else:
            published = Event(event, source=source, payload=dict(payload or {}))

        with self._lock:
            self._history.append(published)
            if len(self._history) > self._history_limit:
                del self._history[: len(self._history) - self._history_limit]
            handlers = list(self._subscribers.get(published.type_key, []))
            if published.type_key != "*":
                handlers += list(self._subscribers.get("*", []))

        for handler in handlers:
            try:
                handler(published)
            except Exception:  # pragma: no cover - defensive logging
                logger.exception(
                    "Message bus handler failed for %s", published.type_key
                )
        return published

    # -- history ----------------------------------------------------------- #
    @property
    def history(self) -> list[Event]:
        with self._lock:
            return list(self._history)

    def clear_history(self) -> None:
        with self._lock:
            self._history.clear()

    def clear_subscribers(self) -> None:
        with self._lock:
            self._subscribers.clear()
