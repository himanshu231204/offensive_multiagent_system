"""JSON-backed experience memory for the self-improvement loop."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SUCCESS_OUTCOMES = {"full_success", "partial_success", "success"}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _safe_id(engagement_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(engagement_id or "engagement"))
    return cleaned.strip("-") or "engagement"


class ExperienceStore:
    """Stores ``(state, action, reward)`` experiences as JSON on disk.

    The store is intentionally dependency-free (stdlib JSON). Corrupt files or
    malformed records are treated as empty/skipped so a bad artifact can never
    crash an engagement.
    """

    def __init__(self, engagement_id: str, storage_path: str | Path) -> None:
        self.engagement_id = str(engagement_id)
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.file_path = (
            self.storage_path / f"{_safe_id(self.engagement_id)}_experiences.json"
        )
        self._experiences: list[dict[str, Any]] = self._read(self.file_path)

    # -- persistence ------------------------------------------------------- #
    @staticmethod
    def _sanitize_records(data: Any) -> list[dict[str, Any]]:
        if not isinstance(data, list):
            return []
        records: list[dict[str, Any]] = []
        for item in data:
            if (
                isinstance(item, dict)
                and isinstance(item.get("action"), str)
                and item.get("action")
            ):
                records.append(item)
        return records

    def _read(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return []
        return self._sanitize_records(data)

    def _write(self, path: Path, records: list[dict[str, Any]]) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(json.dumps(records, indent=2, default=str), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            # Persistence failures must not break an engagement.
            pass

    @staticmethod
    def _to_record(experience: dict[str, Any]) -> dict[str, Any]:
        return json.loads(json.dumps(experience, default=str))

    # -- writes ------------------------------------------------------------ #
    def store(self, experience: dict[str, Any]) -> dict[str, Any]:
        """Append an experience and persist it. Returns the stored record."""
        record = self._to_record(dict(experience or {}))
        record.setdefault("id", uuid.uuid4().hex)
        record.setdefault("engagement_id", self.engagement_id)
        record.setdefault("timestamp", _utc_now().isoformat())
        record.setdefault("action", "unknown")
        try:
            record["reward"] = float(record.get("reward", 0.0))
        except (TypeError, ValueError):
            record["reward"] = 0.0
        self._experiences.append(record)
        self._write(self.file_path, self._experiences)
        return dict(record)

    def decay_old_experiences(
        self, decay_factor: float = 0.9, max_age_days: float = 30.0
    ) -> int:
        """Multiply rewards of experiences older than ``max_age_days``.

        Returns the number of records that changed.
        """
        try:
            factor = max(0.0, min(1.0, float(decay_factor)))
        except (TypeError, ValueError):
            factor = 0.9
        cutoff = _utc_now() - timedelta(days=float(max_age_days))
        changed = 0
        for record in self._experiences:
            stamp = _parse_timestamp(record.get("timestamp"))
            if stamp is None or stamp >= cutoff:
                continue
            try:
                record["reward"] = float(record.get("reward", 0.0)) * factor
            except (TypeError, ValueError):
                record["reward"] = 0.0
            record["decayed"] = True
            changed += 1
        if changed:
            self._write(self.file_path, self._experiences)
        return changed

    # -- reads ------------------------------------------------------------- #
    def load_all(self) -> list[dict[str, Any]]:
        """Return a copy of every experience for this engagement."""
        return [dict(record) for record in self._experiences]

    def count(self) -> int:
        return len(self._experiences)

    def recall(
        self,
        action: str | None = None,
        agent: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return experiences, optionally filtered by action and/or agent."""
        matches = [
            dict(record)
            for record in self._experiences
            if (action is None or record.get("action") == action)
            and (agent is None or record.get("agent") == agent)
        ]
        if limit is not None and limit >= 0:
            matches = matches[-limit:] if limit else []
        return matches

    def get_tool_performance(self, tool: str) -> dict[str, Any]:
        """Summarize success rate and reward for one tool/action."""
        relevant = [r for r in self._experiences if r.get("action") == tool]
        count = len(relevant)
        if count == 0:
            return {
                "tool": tool,
                "count": 0,
                "total_uses": 0,
                "success_rate": 0.5,
                "avg_reward": 0.0,
            }
        successes = sum(
            1
            for record in relevant
            if str(record.get("outcome", "")).lower() in SUCCESS_OUTCOMES
        )
        total_reward = 0.0
        for record in relevant:
            try:
                total_reward += float(record.get("reward", 0.0))
            except (TypeError, ValueError):
                continue
        return {
            "tool": tool,
            "count": count,
            "total_uses": count,
            "success_rate": successes / count,
            "avg_reward": total_reward / count,
        }

    def get_statistics(self) -> dict[str, Any]:
        """Return aggregate statistics for this experience file."""
        total = len(self._experiences)
        if total == 0:
            return {
                "total_experiences": 0,
                "unique_actions": 0,
                "avg_reward": 0.0,
                "positive_reward_rate": 0.0,
            }
        rewards: list[float] = []
        for record in self._experiences:
            try:
                rewards.append(float(record.get("reward", 0.0)))
            except (TypeError, ValueError):
                rewards.append(0.0)
        actions = {r.get("action") for r in self._experiences if r.get("action")}
        return {
            "total_experiences": total,
            "unique_actions": len(actions),
            "avg_reward": sum(rewards) / total,
            "positive_reward_rate": sum(1 for r in rewards if r > 0) / total,
        }

    def load_historical(self, limit: int | None = None) -> list[dict[str, Any]]:
        """Load experiences from other engagements in the same directory."""
        own = self.file_path.resolve()
        records: list[dict[str, Any]] = []
        try:
            paths = sorted(self.storage_path.glob("*_experiences.json"))
        except OSError:
            paths = []
        for path in paths:
            try:
                if path.resolve() == own:
                    continue
            except OSError:
                continue
            records.extend(self._read(path))
        records.sort(key=lambda r: str(r.get("timestamp", "")))
        if limit is not None and limit >= 0:
            records = records[-limit:] if limit else []
        return records
