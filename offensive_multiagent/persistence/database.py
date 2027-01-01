"""SQLite repository for engagement runs and findings."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from offensive_multiagent.persistence.migrations import migrate


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class EngagementRepository:
    """Dependency-free SQLite repository (one short-lived connection per call)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as conn:
            migrate(conn)

    @contextlib.contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def migrate(self) -> int:
        """Apply pending migrations and return the schema version."""
        with self._connection() as conn:
            return migrate(conn)

    # -- runs -------------------------------------------------------------- #
    def save_run(self, summary: Mapping[str, Any]) -> None:
        """Insert or update an engagement run record."""
        if not isinstance(summary, Mapping):
            raise TypeError("summary must be a mapping")
        data = dict(summary)
        engagement_id = str(data.get("engagement_id") or "").strip()
        if not engagement_id:
            raise ValueError("summary requires a non-empty 'engagement_id'")
        data["engagement_id"] = engagement_id
        weights = data.get("weights") if isinstance(data.get("weights"), dict) else {}
        try:
            summary_json = json.dumps(data, default=str)
        except (TypeError, ValueError):
            summary_json = json.dumps({"engagement_id": engagement_id}, default=str)
        try:
            weights_json = json.dumps(weights, default=str)
        except (TypeError, ValueError):
            weights_json = "{}"

        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    engagement_id, name, phase, status, started_at, completed_at,
                    action_count, total_reward, report_path, weights_json,
                    summary_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    name = excluded.name,
                    phase = excluded.phase,
                    status = excluded.status,
                    started_at = excluded.started_at,
                    completed_at = excluded.completed_at,
                    action_count = excluded.action_count,
                    total_reward = excluded.total_reward,
                    report_path = excluded.report_path,
                    weights_json = excluded.weights_json,
                    summary_json = excluded.summary_json,
                    updated_at = excluded.updated_at
                """,
                (
                    engagement_id,
                    str(data.get("name") or ""),
                    str(data.get("phase") or ""),
                    str(data.get("status") or ""),
                    data.get("started_at"),
                    data.get("completed_at"),
                    _safe_int(data.get("action_count")),
                    _safe_float(data.get("total_reward")),
                    data.get("report_path"),
                    weights_json,
                    summary_json,
                    str(data.get("saved_at") or _now()),
                ),
            )

    def _row_to_run(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            summary = json.loads(row["summary_json"] or "{}")
        except (TypeError, ValueError):
            summary = {}
        if not isinstance(summary, dict):
            summary = {}
        try:
            weights = json.loads(row["weights_json"] or "{}")
        except (TypeError, ValueError):
            weights = {}
        if not isinstance(weights, dict):
            weights = {}
        result = dict(summary)
        result.update(
            {
                "engagement_id": row["engagement_id"],
                "name": row["name"],
                "phase": row["phase"],
                "status": row["status"],
                "started_at": row["started_at"],
                "completed_at": row["completed_at"],
                "action_count": row["action_count"],
                "total_reward": row["total_reward"],
                "report_path": row["report_path"],
                "weights": weights,
                "updated_at": row["updated_at"],
            }
        )
        if not isinstance(result.get("summary"), dict):
            result["summary"] = {}
        return result

    def get_run(self, engagement_id: str) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM runs WHERE engagement_id = ?", (str(engagement_id),)
            ).fetchone()
        return self._row_to_run(row) if row is not None else None

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        try:
            limit_value = max(1, int(limit))
        except (TypeError, ValueError):
            limit_value = 50
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY updated_at DESC LIMIT ?", (limit_value,)
            ).fetchall()
        return [self._row_to_run(row) for row in rows]

    # -- findings ---------------------------------------------------------- #
    def save_findings(
        self, engagement_id: str, findings: list[Mapping[str, Any]]
    ) -> int:
        """Insert findings (ignoring duplicates). Returns number inserted."""
        engagement = str(engagement_id or "").strip()
        if not engagement:
            raise ValueError("engagement_id is required")
        inserted = 0
        with self._connection() as conn:
            for raw in findings or []:
                if not isinstance(raw, Mapping):
                    continue
                finding_type = str(
                    raw.get("type") or raw.get("finding_type") or "finding"
                )
                target = str(raw.get("target") or "")
                title = str(raw.get("title") or raw.get("name") or "")
                severity = str(raw.get("severity") or "info")
                details = raw.get("details")
                if not isinstance(details, Mapping):
                    details = {
                        key: value
                        for key, value in raw.items()
                        if key
                        not in (
                            "type",
                            "finding_type",
                            "target",
                            "title",
                            "name",
                            "severity",
                            "details",
                            "discovered_at",
                        )
                    }
                discovered_at = str(raw.get("discovered_at") or _now())
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO findings (
                        engagement_id, finding_type, target, title, severity,
                        details_json, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        engagement,
                        finding_type,
                        target,
                        title,
                        severity,
                        json.dumps(dict(details), default=str),
                        discovered_at,
                    ),
                )
                if cursor.rowcount and cursor.rowcount > 0:
                    inserted += 1
        return inserted

    def get_findings(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id ASC",
                (str(engagement_id),),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                details = json.loads(row["details_json"] or "{}")
            except (TypeError, ValueError):
                details = {}
            if not isinstance(details, dict):
                details = {}
            results.append(
                {
                    "id": row["id"],
                    "type": row["finding_type"],
                    "target": row["target"],
                    "title": row["title"],
                    "severity": row["severity"],
                    "details": details,
                    "discovered_at": row["discovered_at"],
                }
            )
        return results
