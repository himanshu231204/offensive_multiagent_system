"""SQLite schema migrations (forward-only, idempotent)."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

# Each migration is (version, tuple_of_SQL_statements).
MIGRATIONS: list[tuple[int, tuple[str, ...]]] = [
    (
        1,
        (
            """
            CREATE TABLE IF NOT EXISTS runs (
                engagement_id TEXT PRIMARY KEY,
                name TEXT,
                phase TEXT,
                status TEXT,
                started_at TEXT,
                completed_at TEXT,
                action_count INTEGER NOT NULL DEFAULT 0,
                total_reward REAL NOT NULL DEFAULT 0,
                report_path TEXT,
                weights_json TEXT NOT NULL DEFAULT '{}',
                summary_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id TEXT NOT NULL,
                finding_type TEXT NOT NULL DEFAULT 'finding',
                target TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'info',
                details_json TEXT NOT NULL DEFAULT '{}',
                discovered_at TEXT NOT NULL,
                UNIQUE(engagement_id, finding_type, target, title)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_findings_engagement
            ON findings(engagement_id)
            """,
        ),
    ),
]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version (0 if none)."""
    try:
        row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    except sqlite3.Error:
        return 0
    if row is None or row[0] is None:
        return 0
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return 0


def migrate(conn: sqlite3.Connection) -> int:
    """Apply pending migrations and return the resulting schema version."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )
    applied = {
        int(row[0])
        for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        if row and row[0] is not None
    }
    for version, statements in MIGRATIONS:
        if version in applied:
            continue
        for statement in statements:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (version, _now()),
        )
        conn.commit()
        applied.add(version)
    return max(applied) if applied else 0
