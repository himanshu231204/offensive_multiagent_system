"""Tests for communication (bus/state sync) and SQLite persistence."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from offensive_multiagent.communication.event_types import Event, EventType
from offensive_multiagent.communication.message_bus import MessageBus
from offensive_multiagent.communication.state_sync import StateSync
from offensive_multiagent.core.models import EngagementBrief, EngagementState
from offensive_multiagent.persistence.database import EngagementRepository
from offensive_multiagent.persistence.migrations import get_schema_version, migrate


# --------------------------------------------------------------------------- #
# Events + MessageBus
# --------------------------------------------------------------------------- #
def test_event_defaults_and_serialization() -> None:
    event = Event(
        EventType.DECISION_MADE, source="orchestrator", payload={"action": "scan_ports"}
    )

    data = event.to_dict()

    assert data["event_type"] == "decision_made"
    assert data["source"] == "orchestrator"
    assert data["payload"] == {"action": "scan_ports"}
    assert event.event_id
    assert event.timestamp
    json.dumps(data)


def test_bus_publish_and_history() -> None:
    bus = MessageBus()

    event = bus.publish(Event(EventType.AGENT_STARTED, source="recon"))
    bus.publish(EventType.AGENT_COMPLETED, source="recon", payload={"status": "ok"})

    assert bus.history[0].event_id == event.event_id
    assert len(bus.history) == 2
    assert bus.history[1].payload == {"status": "ok"}


def test_bus_subscribe_filters_by_type() -> None:
    bus = MessageBus()
    decisions: list[Event] = []
    agents: list[Event] = []
    bus.subscribe(EventType.DECISION_MADE, decisions.append)
    bus.subscribe("agent_completed", agents.append)

    bus.publish(EventType.DECISION_MADE, payload={"action": "a"})
    bus.publish(EventType.AGENT_COMPLETED, payload={"agent": "recon"})
    bus.publish(EventType.ERROR, payload={"message": "x"})

    assert len(decisions) == 1
    assert decisions[0].payload["action"] == "a"
    assert len(agents) == 1


def test_bus_wildcard_and_none_subscribers_receive_all() -> None:
    bus = MessageBus()
    wildcard: list[Event] = []
    everything: list[Event] = []
    bus.subscribe("*", wildcard.append)
    bus.subscribe(None, everything.append)

    bus.publish(EventType.AGENT_STARTED)
    bus.publish(
        Event(EventType.PHASE_CHANGED, payload={"from": "recon", "to": "exploit"})
    )

    assert len(wildcard) == 2
    assert len(everything) == 2


def test_bus_isolates_handler_exceptions() -> None:
    bus = MessageBus()
    seen: list[Event] = []

    def broken(event: Event) -> None:
        raise RuntimeError("handler failed")

    bus.subscribe(EventType.AGENT_STARTED, broken)
    bus.subscribe(EventType.AGENT_STARTED, seen.append)

    bus.publish(EventType.AGENT_STARTED)

    assert len(seen) == 1
    assert len(bus.history) == 1


def test_bus_unsubscribe_and_clear() -> None:
    bus = MessageBus()
    seen: list[Event] = []
    bus.subscribe("*", seen.append)
    bus.unsubscribe(seen.append)

    bus.publish(EventType.ERROR)
    assert seen == []

    bus.publish(EventType.ERROR)
    assert len(bus.history) == 2
    bus.clear_history()
    assert bus.history == []


def test_bus_history_is_a_copy() -> None:
    bus = MessageBus()
    bus.publish(EventType.ERROR)

    history = bus.history
    history.clear()

    assert len(bus.history) == 1


# --------------------------------------------------------------------------- #
# StateSync
# --------------------------------------------------------------------------- #
def test_state_sync_snapshot_is_isolated() -> None:
    sync = StateSync({"phase": "recon", "assets": {"web01": {"service": "http"}}})

    snapshot = sync.snapshot()
    snapshot["assets"]["web01"]["service"] = "mutated"
    snapshot["phase"] = "mutated"

    fresh = sync.snapshot()
    assert fresh["phase"] == "recon"
    assert fresh["assets"]["web01"]["service"] == "http"


def test_state_sync_update_merges_and_exports() -> None:
    sync = StateSync({"phase": "recon", "action_count": 0})
    assert sync.version == 0

    sync.update({"phase": "exploit", "action_count": 3})
    sync.update({"total_reward": 1.5})

    snap = sync.snapshot()
    assert snap == {
        "phase": "exploit",
        "action_count": 3,
        "total_reward": 1.5,
    }
    assert sync.version == 2
    exported = json.loads(sync.export())
    assert exported["phase"] == "exploit"

    restored = StateSync.from_export(sync.export())
    assert restored.snapshot() == snap


def test_state_sync_accepts_engagement_state() -> None:
    state = EngagementState(
        brief=EngagementBrief(
            name="Test", scope=["example.com"], crown_jewels=["dc01.example.com"]
        )
    )
    state.phase = state.phase.REPORT
    state.action_count = 4
    state.assets["web01"] = {"service": "http"}
    state.completed_actions.add("scan_ports")

    sync = StateSync(state)
    snap = sync.snapshot()

    assert snap["phase"] == "report"
    assert snap["action_count"] == 4
    assert snap["assets"]["web01"]["service"] == "http"
    assert snap["completed_actions"] == ["scan_ports"]
    json.dumps(snap)


def test_state_sync_empty_init() -> None:
    assert StateSync().snapshot() == {}
    assert StateSync(None).snapshot() == {}


# --------------------------------------------------------------------------- #
# Migrations
# --------------------------------------------------------------------------- #
def test_migrations_are_idempotent_and_create_tables(tmp_path: Path) -> None:
    db = tmp_path / "nested" / "engagements.db"
    db.parent.mkdir(parents=True)
    conn = sqlite3.connect(db)

    first = migrate(conn)
    second = migrate(conn)

    assert first >= 1
    assert second == first
    assert get_schema_version(conn) == first
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    assert {"schema_migrations", "runs", "findings"} <= tables
    versions = [row[0] for row in conn.execute("SELECT version FROM schema_migrations")]
    assert versions == sorted(set(versions))
    conn.close()


# --------------------------------------------------------------------------- #
# Repository
# --------------------------------------------------------------------------- #
def make_summary(**overrides) -> dict:
    base = {
        "engagement_id": "eng-1",
        "name": "Test Engagement",
        "phase": "complete",
        "status": "completed",
        "started_at": "2027-01-01T00:00:00+00:00",
        "completed_at": "2027-01-01T00:05:00+00:00",
        "action_count": 12,
        "total_reward": 3.5,
        "report_path": "reports/test.md",
        "weights": {"success_probability": 0.3},
        "summary": {"findings": 2, "compromises": 1},
    }
    base.update(overrides)
    return base


def test_repository_creates_parent_dir_and_saves_run(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "engagements.db"
    repo = EngagementRepository(db_path)
    repo.save_run(make_summary())

    assert db_path.exists()
    run = repo.get_run("eng-1")
    assert run is not None
    assert run["engagement_id"] == "eng-1"
    assert run["name"] == "Test Engagement"
    assert run["phase"] == "complete"
    assert run["status"] == "completed"
    assert run["action_count"] == 12
    assert run["total_reward"] == 3.5
    assert run["report_path"] == "reports/test.md"
    assert run["weights"] == {"success_probability": 0.3}
    assert run["summary"] == {"findings": 2, "compromises": 1}


def test_repository_upserts_run_and_lists(tmp_path: Path) -> None:
    repo = EngagementRepository(tmp_path / "eng.db")
    repo.save_run(make_summary())
    repo.save_run(make_summary(phase="report", action_count=20, total_reward=5.0))
    repo.save_run(make_summary(engagement_id="eng-2", name="Second"))

    run = repo.get_run("eng-1")
    assert run is not None
    assert run["action_count"] == 20
    assert run["total_reward"] == 5.0
    runs = repo.list_runs()
    assert len(runs) == 2
    assert {r["engagement_id"] for r in runs} == {"eng-1", "eng-2"}


def test_repository_get_missing_run_returns_none(tmp_path: Path) -> None:
    repo = EngagementRepository(tmp_path / "eng.db")
    assert repo.get_run("missing") is None


def test_repository_save_findings_deduplicates_and_reads(tmp_path: Path) -> None:
    repo = EngagementRepository(tmp_path / "eng.db")
    findings = [
        {
            "type": "vulnerability",
            "target": "app.example.com",
            "title": "Outdated Apache",
            "severity": "high",
            "details": {"cve": "CVE-2021-41773"},
        },
        {
            "type": "credential",
            "target": "dc01.example.com",
            "title": "Reused password",
        },
        {
            "type": "credential",
            "target": "dc01.example.com",
            "title": "Reused password",
        },
    ]

    inserted = repo.save_findings("eng-1", findings)
    again = repo.save_findings("eng-1", findings)

    assert inserted == 2
    assert again == 0
    stored = repo.get_findings("eng-1")
    assert len(stored) == 2
    vuln = next(f for f in stored if f["type"] == "vulnerability")
    assert vuln["target"] == "app.example.com"
    assert vuln["severity"] == "high"
    assert vuln["details"] == {"cve": "CVE-2021-41773"}
    credential = next(f for f in stored if f["type"] == "credential")
    assert credential["severity"] == "info"
    assert credential["details"] == {}


def test_repository_findings_are_scoped_by_engagement(tmp_path: Path) -> None:
    repo = EngagementRepository(tmp_path / "eng.db")
    repo.save_findings(
        "eng-1", [{"type": "vulnerability", "target": "a", "title": "X"}]
    )
    repo.save_findings(
        "eng-2", [{"type": "vulnerability", "target": "a", "title": "X"}]
    )

    assert len(repo.get_findings("eng-1")) == 1
    assert len(repo.get_findings("eng-2")) == 1
    assert repo.get_findings("missing") == []


def test_repository_tolerates_empty_findings_list(tmp_path: Path) -> None:
    repo = EngagementRepository(tmp_path / "eng.db")
    assert repo.save_findings("eng-1", []) == 0
    assert repo.get_findings("eng-1") == []
