"""Tests for the offline/ADK command-line entry point."""

from __future__ import annotations

import json
from pathlib import Path

from main import build_executor, build_parser, main
from offensive_multiagent.core.executor import AdkAgentExecutor, OfflineExecutor
from offensive_multiagent.persistence.database import EngagementRepository


def write_config(tmp_path: Path, **overrides) -> Path:
    name = overrides.pop("name", "CLI Offline Engagement")
    max_actions = overrides.pop("max_actions", 80)
    config_path = tmp_path / "engagement.yaml"
    config_path.write_text(
        f"""
engagement:
  name: "{name}"
  client: "CLI Test Client"
  scope:
    - "192.0.2.0/24"
    - "*.example.com"
    - "example.com"
  out_of_scope:
    - "192.0.2.200"
    - "production-db.example.com"
  crown_jewels:
    - "dc01.example.com"
    - "fileserver01.example.com"
    - "crm-db.example.com"
  authorization:
    confirmed: false
budget:
  max_actions: {max_actions}
  time_limit_hours: 8.0
rules:
  stealth: false
tools:
  live_execution: false
decision_model:
  initial_epsilon: 0.0
  epsilon_min: 0.0
  exploration_mode: "greedy"
  learning_rate: 0.1
persistence:
  experience_dir: "{(tmp_path / "experience").as_posix()}"
  evidence_dir: "{(tmp_path / "evidence").as_posix()}"
  report_dir: "{(tmp_path / "reports").as_posix()}"
  db_path: "{(tmp_path / "data" / "engagements.db").as_posix()}"
""",
        encoding="utf-8",
    )
    return config_path


def test_parser_defaults() -> None:
    args = build_parser().parse_args([])
    assert args.mode == "offline"
    assert args.config.endswith("engagement_config.yaml")
    assert args.json is False


def test_build_executor_selects_backend() -> None:
    offline = build_executor("offline")
    assert isinstance(offline, OfflineExecutor)

    adk = build_executor("adk", model="gemini-custom-test")
    assert isinstance(adk, AdkAgentExecutor)
    assert adk.root_agent.model == "gemini-custom-test"


def test_main_offline_json_run(tmp_path: Path, capsys) -> None:
    config_path = write_config(tmp_path, name="CLI JSON Run")
    exit_code = main(["--config", str(config_path), "--mode", "offline", "--json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["engagement_id"] == "cli-json-run"
    assert payload["status"] == "completed"
    assert payload["phase"] == "complete"
    assert "report_markdown" not in payload
    report_path = Path(payload["report_path"])
    assert report_path.exists()
    assert "Executive Summary" in report_path.read_text(encoding="utf-8")

    repo = EngagementRepository(tmp_path / "data" / "engagements.db")
    run = repo.get_run("cli-json-run")
    assert run is not None
    assert run["status"] == "completed"


def test_main_offline_human_output(tmp_path: Path, capsys) -> None:
    config_path = write_config(tmp_path, name="CLI Human Run", max_actions=2)
    exit_code = main(["--config", str(config_path), "--mode", "offline"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "CLI Human Run" in captured.out
    assert "budget_exhausted" in captured.out
    report_path = tmp_path / "reports" / "cli-human-run_report.md"
    assert report_path.exists()


def test_main_missing_config_returns_nonzero(tmp_path: Path, capsys) -> None:
    exit_code = main(["--config", str(tmp_path / "missing.yaml")])
    captured = capsys.readouterr()
    assert exit_code != 0
    assert captured.err
