"""Tests for YAML configuration loading and core models."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from offensive_multiagent.config import CONFIG_DIR, DEFAULT_CONFIG_PATH, load_yaml
from offensive_multiagent.core.engagement_manager import load_brief, slugify
from offensive_multiagent.core.models import EngagementBrief


def test_default_config_files_exist_and_parse() -> None:
    for name in (
        "engagement_config.yaml",
        "decision_weights.yaml",
        "tool_registry.yaml",
    ):
        data = yaml.safe_load((CONFIG_DIR / name).read_text(encoding="utf-8"))
        assert isinstance(data, dict)


def test_default_engagement_config_is_safe_by_default() -> None:
    data = load_yaml(DEFAULT_CONFIG_PATH)

    assert data["engagement"]["authorization"]["confirmed"] is False
    assert data["tools"]["live_execution"] is False


def test_load_brief_maps_yaml_fields(tmp_path: Path) -> None:
    config = tmp_path / "engagement.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "engagement": {
                    "name": "Test Engagement",
                    "client": "Acme",
                    "scope": ["192.0.2.0/24", "*.example.com"],
                    "out_of_scope": ["192.0.2.200"],
                    "crown_jewels": ["dc01.example.com"],
                    "authorization": {"confirmed": False},
                },
                "budget": {"max_actions": 25, "time_limit_hours": 2.5},
                "rules": {"stealth": True},
                "tools": {"live_execution": False, "allowed_binaries": ["nmap"]},
                "persistence": {
                    "experience_dir": str(tmp_path / "xp"),
                    "evidence_dir": str(tmp_path / "ev"),
                    "report_dir": str(tmp_path / "reports"),
                    "db_path": str(tmp_path / "data" / "eng.db"),
                },
            }
        ),
        encoding="utf-8",
    )

    brief = load_brief(config)

    assert isinstance(brief, EngagementBrief)
    assert brief.name == "Test Engagement"
    assert brief.client == "Acme"
    assert brief.scope == ["192.0.2.0/24", "*.example.com"]
    assert brief.out_of_scope == ["192.0.2.200"]
    assert brief.crown_jewels == ["dc01.example.com"]
    assert brief.max_actions == 25
    assert brief.time_limit_hours == 2.5
    assert brief.stealth_mode is True
    assert brief.authorized is False
    assert brief.live_tools is False
    assert brief.allowed_binaries == ["nmap"]
    assert brief.experience_dir == str(tmp_path / "xp")
    assert brief.db_path == str(tmp_path / "data" / "eng.db")


def test_load_brief_rejects_missing_engagement_section(tmp_path: Path) -> None:
    config = tmp_path / "bad.yaml"
    config.write_text("budget:\n  max_actions: 5\n", encoding="utf-8")

    with pytest.raises(ValueError, match="engagement"):
        load_brief(config)


def test_load_brief_uses_defaults_for_optional_fields(tmp_path: Path) -> None:
    config = tmp_path / "minimal.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "engagement": {
                    "name": "Minimal",
                    "scope": ["example.com"],
                    "crown_jewels": ["dc01.example.com"],
                }
            }
        ),
        encoding="utf-8",
    )

    brief = load_brief(config)

    assert brief.max_actions == 500
    assert brief.authorized is False
    assert brief.live_tools is False
    assert brief.out_of_scope == []
    assert brief.report_dir == "./reports"


def test_slugify_produces_filesystem_safe_names() -> None:
    assert slugify("Acme Corp: Red Team / Q1 2027!") == "acme-corp-red-team-q1-2027"
    assert slugify("") == "engagement"
