"""Engagement configuration loading and filesystem helpers."""

from __future__ import annotations

import re
from pathlib import Path

from offensive_multiagent.config import DEFAULT_CONFIG_PATH, load_yaml
from offensive_multiagent.core.models import EngagementBrief


def slugify(value: str) -> str:
    """Convert an engagement name into a filesystem-safe slug."""
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")
    return slug or "engagement"


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def load_brief(config_path: str | Path = DEFAULT_CONFIG_PATH) -> EngagementBrief:
    """Build an EngagementBrief from the engagement YAML file.

    Missing optional sections fall back to restrictive defaults: unauthorized and
    dry-run only.
    """
    data = load_yaml(config_path)
    engagement = data.get("engagement")
    if not isinstance(engagement, dict):
        raise ValueError("Engagement config must contain an 'engagement' mapping")

    name = str(engagement.get("name") or "Untitled Engagement")
    scope = _as_list(engagement.get("scope"))
    crown_jewels = _as_list(engagement.get("crown_jewels"))

    authorization = engagement.get("authorization") or {}
    if not isinstance(authorization, dict):
        authorization = {}
    authorized = bool(
        authorization.get("confirmed", engagement.get("authorized", False))
    )

    tools = data.get("tools") or {}
    if not isinstance(tools, dict):
        tools = {}
    live_tools = bool(tools.get("live_execution", False))
    allowed_binaries = _as_list(tools.get("allowed_binaries")) or [
        "nmap",
        "subfinder",
        "sqlmap",
        "hydra",
        "netexec",
        "nxc",
    ]

    budget = data.get("budget") or {}
    if not isinstance(budget, dict):
        budget = {}
    rules = data.get("rules") or {}
    if not isinstance(rules, dict):
        rules = {}
    persistence = data.get("persistence") or {}
    if not isinstance(persistence, dict):
        persistence = {}
    agents = data.get("agents") or {}
    if not isinstance(agents, dict):
        agents = {}
    decision_model = data.get("decision_model") or {}
    if not isinstance(decision_model, dict):
        decision_model = {}

    configured_model = agents.get("model") or data.get("model")
    if not configured_model:
        recon = agents.get("recon") if isinstance(agents.get("recon"), dict) else {}
        configured_model = recon.get("model") if isinstance(recon, dict) else None

    return EngagementBrief(
        name=name,
        client=str(engagement.get("client") or ""),
        scope=scope,
        out_of_scope=_as_list(engagement.get("out_of_scope")),
        crown_jewels=crown_jewels,
        max_actions=max(1, int(budget.get("max_actions", 500))),
        time_limit_hours=float(
            budget.get("time_limit_hours", budget.get("time_limit", 8.0))
        ),
        stealth_mode=bool(rules.get("stealth", False)),
        authorized=authorized,
        live_tools=live_tools,
        allowed_binaries=allowed_binaries,
        experience_dir=str(persistence.get("experience_dir", "./experience_data")),
        evidence_dir=str(persistence.get("evidence_dir", "./evidence")),
        report_dir=str(persistence.get("report_dir", "./reports")),
        db_path=str(persistence.get("db_path", "./data/engagements.db")),
        model=str(configured_model or "gemini-3.8-flash"),
        decision_config=decision_model,
    )
