"""Tool metadata registry loaded from ``config/tool_registry.yaml``."""

from __future__ import annotations

from typing import Any

from offensive_multiagent.config import DEFAULT_TOOL_REGISTRY_PATH, load_yaml


def _load_registry() -> dict[str, dict[str, Any]]:
    try:
        data = load_yaml(DEFAULT_TOOL_REGISTRY_PATH)
    except (OSError, ValueError):
        return {}
    tools = data.get("tools")
    if not isinstance(tools, dict):
        return {}
    return {
        str(name): dict(meta) for name, meta in tools.items() if isinstance(meta, dict)
    }


def list_tools() -> dict[str, dict[str, Any]]:
    """Return copies of all registered tool metadata keyed by tool name."""
    return {name: dict(meta) for name, meta in _load_registry().items()}


def get_tool_metadata(tool_name: Any) -> dict[str, Any] | None:
    """Return metadata for one tool, or ``None`` when unknown."""
    key = str(tool_name or "").strip()
    if not key:
        return None
    meta = _load_registry().get(key)
    return dict(meta) if meta is not None else None


def tools_for_agent(agent_name: str) -> list[str]:
    """Return tool names assigned to the given agent in the registry."""
    agent = str(agent_name or "").strip().lower()
    return [
        name
        for name, meta in _load_registry().items()
        if str(meta.get("agent", "")).strip().lower() == agent
    ]
