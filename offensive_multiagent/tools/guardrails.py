"""ADK ``before_tool_callback`` scope guard.

Returning ``None`` allows the tool call. Returning a dict blocks the tool call;
ADK surfaces the dict (with an ``error`` key) to the model as the tool result,
so the tool never executes.

The guard trusts only the ContextVar-bound engagement policy (set by the
orchestrator/runtime), never caller-supplied arguments, so a model cannot widen
its own scope.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from offensive_multiagent.knowledge_base.tool_registry import get_tool_metadata
from offensive_multiagent.tools.safety import get_active_policy

TARGET_ARG_KEYS = ("target", "url", "domain", "host", "entry_point")


def _tool_name(tool: Any) -> str:
    if isinstance(tool, str):
        return tool
    name = getattr(tool, "name", None)
    return str(name or "")


def _extract_target(args: Any) -> str | None:
    if not isinstance(args, Mapping):
        return None
    for key in TARGET_ARG_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def scope_guard(
    tool: Any, args: Any, tool_context: Any = None
) -> dict[str, Any] | None:
    """Block tool calls that target out-of-scope assets or lack authorization.

    - Tools without a target argument (graph/vuln-lookup tools) are allowed.
    - A malformed or out-of-scope target is always blocked.
    - Tools known to perform live/active actions require the active policy to be
      both ``authorized`` and ``live_tools`` whenever a target is present.
    """
    del tool_context  # ContextVar policy is the single source of truth.
    name = _tool_name(tool)
    target = _extract_target(args)
    if not target:
        return None

    policy = get_active_policy()
    in_scope, reason = policy.validate(target)
    if not in_scope:
        return {
            "status": "blocked",
            "error": f"Blocked by scope_guard for tool '{name}': {reason}",
            "tool": name,
            "target": target,
        }

    metadata = get_tool_metadata(name)
    if metadata is not None:
        live_capable = bool(metadata.get("live_capable", False))
    else:
        # Unknown tools with a target are treated conservatively as live-capable.
        live_capable = True
    if live_capable and not (policy.authorized and policy.live_tools):
        return {
            "status": "blocked",
            "error": (
                f"Blocked by scope_guard for tool '{name}': engagement is not "
                "authorized for live execution"
            ),
            "tool": name,
            "target": target,
        }
    return None
