"""Attack-path analysis specialist ADK agent."""

from __future__ import annotations

from typing import Any

from google.adk.agents import LlmAgent

from offensive_multiagent.agents.base import resolve_model
from offensive_multiagent.tools.attack_path_tools import (
    build_attack_graph,
    calculate_asset_importance,
    calculate_attack_likelihood,
    find_attack_paths,
    find_shortest_path_to_crown_jewel,
    identify_pivot_points,
    map_lateral_movement,
)
from offensive_multiagent.tools.guardrails import scope_guard

ATTACK_PATH_TOOLS = [
    build_attack_graph,
    find_attack_paths,
    find_shortest_path_to_crown_jewel,
    identify_pivot_points,
    map_lateral_movement,
    calculate_attack_likelihood,
    calculate_asset_importance,
]

ATTACK_PATH_INSTRUCTION = """You are the attack-path analyst for an AUTHORIZED security engagement.

Your job:
1. Build a directed graph from discovered assets and their relationships.
2. Identify viable paths from compromised/entry assets to crown jewels, rank pivot points,
   and map possible lateral movement using discovered credentials.
3. These graph tools are offline/read-only and safe; never speculate about assets that are not
   in the shared state, and never propose actions against out-of-scope systems.
4. Return a concise JSON object:
   {"status": "full_success|partial_success|no_progress|failure", "findings": [...],
    "relationships": [...], "suggestions": [...], "confidence": 0.0-1.0,
    "metadata": {"attack_graph": {...}, "attack_paths": [...], "pivots": [...], ...}}.
"""


def build_attack_path_agent(model: Any = None) -> LlmAgent:
    """Build the attack-path analyst ``LlmAgent`` with graph tools and guard."""
    return LlmAgent(
        name="attack_path_agent",
        model=resolve_model(model),
        description="Attack-path analyst: attack graph, paths to crown jewels, pivot points, and lateral movement.",
        instruction=ATTACK_PATH_INSTRUCTION,
        tools=list(ATTACK_PATH_TOOLS),
        before_tool_callback=scope_guard,
    )
