"""ADK runtime wiring: root orchestrator agent, specialist sub-agents, and App.

This module is the ADK-facing surface of the package. ``app/agent.py`` re-exports
``root_agent`` and ``app`` so the scaffolded ``agents-cli`` tooling, ADK web
server, and FastAPI app all discover the real multi-agent tree.
"""

from __future__ import annotations

from typing import Any

from google.adk.agents import LlmAgent
from google.adk.apps import App

from offensive_multiagent.agents.attack_path_agent import build_attack_path_agent
from offensive_multiagent.agents.base import DEFAULT_MODEL, resolve_model
from offensive_multiagent.agents.exploit_agent import build_exploit_agent
from offensive_multiagent.agents.recon_agent import build_recon_agent
from offensive_multiagent.agents.reporting_agent import build_reporting_agent
from offensive_multiagent.tools.guardrails import scope_guard

ROOT_AGENT_NAME = "offensive_security_orchestrator"
APP_NAME = "app"

ROOT_INSTRUCTION = """You are the central orchestrator of an AUTONOMOUS multi-agent offensive security system operating ONLY within an explicitly authorized engagement.

Your specialist sub-agents:
- recon_agent: host/subdomain discovery, port/service scanning, web recon, CVE lookup.
- exploit_agent: least-intrusive validation of suspected vulnerabilities, credential testing, evidence capture, AD discovery.
- attack_path_agent: attack graph construction, paths to crown jewels, pivot points, lateral movement.
- reporting_agent: accurate Markdown report from shared state only.

Operating rules:
1. Scope and authorization are non-negotiable. Never target anything outside the engagement scope or explicitly excluded assets. Tool calls are additionally enforced by the scope_guard callback.
2. Live tool execution is gated. When authorization or live execution is disabled, tools run in dry-run/offline mode; never attempt to bypass those gates.
3. No denial-of-service, destructive payloads, or social engineering. Prefer the least intrusive action that proves or disproves a finding.
4. Delegate to the appropriate specialist, collect structured JSON results, and track progress across phases: recon -> analyze -> exploit -> map_paths -> iterate -> report.
5. Capture proof/evidence for compromises and redact credentials in reports.
6. If a tool is blocked or unavailable, report that honestly instead of inventing results.
"""


def build_root_agent(model: Any = None) -> LlmAgent:
    """Build the root orchestrator agent with its four specialist sub-agents."""
    resolved_model = resolve_model(model)
    return LlmAgent(
        name=ROOT_AGENT_NAME,
        model=resolved_model,
        description=(
            "Central orchestrator for an authorized offensive security engagement; "
            "delegates to recon, exploit, attack-path, and reporting specialists."
        ),
        instruction=ROOT_INSTRUCTION,
        tools=[],
        sub_agents=[
            build_recon_agent(model=resolved_model),
            build_exploit_agent(model=resolved_model),
            build_attack_path_agent(model=resolved_model),
            build_reporting_agent(model=resolved_model),
        ],
        before_tool_callback=scope_guard,
    )


def build_app(model: Any = None) -> App:
    """Build the ADK ``App`` serving the orchestrator under app name ``app``."""
    return App(name=APP_NAME, root_agent=build_root_agent(model=model))


root_agent: LlmAgent = build_root_agent()
app: App = App(name=APP_NAME, root_agent=root_agent)

__all__ = [
    "APP_NAME",
    "DEFAULT_MODEL",
    "ROOT_AGENT_NAME",
    "app",
    "build_app",
    "build_root_agent",
    "root_agent",
]
