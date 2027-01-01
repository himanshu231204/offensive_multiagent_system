"""Tests for ADK agent builders, runtime wiring, and the ADK executor."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from google.adk.agents import LlmAgent
from google.adk.apps import App

from offensive_multiagent.agents import (
    build_attack_path_agent,
    build_exploit_agent,
    build_recon_agent,
    build_reporting_agent,
)
from offensive_multiagent.core.adk_runtime import (
    app as runtime_app,
)
from offensive_multiagent.core.adk_runtime import (
    build_app,
    build_root_agent,
)
from offensive_multiagent.core.adk_runtime import (
    root_agent as runtime_root_agent,
)
from offensive_multiagent.core.executor import AdkAgentExecutor
from offensive_multiagent.core.models import (
    ActionOutcome,
    DecisionOption,
    EngagementBrief,
    EngagementState,
)
from offensive_multiagent.tools.guardrails import scope_guard


def tool_names(agent: LlmAgent) -> set[str]:
    return {
        getattr(tool, "name", getattr(tool, "__name__", str(tool)))
        for tool in agent.tools
    }


# --------------------------------------------------------------------------- #
# Specialists
# --------------------------------------------------------------------------- #
def test_recon_agent_builder() -> None:
    agent = build_recon_agent()

    assert isinstance(agent, LlmAgent)
    assert agent.name == "recon_agent"
    assert agent.model == "gemini-3.8-flash"
    assert agent.before_tool_callback is scope_guard
    names = tool_names(agent)
    assert {
        "scan_ports",
        "scan_subdomains",
        "grab_headers",
        "check_vulnerabilities",
    } <= names
    assert "test_sql_injection" not in names


def test_exploit_agent_builder() -> None:
    agent = build_exploit_agent()

    assert isinstance(agent, LlmAgent)
    assert agent.name == "exploit_agent"
    assert agent.before_tool_callback is scope_guard
    names = tool_names(agent)
    assert {
        "test_sql_injection",
        "brute_force_login",
        "capture_flag_or_proof",
        "enum_users",
        "test_password_reuse",
    } <= names
    assert "scan_ports" not in names


def test_attack_path_agent_builder() -> None:
    agent = build_attack_path_agent()

    assert isinstance(agent, LlmAgent)
    assert agent.name == "attack_path_agent"
    assert agent.before_tool_callback is scope_guard
    names = tool_names(agent)
    assert {
        "build_attack_graph",
        "find_attack_paths",
        "find_shortest_path_to_crown_jewel",
        "identify_pivot_points",
        "map_lateral_movement",
    } <= names


def test_reporting_agent_builder() -> None:
    agent = build_reporting_agent()

    assert isinstance(agent, LlmAgent)
    assert agent.name == "reporting_agent"
    assert agent.before_tool_callback is scope_guard
    assert list(agent.tools) == []
    assert agent.instruction


def test_builders_accept_model_override() -> None:
    custom = "gemini-custom-test"
    assert build_recon_agent(model=custom).model == custom
    assert build_exploit_agent(model=custom).model == custom
    assert build_attack_path_agent(model=custom).model == custom
    assert build_reporting_agent(model=custom).model == custom


def test_builders_use_offensive_model_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OFFENSIVE_MODEL", "gemini-env-test")
    assert build_recon_agent().model == "gemini-env-test"
    assert build_root_agent().model == "gemini-env-test"


# --------------------------------------------------------------------------- #
# Root agent + app wiring
# --------------------------------------------------------------------------- #
def test_root_agent_tree() -> None:
    root = build_root_agent()

    assert isinstance(root, LlmAgent)
    assert root.name == "offensive_security_orchestrator"
    assert root.model == "gemini-3.8-flash"
    assert root.before_tool_callback is scope_guard
    assert [sub.name for sub in root.sub_agents] == [
        "recon_agent",
        "exploit_agent",
        "attack_path_agent",
        "reporting_agent",
    ]
    for sub in root.sub_agents:
        assert sub.before_tool_callback is scope_guard
        assert sub.model == "gemini-3.8-flash"


def test_root_agent_propagates_model_override() -> None:
    root = build_root_agent(model="gemini-custom-test")

    assert root.model == "gemini-custom-test"
    assert all(sub.model == "gemini-custom-test" for sub in root.sub_agents)


def test_module_level_runtime_and_app() -> None:
    assert runtime_root_agent.name == "offensive_security_orchestrator"
    assert runtime_app.name == "app"
    assert runtime_app.root_agent is runtime_root_agent

    built = build_app()
    assert isinstance(built, App)
    assert built.name == "app"
    assert built.root_agent is not None
    assert built.root_agent.name == "offensive_security_orchestrator"


def test_app_agent_reexports_runtime() -> None:
    from app.agent import app as exported_app
    from app.agent import root_agent as exported_root

    assert exported_app.name == "app"
    assert exported_root.name == "offensive_security_orchestrator"
    assert exported_app.root_agent is exported_root
    assert [sub.name for sub in exported_root.sub_agents] == [
        "recon_agent",
        "exploit_agent",
        "attack_path_agent",
        "reporting_agent",
    ]


# --------------------------------------------------------------------------- #
# AdkAgentExecutor (fake runner; no LLM calls)
# --------------------------------------------------------------------------- #
class FakeEvent:
    def __init__(self, text: str, final: bool = True) -> None:
        self.content = SimpleNamespace(parts=[SimpleNamespace(text=text)])
        self._final = final

    def is_final_response(self) -> bool:
        return self._final


class FakeRunner:
    def __init__(self, responses: list[object]) -> None:
        self.responses = list(responses)
        self.calls: list[dict] = []

    async def run_async(self, **kwargs):
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        if isinstance(response, list):
            for event in response:
                yield event
        else:
            yield FakeEvent(str(response))


def brief() -> EngagementBrief:
    return EngagementBrief(
        name="Executor Test",
        scope=["example.com", "*.example.com"],
        crown_jewels=["dc01.example.com"],
    )


def make_state() -> EngagementState:
    state = EngagementState(brief=brief())
    state.assets["app.example.com"] = {"id": "app.example.com", "services": ["http"]}
    return state


def test_adk_executor_parses_json_result() -> None:
    payload = {
        "status": "full_success",
        "findings": [
            {"type": "vulnerability", "target": "app.example.com", "title": "SQLi"}
        ],
        "new_assets": [{"id": "api.example.com"}],
        "new_vulns": [{"cve_id": "CVE-2021-41773", "service": "apache"}],
        "credentials_found": [{"username": "svc", "password": "x"}],
        "relationships": [{"source": "app.example.com", "target": "dc01.example.com"}],
        "confidence": 0.8,
        "suggestions": ["test xss next"],
        "crown_jewel_proximity": 0.5,
        "metadata": {"tool_output": "ok"},
    }
    runner = FakeRunner([f"Here is my report:\n```json\n{json.dumps(payload)}\n```"])
    executor = AdkAgentExecutor(root_agent=build_root_agent(), runner=runner)
    decision = DecisionOption(
        action="test_sql_injection",
        agent_name="exploit",
        context={
            "target": "app.example.com",
            "url": "https://app.example.com/item?id=1",
        },
        description="Test SQL injection on app.example.com",
    )

    result = asyncio.run(executor.execute(decision, make_state()))

    assert result.status is ActionOutcome.FULL_SUCCESS
    assert result.agent_name == "exploit"
    assert result.confidence == pytest.approx(0.8)
    assert result.findings[0]["title"] == "SQLi"
    assert result.new_assets[0]["id"] == "api.example.com"
    assert result.new_vulns[0]["cve_id"] == "CVE-2021-41773"
    assert result.credentials_found[0]["username"] == "svc"
    assert result.relationships[0]["target"] == "dc01.example.com"
    assert result.suggestions == ["test xss next"]
    assert result.crown_jewel_proximity == pytest.approx(0.5)
    assert result.metadata["tool_output"] == "ok"
    assert runner.calls, "runner should be invoked"
    prompt = str(runner.calls[0]["new_message"].parts[0].text)
    assert "test_sql_injection" in prompt
    assert "app.example.com" in prompt


def test_adk_executor_handles_malformed_output() -> None:
    runner = FakeRunner(["I could not run the tool."])
    executor = AdkAgentExecutor(root_agent=build_root_agent(), runner=runner)
    decision = DecisionOption(
        action="scan_ports", agent_name="recon", context={"target": "app.example.com"}
    )

    result = asyncio.run(executor.execute(decision, make_state()))

    assert result.status in (ActionOutcome.NO_PROGRESS, ActionOutcome.PARTIAL_SUCCESS)
    assert result.raw_output == "I could not run the tool."


def test_adk_executor_handles_runner_exception() -> None:
    runner = FakeRunner([RuntimeError("model unavailable")])
    executor = AdkAgentExecutor(root_agent=build_root_agent(), runner=runner)
    decision = DecisionOption(
        action="scan_ports", agent_name="recon", context={"target": "app.example.com"}
    )

    result = asyncio.run(executor.execute(decision, make_state()))

    assert result.status is ActionOutcome.FAILURE
    assert "model unavailable" in result.raw_output or "model unavailable" in str(
        result.metadata
    )


def test_adk_executor_uses_specialist_subagent_runner() -> None:
    root = build_root_agent()
    executor = AdkAgentExecutor(root_agent=root, runner=None)

    names = [agent.name for agent in root.sub_agents]
    assert "recon_agent" in names
    assert executor.resolve_agent("recon").name == "recon_agent"
    assert executor.resolve_agent("exploit").name == "exploit_agent"
    assert executor.resolve_agent("attack_path").name == "attack_path_agent"
    assert executor.resolve_agent("reporting").name == "reporting_agent"
    assert executor.resolve_agent("unknown").name == "offensive_security_orchestrator"
