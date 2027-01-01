"""Command-line entry point for the autonomous multi-agent offensive security system.

Usage examples::

    # Deterministic offline simulation (no network, no live tools)
    uv run python main.py --config offensive_multiagent/config/engagement_config.yaml --mode offline

    # ADK agent tree (requires Gemini API key / Google Cloud credentials)
    uv run python main.py --config offensive_multiagent/config/engagement_config.yaml --mode adk

Safety defaults live in the engagement YAML: the bundled configuration is a
lab/demo engagement with ``authorization.confirmed: false`` and
``tools.live_execution: false``. Live tool execution requires both flags to be
explicitly enabled by the engagement owner, plus a target inside the configured
scope.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from offensive_multiagent.config import DEFAULT_CONFIG_PATH
from offensive_multiagent.core.engagement_manager import load_brief
from offensive_multiagent.core.executor import AdkAgentExecutor, OfflineExecutor
from offensive_multiagent.core.orchestrator import OffensiveOrchestrator

DEFAULT_MODE = "offline"
MODES = ("offline", "adk")


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the CLI."""
    parser = argparse.ArgumentParser(
        prog="offensive-multiagent",
        description=(
            "Run an authorized autonomous multi-agent offensive security "
            "engagement using an adaptive multi-criteria decision engine."
        ),
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the engagement YAML configuration file.",
    )
    parser.add_argument(
        "--mode",
        choices=MODES,
        default=DEFAULT_MODE,
        help=(
            "Execution backend: 'offline' (deterministic simulation, default) "
            "or 'adk' (Google ADK specialist agents)."
        ),
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Optional model override for the ADK backend.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the run summary as JSON instead of a human-readable report.",
    )
    return parser


def build_executor(mode: str, *, model: str | None = None) -> Any:
    """Return the execution backend selected by ``mode``."""
    if mode == "offline":
        return OfflineExecutor()
    if mode == "adk":
        if model is None:
            return AdkAgentExecutor()
        return _adk_with_model(model)
    raise ValueError(f"Unsupported execution mode: {mode!r}")


def _adk_with_model(model: str) -> AdkAgentExecutor:
    from offensive_multiagent.core.adk_runtime import build_root_agent

    return AdkAgentExecutor(root_agent=build_root_agent(model=model))


def _json_payload(summary: dict[str, Any]) -> dict[str, Any]:
    payload = dict(summary)
    payload.pop("report_markdown", None)
    payload.pop("started_at", None)
    payload.pop("completed_at", None)
    payload.pop("saved_at", None)
    return payload


def _human_output(summary: dict[str, Any]) -> str:
    stats = summary.get("summary") or {}
    crown = stats.get("crown_jewel_compromises") or []
    lines = [
        f"Engagement: {summary.get('name')} ({summary.get('engagement_id')})",
        f"Status:     {summary.get('status')} (phase: {summary.get('phase')})",
        f"Actions:    {summary.get('action_count')} / budget",
        f"Reward:     {summary.get('total_reward'):.3f}",
        f"Assets:     {stats.get('assets', 0)} discovered, {stats.get('compromises', 0)} compromised",
        f"Vulnerabilities: {stats.get('vulnerabilities', 0)}",
        f"Credentials:     {stats.get('credentials', 0)}",
        f"Attack paths:    {stats.get('attack_paths', 0)}",
        f"Crown jewels compromised: {', '.join(crown) if crown else 'none'}",
        f"Experiences stored: {summary.get('experience_count')}",
        f"Report:     {summary.get('report_path')}",
    ]
    weights = summary.get("weights") or {}
    if weights:
        weight_text = ", ".join(
            f"{key}={value:.3f}" for key, value in sorted(weights.items())
        )
        lines.append(f"Policy weights: {weight_text}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Run one engagement and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    config_path = Path(args.config)
    if not config_path.exists():
        print(f"error: config file not found: {config_path}", file=sys.stderr)
        return 2

    try:
        brief = load_brief(config_path)
        model = args.model
        if args.mode == "adk" and model is None:
            # Respect the engagement's configured agent model for ADK runs.
            model = brief.model
        executor = build_executor(args.mode, model=model)
        orchestrator = OffensiveOrchestrator(brief, executor=executor)
        summary = orchestrator.run_engagement()
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(_json_payload(summary), indent=2, default=str))
    else:
        print(_human_output(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
