"""Reporting specialist ADK agent and offline Markdown report renderer."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from google.adk.agents import LlmAgent

from offensive_multiagent.agents.base import resolve_model
from offensive_multiagent.tools.guardrails import scope_guard

REPORTING_INSTRUCTION = """You are the reporting specialist for an AUTHORIZED security engagement.

Your job:
1. Produce a clear, accurate Markdown report from the shared engagement state: scope,
   assets, vulnerabilities, compromises, credentials (ALWAYS redacted), attack paths,
   evidence, and the decision/learning summary.
2. State facts only from the engagement state. Do not invent findings, CVEs, or evidence.
3. Note explicitly whether live tool execution was enabled or the run was offline/dry-run.
4. The reporting agent has no security tools; never attempt to scan or exploit anything.
5. Return a concise JSON object:
   {"status": "full_success|partial_success|no_progress|failure", "metadata": {"report_markdown": "..."}}
   or the Markdown report text with a short JSON summary.
"""


def build_reporting_agent(model: Any = None) -> LlmAgent:
    """Build the reporting specialist ``LlmAgent`` (no security tools)."""
    return LlmAgent(
        name="reporting_agent",
        model=resolve_model(model),
        description="Reporting specialist: turns shared engagement state into an accurate Markdown report.",
        instruction=REPORTING_INSTRUCTION,
        tools=[],
        before_tool_callback=scope_guard,
    )


# --------------------------------------------------------------------------- #
# Deterministic offline report renderer
# --------------------------------------------------------------------------- #
def _cell(value: Any) -> str:
    """Render a value for a Markdown table cell."""
    text = str(value if value is not None else "").replace("\n", " ").strip()
    return text.replace("|", "\\|") or "-"


def _list_lines(values: Any, empty: str = "- None") -> str:
    if not values:
        return empty
    if isinstance(values, str):
        return f"- {values}"
    return "\n".join(f"- {value}" for value in values)


def _redacted_credential(credential: Mapping[str, Any]) -> str:
    username = credential.get("username") or credential.get("account") or "unknown"
    source = credential.get("source") or credential.get("target") or "unknown"
    service = credential.get("service")
    suffix = f" ({service})" if service else ""
    return f"`{username}` on `{source}`{suffix} — password: `<redacted>`"


def render_report_markdown(state: Any, extra: Mapping[str, Any] | None = None) -> str:
    """Render a complete Markdown report from an ``EngagementState``.

    The renderer is deterministic and tolerant of missing/empty fields so it can
    always be called at the end of an engagement (including budget exhaustion).
    """
    extra = dict(extra or {})
    brief = state.brief
    now = datetime.now(UTC).isoformat()
    assets = state.assets or {}
    compromises = state.compromises or []
    findings = state.findings or []
    credentials = state.credentials or []
    attack_paths = state.attack_paths or []
    learning = state.learning or {}

    compromised_ids = [
        str(c.get("asset_id")) for c in compromises if c.get("asset_id") is not None
    ]
    crown_jewels = list(brief.crown_jewels or [])
    crown_compromises = sorted({cid for cid in compromised_ids if cid in crown_jewels})
    vulnerabilities = [
        f for f in findings if str(f.get("type", "")).lower() == "vulnerability"
    ]
    weights = {
        str(k): float(v)
        for k, v in (learning.get("policy_weights") or {}).items()
        if isinstance(v, (int, float))
    }
    epsilon = learning.get("epsilon")
    experience_count = learning.get("experience_count", 0)
    evidence = learning.get("evidence", [])
    pivots = learning.get("pivots", [])
    lateral = learning.get("lateral_movement") or {}

    lines: list[str] = []
    lines.append(f"# Offensive Security Engagement Report: {brief.name}")
    lines.append("")
    lines.append(f"**Client:** {brief.client or 'N/A'}  ")
    if extra.get("engagement_id"):
        lines.append(f"**Engagement ID:** `{extra['engagement_id']}`  ")
    lines.append(f"**Generated (UTC):** {now}  ")
    phase = getattr(state.phase, "value", str(state.phase))
    lines.append(f"**Final phase:** `{phase}`  ")
    lines.append(
        f"**Authorization confirmed:** {'yes' if brief.authorized else 'no (dry-run/simulation only)'}  "
    )
    lines.append(
        f"**Live tool execution:** {'enabled' if brief.live_tools else 'disabled (dry-run)'}"
    )
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"- Assets in scope/inventory: {len(assets)}")
    lines.append(
        f"- Compromises: {len(compromises)} "
        f"(crown jewels compromised: {', '.join(crown_compromises) or 'none'})"
    )
    lines.append(f"- Vulnerabilities identified: {len(vulnerabilities)}")
    lines.append(f"- Credentials discovered: {len(credentials)}")
    lines.append(f"- Attack paths mapped: {len(attack_paths)}")
    lines.append(f"- Actions executed: {state.action_count}")
    lines.append(f"- Cumulative reward: {state.total_reward:.3f}")
    if extra.get("status"):
        lines.append(f"- Run status: {extra['status']}")
    lines.append("")

    lines.append("## Scope")
    lines.append("")
    lines.append("### In Scope")
    lines.append(_list_lines(brief.scope or []))
    lines.append("")
    lines.append("### Out of Scope")
    lines.append(_list_lines(brief.out_of_scope or []))
    lines.append("")
    lines.append("### Crown Jewels")
    lines.append(_list_lines(crown_jewels))
    lines.append("")

    lines.append("## Assets")
    lines.append("")
    if assets:
        lines.append(
            "| Asset | Services | Ports | Technologies | Crown Jewel | Compromised |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for asset_id in sorted(assets):
            asset = assets.get(asset_id) or {}
            services = asset.get("services") or asset.get("service") or []
            ports = asset.get("ports") or asset.get("port") or []
            technologies = asset.get("technologies") or []
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(asset_id),
                        _cell(
                            ", ".join(str(s) for s in services)
                            if isinstance(services, (list, tuple, set))
                            else services
                        ),
                        _cell(
                            ", ".join(str(p) for p in ports)
                            if isinstance(ports, (list, tuple, set))
                            else ports
                        ),
                        _cell(
                            ", ".join(str(t) for t in technologies)
                            if isinstance(technologies, (list, tuple, set))
                            else technologies
                        ),
                        _cell(
                            "yes"
                            if asset.get("crown_jewel") or asset_id in crown_jewels
                            else "no"
                        ),
                        _cell(
                            "yes"
                            if asset.get("compromised") or asset_id in compromised_ids
                            else "no"
                        ),
                    ]
                )
                + " |"
            )
    else:
        lines.append("- No assets were discovered in the engagement scope.")
    lines.append("")

    lines.append("## Compromises")
    lines.append("")
    if compromises:
        for compromise in compromises:
            asset_id = compromise.get("asset_id", "unknown")
            method = compromise.get("method", "unspecified")
            evidence_text = compromise.get("evidence", "")
            lines.append(
                f"- **{asset_id}** via `{method}`"
                + (f" — {evidence_text}" if evidence_text else "")
            )
    else:
        lines.append("- No compromises were achieved.")
    lines.append("")

    lines.append("## Vulnerabilities")
    lines.append("")
    if vulnerabilities:
        for finding in vulnerabilities:
            severity = str(finding.get("severity", "info")).upper()
            target = finding.get("target", "unknown")
            title = finding.get("title", "Vulnerability")
            lines.append(f"- **[{severity}]** `{target}` — {title}")
    else:
        lines.append("- No vulnerabilities were recorded.")
    lines.append("")

    lines.append("## Credentials")
    lines.append("")
    if credentials:
        for credential in credentials:
            if isinstance(credential, Mapping):
                lines.append(f"- {_redacted_credential(credential)}")
    else:
        lines.append("- No credentials were discovered.")
    lines.append("")

    lines.append("## Attack Paths")
    lines.append("")
    if attack_paths:
        for index, path in enumerate(attack_paths, start=1):
            if not isinstance(path, Mapping):
                continue
            nodes = path.get("path") or []
            chain = " -> ".join(str(node) for node in nodes) or "(empty)"
            score = path.get("score")
            jewel = path.get("crown_jewel") or (nodes[-1] if nodes else "")
            score_text = (
                f" (score {float(score):.3f})"
                if isinstance(score, (int, float))
                else ""
            )
            lines.append(f"{index}. {chain} → crown jewel `{jewel}`{score_text}")
    else:
        lines.append("- No attack paths were mapped.")
    lines.append("")

    if pivots or lateral.get("lateral_paths"):
        lines.append("## Pivots and Lateral Movement")
        lines.append("")
        if pivots:
            lines.append("**Top pivot points:**")
            lines.append("")
            for pivot in pivots[:5]:
                if isinstance(pivot, Mapping):
                    lines.append(
                        f"- `{pivot.get('asset', 'unknown')}` — score {pivot.get('score', 0)}"
                    )
            lines.append("")
        lateral_paths = lateral.get("lateral_paths") or []
        if lateral_paths:
            lines.append("**Potential lateral movement:**")
            lines.append("")
            for move in lateral_paths:
                if isinstance(move, Mapping):
                    lines.append(
                        f"- `{move.get('from')}` -> `{move.get('to')}` via `{move.get('via')}`"
                    )
            lines.append("")

    lines.append("## Evidence")
    lines.append("")
    if evidence:
        for item in evidence:
            if isinstance(item, Mapping):
                lines.append(
                    f"- `{item.get('target', 'unknown')}` — proof captured at `{item.get('path', '')}`"
                )
    else:
        lines.append("- No evidence files were captured.")
    lines.append("")

    lines.append("## Decision & Learning Summary")
    lines.append("")
    if weights:
        lines.append("| Criterion | Weight |")
        lines.append("| --- | --- |")
        for criterion in sorted(weights):
            lines.append(f"| {_cell(criterion)} | {weights[criterion]:.4f} |")
        lines.append("")
    lines.append(f"- Exploration epsilon: {epsilon if epsilon is not None else 'n/a'}")
    lines.append(f"- Experiences recorded: {experience_count}")
    lines.append(f"- Completed action keys: {len(state.completed_actions)}")
    lines.append("")

    lines.append("## Notes and Limitations")
    lines.append("")
    if not brief.authorized or not brief.live_tools:
        lines.append(
            "- This engagement ran without live tool authorization; results are dry-run or "
            "deterministic offline simulation findings and must be validated in an authorized test."
        )
    else:
        lines.append(
            "- Results reflect authorized tool output at the time of execution; validate before "
            "remediation or reporting to the client."
        )
    lines.append(
        "- Credentials are redacted in this report. Raw engagement artifacts remain local to the engagement workspace."
    )
    lines.append("")
    return "\n".join(lines) + "\n"
