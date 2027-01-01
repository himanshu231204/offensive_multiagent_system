"""Reconnaissance specialist ADK agent."""

from __future__ import annotations

from typing import Any

from google.adk.agents import LlmAgent

from offensive_multiagent.agents.base import resolve_model
from offensive_multiagent.tools.guardrails import scope_guard
from offensive_multiagent.tools.recon_tools import (
    detect_services,
    os_fingerprint,
    scan_ports,
    scan_subdomains,
)
from offensive_multiagent.tools.vuln_scan_tools import (
    check_ssl_tls,
    check_vulnerabilities,
    fingerprint_cms,
)
from offensive_multiagent.tools.web_recon_tools import (
    crawl_website,
    discover_endpoints,
    extract_tech_stack,
    grab_headers,
)

RECON_TOOLS = [
    scan_ports,
    detect_services,
    os_fingerprint,
    scan_subdomains,
    crawl_website,
    discover_endpoints,
    extract_tech_stack,
    grab_headers,
    check_vulnerabilities,
    fingerprint_cms,
    check_ssl_tls,
]

RECON_INSTRUCTION = """You are the reconnaissance specialist for an AUTHORIZED security engagement.

Your job:
1. Enumerate in-scope hosts, subdomains, open ports, services, web technologies, and TLS posture.
2. Map discovered services/technologies to known CVEs with check_vulnerabilities (offline lookup).
3. Never touch targets outside the engagement scope or explicitly excluded assets. The
   before_tool_callback enforces scope, but you must also plan conservatively.
4. Live tools are dry-run unless the engagement owner explicitly enabled authorization and
   live execution. Do not attempt to bypass safety gates or run arbitrary shell commands.
5. Return a concise JSON object describing your findings, e.g.
   {"status": "full_success|partial_success|no_progress|failure", "new_assets": [...],
    "new_vulns": [...], "findings": [...], "relationships": [...], "suggestions": [...],
    "confidence": 0.0-1.0, "metadata": {...}}.
"""


def build_recon_agent(model: Any = None) -> LlmAgent:
    """Build the recon specialist ``LlmAgent`` with scoped tools and guard."""
    return LlmAgent(
        name="recon_agent",
        model=resolve_model(model),
        description="Reconnaissance specialist: host discovery, port/service scanning, web recon, and vulnerability lookup.",
        instruction=RECON_INSTRUCTION,
        tools=list(RECON_TOOLS),
        before_tool_callback=scope_guard,
    )
