"""Action execution backends for the engagement orchestrator.

Two backends share the same ``execute(decision, state) -> AgentResult`` contract:

- :class:`OfflineExecutor` is a deterministic, network-free simulation used by
  the default CLI mode and the test suite. It never opens sockets or spawns
  processes; the only filesystem side effect is writing proof evidence through
  the guarded ``capture_flag_or_proof`` tool.
- :class:`AdkAgentExecutor` delegates each action to the Google ADK agent tree
  (specialist sub-agents with scope-guarded tools) and parses the structured JSON
  result the model returns.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from typing import Any

from offensive_multiagent.core.models import (
    ActionOutcome,
    AgentResult,
    DecisionOption,
    EngagementState,
)
from offensive_multiagent.knowledge_base.vuln_db import lookup_cves
from offensive_multiagent.tools import attack_path_tools as graph_tools
from offensive_multiagent.tools.exploit_tools import (
    capture_flag_or_proof as capture_proof_tool,
)
from offensive_multiagent.tools.safety import ScopePolicy, activate_policy

# --------------------------------------------------------------------------- #
# Deterministic offline simulation profiles
# --------------------------------------------------------------------------- #
# Each profile is a pure-data description of a lab host. Profiles are matched by
# the first DNS label; anything unrecognized gets a generic web host profile.
_PROFILE_TEMPLATES: dict[str, dict[str, Any]] = {
    "dc": {
        "ports": [389, 445],
        "services": ["ldap", "smb"],
        "technologies": ["windows_ad", "windows_server"],
        "os_guess": "windows_server",
        "vuln_hints": [{"service": "smb", "version": "*"}],
        "criticality": 1.0,
        "credential": ("administrator", "simulated-lab-password"),
    },
    "fileserver": {
        "ports": [445],
        "services": ["smb"],
        "technologies": ["samba"],
        "os_guess": "linux",
        "vuln_hints": [{"service": "smb", "version": "*"}],
        "criticality": 0.9,
        "credential": ("filesvc", "simulated-lab-password"),
    },
    "crm-db": {
        "ports": [3306],
        "services": ["mysql"],
        "technologies": ["mysql"],
        "os_guess": "linux",
        "vuln_hints": [{"service": "mysql", "version": ""}],
        "criticality": 1.0,
        "credential": ("crm_ro", "simulated-lab-password"),
    },
    "app": {
        "ports": [80, 443],
        "services": ["http", "https"],
        "technologies": ["nginx", "php", "jquery", "bootstrap"],
        "os_guess": "ubuntu_linux",
        "vuln_hints": [{"service": "apache", "version": "2.4.49"}],
        "criticality": 0.7,
        "credential": ("svc_web", "simulated-lab-password"),
    },
    "api": {
        "ports": [443],
        "services": ["https"],
        "technologies": ["nginx", "spring", "java"],
        "os_guess": "ubuntu_linux",
        "vuln_hints": [{"service": "spring", "version": "5.3.17"}],
        "criticality": 0.7,
        "credential": ("svc_api", "simulated-lab-password"),
    },
    "mail": {
        "ports": [25, 22],
        "services": ["smtp", "ssh"],
        "technologies": ["postfix", "openssh"],
        "os_guess": "linux",
        "vuln_hints": [{"service": "openssh", "version": "7.4"}],
        "criticality": 0.5,
        "credential": ("mailadmin", "simulated-lab-password"),
    },
    "vpn": {
        "ports": [443],
        "services": ["https"],
        "technologies": ["nginx", "spring", "java"],
        "os_guess": "linux",
        "vuln_hints": [{"service": "spring", "version": "5.3.17"}],
        "criticality": 0.6,
        "credential": ("vpnuser", "simulated-lab-password"),
    },
    "wiki": {
        "ports": [80],
        "services": ["http"],
        "technologies": ["wordpress", "php", "apache"],
        "os_guess": "ubuntu_linux",
        "vuln_hints": [{"service": "apache", "version": "2.4.49"}],
        "criticality": 0.5,
        "credential": ("wikiadmin", "simulated-lab-password"),
    },
    "generic": {
        "ports": [80],
        "services": ["http"],
        "technologies": ["nginx"],
        "os_guess": "linux",
        "vuln_hints": [{"service": "nginx", "version": ""}],
        "criticality": 0.5,
        "credential": ("admin", "simulated-lab-password"),
    },
}

_SUBDOMAIN_PREFIXES = ["app", "api", "mail", "vpn", "wiki"]
_HYDRA_SERVICES = (
    "ssh",
    "ftp",
    "rdp",
    "smb",
    "telnet",
    "mysql",
    "mssql",
    "postgres",
    "http-post-form",
    "https-post-form",
)
_LIKELIHOODS = (0.8, 0.7, 0.75, 0.65, 0.72, 0.78)


def _clamp(
    value: Any, low: float = 0.0, high: float = 1.0, default: float = 0.0
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return max(low, min(high, number))


def _profile_for(target: str, brief: Any) -> dict[str, Any]:
    """Return the deterministic lab profile for an asset hostname."""
    host = str(target or "").strip().lower()
    label = host.split(".")[0] if host else ""
    template: dict[str, Any] | None = None
    for key in sorted(_PROFILE_TEMPLATES, key=len, reverse=True):
        if key == "generic":
            continue
        if label == key or label.startswith(key + "-") or label.startswith(key):
            template = _PROFILE_TEMPLATES[key]
            break
    if template is None:
        template = _PROFILE_TEMPLATES["generic"]
    crown_jewels = {str(j).lower() for j in (getattr(brief, "crown_jewels", []) or [])}
    profile = json.loads(json.dumps(template))
    profile["crown_jewel"] = host in crown_jewels
    if profile["crown_jewel"]:
        profile["criticality"] = 1.0
    return profile


def _hydra_service_for(asset: Mapping[str, Any]) -> str:
    services = [str(s).lower() for s in (asset.get("services") or [])]
    for candidate in services:
        if candidate in _HYDRA_SERVICES:
            return candidate
    for candidate in ("smb", "ssh", "mysql"):
        if candidate in services:
            return candidate
    return services[0] if services else "ssh"


def _policy_for_state(state: EngagementState) -> ScopePolicy:
    brief = state.brief
    return ScopePolicy(
        scope=list(brief.scope or []),
        out_of_scope=list(brief.out_of_scope or []),
        authorized=bool(brief.authorized),
        live_tools=bool(brief.live_tools),
        allowed_binaries=list(brief.allowed_binaries or []),
    )


def _evidence_key(target: str, proof: str) -> str:
    return f"{target}|{proof}"


class OfflineExecutor:
    """Deterministic simulation backend (no network, no subprocesses)."""

    def execute(self, decision: DecisionOption, state: EngagementState) -> AgentResult:
        context = dict(decision.context or {})
        action = str(decision.action or "").strip()
        target = str(context.get("target") or context.get("url") or "").strip()
        base = {
            "agent_name": decision.agent_name,
            "task_description": decision.description,
        }
        policy = _policy_for_state(state)
        if target:
            in_scope, reason = policy.validate(target)
            if not in_scope:
                return AgentResult(
                    status=ActionOutcome.FAILURE,
                    confidence=0.0,
                    raw_output=f"Blocked out-of-scope target '{target}': {reason}",
                    metadata={"blocked": True, "reason": reason, "target": target},
                    **base,
                )

        with activate_policy(policy):
            if action == "scan_subdomains":
                return self._scan_subdomains(decision, state, target, base)
            if action == "scan_ports":
                return self._scan_ports(decision, state, target, base)
            if action in {
                "extract_tech_stack",
                "grab_headers",
                "crawl_website",
                "discover_endpoints",
                "fingerprint_cms",
                "check_ssl_tls",
            }:
                return self._web_recon(action, state, target, base)
            if action == "check_vulnerabilities":
                return self._check_vulnerabilities(decision, state, target, base)
            if action in {
                "run_exploit",
                "brute_force_login",
                "test_sql_injection",
                "test_xss",
                "test_password_reuse",
            }:
                return self._exploit(action, state, target, base)
            if action == "capture_flag_or_proof":
                return self._capture_proof(decision, state, target, base)
            if action == "build_attack_graph":
                result = graph_tools.build_attack_graph(
                    state.assets, state.relationships
                )
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.95,
                    raw_output=json.dumps(result, default=str),
                    metadata={"attack_graph": result, "tool_output": result},
                    **base,
                )
            if action == "find_attack_paths":
                entries = context.get("entry_points")
                if not entries:
                    entries = [
                        str(c.get("asset_id"))
                        for c in state.compromises
                        if str(c.get("asset_id")) in state.assets
                    ]
                if not entries:
                    entries = sorted(state.assets)
                result = graph_tools.find_attack_paths(
                    state.assets,
                    state.relationships,
                    entry_points=entries,
                    crown_jewels=state.brief.crown_jewels,
                )
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.9,
                    raw_output=json.dumps(result, default=str),
                    metadata={
                        "attack_paths": result.get("paths", []),
                        "attack_paths_result": result,
                        "tool_output": result,
                    },
                    **base,
                )
            if action == "find_shortest_path_to_crown_jewel":
                entry = str(context.get("entry_point") or target)
                result = graph_tools.find_shortest_path_to_crown_jewel(
                    state.assets,
                    state.relationships,
                    entry_point=entry,
                    crown_jewels=state.brief.crown_jewels,
                )
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.9,
                    raw_output=json.dumps(result, default=str),
                    metadata={
                        "shortest_path": result,
                        "shortest_path_entry": entry,
                        "tool_output": result,
                    },
                    **base,
                )
            if action == "identify_pivot_points":
                result = graph_tools.identify_pivot_points(
                    state.assets, state.relationships
                )
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.9,
                    raw_output=json.dumps(result, default=str),
                    metadata={
                        "pivots": result.get("pivots", []),
                        "tool_output": result,
                    },
                    **base,
                )
            if action == "map_lateral_movement":
                compromised = [
                    str(c.get("asset_id"))
                    for c in state.compromises
                    if c.get("asset_id")
                ]
                result = graph_tools.map_lateral_movement(
                    compromised, state.credentials
                )
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.85,
                    raw_output=json.dumps(result, default=str),
                    metadata={"lateral_movement": result, "tool_output": result},
                    **base,
                )
            if action == "calculate_asset_importance":
                result = graph_tools.calculate_asset_importance(
                    state.assets, state.relationships
                )
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.9,
                    raw_output=json.dumps(result, default=str),
                    metadata={
                        "asset_importance": result.get("ranked", []),
                        "tool_output": result,
                    },
                    **base,
                )
            if action == "calculate_attack_likelihood":
                path = context.get("path")
                if not path and state.attack_paths:
                    path = state.attack_paths[0].get("path")
                result = graph_tools.calculate_attack_likelihood(path, state.assets)
                return AgentResult(
                    status=ActionOutcome.FULL_SUCCESS,
                    confidence=0.85,
                    raw_output=json.dumps(result, default=str),
                    metadata={"attack_likelihood": result, "tool_output": result},
                    **base,
                )

        return AgentResult(
            status=ActionOutcome.NO_PROGRESS,
            confidence=0.0,
            raw_output=f"OfflineExecutor: unsupported action '{action}'",
            metadata={"unsupported_action": action},
            **base,
        )

    # -- recon ------------------------------------------------------------- #
    def _scan_subdomains(
        self,
        decision: DecisionOption,
        state: EngagementState,
        target: str,
        base: dict[str, Any],
    ) -> AgentResult:
        domain = str((decision.context or {}).get("domain") or target).strip().lower()
        policy = _policy_for_state(state)
        candidates: list[str] = []
        for prefix in _SUBDOMAIN_PREFIXES:
            candidates.append(f"{prefix}.{domain}")
        for jewel in state.brief.crown_jewels or []:
            jewel_host = str(jewel).strip().lower()
            if jewel_host.endswith("." + domain) and jewel_host not in candidates:
                candidates.append(jewel_host)
        assets: list[dict[str, Any]] = []
        for host in candidates:
            if not policy.target_in_scope(host):
                continue
            assets.append(
                {
                    "id": host,
                    "source": domain,
                    "discovered_via": "scan_subdomains",
                    "crown_jewel": host
                    in {str(j).lower() for j in state.brief.crown_jewels or []},
                }
            )
        status = ActionOutcome.FULL_SUCCESS if assets else ActionOutcome.NO_PROGRESS
        data = {
            "status": "success" if assets else "no_progress",
            "tool": "scan_subdomains",
            "domain": domain,
            "subdomains": [asset["id"] for asset in assets],
            "count": len(assets),
            "simulated": True,
        }
        return AgentResult(
            status=status,
            confidence=0.9 if assets else 0.3,
            raw_output=json.dumps(data),
            new_assets=assets,
            suggestions=[],
            crown_jewel_proximity=0.5 if assets else 0.0,
            metadata={"tool_output": data, "domain": domain},
            **base,
        )

    def _scan_ports(
        self,
        decision: DecisionOption,
        state: EngagementState,
        target: str,
        base: dict[str, Any],
    ) -> AgentResult:
        if not target:
            return AgentResult(
                status=ActionOutcome.FAILURE,
                confidence=0.0,
                raw_output="scan_ports requires a target",
                **base,
            )
        profile = _profile_for(target, state.brief)
        updates: dict[str, Any] = {
            "ports": list(profile["ports"]),
            "services": list(profile["services"]),
            "os_guess": profile["os_guess"],
            "vuln_hints": list(profile["vuln_hints"]),
            "service_versions": {
                hint["service"]: hint["version"] for hint in profile["vuln_hints"]
            },
            "scanned": True,
            "criticality": profile["criticality"],
            "compromise_likelihood": 0.7 if profile["crown_jewel"] else 0.55,
        }
        data = {
            "status": "success",
            "tool": "scan_ports",
            "target": target,
            "ports": list(profile["ports"]),
            "services": list(profile["services"]),
            "simulated": True,
        }
        return AgentResult(
            status=ActionOutcome.FULL_SUCCESS,
            confidence=0.9,
            raw_output=json.dumps(data),
            crown_jewel_proximity=state.crown_jewel_proximity(target),
            metadata={"asset_updates": updates, "tool_output": data},
            **base,
        )

    def _web_recon(
        self,
        action: str,
        state: EngagementState,
        target: str,
        base: dict[str, Any],
    ) -> AgentResult:
        if not target:
            return AgentResult(
                status=ActionOutcome.FAILURE,
                confidence=0.0,
                raw_output=f"{action} requires a target",
                **base,
            )
        profile = _profile_for(target, state.brief)
        updates: dict[str, Any] = {
            "technologies": list(profile["technologies"]),
            "headers": {
                "Server": profile["technologies"][0]
                if profile["technologies"]
                else "unknown"
            },
        }
        if action == "extract_tech_stack":
            updates["tech_analyzed"] = True
        data = {
            "status": "success",
            "tool": action,
            "target": target,
            "technologies": list(profile["technologies"]),
            "simulated": True,
        }
        return AgentResult(
            status=ActionOutcome.FULL_SUCCESS,
            confidence=0.75,
            raw_output=json.dumps(data),
            metadata={"asset_updates": updates, "tool_output": data},
            **base,
        )

    def _check_vulnerabilities(
        self,
        decision: DecisionOption,
        state: EngagementState,
        target: str,
        base: dict[str, Any],
    ) -> AgentResult:
        context = decision.context or {}
        service = str(context.get("service") or "").strip()
        version = str(context.get("version") or "").strip()
        if not service:
            asset = state.assets.get(target) or {}
            hints = asset.get("vuln_hints") or []
            if isinstance(hints, list) and hints and isinstance(hints[0], Mapping):
                service = str(hints[0].get("service") or "").strip()
                version = str(hints[0].get("version") or version).strip()
        if not service:
            asset = state.assets.get(target) or {}
            services = asset.get("services") or []
            technologies = asset.get("technologies") or []
            service = str(
                (services[0] if services else "")
                or (technologies[0] if technologies else "")
            )
        if not service:
            return AgentResult(
                status=ActionOutcome.FAILURE,
                confidence=0.0,
                raw_output="check_vulnerabilities requires a service or a profiled target",
                metadata={"asset_updates": {}},
                **base,
            )
        cves = lookup_cves(service, version or None)
        vulns: list[dict[str, Any]] = []
        for cve in cves:
            cve_id = str(cve.get("cve_id") or "")
            vulns.append(
                {
                    "cve_id": cve_id,
                    "service": cve.get("service") or service,
                    "version": version,
                    "target": target,
                    "title": f"{cve_id} {cve.get('service') or service} vulnerability",
                    "severity": cve.get("severity", "info"),
                    "cvss": cve.get("cvss"),
                    "description": cve.get("description", ""),
                    "exploit_available": bool(cve.get("exploit_available", False)),
                }
            )
        data = {
            "status": "success",
            "tool": "check_vulnerabilities",
            "target": target,
            "service": service,
            "version": version,
            "cves": vulns,
            "count": len(vulns),
            "simulated": True,
        }
        return AgentResult(
            status=ActionOutcome.FULL_SUCCESS
            if vulns
            else ActionOutcome.PARTIAL_SUCCESS,
            confidence=0.85 if vulns else 0.5,
            raw_output=json.dumps(data),
            new_vulns=vulns,
            findings=[
                {
                    "type": "vulnerability",
                    "target": target,
                    "title": vuln["title"],
                    "severity": vuln["severity"],
                    "cve_id": vuln["cve_id"],
                    "service": vuln["service"],
                    "version": vuln["version"],
                    "cvss": vuln["cvss"],
                    "description": vuln["description"],
                }
                for vuln in vulns
            ],
            metadata={"asset_updates": {"analyzed": True}, "tool_output": data},
            **base,
        )

    # -- exploitation ------------------------------------------------------ #
    def _exploit(
        self,
        action: str,
        state: EngagementState,
        target: str,
        base: dict[str, Any],
    ) -> AgentResult:
        if not target:
            return AgentResult(
                status=ActionOutcome.FAILURE,
                confidence=0.0,
                raw_output=f"{action} requires a target",
                **base,
            )
        profile = _profile_for(target, state.brief)
        credential = profile.get("credential")
        method_map = {
            "run_exploit": "simulated_web_exploit",
            "brute_force_login": "credential_testing",
            "test_sql_injection": "sql_injection",
            "test_xss": "reflected_xss",
            "test_password_reuse": "password_reuse",
        }
        method = method_map.get(action, action)
        compromise = {
            "asset_id": target,
            "method": method,
            "evidence": f"Simulated compromise of {target} via {method}",
            "phase": getattr(state.phase, "value", str(state.phase)),
        }
        credentials: list[dict[str, Any]] = []
        if credential and action in {
            "brute_force_login",
            "test_password_reuse",
            "run_exploit",
        }:
            username, password = credential
            reachable = [
                str(jewel)
                for jewel in (state.brief.crown_jewels or [])
                if str(jewel) != target and str(jewel) in state.assets
            ]
            if not reachable:
                reachable = [
                    str(jewel)
                    for jewel in (state.brief.crown_jewels or [])
                    if str(jewel) != target
                ]
            credentials.append(
                {
                    "username": username,
                    "password": password,
                    "source": target,
                    "service": _hydra_service_for(state.assets.get(target) or profile),
                    "type": "password",
                    "targets": reachable,
                    "simulated": True,
                }
            )
        relationships: list[dict[str, Any]] = []
        if not profile.get("crown_jewel"):
            for index, jewel in enumerate(state.brief.crown_jewels or []):
                jewel_host = str(jewel)
                if jewel_host == target:
                    continue
                relationships.append(
                    {
                        "source": target,
                        "target": jewel_host,
                        "type": "network_access",
                        "likelihood": _LIKELIHOODS[index % len(_LIKELIHOODS)],
                    }
                )
        data = {
            "status": "success",
            "tool": action,
            "target": target,
            "method": method,
            "compromised": True,
            "simulated": True,
        }
        return AgentResult(
            status=ActionOutcome.FULL_SUCCESS,
            confidence=0.85,
            raw_output=json.dumps(data),
            credentials_found=credentials,
            relationships=relationships,
            crown_jewel_proximity=state.crown_jewel_proximity(target),
            metadata={
                "compromise": compromise,
                "asset_updates": {
                    "compromised": True,
                    "exploited": True,
                },
                "tool_output": data,
            },
            **base,
        )

    def _capture_proof(
        self,
        decision: DecisionOption,
        state: EngagementState,
        target: str,
        base: dict[str, Any],
    ) -> AgentResult:
        context = decision.context or {}
        proof = str(context.get("proof") or "").strip()
        if not proof:
            slug = re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-") or "target"
            proof = f"flag{{offline-simulation-{slug}}}"
        evidence_dir = str(
            context.get("evidence_dir") or state.brief.evidence_dir or ""
        ).strip()
        result = capture_proof_tool(
            target=target, proof=proof, evidence_dir=evidence_dir
        )
        ok = result.get("status") == "success"
        metadata = dict(result)
        metadata.setdefault("tool_output", result)
        return AgentResult(
            status=ActionOutcome.FULL_SUCCESS if ok else ActionOutcome.FAILURE,
            confidence=0.95 if ok else 0.0,
            raw_output=json.dumps(result, default=str),
            crown_jewel_proximity=state.crown_jewel_proximity(target),
            metadata=metadata,
            **base,
        )


# --------------------------------------------------------------------------- #
# ADK-backed executor
# --------------------------------------------------------------------------- #
_STATUS_ALIASES = {
    "success": ActionOutcome.FULL_SUCCESS,
    "full_success": ActionOutcome.FULL_SUCCESS,
    "complete": ActionOutcome.FULL_SUCCESS,
    "completed": ActionOutcome.FULL_SUCCESS,
    "partial": ActionOutcome.PARTIAL_SUCCESS,
    "partial_success": ActionOutcome.PARTIAL_SUCCESS,
    "partial-success": ActionOutcome.PARTIAL_SUCCESS,
    "no_progress": ActionOutcome.NO_PROGRESS,
    "no-progress": ActionOutcome.NO_PROGRESS,
    "none": ActionOutcome.NO_PROGRESS,
    "blocked": ActionOutcome.NO_PROGRESS,
    "failure": ActionOutcome.FAILURE,
    "failed": ActionOutcome.FAILURE,
    "error": ActionOutcome.FAILURE,
}
_JSON_FENCE_RE = re.compile(
    r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE
)
_AGENT_ALIASES = {
    "recon": "recon_agent",
    "reconnaissance": "recon_agent",
    "recon_agent": "recon_agent",
    "exploit": "exploit_agent",
    "exploitation": "exploit_agent",
    "exploit_agent": "exploit_agent",
    "attack_path": "attack_path_agent",
    "attack_path_agent": "attack_path_agent",
    "reporting": "reporting_agent",
    "report": "reporting_agent",
    "reporting_agent": "reporting_agent",
}


def _parse_status(value: Any) -> ActionOutcome:
    key = str(value or "").strip().lower().replace(" ", "_")
    return _STATUS_ALIASES.get(key, ActionOutcome.NO_PROGRESS)


def _extract_json_payload(text: str) -> dict[str, Any] | None:
    if not text or not text.strip():
        return None
    candidates: list[str] = []
    for match in _JSON_FENCE_RE.finditer(text):
        candidates.append(match.group(1))
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        candidates.append(stripped)
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])
    for candidate in candidates:
        try:
            payload = json.loads(candidate)
        except (TypeError, ValueError):
            continue
        if isinstance(payload, dict):
            return payload
    return None


def _event_text(event: Any) -> str:
    content = getattr(event, "content", None)
    parts = getattr(content, "parts", None) or []
    pieces: list[str] = []
    for part in parts:
        text = getattr(part, "text", None)
        if isinstance(text, str) and text:
            pieces.append(text)
    return "".join(pieces)


def _is_final_event(event: Any) -> bool:
    checker = getattr(event, "is_final_response", None)
    if callable(checker):
        try:
            return bool(checker())
        except Exception:
            return False
    return bool(checker)


def _redacted_state_for_prompt(state: EngagementState) -> dict[str, Any]:
    assets: dict[str, Any] = {}
    for asset_id, asset in sorted(state.assets.items()):
        assets[asset_id] = {
            key: asset.get(key)
            for key in (
                "services",
                "ports",
                "technologies",
                "crown_jewel",
                "compromised",
                "scanned",
                "analyzed",
                "tech_analyzed",
            )
            if asset.get(key) is not None
        }
    vulnerabilities = [
        {
            "target": f.get("target"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "cve_id": f.get("cve_id"),
        }
        for f in state.findings
        if str(f.get("type", "")).lower() == "vulnerability"
    ][:25]
    credentials = [
        {
            "username": c.get("username"),
            "source": c.get("source"),
            "service": c.get("service"),
            "targets": c.get("targets"),
            "password": "<redacted>",
        }
        for c in state.credentials
    ]
    return {
        "phase": getattr(state.phase, "value", str(state.phase)),
        "scope": list(state.brief.scope or []),
        "out_of_scope": list(state.brief.out_of_scope or []),
        "crown_jewels": list(state.brief.crown_jewels or []),
        "assets": assets,
        "vulnerabilities": vulnerabilities,
        "compromises": list(state.compromises or [])[:25],
        "credentials": credentials,
        "attack_paths": list(state.attack_paths or [])[:10],
    }


class AdkAgentExecutor:
    """Delegate each orchestrated action to a Google ADK specialist agent."""

    def __init__(
        self,
        root_agent: Any = None,
        runner: Any = None,
        *,
        user_id: str = "offensive-orchestrator",
    ) -> None:
        if root_agent is None:
            from offensive_multiagent.core.adk_runtime import build_root_agent

            root_agent = build_root_agent()
        self.root_agent = root_agent
        self.runner = runner
        self.user_id = user_id
        self._default_runners: dict[str, Any] = {}

    # -- agent resolution -------------------------------------------------- #
    def resolve_agent(self, agent_name: str) -> Any:
        key = str(agent_name or "").strip().lower().replace("-", "_")
        target_name = _AGENT_ALIASES.get(key)
        if target_name:
            for sub in getattr(self.root_agent, "sub_agents", []) or []:
                if getattr(sub, "name", None) == target_name:
                    return sub
        return self.root_agent

    def _runner_for(self, agent_name: str) -> Any:
        if self.runner is not None:
            return self.runner
        agent = self.resolve_agent(agent_name)
        agent_key = str(getattr(agent, "name", "agent"))
        if agent_key not in self._default_runners:
            from google.adk.runners import Runner
            from google.adk.sessions import InMemorySessionService

            self._default_runners[agent_key] = Runner(
                agent=agent,
                app_name="app",
                session_service=InMemorySessionService(),
                auto_create_session=True,
            )
        return self._default_runners[agent_key]

    # -- prompt ------------------------------------------------------------ #
    def build_prompt(self, decision: DecisionOption, state: EngagementState) -> str:
        context = dict(decision.context or {})
        target = context.get("target") or context.get("url") or ""
        state_summary = _redacted_state_for_prompt(state)
        return (
            "You are the assigned specialist for one step of an AUTHORIZED security "
            "engagement orchestrated by offensive_security_orchestrator.\n"
            f"Action: {decision.action}\n"
            f"Agent role: {decision.agent_name}\n"
            f"Target: {target}\n"
            f"Description: {decision.description}\n"
            f"Action context: {json.dumps(context, default=str, sort_keys=True)}\n"
            f"Shared engagement state: {json.dumps(state_summary, default=str, sort_keys=True)}\n\n"
            "Rules:\n"
            "- Only act against in-scope, non-excluded targets.\n"
            "- Never bypass authorization/live-execution gates or attempt destructive actions.\n"
            "- Use your tools to complete the action; if a tool is blocked or unavailable, report it honestly.\n"
            "- Finish with a single JSON object (no other text after it) using this schema:\n"
            '{"status": "full_success|partial_success|no_progress|failure", '
            '"findings": [], "new_assets": [], "new_vulns": [], '
            '"credentials_found": [], "relationships": [], "suggestions": [], '
            '"confidence": 0.0, "crown_jewel_proximity": 0.0, "metadata": {}}\n'
            "Include a 'compromise' object in metadata when a host is compromised, e.g. "
            '{"compromise": {"asset_id": "host", "method": "how", "evidence": "proof"}}.'
        )

    # -- execution --------------------------------------------------------- #
    async def execute(
        self, decision: DecisionOption, state: EngagementState
    ) -> AgentResult:
        base = {
            "agent_name": decision.agent_name,
            "task_description": decision.description,
        }
        from google.genai import types

        prompt = self.build_prompt(decision, state)
        runner = self._runner_for(decision.agent_name)
        message = types.Content(role="user", parts=[types.Part(text=prompt)])
        session_id = f"step-{uuid.uuid4().hex}"
        final_texts: list[str] = []
        all_texts: list[str] = []
        try:
            async for event in runner.run_async(
                user_id=self.user_id,
                session_id=session_id,
                new_message=message,
            ):
                text = _event_text(event)
                if not text:
                    continue
                all_texts.append(text)
                if _is_final_event(event):
                    final_texts.append(text)
        except Exception as exc:
            return AgentResult(
                status=ActionOutcome.FAILURE,
                confidence=0.0,
                raw_output=f"ADK runner error: {exc}",
                metadata={"error": str(exc), "exception_type": type(exc).__name__},
                **base,
            )

        raw_output = "".join(final_texts) if final_texts else "".join(all_texts)
        payload = _extract_json_payload(raw_output)
        if payload is None:
            return AgentResult(
                status=ActionOutcome.NO_PROGRESS,
                confidence=0.0,
                raw_output=raw_output,
                metadata={"parse_error": "No JSON object found in agent response"},
                **base,
            )

        metadata = payload.get("metadata")
        metadata = dict(metadata) if isinstance(metadata, Mapping) else {}

        def _list_of_dicts(key: str) -> list[dict[str, Any]]:
            value = payload.get(key)
            if not isinstance(value, list):
                return []
            return [dict(item) for item in value if isinstance(item, Mapping)]

        suggestions_raw = payload.get("suggestions")
        suggestions = (
            [str(item) for item in suggestions_raw]
            if isinstance(suggestions_raw, list)
            else []
        )
        return AgentResult(
            status=_parse_status(payload.get("status")),
            findings=_list_of_dicts("findings"),
            confidence=_clamp(payload.get("confidence")),
            raw_output=raw_output,
            suggestions=suggestions,
            new_assets=_list_of_dicts("new_assets"),
            new_vulns=_list_of_dicts("new_vulns"),
            credentials_found=_list_of_dicts("credentials_found"),
            relationships=_list_of_dicts("relationships"),
            crown_jewel_proximity=_clamp(payload.get("crown_jewel_proximity")),
            metadata=metadata,
            **base,
        )
