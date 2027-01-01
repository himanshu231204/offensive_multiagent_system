"""Central orchestrator for the autonomous multi-agent offensive security system.

The orchestrator runs a phase-driven loop:

1. Build candidate actions for the current phase from shared state.
2. Score them with the adaptive multi-criteria :class:`DecisionEngine`.
3. Select an action with :class:`ExplorationStrategy` (greedy/epsilon/softmax/Thompson).
4. Execute it through an execution backend (offline simulation or ADK agents).
5. Apply structured results to shared state, compute a reward, update the policy
   weights, store the experience, persist findings, and emit events.
6. Advance the state machine; when finished (or out of budget), render the report,
   save the run to SQLite, and return a summary dictionary.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import random
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from offensive_multiagent.agents.reporting_agent import render_report_markdown
from offensive_multiagent.communication.event_types import Event, EventType
from offensive_multiagent.communication.message_bus import MessageBus
from offensive_multiagent.communication.state_sync import StateSync
from offensive_multiagent.core.executor import OfflineExecutor
from offensive_multiagent.core.models import (
    ActionOutcome,
    AgentResult,
    DecisionOption,
    EngagementBrief,
    EngagementPhase,
    EngagementState,
)
from offensive_multiagent.core.state_machine import (
    EngagementStateMachine,
    asset_is_exploitable,
    entry_points_for_state,
    reachable_jewels,
    scope_root_domains,
)
from offensive_multiagent.decision_model.decision_engine import DecisionEngine
from offensive_multiagent.decision_model.experience_store import ExperienceStore
from offensive_multiagent.decision_model.exploration_strategy import ExplorationStrategy
from offensive_multiagent.decision_model.policy_learner import PolicyLearner
from offensive_multiagent.decision_model.reward_system import RewardSystem
from offensive_multiagent.knowledge_base.tool_registry import get_tool_metadata
from offensive_multiagent.persistence.database import EngagementRepository
from offensive_multiagent.tools.safety import (
    ScopePolicy,
    activate_policy,
)

WEB_SERVICES = {"http", "https"}
HYDRA_SERVICES = ("ssh", "ftp", "rdp", "smb", "telnet", "mysql", "mssql", "postgres")
GRAPH_ACTIONS = (
    "build_attack_graph",
    "find_attack_paths",
    "identify_pivot_points",
    "map_lateral_movement",
    "calculate_asset_importance",
)
FULL_SUCCESS_VALUES = {"full_success", "success", "complete", "completed"}
PARTIAL_SUCCESS_VALUES = {"partial_success", "partial"}


def _slugify(value: str) -> str:
    from offensive_multiagent.core.engagement_manager import slugify

    return slugify(value)


def _status_key(status: Any) -> str:
    if isinstance(status, ActionOutcome):
        return status.value
    if hasattr(status, "value"):
        return str(status.value)
    return str(status or "").strip().lower().replace(" ", "_")


def _asset_is_web(asset: Mapping[str, Any]) -> bool:
    services = {str(s).strip().lower() for s in (asset.get("services") or [])}
    if asset.get("service"):
        services.add(str(asset.get("service")).strip().lower())
    return bool(services & WEB_SERVICES)


def _hydra_service_for(asset: Mapping[str, Any]) -> str:
    services = [str(s).strip().lower() for s in (asset.get("services") or [])]
    for candidate in services:
        if candidate in HYDRA_SERVICES:
            return candidate
    return services[0] if services else "ssh"


def _primary_vuln_hint(asset: Mapping[str, Any]) -> dict[str, str]:
    hints = asset.get("vuln_hints")
    if isinstance(hints, list):
        for hint in hints:
            if isinstance(hint, Mapping) and hint.get("service"):
                return {
                    "service": str(hint.get("service") or ""),
                    "version": str(hint.get("version") or ""),
                }
    versions = asset.get("service_versions")
    version_map = dict(versions) if isinstance(versions, Mapping) else {}
    for key in list(asset.get("services") or []) + list(
        asset.get("technologies") or []
    ):
        service = str(key or "").strip()
        if service:
            return {"service": service, "version": str(version_map.get(service, ""))}
    for key in version_map:
        return {"service": str(key), "version": str(version_map[key])}
    return {"service": "", "version": ""}


def _asset_needs_analysis(asset: Mapping[str, Any]) -> bool:
    return bool(
        asset.get("services")
        or asset.get("service")
        or asset.get("technologies")
        or asset.get("service_versions")
    )


class OffensiveOrchestrator:
    """Runs one engagement end-to-end using adaptive multi-criteria decisions."""

    def __init__(
        self,
        brief: EngagementBrief,
        *,
        executor: Any = None,
        experience_store: ExperienceStore | None = None,
        repository: EngagementRepository | None = None,
        state: EngagementState | None = None,
        rng: random.Random | None = None,
        message_bus: MessageBus | None = None,
    ) -> None:
        self.brief = brief
        self.engagement_id = _slugify(brief.name)
        self.state = state or EngagementState(brief=brief)
        self.executor = executor or OfflineExecutor()
        self.experience_store = experience_store or ExperienceStore(
            self.engagement_id, brief.experience_dir
        )
        self.repository = repository or EngagementRepository(brief.db_path)
        self.bus = message_bus or MessageBus()
        self.state_sync = StateSync(self.state)
        self.rng = rng or random.Random()
        self._policy = ScopePolicy(
            scope=list(brief.scope or []),
            out_of_scope=list(brief.out_of_scope or []),
            authorized=bool(brief.authorized),
            live_tools=bool(brief.live_tools),
            allowed_binaries=list(brief.allowed_binaries or []),
        )
        self._finding_signatures: set[tuple[str, str, str]] = set()
        for finding in self.state.findings or []:
            data = dict(finding)
            self._finding_signatures.add(
                (
                    str(data.get("type") or "finding").lower(),
                    str(data.get("target") or "").lower(),
                    str(data.get("title") or data.get("name") or "").lower(),
                )
            )

        config = dict(brief.decision_config or {})
        self.reward_system = RewardSystem()
        self.policy_learner = PolicyLearner(
            learning_rate=float(config.get("learning_rate", 0.1)),
            initial_weights=config.get("initial_weights")
            if isinstance(config.get("initial_weights"), Mapping)
            else None,
            min_weight=0.02,
            max_weight=0.5,
        )
        self._bootstrap_policy_from_history()

        exploration_mode = str(config.get("exploration_mode", "epsilon_greedy"))
        epsilon = float(config.get("initial_epsilon", 0.30))
        epsilon_min = float(config.get("epsilon_min", config.get("min_epsilon", 0.05)))
        epsilon_decay = float(config.get("epsilon_decay", 0.995))
        temperature = float(config.get("temperature", 2.0))
        temperature_decay = float(
            config.get("temperature_decay", config.get("decay", 0.99))
        )
        self.exploration = ExplorationStrategy(
            mode=exploration_mode,
            epsilon=epsilon,
            epsilon_min=epsilon_min,
            epsilon_decay=epsilon_decay,
            temperature=temperature,
            temperature_decay=temperature_decay,
            rng=self.rng,
        )
        self.decision_engine = DecisionEngine(
            policy_weights=self.policy_learner.get_weights(),
            experience_store=self.experience_store,
            min_weight=0.02,
            max_weight=0.5,
        )
        self.state.learning.update(
            {
                "epsilon": self.exploration.epsilon,
                "policy_weights": self.policy_learner.get_weights(),
                "experience_count": self.experience_store.count(),
            }
        )
        self.initial_weights: dict[str, float] = self.policy_learner.get_weights()

    # -- setup helpers ----------------------------------------------------- #
    def _bootstrap_policy_from_history(self) -> None:
        own = self.experience_store.load_all()
        try:
            historical = self.experience_store.load_historical()
        except Exception:
            historical = []
        combined = [
            record
            for record in list(historical) + list(own)
            if isinstance(record, Mapping)
        ]
        combined.sort(key=lambda record: str(record.get("timestamp", "")))
        if combined:
            try:
                self.policy_learner.initialize_from_history(combined)
            except Exception:
                # Corrupt history must never prevent an engagement from starting.
                pass

    # -- option generation ------------------------------------------------- #
    def _option(
        self,
        action: str,
        agent_name: str,
        context: Mapping[str, Any] | None,
        description: str,
    ) -> DecisionOption:
        metadata = get_tool_metadata(action) or {}
        try:
            reliability = float(metadata.get("reliability", 0.7))
        except (TypeError, ValueError):
            reliability = 0.7
        try:
            stealth = float(metadata.get("stealth", 0.5))
        except (TypeError, ValueError):
            stealth = 0.5
        merged: dict[str, Any] = {
            "tool": action,
            "reliability": max(0.0, min(1.0, reliability)),
            "detection_risk": max(0.0, min(1.0, 1.0 - stealth)),
        }
        for key, value in (context or {}).items():
            if value is not None:
                merged[str(key)] = value
        return DecisionOption(
            action=action,
            agent_name=agent_name,
            context=merged,
            description=description,
        )

    def _exploit_option(self, asset_id: str) -> DecisionOption | None:
        state = self.state
        asset = state.assets.get(asset_id)
        if not isinstance(asset, Mapping):
            return None
        if _asset_is_web(asset):
            action = "run_exploit"
            url = (
                f"https://{asset_id}"
                if "https" in {str(s).lower() for s in (asset.get("services") or [])}
                else f"http://{asset_id}"
            )
            context = {
                "target": asset_id,
                "url": url,
                "exploit_name": f"simulated_{asset_id.split('.')[0]}_exploit",
            }
            description = f"Attempt controlled exploitation of {asset_id}"
        else:
            action = "brute_force_login"
            context = {
                "target": asset_id,
                "service": _hydra_service_for(asset),
                "username": "admin",
                "wordlist": "",
            }
            description = f"Test credentials against {asset_id} ({context['service']})"
        if f"{action}:{asset_id}" in state.completed_actions:
            return None
        return self._option(action, "exploit", context, description)

    def _build_options(self) -> list[DecisionOption]:
        state = self.state
        brief = state.brief
        phase = state.phase
        options: list[DecisionOption] = []

        if phase == EngagementPhase.RECON:
            for domain in scope_root_domains(brief.scope, brief.out_of_scope):
                key = f"scan_subdomains:{domain}"
                if key in state.completed_actions:
                    continue
                options.append(
                    self._option(
                        "scan_subdomains",
                        "recon",
                        {"target": domain, "domain": domain},
                        f"Enumerate subdomains of {domain}",
                    )
                )
            for asset_id in sorted(state.assets):
                asset = state.assets.get(asset_id) or {}
                if asset.get("scanned"):
                    continue
                key = f"scan_ports:{asset_id}"
                if key in state.completed_actions:
                    continue
                options.append(
                    self._option(
                        "scan_ports",
                        "recon",
                        {"target": asset_id},
                        f"Scan ports and services on {asset_id}",
                    )
                )
            return options

        if phase == EngagementPhase.ANALYZE:
            for asset_id in sorted(state.assets):
                asset = state.assets.get(asset_id) or {}
                if _asset_needs_analysis(asset) and not asset.get("analyzed"):
                    key = f"check_vulnerabilities:{asset_id}"
                    if key not in state.completed_actions:
                        hint = _primary_vuln_hint(asset)
                        options.append(
                            self._option(
                                "check_vulnerabilities",
                                "recon",
                                {
                                    "target": asset_id,
                                    "service": hint["service"],
                                    "version": hint["version"],
                                },
                                f"Look up known vulnerabilities for {asset_id}",
                            )
                        )
                if _asset_is_web(asset) and not asset.get("tech_analyzed"):
                    key = f"extract_tech_stack:{asset_id}"
                    if key not in state.completed_actions:
                        services = {
                            str(s).lower() for s in (asset.get("services") or [])
                        }
                        scheme = "https" if "https" in services else "http"
                        options.append(
                            self._option(
                                "extract_tech_stack",
                                "recon",
                                {"target": asset_id, "url": f"{scheme}://{asset_id}"},
                                f"Fingerprint web technologies on {asset_id}",
                            )
                        )
            if "build_attack_graph" not in state.completed_actions:
                options.append(
                    self._option(
                        "build_attack_graph",
                        "attack_path",
                        {},
                        "Build the attack graph from discovered assets and relationships",
                    )
                )
            return options

        if phase == EngagementPhase.EXPLOIT:
            jewels = {str(j) for j in brief.crown_jewels or []}
            for asset_id in sorted(state.assets):
                if asset_id in jewels:
                    continue
                asset = state.assets.get(asset_id) or {}
                if not asset_is_exploitable(asset):
                    continue
                if state.has_compromised(asset_id):
                    continue
                option = self._exploit_option(asset_id)
                if option is not None:
                    options.append(option)
            return options

        if phase == EngagementPhase.MAP_PATHS:
            for action in GRAPH_ACTIONS:
                if action in state.completed_actions:
                    continue
                options.append(
                    self._option(
                        action,
                        "attack_path",
                        {},
                        f"Run attack-path analysis step: {action}",
                    )
                )
            for entry in entry_points_for_state(state):
                key = f"find_shortest_path_to_crown_jewel:{entry}"
                if key in state.completed_actions:
                    continue
                options.append(
                    self._option(
                        "find_shortest_path_to_crown_jewel",
                        "attack_path",
                        {"target": entry, "entry_point": entry},
                        f"Find shortest path from {entry} to a crown jewel",
                    )
                )
            return options

        if phase == EngagementPhase.ITERATE:
            for jewel in reachable_jewels(state):
                if not state.has_compromised(jewel):
                    option = self._exploit_option(jewel)
                    if option is not None:
                        options.append(option)
                    continue
                key = f"capture_flag_or_proof:{jewel}"
                if key in state.completed_actions:
                    continue
                proof = f"flag{{offline-{self.engagement_id}-{jewel}}}"
                options.append(
                    self._option(
                        "capture_flag_or_proof",
                        "exploit",
                        {
                            "target": jewel,
                            "proof": proof,
                            "evidence_dir": brief.evidence_dir,
                        },
                        f"Capture proof of compromise on {jewel}",
                    )
                )
            return options

        return []

    # -- execution --------------------------------------------------------- #
    def _execute(self, decision: DecisionOption) -> AgentResult:
        result = self.executor.execute(decision, self.state)
        if inspect.isawaitable(result):
            try:
                result = asyncio.run(result)
            except RuntimeError:
                # An event loop is already running in this thread; run the
                # coroutine in a worker thread with a copy of the active context.
                context = contextvars.copy_context()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(context.run, asyncio.run, result).result()
        return result

    @staticmethod
    def _action_target(decision: DecisionOption) -> str:
        context = decision.context or {}
        for key in ("target", "url", "domain", "entry_point"):
            value = context.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""

    def _action_key(self, decision: DecisionOption) -> str:
        action = decision.action
        target = self._action_target(decision)
        if action in {
            "scan_subdomains",
            "scan_ports",
            "check_vulnerabilities",
            "extract_tech_stack",
            "find_shortest_path_to_crown_jewel",
            "capture_flag_or_proof",
        }:
            return f"{action}:{target}" if target else action
        return f"{action}:{target}" if target else action

    # -- result application ------------------------------------------------ #
    def _in_scope(self, target: str) -> bool:
        if not str(target or "").strip():
            return False
        return bool(self._policy.validate(target)[0])

    def _add_finding(self, finding: Any) -> bool:
        if not isinstance(finding, Mapping):
            return False
        data = dict(finding)
        finding_type = (
            str(data.get("type") or data.get("finding_type") or "finding")
            .strip()
            .lower()
        )
        data["type"] = finding_type
        target = str(data.get("target") or "").strip()
        data["target"] = target
        title = str(data.get("name") or data.get("title") or "").strip()
        if not title:
            title = str(
                data.get("cve_id") or f"{finding_type} on {target or 'engagement'}"
            ).strip()
        data["title"] = title
        data.setdefault("severity", "info")
        if target and not self._in_scope(target):
            return False
        signature = (finding_type, target.lower(), title.lower())
        if signature in self._finding_signatures:
            return False
        self._finding_signatures.add(signature)
        self.state.findings.append(data)
        return True

    def _record_compromise(
        self,
        asset_id: str,
        method: str,
        evidence: str,
        *,
        add_finding: bool = True,
    ) -> bool:
        state = self.state
        asset_id = str(asset_id or "").strip()
        if not asset_id or not self._in_scope(asset_id):
            return False
        if asset_id not in state.assets:
            state.assets[asset_id] = {
                "id": asset_id,
                "services": [],
                "ports": [],
                "technologies": [],
            }
        is_crown = asset_id in {str(j) for j in state.brief.crown_jewels or []}
        if is_crown:
            state.assets[asset_id]["crown_jewel"] = True
        state.assets[asset_id]["compromised"] = True
        added = False
        if not state.has_compromised(asset_id):
            state.compromises.append(
                {
                    "asset_id": asset_id,
                    "method": method or "unspecified",
                    "evidence": evidence or "",
                }
            )
            added = True
        if add_finding:
            self._add_finding(
                {
                    "type": "compromise",
                    "target": asset_id,
                    "title": f"Compromise of {asset_id}",
                    "severity": "critical" if is_crown else "high",
                    "method": method or "unspecified",
                    "evidence": evidence or "",
                }
            )
        return added

    def _apply_result(
        self, decision: DecisionOption, result: AgentResult
    ) -> dict[str, Any]:
        state = self.state
        info: dict[str, Any] = {
            "new_assets": [],
            "new_vulns": 0,
            "new_credentials": 0,
            "new_compromises": [],
            "attack_paths_updated": False,
            "evidence_added": [],
        }
        target = self._action_target(decision)
        metadata = result.metadata if isinstance(result.metadata, Mapping) else {}
        crown_jewels = {str(j).lower() for j in state.brief.crown_jewels or []}

        # 1. Newly discovered assets.
        for raw_asset in result.new_assets or []:
            if not isinstance(raw_asset, Mapping):
                continue
            asset_data = dict(raw_asset)
            asset_id = str(
                asset_data.get("id")
                or asset_data.get("asset_id")
                or asset_data.get("host")
                or asset_data.get("target")
                or asset_data.get("name")
                or ""
            ).strip()
            if not asset_id or not self._in_scope(asset_id):
                continue
            asset_data["id"] = asset_id
            if asset_id.lower() in crown_jewels:
                asset_data["crown_jewel"] = True
            if asset_id in state.assets:
                existing = state.assets[asset_id]
                for key, value in asset_data.items():
                    existing.setdefault(key, value)
            else:
                asset_data.setdefault("services", [])
                asset_data.setdefault("ports", [])
                asset_data.setdefault("technologies", [])
                state.assets[asset_id] = asset_data
                info["new_assets"].append(asset_id)

        # 2. Asset updates for the action's target.
        updates = metadata.get("asset_updates")
        if isinstance(updates, Mapping) and target and self._in_scope(target):
            if target not in state.assets:
                state.assets[target] = {
                    "id": target,
                    "services": [],
                    "ports": [],
                    "technologies": [],
                }
            asset = state.assets[target]
            for key, value in updates.items():
                if key in ("ports", "services", "technologies"):
                    existing = asset.get(key)
                    if not isinstance(existing, list):
                        existing = list(existing or [])
                    items = (
                        list(value)
                        if isinstance(value, (list, tuple, set))
                        else [value]
                    )
                    for item in items:
                        if item not in existing:
                            existing.append(item)
                    asset[key] = existing
                elif key == "vuln_hints":
                    existing = asset.get(key)
                    if not isinstance(existing, list):
                        existing = []
                    items = value if isinstance(value, list) else [value]
                    for item in items:
                        if isinstance(item, Mapping) and item not in existing:
                            existing.append(dict(item))
                    asset[key] = existing
                elif key == "service_versions" and isinstance(value, Mapping):
                    existing_versions = asset.get(key)
                    merged = (
                        {str(k): str(v) for k, v in existing_versions.items()}
                        if isinstance(existing_versions, Mapping)
                        else {}
                    )
                    merged.update({str(k): str(v) for k, v in value.items()})
                    asset[key] = merged
                else:
                    asset[key] = value
            if target.lower() in crown_jewels:
                asset["crown_jewel"] = True

        # 3. Vulnerabilities and findings.
        for raw_vuln in result.new_vulns or []:
            if not isinstance(raw_vuln, Mapping):
                continue
            vuln = dict(raw_vuln)
            cve_id = str(vuln.get("cve_id") or vuln.get("id") or "").strip()
            service = str(vuln.get("service") or "").strip()
            vuln_target = str(vuln.get("target") or target or "").strip()
            title = str(vuln.get("title") or "").strip() or (
                f"{cve_id} {service} vulnerability".strip()
                if cve_id or service
                else f"Vulnerability on {vuln_target}"
            )
            finding = {
                "type": "vulnerability",
                "target": vuln_target,
                "title": title,
                "severity": str(vuln.get("severity") or "info"),
                "cve_id": cve_id,
                "service": service,
                "version": str(vuln.get("version") or ""),
                "cvss": vuln.get("cvss"),
                "description": str(vuln.get("description") or ""),
                "exploit_available": bool(vuln.get("exploit_available", False)),
            }
            if self._add_finding(finding):
                info["new_vulns"] += 1

        for raw_finding in result.findings or []:
            if not isinstance(raw_finding, Mapping):
                continue
            finding = dict(raw_finding)
            if not finding.get("target") and target:
                finding["target"] = target
            if self._add_finding(finding):
                if str(finding.get("type") or "").lower() == "vulnerability":
                    # Avoid double-counting a vulnerability that was only
                    # supplied through ``findings``.
                    info["new_vulns"] += 0
            if str(finding.get("type") or "").lower() == "compromise":
                asset_id = str(finding.get("target") or target or "")
                if self._record_compromise(
                    asset_id,
                    str(finding.get("method") or "agent-reported"),
                    str(finding.get("evidence") or finding.get("title") or ""),
                    add_finding=False,
                ):
                    info["new_compromises"].append(asset_id)

        # 4. Compromises reported in metadata.
        compromise = metadata.get("compromise")
        if isinstance(compromise, Mapping):
            asset_id = str(
                compromise.get("asset_id") or compromise.get("target") or target or ""
            ).strip()
            if self._record_compromise(
                asset_id,
                str(compromise.get("method") or decision.action),
                str(compromise.get("evidence") or ""),
            ):
                info["new_compromises"].append(asset_id)

        # 5. Credentials (targets restricted to in-scope assets).
        existing_cred_keys = {
            (
                str(c.get("source") or ""),
                str(c.get("username") or ""),
                str(c.get("service") or ""),
            )
            for c in state.credentials
            if isinstance(c, Mapping)
        }
        for raw_cred in result.credentials_found or []:
            if not isinstance(raw_cred, Mapping):
                continue
            credential = dict(raw_cred)
            source = str(credential.get("source") or target or "").strip()
            if source and not self._in_scope(source):
                continue
            targets = credential.get("targets")
            if isinstance(targets, list):
                credential["targets"] = [
                    str(item) for item in targets if self._in_scope(str(item))
                ]
            credential.setdefault("source", source)
            key = (
                source,
                str(credential.get("username") or ""),
                str(credential.get("service") or ""),
            )
            if key in existing_cred_keys:
                continue
            existing_cred_keys.add(key)
            state.credentials.append(credential)
            info["new_credentials"] += 1

        # 6. Relationships (only between in-scope discovered assets).
        existing_rel_keys = {
            (str(r.get("source") or ""), str(r.get("target") or ""))
            for r in state.relationships
            if isinstance(r, Mapping)
        }
        for raw_rel in result.relationships or []:
            if not isinstance(raw_rel, Mapping):
                continue
            source = str(raw_rel.get("source") or raw_rel.get("from") or "").strip()
            destination = str(raw_rel.get("target") or raw_rel.get("to") or "").strip()
            if not source or not destination or source == destination:
                continue
            if not self._in_scope(source) or not self._in_scope(destination):
                continue
            if source not in state.assets or destination not in state.assets:
                continue
            if (source, destination) in existing_rel_keys:
                continue
            try:
                likelihood = float(
                    raw_rel.get("likelihood", raw_rel.get("weight", 0.5))
                )
            except (TypeError, ValueError):
                likelihood = 0.5
            state.relationships.append(
                {
                    "source": source,
                    "target": destination,
                    "type": str(
                        raw_rel.get("type")
                        or raw_rel.get("relationship")
                        or "network_access"
                    ),
                    "likelihood": max(0.0, min(1.0, likelihood)),
                }
            )
            existing_rel_keys.add((source, destination))

        # 7. Attack-path analysis outputs.
        if isinstance(metadata.get("attack_graph"), Mapping):
            state.attack_graph = dict(metadata["attack_graph"])
        if isinstance(metadata.get("attack_paths"), list):
            valid_paths: list[dict[str, Any]] = []
            for raw_path in metadata["attack_paths"]:
                if not isinstance(raw_path, Mapping):
                    continue
                path = dict(raw_path)
                nodes = path.get("path") or []
                if (
                    isinstance(nodes, list)
                    and nodes
                    and all(str(node) in state.assets for node in nodes)
                ):
                    valid_paths.append(path)
            state.attack_paths = valid_paths
            if valid_paths:
                info["attack_paths_updated"] = True
        if isinstance(metadata.get("pivots"), list):
            state.learning["pivots"] = [
                dict(p) for p in metadata["pivots"] if isinstance(p, Mapping)
            ]
        if isinstance(metadata.get("lateral_movement"), Mapping):
            state.learning["lateral_movement"] = dict(metadata["lateral_movement"])
        if isinstance(metadata.get("asset_importance"), list):
            state.learning["asset_importance"] = [
                dict(item)
                for item in metadata["asset_importance"]
                if isinstance(item, Mapping)
            ]
        if isinstance(metadata.get("shortest_path"), Mapping):
            entry = str(metadata.get("shortest_path_entry") or target or "").strip()
            if entry:
                shortest = state.learning.get("shortest_paths")
                shortest = dict(shortest) if isinstance(shortest, Mapping) else {}
                shortest[entry] = dict(metadata["shortest_path"])
                state.learning["shortest_paths"] = shortest

        # 8. Evidence artifacts.
        evidence_entries: list[dict[str, Any]] = []
        if metadata.get("saved") and metadata.get("path"):
            evidence_entries.append(
                {
                    "target": str(metadata.get("target") or target or ""),
                    "path": str(metadata["path"]),
                }
            )
        raw_evidence = metadata.get("evidence")
        if isinstance(raw_evidence, Mapping) and raw_evidence.get("path"):
            evidence_entries.append(
                {
                    "target": str(raw_evidence.get("target") or target or ""),
                    "path": str(raw_evidence["path"]),
                }
            )
        elif isinstance(raw_evidence, list):
            for item in raw_evidence:
                if isinstance(item, Mapping) and item.get("path"):
                    evidence_entries.append(
                        {
                            "target": str(item.get("target") or target or ""),
                            "path": str(item["path"]),
                        }
                    )
        if evidence_entries:
            existing = state.learning.get("evidence")
            if not isinstance(existing, list):
                existing = []
                state.learning["evidence"] = existing
            known_paths = {
                str(item.get("path")) for item in existing if isinstance(item, Mapping)
            }
            for entry in evidence_entries:
                if entry["path"] and entry["path"] not in known_paths:
                    existing.append(entry)
                    known_paths.add(entry["path"])
                    info["evidence_added"].append(entry["path"])

        return info

    # -- main loop --------------------------------------------------------- #
    def run_engagement(self) -> dict[str, Any]:
        state = self.state
        brief = self.brief
        started_at = state.started_at
        status = "completed"

        with activate_policy(self._policy):
            self.bus.publish(
                Event(
                    EventType.ENGAGEMENT_STARTED,
                    source="orchestrator",
                    payload={
                        "engagement_id": self.engagement_id,
                        "name": brief.name,
                        "scope": list(brief.scope or []),
                    },
                )
            )
            if state.phase == EngagementPhase.INIT:
                old_phase = state.phase
                EngagementStateMachine.advance(state, None)
                self.bus.publish(
                    EventType.PHASE_CHANGED,
                    source="orchestrator",
                    payload={
                        "from": old_phase.value,
                        "to": state.phase.value,
                    },
                )

            while True:
                if state.phase in (EngagementPhase.REPORT, EngagementPhase.COMPLETE):
                    break
                if state.action_count >= brief.max_actions:
                    status = "budget_exhausted"
                    break

                options = self._build_options()
                if not options:
                    candidate = EngagementStateMachine.next_phase(state)
                    if candidate != state.phase:
                        old_phase = state.phase
                        EngagementStateMachine.advance(state, None)
                        self.bus.publish(
                            EventType.PHASE_CHANGED,
                            source="orchestrator",
                            payload={
                                "from": old_phase.value,
                                "to": state.phase.value,
                            },
                        )
                        continue
                    status = "no_options"
                    break

                weights = self.policy_learner.get_weights()
                ranked = self.decision_engine.rank_options(
                    options,
                    state,
                    experience_store=self.experience_store,
                    policy_weights=weights,
                )
                scored = [(option, breakdown.total) for option, breakdown in ranked]
                selected = self.exploration.select_action(scored)
                breakdown = next(
                    item_breakdown
                    for item_option, item_breakdown in ranked
                    if item_option is selected
                )
                phase_before = state.phase
                target = self._action_target(selected)
                state_signature = (
                    f"{phase_before.value}|assets={len(state.assets)}|"
                    f"compromises={len(state.compromises)}"
                )

                self.bus.publish(
                    EventType.DECISION_MADE,
                    source="orchestrator",
                    payload={
                        "action": selected.action,
                        "agent": selected.agent_name,
                        "target": target,
                        "score": breakdown.total,
                        "epsilon": self.exploration.epsilon,
                        "options_considered": len(options),
                    },
                )
                self.bus.publish(
                    EventType.AGENT_STARTED,
                    source="orchestrator",
                    payload={
                        "agent": selected.agent_name,
                        "action": selected.action,
                        "target": target,
                    },
                )

                result = self._execute(selected)
                self.bus.publish(
                    EventType.AGENT_COMPLETED,
                    source="orchestrator",
                    payload={
                        "agent": selected.agent_name,
                        "action": selected.action,
                        "target": target,
                        "status": _status_key(result.status),
                        "confidence": result.confidence,
                    },
                )

                discovered = self._apply_result(selected, result)
                status_key = _status_key(result.status)
                phase_after_apply = state.phase
                del phase_after_apply  # state machine below records transitions

                full_success = status_key in FULL_SUCCESS_VALUES
                partial_success = status_key in PARTIAL_SUCCESS_VALUES
                progress = 1.0 if full_success else (0.5 if partial_success else 0.0)
                crown_proximity = result.crown_jewel_proximity
                if any(
                    cid in {str(j) for j in brief.crown_jewels or []}
                    for cid in discovered["new_compromises"]
                ):
                    crown_proximity = max(crown_proximity, 1.0)
                reward = self.reward_system.calculate(
                    action=selected,
                    outcome=result.status,
                    findings_count=len(result.findings) + len(result.new_vulns),
                    progress_made=progress,
                    new_assets=len(discovered["new_assets"]),
                    new_vulns=discovered["new_vulns"],
                    credentials_found=bool(discovered["new_credentials"]),
                    crown_jewel_proximity=crown_proximity,
                )

                new_weights = self.policy_learner.update(
                    state_signature=state_signature,
                    action_taken=selected.action,
                    reward=reward,
                    options_considered=[option.action for option in options],
                    selected_breakdown=breakdown.criteria,
                )
                self.bus.publish(
                    EventType.POLICY_UPDATED,
                    source="policy_learner",
                    payload={
                        "reward": reward,
                        "weights": dict(new_weights),
                        "update_count": self.policy_learner.update_count,
                    },
                )

                action_key = self._action_key(selected)
                state.completed_actions.add(action_key)
                state.action_count += 1
                state.total_reward += reward

                self.experience_store.store(
                    {
                        "engagement_id": self.engagement_id,
                        "state_signature": state_signature,
                        "action": selected.action,
                        "agent": selected.agent_name,
                        "target": target,
                        "phase": phase_before.value,
                        "outcome": status_key,
                        "status": status_key,
                        "reward": reward,
                        "selected_score": breakdown.total,
                        "selected_breakdown": dict(breakdown.criteria),
                        "breakdown_raw": dict(breakdown.raw),
                        "options_considered": len(options),
                        "confidence": result.confidence,
                    }
                )
                self.bus.publish(
                    EventType.EXPERIENCE_STORED,
                    source="orchestrator",
                    payload={
                        "action": selected.action,
                        "reward": reward,
                        "experience_count": self.experience_store.count(),
                    },
                )

                self.exploration.decay_exploration()
                state.learning.update(
                    {
                        "epsilon": self.exploration.epsilon,
                        "policy_weights": self.policy_learner.get_weights(),
                        "experience_count": self.experience_store.count(),
                    }
                )
                state.decision_log.append(
                    {
                        "action": selected.action,
                        "agent": selected.agent_name,
                        "target": target,
                        "phase": phase_before.value,
                        "status": status_key,
                        "reward": reward,
                        "score": breakdown.total,
                        "confidence": result.confidence,
                        "options_considered": len(options),
                        "breakdown": dict(breakdown.criteria),
                    }
                )

                self.bus.publish(
                    EventType.ACTION_EXECUTED,
                    source="orchestrator",
                    payload={
                        "action": selected.action,
                        "target": target,
                        "status": status_key,
                        "reward": reward,
                        "action_count": state.action_count,
                    },
                )
                for asset_id in discovered["new_assets"]:
                    self.bus.publish(
                        EventType.ASSET_DISCOVERED,
                        source=selected.agent_name,
                        payload={"asset": asset_id},
                    )
                if discovered["new_vulns"]:
                    self.bus.publish(
                        EventType.VULNERABILITY_FOUND,
                        source=selected.agent_name,
                        payload={
                            "target": target,
                            "count": discovered["new_vulns"],
                        },
                    )
                if discovered["new_credentials"]:
                    self.bus.publish(
                        EventType.CREDENTIAL_FOUND,
                        source=selected.agent_name,
                        payload={
                            "target": target,
                            "count": discovered["new_credentials"],
                        },
                    )
                for asset_id in discovered["new_compromises"]:
                    self.bus.publish(
                        EventType.COMPROMISE_ACHIEVED,
                        source=selected.agent_name,
                        payload={"asset_id": asset_id},
                    )
                if discovered["attack_paths_updated"]:
                    self.bus.publish(
                        EventType.ATTACK_PATH_FOUND,
                        source="attack_path",
                        payload={
                            "count": len(state.attack_paths),
                            "crown_jewels": [
                                path.get("crown_jewel") for path in state.attack_paths
                            ],
                        },
                    )

                old_phase = state.phase
                new_phase = EngagementStateMachine.advance(state, result)
                if new_phase != old_phase:
                    self.bus.publish(
                        EventType.PHASE_CHANGED,
                        source="orchestrator",
                        payload={
                            "from": old_phase.value,
                            "to": new_phase.value,
                        },
                    )

                self.state_sync.update(
                    {
                        "phase": state.phase.value,
                        "action_count": state.action_count,
                        "total_reward": state.total_reward,
                        "assets": sorted(state.assets),
                        "compromises": len(state.compromises),
                        "attack_paths": len(state.attack_paths),
                        "learning": state.learning,
                    }
                )

            return self._finalize(status, started_at)

    # -- finalization ------------------------------------------------------ #
    def _finalize(self, status: str, started_at: str) -> dict[str, Any]:
        state = self.state
        brief = self.brief
        now = datetime.now(UTC).isoformat()
        state.phase = EngagementPhase.COMPLETE
        state.learning.update(
            {
                "epsilon": self.exploration.epsilon,
                "policy_weights": self.policy_learner.get_weights(),
                "experience_count": self.experience_store.count(),
            }
        )

        markdown = render_report_markdown(
            state,
            extra={"engagement_id": self.engagement_id, "status": status},
        )
        report_dir = Path(brief.report_dir or "./reports")
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path = report_dir / f"{self.engagement_id}_report.md"
        report_path.write_text(markdown, encoding="utf-8")
        state.report_markdown = markdown
        state.report = {
            "engagement_id": self.engagement_id,
            "status": status,
            "path": str(report_path),
            "generated_at": now,
        }

        crown_jewels = [str(j) for j in brief.crown_jewels or []]
        crown_compromises = sorted(
            {
                str(c.get("asset_id"))
                for c in state.compromises
                if str(c.get("asset_id")) in crown_jewels
            }
        )
        vulnerabilities = [
            finding
            for finding in state.findings
            if str(finding.get("type") or "").lower() == "vulnerability"
        ]
        summary = {
            "engagement_id": self.engagement_id,
            "name": brief.name,
            "status": status,
            "phase": state.phase.value,
            "started_at": started_at,
            "completed_at": now,
            "saved_at": now,
            "action_count": state.action_count,
            "total_reward": state.total_reward,
            "initial_weights": dict(self.initial_weights),
            "weights": self.policy_learner.get_weights(),
            "experience_count": self.experience_store.count(),
            "report_path": str(report_path),
            "report_markdown": markdown,
            "summary": {
                "assets": len(state.assets),
                "compromises": len(state.compromises),
                "crown_jewel_compromises": crown_compromises,
                "vulnerabilities": len(vulnerabilities),
                "credentials": len(state.credentials),
                "attack_paths": len(state.attack_paths),
                "relationships": len(state.relationships),
                "completed_actions": len(state.completed_actions),
                "findings": len(state.findings),
            },
        }

        self.state_sync.update(
            {
                "phase": state.phase.value,
                "report": state.report,
                "learning": state.learning,
            }
        )
        try:
            self.repository.save_findings(self.engagement_id, state.findings)
        finally:
            self.repository.save_run(summary)

        self.bus.publish(
            EventType.REPORT_GENERATED,
            source="reporting",
            payload={
                "engagement_id": self.engagement_id,
                "report_path": str(report_path),
                "status": status,
            },
        )
        self.bus.publish(
            EventType.ENGAGEMENT_COMPLETED,
            source="orchestrator",
            payload={
                "engagement_id": self.engagement_id,
                "status": status,
                "phase": state.phase.value,
                "action_count": state.action_count,
                "total_reward": state.total_reward,
            },
        )
        return summary
