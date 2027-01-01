# Offensive Multi-Agent Security System — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Set up the complete ADK-based autonomous offensive security multi-agent system with a self-improving decision model, safety gates, offline execution, persistence, and tests.

**Architecture:** `offensive_multiagent/` holds core orchestration, ADK agents, decision model, knowledge base, tools, communication, config, and persistence. `app/agent.py` re-exports the ADK `root_agent` and `app = App(...)` required by the scaffold. A deterministic offline backend makes the entire loop runnable without tools, network, or credentials; `AdkAgentExecutor` runs the same loop through ADK sub-agents.

**Tech Stack:** Python 3.11+, Google ADK 2.x (`google-adk>=2.12`), NetworkX, PyYAML, stdlib `sqlite3`, pytest.

**Spec:** `docs/superpowers/specs/2027-01-01-offensive-multiagent-design.md`

## Global Constraints

- Authorized engagements only. Default config: `authorization.confirmed: false`, `tools.live_execution: false`.
- Live tools require `authorized AND live_tools AND in-scope target AND allowlisted binary`.
- `app/` must remain the agents-cli agent directory; `app.name == "app"`; manifest `root_agent_name == "offensive_security_orchestrator"`.
- Model stays `gemini-3.8-flash` unless `OFFENSIVE_MODEL` is set.
- Python tests must not call an LLM or real security tool.
- Use `uv run pytest` for verification.

## Review Focus

- Out-of-scope URL/IP/domain/wildcard/exclusion must be blocked before any command.
- Missing authorization/live flags must produce dry-run only (no subprocess).
- Empty scope/assets, unknown crown jewels, malformed experience JSON must not crash.
- Budget exhaustion/no options must terminate and still produce a report.
- Repeated actions must not loop forever; completed actions are tracked.

---

### Task 1: Core models, config, and safety policy

**Files:**
- Create: `offensive_multiagent/__init__.py`, `offensive_multiagent/core/__init__.py`, `core/models.py`, `core/engagement_manager.py`, `config/engagement_config.yaml`, `config/decision_weights.yaml`, `config/tool_registry.yaml`, `config/__init__.py`
- Create: `offensive_multiagent/tools/__init__.py`, `tools/safety.py`
- Test: `tests/unit/test_safety.py`, `tests/unit/test_config.py`

**Interfaces:**
- `EngagementBrief(name, scope, crown_jewels, out_of_scope=[], max_actions=500, time_limit_hours=8.0, stealth_mode=False, authorized=False, live_tools=False, allowed_tools=[], experience_dir="./experience_data", evidence_dir="./evidence", report_dir="./reports", db_path="./data/engagements.db")`
- `ScopePolicy(scope, out_of_scope, authorized, live_tools, allowed_binaries)` → `target_in_scope(target) -> bool`, `validate(target) -> (bool, reason)`
- `load_brief(config_path) -> EngagementBrief`
- `run_command(cmd, tool_name, target, timeout=120) -> dict` — dry-run unless authorized+live+in-scope+binary present.
- Tests: CIDR/domain/wildcard/URL with port in scope; out-of-scope override; live disabled → `dry_run` and no subprocess; live enabled+mock binary+in-scope → runs; excluded target blocked.

### Task 2: Decision model

**Files:**
- Create: `decision_model/__init__.py`, `scoring_matrix.py`, `decision_engine.py`, `reward_system.py`, `experience_store.py`, `policy_learner.py`, `exploration_strategy.py`
- Test: `tests/unit/test_decision_model.py`, `tests/unit/test_experience_store.py`

**Interfaces:**
- `ScoringMatrix(weights)` with `normalize()`, `score(criterion_scores) -> float`.
- `DecisionEngine.score(action, state, experience_store, policy_weights=None) -> float`, `get_score_breakdown(...) -> ScoreBreakdown`.
- `RewardSystem.calculate(action, outcome=None, findings_count=0, progress_made=0.0, new_assets=0, new_vulns=0, credentials_found=False, crown_jewel_proximity=0.0) -> float`.
- `ExperienceStore(engagement_id, storage_path)` with `store`, `recall`, `get_tool_performance`, `load_all`, `load_historical`, `get_statistics`, `decay_old_experiences`.
- `PolicyLearner(learning_rate=0.1)` with `update(state_signature, action_taken, reward, options_considered=None, selected_breakdown=None)`, `get_weights`, `initialize_from_history`, `should_adjust_weights`.
- `ExplorationStrategy` with modes `greedy`, `epsilon_greedy`, `softmax`, `thompson`, injectable RNG, `select_action`, `decay_exploration`.
- Tests: weights sum to 1 after update and stay within bounds; positive reward raises weight of high-scoring criteria; exploration strategies choose valid option; persistence round-trip; corrupt JSON tolerated; reward clamping/bonuses.

### Task 3: Knowledge base and graph tools

**Files:**
- Create: `knowledge_base/__init__.py`, `vuln_db.py`, `target_profiler.py`, `tool_registry.py`, `pattern_library.py`
- Create: `tools/graph_tools.py`, `tools/attack_path_tools.py`, `tools/network_tools.py`
- Test: `tests/unit/test_graph_tools.py`, `tests/unit/test_knowledge_base.py`

**Interfaces:**
- `build_attack_graph(assets, relationships) -> dict`
- `find_attack_paths(assets, relationships, entry_points, crown_jewels) -> dict`
- `find_shortest_path_to_crown_jewel(assets, relationships, entry_point, crown_jewels) -> dict`
- `identify_pivot_points(assets, relationships) -> dict`
- `map_lateral_movement(compromised_hosts, credentials_found) -> dict`
- `calculate_attack_likelihood(path, assets) -> dict`
- `calculate_asset_importance(assets, relationships) -> dict`
- `lookup_cves(service, version) -> list[dict]`, `get_tool_metadata(tool_name) -> dict|None`
- Tests: shortest path ranking, no path handling, empty graph, empty path likelihood, pivot ordering, vuln lookup, registry load.

### Task 4: Guarded tool wrappers

**Files:**
- Create: `tools/recon_tools.py`, `tools/web_recon_tools.py`, `tools/vuln_scan_tools.py`, `tools/nmap_tools.py`, `tools/exploit_tools.py`, `tools/ad_discovery_tools.py`, `tools/guardrails.py`
- Test: `tests/unit/test_tools.py`, `tests/unit/test_guardrails.py`

**Interfaces:**
- All tools return JSON-safe dicts with `status`; dry-run returns `planned_command` or `planned_request`.
- Scope-required functions validate target/domain/URL before doing anything.
- `scope_guard(tool, args, tool_context) -> dict|None` returns `{"error": ...}` to block.
- Tests: dry-run never calls `subprocess.run`; out-of-scope target blocked; invalid port string rejected; guard returns error for out-of-scope/unauthorized target and `None` for in-scope/no-target graph tool.

### Task 5: Communication + persistence

**Files:**
- Create: `communication/__init__.py`, `event_types.py`, `message_bus.py`, `state_sync.py`
- Create: `persistence/__init__.py`, `migrations.py`, `database.py`, `models.py`
- Test: `tests/unit/test_communication_persistence.py`

**Interfaces:**
- `MessageBus.publish(event)`, `subscribe(event_type, handler)`, `history`.
- `StateSync` snapshot/update/export.
- `EngagementRepository(db_path)` with `save_run(summary)`, `save_findings(engagement_id, findings)`, `get_run(engagement_id)`; SQLite schema created via `migrate`.
- Tests: publish/subscribe, snapshot isolation, DB save/read round-trip, idempotent migrations.

### Task 6: ADK agents + orchestrator + execution backends

**Files:**
- Create: `agents/__init__.py`, `recon_agent.py`, `exploit_agent.py`, `attack_path_agent.py`, `reporting_agent.py`
- Create: `core/state_machine.py`, `core/executor.py`, `core/orchestrator.py`, `core/adk_runtime.py`
- Modify: `app/agent.py`, `app/fast_api_app.py`, `agents-cli-manifest.yaml`
- Test: `tests/unit/test_agents.py`, `tests/unit/test_orchestrator.py`

**Interfaces:**
- `build_recon_agent(model=None)`, etc. Return `LlmAgent` with correct name/tools/`before_tool_callback`.
- `build_root_agent(model=None)`, `build_app()`; module-level `root_agent`, `app`.
- `OfflineExecutor.execute(decision, state) -> AgentResult`; `AdkAgentExecutor` async same interface.
- `OffensiveOrchestrator(brief, executor=None, experience_store=None, repository=None, ...)`; `run_engagement() -> dict`.
- `EngagementStateMachine.advance(state, result) -> EngagementPhase`.
- Tests: agent tree names/sub_agents/tools; root model default; offline end-to-end reaches COMPLETE with report, compromises, positive reward, experience stored, weights normalized; budget exhaustion ends with report; repeated run adapts weights.

### Task 7: CLI, docs, config, verification

**Files:**
- Create: `main.py`, `README.md` (replace scaffold text), `docs/architecture.md`, update `AGENTS.md`, `.gitignore`
- Modify: `pyproject.toml` (add `networkx`, `pyyaml`)
- Test: full suite.

**Steps:** implement `main.py --mode offline|adk`; document HLD/LLD/decision model/safety/usage; add ignores for generated artifacts; run `uv sync`, `uv run pytest`, `agents-cli info`, and offline `uv run python main.py --config ... --mode offline`; inspect output files; report uncovered live/eval steps honestly.
