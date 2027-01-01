# Architecture

This document describes the implemented architecture of the Autonomous Multi-Agent Offensive Security System. It complements the design specification in `docs/superpowers/specs/2027-01-01-offensive-multiagent-design.md`.

## 1. High-Level Overview

The system has two cooperating layers:

1. **ADK agent layer** — a root orchestrator agent with four specialist sub-agents (`recon_agent`, `exploit_agent`, `attack_path_agent`, `reporting_agent`), each an `LlmAgent` from Google ADK 2.x with a common `scope_guard` `before_tool_callback`. Tool functions are shared with the rest of the system.
2. **Orchestration and decision layer** — `OffensiveOrchestrator` runs a phase-driven loop. In each step it generates candidate actions from shared state, scores them with an adaptive multi-criteria `DecisionEngine`, selects one with an `ExplorationStrategy`, executes it through an `Executor`, applies the structured result to shared state, computes a reward, updates policy weights, stores an experience record, persists findings, and emits events.

Execution backends are pluggable behind a single `execute(decision, state) -> AgentResult` contract:

| Backend | Behavior | Use |
| --- | --- | --- |
| `OfflineExecutor` | Deterministic, network-free, subprocess-free simulation of lab hosts | Default CLI mode; tests; demos without credentials |
| `AdkAgentExecutor` | Delegates each action to the matching ADK specialist via `Runner.run_async`, parses its JSON result | Live/LLM mode (`--mode adk`) |

## 2. Module Map

```
offensive_multiagent/
├── core/
│   ├── models.py             EngagementBrief, EngagementState, DecisionOption,
│   │                         AgentResult, ActionOutcome, EngagementPhase
│   ├── engagement_manager.py slugify(), load_brief() from YAML
│   ├── state_machine.py      ALLOWED_TRANSITIONS, next_phase/advance, completion predicates
│   ├── executor.py           OfflineExecutor, AdkAgentExecutor
│   ├── orchestrator.py       OffensiveOrchestrator (main loop, result application, finalization)
│   └── adk_runtime.py        build_root_agent(), build_app(), module-level root_agent/app
├── agents/
│   ├── base.py               DEFAULT_MODEL, resolve_model()
│   ├── recon_agent.py        build_recon_agent()  (11 recon/CVE tools)
│   ├── exploit_agent.py      build_exploit_agent() (12 exploitation/AD/proof tools)
│   ├── attack_path_agent.py  build_attack_path_agent() (7 graph/path tools)
│   └── reporting_agent.py    build_reporting_agent() (no tools) + render_report_markdown()
├── decision_model/
│   ├── decision_engine.py    DecisionEngine.rank_options() weighted score + breakdown
│   ├── scoring_matrix.py     CRITERIA, DEFAULT_WEIGHTS, project_weights()
│   ├── experience_store.py   JSON experience persistence, load_all/historical, tool performance
│   ├── policy_learner.py     PolicyLearner (bounded weight updates, history replay)
│   ├── reward_system.py      RewardSystem.calculate()
│   └── exploration_strategy.py greedy / epsilon_greedy / softmax / thompson
├── tools/
│   ├── safety.py             ScopePolicy, activate_policy, get_active_policy, run_command,
│   │                         check_live_gate, http_get, target scope validation
│   ├── guardrails.py         scope_guard (ADK before_tool_callback)
│   ├── recon_tools.py        scan_ports, scan_subdomains, detect_services, web recon, ...
│   ├── exploit_tools.py      SQLi/XSS/brute-force/exploit wrappers, capture_flag_or_proof, AD
│   └── attack_path_tools.py  NetworkX graph build / paths / pivots / lateral movement / scoring
├── knowledge_base/
│   ├── vuln_db.py            lookup_cves(service, version) offline CVE lookup
│   └── tool_registry.py      tool metadata (reliability, stealth, agent assignment)
├── communication/
│   ├── event_types.py        EventType enum + Event dataclass
│   ├── message_bus.py        MessageBus (subscribe/publish/history)
│   └── state_sync.py         StateSync + engagement_to_dict()
├── persistence/
│   ├── migrations.py         forward-only SQLite schema migrations (runs, findings)
│   └── database.py           EngagementRepository (save_run/get_run/list_runs/findings)
└── config/
    ├── __init__.py           DEFAULT_CONFIG_PATH, load_yaml()
    ├── engagement_config.yaml
    └── decision_weights.yaml
```

`main.py` is the CLI entry point; `app/agent.py` re-exports `root_agent`/`app` for ADK tooling; `app/fast_api_app.py` serves the FastAPI/A2A backend.

## 3. Shared State and Models

- **`EngagementBrief`** — engagement metadata and guardrails: `name`, `client`, `scope`, `out_of_scope`, `crown_jewels`, `max_actions`, `time_limit_hours`, `stealth_mode`, `authorized`, `live_tools`, `allowed_binaries`, persistence paths, `model`, `decision_config`.
- **`EngagementState`** — mutable shared state: `assets` (host → services/ports/technologies/flags), `relationships`, `compromises`, `attack_graph`, `attack_paths`, `findings`, `credentials`, `decision_log`, `completed_actions`, `action_count`, `total_reward`, `learning` (policy weights, epsilon, experience count, evidence, pivots, lateral movement, shortest paths, asset importance), `report`, `report_markdown`, `started_at`.
- **`DecisionOption`** — `action`, `agent_name`, `context`, `description`; context carries tool metadata (`tool`, `reliability`, `detection_risk`) merged with action parameters.
- **`AgentResult`** — structured executor return: `status` (`full_success`/`partial_success`/`no_progress`/`failure`), `findings`, `new_assets`, `new_vulns`, `credentials_found`, `relationships`, `suggestions`, `confidence`, `crown_jewel_proximity`, `metadata` (asset updates, compromises, graph outputs, evidence paths, raw tool output).
- **`ActionOutcome`**, **`EngagementPhase`** — enums for statuses and phases.

## 4. Engagement Lifecycle

```
INIT ──► RECON ──► ANALYZE ──► EXPLOIT ──► MAP_PATHS ──► ITERATE ──► REPORT ──► COMPLETE
                                        │                  │
                                        └──── skip when ───┘
                                              no reachable crown jewel
```

Transitions are defined in `core/state_machine.py` and validated on every advance. Budget exhaustion or a phase with no available options ends the loop early; finalization always renders the report, saves the run and findings, and emits `report_generated` + `engagement_completed`.

### Phase candidate generation (`OffensiveOrchestrator._build_options`)

| Phase | Candidate actions |
| --- | --- |
| **RECON** | `scan_subdomains` per in-scope root domain; `scan_ports` per unscanned asset |
| **ANALYZE** | `check_vulnerabilities` per service/technology-bearing asset not yet analyzed; `extract_tech_stack` per web asset not yet fingerprinted; `build_attack_graph` once |
| **EXPLOIT** | Controlled exploitation of every non-crown service/technology asset not yet compromised (`run_exploit` for web assets, `brute_force_login` otherwise) |
| **MAP_PATHS** | `build_attack_graph`, `find_attack_paths`, `identify_pivot_points`, `map_lateral_movement`, `calculate_asset_importance`; `find_shortest_path_to_crown_jewel:<entry>` per entry point |
| **ITERATE** | For every crown jewel reachable from a compromised entry: uncontrolled compromise if needed, then `capture_flag_or_proof:<jewel>` |

Completion predicates:

- **RECON complete** — every in-scope domain's subdomain scan ran and every discovered asset is scanned.
- **ANALYZE complete** — web assets have `tech_analyzed`, service-bearing assets have `analyzed`, and `build_attack_graph` ran.
- **EXPLOIT complete** — every non-crown service/technology asset is compromised (crown jewels are reserved for the ITERATE phase).
- **MAP_PATHS complete** — required graph actions ran, a shortest-path analysis exists per entry point, and attack paths were enumerated (when assets exist).
- **ITERATE complete** — all reachable crown jewels are compromised and have captured proof.

## 5. Decision, Learning, and Reward Loop

For each loop iteration:

1. **Generate options** for the current phase from shared state.
2. **Score** each option with `DecisionEngine.rank_options`. The score combines the six criteria — `success_probability`, `impact_score`, `effort_cost` (lower is better), `exploration_bonus`, `detection_risk` (lower is better), `tool_reliability` — using the current policy weights, normalized via `project_weights` with bounds `[0.02, 0.5]`, adjusted by historical tool performance from `ExperienceStore`. Each option gets a full `ScoreBreakdown` (`criteria`, `raw`, `total`).
3. **Select** via `ExplorationStrategy`: `greedy`, `epsilon_greedy` (default), `softmax`, or `thompson`. Each step calls `decay_exploration()`.
4. **Execute** via the configured backend.
5. **Apply result** to shared state: merge newly discovered in-scope assets, asset updates (ports/services/technologies/versions/flags), vulnerabilities/findings (deduplicated), compromises (with findings), in-scope credentials, relationships between known in-scope assets, attack graph/paths (paths restricted to known assets), pivots/lateral movement/importance/shortest paths in `state.learning`, and evidence entries.
6. **Reward** with `RewardSystem.calculate(action, outcome, findings_count, progress_made, new_assets, new_vulns, credentials_found, crown_jewel_proximity)`.
7. **Policy update** via `PolicyLearner.update(state_signature, action_taken, reward, options_considered, selected_breakdown)`; weights stay bounded and normalized. The updated weights feed the next ranking.
8. **Store experience** in `<experience_dir>/<engagement-slug>_experiences.json` with state signature, action, agent, target, phase, outcome, reward, selected score/breakdown, options considered, confidence.
9. **Log, publish, advance**: append to `state.decision_log`, publish events on the `MessageBus`, update `StateSync`, then `EngagementStateMachine.advance`.

On startup, the orchestrator loads its own prior experience records and historical experiences and calls `PolicyLearner.initialize_from_history(...)` so repeated runs start from previously learned weights (persistent learning). Corrupt experience files are tolerated and never block a run.

## 6. Agents and Tools

`core/adk_runtime.py` builds the ADK tree:

- **Root**: `offensive_security_orchestrator` (instruction covering scope/authorization, least-intrusive actions, phase order, evidence, honest failure reporting; `sub_agents` = the four specialists; `before_tool_callback=scope_guard`).
- **Model**: `resolve_model(explicit)` → `OFFENSIVE_MODEL` env var → `gemini-3.8-flash`.
- **Specialists** are constructed with the root's resolved model so the whole tree shares one model.
- **`app = App(name="app", root_agent=root_agent)`** is re-exported by `app/agent.py`.

Tool groups:

- **Recon** — `scan_ports`, `detect_services`, `os_fingerprint`, `scan_subdomains`, `crawl_website`, `discover_endpoints`, `extract_tech_stack`, `grab_headers`, `check_vulnerabilities`, `fingerprint_cms`, `check_ssl_tls`.
- **Exploitation** — `test_sql_injection`, `brute_force_login`, `test_xss`, `check_command_injection`, `test_file_inclusion`, `run_exploit`, `capture_flag_or_proof`, `enum_users`, `enum_shares`, `enum_group_policies`, `test_password_reuse`, `check_privilege_escalation`.
- **Attack path** — `build_attack_graph`, `find_attack_paths`, `find_shortest_path_to_crown_jewel`, `identify_pivot_points`, `map_lateral_movement`, `calculate_attack_likelihood`, `calculate_asset_importance`.
- **Reporting** — no tools; deterministic `render_report_markdown(state, extra)` renders Markdown from shared state only, redacting credential passwords.

### Safety enforcement

- `ScopePolicy.validate(target)` checks out-of-scope exclusions first, then scope allow rules (CIDR, exact host, wildcard `*.domain`, root domain). It also blocks malformed targets.
- `ScopePolicy.live_execution_allowed` requires scope validity, `authorized`, and `live_tools`; out-of-scope targets always report `blocked`.
- `activate_policy(policy)` installs a `ContextVar`; tools and `scope_guard` read only the active policy. The guardrail blocks malformed/out-of-scope targets and denies live-capable/unknown tools with a target unless authorized + live; read-only tools without targets pass.
- `run_command` enforces the binary allowlist and runs with `shell=False`; live commands require `authorized` + `live_tools` + in-scope target.
- HTTP tools require `check_live_gate` and re-validate redirect targets.
- Active plug-in probes return `unavailable` in live mode when no bundled plugin exists; `test_xss` performs a live GET only in live mode.
- `OfflineExecutor` never opens sockets, never spawns processes, and derives a `ScopePolicy` from the brief for every action. Out-of-scope actions fail immediately.

## 7. Execution Backends

### `OfflineExecutor`

Deterministic lab profiles keyed by hostname prefix (`dc`, `fileserver`, `crm-db`, `app`, `api`, `mail`, `vpn`, `wiki`, generic fallback) supply ports, services, technologies, OS guess, vuln hints, criticality, and a simulated credential. Behavior per action:

- `scan_subdomains` discovers `app/api/mail/vpn/wiki.<domain>` plus configured in-scope crown jewels under that domain.
- `scan_ports` returns profile data via `metadata["asset_updates"]` (including `scanned: True`).
- `check_vulnerabilities` consults the offline CVE database and returns structured vulnerabilities.
- Exploitation marks the asset compromised, emits simulated credentials, and creates relationships toward crown jewels.
- `capture_flag_or_proof` writes `proof_<slug>_<timestamp>.json` through the guarded tool into the evidence directory.

### `AdkAgentExecutor`

- Resolves the specialist agent from the decision's `agent_name` (maps `recon`/`exploit`/`attack_path`/`reporting` to the corresponding sub-agent; unknown falls back to root).
- Builds a structured prompt with the action, target, description, context, and a redacted state summary; instructs the agent to finish with a single JSON object.
- Sends it via `Runner.run_async` (lazy default `Runner` per agent with `InMemorySessionService` and `auto_create_session=True`, or an injected runner for tests).
- Parses fenced or plain JSON into `AgentResult`; malformed output becomes `no_progress` with `raw_output`; runner exceptions become `failure` with the exception in `raw_output`/`metadata`.

### CLI (`main.py`)

- `--mode offline|adk` (default offline), `--config <yaml>`, `--model <name>` (adk only), `--json`.
- `build_executor(mode, model=...)` returns the backend; ADK mode defaults to the engagement's configured model.
- Loads the brief via `load_brief()`, runs `OffensiveOrchestrator.run_engagement()`, prints a human summary or JSON (without `report_markdown`), and returns non-zero with a clean stderr message on missing config or runtime errors.

## 8. Persistence, Communication, and Reporting

- **Experience store** — JSON list per engagement under `<experience_dir>/<slug>_experiences.json`; records accumulate across runs of the same engagement (`experience_count` is cumulative while `action_count` counts the current run's actions); malformed files are treated as empty.
- **Repository** — SQLite (`<db_path>`) with idempotent forward migrations; `save_run(summary)` upserts engagement run metadata, weights, and summary; `save_findings(engagement_id, findings)` replaces findings for the run.
- **Evidence** — local JSON proof files in `<evidence_dir>`; paths recorded in `state.learning["evidence"]` and the report.
- **MessageBus** — synchronous pub/sub with history; event types include engagement/phase lifecycle, decisions, agent start/complete, action executed, discoveries (asset, vulnerability, credential, compromise, attack path), policy updated, experience stored, report generated, engagement completed. The orchestrator exposes its bus as `orchestrator.bus` for subscribers and tests.
- **Report** — `render_report_markdown` produces sections: header metadata, Executive Summary, Scope, Assets, Compromises, Vulnerabilities, Credentials (redacted), Attack Paths, Pivots and Lateral Movement, Evidence, Decision & Learning Summary, Notes and Limitations. Written to `<report_dir>/<slug>_report.md`.
- **Summary** — `run_engagement()` returns `engagement_id`, `name`, `phase`, `status` (`completed` / `budget_exhausted` / `no_options`), `action_count`, `total_reward`, `summary` (assets, compromises, crown_jewel_compromises, vulnerabilities, credentials, attack_paths, relationships, completed_actions, findings), `report_path`, `report_markdown`, `experience_count`, `weights`, `initial_weights`, timestamps.

## 9. Configuration

`offensive_multiagent/config/engagement_config.yaml` holds the demo lab engagement. `load_brief()` applies restrictive defaults when optional sections are missing (unauthorized, dry-run only, default binary allowlist, default persistence paths, default model `gemini-3.8-flash`). `decision_model` keys map directly to orchestrator/policy/exploration constructor settings (`initial_epsilon`, `epsilon_min`, `epsilon_decay`, `exploration_mode`, `learning_rate`, `initial_weights`, optional `temperature`/`temperature_decay`).

## 10. Extending

- **New tools**: implement in `offensive_multiagent/tools/`, register metadata in `knowledge_base/tool_registry.py`, wire into the relevant specialist builder and (if used by the autonomous loop) into `OffensiveOrchestrator._build_options` + `OfflineExecutor`/prompt schema.
- **New decision criteria**: extend `CRITERIA`/`DEFAULT_WEIGHTS` in `scoring_matrix.py` and the breakdown computation in `decision_engine.py`; `PolicyLearner` bounds adapt automatically.
- **New phases/transitions**: update `EngagementPhase` in models, `ALLOWED_TRANSITIONS` and completion predicates in `state_machine.py`, and option generation/finalization in `orchestrator.py`.
- **Full LLM evaluation**: configure `GEMINI_API_KEY` or GCP ADC in `.env`, update `tests/eval/datasets/` with engagement-specific prompts, then run `agents-cli eval run`.
