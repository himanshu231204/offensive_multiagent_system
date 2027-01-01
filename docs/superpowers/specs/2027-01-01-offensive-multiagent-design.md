# Offensive Multi-Agent Security System — Design

**Date:** 2027-01-01
**Status:** Approved by the supplied user specification and the instruction to set it up in this folder.
**Scope:** Authorized security engagements only.

## Intent

Build an autonomous, self-improving multi-agent system on Google ADK that can coordinate
reconnaissance, exploitation testing, attack-path analysis, and reporting for an authorized
engagement. The system must improve its action-selection policy across runs by storing
(state, action, reward) experiences and adapting decision weights.

## Goals

- Expose four specialist ADK agents plus a root orchestrator: recon, exploitation, attack path,
  and reporting.
- Implement a multi-criteria decision engine with adaptive weights, exploration/exploitation
  control, reward calculation, experience persistence, and policy learning.
- Provide a phase-based engagement state machine and shared engagement state.
- Wrap common security tools with consistent typed tool interfaces.
- Include a deterministic offline mode that runs end-to-end without external binaries, network
  access, or model credentials.
- Gate every live/offensive action behind an explicit authorization flag, live-execution flag,
  and scope validation (CIDR, domain, wildcard, URL host).
- Preserve the `agents-cli` scaffold: `app/` exposes `root_agent` and `app = App(...)`, with
  deployment/A2A/serving files intact.

## Non-Goals / Anti-Goals

- No default live exploitation. Default configuration is dry-run and unauthorized.
- No denial-of-service, destructive actions, or out-of-scope targets.
- No automatic exploit code generation or arbitrary shell execution from model output.
- No deployment to Google Cloud in this setup (no credentials were supplied).

## Key Decisions

1. **ADK runtime:** Current scaffold (`google-adk>=2.12`, ADK 2.x): `App`, `Runner(app=...)`,
   `LlmAgent`, and `gemini-3.8-flash` from the checker-approved scaffold. The older
   `gemini-2.0-flash` / `Runner(agent=...)` examples in the supplied design are updated.
2. **Package layout:** All application logic lives in `offensive_multiagent/` with the layers
   from the supplied LLD. `app/agent.py` is the thin ADK entrypoint and re-exports `root_agent`
   and `app`.
3. **Two execution modes:**
   - `offline` (default): a deterministic simulation backend exercises the full orchestration,
     learning, attack-path, reporting, and persistence loop without network or LLM calls.
   - `adk`: the same orchestrator loop delegates each selected action to the matching ADK
     sub-agent through a `Runner`, parsing structured results.
4. **Decision model:** Six weighted criteria (`success_probability`, `impact_score`,
   `effort_cost`, `exploration_bonus`, `detection_risk`, `tool_reliability`) plus
   `ScoringMatrix`; adaptive weights bounded and normalized; exploration strategies include
   greedy, epsilon-greedy, softmax, and Thompson sampling.
5. **Learning:** Per-engagement and cross-engagement JSON experience files; online policy
   weight updates toward criteria that score highly on positively rewarded actions.
6. **Safety:** `ScopePolicy` + ContextVar-backed active policy; all live commands go through
   `run_command`, which requires `authorized and live_tools`, an in-scope target, and an
   allowlisted binary. ADK `before_tool_callback` blocks out-of-scope or unauthorized calls
   before tool execution.
7. **Persistence:** JSON for experiences/evidence/reports; SQLite for engagement run records
   and findings (stdlib `sqlite3`, no ORM dependency).

## Architecture (HLD)

```
Presentation      main.py CLI / app/fast_api_app.py / ADK playground
Agent Layer       Root orchestrator -> Recon, Exploitation, Attack Path, Reporting agents
Core Layer        OffensiveOrchestrator, state machine, executor (offline | ADK)
Decision Layer    DecisionEngine, ScoringMatrix, RewardSystem, ExperienceStore,
                  PolicyLearner, ExplorationStrategy
Knowledge Layer   vuln_db, target_profiler, tool_registry, pattern_library
Communication     MessageBus, StateSync, event types
Tool Layer        recon/exploit/AD/network/graph tools + ScopePolicy/run_command guard
Persistence       SQLite repository + JSON experience/evidence/report artifacts
```

## Low-Level Module Map

- `offensive_multiagent/core/models.py` — enums and dataclasses (`EngagementBrief`,
  `EngagementState`, `AgentResult`, `DecisionOption`, phases/outcomes).
- `core/orchestrator.py` — `OffensiveOrchestrator`: option generation, decision selection,
  execution, state update, reward, store, learn, report.
- `core/state_machine.py` — allowed phase transitions and advance rules.
- `core/engagement_manager.py` — YAML config → `EngagementBrief`; report persistence.
- `core/executor.py` — `OfflineExecutor` and `AdkAgentExecutor`.
- `core/adk_runtime.py` — ADK agent tree, `root_agent`, `app`.
- `agents/*.py` — four `LlmAgent` builders with instructions and scoped tools.
- `decision_model/*.py` — criteria scoring, matrix, exploration, rewards, experience, policy.
- `knowledge_base/*.py` — static CVE hints, target profiling, tool metadata, attack patterns.
- `tools/*.py` — typed wrappers returning JSON-safe dicts; all live commands guarded.
- `communication/*.py` — event definitions, in-process publish/subscribe bus, state snapshots.
- `persistence/*.py` — SQLite schema migration and repository.
- `config/*.yaml` — engagement, decision weights, tool registry.
- `main.py` — CLI entrypoint; offline by default.
- `app/agent.py` — re-exports ADK `root_agent` and `app` for `agents-cli`.

## Data Flow

1. Load YAML brief and policy; create orchestrator and experience store.
2. Orchestrator loads historical experiences and initializes policy weights.
3. Loop: generate phase-appropriate options → score each with DecisionEngine → select with
   ExplorationStrategy → execute via backend → update state/knowledge/attack graph → compute
   reward → store experience → update policy weights → decay exploration → log event.
4. On budget exhaustion, objective completion, or no remaining options → generate Markdown
   report, save evidence/DB record, return summary.
5. Next run loads stored experiences and starts with adapted weights.

## Review Focus

- Out-of-scope target in any tool arg (URL with port, wildcard domain, IP inside CIDR, excluded
  host) must be blocked before execution.
- Authorization/live flags absent must always produce dry-run results and never spawn a process.
- Malformed or empty scope entries, empty assets, unknown crown jewels, and empty/one-node
  attack graphs must not crash.
- Budget exhaustion, repeated failed actions, or no options must terminate cleanly and still
  produce a report.
- Experience files with bad JSON or missing fields must not crash startup or recall.
