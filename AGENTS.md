# Coding Agent Guide

## Prerequisites

Install the CLI (one-time):
```bash
uv tool install google-agents-cli
```

---

## Development Phases

### Phase 1: Understand Requirements
Before writing any code, understand the project's requirements, constraints, and success criteria.

### Phase 2: Build and Implement
Implement agent logic in `app/`. Use `agents-cli playground` for interactive testing. Iterate based on user feedback.

### Phase 3: The Evaluation Loop (Main Iteration Phase)
Start with 1-2 eval cases, run `agents-cli eval run`, iterate by making changes and rerunning it until satisfied. Expect 5-10+ iterations. Once you have a baseline, reach for `agents-cli eval compare` (regression diffs), `agents-cli eval analyze` (cluster failure modes), and `agents-cli eval optimize` (auto-tune prompts). See the **Evaluation Guide** for metrics, dataset schema, LLM-as-judge config, and common gotchas.

### Phase 4: Pre-Deployment Tests
Run `uv run pytest tests/unit tests/integration`. Fix issues until all tests pass.

### Phase 5: Deploy to Dev
**Requires explicit human approval.** Run `agents-cli deploy` only after user confirms. See the **Deployment Guide** for details.

### Phase 6: Production Deployment
Ask the user: Option A (simple single-project) or Option B (full CI/CD pipeline with `agents-cli infra cicd`).

## Development Commands

| Command | Purpose |
|---------|---------|
| `agents-cli playground` | Interactive local testing |
| `uv run pytest tests/unit tests/integration` | Run unit and integration tests |
| `agents-cli eval dataset synthesize` | Synthesize multi-turn eval scenarios for your agent |
| `agents-cli eval run` | Run the agent over the eval dataset and grade the traces |
| `agents-cli eval generate` / `agents-cli eval grade` | Decoupled form: produce traces, then grade them |
| `agents-cli eval compare` | Compare two grade-results files (regression check) |
| `agents-cli eval analyze` | Cluster failure modes from grade results |
| `agents-cli eval metric list` | List built-in metrics available in the SDK |
| `agents-cli eval optimize` | Auto-tune agent prompts using eval data |
| `agents-cli lint` | Check code quality |
| `agents-cli infra single-project` | Set up project infrastructure (Terraform) |
| `agents-cli deploy` | Deploy to dev |
| `agents-cli scaffold enhance` | Add deployment target or CI/CD to project |
| `agents-cli scaffold upgrade` | Upgrade project to latest version |

---

## Operational Guidelines for Coding Agents

- **Code preservation**: Only modify code directly targeted by the user's request. Preserve all surrounding code, config values (e.g., `model`), comments, and formatting.
- **NEVER change the model** unless explicitly asked.
- **Model 404 errors**: Fix `GOOGLE_CLOUD_LOCATION` (e.g., `global` instead of `us-east1`), not the model name.
- **ADK tool imports**: Import the tool instance, not the module: `from google.adk.tools.load_web_page import load_web_page`
- **Run Python with `uv`**: `uv run python script.py`. Run `agents-cli install` first.
- **Stop on repeated errors**: If the same error appears 3+ times, fix the root cause instead of retrying.
- **Terraform conflicts** (Error 409): Use `terraform import` instead of retrying creation.

---

## Project-Specific Notes (Autonomous Multi-Agent Offensive Security System)

### Entry points and layout
- `app/agent.py` is a thin re-export of `root_agent` and `app` from `offensive_multiagent/core/adk_runtime.py`. The real implementation lives in `offensive_multiagent/`.
- CLI: `uv run python main.py --config offensive_multiagent/config/engagement_config.yaml --mode offline` (deterministic simulation) or `--mode adk` (needs Gemini credentials).
- Offline mode needs no API key, network, or external security binaries. Live tools (`nmap`, `subfinder`, `sqlmap`, `hydra`, `netexec`) are optional.
- FastAPI/A2A backend: `app/fast_api_app.py` imports `app.agent.app` and `root_agent`; app name must stay `"app"` to match routes and tests.

### Safety invariants (do not weaken)
- `offensive_multiagent/tools/safety.py` is the single source of truth for scope/authorization/live gates. `ScopePolicy.validate` checks out-of-scope first; `live_execution_allowed` requires scope validity + `authorized` + `live_tools`.
- `scope_guard` in `tools/guardrails.py` trusts only the `ContextVar` active policy (never caller `tool_context`); live-capable or unknown tools with a target require `authorized and live_tools`; out-of-scope or malformed targets are blocked.
- Live commands go through `run_command` with `shell=False` and a binary allowlist. Web tools perform scope re-validation on redirects.
- The sample engagement in `offensive_multiagent/config/engagement_config.yaml` is NOT authorized (`authorization.confirmed: false`, `tools.live_execution: false`). Never flip these defaults in committed config; use a separate local config for live lab runs.
- Evidence and reports must redact raw credential passwords. Only write proof/evidence under the configured evidence directory.

### Orchestrator and state machine
- Phase flow: `INIT → RECON → ANALYZE → EXPLOIT → MAP_PATHS → ITERATE → REPORT → COMPLETE`. Transitions and completion predicates live in `core/state_machine.py`; keep `EngagementStateMachine.advance` the only phase mutation path.
- Option generation, result application, reward, policy updates, experience storage, persistence, and report rendering are in `core/orchestrator.py`. Report rendering itself lives in `agents/reporting_agent.py:render_report_markdown`.
- `OfflineExecutor` must stay deterministic and side-effect minimal (no sockets/subprocesses). `AdkAgentExecutor` parses structured JSON from ADK agent responses; malformed output or runner errors must degrade to `no_progress`/`failure` with `raw_output`, never raise.
- Experience-driven learning persists across runs: on startup the orchestrator replays stored experience via `PolicyLearner.initialize_from_history`; one experience record is stored per executed action (records accumulate in `<experience_dir>/<slug>_experiences.json` across runs of the same engagement, so `experience_count` is cumulative while `action_count` counts this run's actions).

### Testing and conventions
- Run the offline suite with `uv run pytest tests/unit -q`. Do not assert on live LLM response content in unit tests; fake runners/executors are used instead.
- Integration tests under `tests/integration/` require real Gemini credentials and are not part of the offline suite.
- Eval workflow: `agents-cli eval run` needs `GEMINI_API_KEY` or GCP ADC configured in `.env`; eval config lives in `tests/eval/`.
- Runtime artifacts (`reports/`, `evidence/`, `experience_data/`, `data/`) are gitignored. Don't commit `.env` or proof evidence.
- Docs: `README.md` (usage/safety/tests), `docs/architecture.md` (component/data-flow reference), design spec/plan in `docs/superpowers/`.
