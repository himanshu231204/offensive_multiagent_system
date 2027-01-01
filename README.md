# Autonomous Multi-Agent Offensive Security System

A Google ADK multi-agent engagement orchestrator for **authorized** security testing. It combines a hierarchical agent tree (recon, exploitation, attack-path, reporting) with an adaptive multi-criteria decision engine, an experience store, reward-driven policy learning, exploration strategies, and SQLite/file persistence.

> **Authorization required.** Live tool execution is disabled by default. The bundled configuration is a lab/demo engagement (`authorization.confirmed: false`, `tools.live_execution: false`). Only run this system against systems you are explicitly authorized to test, within the scope and rules of engagement in the config.

## Architecture at a Glance

```
offensive_security_orchestrator (root ADK agent)
├── recon_agent        discovery, ports/services, web recon, CVE lookup
├── exploit_agent      least-intrusive validation, credential testing, proof capture
├── attack_path_agent  attack graph, paths to crown jewels, pivots, lateral movement
└── reporting_agent    Markdown report from shared state (no tools)

OffensiveOrchestrator (phase-driven loop)
  INIT → RECON → ANALYZE → EXPLOIT → MAP_PATHS → ITERATE → REPORT → COMPLETE
     │
     ├── DecisionEngine (weighted multi-criteria scoring)
     ├── ExplorationStrategy (greedy | epsilon_greedy | softmax | thompson)
     ├── RewardSystem + PolicyLearner (gradient-style bounded weight updates)
     ├── ExperienceStore (JSON experience replay across runs)
     ├── MessageBus + StateSync (events and shared state)
     └── EngagementRepository (SQLite runs + findings)
```

See [docs/architecture.md](docs/architecture.md) for the full component and data-flow reference, and `docs/superpowers/specs/` for the design specification.

## Project Structure

```
google_adk/
├── main.py                              # CLI entry point (offline | adk modes)
├── app/
│   ├── agent.py                         # Re-exports root_agent / app for ADK tooling
│   ├── fast_api_app.py                  # FastAPI backend (ADK routes + A2A)
│   └── app_utils/                       # FastAPI/A2A helpers
├── offensive_multiagent/
│   ├── agents/                          # ADK LlmAgent builders + report renderer
│   ├── communication/                   # MessageBus, events, StateSync
│   ├── config/                          # YAML loader + default configuration
│   ├── core/                            # Models, state machine, executor, orchestrator, runtime
│   ├── decision_model/                  # Decision engine, experience, policy, reward, exploration
│   ├── knowledge_base/                  # Offline CVE lookup + tool metadata registry
│   ├── persistence/                     # SQLite schema/migrations + repository
│   └── tools/                           # Scope safety guards + recon/exploit/attack-path tools
├── tests/
│   ├── unit/                            # Offline deterministic test suite
│   ├── integration/                     # Live ADK streaming/server tests (need credentials)
│   └── eval/                            # agents-cli eval dataset + judge config
├── docs/                                # Architecture + design spec + implementation plan
├── agents-cli-manifest.yaml             # agents-cli project manifest
├── pyproject.toml                       # Dependencies and tool config
└── .env                                 # Local credentials (not committed)
```

## Requirements

- **uv** — Python package manager (`uv sync` installs everything)
- **agents-cli** (optional) — `uv tool install google-agents-cli` for playground/eval/deploy
- **Gemini credentials** (only for `--mode adk`, `agents-cli playground`/`eval run`, and live integration tests): set `GEMINI_API_KEY` in `.env` (and comment out `GOOGLE_GENAI_USE_ENTERPRISE=true` so the Developer API is used), or configure `GOOGLE_CLOUD_PROJECT` + ADC with `GOOGLE_GENAI_USE_ENTERPRISE=true`. Cloud telemetry auto-enables only when ADC is present; override with `OTEL_TO_CLOUD=false` (or `true`) if needed.
- Live security tools (`nmap`, `subfinder`, `sqlmap`, `hydra`, `netexec`/`nxc`) are **optional** and only invoked when both `engagement.authorization.confirmed` and `tools.live_execution` are `true`.

## Quick Start (Offline Simulation)

No API key, network access, or security binaries are required for offline mode. It runs a deterministic lab simulation that exercises the complete orchestration loop, including proof/evidence capture.

```bash
uv sync
uv run python main.py --config offensive_multiagent/config/engagement_config.yaml --mode offline
```

Outputs (paths from the config's `persistence` section):

- `reports/<engagement-slug>_report.md` — full engagement report (credentials redacted)
- `evidence/proof_*.json` — captured proof artifacts for compromised crown jewels
- `experience_data/<engagement-slug>_experiences.json` — decision experience records reused across runs
- `data/engagements.db` — SQLite run history and findings

Useful flags:

```bash
uv run python main.py --config path/to/engagement.yaml --mode offline --json   # machine-readable summary
uv run python main.py --config path/to/engagement.yaml --mode adk --model gemini-3.8-flash
```

## Engagement Configuration

Edit `offensive_multiagent/config/engagement_config.yaml` (or copy it) to define:

- `engagement.name`, `client`, `scope`, `out_of_scope`, `crown_jewels`
- `engagement.authorization.confirmed` and `tools.live_execution` — **both** must be `true` for live tool execution; scope is validated first regardless
- `budget.max_actions`, `budget.time_limit_hours`
- `decision_model` — `exploration_mode` (`greedy`, `epsilon_greedy`, `softmax`, `thompson`), `initial_epsilon`, `epsilon_min`, `epsilon_decay`, `learning_rate`, `initial_weights`
- `persistence` — output directories and SQLite path
- `agents.model` / `model` — model used for ADK agents (default `gemini-3.8-flash`)

## Safety Model

- **Scope policy** (`tools/safety.py`) validates targets against `scope` / `out_of_scope` before any action. Out-of-scope targets are always blocked.
- **Live gate** requires `authorized=True` AND `live_tools=True`, plus a binary allowlist; shell commands run with `shell=False`.
- **ADK guardrail** (`tools/guardrails.py:scope_guard`) runs `before_tool_callback` on every specialist agent and trusts only the active ContextVar policy, never caller-supplied context.
- **HTTP tools** re-validate redirect targets against scope; web access is disabled in dry-run mode.
- **Offline mode** performs no network calls and spawns no subprocesses; the only filesystem write is proof evidence capture.
- **Evidence & reporting** store proof JSON locally and redact credentials in reports.

## Running Tests

```bash
uv run pytest tests/unit -q                                  # offline unit suite (no credentials needed)
uv run pytest tests/unit tests/integration                   # integration tests require Gemini credentials/live network
```

The unit suite covers tools, safety/guardrails, decision model components, persistence, communication, agent builders/runtime, state machine, orchestrator (end-to-end offline, budget exhaustion, repeated-run weight reuse, corrupt history, events), and the CLI.

## agents-cli Commands

The project was scaffolded with `agents-cli` (v1.13.0) and remains compatible with its workflows. `app/agent.py` re-exports the real `root_agent` (`offensive_security_orchestrator`) and `app` from `offensive_multiagent/core/adk_runtime.py`.

| Command | Description |
| --- | --- |
| `agents-cli install` | Install dependencies with uv |
| `agents-cli playground` | Launch local ADK dev UI (needs Gemini credentials) |
| `agents-cli lint` | Run code quality checks |
| `agents-cli eval run` | Run the eval dataset and grade traces (needs credentials) |
| `uv run pytest tests/unit` | Run the offline unit test suite |
| `agents-cli scaffold enhance` | Add CI/CD pipelines and Terraform infrastructure |
| `agents-cli deploy` | Deploy to dev (**requires explicit human approval**) |

## Development

- Agent instructions/guardrails: `offensive_multiagent/core/adk_runtime.py`, `offensive_multiagent/agents/*.py`
- Tool implementations and scope guards: `offensive_multiagent/tools/`
- Decision loop and state machine: `offensive_multiagent/core/orchestrator.py`, `offensive_multiagent/core/state_machine.py`
- Decision model: `offensive_multiagent/decision_model/`
- Coding-agent guide: [AGENTS.md](AGENTS.md)

## Observability & Deployment

Built-in telemetry exports to Cloud Trace, BigQuery, and Cloud Logging when deployed with GCP credentials. The FastAPI app (`app/fast_api_app.py`) serves ADK routes plus the A2A protocol (inspector: `https://github.com/a2aproject/a2a-inspector`).

Deployment is **not** performed by default and requires explicit approval:

```bash
agents-cli deploy              # dev deployment
agents-cli infra cicd          # full CI/CD + production infrastructure
```
