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
- Live security tools (`nmap`, `subfinder`, `sqlmap`, `hydra`, `netexec`/`nxc`) are **optional**; see [Installing Live Security Tools](#installing-live-security-tools-binaries). They are only invoked when both `engagement.authorization.confirmed` and `tools.live_execution` are `true`.

## Installing Live Security Tools (Binaries)

Offline mode needs **none** of these. The live wrappers call the binaries by name (`nmap`, `subfinder`, `sqlmap`, `hydra`, `nxc`), so each one must be installed, executable, and on `PATH` (and listed under `tools.allowed_binaries` in the engagement config; the default list already includes all of them).

| Binary | Used for | Windows | Debian / Kali Linux | macOS |
| --- | --- | --- | --- | --- |
| `nmap` | Port scans, service/OS detection | `winget install --id Insecure.Nmap -e` (or installer from [nmap.org/download.html](https://nmap.org/download.html)) | `sudo apt install -y nmap` | `brew install nmap` |
| `subfinder` | Passive subdomain enumeration | `winget install --id projectdiscovery.subfinder -e` (or Go / release zip below) | `sudo apt install -y subfinder` (Kali) or `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` | `brew install subfinder` |
| `sqlmap` | SQL-injection validation | Clone repo + `sqlmap.cmd` shim (below) | `sudo apt install -y sqlmap` (Kali/Debian) | `brew install sqlmap` |
| `hydra` | Credential testing | Use **WSL2** (Ubuntu/Kali) or a Linux container — no official native Windows build | `sudo apt install -y hydra` | `brew install hydra` |
| `nxc` (NetExec) | SMB/LDAP/AD enumeration, credential checks | `pipx install git+https://github.com/Pennyw0rth/NetExec` **or** standalone `netexec-windows-latest` zip from [releases](https://github.com/Pennyw0rth/NetExec/releases) | `sudo apt install -y netexec` (Kali) or `pipx install git+https://github.com/Pennyw0rth/NetExec` | `brew install pipx` then `pipx install git+https://github.com/Pennyw0rth/NetExec` |

### Windows notes

The quickest native setup installs three of the five:

```powershell
winget install --id Insecure.Nmap -e
winget install --id projectdiscovery.subfinder -e
```

**Subfinder without winget** — download a release zip from <https://github.com/projectdiscovery/subfinder/releases> (for example `subfinder_<version>_windows_amd64.zip`), extract `subfinder.exe` into a folder such as `C:\Tools\bin`, and add that folder to `PATH`. Alternatively, with Go installed:

```powershell
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
# %USERPROFILE%\go\bin is where go install puts the exe; add it to PATH
```

**SQLMap on Windows** — sqlmap is a Python script, so clone it and expose a `sqlmap` command on `PATH`:

```powershell
git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git C:\Tools\sqlmap
New-Item -ItemType Directory -Force C:\Tools\bin | Out-Null
@'
@echo off
python "C:\Tools\sqlmap\sqlmap.py" %*
'@ | Set-Content -Encoding ASCII C:\Tools\bin\sqlmap.cmd
# Add C:\Tools\bin to PATH (then open a new terminal)
[Environment]::SetEnvironmentVariable("Path", $env:Path + ";C:\Tools\bin", "User")
```

**NetExec on Windows** — easiest is the standalone release zip: download `netexec-windows-latest` from <https://github.com/Pennyw0rth/NetExec/releases>, extract it to `C:\Tools\netexec`, add that folder to `PATH`, and ensure the `nxc` executable is available. The `pipx` route requires Git, Rust (`rustup`), and Visual Studio C++ Build Tools:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
py -m pipx install git+https://github.com/Pennyw0rth/NetExec
```

**Hydra on Windows** — install WSL2 and run the whole live engagement from inside WSL so `hydra`, `nmap`, `sqlmap`, and `nxc` are all on the same `PATH`:

```powershell
wsl --install -d Ubuntu
```

```bash
# inside WSL (Ubuntu; Kali is also available from the Microsoft Store)
sudo apt update
sudo apt install -y nmap hydra sqlmap git pipx python3-venv
pipx ensurepath && pipx install git+https://github.com/Pennyw0rth/NetExec
# go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

Then run the project from the WSL filesystem/environment (install `uv` there) so the Python orchestrator can execute the Linux binaries directly. HTTP-only tools (`grab_headers`, `extract_tech_stack`, `test_xss`, TLS/CMS checks) work natively on Windows without any of these binaries.

### Verify the binaries

PowerShell:

```powershell
Get-Command nmap,subfinder,sqlmap,hydra,nxc -ErrorAction SilentlyContinue | Select-Object Name,Source
nmap --version; subfinder -version; sqlmap --version; hydra -h; nxc --version
```

Bash:

```bash
for b in nmap subfinder sqlmap hydra nxc; do command -v "$b" || echo "$b: NOT FOUND"; done
```

If a binary is missing at runtime, the wrapper returns `{"status": "unavailable"}` instead of crashing; if it is missing from `tools.allowed_binaries`, the command is blocked by the safety gate.

> **Use only against systems you own or are explicitly authorized to test.** These tools can be intrusive; confirm your rules of engagement and scope before enabling `tools.live_execution`.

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
