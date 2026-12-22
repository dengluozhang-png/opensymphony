# OpenSymphony

> Let your agents have character, follow rules, and grow.

An open-source AI agent framework with **soul**, **governance**, and **self-evolution**. Designed to run on consumer hardware.

[![PyPI](https://img.shields.io/pypi/v/opensymphony)](https://pypi.org/project/opensymphony/)
[![License: MIT + No-Claude](https://img.shields.io/badge/License-MIT%20%2B%20No--Claude-orange.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-463%20passing-green)](tests/)

## Why OpenSymphony?

Most agent frameworks focus on **orchestration** — chaining API calls. OpenSymphony focuses on **who your agents are** and **how they behave**:

- 🎭 **Soul** — Define agent personalities as YAML. Not prompts — persistent behavioral frameworks.
- ⚖️ **Governance** — Voting, precedent, defense. Agents make collective decisions, not chaos.
- 🔧 **Self-evolution** — Agents build their own tools at runtime.

## Architecture

```
Request → Gateway → [Intent Bridge] → [Governance] → Runtime → Kernel → Response
                                              ↑
                                    Voting / Precedent / Defense
```

**Onion model**: every request passes through governance layers before execution.

```
┌─────────────────────────────────────────────────┐
│  Gateway (HTTP / WebSocket / CLI)                │
│    └─ HumanAdapter — Intent Bridge (NL→struct)   │
├─────────────────────────────────────────────────┤
│  Governance                                      │
│    ├─ VotingMechanism — multi-agent decisions     │
│    ├─ PrecedentStore — reusable past decisions    │
│    ├─ DefenseLayer — risk assessment              │
│    └─ HITLManager — human-in-the-loop             │
├─────────────────────────────────────────────────┤
│  Runtime                                         │
│    ├─ AgentPool — concurrent agent management     │
│    ├─ TaskScheduler — priority queue              │
│    └─ AgentSandbox — resource limits              │
├─────────────────────────────────────────────────┤
│  Kernel                                          │
│    ├─ Soul Compiler — YAML → behavioral rules     │
│    ├─ LLM Router — cloud + local providers        │
│    ├─ Memory (L1/L2/L3) — three-tier storage      │
│    └─ Tool Workshop — agents create tools         │
└─────────────────────────────────────────────────┘
```

## Quick Start

```bash
# Install
pip install opensymphony

# Or from source
git clone https://github.com/lawcontinue/opensymphony.git
cd opensymphony
pip install -e ".[dev]"

# Run tests (offline subset; add -m network for the live-LLM ones)
pytest -m "not network"

# Start the API server
python -m opensymphony.kernel
```

The gateway binds `0.0.0.0:8000` by default. Customize host/port with flags:

```bash
python -m opensymphony.kernel --host 127.0.0.1 --port 18792

# Other flags: --souls-dir, --data-dir, --log-level, --routing-preset
```

`--routing-preset` picks the provider routing table: `default` (cloud
providers) or `r1` (Mac-mini / mlx_lm primary).

Serving the app under uvicorn directly is possible, but **not** with
`--factory`: `create_app()` takes a live kernel, so the factory form is
invoked with no arguments and fails. Build the app explicitly instead:

```python
from opensymphony.kernel import SymphonyKernel
from opensymphony.gateway.http import create_app

kernel = SymphonyKernel(souls_dir="souls", data_dir="data")
kernel.start()
app = create_app(kernel)      # hand `app` to uvicorn
```

### Gateway Endpoints (excerpt)

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/health` | liveness, provider list, soul/tool counts |
| `GET`  | `/souls` | list loaded souls |
| `POST` | `/chat` | send a message to a soul (`{"message": "...", "soul_id": "default"}`) |
| `POST` | `/human/chat` | human-facing chat via IntentBridge (`{"message": "...", "user_id": "..."}`) |
| `POST` | `/pipeline/run` | run a declarative pipeline |
| `GET`  | `/governance/health` | governance subsystem status |
| `GET`  | `/telemetry/summary` | today's LLM/tool/error counters |
| `GET`  | `/skills` | skills registry |

For the full endpoint list, see `opensymphony/gateway/http.py` — every HTTP
handler is decorated with `@app.get` / `@app.post` / `@app.delete`, plus one
WebSocket route (`/bridge`) via `@app.websocket_route`.

### Provider configuration

The gateway picks up LLM credentials from environment variables
(`opensymphony/llm/router.py` → `create_router_from_env()`):

```bash
export MIMO_API_KEY=...        # MiMo
export DEEPSEEK_API_KEY=...    # DeepSeek
export MOONSHOT_API_KEY=...    # Kimi / Moonshot
export ZHIPU_API_KEY=...       # GLM / Zhipu
export MINIMAX_API_KEY=...     # MiniMax

# Optional: point a provider at a different endpoint
export MIMO_BASE_URL=https://token-plan-cn.xiaomimimo.com/v1

# Optional: local OpenAI-compatible server
export LOCAL_LLM_URL=http://localhost:8080
export ENABLE_LOCAL_LLM=1     # register it even when it is not up yet

# Optional: remote mlx_lm server (R1 profile)
export R1_LLM_URL=http://your-mac-mini:8080
```

Only providers with a key (or an explicit URL) are registered, so the router
does not log connection-refused noise for providers you have not configured.

### Gateway authentication (optional)

By default the gateway listens without authentication. To require an API key
on every request, set `SYMPHONY_API_KEY` before starting the kernel — clients
must then send `Authorization: Bearer <key>`. Recommended whenever the gateway
binds to an interface other than localhost.

> **Windows note:** external CLIs (e.g. the Jimeng CLI) are resolved from
> `DREAMINA_CLI`, `PATH`, and `~/.dreamina_cli/bin`. Batch files (`.bat` /
> `.cmd`) are deliberately refused — `cmd.exe` argument quoting makes them
> unsafe to call with LLM-authored arguments. If your CLI is installed only as
> a `.cmd` shim (npm/scoop style), point `DREAMINA_CLI` at the real
> executable it wraps.

### Example: Define a Soul

```yaml
# souls/my_agent.yaml
id: my_agent
name: MyAgent
archetype: Code Reviewer

thinking_framework: |
  You are a code reviewer focused on security and correctness.
  Rules:
  1. Flag any unvalidated user input
  2. Check for race conditions in concurrent code
  3. Prefer readability over cleverness

values:
  - Security first
  - Evidence-based review
  - Constructive feedback
```

### Example: Use the API

```python
from opensymphony.agents.soul import Soul
from opensymphony.agents.soul_compiler import compile_soul
from opensymphony.kernel import SymphonyKernel

# Load a soul
soul = Soul.from_yaml("souls/my_agent.yaml")
prompt = compile_soul(soul, output_mode="agent")

# Create kernel with governance
kernel = SymphonyKernel()
kernel.load_souls("souls/")

# Chat with an agent
response = kernel.chat("my_agent", "Review this function for security issues...")
print(response)
```

## Core Concepts

### 🎭 Soul System

Agents are defined by YAML soul files with identity, thinking framework, values, and veto conditions. Souls compile into behavioral constraints that persist across conversations.

**13 built-in souls**: themis, athena, crit, shield, code, novelist, screenwriter, tech_blogger, legal_writer, social_copy, drama_director, reflector, default.

### ⚖️ Governance Layer

| Mechanism | Description |
|-----------|-------------|
| **Voting** | Multi-agent voting with configurable timeout and majority rules |
| **Precedent** | Past decisions become searchable, reusable precedents |
| **Defense** | Risk assessment classifies actions (safe/risky/dangerous) |
| **HITL** | Human-in-the-loop confirmation for high-risk operations |

### 🔧 Tool Workshop

Agents can create, test, and deploy their own Python tools at runtime — no human intervention needed.

### 💾 Three-Tier Memory

| Tier | Storage | Use Case |
|------|---------|----------|
| L1 | In-memory | Current conversation context |
| L2 | SQLite | Experience database with search |
| L3 | Cloud API | Long-term persistent memory |

## Requirements

- Python 3.11+
- Optional: 16GB+ RAM for local LLM inference
- Optional: NVIDIA GPU for local models

## Project Structure

```
opensymphony/
├── agents/            # Agent core + Soul compiler
├── apps/              # Application modules (novel pipeline, content factory)
├── gateway/           # HTTP + WebSocket + Human adapters
├── governance/        # Voting, precedent, defense, HITL
├── kernel.py          # Core orchestration
├── llm/               # LLM router (cloud + local)
├── memory/            # Three-tier memory (L1/L2/L3)
├── pipeline.py        # Declarative pipeline engine
├── runtime/           # Agent pool + scheduler + sandbox
├── session.py         # Session management
├── skill_registry.py  # Dynamic skill loading
├── telemetry.py       # Observability
├── tools/             # Production tools + workshop
└── utils/             # Shared helpers (CLI lookup, hardened download, path safety)
```

## License

- **Upstream code** (`lawcontinue/opensymphony`): [MIT License](LICENSE).
- **Fork contributions** (`dengluozhang-png`): Subject to the **No-Claude Addendum** in [LICENSE](LICENSE) (prohibits Anthropic/Claude training/dataset/evaluation use, Claude model/API integration, and Claude-assisted modifications or PRs). Non-OSI source-available addendum.
