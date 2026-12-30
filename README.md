# OpenSymphony

> Governed, high-concurrency, heterogeneous multi-role AI agent kernel.

An open-source **backend governance kernel** for multi-agent workflows — combining mandatory `ExecutionGate` enforcement, taint tracking, human-in-the-loop approvals, KV-cache-stable orchestration, and controlled external extensions (`CardForge` hooks & `stdio` MCP).

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

---

## Why OpenSymphony?

Most agent frameworks focus on chaining prompts and tool calls. OpenSymphony focuses on **verifiable runtime governance** when multiple heterogeneous roles (planner, worker, untrusted scout, isolated crit/shield judges) act over real workspaces and external tools:

- **Mandatory `ExecutionGate`** — Every tool invocation requires an unforgeable runtime capability token and passes path/symlink guards, SSRF IP-pinned network guards, budgets, precedents, and risk-tiered approvals (`P2` / `P1` / `P0`).
- **Taint Isolation & Lethal Trifecta Defense** — Untrusted web fetches, untrusted workspaces, and MCP outputs are wrapped in randomized nonce tags and tracked in SQLite (`taint_provenance` + session-independent `tainted_artifacts`). Tainted `P0` actions require isolated `Shield` review before human approval (`SHIELD_THEN_ASK`).
- **Heterogeneous Multi-Role Runtime** — Single-worker loops and layered DAG execution with KV-cache-stable `PrefixBuilder`, isolated judge zones (`crit` / `shield`), and lossless `/v1` HTTP + SSE event streaming.
- **Controlled Ecosystem Extensions** —
  - `human_approved` online precedents with append-only `precedent_audit_log` (`DENY` overrides `ALLOW`; `P0`, `TAINTED`, and `external_net` are never waived).
  - `CardForge` allowlisted `method_cards` (injected outside the immutable system prefix) and concurrent non-blocking `soft_lint` hooks.
  - Zero-dependency **Controlled `stdio` MCP Bridge** (`mcp__<server>__<tool>`): scrubbed env, isolated temp `cwd`, anti-Tool-Poisoning, anti-Rug-Pull (`schema_sha256` pinning + restart drift detection), anti-sampling, circuit breaker, and `mcp_output` tainting.

---

## Architecture

```
CLI / TUI / API Clients (Bearer Token + Host/Origin Guards)
        │  /v1 REST + Lossless SSE (Last-Event-ID)
        ▼
┌───────────────────────────────────────────────────────────┐
│  FastAPI Server & EventBroker (opensymphony/server/)      │
├───────────────────────────────────────────────────────────┤
│  SymphonyEngine & Runtime (opensymphony/runtime/)         │
│   ├─ PrefixBuilder (immutable system prefix / cache hash) │
│   ├─ Worker ReAct Loop & Layered DAG Executor             │
│   ├─ Isolated Judge Runner (crit / shield)                │
│   └─ ScoutSubprocessRunner (env-scrubbed web_fetch)       │
├───────────────────────────────────────────────────────────┤
│  Mandatory ExecutionGate (opensymphony/governance/)       │
│   ├─ ToolRegistry + _GateCapabilityToken                  │
│   ├─ TaintEngine & decide_policy (Lethal Trifecta guard)  │
│   ├─ ApprovalManager (atomic FSM + SHIELD_THEN_ASK)       │
│   ├─ PrecedentStore (policy + human_approved + audit log) │
│   └─ BudgetTracker (per-run / per-session caps)           │
├───────────────────────────────────────────────────────────┤
│  Tools & Controlled Extensions                            │
│   ├─ PathGuard / AsyncNetGuard (FS & SSRF IP-pinned web)  │
│   ├─ CardForge Hooks (method_cards & soft_lint)           │
│   └─ Controlled stdio MCP Bridge (opensymphony/mcp/)      │
├───────────────────────────────────────────────────────────┤
│  SQLite WAL Storage & SecretRegistry Redactor             │
└───────────────────────────────────────────────────────────┘
```

---

## Quick Start

```bash
# Install from source
git clone https://github.com/lawcontinue/opensymphony.git
cd opensymphony
pip install -e ".[dev]"

# Optional: install with the multi-track Textual TUI
pip install -e ".[tui]"

# Optional: ecosystem adapters (`[agora]`, `[hippo]`, `[ecosystem]`)
# Until the sibling feature branches are published to PyPI, install locally:
pip install -e ../agora-governance -e ../hippo

# Run the offline test suite & linter
ruff check opensymphony tests
pytest -q -W error::pytest.PytestUnraisableExceptionWarning
```

### CLI Entrypoints (`symphony`)

```bash
# 1. Start the persistent headless HTTP/SSE daemon (loopback by default, auto-generates 0600 token)
symphony serve --host 127.0.0.1 --port 18792

# 2. Submit a single task (plan mode is default; use --mode build to enable writes)
symphony run --workspace /path/to/project --mode plan "Inspect the repository layout"

# 3. Launch the interactive multi-track Textual TUI (requires `pip install -e ".[tui]"`)
symphony tui --workspace /path/to/project --mode plan
```

### Versioned `/v1` API Surface (excerpt)

All `/v1/*` endpoints (except `/v1/health`) require `Authorization: Bearer <token>` and enforce `Host`/`Origin` DNS-rebinding guards.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/health` | Unauthenticated liveness probe (`{"status": "ok"}`) |
| `GET` | `/v1/status` | Version, provider readiness, roles, extensions, MCP summary, honest boundaries |
| `POST` | `/v1/sessions` | Create a workspace-scoped session (`plan` / `build`, `trusted` / `untrusted`) |
| `GET` | `/v1/sessions/{id}/messages` | Paginated persistent session conversation history |
| `POST` | `/v1/sessions/{id}/handoff_clean` | Create a clean, audited handoff session |
| `POST` | `/v1/sessions/{id}/runs` | Start a `single` or `dag` run (supports allowlisted `method_cards`) |
| `GET` | `/v1/runs/{id}/events` | Lossless SSE event stream (`Last-Event-ID` replay) |
| `GET` | `/v1/runs/{id}/telemetry` | Per-role/model token, cost, `prefix_hash`, tool & taint telemetry |
| `GET` | `/v1/approvals/pending` | List pending HITL / `SHIELD_THEN_ASK` approvals |
| `POST` | `/v1/approvals/{id}/decide` | Atomic approval decision (`allow_once`, `allow_for_run_scope`, `deny`, `escalate_to_shield`) |
| `GET/POST/DELETE` | `/v1/precedents` (`DELETE /v1/precedents/{id}`) | List, create (`human_approved`), and revoke scoped precedents |
| `GET` | `/v1/mcp/servers` | Read-only status & frozen `schema_sha256` inventory of configured MCP servers |

### Trusted Configuration (`~/.config/opensymphony/symphony.yaml`)

Security-sensitive settings (`providers`, `roles`, `governance`, `workspace.allowed_roots`, `mcp_servers`) are loaded **exclusively** from the host's trusted config file (`$XDG_CONFIG_HOME/opensymphony/symphony.yaml`, defaulting to `~/.config/opensymphony/symphony.yaml` on POSIX or `%APPDATA%\opensymphony\symphony.yaml` on Windows; checked for regular file, owner, and non-group/world-writable permissions on POSIX). Untrusted repository `symphony.yaml` files may only customize non-sensitive overrides (`default_role_models` for non-judge roles, `method_cards`, `search_ignore_globs`, `extra_deny_globs`) and are rejected if they attempt to define `mcp_servers` or security keys.

---

## Honest Security Boundaries

OpenSymphony prints and exposes its explicit security boundaries via `/v1/status`:

1. **Application-level governance, not a kernel sandbox**: OpenSymphony provides mandatory `ExecutionGate`, workspace path/symlink guards, SSRF IP pinning, and env-scrubbed subprocess isolation (`Scout` & `stdio` MCP) — **not** Linux namespace / seccomp / Landlock / MicroVM isolation. Wrap untrusted workloads in Docker / Firecracker / Kata when kernel isolation is required.
2. **Same-UID host boundary**: `0700`/`0600` permissions protect state/DB/token files from other OS users, not from malicious processes running under the same OS user.
3. **Subprocess parser boundary**: Env-scrubbed subprocess isolation prevents host API key leakage and privileged tool access, but does not isolate native parser RCE from same-UID filesystem/socket access.
4. **Out-of-band scripts**: Running untrusted repository scripts manually outside OpenSymphony is out of scope.

---

## Project Structure

```
opensymphony/
├── adapters/            # Optional lazy ecosystem adapters ([agora], [hippo], [ecosystem])
├── cli.py               # `symphony serve`, `symphony run`, `symphony tui`
├── config.py            # Two-tier trusted/project config & MCP policy validation
├── extensions.py        # CardForge hooks, PrecedentBackend & MemoryRecallProvider protocols
├── models.py            # Immutable domain models (Principal, TaintRef, ToolInvocation, ...)
├── governance/          # ExecutionGate, ToolRegistry, TaintEngine, ApprovalManager, PrecedentStore, Budget
├── llm/                 # Heterogeneous ModelRouter (OpenAI-compat, Anthropic, local)
├── mcp/                 # Controlled stdio MCP bridge (schema validator, stdio client, bridge manager)
├── roles/               # Built-in role protocol templates (defaults.yaml)
├── runtime/             # SymphonyEngine, PrefixBuilder, worker loop, DAG executor, Scout runner
├── server/              # FastAPI /v1 routes, Bearer auth, Host/Origin guards, SSE EventBroker
├── storage/             # SQLite WAL engine, schema & migrations, SecretRegistry redaction
├── tools/               # Capability-gated FS/web tools (disambiguated FileEdit, overwrite-guarded FileWrite), Path/Net guards
├── tui/                 # Optional lazy-loaded multi-track Textual TUI (`[tui]`)
└── utils/               # Cross-platform path safety helpers
docs/
├── m1-spec.md           # M1/v0.4 technical specification
├── roadmap.md           # v0.4 -> v1.0 governance kernel roadmap
├── ecosystem-contract.md # Three-repo contract (opensymphony · agora · hippo)
└── audit-summary.md     # Shield + Crit dual-audit summary & v0.2 regression handoff
examples/legacy_v02/     # Archived v0.2 reference code & tests
```

## Documentation & Migration

- **Technical Specification**: [docs/m1-spec.md](docs/m1-spec.md)
- **Roadmap (v0.4 → v1.0)**: [docs/roadmap.md](docs/roadmap.md)
- **Three-Repo Ecosystem Contract**: [docs/ecosystem-contract.md](docs/ecosystem-contract.md)
- **Dual-Audit Summary & v0.2 Regression Handoff**: [docs/audit-summary.md](docs/audit-summary.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Legacy v0.2**: Previous `SymphonyKernel` / `opensymphony.gateway` code is archived under `examples/legacy_v02/` (and preserved on `main` prior to v0.4).

## License

MIT
