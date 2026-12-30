# OpenSymphony Roadmap (v0.4 → v1.0)

> **Primary Positioning**: Open-source **Team / Multi-Agent Backend Governance Kernel** — a headless, versioned `/v1` HTTP + SSE orchestration engine enforcing mandatory `ExecutionGate`, taint tracking, approval FSMs, durable audit logs, and controlled external extensions.
>
> Every milestone is gated by offline/CI regression tests and independent **Shield (Security)** + **Crit (Technical)** dual audits.
> For the three-repository unification contract (`opensymphony` · `agora-governance` · `hippo`), see [ecosystem-contract.md](ecosystem-contract.md).

---

## Completed Baseline (v0.4.0a1 · `m3-ecosystem`)

- **M1 — Headless Governed Engine**: Async `SymphonyEngine`, `ExecutionGate`, `TaintEngine` + file taint ledger, `ApprovalManager` (`SHIELD_THEN_ASK`), `BudgetTracker`, KV-cache stable `PrefixBuilder`, env-scrubbed `ScoutSubprocessRunner`, `/v1` REST + lossless SSE, `symphony serve` / `symphony run`.
- **M2 — Multi-Track Textual TUI**: Optional lazy `[tui]` extra (`symphony tui`) consuming `/v1` + SSE with live approval modals and `handoff_clean`.
- **M3a — Online Precedents & CardForge Hooks**: `human_approved` precedents CRUD + append-only `precedent_audit_log`, cross-principal 409 conflict protection, `method_cards` injection (prefix-hash stable), and concurrent non-blocking `soft_lint` hooks.
- **M3b-1 — Controlled `stdio` MCP Bridge**: Zero-dependency JSON-RPC 2.0 `stdio` client with scrubbed env, forbidden loader/TLS env blocklist, isolated temp `cwd`, 256 KiB line cap, anti-sampling, anti-Tool-Poisoning, anti-Rug-Pull (`schema_sha256` pinning + restart drift detection), `mcp_output` taint (including `isError=true`), circuit breaker, and `GET /v1/mcp/servers`.

---

## Phase 0 · v0.4.0 Release Convergence *(Active)*

**Goal**: Close all doc/code drift, verify cross-platform CI (Linux/Windows), and ship a clean v0.4.0 baseline before adding new surface area.

- [x] Rewrite `README.md` to match v0.4 architecture, CLI, `/v1` API, and honest security boundaries (with `examples/legacy_v02/` pointer).
- [x] Clear M3a/M3b dual-audit non-blocking polish items (`cli.py` fail-closed `localhost` check, `_normalize_ws_root` consistency, `soft_lint` `rule_id` redaction, DAG `method_cards` & `build` P0/`SHIELD_THEN_ASK` E2E tests).
- [x] Push `m3-ecosystem` and verify 5/5 GitHub Actions matrix (Linux/Windows + wheel smoke test, latest green run `51941857883` on `32fafd3`).
- [x] Retarget upstream PR #10 to `v0.4-next` incubation branch (`1a97e50`, upstream CI run `51910875844` 5/5 green) and sync M1+M2 docs/audit summary.
- [ ] Merge upstream PR #10 into `v0.4-next`, then open M3 PR (`m3-ecosystem`) when ready.

**Exit Gate**: 5/5 cross-platform CI green; clean quickstart from `README.md` in <5 minutes; zero doc/code drift.

---

## Phase 1 · v0.4.5 Real-World Ecosystem Validation & Lightweight Command Allowlist

**Goal**: Measure against real LLMs and real third-party MCP servers, and introduce a tightly scoped read-only / allowlisted command runner.

1. **Live Staging Harness (`-m network`)**:
   - Benchmark real LLM providers (OpenAI / DeepSeek / Anthropic / local OpenAI-compat) and ≥3 real third-party `stdio` MCP servers.
   - Measure KV-cache `prefix_hash` hit rate, token/cost telemetry, and `schema_validator` compatibility rate (add `anyOf`/`oneOf`/`pattern` or configurable strictness only where evidence demands it).
2. **Lightweight Allowlisted Command Tool (`command_exec_readonly` / allowlisted runner)**:
   - Explicit `argv` allowlist only (e.g. `git status`, `git diff`, `pytest`, `ruff check`) — **never `shell=True`**, no arbitrary binary invocation.
   - Reuses scrubbed env, bounded stdout/stderr pipes, strict timeout + process-group kill, workspace-bound `cwd`, and `ExecutionGate` + taint tracking.
3. **Precedent & Audit Refinements**:
   - Evaluate enabling clean-P1 `human_approved ALLOW` fast-path in `ExecutionGate` (gated by Shield red-team verification; `P0`, `TAINTED`, and `external_net` remain permanently unwaivable).
   - Distinguish tool business errors (`isError=true`) from policy denials (`decision='deny'`) in `tool_calls` audit metrics.

**Exit Gate**: ≥90% compatibility across tested real MCP servers with zero security invariant regressions; allowlisted command runner passes Shield + Crit dual audit.

---

## Phase 2 · v0.5 Multi-Principal RBAC & Remote MCP (Team Governance Core)

**Goal**: Make OpenSymphony production-ready as a shared team / multi-agent backend governance kernel.

1. **Multi-Principal RBAC & Scoped Credentials**:
   - Distinct principal roles: `viewer` (read-only status/telemetry/events), `operator` (sessions, runs, approvals), and `admin` (precedent creation/revocation, MCP/config governance).
   - Per-key scopes, expiry/rotation support, and immutable principal attribution across `approvals`, `tool_calls`, and `precedent_audit_log`.
2. **M3b-2 — Controlled Remote MCP (Streamable HTTP / SSE)**:
   - Built on [`AsyncNetGuard`](../opensymphony/tools/net_guard.py) with SSRF IP pinning, explicit origin/host allowlists, TLS enforcement, and per-server isolated bearer/OAuth credentials registered in `SecretRegistry`.
   - Same anti-Tool-Poisoning, anti-Rug-Pull (`schema_sha256`), `mcp_output` taint, circuit breaker, and no-auto-retry guarantees as `stdio`.
3. **Live Reauthorization & Multi-Worker Concurrency Hardening**:
   - Enforce `ALLOW → ASK` downgrade detection in `ExecutionGate._check_live_reauthorization` for future shared-state concurrent workers.

**Exit Gate**: Cross-role privilege escalation tests 100% blocked; SSRF/rebinding/token-leak PoCs against remote MCP 100% blocked; Shield + Crit dual audit approved.

---

## Phase 3 · v0.6–v1.0 Clean Memory, Declarative Soul Packs & Optional OS Sandbox

**Goal**: Re-unify v0.2's "Soul + Memory" vision safely on top of the v0.4 governance kernel, and offer optional kernel-level isolation.

1. **Clean-Only Cross-Session Memory**:
   - Long-term memory writes allowed **exclusively** through audited, taint-free summaries (`handoff_clean`), preventing persistent cross-session prompt injection.
2. **Declarative Soul / Role Packs**:
   - Versioned YAML role/behavior packs unified with CardForge `method_cards` — rich persona & reasoning frameworks that can never weaken `ExecutionGate`, `trust_zone`, or `HONEST_SECURITY_BOUNDARIES`.
3. **Optional `SandboxBackend` (OS / Container Isolation)**:
   - Pluggable Docker / Bubblewrap (Linux) / Seatbelt (macOS) / Windows Job Object runners for deployments that need kernel-level isolation around untrusted MCP binaries or broader command execution.
4. **Automated Red-Team Eval Suite**:
   - Continuous CI benchmark measuring prompt-injection resistance, exfiltration blocking (Lethal Trifecta), and governance latency before declaring `/v1` stability for `v1.0.0`.
