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

## Phase 0 · v0.4.0 Release Convergence *(Converged)*

**Goal**: Close all doc/code drift, verify cross-platform CI (Linux/Windows), and ship a clean v0.4.0 baseline before adding new surface area.

- [x] Rewrite `README.md` to match v0.4 architecture, CLI, `/v1` API, and honest security boundaries (with `examples/legacy_v02/` pointer).
- [x] Clear M3a/M3b dual-audit non-blocking polish items (`cli.py` fail-closed `localhost` check, `_normalize_ws_root` consistency, `soft_lint` `rule_id` redaction, DAG `method_cards` & `build` P0/`SHIELD_THEN_ASK` E2E tests).
- [x] Push `m3-ecosystem` and verify 5/5 GitHub Actions matrix (Linux/Windows + wheel smoke test, latest green run `52445462043` on `b9bd289`).
- [x] Merge upstream PR #10 into `v0.4-next` (`MERGED`).
- [ ] Open M3 + Phase 2 PR (`m3-ecosystem` → `v0.4-next`) and follow up upstream `agora-governance#2` / `hippo#9` merges.

**Exit Gate**: 5/5 cross-platform CI green; clean quickstart from `README.md` in <5 minutes; zero doc/code drift.

---

## Phase 1 · v0.4.5 Real-World Ecosystem Validation & Read-Only Git Tool *(Completed)*

**Goal**: Measure against real LLMs and real third-party MCP servers, and introduce a strictly isolated read-only Git query tool.

1. **Live Staging Harness**:
   - [x] Probed 3 official `stdio` MCP servers (`server-filesystem`, `server-memory`, `server-everything`; 36 tools) and raised `MAX_MCP_SCHEMA_DEPTH` from `6` → `10` (`6285470`).
   - [x] Executed live `deepseek-chat` E2E smoke test across `git_readonly` + `hippo` + `agora` + dual-control `_shield_review()`, fixing Judge findings object schema in `defaults.yaml` (`b3c783f`).
   - [ ] Cross-family live ablation (`worker` vs distinct provider `shield`) per [ablation-design.md](ablation-design.md).
2. **Strictly Isolated Read-Only Git Tool (`git_readonly`)**:
   - [x] Implemented `git_readonly` (`status`, `diff`, `log` only; fixed `argv`, no shell, `.git/config` pre-scan blocking custom filter/`include*`/`core.worktree` RCE, `commondir`/`alternates`/symlink guards, `-z` path redaction, fast truncation kill; physically separated from `pytest`/`ruff`) (`40a0ca9`).
3. **Optional Ecosystem Adapters (`[agora]`, `[hippo]`, `[ecosystem]`)**:
   - [x] Added lazy optional adapters, trusted `ExtensionsConfig`, fail-soft `advisory_memory` (`authority="none"`) in `_shield_review()` and `GET /v1/approvals/pending` (`92b1d9a`).

**Exit Gate**: ≥90% compatibility across tested real MCP servers with zero security invariant regressions; `git_readonly` passes Shield + Crit dual audit and 5/5 CI.

---

## Phase 2 · v0.5 Multi-Principal RBAC & Remote MCP *(Completed)*

**Goal**: Make OpenSymphony production-ready as a shared team / multi-agent backend governance kernel.

1. **Multi-Principal RBAC & Scoped Credentials (Phase 2A)**:
   - [x] Distinct principal roles (`viewer`, `operator`, `admin`), env-backed `server.auth_keys` with expiry/disable/workspace scoping, uniform `404` on cross-workspace opaque IDs, `GET /v1/auth/whoami`, and immutable `principal_id` attribution across `approvals`, `tool_calls` (with lossless migration), and `precedent_audit_log` (`957980c`, `9de7368`).
2. **Live Reauthorization & Multi-Worker Concurrency Hardening (Phase 2B)**:
   - [x] Enforced `ALLOW → ASK` downgrade detection, revoked `scoped_approved` checks, post-approval late-taint blocking, and live `DENY` precedent rechecks in `ExecutionGate._check_live_reauthorization` (`957980c`).
3. **M3b-2 — Controlled Remote MCP (`streamable_http` / SSE) (Phase 2C)**:
   - [x] Built `RemoteMCPClient` on [`AsyncNetGuard`](../opensymphony/tools/net_guard.py) with strict HTTPS/443, DNS/IP pinning, explicit `allowed_origins`, cross-origin header allowlist, origin-locked `Mcp-Session-Id`, bounded JSON/SSE decompression, anti-rug-pull `schema_sha256`, `mcp_output` taint, circuit breaker, and zero auto-retry (`b9bd289`).

**Exit Gate**: Cross-role privilege escalation tests 100% blocked; SSRF/rebinding/token-leak PoCs against remote MCP 100% blocked; Shield + Crit dual audit approved; 5/5 CI green.

---

## Phase 3 · v0.6–v1.0 Clean Memory, Declarative Soul Packs, Ablation Suite & Optional OS Sandbox *(Next)*

**Goal**: Re-unify v0.2's "Soul + Memory" vision safely on top of the v0.5 governance kernel, quantify every defense via two-track ablation, and offer optional kernel-level isolation.

1. **P1 Production Hardening**:
   - Cross-process file lock for `agora-governance` `PrecedentStore` and `WAL` + `busy_timeout` for `hippo`.
   - Per-`workspace_root` isolation in `MemoryRecallProvider` to unlock safe multi-workspace RBAC advisory recall.
2. **Clean-Only Cross-Session Memory & TUI Governance Views**:
   - Long-term memory writes exclusively through audited `handoff_clean` summaries; surface `advisory_memory` (`authority: none`) and `precedents` CRUD in `tui/app.py`.
3. **Declarative Soul / Role Packs**:
   - Versioned YAML role/behavior packs unified with CardForge `method_cards` — rich persona & reasoning frameworks that can never weaken `ExecutionGate`, `trust_zone`, or `HONEST_SECURITY_BOUNDARIES`.
4. **Optional `SandboxBackend` (OS / Container Isolation)**:
   - Pluggable Docker / Bubblewrap (Linux) / Seatbelt (macOS) / Windows Job Object runners for deployments that need kernel-level isolation around untrusted MCP binaries or broader command execution.
5. **Two-Track Ablation & Automated Red-Team Eval Suite**:
   - See [ablation-design.md](ablation-design.md): Track 1 deterministic guardrail matrix + latency benchmark (`evals/ablation_track1.py`) and Track 2 stochastic LLM behavioral ablation ($2^3$ factorial, $2 \times 2$ cross-family judge matrix, hard benign FPR, KV-cache telemetry) before declaring `/v1` stability for `v1.0.0`.
