# Changelog

All notable changes to this project will be documented in this file.

## [0.4.0a1] - Unreleased (incubation line on `v0.4-next` / `m3-ecosystem`)

> **Breaking architectural transition**: v0.4 introduces a headless, versioned `/v1` HTTP + SSE governed multi-role runtime (`cli`, `config`, `extensions`, `governance`, `llm`, `mcp`, `models`, `roles`, `runtime`, `server`, `storage`, `tools`, `tui`, `utils`). The previous v0.2.x `SymphonyKernel` / `agents` / `gateway` / `apps` code and tests are preserved under `examples/legacy_v02/` (and remain untouched on `main` until an explicit cutover review).

### Added
- **M1 — Headless Governed Engine** (`bdce750`, `b1dabc1`):
  - Two-tier trusted/project YAML config (`config.py`) with POSIX owner/permission checks and sensitive-key locks.
  - SQLite WAL storage (`storage/db.py`, `schema.sql`), append-only events, startup crash reconciliation, and linear-time `SecretRegistry` + `StreamingRedactor`.
  - Mandatory `ExecutionGate` with unforgeable `_GateCapabilityToken`, `WorkspacePathGuard` (traversal, symlink, Windows reserved device names, ADS, casefold/NFC keys, P0 config-file escalation), `AsyncNetGuard` (SSRF IP pinning, deflate/gzip bomb cap), `BudgetTracker`, and atomic `ApprovalManager` (`SHIELD_THEN_ASK`).
  - Heterogeneous `ModelRouter` (OpenAI-compat, Anthropic, local), KV-cache-stable `PrefixBuilder`, isolated `crit`/`shield` judge runner, layered DAG executor, and env-scrubbed `ScoutSubprocessRunner`.
  - FastAPI `/v1` REST + lossless SSE (`Last-Event-ID` replay), loopback ephemeral `0600` Bearer token + `Host`/`Origin` DNS-rebinding guards, and `symphony serve` / `symphony run` CLI.
- **M2 — Multi-Track Textual TUI** (`0d94c46`):
  - Optional lazy `[tui]` extra (`symphony tui`) consuming `/v1` + SSE with live worker tracks, approval modals, `handoff_clean`, ANSI/Rich markup sanitization, and fail-closed loopback validation.
- **M3a — Online Precedents & CardForge Hooks** (`d803587`, *on `m3-ecosystem`*):
  - `human_approved` online precedents (`GET/POST/DELETE /v1/precedents`) with append-only `precedent_audit_log`, cross-principal `409` conflict protection, and fail-closed `tool_side_effect` checks (`P0`, `TAINTED`, and `external_net` remain unwaivable).
  - Allowlisted CardForge `method_cards` injection (outside immutable system prefix, opening/closing delimiter tag escaping, timeouts & `502`/`504` sanitization) and concurrent non-blocking `soft_lint` hooks with redaction.
- **M3b-1 — Controlled `stdio` MCP Bridge** (`3f1f7b5`, *on `m3-ecosystem`*):
  - Zero-dependency JSON-RPC 2.0 `stdio` client (`opensymphony/mcp/`) with scrubbed env, forbidden sandbox/loader/TLS env blocklist, isolated temp `cwd`, 256 KiB message cap, bounded stdin `drain()` timeout, server-initiated request blocking (anti-sampling + flood cap), `bool`/`NaN` JSON-RPC `id` hardening, anti-Tool-Poisoning, anti-Rug-Pull (`schema_sha256` pinning + restart drift detection), `mcp_output` taint (including `isError=true`), circuit breaker, and lossless `taint_provenance` DB migration.
  - Read-only `GET /v1/mcp/servers` and `/v1/status` MCP summary.
- **File Write/Edit Disambiguation & Three-Repo Contract** (`5a5e5d1`, `3efe745`, *on `m3-ecosystem`*):
  - `FileEditTool` refuses ambiguous multi-match edits (returning count and all 1-based match lines, max 50, including overlapping matches) without mutating the file.
  - `FileWriteTool` adds optional `overwrite: bool = True` and strict 64-hex `expected_sha256` guards (handling `<absent>` sentinel and empty existing files).
  - Added `docs/ecosystem-contract.md` defining repository boundaries, five non-negotiable invariants, and shared data contracts across `opensymphony` · `agora-governance` · `hippo`.
- **Optional `[agora,hippo]` Plugin Adapters** (`123b548`, *on `m3-ecosystem`*):
  - Added optional extras (`agora`, `hippo`, `ecosystem`) in `pyproject.toml` with zero changes to core dependencies.
  - Added `PrecedentBackend` / `MemoryRecallProvider` protocols, `MemoryRecallItem`, `format_advisory_recall_block()` (strict `nonce`, opening/closing tag escaping, BiDi stripping, total byte cap), and fail-soft `safe_recall_advisory()` / `safe_store_clean_summary()` helpers in `opensymphony/extensions.py`.
  - Added lazy adapters `opensymphony/adapters/agora.py` (`AgoraPrecedentBackend`, `add()`-before-`overrule()`, multi-ID reload/revocation tracking, optional `redact_fn`) and `opensymphony/adapters/hippo.py` (`HippoMemoryRecallProvider`, clean-only `handoff_clean` writes, caller-managed `close()`).
  - Wired optional adapter hooks into `SymphonyEngine` (`DENY` mirror failure raises `503` while local SQLite remains authoritative; `handoff_clean` redacts secrets before forwarding).
- **Docs & Roadmap** (`d2e3921`, `235b839`, *on `m3-ecosystem`*):
  - Rewrote `README.md` for v0.4 (`symphony serve/run/tui`, `/v1` API, honest security boundaries), added `docs/roadmap.md` (`d2e3921`), and added `docs/audit-summary.md` (`235b839`).

### Security & Fixed
- Dual-audit remediations across M1 (`536733d`, `39a021c`, `62d8ad8`), M2 (`7f308df`, `e0c5490`), M3a (`064770e`), and M3b-1 (`b3167d4`). See `docs/audit-summary.md`.
- Windows CI fixes (`0613e76`, `683b8ea`, `32fafd3`): non-POSIX parent check in `file_sha256`, platform test guards, normalized POSIX precedent keys, and bytes I/O for LF fixtures in `FileEdit`/`FileWrite` tests.
- `decide_policy()` strictness composition (`DENY > SHIELD_THEN_ASK > ASK > ALLOW`) so `external_net` `P0`/`P1` tools cannot downgrade `DENY` or `SHIELD_THEN_ASK` to `ASK`.
- Ported core v0.2 regression assertions (`tests/test_v02_regression_handoff.py`): default-on TLS verification (`_resolve_tls_verify`) and safe structured tool-call JSON argument parsing without silent path corruption.

---

## [0.2.2] - Unreleased

### Fixed
- `_parse_tool_call` no longer silently corrupts Windows paths. The previous
  repair regex treated `\f`, `\b`, `\n`, `\t` and `\r` as valid JSON escapes,
  so `C:\Users\foo\bar.txt` was decoded into `C:\Users<FF>oo<BS>ar.txt` and the
  tool call went through with corrupted data. Parsing now tries strict →
  fully-literal → repair-invalid-escapes-only, prefers the literal reading
  whenever the strict parse produced control characters, and also switches to
  the literal reading for `\t`/`\n`/`\r` inside Windows paths (`E:\new` used
  to decode to `E:<LF>ew`). Real `\n`/`\t` escapes in ordinary message strings
  are preserved. Covered by `tests/test_tool_use_raw_backslash.py`
  (12 cases) and `tests/test_hardening.py`.
- `deploy_persistence.sh` loaded SSH credentials from `.deploy_env` but then
  overrode the 5060Ti connection strings with a hardcoded plaintext password;
  the override is gone and all four connection strings now must come from
  `.deploy_env`. **The password had already been public in git history —
  rotate it.**
- `docs` counts corrected: the offline suite is 463 tests (this file and the
  README badge previously said 377); the 0.2.0 entry said "up from 377" for a
  suite that had in fact been restructured *down* to 257.

### Added
- `search_corpus` production tool (issue #8): recursive literal or regex search
  with context lines, glob filtering, a case-sensitivity toggle and a result
  cap. No third-party dependencies.
- CI workflow (`.github/workflows/ci.yml`): ruff (critical rules) + pytest on
  `ubuntu-latest` and `windows-latest` across Python 3.11 and 3.12, plus a
  package build check. Tests that need live LLM credentials are marked
  `network` and run in a separate, manual-only job.

### Security
- External CLIs are located at runtime — `DREAMINA_CLI`, then `PATH`, then
  `~/.dreamina_cli/bin` — instead of a hardcoded `C:\Users\<author>\...` path
  baked into the published package. On Windows, `.bat` / `.cmd` targets are
  refused (their quoting via `cmd.exe` allows command injection through an
  argument such as an LLM-written prompt) and the current directory is not
  searched when resolving from `PATH`.
- The content factory's output root resolves from `NOVEL_OUTPUT_DIR` (the legacy
  `E:\novel_output` location is kept only where that drive is present) instead
  of a hardcoded drive letter that silently became a relative directory named
  `E:\novel_output` on other platforms.
- Task ids, scene ids and character names are reduced to single,
  traversal-free path components (including Windows device names such as
  `CON` / `NUL`), and a queue-provided `task.output_dir` is honoured only
  when it resolves inside the configured output root — so a crafted queue
  file cannot place generated images or text outside the factory's root.
- Image downloads go through a hardened helper: `http`/`https` only (redirects
  to other schemes are rejected before they are followed), a 20 MiB cap, a
  check against `Content-Length` so a truncated transfer is not kept, a random,
  exclusively created temporary file moved into place with a short-retry
  `os.replace` (Windows concurrent replace can transiently fail with
  `PermissionError`). The character-card tool uses the same helper instead of
  `urlretrieve`.
- TLS certificate verification is now **on by default** for LLM provider calls.
  Set `LLM_INSECURE_SKIP_TLS_VERIFY=1` to opt out on networks that intercept
  TLS. (All five supported provider endpoints present valid certificates.)

### Docs
- README: the gateway quickstart is corrected — the real entry point is
  `python -m opensymphony.kernel`, host/port are `--host` / `--port` flags,
  `create_app()` takes a kernel so uvicorn's `--factory` does not apply, and
  the provider list reflects the environment variables that exist. The
  endpoint table from PR #7 is kept (with a note on the `/bridge` WebSocket
  route). Documented the optional `SYMPHONY_API_KEY` gateway authentication
  and the Windows batch-file refusal.

---

## [0.2.1] - 2026-07-12

Published to PyPI without a changelog entry. The gateway quickstart section
and four `_parse_tool_call` regression cases from PR #7 (thanks
@dengluozhang-png) were merged around this time; the earlier items listed
under 0.2.2 above were *not* part of this release.

---

## [0.2.0] - 2026-06-13

### Security
- Path traversal protection in tools and workshop (prevent `../` escapes)
- Registry overwrite protection (prevent replacing core tools)
- Workshop sandbox isolation (restrict file I/O scope)
- Context isolation between agent sessions
- FanOut serialization safety (validate all inputs)
- Error message sanitization (no internal path/stack leaks)
- 32 blocked patterns for dangerous operations
- 37 dedicated security tests added

### Added
- Anthropic provider support (Claude models)
- Enhanced LLM Router with multi-provider failover
- Tool execution middleware with allow/deny hooks
- Production-grade tool safety layer

### Changed
- Agent tool execution now goes through safety middleware
- HTTP gateway error responses sanitized
- Kernel initialization hardened against injection

### Tests
- 257 tests passing (down from 377 in 0.1.0 — restructured suite)

---

## [0.1.0] - 2026-05-30

### Added
- Soul system with 13 built-in YAML personas and Soul Compiler
- Governance layer: voting, precedent, defense, human-in-the-loop
- Tool Workshop: agents can create and deploy tools at runtime
- Three-tier memory (L1 in-memory, L2 SQLite, L3 cloud)
- Declarative pipeline engine with retry and fallback
- HTTP gateway with SSE streaming
- Intent Bridge: natural language to structured intents
- LLM Router with multi-provider support (cloud + local)
- Agent pool, scheduler, and sandbox
- Novel pipeline and content factory apps
- 377 tests passing
