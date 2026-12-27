# OpenSymphony v0.4 Dual-Audit Summary & v0.2 Regression Handoff

This document provides reviewer-facing context for the **Shield (Security)** and **Crit (Technical)** dual audits referenced in commit messages across `v0.4-next` (PR #10) and `m3-ecosystem`, plus the explicit **v0.2 → v0.4 regression coverage handoff**.

> **Note**: Original audit transcripts lived in the development session; this summary records the verifiable commit-level outcomes, key issues caught and fixed, and the test files covering each invariant in the repository.

---

## 1. Dual-Audit Commit Summary

| Milestone | Branch / PR Scope | Initial Commit | Audit Fix Commit(s) | Key Issues Caught & Resolved | Primary Test Suites |
|---|---|---|---|---|---|
| **M1 Foundation** | `v0.4-next` (PR #10) | `bdce750` | `536733d`, `39a021c` | Eliminated ReDoS vectors in secret redaction and `search_corpus`; hardened dangling config symlinks, `WorkspacePathGuard`, `AsyncNetGuard` IP pinning, deflate/gzip bomb caps, and `ExecutionGate` capability-token enforcement. | `tests/test_m1_foundation.py`, `tests/test_m1_audit_regressions.py` |
| **M1 Part 2** | `v0.4-next` (PR #10) | `b1dabc1` | `62d8ad8`, `0613e76` | Hardened DAG sibling isolation & `fail_fast` cancellation, SSE catchup/terminal race & `429` caps, chunked request body limits, midstream LLM error handling, Scout `max_output_bytes`/source URI integrity, CLI token guards, and Windows `file_sha256` parent check. | `tests/test_m1_part2.py`, `tests/test_m1_part2_audit_regressions.py` |
| **M2 Textual TUI** | `v0.4-next` (PR #10) | `0d94c46` | `7f308df`, `e0c5490` | Hardened ANSI/Rich markup sanitization (`markup=False` for untrusted text), SSE reconnect deduplication, approval modal safety guards, unmount async DOM refresh races, and `textual` lazy-import isolation. | `tests/test_m2_tui.py` |
| **M3a Ecosystem** | `m3-ecosystem` | `d803587` | `064770e`, `d2e3921` | Fixed `extensions` ↔ `runtime` circular import; isolated malformed `soft_lint` returns inside `try/except` with concurrency/timeouts/redaction; escaped opening & closing delimiter tags and control chars in `method_cards`; added provider preflight/timeout/`502`/`504` sanitization; added append-only `precedent_audit_log`, cross-principal `409` conflict protection, and fail-closed `tool_side_effect` checks. | `tests/test_m3a_ecosystem.py` |
| **M3b-1 Controlled `stdio` MCP** | `m3-ecosystem` | `3f1f7b5` | `b3167d4`, `d2e3921`, `683b8ea` | Fixed stalled stdin `drain()` deadlock (bounded timeout + force-kill); added Gate/Adapter timeout headroom so `notifications/cancelled` delivers; counted restart `initialize` failures in circuit breaker; bounded server-initiated RPC rejection tasks & flood kill; rejected `NaN`/`bool` JSON-RPC `id`s; blocked sandbox-override & loader/TLS env vars (`HOME`, `PATH`, `TMPDIR`, `PYTHON*`, `SSL_CERT_*`, etc.); redacted/truncated `rejected_tools`; rejected duplicate tool names fail-closed; fixed Windows precedent key normalization in test. | `tests/test_m3b_controlled_mcp.py` |

### Remaining Known Non-Blocking Notes
- **No kernel/OS sandbox yet**: Application-level governance only (documented in `HONEST_SECURITY_BOUNDARIES` and `README.md`); optional `SandboxBackend` is planned for Phase 3 (`docs/roadmap.md`).
- **Live reauthorization (`ALLOW → ASK`)**: Noted for future shared-state concurrent workers (current parallel DAG nodes use isolated `node_state`).
- **`soft_lint` pre-completion window**: Runs concurrently with a 5s cap before `runs.status='completed'` is committed.
- **No macOS runner in CI yet**: `.github/workflows/ci.yml` runs `ubuntu-latest` + `windows-latest` (Python 3.11/3.12) + `build` wheel smoke test.
- **Action deprecation warning**: `actions/checkout@v4` and `actions/setup-python@v5` emit GitHub's Node.js 20 deprecation notice on Windows runners.

---

## 2. v0.2 → v0.4 Regression Coverage Handoff

Legacy v0.2 tests relocated to `examples/legacy_v02/tests/` are intentionally excluded from the v0.4 CI gate because the v0.2 runtime (`SymphonyKernel`, `agents`, `gateway`, `apps/novel`, `dreamina` CLI) is archived. Below is the mapping for the security/cross-platform regressions highlighted during PR #10 review:

| Legacy v0.2 Regression Area | Legacy Reference | v0.4 Status & Location |
|---|---|---|
| **Windows reserved device names (`CON`, `NUL`, etc.) & path traversal** | `examples/legacy_v02/tests/test_hardening.py` (`test_windows_reserved_device_names_are_prefixed`, `test_task_id_cannot_escape_the_media_root`) | **Covered**: `opensymphony/utils/pathsafe.py` & `opensymphony/tools/path_guard.py`; tested in `tests/test_m1_audit_regressions.py` (`".ssh"`, `".env::$DATA"`, `"CON"`, `"NUL.txt"`) and `tests/test_m1_foundation.py`. |
| **Raw backslash / `\t\n\r` tool-call path corruption** | `examples/legacy_v02/tests/test_tool_use_raw_backslash.py` | **Redesigned + Covered**: v0.4 drops regex `TOOL_CALL:` text parsing in favor of native JSON function calling (`opensymphony/llm/providers.py::_parse_json_args`). Valid JSON double-backslash Windows paths round-trip intact; invalid single-backslash JSON is never silently repair-corrupted into control characters (returned under `_raw_invalid_json` so `PathGuard` rejects it). Tested in `tests/test_v02_regression_handoff.py`. |
| **TLS verification on by default (opt-out only via `LLM_INSECURE_SKIP_TLS_VERIFY=1`)** | `examples/legacy_v02/tests/test_hardening.py` (`test_tls_verification_is_on_by_default`) | **Covered**: `opensymphony/llm/providers.py::_resolve_tls_verify()` defaults to `True`, and `opensymphony/tools/net_guard.py` hardcodes `verify=True` on pinned transports. Tested in `tests/test_v02_regression_handoff.py`. |
| **Hardened HTTP downloads (scheme restriction, symlink refusal, size/truncation caps)** | `examples/legacy_v02/tests/test_hardening.py` (`test_download_*`) | **Replaced by `AsyncNetGuard` + `ScoutSubprocessRunner`**: HTTP/HTTPS-only, SSRF IP pinning, redirect re-validation & header stripping, gzip/deflate bomb caps, and `max_output_bytes` enforcement. Tested in `tests/test_m1_foundation.py`, `tests/test_m1_audit_regressions.py`, and `tests/test_m1_part2_audit_regressions.py`. |
| **Windows UTF-8 / cp1252 fixture handling** | v0.2 CI hardening (`PYTHONUTF8=1`) | **Covered**: `.github/workflows/ci.yml` sets `PYTHONUTF8: "1"` on all matrix jobs; file I/O explicitly passes `encoding="utf-8"`; verified on `windows-latest` (Python 3.11 & 3.12). |
| **External CLI `.bat`/`.cmd` refusal & no CWD `PATH` lookup (`dreamina`)** | `examples/legacy_v02/tests/test_hardening.py` (`test_windows_batch_cli_is_refused`, `test_windows_path_lookup_ignores_current_directory`) | **N/A in v0.4**: `dreamina` CLI tool is archived in `examples/legacy_v02/`; v0.4 has no arbitrary CLI wrapper. (Phase 1's planned allowlisted command tool will enforce `argv`-only `shell=False` and explicit executable allowlisting.) |
| **No hardcoded username paths** | `examples/legacy_v02/tests/test_hardening.py` (`test_no_hardcoded_username_paths_in_package`) | **N/A / clean**: v0.4 resolves paths exclusively from `Path.home()`, `XDG_CONFIG_HOME`/`APPDATA`, and configured `workspace.allowed_roots`. |
