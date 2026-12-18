# Changelog

All notable changes to this project will be documented in this file.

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
