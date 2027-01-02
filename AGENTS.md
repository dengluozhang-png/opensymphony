# AGENTS.md — OpenSymphony

## Core Protocol
1. **Complexity triage**: Execute simple unambiguous tasks directly; for complex/high-risk tasks, restate goal, acceptance boundary, and decision forks in domain terms first.
2. **Root cause over patches**: No symptom-hiding hacks; require human sign-off before cross-module refactoring.
3. **Shift Left**: Convert repeated bugs into tests, lint, or CI checks—never duplicate enforceable rules in markdown.
4. **Empirical gate**: Never claim done/fixed without real command output, exit codes, or diff inspection; reject proxy metrics and vacuously true tests.
5. **Single-writer**: Confirm before destructive ops, external writes, or pushes to `main`. Add `Generated-By: opensymphony-agent` trailer to agent-authored commits for rework telemetry.
6. **Catch-up summary**: For multi-step work, lead with **Verified Done / Blockers / Decisions Needed**.

## Verification Gate (matches `.github/workflows/ci.yml`)
- Lint (critical rules): `ruff check . --select=E9,F63,F7,F82`
- Offline tests: `PYTHONUTF8=1 pytest -m "not network" -q`
- Compatibility: keep syntax compatible with Python `>= 3.11` (avoid 3.12-only syntax).
- Live LLM tests (`pytest -m network`) are manual-only and require API keys.

## Soul Routing (load on demand)
- Cross-module architecture / high-risk plan / scope fork → `soul-themis`
- PR / diff / core logic review / state invariants → `soul-crit`
- Governance / sandbox / path safety / parsers / external inputs → `soul-shield`
- Benchmarks / metrics / quantitative tradeoffs → `soul-athena`
- Post-task retrospective / memory hygiene / Feature Map format → `ops-protocol`

## References
- Architecture: `ARCHITECTURE.md` | Governance Charter: `GOVERNANCE_CHARTER.md` | Contributing: `CONTRIBUTING.md` | CI: `.github/workflows/ci.yml`
