# Three-Repository Ecosystem Contract (`opensymphony` · `agora-governance` · `hippo`)

> **Status**: Step 0 Design Contract (approved baseline: `opensymphony` **v0.4+** / `m3-ecosystem`, **optional plugin extras** `opensymphony[agora,hippo]`).
>
> Single-package installation (`pip install opensymphony`) remains **100% standalone** with zero hard dependencies on `agora-governance` or `hippo`, backed by its built-in SQLite WAL governance engine.

---

## 1. Repository Boundaries & Hard Non-Overlap Rules

| Repository | Role | Allowed Dependencies | Explicit Non-Goals |
|---|---|---|---|
| **`opensymphony`** *(core)* | Governed multi-role async orchestration runtime, `ExecutionGate`, `TaintEngine`, `ApprovalManager`, `/v1` HTTP + SSE, controlled MCP bridge | Zero hard dependency on `agora` or `hippo` (optional extras `[agora,hippo]`) | Does not delegate atomicity of `ExecutionGate` + `TaintEngine` + `ApprovalManager` out of its local transaction |
| **`agora-governance`** *(optional extra)* | Pure structured-tool policy evaluator + append-only **tamper-evident** SHA-256 hash-chain precedent library | Zero dependency on `opensymphony`; optional read-only recall hint hook for `hippo` | Does **not** orchestrate agents; does **not** use free-text-only risk classification; never claims hash chains prevent same-UID rewrite |
| **`hippo`** *(optional extra)* | Clean-only long-term memory, read-only citation/precedent reference recall, and version-lineage evaluation (`hippo.eval`) | Zero dependency on `opensymphony` or `agora-governance` | Does **not** approve actions; **never** grants `ALLOW` decisions; semantic similarity never overrides deterministic scope rules |

---

## 2. Five Non-Negotiable Security Invariants

1. **Deterministic Gate vs. Semantic Recall Separation**
   - `hippo` recall results are **advisory read-only context only**, shown to human approvers or isolated judges (`crit` / `shield`) wrapped in randomized nonce `<untrusted_data_*>` tags.
   - Automatic `ALLOW` / `DENY` decisions **only** accept exact, deterministic matches on `(workspace_root_key, tool_name, normalized_scope, risk_level, requires_clean)`.
2. **Fail-Closed Enumeration & Typing**
   - Unknown `risk_level`, unknown `side_effect`, unknown `tool_name`, or missing `tainted` metadata **must** fail closed to `DENY` / `ESCALATE`.
   - `RiskLevel` values are normalized strictly (`"P0" | "P1" | "P2"`); enum-vs-string mismatches (e.g. `RiskLevel.P0 != "P0"`) must never downgrade `P0`.
3. **Unwaivable Boundaries**
   - `P0`, `TAINTED`, and `external_net` actions can **never** be waived by `human_approved ALLOW` precedents or trust counters.
   - `DENY` always overrides `ALLOW`.
   - Policy composition always takes `max_strictness(trifecta_action, matrix_action)` with order `DENY > SHIELD_THEN_ASK > ASK > ALLOW`.
4. **Honest Tamper-Evidence Labeling**
   - Local SHA-256 hash chains in `agora-governance` and `hippo` provide **tamper-evidence** against accidental corruption and truncation, **not** cryptographic immutability against a malicious same-UID process that can rewrite the file and recompute hashes.
5. **Async-Safe, Zero-Dual-Write-Tear Integration**
   - Pure policy evaluation is synchronous and I/O-free; any external store/recall call must be `async` with explicit timeout and fail-soft (for `hippo` recall) or fail-closed (for `agora` policy/deny checks).
   - `opensymphony` retains authoritative SQLite WAL transaction state for runs, taints, budgets, and approvals; external plugins receive immutable event/snapshot payloads.

---

## 3. Shared Minimal Data Contract (v1 Draft)

All three repos should align on these exact normalized field names and literal domains:

```python
RiskLevel = Literal["P2", "P1", "P0"]
SideEffect = Literal["none", "local_write", "external_net"]
PolicyAction = Literal["ALLOW", "ASK", "SHIELD_THEN_ASK", "DENY"]
PrecedentSource = Literal["policy", "human_approved", "auto_observed"]
```

### 3.1 `StructuredToolAction` (input to Layer 1 policy evaluation)
| Field | Type | Required | Notes |
|---|---|---|---|
| `workspace_root_key` | `str` | Yes | NFC + casefold + POSIX `/`, preserving bare POSIX `/` |
| `tool_name` | `str` | Yes | Exact registered tool name (never free-text shell prompt) |
| `side_effect` | `SideEffect` | Yes | From trusted `ToolManifest`, never self-reported by remote tool |
| `risk_level` | `RiskLevel` | Yes | Effective risk after dynamic `P0` target escalation |
| `normalized_scope` | `str` | Yes | Exact relative POSIX path/prefix (no `*`, `?`, `[`, `]`, `..`) or exact `mcp__...` tool name |
| `tainted` | `bool` | Yes | Fail-closed: callers must pass explicitly |
| `taint_ids` | `tuple[str, ...]` | Yes | Immutable provenance IDs (`frozenset[str]` inside `opensymphony` `ToolInvocation`) |
| `privileged_data_accessed` | `bool` | Yes | Tracks trusted-workspace reads for Lethal Trifecta |
| `mode` | `Literal["plan", "build"]` | Yes | Live run mode snapshot |

### 3.2 `PrecedentRecord` (Layer 2 deterministic precedent)
| Field | Type | Notes |
|---|---|---|
| `id` | `str` | Deterministic prefix (`pol_` / `hum_`) + hash |
| `source` | `PrecedentSource` | Only `'policy'` and `'human_approved'` participate in evaluation; `'auto_observed'` is ignored |
| `workspace_root` | `str` | Normalized key |
| `tool_name` | `str` | Exact tool name |
| `path_scope` | `str` | Normalized non-wildcard scope |
| `max_risk_level` | `Literal["P1", "P2"]` | `P0` is never waivable by `ALLOW` |
| `requires_clean` | `bool` | Always `True` for `ALLOW` |
| `approved` | `bool` | `False` = `DENY` (unconditional override); `True` = `ALLOW` |
| `reasoning` | `str` | Redacted, prefixed with `[principal.id]` |
| `expires_at` | `float \| None` | Finite UTC timestamp or `None` |
| `created_at` | `float` | Creation UTC timestamp |
| `prev_hash` / `entry_hash` | `str` | Optional full SHA-256 chain fields (required in `agora-governance`) |

### 3.3 `MemoryRecallItem` (advisory-only from `hippo`)
| Field | Type | Notes |
|---|---|---|
| `memory_id` | `str` | Unique record ID in `hippo` |
| `kind` | `Literal["clean_summary", "precedent_ref", "citation"]` | Never an executable policy rule |
| `text` | `str` | Always wrapped in `<untrusted_data_*>` before model/judge display |
| `confidence` | `float` | `[0.0, 1.0]` retrieval confidence |
| `parent_version` | `str \| None` | Supports `hippo.eval` lineage regression comparison |
| `overruled` | `bool` | Flags superseded precedents/memories |

---

## 4. Optional Plugin Protocols in `opensymphony`

Adapters attach cleanly without modifying core `ExecutionGate` invariants (mirroring M3a's `MethodCardProvider` pattern):

- **`PrecedentBackend` *(implemented on `m3-ecosystem` as `opensymphony[agora]`)***:
  - Optional async sink/sync mirror for `human_approved` precedents and tamper-evident hash-chain verification (`verify_chain()`).
  - If unreachable on write: fail-closed or queue durably; never silently drop `DENY` precedents.
- **`MemoryRecallProvider` *(implemented on `m3-ecosystem` as `opensymphony[hippo]`)***:
  - Write path: accepts **only** audited, taint-free summaries emitted by `POST /v1/sessions/{id}/handoff_clean`.
  - Read path: returns bounded `list[MemoryRecallItem]` strictly as advisory context for human approvals / isolated judges (timeout + fail-soft; **never** enters `decide_policy()`).
- *Packaging note*: Until `agora-governance>=0.1.0` and `hippo-llm>=0.3.2` feature branches are merged and published to PyPI, install locally via `pip install -e ../agora-governance -e ../hippo`.

---

## 5. Implementation Sequence

1. **`opensymphony` (done / active on `m3-ecosystem`)**:
   - Unambiguous `FileEditTool` (refuses multi-match edits with all matching line numbers) and optional `overwrite` / `expected_sha256` guards on `FileWriteTool`.
   - Maintain this contract as the canonical reference for `agora-governance` and `hippo`.
2. **`agora-governance`**:
   - Fix packaging (`setuptools.build_meta`), align package/README API names, add tests + CI.
   - Fix `RiskLevel.P0` enum comparison bypass; implement `StructuredToolAction` fail-closed classifier.
   - Upgrade `PrecedentStore` to append-only full SHA-256 chain + `verify_chain()` (labeled tamper-evident).
3. **`hippo`**:
   - Fix `_approved_cache` cold-start `NameError`, include `governance/` in package & CI, add ambiguity guard to semantic `memory_forget`.
   - Preserve full cross-day SHA-256 chain + `verify_chain()`; expose read-only `MemoryRecallItem` schema + `hippo.eval` parent-vs-child regression checks.
4. **Optional adapter integration (`opensymphony[agora,hippo]`) *(implemented on `m3-ecosystem`)***:
   - Wire optional extras in `pyproject.toml`, add joint end-to-end tests proving: (a) `hippo` recall never produces `ALLOW`, (b) `agora` `DENY` propagates and `verify_chain()` passes, (c) removing both extras leaves standalone `opensymphony` 100% functional.
   - Lifecycle note: `SymphonyEngine.stop()` does not own externally injected providers, so callers constructing `HippoMemoryRecallProvider` must call `await provider.close()` on shutdown.
