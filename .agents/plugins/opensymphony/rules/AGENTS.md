# OpenSymphony Integration Rules

When this plugin is active, OpenSymphony provides complementary governance,
memory, audit, and sandboxed tool-creation capabilities:

- **Souls (on-demand skills)**:
  - Use `soul-themis` for architecture/risk planning.
  - Use `soul-crit` for critical code/diff review.
  - Use `soul-shield` for security audits and sandbox probing.
  - Use `soul-athena` for quantitative evaluation and benchmarking.
- **MCP tools (`opensymphony` server)**:
  - `workshop_create_and_test` / `workshop_run` / `workshop_list` — create, verify, and run pure-data Python tools inside OpenSymphony's AST-checked subprocess sandbox.
  - `memory_store` / `memory_search` — persist and retrieve lessons using SQLite FTS5 BM25 search with LIKE fallback.
  - `audit_append` / `audit_verify` — maintain and verify the SHA-256 hash-chained L3 audit log.
  - `governance_check` — classify action risk via `DefenseLayer` and `HumanSafetyPolicy`.
