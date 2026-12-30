-- OpenSymphony M1 SQLite WAL schema (v0.4.0a1)

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    workspace_root TEXT NOT NULL,
    workspace_trust TEXT NOT NULL CHECK (workspace_trust IN ('trusted', 'untrusted')),
    mode TEXT NOT NULL CHECK (mode IN ('plan', 'build')),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    privileged_data_accessed INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    parent_run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    mode TEXT NOT NULL CHECK (mode IN ('plan', 'build')),
    status TEXT NOT NULL CHECK (status IN (
        'queued', 'running', 'waiting_approval', 'completed', 'failed', 'cancelled'
    )),
    entry_role TEXT NOT NULL,
    input_preview TEXT NOT NULL DEFAULT '',
    output_text TEXT NOT NULL DEFAULT '',
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    privileged_data_accessed INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    error_message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(session_id, created_at DESC);

CREATE TABLE IF NOT EXISTS workers (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    trust_zone TEXT NOT NULL CHECK (trust_zone IN ('untrusted', 'privileged', 'judge_isolated')),
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'created', 'running', 'waiting_approval', 'suspended', 'completed', 'failed', 'cancelled'
    )),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    prefix_hash TEXT NOT NULL DEFAULT '',
    output_text TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_workers_run ON workers(run_id);

CREATE TABLE IF NOT EXISTS session_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'tool')),
    content_json TEXT NOT NULL,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_session ON session_messages(session_id, id);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_run_seq ON events(run_id, seq);

CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    role TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prefix_hash TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL,
    pricing_known INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    success INTEGER NOT NULL DEFAULT 1,
    error_type TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_run ON llm_calls(run_id);
CREATE INDEX IF NOT EXISTS idx_llm_prefix ON llm_calls(prefix_hash);

CREATE TABLE IF NOT EXISTS taint_provenance (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL CHECK (source_type IN (
        'web_fetch', 'untrusted_workspace_file', 'scout_output', 'tainted_artifact', 'mcp_output'
    )),
    source_uri TEXT NOT NULL,
    producer_worker_id TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_taint_run ON taint_provenance(run_id);

-- File-level taint ledger. last_run_id uses ON DELETE SET NULL so deleting a session
-- never launders tainted files that still exist on disk.
CREATE TABLE IF NOT EXISTS tainted_artifacts (
    workspace_root_key TEXT NOT NULL,
    rel_path_key TEXT NOT NULL,
    rel_path_display TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    taint_ids_json TEXT NOT NULL,
    last_run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (workspace_root_key, rel_path_key)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    principal_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    trust_zone TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN (
        'allow', 'deny', 'ask', 'approved', 'scoped_approved',
        'guard_triggered', 'budget_exceeded', 'timeout', 'conflict'
    )),
    risk_level TEXT NOT NULL CHECK (risk_level IN ('P2', 'P1', 'P0')),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    params_preview TEXT NOT NULL DEFAULT '',
    result_status TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_run ON tool_calls(run_id);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    base_file_sha256 TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL CHECK (risk_level IN ('P2', 'P1', 'P0')),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    diff_preview TEXT NOT NULL DEFAULT '',
    require_shield_approve INTEGER NOT NULL DEFAULT 0,
    shield_worker_id TEXT NOT NULL DEFAULT '',
    shield_verdict TEXT NOT NULL DEFAULT '' CHECK (shield_verdict IN ('', 'approve', 'block')),
    shield_findings_json TEXT NOT NULL DEFAULT '[]',
    scope_paths_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (status IN (
        'pending', 'shield_running', 'shield_reviewed',
        'allowed_once', 'allowed_run_scope', 'denied', 'expired', 'cancelled'
    )),
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    decided_at REAL
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS precedents (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL CHECK (source IN ('policy', 'human_approved', 'auto_observed')),
    workspace_root TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    path_scope TEXT NOT NULL,
    max_risk_level TEXT NOT NULL CHECK (max_risk_level IN ('P1', 'P2')),
    requires_clean INTEGER NOT NULL DEFAULT 1 CHECK (requires_clean = 1),
    approved INTEGER NOT NULL CHECK (approved IN (0, 1)),
    conditions_json TEXT NOT NULL DEFAULT '[]',
    reasoning TEXT NOT NULL DEFAULT '',
    expires_at REAL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_precedents_lookup
    ON precedents(source, workspace_root, tool_name);

CREATE TABLE IF NOT EXISTS precedent_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    precedent_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('created', 'updated', 'revoked')),
    principal_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_precedent_audit_pid
    ON precedent_audit_log(precedent_id, id);
