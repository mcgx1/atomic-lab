package store

// migrations are applied in order inside a transaction. Never edit an applied
// migration in place; append a new one instead.
var migrations = []string{
	// v1: initial schema
	`
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
  totp_secret_enc BLOB,
  disabled INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_enrollments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  enrollment_id TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  max_uses INTEGER NOT NULL DEFAULT 1000,
  uses INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
  agent_id TEXT PRIMARY KEY,
  enroll_id TEXT,
  arch TEXT NOT NULL,
  os TEXT,
  kernel TEXT,
  agent_version TEXT NOT NULL,
  source_ip TEXT,
  state TEXT NOT NULL DEFAULT 'online',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  disconnected_at INTEGER,
  labels TEXT NOT NULL DEFAULT '{}',
  public_key BLOB
);
CREATE INDEX IF NOT EXISTS idx_agents_state_last_seen ON agents(state,last_seen);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  payload BLOB NOT NULL,
  state TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 5,
  target_selector TEXT,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  result TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state,priority,created_at);

CREATE TABLE IF NOT EXISTS propagation_jobs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'credential',
  cidrs TEXT NOT NULL,
  ports TEXT NOT NULL,
  plugin_ids TEXT NOT NULL DEFAULT '[]',
  check_only INTEGER NOT NULL DEFAULT 1,
  max_exploit_attempts INTEGER NOT NULL DEFAULT 1,
  credential_profile TEXT NOT NULL DEFAULT '',
  concurrency INTEGER NOT NULL DEFAULT 8,
  state TEXT NOT NULL,
  stats TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);

CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  address TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp',
  fingerprint TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  job_id TEXT,
  agent_id TEXT,
  UNIQUE(address, port)
);

CREATE TABLE IF NOT EXISTS credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile TEXT NOT NULL,
  username_enc BLOB NOT NULL,
  password_enc BLOB NOT NULL,
  username_hint TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  result TEXT NOT NULL,
  request_id TEXT,
  source_ip TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);

CREATE TABLE IF NOT EXISTS exploit_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id INTEGER NOT NULL REFERENCES assets(id),
  job_id TEXT,
  plugin_id TEXT NOT NULL,
  cve TEXT,
  check_status TEXT NOT NULL,
  exploit_status TEXT NOT NULL DEFAULT 'not_attempted',
  evidence TEXT,
  error_class TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(asset_id, plugin_id, job_id)
);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON exploit_findings(asset_id);
`,
	// v2: propagation job leasing + JSON spec for the worker
	`
ALTER TABLE propagation_jobs ADD COLUMN worker_id TEXT NOT NULL DEFAULT '';
ALTER TABLE propagation_jobs ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE propagation_jobs ADD COLUMN spec_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE propagation_jobs ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_propagation_jobs_state ON propagation_jobs(state,created_at);
`,
	// v3: API idempotency response cache for POST task/job creation
	`
CREATE TABLE IF NOT EXISTS idempotency_keys (
  key TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER NOT NULL,
  body BLOB NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idempotency_created ON idempotency_keys(created_at);
`,
	// v4: indexes for asset/finding listings and lease scans
	`
CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_status ON assets(status);
CREATE INDEX IF NOT EXISTS idx_findings_job ON exploit_findings(job_id);
CREATE INDEX IF NOT EXISTS idx_propagation_jobs_lease ON propagation_jobs(state,lease_until,created_at);
	`,
	// v5: fencing lease id for propagation jobs
	`
ALTER TABLE propagation_jobs ADD COLUMN lease_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_propagation_jobs_lease_id ON propagation_jobs(id,lease_id,state);
`,
	// v6: per-agent task assignments with lease fencing for offline redelivery
	`
CREATE TABLE IF NOT EXISTS task_assignments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',
  attempt INTEGER NOT NULL DEFAULT 0,
  retryable INTEGER NOT NULL DEFAULT 1,
  lease_id TEXT NOT NULL DEFAULT '',
  lease_until INTEGER NOT NULL DEFAULT 0,
  execution_deadline INTEGER NOT NULL DEFAULT 0,
  result TEXT,
  error_code TEXT,
  error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  accepted_at INTEGER NOT NULL DEFAULT 0,
  finished_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE(task_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_task_assignments_agent_state ON task_assignments(agent_id,state,lease_until);
CREATE INDEX IF NOT EXISTS idx_task_assignments_task ON task_assignments(task_id);
ALTER TABLE tasks ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT '';
`,
	// v7: persisted agent capability list (from HELLO.caps) for task admission
	`
ALTER TABLE agents ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]';
`,
}
