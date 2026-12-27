# Atomic-Lab Protocol (as implemented)

This document reflects the code in `internal/protocol`, `internal/gateway`, `internal/agent`, `internal/api`, `internal/admin` and `internal/propagation/exploit`. It is for an isolated local-VM lab only.

## 1. ATM2 frame

Header size = **21 bytes** (big-endian multi-byte integers):

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 4 | Magic | ASCII `ATM2` |
| 4 | 1 | Version | `2` |
| 5 | 2 | Type | `uint16`, see message table |
| 7 | 2 | Flags | bit0 request-ACK, bit1 response |
| 9 | 8 | Seq | `uint64`, sender monotonic |
| 17 | 4 | PayloadLen | `uint32`; default max 1 MiB, hard max 16 MiB |
| 21 | N | Payload | JSON (strict decode: unknown fields rejected) |

Sentinel errors (`internal/protocol`): `ErrBadMagic`, `ErrUnsupportedVersion`, `ErrFrameTooLarge`, `ErrShortFrame`, `ErrNilFrame`.

## 2. Agent gateway (TLS 1.3 + ATM2)

Default lab address `127.0.0.1:1995`. Server requires TLS 1.3 certificate. Agent verifies the certificate SPKI SHA-256 pin (`ServerPinSHA256`); pin mismatch aborts.

### Registration sequence

1. Agent → C2 `HELLO` (type `0x0001`):
   `{versions:[2], agent_id, enroll_id, arch, os, kernel, agent_version, nonce_a, caps}`
   - `nonce_a`: 32 random bytes lowercase hex.
2. C2 → Agent `CHALLENGE` (`0x0002`):
   `{session_id, nonce_s, ts, enroll_id}`
   - `session_id`: 16 random bytes hex; `nonce_s`: 32 random bytes hex.
3. Agent computes HMAC key = `hex(SHA-256(enrollment_token))` (which equals `agent_enrollments.token_hash` stored by C2) and
   `HMAC = hex(HMAC-SHA256(key, nonce_a + "|" + nonce_s + "|" + session_id + "|" + agent_id))`.
   Agent → C2 `AUTH` (`0x0003`): `{session_id, agent_id, hmac, pubkey?}`.
4. C2 verifies session/agent binding, constant-time HMAC, enrollment status/max_uses/expiry, consumes one enrollment use, upserts `agents`, registers a Hub session.
5. C2 → Agent `AUTH_OK` (`0x0004`): `{session_id, heartbeat_interval_sec, idle_timeout_sec, server_time}`.
   Failure: `AUTH_ERR` (`0x0005`): `{code, message?}` with codes such as `ERR_UNSUPPORTED_VERSION`, `ERR_BAD_HELLO`, `ERR_EXPECTED_AUTH`, `ERR_AUTH_FAILED`, `ERR_INTERNAL`.

### Authenticated session

- `HEARTBEAT` (`0x0010`): `{seq_hb, ts, load?}`; C2 replies `HEARTBEAT_ACK` (`0x0011`) `{seq_hb, server_time}`. C2 idle deadline defaults 90s; agent read timeout = 3*interval + 5s.
- `TASK_ASSIGN` (`0x0020`): `{task_id, type, payload, ttl_sec?, idempotency_key?}`. Agent executes with a cache keyed by `task_id`.
- `TASK_CANCEL` (`0x0023`): C2 → Agent `{task_id}` (cancel context for running task if any).
- `TASK_RESULT` (`0x0022`): Agent → C2 `{task_id, status:"ok"|"error"|"rejected", error_code?, output?}`. Gateway updates `tasks.state` to `succeeded`/`failed`.
- `TELEMETRY` (`0x0030`), `TASK_ACCEPT` (`0x0021`) accepted; not persisted yet.
- Unknown frame types get `ERROR` (`0x7F00`) `{code:"ERR_UNKNOWN_TYPE", message:type}`.

Current agent task executor implements `noop` and `ping`; other task types return `status:"error", error_code:"ERR_UNSUPPORTED_TASK"` (clean failure, connection stays up).

## 3. Hub semantics

- One active session per `agent_id`; a new registration closes/replaces the old session (`CloseReason="replaced"`).
- Per-session bounded send queue (`SendQueue`, default 256). `SendToAgent`/`Broadcast` are non-blocking; queue full returns `ErrQueueFull` or counts as dropped.
- Dedicated writer pump uses the per-frame write deadline; read loop updates `last_seen`. Idle sweep closes sessions after `idle_timeout_sec` and marks agent offline in SQLite on disconnect.

## 4. HTTPS API v1

Default `127.0.0.1:8443`, TLS 1.3. Auth: `Authorization: Bearer <token>`; DB stores only `SHA-256(token)` (`api_tokens.token_hash`), scopes are space/comma separated (`admin`, `operator`, `viewer`). Per-IP rate limit 20/s burst 40. Errors: `{"error":{"code","message","request_id"}}`, `X-Request-ID` echoed.

| Method & path | Scope | Description |
|---|---|---|
| `GET /api/v1/healthz` | none | `{"status":"ok"}` |
| `GET /api/v1/agents` | read | stored agents + live online flag from Hub + online_count |
| `GET /api/v1/agents/{id}` | read | one agent |
| `GET /api/v1/tasks?limit=` | read | recent tasks |
| `POST /api/v1/tasks` | write | create task `{id?, type, payload?, priority?, target_selector?, ttl_seconds?, idempotency_key?}`; allowed types `noop,ping,attack,legacy_attack,local_privesc_check,local_privesc_run,update`; if selector `all` broadcasts, if selector is agent id queues to that agent and sets state `assigned` when queued |
| `GET /api/v1/tasks/{id}` | read | one task |
| `POST /api/v1/tasks/{id}/cancel` | write | terminal-state check, sets `cancelled`, queues `TASK_CANCEL` if selector set |
| `GET /api/v1/audit?limit=` | admin | recent audit entries |
| `GET /api/v1/plugins` | read | built-in exploit plugin metadata |
| `GET /api/v1/assets` | read | recent assets (status/job/agent/fingerprint) |
| `GET /api/v1/findings?job_id=&asset_id=&limit=` | read | exploit findings |
| `POST /api/v1/propagation/jobs` | write | create pending propagation job (credential or exploit mode; plugin_ids, check_only default true, payload_options, callback fields, artifact_id/path) |
| `GET /api/v1/propagation/jobs` / `GET /api/v1/propagation/jobs/{id}` | read | list/get propagation jobs |
| `GET /api/v1/artifacts` | read | artifact manifest entries |
| `POST /api/v1/artifacts/{id}/download-token` | write | issue one-time short-lived token; returns token + artifact manifest entry |
| `GET /api/v1/artifacts/{id}/download?token=` | token | one-time download; returns raw artifact bytes with `X-Artifact-SHA256` |
| `GET /api/v1/users` | admin | list users (no password hashes) |
| `POST /api/v1/users` | admin | create user `{username,role,password?}`; generated password returned once when omitted |
| `PATCH /api/v1/users/{username}` | admin | update `{role?,disabled?}`; last-admin demotion/disable refused (409) |
| `DELETE /api/v1/users/{username}` | admin | delete user; last-admin delete refused (409) |
| `GET /api/v1/tokens` | admin | list API token metadata (no plaintext/hash) |
| `POST /api/v1/tokens` | admin | create token `{name,scopes,ttl_hours?}`, plaintext returned once |
| `POST /api/v1/tokens/{id}/revoke` | admin | revoke token |
| `GET /api/v1/metrics` | read | JSON snapshot: agents/tasks/propagation_jobs/assets/findings totals and state/status maps |

`POST /api/v1/tasks` and `POST /api/v1/propagation/jobs` support the `Idempotency-Key` header (1..128 chars). The first successful 2xx response is stored in SQLite (`idempotency_keys`, migration v3) keyed by actor+method+path+key; replay returns the same status/body with `Idempotency-Replayed: true`. Failed (non-2xx) responses are not cached, so a corrected request may reuse the key.

Request JSON is strict (unknown fields rejected) and body-limited (`api.max_body_bytes`, default 1 MiB). `Idempotency-Key` header is accepted in request struct but dedup storage is not yet implemented; use explicit task `id` for idempotent creates (duplicate ID returns 409).

## 5. Admin SSH

Default `127.0.0.1:2222`. Host key auto-created at `admin_ssh.host_key_file` (Ed25519, mode 0600). Authentication is public key only; entries in `authorized_keys` map key comment (fallback: SSH username) to a C2 user account; disabled/unknown users are rejected. RBAC from `users.role`:

- `viewer`: `help status agents agent tasks task`
- `operator`: + `create cancel`
- `admin`: + `users audit`

Both interactive shell and `exec` requests are supported. Every `create`/`cancel` appends an audit entry with actor/action/target/result/detail.

## 6. Exploit plugin protocol (`internal/propagation/exploit`)

`ExploitPlugin`: `Meta() VulnMeta`, `Fingerprint(ctx,Target)`, `Check(ctx,Target,*Fingerprint)`, `Exploit(ctx,Target,*Fingerprint,PayloadSpec)`, `Cleanup`.
`Executor`: `Kind()`, `Run(ctx,cmd,timeout)`, `Upload(ctx,reader,remotePath,mode)`, `Close()`.

Enumerator pipeline per target×plugin: `Fingerprint → Check`; if `EnableExploit` is false (default), stops at `vulnerable`; if true and Check vulnerable, calls `Exploit` up to `MaxExploitAttempts`. Statuses: `not_vulnerable, vulnerable, exploited, exploit_failed, error`.

Built-in plugins:

| ID | Port | Status |
|---|---|---|
| `V-FileDump-1.4.2-stack-overflow` | 9999 | lab reference; `X-Name` overflow → reverse callback → `ConnExecutor` line protocol (`<cmd>\n`, `PUT <path> <mode> <b64>\n` → `OK`) |
| `V-20-redis-unauthorized` | 6379 | RESP fingerprint, read-only check, safe `SET/GET/DEL` probe returning `RedisExecutor` (Redis command level) |
| `V-21-docker-api-unauthorized` | 2375 | `/version` fingerprint, Check read-only, lab exploit creates privileged host-network container with `/:/host`, returns `DockerExecutor` |
| `V-01-shellshock` | 80/443/8080/8081 | CGI path fingerprint, echo-marker active Check, `ShellshockExecutor` via per-request HTTP header function import |

## 7. Propagation worker protocol (library)

`propagation.Engine`: SSH (`x/crypto/ssh` password auth + TOFU host key store) and Telnet (IAC negotiation + prompt state machine). `Propagator.RunJob` bounded worker pool; artifact delivery: upload → `sha256sum -- <path>` constant-time compare → `nohup <path> >/dev/null 2>&1 & echo $!`; verify/start failure cleans only the uploaded path. Job reports redact passwords. Encrypted credential profiles are AES-256-GCM (`internal/vault` + `internal/propagation/credentials.go`).

Worker RPC is implemented as mTLS HTTPS JSON in `internal/propagatorrpc`:

- `POST /rpc/v1/lease` body `{worker_id}` → `{job:{...}}` or `{retry_after_sec}`; server requires a verified client certificate and binds `worker_id` to the certificate CN.
- `POST /rpc/v1/jobs/{id}/heartbeat` body `{worker_id}` → `{ok, lease_until}` (extends lease; 409 when not owned/running).
- `POST /rpc/v1/jobs/{id}/results` body `{worker_id, final, stats, results:[{address,port,protocol,status,credential_id,remote_path,error,elapsed_ms}], findings:[{address,port,protocol,plugin_id,cve,check_status,exploit_status,evidence,error_class}]}` → `{ok, assets_updated, findings_stored}`. Results upsert `assets`; findings upsert `exploit_findings`; `final=true` marks job `completed`.
- SQLite lease is atomic; pending or expired running jobs (lease_until < now) can be re-leased; worker_id ownership required for heartbeat/progress.
- Exploit jobs (`mode=exploit`) carry `plugin_ids`, `check_only` (default true), `max_exploit_attempts`, `payload_options`, `callback_listen`, `callback_advertise_host`, `callback_timeout_sec`. Worker runs `exploit.Registry.Enumerate`, reports one `FindingReport` per target×plugin (`check_status`: vulnerable/not_vulnerable/error; `exploit_status`: not_attempted/success/failed/error class) and one aggregated `TargetResult` per target (asset status `delivered`/`exploited`/`exploit_delivery_failed`/`vulnerable`/`not_vulnerable`/...). If an artifact is supplied and the Executor kind supports delivery (`ssh`, `telnet`, `shellshock-http`, `docker-exec`, `conn-shell`), worker calls Deliver; `redis` Executor is reported as `exploited` without delivery.
- Auto lab-autopilot jobs (`mode=auto`) probe TCP reachability for explicit targets or CIDRs×ports (if ports empty worker uses common ports), infer protocol per port, then run the exploit plugin registry with all plugins unless `plugin_ids` is set; `check_only=false` is still required to actually exploit. If worker has credentials/profile, it also runs credential propagation on open SSH/Telnet ports. Stats include `auto_probed`, `open_ports` (and `no_open_ports` when none reachable).
- C2 `[autopilot]` scheduler (optional, lab-only): every `interval_sec` it checks for an active (`pending`/`running`) `mode=auto` job with `name_prefix`; if none, it creates one from configured `cidrs`, `ports`, `plugin_ids`, `artifact_id`, `check_only`, `max_exploit_attempts`, `concurrency`. With `follow_discovered_subnets=true` it also appends the `/24` containing each online asset (agent_id set or status online) to the next job's CIDR list. Worker scope remains authoritative and skips out-of-scope targets.

Online confirmation: when `internal/gateway` registers an agent with source IP X, `MarkAssetsOnlineByIP(X, agentID)` changes matching `delivered`/`delivered_no_callback`/`login_ok`/`auth_ok` assets to `online` with `agent_id`.

## Task lease protocol (`task_lease_v1`)

Current agents advertise `"task_lease_v1"` in `HELLO.caps`. Task delivery is backed by
`task_assignments` rows (one per task x agent): `pending -> leased -> accepted -> succeeded|failed`, plus `cancelled`, `expired` and `needs_reconcile`.

- `TASK_POLL` (`0x0024`): Agent -> C2 `{limit?}`. The C2 leases up to `limit` pending
  assignments for the authenticated agent (plus requeues expired ones) and sends
  corresponding `TASK_ASSIGN` frames. The agent polls immediately after AUTH_OK and on
  each heartbeat tick; the gateway also pushes pending assignments right after registration.
- `TASK_ASSIGN` (`0x0020`) adds optional `lease_id`, `attempt` and `execution_deadline`.
  Agents that do not advertise `task_lease_v1` receive the legacy fields only.
- `TASK_ACCEPT` (`0x0021`): `{task_id, accepted, lease_id, attempt}` sent by the agent when
  execution starts; C2 extends `lease_until` to the execution deadline.
- `TASK_RESULT` (`0x0022`) echoes optional `lease_id`, `attempt`, `idempotency_key`.
  Completion is a conditional UPDATE on `(task_id, agent_id, lease_id, attempt)` while the
  assignment is `leased` or `accepted`. Outcome: `applied`, `duplicate` (same terminal
  result replayed idempotently, no write) or `stale` (old lease/attempt, wrong agent, or
  conflicting terminal result -> zero writes). Legacy agents without lease echo are bound
  to the current active assignment; tasks without assignment rows use the old update path.
- Lease expiry: unaccepted `leased` rows and accepted safe-task rows (`noop`, `ping`,
  `telemetry`, `local_privesc_check`, `update`, `evasion_check`, `persist_status`,
  `keylog_dump`) are requeued up to 3 attempts. Accepted side-effect tasks
  (`attack`, `ransom_*`, `stress`, `harvest_credentials`, `keylog_start/stop`, ...) move
  to `needs_reconcile` and are never auto-retried.
- Task TTL expiry moves pending/leased assignments to `expired`; `TASK_CANCEL` /
  cancel API marks the task and all non-terminal assignments `cancelled`; late results
  are rejected as stale.
- `POST /api/v1/tasks` still accepts `target_selector`: empty -> legacy no-assignment task;
  explicit agent id -> assignment created even if offline; `all` -> snapshots all known
  agent ids at creation. `GET /api/v1/tasks` exposes aggregate state/attempts/result.

## Signed C2 endpoint bundle (`internal/rendezvous`)

Agents can be built/launched with `-rendezvous-file <path>` and `-rendezvous-pubkey <hex>`
(env `ATOMIC_RENDEZVOUS_FILE`, `ATOMIC_RENDEZVOUS_PUBKEY`; ldflags defaults
`defaultRendezvousFile`, `defaultRendezvousPubKey`). The file is an envelope
`{"payload":"<base64url>","signature":"<base64url>"}` where the payload is the JSON
`{"version":1,"epoch":N,"not_after":unix,"endpoints":[{"name","address","priority","spki_pin"}]}`
signed with Ed25519. Verify checks signature, version, expiry (60s skew), 1..32 endpoints
and 64-hex SPKI pins, then sorts by priority. Agent dials endpoints in order, logging and
moving on after dial/TLS/pin failures; there is no plaintext or unpinned fallback. With
no rendezvous config the legacy single `C2Addr + ServerPinSHA256` path is unchanged.
