# internal/toxnet

Go-only control-plane half of ToxNetV2. It turns authenticated Tox friend
messages into Atomic-Lab tasks using the existing `internal/store` APIs and,
when running in-process with C2, the existing `internal/hub` session registry.
It adds no parallel task state and contains no cgo or attack implementations.

## Transport protocol

Newline-delimited JSON on stdin/stdout:

Inbound (transport -> router):

```json
{"type":"message","from":"<64 hex Tox public key>","message":"stats"}
{"type":"ready"}
{"type":"friend_request"}
{"type":"status"}
{"type":"error","error":"..."}
```

Unknown fields are ignored. Unknown event types are ignored at debug level.
`message`, `ready`, `friend_request`, `status`, and `error` are handled;
malformed JSON, invalid sender keys, and overlong lines are dropped and logged.
An inbound line is bounded by `Config.MaxLineBytes` (default 512 KiB); an
overlong line is consumed and discarded without stopping the service.

Outbound (router -> transport):

```json
{"type":"send","to":"<canonical lower-case admin key>","message":"..."}
```

Replies are split into chunks of at most 1200 UTF-8 bytes (and at most
`MaxReplyBytes`), each on its own `send` line. Chunks of one reply are written
under a single writer lock so concurrent replies never interleave.

## Exported API

```go
type Store interface {
    ListAgents(ctx context.Context, limit int) ([]store.Agent, error)
    GetAgent(ctx context.Context, agentID string) (*store.Agent, error)
    CreateTaskWithAssignments(ctx context.Context, t store.Task, agentIDs []string) (*store.Task, error)
    GetTask(ctx context.Context, id string) (*store.Task, error)
    ListTasks(ctx context.Context, limit int) ([]store.Task, error)
    CancelTaskAssignments(ctx context.Context, taskID string, now int64) error
}

type Notifier interface {
    NotifyTask(ctx context.Context, task *store.Task, agentIDs []string) error
    NotifyCancel(ctx context.Context, task *store.Task) error
}

func NewHubNotifier(st *store.Store, h *hub.Hub, logger *slog.Logger) *HubNotifier

type Config struct {
    Store             Store
    Hub               *hub.Hub     // optional; auto-wires HubNotifier if Notifier is nil and Store is *store.Store
    Notifier          Notifier     // optional; takes precedence over Hub
    Admins            []string     // 64-hex keys: read + exec/mass/cancel
    ReadOnlyAdmins    []string     // 64-hex keys: help/stats/list/tasks only
    RateLimitPerMin   int          // per-admin sustained rate; default 30
    RateBurst         int          // per-admin token bucket burst; default 10
    RequireEnvelopeID bool         // require {"id":"...","cmd":"..."} for mutations; default false
    Workers           int          // default 8, capped at 64
    MaxReplyBytes     int          // default 32768
    TaskTTLSeconds    int          // default 300
    Logger            *slog.Logger
    // optional tuning: MaxPayloadBytes, MaxLineBytes, MaxReplayEntries,
    // ReplayTTL, PlainDedupWindow, Now
}

func NewRouter(cfg Config) (*Router, error)
func (r *Router) HandleMessage(ctx context.Context, sender, message string) (reply string, ok bool, err error)
func Run(ctx context.Context, cfg Config, in io.Reader, out io.Writer) error
func RunWithTransport(ctx context.Context, cfg Config, transportPath string, args []string) error
```

`*store.Store` satisfies `Store`. `Run` builds the router and serves JSONL on
`in`/`out`. `RunWithTransport` spawns `transportPath` with `args`, inherits
stderr, connects its stdin/stdout pipes, kills it on cancellation, and waits
for it. Neither function reads global flag state.

On context cancellation, `Run`/`Relay.Serve` closes `in` and `out` when they
implement `io.Closer`, which is what unblocks pipe reads/writes so workers can
join. On normal input EOF they are not closed. This means passing `os.Stdin`
and `os.Stdout` is fine in-process: they are only closed during shutdown.

### Wiring into cmd/c2

```go
tcfg := toxnet.Config{
    Store:             st,
    Hub:               h, // in-process: enables live TaskAssign/TaskCancel push
    Admins:            cfg.Toxnet.Admins,
    ReadOnlyAdmins:    cfg.Toxnet.ReadOnlyAdmins,
    RateLimitPerMin:   cfg.Toxnet.RateLimitPerMin,
    RateBurst:         cfg.Toxnet.RateBurst,
    RequireEnvelopeID: cfg.Toxnet.RequireEnvelopeID,
    Workers:           cfg.Toxnet.Workers,
    MaxReplyBytes:     cfg.Toxnet.MaxReplyBytes,
    TaskTTLSeconds:    cfg.Toxnet.TaskTTLSeconds,
    Logger:            logger,
}
if cfg.Toxnet.TransportBin != "" {
    err = toxnet.RunWithTransport(ctx, tcfg, cfg.Toxnet.TransportBin, cfg.Toxnet.TransportArgs)
} else {
    err = toxnet.Run(ctx, tcfg, os.Stdin, os.Stdout)
}
```

`Config.Hub` with no explicit `Notifier` creates `HubNotifier`, which mirrors
the API's best-effort dispatch: for each target with a live hub session it
leases pending assignments and enqueues a `protocol.TaskAssign` frame with the
request-ACK flag. On cancel it broadcasts `TaskCancel` for selector `all`, or
sends it to the single target. `HubNotifier` is the in-process hook; an
alternative custom `Notifier` can be supplied instead.

### Standalone mode (no live hub)

`cmd/toxrelayd` is a separate process and cannot reach C2's in-memory hub. It
only writes tasks/assignments to the shared SQLite database (WAL,
`busy_timeout=5000`). Agents lease them on their next `TaskPoll` or on
registration, i.e. within the gateway's heartbeat/poll interval. The startup
log states this explicitly.

## Commands

All commands are authenticated and command names/task types are case-insensitive.
Keys must be 64 hex characters. Comparison happens on the decoded 32 bytes with
`crypto/subtle.ConstantTimeCompare` across every configured key (after hex
validation). An empty allowlist denies every valid sender with
`no admin public keys are configured`.

Two roles are supported:

* `admins` (full): `help`, `stats`, `list`, `tasks`, and all mutations
  (`exec`, `mass`, `masslinux`, `masswin`, `cancel`).
* `readonly_admins`: `help`, `stats`, `list`, `tasks` only. Every mutating
  command is refused before replay/task creation with
  `error: denied: read-only admin may only run help, stats, list, tasks; <cmd> requires a full admin`.

Keys are canonicalised (lower-case hex) and deduplicated within each list.
A key listed in both lists is rejected at `NewRouter` (and by config
validation) to avoid role ambiguity, and `admins` + `readonly_admins` may
contain at most 64 unique keys. A read-only-only allowlist is valid: reads
work and every mutation is denied.

| Command | Behaviour |
|---|---|
| `help` | List commands and allowed task-type families. |
| `stats` | Count agents with `State == "online"` and group them by lower-cased `Agent.OS` (`unknown` when empty). |
| `list` | Up to 100 agents: id, OS/arch, version, online/offline. |
| `exec <agent-id> <task-type> [payload]` | Queue one assignment for the agent (offline agents are allowed and keep a pending assignment). |
| `mass <task-type> [payload]` | Queue assignments for every online agent. |
| `masslinux <task-type> [payload]` | Online agents whose OS equals `linux` case-insensitively. |
| `masswin <task-type> [payload]` | Online agents whose OS equals `windows` case-insensitively. |
| `cancel <task-id>` | Apply the API's terminal-state check, then `CancelTaskAssignments`; notify live sessions if a notifier is wired. |
| `tasks [limit]` | Requeue expired assignments, then list the newest tasks (default 20, range 1-100). |

`list` shows the stored OS; mass commands are the only OS-filtered dispatch.

### Per-admin rate limiting

Each canonical admin pubkey has its own in-memory token bucket. All commands
from an authenticated sender consume one token before parsing/replay, including
malformed, denied, and duplicate messages; read-only and full admins have
independent buckets. `RateLimitPerMin` sets the sustained refill (default 30
commands/minute) and `RateBurst` the maximum accumulated tokens (default 10).
When a bucket is empty the reply is
`error: rate limit exceeded, retry in <duration>` and the command is not
executed. Refill uses the router clock (`Config.Now`), so tests can inject a
deterministic clock. Buckets are bounded (at most 1024, stale buckets evicted
first) and are per process: C2 and a standalone relay each enforce their own
limits.

### Mandatory mutation envelopes

With `RequireEnvelopeID` (`require_envelope_id` in C2 config, default false for
backward compatibility), `exec`, `mass`, `masslinux`, `masswin`, and `cancel`
must be sent as `{"id":"<1..128>","cmd":"..."}` with a non-empty id. Plain-text
mutations and envelopes without an id are refused before replay reservation or
task creation with
`error: <cmd> requires an envelope with a non-empty id: {"id":"...","cmd":"..."}`.
Read-only commands (`help`, `stats`, `list`, `tasks`) remain usable without an
envelope. `configs/c2.example.toml` enables the option; the code default stays
false so existing plain-text deployments keep working.

### Task types and capability checks

Because direct store dispatch bypasses the HTTP API's `allowedTaskTypes` and
`agentSupportsTask` checks, the router replicates both:

* Conservative allowlist: `noop`, `ping`, `telemetry`, `local_privesc_check`,
  `update`, `attack`, `harvest_credentials`, and names with prefixes `persist_`,
  `evasion_`, `keylog_`, `ransom_` (non-empty suffix, lowercase letters,
  digits, underscores only). `local_privesc_run` and anything else are refused.
* Targeted `exec`: the agent must exist in the store. If its persisted
  `HELLO.caps` list is non-empty, it must contain the exact task type. An empty
  caps list is treated as legacy-compatible, matching `agentSupportsTask` in
  `internal/api`.
* Mass commands: online agents are selected first (`Agent.State`, optional OS),
  then filtered with the same capability rule. If no selected agent supports
  the type the command is refused; if at least one does, unsupported agents are
  simply omitted. The task's selector is stored as `all` so cancel broadcasts
  to live sessions, while the assignment set is the snapshotted eligible list.

The live hub `Session` type does not expose capabilities, so store data is the
source of truth. `stats`/`list`/mass "online" also comes from persisted
`Agent.State`; `HubNotifier` uses true hub presence for the immediate push.

## Payloads

Payloads default to `{}` and are bounded to 32 KiB (`MaxPayloadBytes`, which can
be configured lower but is clamped to 32 KiB).

* If the payload starts with `{`, it must be exactly one JSON object. Nesting is
  bounded to 64 levels and duplicate object keys at any depth are rejected.
* Otherwise it is a whitespace-separated `k=v` list (maximum 64 pairs). Keys are
  `[A-Za-z_][A-Za-z0-9_.-]*`; values are `true`, `false`, `null`, JSON numbers,
  JSON quoted strings, or bare strings. Objects/arrays, duplicate keys, missing
  `=`, and quoted values containing whitespace are rejected; use a JSON payload
  for those. Bare strings cannot contain spaces.

Malformed payloads are refused before a task is created.

## Replay and idempotency

* Strict envelope: `{"id":"unique-id","cmd":"..."}`. Unknown fields,
  trailing JSON, an empty `cmd`, or an id outside `[A-Za-z0-9_.:-]{1,128}` are
  rejected. An envelope without an id falls back to the plain-text window for
  read-only commands; if `RequireEnvelopeID` is set it is rejected for
  mutations as described above.
* Envelope id: reserved atomically in a bounded in-memory table (default 4096
  entries) for 10 minutes. A repeat within the window is denied, including a
  reused id with a different command.
* Task-creating envelope commands also derive a deterministic task id from
  `(sender, envelope id)` and a deterministic `IdempotencyKey`. After the
  in-memory TTL, a replay still hits `store.ErrConflict` on the task id and
  cannot execute twice. Store schema does not make `idempotency_key` unique, so
  the deterministic task id is the durable guard for tasks.
* Plain text: exact `(canonical sender, raw message)` repeats are suppressed for
  2 seconds using the same atomic bounded cache. Different text, different
  sender, or the same text after the window is accepted again. Plain commands
  use a random task id and an `IdempotencyKey` hash of sender + command text +
  UTC minute.
* The cache is per process. Two processes serving the same admin/messages
  concurrently are only durably deduplicated for task-creating envelope ids
  (deterministic task id); plain commands are not cross-process deduplicated.

Replay reservation occurs after syntax validation and before execution. A
command that passes syntax but then fails a capability or store check still
consumes its envelope id / plain window; retry with a new id after fixing it.

## Replies, limits, logging

`FitReply` bounds the total reply to `MaxReplyBytes` on a UTF-8 boundary, using a
`...[truncated]` marker when it fits inside the budget. `ChunkText` then emits
chunks of at most 1200 bytes. Non-ASCII replies stay valid UTF-8.

Audit logs are structured `slog` records containing `sender`, `command`,
`task_id` on task creation/cancel, task type, and target count. Role and policy
outcomes are distinguishable: command audit details include `role=admin` or
`role=readonly`; read-only denials use result `denied` with
`reason=readonly_denied`; rate-limit rejections use result `rate_limited` with
`reason=rate_limit retry_after=...`; missing-envelope rejections use result
`rejected` with `reason=envelope_id_required`. Payload bodies are never logged
or written to audit details. Invalid command syntax is logged without echoing
the input. All package logging uses the configured logger; stdout is reserved
for JSONL.

## cmd/toxrelayd

```text
toxrelayd -db data/c2.sqlite3 -admins <key>[,<key>...]
          [-readonly-admins <key>[,<key>...]] [-require-envelope-id]
          [-rate-limit-per-min 30] [-rate-burst 10] [-store <same path>]
          [-log-level info] [-max-reply-bytes 32768] [-workers 8] [-task-ttl-sec 300]
```

`-db` and `-store` are accepted as aliases for the same SQLite database path
(only SQLite is supported; if both are supplied they must match). Logs are JSON
on stderr. `-rate-limit-per-min` accepts 1-600 and `-rate-burst` 1-1000.
`-require-envelope-id` defaults to false. Key validation, role overlap, and the
64-key bound are enforced by `toxnet.NewRouter`. The command opens/migrates the
SQLite file, then serves stdin/stdout until EOF or SIGINT/SIGTERM. It is
store-only; no hub notifier is wired.

## Tests

The package tests cover allowlist/auth, constant-time helper, all command
parsers, payload bounds/strict JSON, replay cache TTL/bounds/concurrency,
exec/mass selection and capability checks, cancel/tasks/stats/list, notifier
failure handling, payload-free logs, chunking/truncation, bounded line reading,
worker concurrency, writer serialisation, graceful shutdown with blocked input
and blocked output, and `RunWithTransport` via a helper child process. Policy
tests cover read-only allow/deny and full-vs-readonly roles, admin/readonly
overlap and 64-key validation, per-admin burst/refill independence with an
injected clock, required envelopes for every mutation family, and audit/log
distinction for role denials and rate limits.

`TestIntegrationStoreHubNotifier` uses a temporary real SQLite store and real
hub sessions to verify task/assignment persistence, leases, `TaskAssign` frame
contents, mass selection, store-only offline assignments, `TaskCancel`
broadcast, and reading the same DB through a second store handle.

`cmd/toxrelayd` tests run the CLI in-process against a temp SQLite DB to verify
standalone queueing, stdout purity, the `-store` alias, flag validation, and
the RBAC/rate/envelope flag wiring.

Run with the lead-provided toolchain environment:

```text
go test ./internal/toxnet ./cmd/toxrelayd -count=1
```
