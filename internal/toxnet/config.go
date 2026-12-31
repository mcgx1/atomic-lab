// Package toxnet turns authenticated Tox friend messages into Atomic-Lab
// tasks. It deliberately reuses the existing SQLite store and (optionally)
// the in-process hub/session types instead of keeping parallel state.
package toxnet

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"atomic-lab/internal/hub"
	"atomic-lab/internal/store"
)

const (
	// DefaultWorkers bounds the number of commands handled concurrently.
	DefaultWorkers = 8
	// MaxWorkers is the hard upper bound for the worker pool.
	MaxWorkers = 64
	// DefaultMaxReplyBytes is the default total reply budget.
	DefaultMaxReplyBytes = 32768
	// MaxChunkBytes is the maximum size of one Tox reply chunk.
	MaxChunkBytes = 1200
	// MaxPayloadBytes bounds task payloads accepted from Tox.
	MaxPayloadBytes = 32 << 10
	// DefaultMaxLineBytes bounds one inbound JSONL line.
	DefaultMaxLineBytes = 512 << 10
	// DefaultMaxReplayEntries bounds the in-memory replay table.
	DefaultMaxReplayEntries = 4096
	// DefaultReplayTTL is how long an envelope id is remembered.
	DefaultReplayTTL = 10 * time.Minute
	// DefaultPlainDedupWindow suppresses identical plain-text commands.
	DefaultPlainDedupWindow = 2 * time.Second
	// DefaultTaskTTLSeconds matches the store's default execution window.
	DefaultTaskTTLSeconds = 300
	// DefaultRateLimitPerMin is the default sustained command rate per admin.
	DefaultRateLimitPerMin = 30
	// DefaultRateBurst is the default per-admin token bucket burst allowance.
	DefaultRateBurst = 10
	// MaxRateLimitPerMin is the largest accepted sustained per-admin rate.
	MaxRateLimitPerMin = 600
	// MaxRateBurst is the largest accepted per-admin burst allowance.
	MaxRateBurst = 1000
	// MaxAdminKeys bounds the combined full and read-only admin allowlist.
	MaxAdminKeys = 64

	maxTaskTTLSeconds = 86400
	maxAgentsListed   = 10000
	maxJSONDepth      = 64
	maxPayloadPairs   = 64
	maxEnvelopeIDLen  = 128
	maxSafeIDLen      = 128
	maxTaskTypeLen    = 64
	maxListedAgents   = 100
	defaultTaskLimit  = 20
	maxTaskLimit      = 100
	maxTargetsInReply = 20
)

// ErrInvalidSender is returned by HandleMessage when the transport supplied a
// sender that is not a 64-hex-character Tox public key. No reply can be sent in
// that case because there is no valid destination key.
var ErrInvalidSender = errors.New("toxnet: invalid sender public key")

// Store is the subset of *store.Store used by the router. It is an interface so
// command logic can be unit-tested without SQLite.
type Store interface {
	ListAgents(ctx context.Context, limit int) ([]store.Agent, error)
	GetAgent(ctx context.Context, agentID string) (*store.Agent, error)
	CreateTaskWithAssignments(ctx context.Context, t store.Task, agentIDs []string) (*store.Task, error)
	GetTask(ctx context.Context, id string) (*store.Task, error)
	ListTasks(ctx context.Context, limit int) ([]store.Task, error)
	CancelTaskAssignments(ctx context.Context, taskID string, now int64) error
}

var _ Store = (*store.Store)(nil)

// Notifier is the optional live-delivery hook. It is available in-process
// only: a standalone toxrelayd can write assignments to the shared store but
// cannot reach C2's in-memory hub sessions. When Notifier is nil, agents pick
// assignments up on their next TaskPoll or registration.
//
// TODO(c2-integration): cmd/c2 should set Config.Hub (or a custom Notifier)
// when running in-process so live TaskAssign/TaskCancel frames are pushed.
type Notifier interface {
	// NotifyTask is called after a task and its assignments have been committed.
	// It may lease and push TaskAssign frames to live sessions. A returned error
	// is non-fatal; the store assignments remain the source of truth.
	NotifyTask(ctx context.Context, task *store.Task, agentIDs []string) error
	// NotifyCancel is called after a task has been cancelled in the store.
	NotifyCancel(ctx context.Context, task *store.Task) error
}

// Config controls the router and its JSONL service. Zero values select safe
// defaults. The field set mirrors the [toxnet] section of cmd/c2's config.
type Config struct {
	Store             Store
	Hub               *hub.Hub     // optional; used only to build the default notifier
	Notifier          Notifier     // optional; takes precedence over Hub
	Admins            []string     // 64-hex Tox public keys with read + mutate access
	ReadOnlyAdmins    []string     // 64-hex Tox public keys limited to help/stats/list/tasks
	RateLimitPerMin   int          // per-admin sustained command rate; default 30
	RateBurst         int          // per-admin token bucket burst; default 10
	RequireEnvelopeID bool         // mutating commands require {"id":"...","cmd":"..."}
	Workers           int          // default 8, capped at 64
	MaxReplyBytes     int          // total reply budget; default 32768
	TaskTTLSeconds    int          // task lifetime; default 300
	Logger            *slog.Logger // defaults to slog.Default()

	// Optional tuning; normally left at zero.
	MaxPayloadBytes  int
	MaxLineBytes     int
	MaxReplayEntries int
	ReplayTTL        time.Duration
	PlainDedupWindow time.Duration
	Now              func() time.Time
}

// Router authenticates and executes Tox commands. It is safe for concurrent
// use. Payload bodies are never logged.
type Router struct {
	store             Store
	notifier          Notifier
	adminKeys         [][32]byte
	readonlyKeys      [][32]byte
	logger            *slog.Logger
	workers           int
	maxReplyBytes     int
	maxPayload        int
	maxLineBytes      int
	replayTTL         time.Duration
	plainWindow       time.Duration
	taskTTL           time.Duration
	now               func() time.Time
	replay            *replayCache
	limiter           *rateLimiter
	requireEnvelopeID bool
}

// NewRouter validates the configuration and builds a Router.
func NewRouter(cfg Config) (*Router, error) {
	if cfg.Store == nil {
		return nil, errors.New("toxnet: store is required")
	}
	if concrete, ok := cfg.Store.(*store.Store); ok && concrete == nil {
		return nil, errors.New("toxnet: store is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	adminKeys, readonlyKeys, err := parseAdminLists(cfg.Admins, cfg.ReadOnlyAdmins)
	if err != nil {
		return nil, err
	}

	notifier := cfg.Notifier
	if notifier == nil && cfg.Hub != nil {
		concrete, ok := cfg.Store.(*store.Store)
		if !ok {
			return nil, errors.New("toxnet: Hub requires Store to be a *store.Store")
		}
		notifier = NewHubNotifier(concrete, cfg.Hub, logger)
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	if workers > MaxWorkers {
		workers = MaxWorkers
	}
	maxReply := cfg.MaxReplyBytes
	if maxReply <= 0 {
		maxReply = DefaultMaxReplyBytes
	}
	maxPayload := cfg.MaxPayloadBytes
	if maxPayload <= 0 || maxPayload > MaxPayloadBytes {
		maxPayload = MaxPayloadBytes
	}
	maxLine := cfg.MaxLineBytes
	if maxLine <= 0 {
		maxLine = DefaultMaxLineBytes
	}
	replayEntries := cfg.MaxReplayEntries
	if replayEntries <= 0 {
		replayEntries = DefaultMaxReplayEntries
	}
	replayTTL := cfg.ReplayTTL
	if replayTTL <= 0 {
		replayTTL = DefaultReplayTTL
	}
	plainWindow := cfg.PlainDedupWindow
	if plainWindow <= 0 {
		plainWindow = DefaultPlainDedupWindow
	}
	ttlSeconds := cfg.TaskTTLSeconds
	if ttlSeconds <= 0 {
		ttlSeconds = DefaultTaskTTLSeconds
	}
	if ttlSeconds > maxTaskTTLSeconds {
		ttlSeconds = maxTaskTTLSeconds
	}
	ratePerMin := cfg.RateLimitPerMin
	if ratePerMin <= 0 {
		ratePerMin = DefaultRateLimitPerMin
	}
	if ratePerMin > MaxRateLimitPerMin {
		ratePerMin = MaxRateLimitPerMin
	}
	rateBurst := cfg.RateBurst
	if rateBurst <= 0 {
		rateBurst = DefaultRateBurst
	}
	if rateBurst > MaxRateBurst {
		rateBurst = MaxRateBurst
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	if cfg.Notifier == nil && cfg.Now != nil {
		// Keep the auto-wired notifier's lease timestamps on the same clock as
		// the router (useful for deterministic tests and injected clocks).
		if hn, ok := notifier.(*HubNotifier); ok {
			hn.Now = cfg.Now
		}
	}

	if len(adminKeys) == 0 && len(readonlyKeys) == 0 {
		logger.Warn("toxnet: no admin public keys configured; every command will be denied")
	} else if len(adminKeys) == 0 {
		logger.Info("toxnet: no full admins configured; mutating commands will be denied")
	}
	return &Router{
		store:             cfg.Store,
		notifier:          notifier,
		adminKeys:         adminKeys,
		readonlyKeys:      readonlyKeys,
		logger:            logger,
		workers:           workers,
		maxReplyBytes:     maxReply,
		maxPayload:        maxPayload,
		maxLineBytes:      maxLine,
		replayTTL:         replayTTL,
		plainWindow:       plainWindow,
		taskTTL:           time.Duration(ttlSeconds) * time.Second,
		now:               now,
		replay:            newReplayCache(replayEntries),
		limiter:           newRateLimiter(ratePerMin, rateBurst),
		requireEnvelopeID: cfg.RequireEnvelopeID,
	}, nil
}

// parseAdminLists validates, canonicalises and deduplicates both allowlists,
// rejects a key assigned to both roles, and bounds their combined size.
func parseAdminLists(admins, readonlyAdmins []string) (full, readonly [][32]byte, err error) {
	full, fullSeen, err := parseKeyList(admins, "admins")
	if err != nil {
		return nil, nil, err
	}
	readonly, readonlySeen, err := parseKeyList(readonlyAdmins, "readonly_admins")
	if err != nil {
		return nil, nil, err
	}
	for key := range readonlySeen {
		if _, dup := fullSeen[key]; dup {
			return nil, nil, errors.New("toxnet: a key cannot be listed in both admins and readonly_admins")
		}
	}
	if len(full)+len(readonly) > MaxAdminKeys {
		return nil, nil, fmt.Errorf("toxnet: admins and readonly_admins contain %d unique keys; maximum is %d", len(full)+len(readonly), MaxAdminKeys)
	}
	return full, readonly, nil
}

// parseKeyList validates, canonicalises and deduplicates 64-hex keys.
func parseKeyList(entries []string, field string) ([][32]byte, map[[32]byte]struct{}, error) {
	var out [][32]byte
	seen := make(map[[32]byte]struct{}, len(entries))
	for i, raw := range entries {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		key, ok := decodeToxKey(raw)
		if !ok {
			return nil, nil, fmt.Errorf("toxnet: %s[%d] must be a 64-character hex Tox public key", field, i)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out, seen, nil
}

// decodeToxKey validates a 64-hex public key and returns its 32 bytes.
func decodeToxKey(s string) ([32]byte, bool) {
	var out [32]byte
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return out, false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// adminRole is the resolved role of an authenticated Tox sender.
type adminRole int

const (
	roleNone adminRole = iota
	roleReadOnly
	roleAdmin
)

func (role adminRole) String() string {
	switch role {
	case roleAdmin:
		return "admin"
	case roleReadOnly:
		return "readonly"
	default:
		return "none"
	}
}

// roleFor resolves the sender's role, comparing against every configured key
// in constant time after both sides have passed hex validation.
func (r *Router) roleFor(sender [32]byte) adminRole {
	if containsKey(r.adminKeys, sender) {
		return roleAdmin
	}
	if containsKey(r.readonlyKeys, sender) {
		return roleReadOnly
	}
	return roleNone
}

func containsKey(keys [][32]byte, sender [32]byte) bool {
	match := 0
	for i := range keys {
		match |= subtle.ConstantTimeCompare(keys[i][:], sender[:])
	}
	return match == 1
}
