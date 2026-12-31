package toxnet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/store"
)

func TestReadOnlyAdminPermissions(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	st.addTask(store.Task{ID: "t1", Type: "ping", State: "pending"})
	r := newTestRouter(t, st, clk, func(c *Config) {
		c.Admins = []string{testAdmin}
		c.ReadOnlyAdmins = []string{testAdmin2}
	})

	for _, msg := range []string{"help", "stats", "list", "tasks"} {
		reply := mustHandle(t, r, testAdmin2, msg)
		if strings.HasPrefix(reply, "error:") {
			t.Errorf("read-only admin %q reply=%q, want success", msg, reply)
		}
	}
	before := len(st.snapshotTasks())
	for _, msg := range []string{"exec linux-1 ping", "mass ping", "masslinux ping", "masswin ping", "cancel t1"} {
		reply := mustHandle(t, r, testAdmin2, msg)
		if !strings.Contains(reply, "error: denied: read-only admin") {
			t.Errorf("read-only admin %q reply=%q, want read-only denial", msg, reply)
		}
	}
	if after := len(st.snapshotTasks()); after != before {
		t.Fatalf("read-only mutations created tasks: before=%d after=%d", before, after)
	}
	if calls := st.snapshotCancelCalls(); len(calls) != 0 {
		t.Fatalf("read-only cancel reached the store: %v", calls)
	}

	// Full admins keep read + mutate access.
	if reply := mustHandle(t, r, testAdmin, "stats"); !strings.Contains(reply, "online:") {
		t.Fatalf("full admin stats reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, "exec linux-1 ping"); !strings.Contains(reply, "queued task") {
		t.Fatalf("full admin exec reply=%q", reply)
	}
	if after := len(st.snapshotTasks()); after != before+1 {
		t.Fatalf("full admin exec did not create a task: before=%d after=%d", before, after)
	}
}

func TestAdminRoleValidation(t *testing.T) {
	st := newFakeStore()
	if _, err := NewRouter(Config{Store: st, ReadOnlyAdmins: []string{"bad"}, Logger: discardLogger()}); err == nil {
		t.Fatal("NewRouter accepted an invalid readonly admins key")
	}
	if _, err := NewRouter(Config{
		Store: st, Admins: []string{testAdmin}, ReadOnlyAdmins: []string{strings.ToUpper(testAdmin)},
		Logger: discardLogger(),
	}); err == nil || !strings.Contains(err.Error(), "both admins and readonly_admins") {
		t.Fatalf("overlapping admins/readonly_admins err=%v, want overlap rejection", err)
	}

	// Duplicates and blanks inside readonly_admins collapse to one key.
	r, err := NewRouter(Config{
		Store: st, ReadOnlyAdmins: []string{testAdmin2, strings.ToUpper(testAdmin2), "", "   "},
		Logger: discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewRouter readonly dedupe: %v", err)
	}
	if len(r.adminKeys) != 0 || len(r.readonlyKeys) != 1 {
		t.Fatalf("keys: admins=%d readonly=%d, want 0/1", len(r.adminKeys), len(r.readonlyKeys))
	}

	// A readonly-only deployment can serve read commands; a full-admin-only
	// sender is still rejected as unknown.
	roOnly := newTestRouter(t, newFakeStore(onlineAgent("linux-1", "linux", "ping")), newTestClock(), func(c *Config) {
		c.Admins = nil
		c.ReadOnlyAdmins = []string{testAdmin2}
	})
	if reply := mustHandle(t, roOnly, testAdmin2, "stats"); !strings.Contains(reply, "online:") {
		t.Fatalf("readonly-only stats reply=%q", reply)
	}
	if reply := mustHandle(t, roOnly, testAdmin, "stats"); !strings.Contains(reply, "not an authorized admin") {
		t.Fatalf("unknown sender in readonly-only config reply=%q", reply)
	}

	var keys []string
	for i := 0; i < MaxAdminKeys+1; i++ {
		keys = append(keys, fmt.Sprintf("%064x", i))
	}
	if _, err := NewRouter(Config{
		Store: st, Admins: keys[:33], ReadOnlyAdmins: keys[33:], Logger: discardLogger(),
	}); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("65 combined keys err=%v, want maximum rejection", err)
	}
}

func TestPerAdminRateLimitBurstRefillIndependence(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	r := newTestRouter(t, st, clk, func(c *Config) {
		c.Admins = []string{testAdmin, testAdmin2}
		c.RateLimitPerMin = 60 // one token per second
		c.RateBurst = 2
	})
	execCmd := func(i int) string {
		return fmt.Sprintf(`{"id":"rate-%d","cmd":"exec linux-1 ping"}`, i)
	}

	for i := 0; i < 2; i++ {
		if reply := mustHandle(t, r, testAdmin, execCmd(i)); !strings.Contains(reply, "queued task") {
			t.Fatalf("burst command %d reply=%q", i, reply)
		}
	}
	reply := mustHandle(t, r, testAdmin, execCmd(2))
	if !strings.Contains(reply, "error: rate limit exceeded, retry in 1s") {
		t.Fatalf("third immediate command reply=%q, want rate limit with 1s retry", reply)
	}
	if strings.Contains(reply, "queued task") {
		t.Fatalf("rate-limited command executed: %q", reply)
	}
	if n := len(st.snapshotTasks()); n != 2 {
		t.Fatalf("tasks after rate limit=%d, want 2", n)
	}

	// Another admin has an independent bucket.
	if reply := mustHandle(t, r, testAdmin2, `{"id":"other-1","cmd":"exec linux-1 ping"}`); !strings.Contains(reply, "queued task") {
		t.Fatalf("other admin was limited by first admin's bucket: %q", reply)
	}
	if n := len(st.snapshotTasks()); n != 3 {
		t.Fatalf("tasks after other admin=%d, want 3", n)
	}

	// Half a token has refilled: still denied, with a 500ms hint.
	clk.Advance(500 * time.Millisecond)
	reply = mustHandle(t, r, testAdmin, execCmd(3))
	if !strings.Contains(reply, "error: rate limit exceeded, retry in 500ms") {
		t.Fatalf("half-refill reply=%q, want 500ms retry", reply)
	}
	// One full token later the command is accepted, then the bucket is empty.
	clk.Advance(500 * time.Millisecond)
	if reply := mustHandle(t, r, testAdmin, execCmd(4)); !strings.Contains(reply, "queued task") {
		t.Fatalf("after refill reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, execCmd(5)); !strings.Contains(reply, "rate limit exceeded") {
		t.Fatalf("immediate command after refill reply=%q, want rate limit", reply)
	}
	if n := len(st.snapshotTasks()); n != 4 {
		t.Fatalf("tasks after refill=%d, want 4", n)
	}

	// Long idle refills only up to the configured burst.
	clk.Advance(10 * time.Minute)
	for i := 6; i < 8; i++ {
		if reply := mustHandle(t, r, testAdmin, execCmd(i)); !strings.Contains(reply, "queued task") {
			t.Fatalf("post-idle burst command %d reply=%q", i, reply)
		}
	}
	if reply := mustHandle(t, r, testAdmin, execCmd(8)); !strings.Contains(reply, "rate limit exceeded") {
		t.Fatalf("burst was not capped after idle: %q", reply)
	}
	if n := len(st.snapshotTasks()); n != 6 {
		t.Fatalf("tasks after idle burst=%d, want 6", n)
	}
}

func TestRequireEnvelopeIDForMutations(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	st.addTask(store.Task{ID: "t1", Type: "ping", State: "pending"})
	r := newTestRouter(t, st, clk, func(c *Config) {
		c.RequireEnvelopeID = true
		c.RateBurst = 64
	})

	for _, msg := range []string{"exec linux-1 ping", "mass ping", "masslinux ping", "masswin ping", "cancel t1"} {
		reply := mustHandle(t, r, testAdmin, msg)
		if !strings.Contains(reply, "requires an envelope") {
			t.Errorf("%q reply=%q, want envelope requirement", msg, reply)
		}
	}
	if reply := mustHandle(t, r, testAdmin, `{"cmd":"exec linux-1 ping"}`); !strings.Contains(reply, "requires an envelope") {
		t.Errorf("envelope without id reply=%q, want envelope requirement", reply)
	}
	if n := len(st.snapshotTasks()); n != 1 {
		t.Fatalf("rejected plain mutations created tasks: %d, want 1", n)
	}
	if calls := st.snapshotCancelCalls(); len(calls) != 0 {
		t.Fatalf("rejected plain cancel reached the store: %v", calls)
	}

	// Read-only commands remain usable without an envelope.
	if reply := mustHandle(t, r, testAdmin, "stats"); !strings.Contains(reply, "online:") {
		t.Fatalf("plain stats reply=%q", reply)
	}

	// Proper envelopes satisfy the requirement for every mutation family.
	if reply := mustHandle(t, r, testAdmin, `{"id":"e-exec","cmd":"exec linux-1 ping"}`); !strings.Contains(reply, "queued task") {
		t.Fatalf("enveloped exec reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, `{"id":"e-mass","cmd":"mass ping"}`); !strings.Contains(reply, "queued task") {
		t.Fatalf("enveloped mass reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, `{"id":"e-cancel","cmd":"cancel t1"}`); !strings.Contains(reply, "cancelled task t1") {
		t.Fatalf("enveloped cancel reply=%q", reply)
	}

	// The code default stays false for backward compatibility.
	rDefault := newTestRouter(t, newFakeStore(onlineAgent("linux-1", "linux", "ping")), newTestClock())
	if reply := mustHandle(t, rDefault, testAdmin, "exec linux-1 ping"); !strings.Contains(reply, "queued task") {
		t.Fatalf("default plain exec reply=%q, want backward-compatible success", reply)
	}
}

func TestPolicyAuditAndLogsDistinguishRoles(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r := newTestRouter(t, st, clk, func(c *Config) {
		c.Admins = []string{testAdmin}
		c.ReadOnlyAdmins = []string{testAdmin2}
		c.RateLimitPerMin = 60
		c.RateBurst = 1
		c.Logger = logger
	})
	const secret = "TOP_SECRET_PAYLOAD_VALUE_POLICY"

	// Read-only mutation denial.
	reply := mustHandle(t, r, testAdmin2, `exec linux-1 ping {"secret":"`+secret+`"}`)
	if !strings.Contains(reply, "read-only admin") {
		t.Fatalf("readonly denial reply=%q", reply)
	}
	audits := st.snapshotAudits()
	if len(audits) != 1 {
		t.Fatalf("audit rows after readonly denial=%d, want 1", len(audits))
	}
	if audits[0].Result != "denied" || !containsAll(audits[0].Detail, "role=readonly", "reason=readonly_denied", "command=exec") {
		t.Fatalf("readonly audit row unexpected: %+v", audits[0])
	}

	// Full admin's first command succeeds; the immediate second is rate limited.
	if reply := mustHandle(t, r, testAdmin, `exec linux-1 ping {"secret":"`+secret+`"}`); !strings.Contains(reply, "queued task") {
		t.Fatalf("full admin exec reply=%q", reply)
	}
	reply = mustHandle(t, r, testAdmin, `exec linux-1 ping {"secret":"`+secret+`"}`)
	if !strings.Contains(reply, "rate limit exceeded") {
		t.Fatalf("rate-limited reply=%q", reply)
	}
	audits = st.snapshotAudits()
	if len(audits) != 3 {
		t.Fatalf("audit rows=%d, want 3", len(audits))
	}
	if audits[1].Result != "ok" || !containsAll(audits[1].Detail, "role=admin", "command=exec", "task_type=ping") {
		t.Fatalf("full-admin success audit row unexpected: %+v", audits[1])
	}
	if audits[2].Result != "rate_limited" || !containsAll(audits[2].Detail, "role=admin", "reason=rate_limit") {
		t.Fatalf("rate-limit audit row unexpected: %+v", audits[2])
	}
	for _, a := range audits {
		if strings.Contains(a.Detail, secret) || strings.Contains(a.RequestID, secret) || strings.Contains(a.Target, secret) {
			t.Fatalf("payload leaked into audit row: %+v", a)
		}
	}

	logs := logBuf.String()
	if strings.Contains(logs, secret) {
		t.Fatalf("payload body leaked into logs: %s", logs)
	}
	for _, want := range []string{`"reason":"readonly_denied"`, `"reason":"rate_limit"`, `"role":"readonly"`, `"role":"admin"`, `"outcome":"rate_limited"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %s: %s", want, logs)
		}
	}
}

func TestRateLimiterTableIsBoundedAndEvictsStale(t *testing.T) {
	l := newRateLimiter(60, 2)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var key [32]byte
	for i := 0; i < maxRateBuckets+32; i++ {
		binary.LittleEndian.PutUint32(key[:4], uint32(i))
		if ok, _ := l.allow(key, now); !ok {
			t.Fatalf("fresh bucket %d was denied", i)
		}
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > maxRateBuckets {
		t.Fatalf("rate limiter buckets=%d, want <= %d", n, maxRateBuckets)
	}

	// After a long idle period all buckets are stale and get swept on insert.
	idle := now.Add(24 * time.Hour)
	binary.LittleEndian.PutUint32(key[:4], uint32(maxRateBuckets+1000))
	if ok, _ := l.allow(key, idle); !ok {
		t.Fatal("fresh bucket after idle was denied")
	}
	l.mu.Lock()
	n = len(l.buckets)
	l.mu.Unlock()
	if n != 1 {
		t.Fatalf("stale buckets were not evicted: len=%d, want 1", n)
	}
}
