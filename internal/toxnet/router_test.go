package toxnet

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/hub"
	"atomic-lab/internal/store"
)

func TestAdminAllowlist(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("agent-1", "linux", "ping", "telemetry"))

	rEmpty := newTestRouter(t, st, clk, func(c *Config) { c.Admins = nil })
	reply := mustHandle(t, rEmpty, testAdmin, "exec agent-1 ping")
	if !strings.Contains(reply, "no admin public keys") {
		t.Fatalf("empty allowlist reply=%q, want clear denial", reply)
	}
	if n := len(st.snapshotTasks()); n != 0 {
		t.Fatalf("empty allowlist created %d tasks", n)
	}

	r := newTestRouter(t, st, clk)
	reply = mustHandle(t, r, testStranger, "exec agent-1 ping")
	if !strings.Contains(reply, "not an authorized admin") {
		t.Fatalf("stranger reply=%q", reply)
	}
	if n := len(st.snapshotTasks()); n != 0 {
		t.Fatalf("unauthorized sender created %d tasks", n)
	}

	// Hex keys are case-insensitive; an uppercase form of the configured key
	// must authenticate and is canonicalised in task metadata.
	reply = mustHandle(t, r, strings.ToUpper(testAdmin), "exec agent-1 ping")
	if !strings.Contains(reply, "queued task tox-") {
		t.Fatalf("uppercase admin reply=%q", reply)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 1 {
		t.Fatalf("admin command created %d tasks, want 1", len(tasks))
	}
	if tasks[0].CreatedBy != "tox:"+testAdmin {
		t.Fatalf("CreatedBy=%q, want canonical lower-case sender", tasks[0].CreatedBy)
	}

	for _, sender := range []string{"", "abc", strings.Repeat("g", 64), testAdmin + "a", testAdmin[:63]} {
		reply, ok, err := r.HandleMessage(context.Background(), sender, "stats")
		if !errors.Is(err, ErrInvalidSender) || ok || reply != "" {
			t.Errorf("invalid sender %q: reply=%q ok=%v err=%v, want ErrInvalidSender and no reply", sender, reply, ok, err)
		}
	}
}

func TestNewRouterConfigValidationAndDefaults(t *testing.T) {
	st := newFakeStore()
	if _, err := NewRouter(Config{}); err == nil {
		t.Fatal("NewRouter accepted a nil store")
	}
	if _, err := NewRouter(Config{Store: st, Admins: []string{"not-hex"}}); err == nil {
		t.Fatal("NewRouter accepted an invalid admin key")
	}
	if _, err := NewRouter(Config{Store: st, Admins: []string{strings.Repeat("f", 64) + "00"}}); err == nil {
		t.Fatal("NewRouter accepted an overlong admin key")
	}
	if _, err := NewRouter(Config{Store: st, Hub: hub.New(discardLogger(), 8, 8)}); err == nil {
		t.Fatal("NewRouter accepted Hub with a non-*store.Store Store")
	}

	r, err := NewRouter(Config{
		Store:            st,
		Admins:           []string{testAdmin, strings.ToUpper(testAdmin), "", "  "},
		Workers:          999,
		MaxPayloadBytes:  999999,
		TaskTTLSeconds:   999999,
		MaxReplyBytes:    0,
		Logger:           discardLogger(),
		Now:              newTestClock().Now,
		ReplayTTL:        0,
		PlainDedupWindow: 0,
	})
	if err != nil {
		t.Fatalf("NewRouter defaults: %v", err)
	}
	if len(r.adminKeys) != 1 {
		t.Fatalf("duplicate admins not deduplicated: %d keys", len(r.adminKeys))
	}
	if r.workers != MaxWorkers {
		t.Errorf("workers=%d, want clamped %d", r.workers, MaxWorkers)
	}
	if r.maxPayload != MaxPayloadBytes {
		t.Errorf("maxPayload=%d, want %d", r.maxPayload, MaxPayloadBytes)
	}
	if r.taskTTL != maxTaskTTLSeconds*time.Second {
		t.Errorf("taskTTL=%v, want clamped %ds", r.taskTTL, maxTaskTTLSeconds)
	}
	if r.maxReplyBytes != DefaultMaxReplyBytes {
		t.Errorf("maxReplyBytes=%d, want default %d", r.maxReplyBytes, DefaultMaxReplyBytes)
	}
	if r.replayTTL != DefaultReplayTTL || r.plainWindow != DefaultPlainDedupWindow {
		t.Errorf("replay defaults not applied: ttl=%v window=%v", r.replayTTL, r.plainWindow)
	}
	if r.maxLineBytes != DefaultMaxLineBytes {
		t.Errorf("maxLineBytes=%d, want default", r.maxLineBytes)
	}

	r2, err := NewRouter(Config{Store: st, Admins: []string{testAdmin}, Logger: discardLogger()})
	if err != nil {
		t.Fatalf("NewRouter zero values: %v", err)
	}
	if r2.workers != DefaultWorkers || r2.taskTTL != DefaultTaskTTLSeconds*time.Second {
		t.Errorf("zero-value defaults: workers=%d taskTTL=%v", r2.workers, r2.taskTTL)
	}
}

func TestReplayEnvelope(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("agent-1", "linux", "ping", "telemetry"))
	r := newTestRouter(t, st, clk)
	env := `{"id":"msg-1","cmd":"exec agent-1 ping"}`

	first := mustHandle(t, r, testAdmin, env)
	if !strings.Contains(first, "queued task tox-") {
		t.Fatalf("first envelope reply=%q", first)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 1 {
		t.Fatalf("tasks=%d, want 1", len(tasks))
	}

	dup := mustHandle(t, r, testAdmin, env)
	if !strings.Contains(dup, "duplicate command suppressed") {
		t.Fatalf("immediate replay reply=%q, want duplicate suppression", dup)
	}
	clk.Advance(9 * time.Minute)
	dup = mustHandle(t, r, testAdmin, env)
	if !strings.Contains(dup, "duplicate command suppressed") {
		t.Fatalf("replay within TTL reply=%q, want duplicate suppression", dup)
	}
	if n := len(st.snapshotTasks()); n != 1 {
		t.Fatalf("replay created another task: count=%d", n)
	}

	// After the cache TTL the deterministic task id still blocks a second task.
	clk.Advance(2 * time.Minute)
	dup = mustHandle(t, r, testAdmin, env)
	if !strings.Contains(dup, "duplicate command") || !strings.Contains(dup, "already exists") {
		t.Fatalf("post-TTL replay reply=%q, want durable duplicate error", dup)
	}
	if n := len(st.snapshotTasks()); n != 1 {
		t.Fatalf("post-TTL replay created another task: count=%d", n)
	}

	// Reusing the envelope id for a different task-creating command is blocked
	// by the deterministic task id even after the in-memory TTL expires.
	clk.Advance(11 * time.Minute)
	dup = mustHandle(t, r, testAdmin, `{"id":"msg-1","cmd":"exec agent-1 telemetry"}`)
	if !strings.Contains(dup, "already exists") {
		t.Fatalf("reused envelope id with different cmd reply=%q", dup)
	}
}

func TestReplayEnvelopePerSenderAndReadOnlyExpiry(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("agent-1", "linux", "ping"))
	r := newTestRouter(t, st, clk, func(c *Config) { c.Admins = []string{testAdmin, testAdmin2} })

	env := `{"id":"shared-id","cmd":"exec agent-1 ping"}`
	first := mustHandle(t, r, testAdmin, env)
	second := mustHandle(t, r, testAdmin2, env)
	if !strings.Contains(first, "queued task") || !strings.Contains(second, "queued task") {
		t.Fatalf("per-sender envelope ids were incorrectly shared: first=%q second=%q", first, second)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 2 || tasks[0].ID == tasks[1].ID {
		t.Fatalf("expected two distinct tasks for two senders, got %+v", tasks)
	}

	ro := `{"id":"stats-1","cmd":"stats"}`
	if reply := mustHandle(t, r, testAdmin, ro); !strings.Contains(reply, "online:") {
		t.Fatalf("first read-only envelope reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, ro); !strings.Contains(reply, "duplicate command suppressed") {
		t.Fatalf("read-only envelope replay reply=%q", reply)
	}
	clk.Advance(11 * time.Minute)
	if reply := mustHandle(t, r, testAdmin, ro); !strings.Contains(reply, "online:") {
		t.Fatalf("read-only envelope after TTL not re-executed: %q", reply)
	}
}

func TestPlainDuplicateSuppressionWindow(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("agent-1", "linux", "ping"))
	r := newTestRouter(t, st, clk)
	cmd := "exec agent-1 ping"

	if reply := mustHandle(t, r, testAdmin, cmd); !strings.Contains(reply, "queued task") {
		t.Fatalf("first plain command reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, cmd); !strings.Contains(reply, "duplicate command suppressed") {
		t.Fatalf("immediate plain duplicate reply=%q", reply)
	}
	clk.Advance(time.Second)
	if reply := mustHandle(t, r, testAdmin, cmd); !strings.Contains(reply, "duplicate command suppressed") {
		t.Fatalf("duplicate at 1s reply=%q", reply)
	}
	if n := len(st.snapshotTasks()); n != 1 {
		t.Fatalf("duplicates created %d tasks, want 1", n)
	}
	clk.Advance(1500 * time.Millisecond)
	if reply := mustHandle(t, r, testAdmin, cmd); !strings.Contains(reply, "queued task") {
		t.Fatalf("plain command after 2.5s reply=%q", reply)
	}
	if n := len(st.snapshotTasks()); n != 2 {
		t.Fatalf("legitimate repeat after window count=%d, want 2", n)
	}

	// A different exact text is not suppressed, and the window is per sender.
	if reply := mustHandle(t, r, testAdmin, "exec agent-1 ping {}"); !strings.Contains(reply, "queued task") {
		t.Fatalf("different text reply=%q", reply)
	}
	r2 := newTestRouter(t, st, clk, func(c *Config) { c.Admins = []string{testAdmin, testAdmin2} })
	if reply := mustHandle(t, r2, testAdmin2, cmd); !strings.Contains(reply, "queued task") {
		t.Fatalf("same text from another admin reply=%q", reply)
	}

	// A JSON envelope without id falls back to the short plain window.
	if reply := mustHandle(t, r2, testAdmin, `{"cmd":"stats"}`); !strings.Contains(reply, "online:") {
		t.Fatalf("id-less envelope first reply=%q", reply)
	}
	if reply := mustHandle(t, r2, testAdmin, `{"cmd":"stats"}`); !strings.Contains(reply, "duplicate command suppressed") {
		t.Fatalf("id-less envelope duplicate reply=%q", reply)
	}
}

func TestExecTaskFieldsAndCapabilityChecks(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(
		onlineAgent("linux-1", "linux", "ping", "telemetry"),
		onlineAgent("legacy-1", "Linux"),
		onlineAgent("win-1", "Windows", "ping"),
	)
	r := newTestRouter(t, st, clk)

	reply := mustHandle(t, r, testAdmin, `exec linux-1 ping {"hello":"world","n":3}`)
	if !strings.Contains(reply, "queued task tox-") || !strings.Contains(reply, "type: ping") || !strings.Contains(reply, "target: linux-1") {
		t.Fatalf("exec reply=%q", reply)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 1 {
		t.Fatalf("tasks=%d, want 1", len(tasks))
	}
	task := tasks[0]
	if task.Type != "ping" || string(task.Payload) != `{"hello":"world","n":3}` {
		t.Errorf("task type/payload mismatch: type=%q payload=%q", task.Type, task.Payload)
	}
	if task.TargetSelector != "linux-1" || task.Priority != 5 || task.State != "pending" {
		t.Errorf("task routing/priority/state mismatch: %+v", task)
	}
	if task.CreatedBy != "tox:"+testAdmin {
		t.Errorf("CreatedBy=%q", task.CreatedBy)
	}
	wantExpires := clk.Now().Add(DefaultTaskTTLSeconds * time.Second).Unix()
	if task.ExpiresAt != wantExpires {
		t.Errorf("ExpiresAt=%d, want %d", task.ExpiresAt, wantExpires)
	}
	if !strings.HasPrefix(task.IdempotencyKey, "tox-") || len(task.IdempotencyKey) != 68 {
		t.Errorf("IdempotencyKey=%q, want tox-<64 hex>", task.IdempotencyKey)
	}
	if got := st.snapshotAssignments(task.ID); len(got) != 1 || got[0] != "linux-1" {
		t.Errorf("assignments=%v, want [linux-1]", got)
	}

	if reply := mustHandle(t, r, testAdmin, "exec linux-1 telemetry"); !strings.Contains(reply, "queued task") {
		t.Fatalf("capability-matched telemetry reply=%q", reply)
	}
	if reply := mustHandle(t, r, testAdmin, "exec legacy-1 telemetry"); !strings.Contains(reply, "queued task") {
		t.Fatalf("legacy-capability telemetry reply=%q", reply)
	}
	before := len(st.snapshotTasks())
	for _, tc := range []struct {
		msg  string
		want string
	}{
		{"exec linux-1 attack", "does not advertise support"},
		{"exec win-1 telemetry", "does not advertise support"},
		{"exec missing ping", "not found"},
		{"exec linux-1 local_privesc_run", "not allowed"},
		{"exec linux-1 ping notpair", "invalid payload"},
		{"exec linux-1 ping {bad}", "invalid JSON payload"},
	} {
		reply := mustHandle(t, r, testAdmin, tc.msg)
		if !strings.Contains(reply, tc.want) {
			t.Errorf("%q reply=%q, want substring %q", tc.msg, reply, tc.want)
		}
	}
	if after := len(st.snapshotTasks()); after != before {
		t.Fatalf("rejected commands created tasks: before=%d after=%d", before, after)
	}
}

func TestMassDispatchSelection(t *testing.T) {
	clk := newTestClock()
	winOff := onlineAgent("win-off", "windows", "ping")
	winOff.State = "offline"
	st := newFakeStore(
		onlineAgent("linux-1", "linux", "ping", "telemetry"),
		onlineAgent("linux-2", "Linux", "ping"),
		onlineAgent("win-1", "Windows", "ping", "telemetry"),
		onlineAgent("win-legacy", "windows"),
		onlineAgent("mac-1", "darwin", "ping"),
		winOff,
	)
	r := newTestRouter(t, st, clk)

	reply := mustHandle(t, r, testAdmin, "mass ping")
	if !strings.Contains(reply, "targets: 5") || !strings.Contains(reply, "type: ping") {
		t.Fatalf("mass ping reply=%q", reply)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 1 {
		t.Fatalf("mass ping created %d tasks", len(tasks))
	}
	task := tasks[len(tasks)-1]
	if task.TargetSelector != "all" {
		t.Errorf("mass selector=%q, want all", task.TargetSelector)
	}
	got := st.snapshotAssignments(task.ID)
	want := []string{"linux-1", "linux-2", "win-1", "win-legacy", "mac-1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("mass ping assignments=%v, want %v", got, want)
	}

	clk.Advance(3 * time.Second)
	reply = mustHandle(t, r, testAdmin, "masslinux telemetry")
	if !strings.Contains(reply, "targets: 1") || !strings.Contains(reply, "target: linux-1") {
		t.Fatalf("masslinux telemetry reply=%q", reply)
	}
	tasks = st.snapshotTasks()
	task = tasks[len(tasks)-1]
	if task.Type != "telemetry" {
		t.Errorf("masslinux task type=%q", task.Type)
	}
	if got := st.snapshotAssignments(task.ID); len(got) != 1 || got[0] != "linux-1" {
		t.Errorf("masslinux telemetry assignments=%v, want [linux-1]", got)
	}

	clk.Advance(3 * time.Second)
	reply = mustHandle(t, r, testAdmin, "masswin ping")
	if !strings.Contains(reply, "targets: 2") {
		t.Fatalf("masswin ping reply=%q", reply)
	}
	tasks = st.snapshotTasks()
	task = tasks[len(tasks)-1]
	if got := st.snapshotAssignments(task.ID); strings.Join(got, ",") != "win-1,win-legacy" {
		t.Errorf("masswin ping assignments=%v, want [win-1 win-legacy]", got)
	}

	before := len(st.snapshotTasks())
	clk.Advance(3 * time.Second)
	reply = mustHandle(t, r, testAdmin, "masslinux attack")
	if !strings.Contains(reply, "none of the 2 online linux agent(s) advertises support for task type attack") {
		t.Fatalf("unsupported masslinux reply=%q", reply)
	}
	if after := len(st.snapshotTasks()); after != before {
		t.Fatalf("failed mass commands created tasks: before=%d after=%d", before, after)
	}

	empty := newTestRouter(t, newFakeStore(), newTestClock())
	reply = mustHandle(t, empty, testAdmin, "mass ping")
	if !strings.Contains(reply, "no online agents") {
		t.Fatalf("mass with no agents reply=%q", reply)
	}
	reply = mustHandle(t, empty, testAdmin, "masslinux ping")
	if !strings.Contains(reply, "no online linux agents") {
		t.Fatalf("masslinux with no agents reply=%q", reply)
	}
}

func TestStatsListTasksAndCancel(t *testing.T) {
	clk := newTestClock()
	win := onlineAgent("win-1", "Windows", "ping")
	win.Arch = "arm64"
	win.AgentVersion = "2.0"
	off := onlineAgent("linux-off", "linux", "ping")
	off.State = "offline"
	weird := onlineAgent("weird-1", "", "ping")
	weird.Arch = ""
	weird.AgentVersion = ""
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"), win, off, weird)
	st.addTask(store.Task{ID: "t1", Type: "ping", State: "pending", CreatedAt: 100, Attempts: 0})
	st.addTask(store.Task{ID: "t2", Type: "telemetry", State: "succeeded", CreatedAt: 200, Attempts: 1})
	st.addTask(store.Task{ID: "t3", Type: "noop", State: "failed", CreatedAt: 300, Attempts: 2})
	notifier := &fakeNotifier{}
	r := newTestRouter(t, st, clk, func(c *Config) { c.Notifier = notifier })

	reply := mustHandle(t, r, testAdmin, "stats")
	if !containsAll(reply, "online: 3", "total: 4", "os: linux=1, unknown=1, windows=1") {
		t.Fatalf("stats reply=%q", reply)
	}

	reply = mustHandle(t, r, testAdmin, "list")
	if !containsAll(reply, "agents: 4 shown / 4 known", "linux-1 | linux/amd64 | ver=test-1 | online",
		"win-1 | Windows/arm64 | ver=2.0 | online", "linux-off | linux/amd64 | ver=test-1 | offline",
		"weird-1 | unknown/unknown | ver=unknown | online") {
		t.Fatalf("list reply=%q", reply)
	}

	reply = mustHandle(t, r, testAdmin, "tasks 2")
	if !containsAll(reply, "tasks: 2 (limit 2)", "t3 | noop | failed", "t2 | telemetry | succeeded") {
		t.Fatalf("tasks reply=%q", reply)
	}
	if strings.Contains(reply, "t1 |") {
		t.Fatalf("tasks limit not applied: %q", reply)
	}
	if st.requeueCount() == 0 {
		t.Fatal("tasks command did not requeue expired assignments")
	}

	reply = mustHandle(t, r, testAdmin, "cancel t1")
	if reply != "cancelled task t1" {
		t.Fatalf("cancel pending reply=%q", reply)
	}
	if got := st.snapshotCancelCalls(); len(got) != 1 || got[0] != "t1" {
		t.Fatalf("cancel calls=%v, want [t1]", got)
	}
	t1, _ := st.GetTask(context.Background(), "t1")
	if t1.State != "cancelled" {
		t.Fatalf("t1 state=%q, want cancelled", t1.State)
	}
	notifier.mu.Lock()
	cancelledIDs := append([]string(nil), notifier.cancelIDs...)
	notifier.mu.Unlock()
	if len(cancelledIDs) != 1 || cancelledIDs[0] != "t1" {
		t.Fatalf("notifier cancel ids=%v, want [t1]", cancelledIDs)
	}

	clk.Advance(3 * time.Second)
	reply = mustHandle(t, r, testAdmin, "cancel t2")
	if !strings.Contains(reply, "already terminal (succeeded)") {
		t.Fatalf("cancel terminal reply=%q", reply)
	}
	if got := st.snapshotCancelCalls(); len(got) != 1 {
		t.Fatalf("terminal cancel called store: %v", got)
	}
	reply = mustHandle(t, r, testAdmin, "cancel missing")
	if !strings.Contains(reply, "not found") {
		t.Fatalf("cancel missing reply=%q", reply)
	}

	reply = mustHandle(t, r, testAdmin, "help")
	for _, want := range []string{"exec <agent-id>", "masslinux", "cancel <task-id>", "tasks [limit]", "Envelope:"} {
		if !strings.Contains(reply, want) {
			t.Errorf("help missing %q: %q", want, reply)
		}
	}
}

func TestNotifierFailureStillQueuesTask(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	st.addTask(store.Task{ID: "t1", Type: "ping", State: "pending"})
	notifier := &fakeNotifier{notifyErr: errors.New("hub send queue full"), cancelErr: errors.New("hub closed")}
	r := newTestRouter(t, st, clk, func(c *Config) { c.Notifier = notifier })

	reply := mustHandle(t, r, testAdmin, "exec linux-1 ping")
	if !strings.Contains(reply, "queued task tox-") || !strings.Contains(reply, "live push incomplete") {
		t.Fatalf("notify-failure exec reply=%q", reply)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 2 {
		t.Fatalf("notify failure lost the task: count=%d", len(tasks))
	}
	notifier.mu.Lock()
	notified := len(notifier.tasks)
	if notified != 1 {
		notifier.mu.Unlock()
		t.Fatalf("NotifyTask calls=%d, want 1", notified)
	}
	if notifier.targets[0][0] != "linux-1" {
		notifier.mu.Unlock()
		t.Fatalf("NotifyTask targets=%v", notifier.targets[0])
	}
	notifier.mu.Unlock()

	reply = mustHandle(t, r, testAdmin, "cancel t1")
	if !strings.Contains(reply, "cancelled task t1") || !strings.Contains(reply, "live cancel notification failed") {
		t.Fatalf("notify-failure cancel reply=%q", reply)
	}
}

func TestLogsContainAuditFieldsButNeverPayload(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r := newTestRouter(t, st, clk, func(c *Config) { c.Logger = logger })
	secret := "TOP_SECRET_PAYLOAD_VALUE_12345"

	reply := mustHandle(t, r, testAdmin, `exec linux-1 ping {"secret":"`+secret+`"}`)
	if !strings.Contains(reply, "queued task") {
		t.Fatalf("exec reply=%q", reply)
	}
	tasks := st.snapshotTasks()
	if len(tasks) != 1 {
		t.Fatalf("tasks=%d, want 1", len(tasks))
	}
	taskID := tasks[0].ID

	// Also exercise the rejection path with a secret-bearing malformed payload.
	reply = mustHandle(t, r, testAdmin, `exec linux-1 ping {"secret":"`+secret+`",bad}`)
	if !strings.Contains(reply, "error:") {
		t.Fatalf("malformed payload reply=%q", reply)
	}

	logs := logBuf.String()
	if strings.Contains(logs, secret) || strings.Contains(logs, "TOP_SECRET") || strings.Contains(logs, `"secret"`) {
		t.Fatalf("payload body leaked into logs: %s", logs)
	}
	if !containsAll(logs, `"task_id":"`+taskID+`"`, `"command":"exec"`, `"sender":"`+testAdmin+`"`, `"task_type":"ping"`) {
		t.Fatalf("audit log missing expected fields: %s", logs)
	}
}

func TestStoreErrorsBecomeSafeReplies(t *testing.T) {
	clk := newTestClock()
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	st.listAgentsErr = errors.New("boom-list-secret")
	st.createErr = errors.New("boom-create-secret")
	st.getTaskErr = errors.New("boom-get-secret")
	st.listTasksErr = errors.New("boom-tasks-secret")
	st.getAgentErr = nil
	r := newTestRouter(t, st, clk)

	for _, msg := range []string{"stats", "list", "exec linux-1 ping", "tasks", "cancel t1"} {
		// Each command text is distinct, so none is suppressed as a duplicate.
		reply := mustHandle(t, r, testAdmin, msg)
		if reply != "error: internal store operation failed" {
			t.Errorf("%q reply=%q, want generic internal error", msg, reply)
		}
		if strings.Contains(reply, "boom") {
			t.Errorf("%q reply leaked internal error: %q", msg, reply)
		}
	}
}

func TestCancelledContextProducesNoReply(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	r := newTestRouter(t, st, newTestClock())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reply, ok, err := r.HandleMessage(ctx, testAdmin, "stats")
	if ok || reply != "" || err == nil {
		t.Fatalf("cancelled context: reply=%q ok=%v err=%v; want no reply and an error", reply, ok, err)
	}
}
