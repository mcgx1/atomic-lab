package toxnet

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"atomic-lab/internal/store"
)

var (
	testAdmin    = strings.Repeat("a1", 32)
	testAdmin2   = strings.Repeat("b2", 32)
	testStranger = strings.Repeat("c3", 32)
)

// fakeStore is an in-memory Store used for command/relay unit tests. Real
// SQLite integration is covered separately in integration_test.go.
type fakeStore struct {
	mu sync.Mutex

	agents   []store.Agent
	tasks    map[string]*store.Task
	order    []string // task ids, newest appended last
	assigned map[string][]string

	requeueCalls int
	cancelCalls  []string

	listAgentsErr error
	getAgentErr   error
	createErr     error
	getTaskErr    error
	listTasksErr  error
	cancelErr     error

	audits []store.AuditEntry
}

func newFakeStore(agents ...store.Agent) *fakeStore {
	return &fakeStore{
		agents:   append([]store.Agent(nil), agents...),
		tasks:    make(map[string]*store.Task),
		assigned: make(map[string][]string),
	}
}

func (f *fakeStore) setAgents(agents ...store.Agent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.agents = append([]store.Agent(nil), agents...)
}

func (f *fakeStore) addTask(t store.Task) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := t
	if cp.State == "" {
		cp.State = "pending"
	}
	f.tasks[cp.ID] = &cp
	f.order = append(f.order, cp.ID)
}

func (f *fakeStore) ListAgents(ctx context.Context, limit int) ([]store.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.listAgentsErr != nil {
		return nil, f.listAgentsErr
	}
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	n := len(f.agents)
	if n > limit {
		n = limit
	}
	return append([]store.Agent(nil), f.agents[:n]...), nil
}

func (f *fakeStore) GetAgent(ctx context.Context, agentID string) (*store.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.getAgentErr != nil {
		return nil, f.getAgentErr
	}
	for i := range f.agents {
		if f.agents[i].AgentID == agentID {
			cp := f.agents[i]
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) CreateTaskWithAssignments(ctx context.Context, t store.Task, agentIDs []string) (*store.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.createErr != nil {
		return nil, f.createErr
	}
	if _, exists := f.tasks[t.ID]; exists {
		return nil, store.ErrConflict
	}
	cp := t
	if cp.State == "" {
		cp.State = "pending"
	}
	if cp.Priority == 0 {
		cp.Priority = 5
	}
	if cp.Payload == nil {
		cp.Payload = []byte("{}")
	}
	if cp.CreatedAt == 0 {
		cp.CreatedAt = time.Now().Unix()
	}
	cp.UpdatedAt = cp.CreatedAt
	f.tasks[cp.ID] = &cp
	f.order = append(f.order, cp.ID)
	f.assigned[cp.ID] = append([]string(nil), agentIDs...)
	out := cp
	return &out, nil
}

func (f *fakeStore) GetTask(ctx context.Context, id string) (*store.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.getTaskErr != nil {
		return nil, f.getTaskErr
	}
	t, ok := f.tasks[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (f *fakeStore) ListTasks(ctx context.Context, limit int) ([]store.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.listTasksErr != nil {
		return nil, f.listTasksErr
	}
	if limit <= 0 || limit > 10000 {
		limit = 500
	}
	out := make([]store.Task, 0, len(f.order))
	for i := len(f.order) - 1; i >= 0 && len(out) < limit; i-- {
		if t, ok := f.tasks[f.order[i]]; ok {
			out = append(out, *t)
		}
	}
	return out, nil
}

func (f *fakeStore) CancelTaskAssignments(ctx context.Context, taskID string, now int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.cancelErr != nil {
		return f.cancelErr
	}
	f.cancelCalls = append(f.cancelCalls, taskID)
	if t, ok := f.tasks[taskID]; ok {
		t.State = "cancelled"
		t.UpdatedAt = now
	}
	return nil
}

func (f *fakeStore) RequeueExpiredTaskAssignments(ctx context.Context, now int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	f.requeueCalls++
	return nil
}

func (f *fakeStore) AppendAudit(ctx context.Context, e store.AuditEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	f.audits = append(f.audits, e)
	return nil
}

func (f *fakeStore) snapshotAudits() []store.AuditEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.AuditEntry(nil), f.audits...)
}

func (f *fakeStore) snapshotTasks() []store.Task {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.Task, 0, len(f.order))
	for _, id := range f.order {
		if t, ok := f.tasks[id]; ok {
			cp := *t
			cp.Payload = append([]byte(nil), t.Payload...)
			out = append(out, cp)
		}
	}
	return out
}

func (f *fakeStore) snapshotAssignments(taskID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.assigned[taskID]...)
}

func (f *fakeStore) snapshotCancelCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cancelCalls...)
}

func (f *fakeStore) requeueCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requeueCalls
}

type fakeNotifier struct {
	mu        sync.Mutex
	tasks     []*store.Task
	targets   [][]string
	cancelIDs []string
	notifyErr error
	cancelErr error
}

func (n *fakeNotifier) NotifyTask(ctx context.Context, task *store.Task, agentIDs []string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	cp := *task
	n.tasks = append(n.tasks, &cp)
	n.targets = append(n.targets, append([]string(nil), agentIDs...))
	return n.notifyErr
}

func (n *fakeNotifier) NotifyCancel(ctx context.Context, task *store.Task) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	n.cancelIDs = append(n.cancelIDs, task.ID)
	return n.cancelErr
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestRouter(t *testing.T, st Store, clk *testClock, mutate ...func(*Config)) *Router {
	t.Helper()
	cfg := Config{
		Store:            st,
		Admins:           []string{testAdmin},
		Workers:          2,
		MaxReplyBytes:    DefaultMaxReplyBytes,
		TaskTTLSeconds:   DefaultTaskTTLSeconds,
		Logger:           discardLogger(),
		MaxReplayEntries: 256,
		Now:              clk.Now,
	}
	if clk == nil {
		cfg.Now = nil
	}
	for _, fn := range mutate {
		fn(&cfg)
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return r
}

func mustHandle(t *testing.T, r *Router, sender, message string) string {
	t.Helper()
	reply, ok, err := r.HandleMessage(context.Background(), sender, message)
	if err != nil {
		t.Fatalf("HandleMessage(%q): err=%v", message, err)
	}
	if !ok {
		t.Fatalf("HandleMessage(%q): ok=false", message)
	}
	return reply
}

func onlineAgent(id, osName string, caps ...string) store.Agent {
	return store.Agent{
		AgentID:      id,
		Arch:         "amd64",
		OS:           osName,
		AgentVersion: "test-1",
		State:        "online",
		Caps:         caps,
	}
}

func decodeSendLines(t *testing.T, raw []byte) []outboundLine {
	t.Helper()
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([]outboundLine, 0, len(lines))
	for i, line := range lines {
		var ol outboundLine
		if err := json.Unmarshal([]byte(line), &ol); err != nil {
			t.Fatalf("send line %d is not JSON: %v (line=%q)", i, err, line)
		}
		if ol.Type != "send" {
			t.Fatalf("send line %d type=%q, want send", i, ol.Type)
		}
		out = append(out, ol)
	}
	return out
}

func joinSendMessages(lines []outboundLine) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Message)
	}
	return b.String()
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

var _ Store = (*fakeStore)(nil)
var _ taskRequeuer = (*fakeStore)(nil)
var _ Notifier = (*fakeNotifier)(nil)
var _ auditor = (*fakeStore)(nil)
