package toxnet

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

func openIntegrationStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "c2.sqlite3")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("store.Migrate: %v", err)
	}
	return st, dbPath
}

func seedIntegrationAgent(t *testing.T, st *store.Store, id, osName, state string, caps ...string) {
	t.Helper()
	err := st.UpsertAgent(context.Background(), store.Agent{
		AgentID:      id,
		Arch:         "amd64",
		OS:           osName,
		AgentVersion: "test-1",
		State:        state,
		Caps:         caps,
	})
	if err != nil {
		t.Fatalf("UpsertAgent(%s): %v", id, err)
	}
}

func recvFrame(t *testing.T, sess *hub.Session, want protocol.MessageType) *protocol.Frame {
	t.Helper()
	select {
	case f := <-sess.Send:
		if f == nil {
			t.Fatalf("received nil frame for %s", sess.AgentID)
		}
		if f.Type != want {
			t.Fatalf("agent %s frame type=%s, want %s", sess.AgentID, f.Type, want)
		}
		return f
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s frame for agent %s", want, sess.AgentID)
		return nil
	}
}

func assertNoFrame(t *testing.T, sess *hub.Session) {
	t.Helper()
	select {
	case f := <-sess.Send:
		t.Fatalf("unexpected frame for agent %s: %+v", sess.AgentID, f)
	default:
	}
}

func taskIDFromQueuedReply(t *testing.T, reply string) string {
	t.Helper()
	for _, line := range strings.Split(reply, "\n") {
		if strings.HasPrefix(line, "queued task ") {
			id := strings.TrimSpace(strings.TrimPrefix(line, "queued task "))
			if id == "" {
				t.Fatalf("empty task id in reply %q", reply)
			}
			return id
		}
	}
	t.Fatalf("reply did not contain a queued task id: %q", reply)
	return ""
}

func assignmentAgentSet(assignments []store.TaskAssignment) map[string]store.TaskAssignment {
	out := make(map[string]store.TaskAssignment, len(assignments))
	for _, a := range assignments {
		out[a.AgentID] = a
	}
	return out
}

// TestIntegrationStoreHubNotifier exercises the real SQLite store, the real
// in-memory hub, the default HubNotifier, and protocol TaskAssign messages.
func TestIntegrationStoreHubNotifier(t *testing.T) {
	ctx := context.Background()
	st, dbPath := openIntegrationStore(t)
	seedIntegrationAgent(t, st, "linux-1", "linux", "online", "ping", "telemetry")
	seedIntegrationAgent(t, st, "win-1", "windows", "online", "ping", "telemetry")
	seedIntegrationAgent(t, st, "legacy-1", "linux", "online") // no caps => legacy-compatible
	seedIntegrationAgent(t, st, "linux-off", "linux", "offline", "ping", "telemetry")

	h := hub.New(discardLogger(), 32, 16)
	sessLinux := h.NewSession("sess-linux-1", "linux-1", nil)
	if err := h.Register(sessLinux); err != nil {
		t.Fatalf("register linux session: %v", err)
	}
	sessWin := h.NewSession("sess-win-1", "win-1", nil)
	if err := h.Register(sessWin); err != nil {
		t.Fatalf("register win session: %v", err)
	}
	t.Cleanup(func() {
		h.Remove(sessLinux)
		sessLinux.Close("test cleanup")
		h.Remove(sessWin)
		sessWin.Close("test cleanup")
	})

	router, err := NewRouter(Config{
		Store:          st,
		Hub:            h,
		Admins:         []string{testAdmin},
		Workers:        2,
		MaxReplyBytes:  DefaultMaxReplyBytes,
		TaskTTLSeconds: DefaultTaskTTLSeconds,
		Logger:         discardLogger(),
		RateBurst:      64,
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	if _, ok := router.notifier.(*HubNotifier); !ok {
		t.Fatalf("router did not auto-wire HubNotifier from Config.Hub: %T", router.notifier)
	}

	// 1. Targeted exec: store task + assignment, then lease and live TaskAssign.
	before := time.Now().Unix()
	reply := mustHandle(t, router, testAdmin, `exec linux-1 ping {"note":"hello"}`)
	task1 := taskIDFromQueuedReply(t, reply)
	gotTask, err := st.GetTask(ctx, task1)
	if err != nil {
		t.Fatalf("GetTask(%s): %v", task1, err)
	}
	if gotTask.Type != "ping" || string(gotTask.Payload) != `{"note":"hello"}` {
		t.Errorf("task1 type/payload: %q %q", gotTask.Type, gotTask.Payload)
	}
	if gotTask.TargetSelector != "linux-1" || gotTask.CreatedBy != "tox:"+testAdmin {
		t.Errorf("task1 selector/creator: %q / %q", gotTask.TargetSelector, gotTask.CreatedBy)
	}
	if gotTask.ExpiresAt < before+DefaultTaskTTLSeconds || gotTask.ExpiresAt > time.Now().Unix()+DefaultTaskTTLSeconds+1 {
		t.Errorf("task1 ExpiresAt=%d, want ~now+%ds", gotTask.ExpiresAt, DefaultTaskTTLSeconds)
	}
	if !strings.HasPrefix(gotTask.IdempotencyKey, "tox-") || len(gotTask.IdempotencyKey) != 68 {
		t.Errorf("task1 IdempotencyKey=%q", gotTask.IdempotencyKey)
	}

	assignments, err := st.ListTaskAssignments(ctx, task1)
	if err != nil {
		t.Fatalf("ListTaskAssignments(%s): %v", task1, err)
	}
	if len(assignments) != 1 || assignments[0].AgentID != "linux-1" {
		t.Fatalf("task1 assignments=%+v, want one for linux-1", assignments)
	}
	a1 := assignments[0]
	if a1.State != "leased" || a1.LeaseID == "" || a1.Attempt != 1 || a1.ExecutionDeadline <= before {
		t.Errorf("task1 assignment not leased correctly: %+v", a1)
	}
	frame := recvFrame(t, sessLinux, protocol.TypeTaskAssign)
	if frame.Flags != protocol.FlagRequestACK {
		t.Errorf("TaskAssign flags=%d, want FlagRequestACK", frame.Flags)
	}
	var pushed protocol.TaskAssign
	if err := protocol.UnmarshalPayload(frame.Payload, &pushed); err != nil {
		t.Fatalf("decode TaskAssign: %v", err)
	}
	if pushed.TaskID != task1 || pushed.Type != "ping" || string(pushed.Payload) != `{"note":"hello"}` {
		t.Errorf("pushed TaskAssign mismatch: %+v payload=%s", pushed, pushed.Payload)
	}
	if pushed.IdempotencyKey != gotTask.IdempotencyKey || pushed.LeaseID != a1.LeaseID || pushed.Attempt != 1 {
		t.Errorf("pushed TaskAssign lease/idempotency mismatch: %+v", pushed)
	}
	if pushed.TTLSeconds <= 0 || pushed.TTLSeconds > DefaultTaskTTLSeconds {
		t.Errorf("pushed TTLSeconds=%d", pushed.TTLSeconds)
	}
	if pushed.ExecutionDeadline != a1.ExecutionDeadline {
		t.Errorf("pushed deadline=%d, assignment=%d", pushed.ExecutionDeadline, a1.ExecutionDeadline)
	}
	if sessWin := len(sessWin.Send); sessWin != 0 {
		t.Errorf("win session unexpectedly received %d frames", sessWin)
	}

	// 2. Envelope replay: suppressed immediately and durably.
	envMsg := `{"id":"integ-envelope-1","cmd":"exec linux-1 ping"}`
	reply = mustHandle(t, router, testAdmin, envMsg)
	envTask := taskIDFromQueuedReply(t, reply)
	envFrame := recvFrame(t, sessLinux, protocol.TypeTaskAssign)
	var envPushed protocol.TaskAssign
	if err := protocol.UnmarshalPayload(envFrame.Payload, &envPushed); err != nil {
		t.Fatalf("decode envelope TaskAssign: %v", err)
	}
	if envPushed.TaskID != envTask {
		t.Errorf("envelope TaskAssign task=%q, want %q", envPushed.TaskID, envTask)
	}
	assertNoFrame(t, sessWin)
	reply = mustHandle(t, router, testAdmin, envMsg)
	if !strings.Contains(reply, "duplicate command suppressed") {
		t.Fatalf("envelope replay reply=%q", reply)
	}
	assertNoFrame(t, sessLinux)
	assertNoFrame(t, sessWin)
	tasks, err := st.ListTasks(ctx, 20)
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(tasks) != 2 {
		t.Fatalf("task count after replay=%d, want 2", len(tasks))
	}

	// 3. Mass telemetry: linux-1 and win-1 are live; legacy-1 is online but has
	// no session so its assignment stays pending; linux-off is excluded.
	reply = mustHandle(t, router, testAdmin, "mass telemetry")
	massTask := taskIDFromQueuedReply(t, reply)
	if !strings.Contains(reply, "targets: 3") {
		t.Errorf("mass telemetry reply=%q", reply)
	}
	massAssignments, err := st.ListTaskAssignments(ctx, massTask)
	if err != nil {
		t.Fatalf("ListTaskAssignments(mass): %v", err)
	}
	if len(massAssignments) != 3 {
		t.Fatalf("mass assignments=%d, want 3: %+v", len(massAssignments), massAssignments)
	}
	byAgent := assignmentAgentSet(massAssignments)
	for _, id := range []string{"linux-1", "win-1", "legacy-1"} {
		if _, ok := byAgent[id]; !ok {
			t.Errorf("mass assignment missing %s", id)
		}
	}
	if _, ok := byAgent["linux-off"]; ok {
		t.Errorf("offline agent linux-off received a mass assignment")
	}
	if byAgent["linux-1"].State != "leased" || byAgent["win-1"].State != "leased" {
		t.Errorf("live mass assignments not leased: linux=%q win=%q", byAgent["linux-1"].State, byAgent["win-1"].State)
	}
	if byAgent["legacy-1"].State != "pending" {
		t.Errorf("offline-session legacy-1 assignment state=%q, want pending", byAgent["legacy-1"].State)
	}
	linuxMassFrame := recvFrame(t, sessLinux, protocol.TypeTaskAssign)
	var linuxMass protocol.TaskAssign
	if err := protocol.UnmarshalPayload(linuxMassFrame.Payload, &linuxMass); err != nil {
		t.Fatalf("decode linux mass TaskAssign: %v", err)
	}
	if linuxMass.TaskID != massTask || linuxMass.Type != "telemetry" {
		t.Errorf("linux mass TaskAssign=%+v, want task %s telemetry", linuxMass, massTask)
	}
	winMassFrame := recvFrame(t, sessWin, protocol.TypeTaskAssign)
	var winMass protocol.TaskAssign
	if err := protocol.UnmarshalPayload(winMassFrame.Payload, &winMass); err != nil {
		t.Fatalf("decode win mass TaskAssign: %v", err)
	}
	if winMass.TaskID != massTask || winMass.Type != "telemetry" {
		t.Errorf("win mass TaskAssign=%+v, want task %s telemetry", winMass, massTask)
	}

	// 4. Targeted exec to a known offline agent queues only in the store.
	reply = mustHandle(t, router, testAdmin, "exec linux-off ping")
	offlineTask := taskIDFromQueuedReply(t, reply)
	offAssignments, err := st.ListTaskAssignments(ctx, offlineTask)
	if err != nil {
		t.Fatalf("ListTaskAssignments(offline task): %v", err)
	}
	if len(offAssignments) != 1 || offAssignments[0].AgentID != "linux-off" || offAssignments[0].State != "pending" || offAssignments[0].LeaseID != "" {
		t.Errorf("offline targeted assignment unexpected: %+v", offAssignments)
	}
	assertNoFrame(t, sessLinux)
	assertNoFrame(t, sessWin)

	// 5. Cancel the mass task: store state and broadcast TaskCancel frames.
	reply = mustHandle(t, router, testAdmin, "cancel "+massTask)
	if reply != "cancelled task "+massTask {
		t.Fatalf("cancel reply=%q", reply)
	}
	cancelled, err := st.GetTask(ctx, massTask)
	if err != nil {
		t.Fatalf("GetTask(cancelled): %v", err)
	}
	if cancelled.State != "cancelled" {
		t.Errorf("mass task state=%q, want cancelled", cancelled.State)
	}
	cancelledAssignments, err := st.ListTaskAssignments(ctx, massTask)
	if err != nil {
		t.Fatalf("ListTaskAssignments(cancelled): %v", err)
	}
	for _, a := range cancelledAssignments {
		if a.State != "cancelled" {
			t.Errorf("assignment %s state=%q after cancel, want cancelled", a.AgentID, a.State)
		}
	}
	for _, sess := range []*hub.Session{sessLinux, sessWin} {
		cf := recvFrame(t, sess, protocol.TypeTaskCancel)
		var body map[string]string
		if err := json.Unmarshal(cf.Payload, &body); err != nil {
			t.Fatalf("decode TaskCancel for %s: %v", sess.AgentID, err)
		}
		if body["task_id"] != massTask {
			t.Errorf("TaskCancel for %s task_id=%q, want %q", sess.AgentID, body["task_id"], massTask)
		}
	}
	reply = mustHandle(t, router, testAdmin, "cancel "+massTask+" ")
	// The trailing space changes the exact plain text but the task is already
	// terminal, so this is rejected as a state conflict, not re-cancelled.
	if !strings.Contains(reply, "already terminal") {
		t.Fatalf("second cancel reply=%q", reply)
	}

	// 6. Read commands against the real store.
	reply = mustHandle(t, router, testAdmin, "stats")
	if !containsAll(reply, "online: 3", "total: 4", "os: linux=2, windows=1") {
		t.Fatalf("stats reply=%q", reply)
	}
	reply = mustHandle(t, router, testAdmin, "list")
	if !containsAll(reply, "linux-1 | linux/amd64 | ver=test-1 | online", "linux-off | linux/amd64 | ver=test-1 | offline") {
		t.Fatalf("list reply=%q", reply)
	}

	// 7. A second handle on the same SQLite path sees the committed tasks.
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("second store.Open: %v", err)
	}
	defer st2.Close()
	if err := st2.Migrate(ctx); err != nil {
		t.Fatalf("second store.Migrate: %v", err)
	}
	for _, id := range []string{task1, envTask, massTask, offlineTask} {
		if _, err := st2.GetTask(ctx, id); err != nil {
			t.Errorf("second handle cannot read task %s: %v", id, err)
		}
	}
	if _, err := st2.GetTask(ctx, "does-not-exist"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing task err=%v, want ErrNotFound", err)
	}

	// 8. Tox commands are written to the existing audit_log table when the
	// store supports AppendAudit (the real store does).
	audits, err := st.ListAudit(ctx, 200)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundTaskAudit := false
	for _, a := range audits {
		if a.ActorType == "tox" && a.Action == "tox.command" && a.Target == task1 && a.Result == "ok" && a.Actor == "tox:"+testAdmin {
			foundTaskAudit = true
			break
		}
	}
	if !foundTaskAudit {
		t.Fatalf("no audit row found for tox exec task %s (rows=%d)", task1, len(audits))
	}
}
