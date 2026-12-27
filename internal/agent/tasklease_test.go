package agent

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"atomic-lab/internal/store"
)

// TestAgentDeliversOfflineTaskAssignmentOnReconnect verifies the P0-1 flow:
// a task addressed to an agent that has never been online is stored as a
// pending per-agent assignment; when the agent registers and advertises
// task_lease_v1, the gateway leases it, the agent accepts with lease_id and
// its result completes the assignment under lease fencing.
func TestAgentDeliversOfflineTaskAssignmentOnReconnect(t *testing.T) {
	env, cleanup := startE2E(t)
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now().Unix()
	if _, err := env.st.CreateTaskWithAssignments(ctx, store.Task{
		ID: "task-offline-noop", Type: "noop", Payload: []byte(`{}`), TargetSelector: "agent-offline",
		CreatedBy: "test", ExpiresAt: now + 120,
	}, []string{"agent-offline"}); err != nil {
		t.Fatal(err)
	}
	// Before the agent is online the assignment must be pending and the task pending.
	aBefore, err := env.st.GetTaskAssignment(ctx, "task-offline-noop", "agent-offline")
	if err != nil || aBefore.State != "pending" || aBefore.LeaseID != "" {
		t.Fatalf("offline assignment: %+v err=%v", aBefore, err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(Config{
		C2Addr: env.addr, EnrollID: env.enroll.EnrollmentID, EnrollToken: env.token,
		ServerPinSHA256: env.pin, AgentID: "agent-offline", Version: "test-lease",
		HeartbeatInterval: 80 * time.Millisecond, ReconnectBase: 50 * time.Millisecond, ReconnectMax: 200 * time.Millisecond,
		Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- a.Run(ctx) }()
	waitFor(t, 5*time.Second, "offline assignment completed after agent register", func() bool {
		task, err := env.st.GetTask(context.Background(), "task-offline-noop")
		return err == nil && task.State == "succeeded"
	})
	task, _ := env.st.GetTask(ctx, "task-offline-noop")
	if task.Result != `{"pong":true}` || task.Attempts != 1 {
		t.Fatalf("task after offline delivery: %+v", task)
	}
	asg, _ := env.st.GetTaskAssignment(ctx, "task-offline-noop", "agent-offline")
	if asg.State != "succeeded" || asg.Attempt != 1 || asg.LeaseID != "" || asg.AcceptedAt == 0 || asg.FinishedAt == 0 {
		t.Fatalf("assignment after completion: %+v", asg)
	}
}
