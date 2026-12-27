package store

import (
	"context"
	"testing"
	"time"
)

func TestTaskAssignmentsLeaseAcceptFencingAndDuplicate(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := int64(1000)
	task, err := s.CreateTaskWithAssignments(ctx, Task{ID: "ta-1", Type: "noop", Payload: []byte(`{}`), TargetSelector: "agent-a", CreatedBy: "test", CreatedAt: now, ExpiresAt: now + 3600}, []string{"agent-a"})
	if err != nil || task.State != "pending" {
		t.Fatalf("create: %+v err=%v", task, err)
	}
	// Nothing for another agent.
	if leased, err := s.LeaseTaskAssignments(ctx, "agent-b", now, time.Minute, 8); err != nil || len(leased) != 0 {
		t.Fatalf("unexpected lease for agent-b: %+v err=%v", leased, err)
	}
	leased, err := s.LeaseTaskAssignments(ctx, "agent-a", now, time.Minute, 8)
	if err != nil || len(leased) != 1 {
		t.Fatalf("lease: %+v err=%v", leased, err)
	}
	le := leased[0]
	if le.Assignment.TaskID != "ta-1" || le.Assignment.Attempt != 1 || le.Assignment.LeaseID == "" || le.Assignment.LeaseUntil != now+60 || le.Type != "noop" {
		t.Fatalf("bad lease: %+v", le)
	}
	// Second poll while leased returns nothing.
	if again, _ := s.LeaseTaskAssignments(ctx, "agent-a", now+1, time.Minute, 8); len(again) != 0 {
		t.Fatalf("leased assignment leased twice: %+v", again)
	}
	if ok, _ := s.MarkTaskAssignmentAccepted(ctx, "ta-1", "agent-a", "wrong-lease", 1, now+2); ok {
		t.Fatal("accept with wrong lease must fail")
	}
	if ok, err := s.MarkTaskAssignmentAccepted(ctx, "ta-1", "agent-a", le.Assignment.LeaseID, 1, now+2); err != nil || !ok {
		t.Fatalf("accept: ok=%v err=%v", ok, err)
	}
	// Stale attempt/lease results are rejected with zero state change.
	if out, _ := s.CompleteTaskAssignment(ctx, "ta-1", "agent-a", le.Assignment.LeaseID, 2, "ok", `{"pong":true}`, "", now+3); out != "stale" {
		t.Fatalf("wrong attempt outcome=%q, want stale", out)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "ta-1", "agent-b", le.Assignment.LeaseID, 1, "ok", `{"pong":true}`, "", now+3); out != "stale" {
		t.Fatalf("wrong agent outcome=%q, want stale", out)
	}
	if a, _ := s.GetTaskAssignment(ctx, "ta-1", "agent-a"); a.State != "accepted" || a.FinishedAt != 0 {
		t.Fatalf("stale result changed assignment: %+v", a)
	}
	if out, err := s.CompleteTaskAssignment(ctx, "ta-1", "agent-a", le.Assignment.LeaseID, 1, "ok", `{"pong":true}`, "", now+4); err != nil || out != "applied" {
		t.Fatalf("complete: out=%q err=%v", out, err)
	}
	got, _ := s.GetTask(ctx, "ta-1")
	if got.State != "succeeded" || got.Result != `{"pong":true}` || got.Attempts != 1 {
		t.Fatalf("aggregate after complete: %+v", got)
	}
	// Duplicate result is idempotent; a different result on a terminal assignment is stale.
	if out, _ := s.CompleteTaskAssignment(ctx, "ta-1", "agent-a", le.Assignment.LeaseID, 1, "ok", `{"pong":true}`, "", now+5); out != "duplicate" {
		t.Fatalf("duplicate outcome=%q, want duplicate", out)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "ta-1", "agent-a", le.Assignment.LeaseID, 1, "error", `{"pong":false}`, "ERR_X", now+5); out != "stale" {
		t.Fatalf("conflicting terminal outcome=%q, want stale", out)
	}
	got, _ = s.GetTask(ctx, "ta-1")
	if got.State != "succeeded" || got.Result != `{"pong":true}` {
		t.Fatalf("terminal state overwritten: %+v", got)
	}
}

func TestTaskAssignmentLeaseExpiryRetryVsNeedsReconcile(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := int64(2000)
	// Safe task: leased but not accepted -> expiry requeues with a new attempt; old lease is rejected.
	if _, err := s.CreateTaskWithAssignments(ctx, Task{ID: "safe-1", Type: "noop", Payload: []byte(`{}`), TargetSelector: "a", CreatedBy: "test", CreatedAt: now, ExpiresAt: now + 3600}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	first, _ := s.LeaseTaskAssignments(ctx, "a", now, time.Second, 8)
	if len(first) != 1 || first[0].Assignment.Attempt != 1 {
		t.Fatalf("first lease: %+v", first)
	}
	second, err := s.LeaseTaskAssignments(ctx, "a", now+2, time.Second, 8)
	if err != nil || len(second) != 1 || second[0].Assignment.Attempt != 2 || second[0].Assignment.LeaseID == first[0].Assignment.LeaseID {
		t.Fatalf("re-lease after expiry: %+v err=%v", second, err)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "safe-1", "a", first[0].Assignment.LeaseID, 1, "ok", `{"pong":true}`, "", now+3); out != "stale" {
		t.Fatalf("old lease result outcome=%q, want stale", out)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "safe-1", "a", second[0].Assignment.LeaseID, 2, "ok", `{"pong":true}`, "", now+3); out != "applied" {
		t.Fatalf("new lease result outcome=%q, want applied", out)
	}

	// Side-effect task accepted then lease expires -> needs_reconcile, never auto re-run.
	if _, err := s.CreateTaskWithAssignments(ctx, Task{ID: "risky-1", Type: "attack", Payload: []byte(`{}`), TargetSelector: "a", CreatedBy: "test", CreatedAt: now, ExpiresAt: now + 3600}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	rl, _ := s.LeaseTaskAssignments(ctx, "a", now, time.Second, 8)
	if len(rl) != 1 || rl[0].Assignment.TaskID != "risky-1" {
		t.Fatalf("lease risky: %+v", rl)
	}
	if ok, err := s.MarkTaskAssignmentAccepted(ctx, "risky-1", "a", rl[0].Assignment.LeaseID, rl[0].Assignment.Attempt, now+1); err != nil || !ok {
		t.Fatalf("accept risky: %v %v", ok, err)
	}
	// Acceptance extends the lease to the execution deadline (task expiry here).
	if again, _ := s.LeaseTaskAssignments(ctx, "a", now+3601, time.Second, 8); len(again) != 0 {
		t.Fatalf("risky accepted task was auto-retried: %+v", again)
	}
	a, _ := s.GetTaskAssignment(ctx, "risky-1", "a")
	if a.State != "needs_reconcile" {
		t.Fatalf("risky assignment state=%q, want needs_reconcile", a.State)
	}
	rt, _ := s.GetTask(ctx, "risky-1")
	if rt.State != "needs_reconcile" {
		t.Fatalf("risky task state=%q, want needs_reconcile", rt.State)
	}
}

func TestTaskAssignmentExpiryCancelAndMultiAgent(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := int64(3000)
	// Expired task is returned as expired and never leased.
	if _, err := s.CreateTaskWithAssignments(ctx, Task{ID: "exp-1", Type: "noop", Payload: []byte(`{}`), TargetSelector: "a", CreatedBy: "test", CreatedAt: now, ExpiresAt: now + 5}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if leased, _ := s.LeaseTaskAssignments(ctx, "a", now+10, time.Second, 8); len(leased) != 0 {
		t.Fatalf("expired task leased: %+v", leased)
	}
	et, _ := s.GetTask(ctx, "exp-1")
	ea, _ := s.GetTaskAssignment(ctx, "exp-1", "a")
	if et.State != "expired" || ea.State != "expired" {
		t.Fatalf("expired states: task=%+v assignment=%+v", et, ea)
	}

	// Cancel pending assignment; late result must be rejected.
	if _, err := s.CreateTaskWithAssignments(ctx, Task{ID: "cancel-1", Type: "attack", Payload: []byte(`{}`), TargetSelector: "a", CreatedBy: "test", CreatedAt: now, ExpiresAt: now + 3600}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	cl, _ := s.LeaseTaskAssignments(ctx, "a", now, time.Minute, 8)
	if len(cl) != 1 {
		t.Fatalf("lease cancel task: %+v", cl)
	}
	if err := s.CancelTaskAssignments(ctx, "cancel-1", now+1); err != nil {
		t.Fatal(err)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "cancel-1", "a", cl[0].Assignment.LeaseID, cl[0].Assignment.Attempt, "ok", `{}`, "", now+2); out != "stale" {
		t.Fatalf("late result after cancel outcome=%q, want stale", out)
	}
	ct, _ := s.GetTask(ctx, "cancel-1")
	if ct.State != "cancelled" {
		t.Fatalf("cancel task state=%q", ct.State)
	}

	// Multi-agent "all": each agent gets its own lease/attempt; aggregate waits for both.
	if _, err := s.CreateTaskWithAssignments(ctx, Task{ID: "multi-1", Type: "ping", Payload: []byte(`{}`), TargetSelector: "all", CreatedBy: "test", CreatedAt: now, ExpiresAt: now + 3600}, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	la, _ := s.LeaseTaskAssignments(ctx, "a", now, time.Minute, 8)
	lb, _ := s.LeaseTaskAssignments(ctx, "b", now, time.Minute, 8)
	if len(la) != 1 || len(lb) != 1 || la[0].Assignment.LeaseID == lb[0].Assignment.LeaseID {
		t.Fatalf("multi leases wrong: a=%+v b=%+v", la, lb)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "multi-1", "a", la[0].Assignment.LeaseID, 1, "ok", `{"pong":true}`, "", now+1); out != "applied" {
		t.Fatalf("a complete: %s", out)
	}
	mt, _ := s.GetTask(ctx, "multi-1")
	if mt.State == "succeeded" {
		t.Fatalf("aggregate succeeded before b finished: %+v", mt)
	}
	if out, _ := s.CompleteTaskAssignment(ctx, "multi-1", "b", lb[0].Assignment.LeaseID, 1, "ok", `{"pong":true}`, "", now+2); out != "applied" {
		t.Fatalf("b complete: %s", out)
	}
	mt, _ = s.GetTask(ctx, "multi-1")
	if mt.State != "succeeded" {
		t.Fatalf("multi aggregate: %+v", mt)
	}
	as, _ := s.ListTaskAssignments(ctx, "multi-1")
	if len(as) != 2 {
		t.Fatalf("assignments count=%d", len(as))
	}
}
