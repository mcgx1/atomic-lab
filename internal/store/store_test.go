package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dir, err := os.MkdirTemp(".", "store-test-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "c2.sqlite3")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

func TestMigrateIdempotentAndUsers(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	u, err := s.CreateUser(ctx, CreateUserParams{Username: "admin", PasswordHash: "$argon2id$dummy", Role: "admin"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if u.ID == 0 || u.Username != "admin" || u.Role != "admin" || u.Disabled {
		t.Fatalf("unexpected user: %+v", u)
	}
	if _, err := s.CreateUser(ctx, CreateUserParams{Username: "ADMIN", PasswordHash: "x", Role: "viewer"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected conflict for case-insensitive duplicate, got %v", err)
	}
	if _, err := s.CreateUser(ctx, CreateUserParams{Username: "bad", PasswordHash: "x", Role: "root"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid role, got %v", err)
	}
	got, err := s.GetUserByUsername(ctx, "ADMIN")
	if err != nil || got.PasswordHash != "$argon2id$dummy" {
		t.Fatalf("get user: %+v err=%v", got, err)
	}
	if _, err := s.GetUserByUsername(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := s.UpdateUserLoginState(ctx, "admin", 3, 12345); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUserByUsername(ctx, "admin")
	if got.FailedAttempts != 3 || got.LockedUntil != 12345 {
		t.Fatalf("login state not persisted: %+v", got)
	}
	if err := s.ResetUserLoginFailures(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUserByUsername(ctx, "admin")
	if got.FailedAttempts != 0 || got.LockedUntil != 0 {
		t.Fatalf("login state not reset: %+v", got)
	}
	if _, err := s.CreateUser(ctx, CreateUserParams{Username: "op", PasswordHash: "h", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("list users: %v len=%d", err, len(users))
	}
}

func TestAPITokensAndEnrollments(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	future := time.Now().Add(time.Hour).Unix()
	tok, err := s.CreateAPIToken(ctx, "ci", "hash-1", "operator", future, "admin")
	if err != nil || tok.ID == 0 || tok.RevokedAt != 0 {
		t.Fatalf("create token: %+v err=%v", tok, err)
	}
	got, err := s.GetAPITokenByHash(ctx, "hash-1")
	if err != nil || got.Name != "ci" {
		t.Fatalf("get token: %+v err=%v", got, err)
	}
	if err := s.RevokeAPIToken(ctx, tok.ID, 0); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetAPITokenByID(ctx, tok.ID)
	if got.RevokedAt == 0 {
		t.Fatal("token not revoked")
	}
	if _, err := s.CreateAPIToken(ctx, "dup", "hash-1", "viewer", future, "admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected duplicate token conflict, got %v", err)
	}

	enr, err := s.CreateEnrollment(ctx, "campaign", "enroll-hash-1", 2, future, "admin")
	if err != nil || enr.EnrollmentID == "" || enr.Uses != 0 {
		t.Fatalf("create enrollment: %+v err=%v", enr, err)
	}
	for i := 0; i < 2; i++ {
		used, err := s.ConsumeEnrollment(ctx, enr.EnrollmentID, 0)
		if err != nil || used.Uses != i+1 {
			t.Fatalf("consume %d: %+v err=%v", i, used, err)
		}
	}
	if _, err := s.ConsumeEnrollment(ctx, enr.EnrollmentID, 0); !errors.Is(err, ErrEnrollmentExhausted) {
		t.Fatalf("expected exhausted, got %v", err)
	}
	if _, err := s.ConsumeEnrollment(ctx, "enr_missing", 0); !errors.Is(err, ErrEnrollmentExhausted) {
		t.Fatalf("expected exhausted/not-found, got %v", err)
	}
	expired, err := s.CreateEnrollment(ctx, "old", "enroll-hash-2", 10, time.Now().Add(-time.Minute).Unix(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeEnrollment(ctx, expired.EnrollmentID, 0); !errors.Is(err, ErrEnrollmentExhausted) {
		t.Fatalf("expired enrollment accepted: %v", err)
	}
}

func TestAgentsTasksAudit(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	a := Agent{AgentID: "agent-1", EnrollID: "enr_x", Arch: "amd64", OS: "linux", Kernel: "6.8", AgentVersion: "0.1.0", SourceIP: "192.168.56.21", LastSeen: now}
	if err := s.UpsertAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAgent(ctx, "agent-1")
	if err != nil || got.State != "online" || got.FirstSeen == 0 || got.Labels != "{}" {
		t.Fatalf("get agent: %+v err=%v", got, err)
	}
	firstSeen := got.FirstSeen
	a.AgentVersion = "0.2.0"
	a.LastSeen = now + 10
	if err := s.UpsertAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetAgent(ctx, "agent-1")
	if got.AgentVersion != "0.2.0" || got.FirstSeen != firstSeen {
		t.Fatalf("upsert did not preserve first_seen/refresh version: %+v", got)
	}
	if err := s.MarkAgentOffline(ctx, "agent-1", now+20); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetAgent(ctx, "agent-1")
	if got.State != "offline" || got.DisconnectedAt != now+20 {
		t.Fatalf("offline state: %+v", got)
	}
	if err := s.MarkAgentOffline(ctx, "missing", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	agents, err := s.ListAgents(ctx, 10)
	if err != nil || len(agents) != 1 {
		t.Fatalf("list agents: %v len=%d", err, len(agents))
	}

	task, err := s.CreateTask(ctx, Task{ID: "task-1", Type: "noop", Payload: []byte(`{"a":1}`), CreatedBy: "admin", ExpiresAt: now + 300})
	if err != nil || task.State != "pending" || task.Priority != 5 || task.ExpiresAt != now+300 {
		t.Fatalf("create task: %+v err=%v", task, err)
	}
	if _, err := s.CreateTask(ctx, Task{ID: "task-1", Type: "noop", CreatedBy: "admin"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected task conflict, got %v", err)
	}
	if err := s.UpdateTaskState(ctx, "task-1", "assigned", "", ""); err != nil {
		t.Fatal(err)
	}
	gotTask, _ := s.GetTask(ctx, "task-1")
	if gotTask.State != "assigned" || gotTask.Attempts != 1 {
		t.Fatalf("task state: %+v", gotTask)
	}
	if err := s.UpdateTaskState(ctx, "task-1", "succeeded", `{"ok":true}`, ""); err != nil {
		t.Fatal(err)
	}
	gotTask, _ = s.GetTask(ctx, "task-1")
	if gotTask.Result != `{"ok":true}` || gotTask.State != "succeeded" {
		t.Fatalf("task result: %+v", gotTask)
	}
	tasks, err := s.ListTasks(ctx, 10)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("list tasks: %v len=%d", err, len(tasks))
	}

	if err := s.AppendAudit(ctx, AuditEntry{Actor: "admin", ActorType: "admin", Action: "login", Result: "ok", Target: "test"}); err != nil {
		t.Fatal(err)
	}
	audits, err := s.ListAudit(ctx, 10)
	if err != nil || len(audits) != 1 || audits[0].Action != "login" {
		t.Fatalf("audit: %+v err=%v", audits, err)
	}
	if err := s.AppendAudit(ctx, AuditEntry{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid audit error, got %v", err)
	}
}
