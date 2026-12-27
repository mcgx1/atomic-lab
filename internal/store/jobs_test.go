package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPropagationJobLeaseLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	j1, err := s.CreatePropagationJob(ctx, PropagationJob{
		ID: "job-1", Name: "lab", CIDRs: `["192.168.56.0/30"]`, Ports: `[22]`, Concurrency: 2, CreatedBy: "test",
		SpecJSON: `{"protocol":"ssh","per_target_timeout_sec":10}`,
	})
	if err != nil || j1.State != "pending" || j1.Concurrency != 2 {
		t.Fatalf("create job: %+v err=%v", j1, err)
	}
	if _, err := s.CreatePropagationJob(ctx, PropagationJob{ID: "job-1", Name: "dup", CreatedBy: "test"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected duplicate conflict, got %v", err)
	}
	// No job before create? Here one exists, lease it.
	leased, err := s.LeasePropagationJob(ctx, "worker-1", 1000, time.Minute)
	if err != nil || leased.ID != "job-1" || leased.State != "running" || leased.WorkerID != "worker-1" || leased.LeaseUntil != 1060 {
		t.Fatalf("lease j1: %+v err=%v", leased, err)
	}
	if _, err := s.LeasePropagationJob(ctx, "worker-2", 1001, time.Minute); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected no job for worker-2, got %v", err)
	}
	if err := s.HeartbeatPropagationJob(ctx, "job-1", "worker-2", 2000, 1002); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong worker heartbeat: %v", err)
	}
	if err := s.HeartbeatPropagationJob(ctx, "job-1", "worker-1", 1120, 1002); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if err := s.UpdatePropagationJobProgress(ctx, "job-1", "worker-2", `{"x":1}`, false, 1003); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong worker progress: %v", err)
	}
	if err := s.UpdatePropagationJobProgress(ctx, "job-1", "worker-1", `{"delivered":2}`, false, 1003); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetPropagationJob(ctx, "job-1")
	if got.State != "running" || got.Stats != `{"delivered":2}` || got.LeaseUntil != 1120 {
		t.Fatalf("progress state: %+v", got)
	}
	if err := s.UpdatePropagationJobProgress(ctx, "job-1", "worker-1", `{"delivered":3}`, true, 1004); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetPropagationJob(ctx, "job-1")
	if got.State != "completed" || got.FinishedAt != 1004 || got.Stats != `{"delivered":3}` {
		t.Fatalf("final state: %+v", got)
	}
	// Expired running lease can be reclaimed.
	if _, err := s.CreatePropagationJob(ctx, PropagationJob{ID: "job-2", Name: "second", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LeasePropagationJob(ctx, "worker-a", 5000, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LeasePropagationJob(ctx, "worker-b", 5011, 10*time.Second); err != nil || got.ID != "job-2" || got.WorkerID != "worker-b" {
		t.Fatalf("expired lease reclaim: %+v err=%v", got, err)
	}
	if _, err := s.GetPropagationJob(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	jobs, err := s.ListPropagationJobs(ctx, 10)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("list jobs: %v len=%d", err, len(jobs))
	}
}

func TestAssetsAndFindings(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	a, err := s.UpsertAsset(ctx, Asset{Address: "127.0.0.1", Port: 2222, Protocol: "ssh", Fingerprint: `{"credential_id":"c1"}`, Status: "delivered", JobID: "job-1"})
	if err != nil || a.ID == 0 || a.Status != "delivered" {
		t.Fatalf("upsert asset: %+v err=%v", a, err)
	}
	firstSeen := a.FirstSeen
	a2, err := s.UpsertAsset(ctx, Asset{Address: "127.0.0.1", Port: 2222, Protocol: "ssh", Status: "delivered_no_callback", JobID: "job-2", LastSeen: firstSeen + 10})
	if err != nil || a2.ID != a.ID || a2.FirstSeen != firstSeen || a2.Status != "delivered_no_callback" || a2.JobID != "job-2" {
		t.Fatalf("upsert existing asset: %+v err=%v", a2, err)
	}
	n, err := s.MarkAssetsOnlineByIP(ctx, "127.0.0.1", "agent-1", firstSeen+20)
	if err != nil || n != 1 {
		t.Fatalf("mark online: n=%d err=%v", n, err)
	}
	a3, _ := s.GetAsset(ctx, "127.0.0.1", 2222)
	if a3.Status != "online" || a3.AgentID != "agent-1" || a3.FirstSeen != firstSeen {
		t.Fatalf("online asset: %+v", a3)
	}
	if _, err := s.GetAsset(ctx, "127.0.0.1", 22); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing asset: %v", err)
	}
	assets, err := s.ListAssets(ctx, 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("list assets: %v len=%d", err, len(assets))
	}
	f := ExploitFinding{AssetID: a.ID, JobID: "job-1", PluginID: "V-20-redis-unauthorized", CVE: "CONFIG-REDIS-UNAUTH", CheckStatus: "vulnerable", ExploitStatus: "success", Evidence: "probe ok"}
	if err := s.UpsertExploitFinding(ctx, f); err != nil {
		t.Fatal(err)
	}
	f.ExploitStatus = "verified"
	if err := s.UpsertExploitFinding(ctx, f); err != nil {
		t.Fatal(err)
	}
	findings, err := s.ListExploitFindings(ctx, "job-1", 10)
	if err != nil || len(findings) != 1 || findings[0].ExploitStatus != "verified" {
		t.Fatalf("findings: %+v err=%v", findings, err)
	}
	if err := s.UpsertExploitFinding(ctx, ExploitFinding{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid finding: %v", err)
	}
}

func TestExpireStaleAutopilotJobsScoped(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	// One stale operator job (must survive), one stale autopilot job (must expire).
	if _, err := s.CreatePropagationJob(ctx, PropagationJob{ID: "manual-old", Name: "manual-job", Mode: "credential", CreatedBy: "admin", CreatedAt: now - 3600}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePropagationJob(ctx, PropagationJob{ID: "auto-old", Name: "auto-pipeline-20260101-000000", Mode: "auto", CreatedBy: "autopilot", CreatedAt: now - 3600}); err != nil {
		t.Fatal(err)
	}
	n, err := s.ExpireStaleAutopilotJobs(ctx, "autopilot", "auto", "auto-pipeline", now, now-600)
	if err != nil || n != 1 {
		t.Fatalf("expire scoped: n=%d err=%v", n, err)
	}
	manual, _ := s.GetPropagationJob(ctx, "manual-old")
	if manual.State != "pending" {
		t.Fatalf("operator job was expired by autopilot cleanup: %+v", manual)
	}
	auto, _ := s.GetPropagationJob(ctx, "auto-old")
	if auto.State != "expired" {
		t.Fatalf("stale autopilot job not expired: %+v", auto)
	}
}
