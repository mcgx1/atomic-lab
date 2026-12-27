package store

import (
	"context"
	"errors"
	"testing"
)

func TestSnapshotMetricsAndJobModeValidation(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if _, err := s.CreatePropagationJob(ctx, PropagationJob{ID: "bad-mode", Name: "bad", Mode: "mixed", CreatedBy: "test"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mixed mode should be rejected: %v", err)
	}
	if _, err := s.CreatePropagationJob(ctx, PropagationJob{ID: "job-m1", Name: "m1", Mode: "exploit", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		if _, err := s.UpsertAsset(ctx, Asset{Address: addr, Port: 80, Status: "vulnerable", JobID: "job-m1"}); err != nil {
			t.Fatal(err)
		}
	}
	// List pagination is capped, but metrics must still reflect the real totals.
	if list, err := s.ListAssets(ctx, 1); err != nil || len(list) != 1 {
		t.Fatalf("limited assets list: %d err=%v", len(list), err)
	}
	snap, err := s.SnapshotMetrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var assetTotal int64
	for _, n := range snap.AssetsByStatus {
		assetTotal += n
	}
	if assetTotal != 3 || snap.AssetsByStatus["vulnerable"] != 3 {
		t.Fatalf("asset metrics=%v total=%d, want 3 vulnerable", snap.AssetsByStatus, assetTotal)
	}
	if snap.JobsByState["pending"] != 1 {
		t.Fatalf("job metrics=%v", snap.JobsByState)
	}
	if snap.FindingsTotal != 0 {
		t.Fatalf("findings metrics=%d", snap.FindingsTotal)
	}
}
