package propagation

import (
	"context"
	"testing"
)

func TestRunJobCancelAccountsAllTargets(t *testing.T) {
	scope, err := NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	prop := NewPropagator(scope, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	targets := []Target{{Address: "127.0.0.1", Port: 1, Protocol: "ssh"}, {Address: "127.0.0.2", Port: 1, Protocol: "ssh"}, {Address: "127.0.0.3", Port: 1, Protocol: "ssh"}}
	report := prop.RunJob(ctx, JobSpec{JobID: "cancel-accounting", Targets: targets, Concurrency: 2})
	if report.Total != len(targets) || len(report.Results) != len(targets) {
		t.Fatalf("total=%d results=%d, want %d each", report.Total, len(report.Results), len(targets))
	}
	if report.Counts["timeout"] != len(targets) {
		t.Fatalf("timeout count=%d, want %d; counts=%v", report.Counts["timeout"], len(targets), report.Counts)
	}
	seen := map[string]bool{}
	for _, r := range report.Results {
		if r.Status != "timeout" || r.Error == "" || r.Target.Address == "" {
			t.Fatalf("unexpected cancelled result: %+v", r)
		}
		seen[r.Target.Address] = true
	}
	if len(seen) != len(targets) {
		t.Fatalf("unique targets=%d, want %d", len(seen), len(targets))
	}
}
