package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagation/exploit"
	"atomic-lab/internal/propagatorrpc"
)

type sequenceAgentLister struct {
	mu       sync.Mutex
	calls    int
	baseline []c2AgentRecord
	live     []c2AgentRecord
}

func (f *sequenceAgentLister) ListAgents(context.Context) ([]c2AgentRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls == 1 {
		return append([]c2AgentRecord(nil), f.baseline...), nil
	}
	return append([]c2AgentRecord(nil), f.live...), nil
}

func TestOnlineVerifierConfirmsFreshAgentAndNeverDoubleClaims(t *testing.T) {
	old := c2AgentRecord{AgentID: "old-agent", SourceIP: "127.0.0.1", Online: true}
	fresh := c2AgentRecord{AgentID: "fresh-agent", SourceIP: "127.0.0.1", Online: true, FirstSeen: 100, LastSeen: 101}
	lister := &sequenceAgentLister{baseline: []c2AgentRecord{old}, live: []c2AgentRecord{old, fresh}}
	factory := newOnlineVerifierFactory(lister, 5*time.Millisecond, 50*time.Millisecond)
	v, err := factory.newVerifier(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	targetA := propagation.Target{Address: "127.0.0.1", Port: 22, Protocol: "ssh"}
	if !v.Check(context.Background(), targetA) {
		t.Fatal("fresh online agent from target address should verify")
	}
	m, ok := v.MatchFor(targetA)
	if !ok || m.AgentID != "fresh-agent" || m.VerifiedAt <= 0 {
		t.Fatalf("match info=%+v ok=%v, want fresh-agent with timestamp", m, ok)
	}
	// The same fresh agent must not make a second target online: attribution is
	// one-agent-to-one-target, so shared source IP cannot inflate online stats.
	targetB := propagation.Target{Address: "127.0.0.1", Port: 2222, Protocol: "ssh"}
	start := time.Now()
	if v.Check(context.Background(), targetB) {
		t.Fatal("same agent was counted for two different targets")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("unexpectedly slow negative verification: %v", elapsed)
	}
}

func TestOnlineVerifierRejectsOldOfflineAndWrongAddressAgents(t *testing.T) {
	old := c2AgentRecord{AgentID: "old-online", SourceIP: "127.0.0.1", Online: true}
	cases := []struct {
		name     string
		baseline []c2AgentRecord
		live     []c2AgentRecord
	}{
		{"pre-existing agent", []c2AgentRecord{old}, []c2AgentRecord{old}},
		{"offline new agent", []c2AgentRecord{old}, []c2AgentRecord{old, {AgentID: "new-offline", SourceIP: "127.0.0.1", Online: false}}},
		{"wrong source address", []c2AgentRecord{old}, []c2AgentRecord{old, {AgentID: "new-other", SourceIP: "127.0.0.9", Online: true}}},
		{"empty agent id", []c2AgentRecord{old}, []c2AgentRecord{old, {AgentID: "", SourceIP: "127.0.0.1", Online: true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lister := &sequenceAgentLister{baseline: tc.baseline, live: tc.live}
			factory := newOnlineVerifierFactory(lister, 3*time.Millisecond, 25*time.Millisecond)
			v, err := factory.newVerifier(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			target := propagation.Target{Address: "127.0.0.1", Port: 22, Protocol: "ssh"}
			if v.Check(context.Background(), target) {
				t.Fatalf("%s: unexpectedly verified", tc.name)
			}
			if _, ok := v.MatchFor(target); ok {
				t.Fatalf("%s: recorded match for unverified target", tc.name)
			}
		})
	}
}

func TestOnlineVerifierTimeoutAndContextCancellation(t *testing.T) {
	// Timeout: API repeatedly returns no agents. Check must return false within
	// a bounded time, not hang or report online.
	lister := &sequenceAgentLister{}
	factory := newOnlineVerifierFactory(lister, 10*time.Millisecond, 70*time.Millisecond)
	v, err := factory.newVerifier(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := propagation.Target{Address: "127.0.0.1", Port: 22, Protocol: "ssh"}
	start := time.Now()
	if v.Check(context.Background(), target) {
		t.Fatal("empty agent directory must not verify")
	}
	if elapsed := time.Since(start); elapsed < 55*time.Millisecond || elapsed > time.Second {
		t.Fatalf("timeout verification elapsed=%v, want ~70ms and <1s", elapsed)
	}

	// Cancellation: a short context must end polling promptly even when the
	// verifier timeout itself is much longer.
	factory = newOnlineVerifierFactory(&sequenceAgentLister{}, 5*time.Millisecond, 5*time.Second)
	v, err = factory.newVerifier(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start = time.Now()
	if v.Check(ctx, target) {
		t.Fatal("cancelled verifier must not verify")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("context cancellation took too long: %v", elapsed)
	}
}

type verifiedDeliveryConnector struct {
	proto string
}

func (c *verifiedDeliveryConnector) Protocol() string { return c.proto }

func (c *verifiedDeliveryConnector) Dial(context.Context, propagation.Target, propagation.Credential) (exploit.Executor, error) {
	return &verifiedDeliveryExecutor{kind: c.proto}, nil
}

type verifiedDeliveryExecutor struct {
	kind string
	mu   sync.Mutex
	data []byte
	path string
}

func (e *verifiedDeliveryExecutor) Kind() string { return e.kind }

func (e *verifiedDeliveryExecutor) Run(_ context.Context, cmd string, _ time.Duration) (string, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case strings.HasPrefix(cmd, "sha256sum -- "):
		sum := sha256.Sum256(e.data)
		return hex.EncodeToString(sum[:]) + "  " + e.path + "\n", 0, nil
	case strings.HasPrefix(cmd, "nohup "):
		return "4242\n", 0, nil
	default:
		return "", 0, nil
	}
}

func (e *verifiedDeliveryExecutor) Upload(_ context.Context, r io.Reader, remotePath string, _ fs.FileMode) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("read upload: %w", err)
	}
	e.mu.Lock()
	e.data = data
	e.path = remotePath
	e.mu.Unlock()
	return nil
}

func (e *verifiedDeliveryExecutor) Close() error { return nil }

func TestCredentialJobOnlineStatsAreVerifiedPerTarget(t *testing.T) {
	old := c2AgentRecord{AgentID: "old-agent", SourceIP: "127.0.0.1", Online: true}
	fresh := c2AgentRecord{AgentID: "fresh-agent", SourceIP: "127.0.0.1", Online: true}
	lister := &sequenceAgentLister{baseline: []c2AgentRecord{old}, live: []c2AgentRecord{old, fresh}}
	factory := newOnlineVerifierFactory(lister, 5*time.Millisecond, 60*time.Millisecond)
	v, err := factory.newVerifier(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := propagation.NewEngine(scope, nil)
	if err := engine.Register(&verifiedDeliveryConnector{proto: "ssh"}); err != nil {
		t.Fatal(err)
	}
	prop := propagation.NewPropagator(scope, engine, nil)
	artifact := propagation.NewArtifact("online-test-agent", "0.0.1", "linux", "amd64", []byte("#!/bin/sh\necho lab\n"))
	targetA := propagation.Target{Address: "127.0.0.1", Port: 22, Protocol: "ssh"}
	targetB := propagation.Target{Address: "127.0.0.2", Port: 22, Protocol: "ssh"}
	report := prop.RunJob(context.Background(), propagation.JobSpec{
		JobID: "online-verify-stats", Targets: []propagation.Target{targetA, targetB},
		Credentials: []propagation.Credential{{ID: "lab-ssh", Service: "ssh", Username: "labuser", Password: "labpass"}},
		Artifact:    &artifact, RemotePath: "/tmp/.online-verify-agent", Concurrency: 2,
		PerTargetTimeout: 2 * time.Second, OnlineCheck: v.Check,
	})
	if report.Total != 2 {
		t.Fatalf("report total=%d, want 2", report.Total)
	}
	if report.Counts["online"] != 1 || report.Counts["delivered_no_callback"] != 1 || report.Counts["delivered"] != 0 {
		t.Fatalf("job counts=%v, want exactly online=1 delivered_no_callback=1 delivered=0", report.Counts)
	}
	var statusA, statusB string
	var rpcOnlineRPC, rpcUnconfirmedRPC propagatorrpc.TargetResult
	for _, r := range report.Results {
		if r.Target.Address == targetA.Address {
			statusA = r.Status
			rpcOnlineRPC = toRPCTargetResult(r, v)
		}
		if r.Target.Address == targetB.Address {
			statusB = r.Status
			rpcUnconfirmedRPC = toRPCTargetResult(r, v)
		}
	}
	if statusA != "online" || statusB != "delivered_no_callback" {
		t.Fatalf("target statuses A=%q B=%q, want online/delivered_no_callback", statusA, statusB)
	}
	if rpcOnlineRPC.Status != "online" || rpcOnlineRPC.AgentID != "fresh-agent" || rpcOnlineRPC.VerifiedAt <= 0 || rpcOnlineRPC.Verification != onlineVerificationMethod {
		t.Fatalf("online RPC result lacks verified agent evidence: %+v", rpcOnlineRPC)
	}
	if rpcUnconfirmedRPC.Status != "delivered_no_callback" || rpcUnconfirmedRPC.AgentID != "" || rpcUnconfirmedRPC.VerifiedAt != 0 || rpcUnconfirmedRPC.Verification != "" {
		t.Fatalf("unconfirmed RPC result overstates online attribution: %+v", rpcUnconfirmedRPC)
	}
	// Even if a match exists for the target, a non-online propagation result
	// must never pick up agent evidence.
	notOnline := propagation.TargetResult{Target: targetA, Protocol: "ssh", Status: "delivered"}
	rr := toRPCTargetResult(notOnline, v)
	if rr.AgentID != "" || rr.Verification != "" || rr.Status != "delivered" {
		t.Fatalf("delivered result was incorrectly marked online: %+v", rr)
	}
}
