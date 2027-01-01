package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"atomic-lab/internal/credpack"
	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagation/exploit"
	"atomic-lab/internal/propagatorrpc"
)

func TestDefaultWorkerCredentialPolicyIsSafeAndLegacyCanDisableIt(t *testing.T) {
	defaults := defaultWorkerCredentialOptions()
	policy := buildWorkerCredentialPolicy(defaults, false)
	if policy.IsZero() {
		t.Fatal("default worker credential policy must not be the zero/legacy policy")
	}
	if policy.MaxAttemptsPerTarget <= 0 || policy.MaxAttemptsPerTarget > 16 {
		t.Fatalf("default max attempts=%d, want a small positive cap", policy.MaxAttemptsPerTarget)
	}
	if policy.PerTargetDelayMs <= 0 {
		t.Fatalf("default per-target delay=%d, want >0", policy.PerTargetDelayMs)
	}
	if policy.BackoffBaseMs <= 0 || policy.BackoffMaxMs < policy.BackoffBaseMs {
		t.Fatalf("default backoff base/max=%d/%d, want positive base and max>=base", policy.BackoffBaseMs, policy.BackoffMaxMs)
	}
	if policy.JitterPercent <= 0 || policy.JitterPercent > 100 {
		t.Fatalf("default jitter=%d, want 1..100", policy.JitterPercent)
	}
	if policy.GlobalAttemptsPerSecond <= 0 {
		t.Fatalf("default global rate=%d, want >0", policy.GlobalAttemptsPerSecond)
	}
	if policy.LockoutCooldownSec <= 0 {
		t.Fatalf("default lockout cooldown=%d, want >0", policy.LockoutCooldownSec)
	}
	if !policy.StopOnSuccess {
		t.Fatal("default stop-on-success should be explicit true")
	}

	legacy := buildWorkerCredentialPolicy(defaults, true)
	if !legacy.IsZero() {
		t.Fatalf("legacy policy must be zero/historical, got %+v", legacy)
	}
	merged := resolveCredentialPolicy(&propagatorrpc.Job{ID: "legacy-no-policy"}, legacy)
	if !merged.IsZero() {
		t.Fatalf("legacy default + job without policy must remain historical zero policy, got %+v", merged)
	}

	// Explicit per-job policy still wins over worker defaults, including an
	// explicit zero for the new safety fields.
	job := &propagatorrpc.Job{
		ID:   "explicit-overrides",
		Spec: json.RawMessage(`{"credential_policy":{"max_attempts_per_target":3,"jitter_percent":0,"global_attempts_per_second":7}}`),
	}
	got := resolveCredentialPolicy(job, policy)
	if got.MaxAttemptsPerTarget != 3 || got.JitterPercent != 0 || got.GlobalAttemptsPerSecond != 7 {
		t.Fatalf("explicit policy override wrong: %+v", got)
	}
	if got.PerTargetDelayMs != policy.PerTargetDelayMs || got.LockoutCooldownSec != policy.LockoutCooldownSec {
		t.Fatalf("unspecified policy fields did not inherit worker defaults: %+v", got)
	}
}

func TestWorkerCredpackLoadsTaggedSSHAndTelnetEntries(t *testing.T) {
	pack, err := credpack.LoadDefault()
	if err != nil {
		t.Fatalf("load default pack: %v", err)
	}
	creds := builtinCredpackCredentials(pack)
	if len(creds) != 42 {
		t.Fatalf("builtin credentials=%d, want 42 SSH+Telnet entries", len(creds))
	}
	counts := map[string]int{}
	var sawVendor, sawTags, sawWeight bool
	for _, c := range creds {
		counts[c.Service]++
		if c.Service != "ssh" && c.Service != "telnet" {
			t.Fatalf("unexpected service %q for %s", c.Service, c.ID)
		}
		if !strings.HasPrefix(c.ID, "builtin:") || c.Profile != "builtin-credpack" {
			t.Fatalf("provenance not preserved for %+v", c)
		}
		if c.Username == "" || c.Password == "" {
			t.Fatalf("empty username/password for %s", c.ID)
		}
		if c.Vendor != "" {
			sawVendor = true
		}
		if len(c.Tags) > 0 {
			sawTags = true
		}
		if c.Weight > 0 {
			sawWeight = true
		}
	}
	if counts["ssh"] != 16 || counts["telnet"] != 26 {
		t.Fatalf("service counts=%v, want ssh=16 telnet=26", counts)
	}
	if !sawVendor || !sawTags || !sawWeight {
		t.Fatalf("metadata not retained: vendor=%v tags=%v weight=%v", sawVendor, sawTags, sawWeight)
	}
	// Ordering within a service is still weight-descending. The highest
	// SSH weight is root/root (9); ZTE metadata appears on the Telnet side.
	if creds[0].Service != "ssh" || creds[0].Weight != 9 || creds[0].ID != "builtin:ssh-root-root" {
		t.Fatalf("first SSH credential=%+v, want highest-weight builtin:ssh-root-root", creds[0])
	}
	foundZTE := false
	for _, c := range creds {
		if c.Service == "telnet" && c.Vendor == "ZTE" {
			foundZTE = true
			break
		}
	}
	if !foundZTE {
		t.Fatal("ZTE vendor metadata lost from Telnet credentials")
	}
}

type recordingCredConnector struct {
	proto string
	mu    sync.Mutex
	ids   []string
}

func (c *recordingCredConnector) Protocol() string { return c.proto }

func (c *recordingCredConnector) Dial(_ context.Context, _ propagation.Target, cred propagation.Credential) (exploit.Executor, error) {
	c.mu.Lock()
	c.ids = append(c.ids, cred.ID)
	c.mu.Unlock()
	return nil, propagation.ErrAuthFailed
}

func (c *recordingCredConnector) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.ids...)
}

func (c *recordingCredConnector) reset() {
	c.mu.Lock()
	c.ids = nil
	c.mu.Unlock()
}

func TestWorkerCredpackRunJobTriesOnlyMatchingProtocolEntries(t *testing.T) {
	pack, err := credpack.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	creds := builtinCredpackCredentials(pack)
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := propagation.NewEngine(scope, nil)
	sshConn := &recordingCredConnector{proto: "ssh"}
	telnetConn := &recordingCredConnector{proto: "telnet"}
	if err := engine.Register(sshConn); err != nil {
		t.Fatal(err)
	}
	if err := engine.Register(telnetConn); err != nil {
		t.Fatal(err)
	}
	prop := propagation.NewPropagator(scope, engine, nil)
	targets := []propagation.Target{
		{Address: "127.0.0.1", Port: 22, Protocol: "ssh"},
		{Address: "127.0.0.1", Port: 23, Protocol: "telnet"},
	}
	// Use a permissive test policy so every protocol-matching entry is
	// observed in this mock; production defaults are covered separately.
	policy := propagation.CredentialPolicy{MaxAttemptsPerTarget: 100}
	rep := prop.RunJob(context.Background(), propagation.JobSpec{
		JobID: "credpack-mock-protocols", Targets: targets, Credentials: creds,
		CredentialPolicy: policy, PerTargetTimeout: 10 * time.Second, Concurrency: 2,
	})
	if rep.Total != 2 || rep.Counts["auth_failed"] != 2 {
		t.Fatalf("job report counts=%v total=%d, want two auth_failed targets", rep.Counts, rep.Total)
	}
	sshCalls := sshConn.snapshot()
	telnetCalls := telnetConn.snapshot()
	if len(sshCalls) != 16 || len(telnetCalls) != 26 {
		t.Fatalf("mock dial counts ssh=%d telnet=%d, want exactly 16 and 26", len(sshCalls), len(telnetCalls))
	}
	for _, id := range sshCalls {
		if !strings.HasPrefix(id, "builtin:ssh-") {
			t.Fatalf("SSH target attempted non-SSH credential %q", id)
		}
	}
	for _, id := range telnetCalls {
		if !strings.HasPrefix(id, "builtin:telnet-") {
			t.Fatalf("Telnet target attempted non-Telnet credential %q", id)
		}
	}

	// The -username/-password path is a generic credential (empty Service) and
	// must still be tried for both protocols, ahead of service-tagged entries.
	generic := workerPasswordCredential("labuser", "labpass")
	if generic.Service != "" {
		t.Fatalf("generic worker credential unexpectedly tagged with service %q", generic.Service)
	}
	sshConn.reset()
	telnetConn.reset()
	mixed := append([]propagation.Credential{generic}, creds...)
	rep = prop.RunJob(context.Background(), propagation.JobSpec{
		JobID: "credpack-mock-generic", Targets: targets, Credentials: mixed,
		CredentialPolicy: policy, PerTargetTimeout: 10 * time.Second, Concurrency: 2,
	})
	if rep.Counts["auth_failed"] != 2 {
		t.Fatalf("generic+pack job counts=%v", rep.Counts)
	}
	sshCalls = sshConn.snapshot()
	telnetCalls = telnetConn.snapshot()
	if len(sshCalls) != 17 || sshCalls[0] != "worker-cred" {
		t.Fatalf("SSH generic+pack calls=%v, want generic first plus 16 SSH entries", sshCalls)
	}
	if len(telnetCalls) != 27 || telnetCalls[0] != "worker-cred" {
		t.Fatalf("Telnet generic+pack calls=%v, want generic first plus 26 Telnet entries", telnetCalls)
	}
	for _, id := range sshCalls[1:] {
		if !strings.HasPrefix(id, "builtin:ssh-") {
			t.Fatalf("SSH generic+pack attempted foreign credential %q", id)
		}
	}
	for _, id := range telnetCalls[1:] {
		if !strings.HasPrefix(id, "builtin:telnet-") {
			t.Fatalf("Telnet generic+pack attempted foreign credential %q", id)
		}
	}
}
