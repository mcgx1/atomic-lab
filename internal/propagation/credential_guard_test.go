package propagation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"atomic-lab/internal/vault"
)

func TestCredentialProtocolFilteringNeverCrossesServices(t *testing.T) {
	scope, err := NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sshConn := &fakeConnector{proto: "ssh", handler: func(context.Context, Target, Credential) error {
		return ErrAuthFailed
	}}
	telnetConn := &fakeConnector{proto: "telnet", handler: func(context.Context, Target, Credential) error {
		return ErrAuthFailed
	}}
	e := NewEngine(scope, quietLogger())
	if err := e.Register(sshConn); err != nil {
		t.Fatal(err)
	}
	if err := e.Register(telnetConn); err != nil {
		t.Fatal(err)
	}

	creds := []Credential{
		{ID: "ssh-1", Service: "ssh", Username: "root", Password: "x"},
		{ID: "telnet-1", Service: "telnet", Username: "admin", Password: "y"},
		{ID: "ssh-2", Service: " SSH ", Username: "admin", Password: "z"},
		{ID: "telnet-2", Service: "Telnet", Username: "root", Password: "w"},
	}
	ctx := context.Background()
	policy := CredentialPolicy{MaxAttemptsPerTarget: 10}

	if _, err := e.TryCredentialsWithPolicy(ctx, Target{Address: "127.0.0.1", Port: 22, Protocol: "ssh"}, creds, policy); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("ssh attempt err=%v, want ErrAuthFailed", err)
	}
	if got := joinIDs(sshConn.callIDs()); got != "ssh-1,ssh-2" {
		t.Fatalf("ssh connector calls=%q, want only ssh entries", got)
	}
	if got := telnetConn.attempts(); got != 0 {
		t.Fatalf("telnet connector was called %d times for an SSH target", got)
	}

	if _, err := e.TryCredentialsWithPolicy(ctx, Target{Address: "127.0.0.1", Port: 23, Protocol: "telnet"}, creds, policy); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("telnet attempt err=%v, want ErrAuthFailed", err)
	}
	if got := joinIDs(telnetConn.callIDs()); got != "telnet-1,telnet-2" {
		t.Fatalf("telnet connector calls=%q, want only telnet entries", got)
	}
	if got := sshConn.attempts(); got != 2 {
		t.Fatalf("ssh connector count changed to %d after telnet target", got)
	}

	// Defense in depth: a direct Attempt with a mismatched service must be
	// rejected before any connector dial.
	if _, err := e.Attempt(ctx, Target{Address: "127.0.0.1", Port: 22, Protocol: "ssh"}, creds[1]); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("mismatched direct Attempt err=%v, want ErrUnsupportedProtocol", err)
	}
	if got := telnetConn.attempts(); got != 2 {
		t.Fatalf("direct mismatched Attempt dialed telnet connector: attempts=%d", got)
	}
}

func TestCredentialProtocolFilteringKeepsGenericUsernamePasswordPath(t *testing.T) {
	scope, err := NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sshConn := &fakeConnector{proto: "ssh", handler: func(context.Context, Target, Credential) error { return ErrAuthFailed }}
	telnetConn := &fakeConnector{proto: "telnet", handler: func(context.Context, Target, Credential) error { return ErrAuthFailed }}
	e := NewEngine(scope, quietLogger())
	_ = e.Register(sshConn)
	_ = e.Register(telnetConn)
	creds := []Credential{
		{ID: "worker-cred", Username: "labuser", Password: "labpass"}, // generic: empty Service
		{ID: "ssh-1", Service: "ssh", Username: "root", Password: "x"},
		{ID: "telnet-1", Service: "telnet", Username: "admin", Password: "y"},
	}
	policy := CredentialPolicy{MaxAttemptsPerTarget: 10}
	ctx := context.Background()

	_, _ = e.TryCredentialsWithPolicy(ctx, Target{Address: "127.0.0.1", Port: 2222, Protocol: "ssh"}, creds, policy)
	if got := joinIDs(sshConn.callIDs()); got != "worker-cred,ssh-1" {
		t.Fatalf("ssh calls=%q, want generic worker credential followed by ssh entry", got)
	}
	if telnetConn.attempts() != 0 {
		t.Fatalf("telnet connector called for SSH target")
	}
	_, _ = e.TryCredentialsWithPolicy(ctx, Target{Address: "127.0.0.1", Port: 2323, Protocol: "telnet"}, creds, policy)
	if got := joinIDs(telnetConn.callIDs()); got != "worker-cred,telnet-1" {
		t.Fatalf("telnet calls=%q, want generic worker credential followed by telnet entry", got)
	}
}

func TestCredentialPolicyJitterBounds(t *testing.T) {
	p := CredentialPolicy{PerTargetDelayMs: 100, JitterPercent: 20}
	cases := []struct {
		sample float64
		want   time.Duration
	}{
		{0, 80 * time.Millisecond},
		{0.5, 100 * time.Millisecond},
		{1, 120 * time.Millisecond},
	}
	for _, tc := range cases {
		if got := p.waitAfterFailuresWithJitter(1, tc.sample); got != tc.want {
			t.Fatalf("jitter sample=%v: got %v, want %v", tc.sample, got, tc.want)
		}
	}
	// No jitter preserves the historical exact wait.
	plain := CredentialPolicy{PerTargetDelayMs: 100}
	for _, sample := range []float64{0, 0.5, 1} {
		if got := plain.waitAfterFailuresWithJitter(1, sample); got != 100*time.Millisecond {
			t.Fatalf("plain wait sample=%v: got %v, want 100ms", sample, got)
		}
	}
	// Jitter is also applied on top of exponential backoff.
	combined := CredentialPolicy{BackoffBaseMs: 100, BackoffMaxMs: 400, JitterPercent: 10}
	if got := combined.waitAfterFailuresWithJitter(2, 0); got != 180*time.Millisecond {
		t.Fatalf("backoff+jitter low sample=%v, want 180ms", got)
	}
	if got := combined.waitAfterFailuresWithJitter(2, 1); got != 220*time.Millisecond {
		t.Fatalf("backoff+jitter high sample=%v, want 220ms", got)
	}
	// Out-of-range percentages are clamped to 0..100.
	over := CredentialPolicy{PerTargetDelayMs: 100, JitterPercent: 250}
	if got := over.waitAfterFailuresWithJitter(1, 1); got != 200*time.Millisecond {
		t.Fatalf("over-range jitter=%v, want 200ms", got)
	}
}

func TestEngineUsesJitterAndHonoursContextSleepHook(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(context.Context, Target, Credential) error { return ErrAuthFailed }}
	e := newPolicyTestEngine(t, nil, conn)
	var waits []time.Duration
	e.jitterSample = func() float64 { return 0 }
	e.sleepFn = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		waits = append(waits, d)
		return nil
	}
	policy := CredentialPolicy{MaxAttemptsPerTarget: 3, PerTargetDelayMs: 100, JitterPercent: 20}
	if _, err := e.TryCredentialsWithPolicy(context.Background(), policyTarget(2222), policyCreds("b1", "b2", "b3"), policy); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("err=%v, want ErrAuthFailed", err)
	}
	if conn.attempts() != 3 {
		t.Fatalf("attempts=%d, want 3", conn.attempts())
	}
	if len(waits) != 2 || waits[0] != 80*time.Millisecond || waits[1] != 80*time.Millisecond {
		t.Fatalf("pacing waits=%v, want [80ms 80ms] from deterministic low jitter sample", waits)
	}
}

func TestEngineGlobalRateLimitSpansTargets(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(context.Context, Target, Credential) error { return ErrAuthFailed }}
	e := newPolicyTestEngine(t, nil, conn)
	policy := CredentialPolicy{MaxAttemptsPerTarget: 1, GlobalAttemptsPerSecond: 20}
	start := time.Now()
	for i := 0; i < 5; i++ {
		target := Target{Address: "127.0.0.1", Port: 2222 + i, Protocol: "ssh"}
		if _, err := e.TryCredentialsWithPolicy(context.Background(), target, policyCreds("c1"), policy); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("target %d err=%v", i, err)
		}
	}
	elapsed := time.Since(start)
	if conn.attempts() != 5 {
		t.Fatalf("attempts=%d, want 5", conn.attempts())
	}
	// 20/s = one reserved slot every 50ms; the first attempt is immediate,
	// so five attempts across five targets take at least four intervals.
	if elapsed < 170*time.Millisecond {
		t.Fatalf("five attempts at 20/s across targets only took %v, want >= ~200ms globally paced", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("global rate pacing took suspiciously long: %v", elapsed)
	}
}

func TestAttemptRateLimiterReservesMonotonicSlots(t *testing.T) {
	l := &attemptRateLimiter{}
	now := time.Unix(1000, 0)
	interval := 50 * time.Millisecond
	want := []time.Duration{0, 50 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond}
	for i, w := range want {
		if got := l.reserve(now, interval); got != w {
			t.Fatalf("reservation %d=%v, want %v", i, got, w)
		}
	}
	// Once time has advanced past the reservations, the limiter does not
	// accumulate debt and the next attempt is immediate.
	later := now.Add(200 * time.Millisecond)
	if got := l.reserve(later, interval); got != 0 {
		t.Fatalf("reservation after idle period=%v, want 0", got)
	}
}

func TestCredentialProfileRoundTripPreservesPackMetadata(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.New(bytes.Repeat([]byte{0x33}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tagged-profile.json")
	orig := []Credential{{
		ID: "builtin:telnet-root-xc3511", Profile: "builtin-credpack", Service: "telnet",
		Vendor: "ZTE", Weight: 6, Tags: []string{"router", "isp-cpe"},
		Username: "root", Password: "lab-placeholder-not-real",
	}}
	if err := SaveCredentialProfile(v, path, "builtin-credpack", orig); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"lab-placeholder-not-real"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("profile leaked plaintext password")
		}
	}
	loaded, err := LoadCredentialProfile(v, path)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded=%d, want 1", len(loaded))
	}
	got := loaded[0]
	if got.Service != "telnet" || got.Vendor != "ZTE" || got.Weight != 6 || len(got.Tags) != 2 || got.Tags[0] != "router" || got.Tags[1] != "isp-cpe" {
		t.Fatalf("metadata lost in profile round trip: %+v", got)
	}
	// Mutating the loaded tags must not alias the original slice.
	got.Tags[0] = "changed"
	if orig[0].Tags[0] != "router" {
		t.Fatalf("loaded tags alias source slice")
	}
}
