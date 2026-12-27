package propagation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation/exploit"
)

// fakeExecutor is a minimal exploit.Executor for policy tests.
type fakeExecutor struct {
	kind   string
	closed atomic.Bool
}

func (f *fakeExecutor) Kind() string { return f.kind }
func (f *fakeExecutor) Run(ctx context.Context, cmd string, timeout time.Duration) (string, int, error) {
	return "", 0, nil
}
func (f *fakeExecutor) Upload(ctx context.Context, r io.Reader, remotePath string, mode fs.FileMode) error {
	return nil
}
func (f *fakeExecutor) Close() error {
	f.closed.Store(true)
	return nil
}

// fakeConnector records every credential it is asked to dial and delegates the
// outcome to handler, letting policy tests count attempts deterministically.
type fakeConnector struct {
	proto   string
	mu      sync.Mutex
	calls   []string
	handler func(ctx context.Context, t Target, cred Credential) error
}

func (c *fakeConnector) Protocol() string { return c.proto }

func (c *fakeConnector) Dial(ctx context.Context, t Target, cred Credential) (exploit.Executor, error) {
	c.mu.Lock()
	c.calls = append(c.calls, cred.ID)
	c.mu.Unlock()
	if c.handler != nil {
		if err := c.handler(ctx, t, cred); err != nil {
			return nil, err
		}
	}
	return &fakeExecutor{kind: c.proto}, nil
}

func (c *fakeConnector) callIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func (c *fakeConnector) attempts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func (c *fakeConnector) reset() {
	c.mu.Lock()
	c.calls = nil
	c.mu.Unlock()
}

func newPolicyTestEngine(t *testing.T, logger *slog.Logger, conn Connector) *Engine {
	t.Helper()
	scope, err := NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if logger == nil {
		logger = quietLogger()
	}
	e := NewEngine(scope, logger)
	if err := e.Register(conn); err != nil {
		t.Fatal(err)
	}
	return e
}

func policyTarget(port int) Target {
	return Target{Address: "127.0.0.1", Port: port, Protocol: "ssh"}
}

func policyCreds(ids ...string) []Credential {
	out := make([]Credential, 0, len(ids))
	for _, id := range ids {
		out = append(out, Credential{ID: id, Username: "user", Password: "pw-" + id})
	}
	return out
}

func joinIDs(ids []string) string { return strings.Join(ids, ",") }

func TestCredentialPolicyZeroValuePreservesBehaviour(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		switch cred.ID {
		case "good", "good2":
			return nil
		case "unreachable":
			return fmt.Errorf("%w: connection refused", ErrUnreachable)
		case "unknown":
			return errors.New("odd protocol response")
		case "lockout-looking":
			return fmt.Errorf("%w: account locked after failed logins", ErrAuthFailed)
		default:
			return ErrAuthFailed
		}
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()
	target := policyTarget(2222)

	// Auth failures are retried; the first success ends the loop (historical).
	out, err := e.TryCredentials(ctx, target, policyCreds("bad1", "bad2", "good", "after"))
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("zero policy success path: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2,good" {
		t.Fatalf("attempt order=%s, want bad1,bad2,good", got)
	}

	// All wrong: every credential is tried and ErrAuthFailed is returned.
	conn.reset()
	if _, err := e.TryCredentials(ctx, target, policyCreds("b1", "b2", "b3")); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("all wrong: err=%v, want ErrAuthFailed", err)
	}
	if got := joinIDs(conn.callIDs()); got != "b1,b2,b3" {
		t.Fatalf("all-wrong attempts=%s", got)
	}

	// Unreachable stops immediately and keeps its classification.
	conn.reset()
	if _, err := e.TryCredentials(ctx, target, policyCreds("unreachable", "good")); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("unreachable: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "unreachable" {
		t.Fatalf("unreachable attempts=%s, want only first", got)
	}
	if st := statusForError(ErrUnreachable); st != "unreachable" {
		t.Fatalf("statusForError(unreachable)=%q", st)
	}
	if st := statusForError(ErrAuthFailed); st != "auth_failed" {
		t.Fatalf("statusForError(auth_failed)=%q", st)
	}

	// Unknown errors stop immediately under the zero policy (historical).
	conn.reset()
	if _, err := e.TryCredentials(ctx, target, policyCreds("unknown", "good")); err == nil || errors.Is(err, ErrAuthFailed) {
		t.Fatalf("unknown: err=%v, want non-auth error", err)
	}
	if got := joinIDs(conn.callIDs()); got != "unknown" {
		t.Fatalf("unknown-error attempts=%s, want only first", got)
	}
	if st := statusForError(errors.New("odd protocol response")); st != "error" {
		t.Fatalf("statusForError(unknown)=%q, want error", st)
	}

	// Zero policy has lockout handling disabled: a lockout-looking auth
	// failure behaves exactly like any other auth failure and is retried.
	conn.reset()
	out, err = e.TryCredentials(ctx, target, policyCreds("lockout-looking", "good"))
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("zero policy lockout-looking credential: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "lockout-looking,good" {
		t.Fatalf("zero policy should keep retrying after lockout-looking auth failure: %s", got)
	}
	// No cooldown was recorded by the zero policy.
	if cd := e.cooldownRemaining(target, time.Now()); cd != 0 {
		t.Fatalf("zero policy recorded cooldown %v", cd)
	}
}

func TestCredentialPolicyMaxAttemptsPerTarget(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		if cred.ID == "good" {
			return nil
		}
		return ErrAuthFailed
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()
	creds := policyCreds("bad1", "bad2", "good", "bad4", "bad5")

	conn.reset()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), creds, CredentialPolicy{MaxAttemptsPerTarget: 2}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cap 2: err=%v, want ErrAuthFailed", err)
	}
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2" {
		t.Fatalf("cap 2 attempts=%s, want bad1,bad2", got)
	}

	conn.reset()
	out, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), creds, CredentialPolicy{MaxAttemptsPerTarget: 3})
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("cap 3 success: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2,good" {
		t.Fatalf("cap 3 attempts=%s", got)
	}

	// 0 means unlimited: both wrong credentials are tried.
	conn.reset()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("bad1", "bad2"), CredentialPolicy{MaxAttemptsPerTarget: 0}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("unlimited: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2" {
		t.Fatalf("unlimited attempts=%s", got)
	}
	// Unlimited also reaches a later success.
	conn.reset()
	out, err = e.TryCredentialsWithPolicy(ctx, policyTarget(2222), creds, CredentialPolicy{MaxAttemptsPerTarget: 0})
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("unlimited success: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2,good" {
		t.Fatalf("unlimited success attempts=%s", got)
	}

	conn.reset()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("bad1", "bad2"), CredentialPolicy{MaxAttemptsPerTarget: 10}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cap above len: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2" {
		t.Fatalf("cap above len attempts=%s", got)
	}

	// Negative cap is sanitised to unlimited.
	conn.reset()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("bad1", "bad2"), CredentialPolicy{MaxAttemptsPerTarget: -5}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("negative cap: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2" {
		t.Fatalf("negative cap attempts=%s", got)
	}
}

func TestCredentialPolicyStopsOnSuccess(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		if cred.ID == "good2" {
			return nil
		}
		return ErrAuthFailed
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()
	creds := policyCreds("bad1", "good2", "good3", "bad4", "bad5")
	for _, stop := range []bool{true, false} {
		conn.reset()
		out, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), creds, CredentialPolicy{MaxAttemptsPerTarget: 10, StopOnSuccess: stop})
		if err != nil || out == nil || out.Credential.ID != "good2" {
			t.Fatalf("StopOnSuccess=%v: out=%+v err=%v", stop, out, err)
		}
		_ = out.Close()
		if got := joinIDs(conn.callIDs()); got != "bad1,good2" {
			t.Fatalf("StopOnSuccess=%v attempted %s after success; want bad1,good2 only", stop, got)
		}
	}
}

func TestCredentialPolicyDelayBetweenAttempts(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		return ErrAuthFailed
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()

	const delayMs = 45
	creds := policyCreds("bad1", "bad2", "bad3", "bad4")
	start := time.Now()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), creds, CredentialPolicy{PerTargetDelayMs: delayMs}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("err=%v", err)
	}
	elapsed := time.Since(start)
	// Three gaps between four attempts, each at least PerTargetDelayMs.
	if min := time.Duration(3*delayMs-5) * time.Millisecond; elapsed < min {
		t.Fatalf("elapsed=%v, want >= %v for 3 inter-attempt delays of %dms", elapsed, min, delayMs)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("elapsed=%v, suspiciously slow for 3x%dms delays", elapsed, delayMs)
	}

	// No delay before the first attempt, and none after the last attempt.
	conn.reset()
	start = time.Now()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("only"), CredentialPolicy{PerTargetDelayMs: 300}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("single credential err=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("single credential should not wait: elapsed=%v", elapsed)
	}
	conn.reset()
	start = time.Now()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("bad1", "bad2"), CredentialPolicy{MaxAttemptsPerTarget: 1, PerTargetDelayMs: 300}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cap 1 err=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("attempt capped at 1 should not wait: elapsed=%v", elapsed)
	}
	if conn.attempts() != 1 {
		t.Fatalf("cap 1 attempts=%d", conn.attempts())
	}
}

func TestCredentialPolicyBackoffSteps(t *testing.T) {
	p := CredentialPolicy{BackoffBaseMs: 25, BackoffMaxMs: 60}
	want := []int{25, 50, 60, 60, 60, 60}
	for i, w := range want {
		if got := p.backoff(i + 1); got != time.Duration(w)*time.Millisecond {
			t.Fatalf("backoff(failures=%d)=%v, want %dms", i+1, got, w)
		}
	}
	if got := p.backoff(0); got != 0 {
		t.Fatalf("backoff(0)=%v, want 0", got)
	}
	// Max 0 means no growth beyond Base.
	noMax := CredentialPolicy{BackoffBaseMs: 30}
	for _, n := range []int{1, 2, 3, 10} {
		if got := noMax.backoff(n); got != 30*time.Millisecond {
			t.Fatalf("no-max backoff(%d)=%v, want 30ms", n, got)
		}
	}
	// Base 0 disables backoff even when Max is set.
	if got := (CredentialPolicy{BackoffMaxMs: 100}).backoff(3); got != 0 {
		t.Fatalf("base-0 backoff=%v, want 0", got)
	}
	// Max below Base clamps Base to Max.
	if got := (CredentialPolicy{BackoffBaseMs: 100, BackoffMaxMs: 50}).backoff(1); got != 50*time.Millisecond {
		t.Fatalf("clamped base backoff=%v, want 50ms", got)
	}
	// Huge values must not overflow into a negative or absurd duration.
	huge := CredentialPolicy{BackoffBaseMs: int(^uint(0) >> 1), BackoffMaxMs: 0}
	if got := huge.backoff(70); got <= 0 || got > maxCredentialDelayMs*time.Millisecond {
		t.Fatalf("huge backoff=%v, want bounded positive duration", got)
	}
	if got := (CredentialPolicy{BackoffBaseMs: -10}).backoff(2); got != 0 {
		t.Fatalf("negative base backoff=%v", got)
	}
	// Fixed delay is added on top of the exponential step.
	combo := CredentialPolicy{PerTargetDelayMs: 10, BackoffBaseMs: 20, BackoffMaxMs: 50}
	wantCombo := []int{30, 50, 60, 60}
	for i, w := range wantCombo {
		if got := combo.waitAfterFailures(i + 1); got != time.Duration(w)*time.Millisecond {
			t.Fatalf("waitAfterFailures(%d)=%v, want %dms", i+1, got, w)
		}
	}
	if got := combo.waitAfterFailures(0); got != 0 {
		t.Fatalf("waitAfterFailures(0)=%v", got)
	}
}

func TestCredentialPolicyExponentialBackoffTiming(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		return ErrAuthFailed
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()
	// 5 attempts -> waits 20, 40, 50, 50 = 160ms.
	start := time.Now()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("b1", "b2", "b3", "b4", "b5"), CredentialPolicy{BackoffBaseMs: 20, BackoffMaxMs: 50}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("err=%v", err)
	}
	elapsed := time.Since(start)
	if min := 155 * time.Millisecond; elapsed < min {
		t.Fatalf("backoff elapsed=%v, want >= %v (20+40+50+50ms)", elapsed, min)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("backoff elapsed=%v, suspiciously slow", elapsed)
	}
	if conn.attempts() != 5 {
		t.Fatalf("attempts=%d, want 5", conn.attempts())
	}
}

func TestCredentialPolicyMaxUnknownErrors(t *testing.T) {
	unknown := errors.New("ambiguous protocol reply")
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		switch cred.ID {
		case "good", "good2":
			return nil
		case "u1", "u2":
			return unknown
		case "unreachable":
			return fmt.Errorf("%w: no route to host", ErrUnreachable)
		default:
			return ErrAuthFailed
		}
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()

	// Zero policy (and MaxUnknownErrors=1) stop on the first unknown error.
	for _, limit := range []int{0, 1} {
		conn.reset()
		_, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("u1", "good"), CredentialPolicy{MaxUnknownErrors: limit})
		if !errors.Is(err, unknown) {
			t.Fatalf("MaxUnknownErrors=%d: err=%v, want unknown error", limit, err)
		}
		if got := joinIDs(conn.callIDs()); got != "u1" {
			t.Fatalf("MaxUnknownErrors=%d attempts=%s, want u1 only", limit, got)
		}
	}

	// Threshold 2: one unknown error is tolerated, a second skips the target.
	conn.reset()
	_, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("u1", "good"), CredentialPolicy{MaxUnknownErrors: 2})
	if err != nil {
		t.Fatalf("threshold 2 with one unknown: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "u1,good" {
		t.Fatalf("threshold 2 one-unknown attempts=%s", got)
	}

	conn.reset()
	_, err = e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("u1", "u2", "good"), CredentialPolicy{MaxUnknownErrors: 2})
	if !errors.Is(err, unknown) {
		t.Fatalf("threshold 2 with two unknowns: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "u1,u2" {
		t.Fatalf("threshold 2 two-unknown attempts=%s, want u1,u2 (skip before good)", got)
	}

	// Threshold 3 tolerates two unknown errors and then succeeds.
	conn.reset()
	out, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("u1", "u2", "good"), CredentialPolicy{MaxUnknownErrors: 3, MaxAttemptsPerTarget: 3})
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("threshold 3: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "u1,u2,good" {
		t.Fatalf("threshold 3 attempts=%s", got)
	}

	// Auth failures do not consume the unknown-error budget.
	conn.reset()
	out, err = e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("bad1", "bad2", "u1", "good"), CredentialPolicy{MaxUnknownErrors: 2})
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("auth failures before unknown: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "bad1,bad2,u1,good" {
		t.Fatalf("auth+unknown attempts=%s", got)
	}

	// MaxAttemptsPerTarget also bounds retries after unknown errors.
	conn.reset()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("u1", "u2", "good"), CredentialPolicy{MaxUnknownErrors: 5, MaxAttemptsPerTarget: 2}); !errors.Is(err, unknown) {
		t.Fatalf("unknown+cap: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "u1,u2" {
		t.Fatalf("unknown+cap attempts=%s", got)
	}

	// Definite transport errors remain terminal no matter the unknown budget.
	conn.reset()
	if _, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("unreachable", "good"), CredentialPolicy{MaxUnknownErrors: 5}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("unreachable with unknown budget: err=%v", err)
	}
	if got := joinIDs(conn.callIDs()); got != "unreachable" {
		t.Fatalf("unreachable with unknown budget attempts=%s, want only first", got)
	}
}

func TestCredentialPolicyLockoutCooldown(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		switch cred.ID {
		case "good":
			return nil
		case "locked":
			return fmt.Errorf("%w: account locked after too many failed logins", ErrAuthFailed)
		default:
			return ErrAuthFailed
		}
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx := context.Background()
	targetA := policyTarget(2222)
	targetB := policyTarget(2223)
	policy := CredentialPolicy{MaxAttemptsPerTarget: 5, LockoutCooldownSec: 1}

	_, err := e.TryCredentialsWithPolicy(ctx, targetA, policyCreds("locked", "good"), policy)
	if !errors.Is(err, ErrTargetLocked) || !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("lockout err=%v, want ErrTargetLocked and ErrAuthFailed", err)
	}
	if got := joinIDs(conn.callIDs()); got != "locked" {
		t.Fatalf("lockout attempts=%s, want only locked (must not continue to good)", got)
	}
	if st := statusForError(err); st != "locked_out" {
		t.Fatalf("statusForError(lockout)=%q, want locked_out", st)
	}
	if cd := e.cooldownRemaining(targetA, time.Now()); cd <= 0 || cd > time.Second {
		t.Fatalf("cooldown remaining=%v, want (0,1s]", cd)
	}

	// While cooling down the target is skipped without dialing, even with a
	// correct credential.
	if _, err := e.TryCredentialsWithPolicy(ctx, targetA, policyCreds("good"), policy); !errors.Is(err, ErrTargetLocked) {
		t.Fatalf("cooldown skip err=%v, want ErrTargetLocked", err)
	}
	if conn.attempts() != 1 {
		t.Fatalf("cooldown skip dialed the target: attempts=%d", conn.attempts())
	}
	if st := statusForError(err); st != "locked_out" {
		t.Fatalf("statusForError(skip)=%q", st)
	}

	// Cooldown is per target: another endpoint is still attempted.
	out, err := e.TryCredentialsWithPolicy(ctx, targetB, policyCreds("good"), policy)
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("other target during cooldown: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "locked,good" {
		t.Fatalf("per-target cooldown attempts=%s", got)
	}

	// After the cooldown expires the target is attempted again and a success
	// clears any state for it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		remaining := e.cooldownRemaining(targetA, time.Now())
		if remaining <= 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cooldown did not expire (remaining=%v)", remaining)
		}
		time.Sleep(remaining + 10*time.Millisecond)
	}
	out, err = e.TryCredentialsWithPolicy(ctx, targetA, policyCreds("good"), policy)
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("after cooldown: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	if got := joinIDs(conn.callIDs()); got != "locked,good,good" {
		t.Fatalf("post-cooldown attempts=%s", got)
	}
	if cd := e.cooldownRemaining(targetA, time.Now()); cd != 0 {
		t.Fatalf("cooldown not cleared after success: %v", cd)
	}
}

func TestCredentialPolicySleepHonoursContext(t *testing.T) {
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		return ErrAuthFailed
	}}
	e := newPolicyTestEngine(t, nil, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.TryCredentialsWithPolicy(ctx, policyTarget(2222), policyCreds("bad1", "bad2", "bad3"), CredentialPolicy{PerTargetDelayMs: 1000})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want context.DeadlineExceeded", err)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("sleep did not honour context: elapsed=%v", elapsed)
	}
	if conn.attempts() != 1 {
		t.Fatalf("attempts=%d, want 1 before context expired during pacing wait", conn.attempts())
	}
}

func TestCredentialPolicyLogsNeverContainPasswords(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		if cred.ID == "good" {
			return nil
		}
		return ErrAuthFailed
	}}
	e := newPolicyTestEngine(t, logger, conn)
	creds := []Credential{
		{ID: "bad", Username: "admin", Password: "S3cret-Bad-Pw-123"},
		{ID: "good", Username: "root", Password: "S3cret-Good-Pw-456"},
	}
	out, err := e.TryCredentialsWithPolicy(context.Background(), policyTarget(2222), creds, CredentialPolicy{MaxAttemptsPerTarget: 5, PerTargetDelayMs: 2, BackoffBaseMs: 2, BackoffMaxMs: 4})
	if err != nil || out == nil || out.Credential.ID != "good" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	_ = out.Close()
	logs := buf.String()
	if logs == "" {
		t.Fatal("expected debug logs from the credential loop")
	}
	for _, secret := range []string{"S3cret-Bad-Pw-123", "S3cret-Good-Pw-456"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("credential logs leaked a password: %s", logs)
		}
	}
	if !strings.Contains(logs, "credential") {
		t.Fatalf("logs do not show credential attempts: %s", logs)
	}
	if strings.Contains(out.Redacted(), "S3cret") || strings.Contains(out.Credential.String(), "S3cret") {
		t.Fatal("outcome/credential formatting leaked a password")
	}
}

func TestPropagatorRunJobAppliesCredentialPolicy(t *testing.T) {
	unknown := errors.New("unexpected reply during login")
	conn := &fakeConnector{proto: "ssh", handler: func(ctx context.Context, t Target, cred Credential) error {
		switch cred.ID {
		case "good":
			return nil
		case "locked":
			return fmt.Errorf("%w: too many failed login attempts", ErrAuthFailed)
		case "unknown":
			return unknown
		default:
			return ErrAuthFailed
		}
	}}
	scope, err := NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(scope, quietLogger())
	if err := engine.Register(conn); err != nil {
		t.Fatal(err)
	}
	prop := NewPropagator(scope, engine, quietLogger())
	targets := []Target{
		{Address: "127.0.0.1", Port: 2222, Protocol: "ssh"},
		{Address: "127.0.0.2", Port: 2222, Protocol: "ssh"},
	}

	// MaxAttemptsPerTarget from the JobSpec applies to every target.
	rep := prop.RunJob(context.Background(), JobSpec{
		JobID: "policy-job-1", Targets: targets, Credentials: policyCreds("bad1", "bad2", "good"),
		CredentialPolicy: CredentialPolicy{MaxAttemptsPerTarget: 2},
	})
	if rep.Total != 2 || rep.Counts["auth_failed"] != 2 {
		t.Fatalf("job report counts=%v results=%+v", rep.Counts, rep.Results)
	}
	if conn.attempts() != 4 {
		t.Fatalf("job attempts=%d, want 4 (2 per target)", conn.attempts())
	}
	for _, r := range rep.Results {
		if r.Status != "auth_failed" || r.CredentialID != "" || r.Error == "" {
			t.Fatalf("unexpected target result: %+v", r)
		}
	}

	// A zero JobSpec policy falls back to the Propagator default policy.
	conn.reset()
	prop.CredentialPolicy = CredentialPolicy{MaxAttemptsPerTarget: 1}
	rep = prop.RunJob(context.Background(), JobSpec{
		JobID: "policy-job-2", Targets: targets, Credentials: policyCreds("bad1", "bad2", "good"),
	})
	if rep.Counts["auth_failed"] != 2 || conn.attempts() != 2 {
		t.Fatalf("propagator default policy not applied: counts=%v attempts=%d", rep.Counts, conn.attempts())
	}

	// A lockout error is reported as locked_out, and pacing stops at the
	// per-target timeout instead of outliving the job.
	conn.reset()
	rep = prop.RunJob(context.Background(), JobSpec{
		JobID: "policy-job-3", Targets: targets[:1], Credentials: policyCreds("locked", "good"),
		CredentialPolicy: CredentialPolicy{MaxAttemptsPerTarget: 3, LockoutCooldownSec: 30},
	})
	if rep.Counts["locked_out"] != 1 || len(rep.Results) != 1 || rep.Results[0].Status != "locked_out" {
		t.Fatalf("lockout report counts=%v results=%+v", rep.Counts, rep.Results)
	}
	if conn.attempts() != 1 {
		t.Fatalf("lockout attempts=%d, want 1", conn.attempts())
	}

	conn.reset()
	start := time.Now()
	rep = prop.RunJob(context.Background(), JobSpec{
		JobID: "policy-job-4", Targets: targets[:1], Credentials: policyCreds("bad1", "bad2", "bad3"),
		CredentialPolicy: CredentialPolicy{PerTargetDelayMs: 1000}, PerTargetTimeout: 70 * time.Millisecond,
	})
	if rep.Counts["timeout"] != 1 || rep.Results[0].Status != "timeout" {
		t.Fatalf("timeout report counts=%v results=%+v", rep.Counts, rep.Results)
	}
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("pacing wait ignored per-target timeout: elapsed=%v", elapsed)
	}
	if conn.attempts() != 1 {
		t.Fatalf("timeout during pacing wait attempts=%d, want 1", conn.attempts())
	}

	// MaxUnknownErrors via JobSpec lets the loop continue past an unknown
	// error to a later credential.
	conn.reset()
	rep = prop.RunJob(context.Background(), JobSpec{
		JobID: "policy-job-5", Targets: targets[:1], Credentials: policyCreds("unknown", "good"),
		CredentialPolicy: CredentialPolicy{MaxUnknownErrors: 2},
	})
	if rep.Counts["login_ok"] != 1 || rep.Results[0].CredentialID != "good" {
		t.Fatalf("unknown-error tolerance report counts=%v results=%+v", rep.Counts, rep.Results)
	}
	if got := joinIDs(conn.callIDs()); got != "unknown,good" {
		t.Fatalf("unknown-error tolerance attempts=%s", got)
	}
}

// TestTryCredentialsWithPolicyLoopbackSSH exercises the policy through the
// real SSH connector against the existing loopback mock server.
func TestTryCredentialsWithPolicyLoopbackSSH(t *testing.T) {
	srv := startMockSSH(t, "labuser", "labpass")
	scope, err := NewScope([]string{"127.0.0.0/8"}, []string{"127.0.0.99"})
	if err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(scope, quietLogger())
	port := srv.ln.Addr().(*net.TCPAddr).Port
	creds := []Credential{
		{ID: "bad1", Username: "labuser", Password: "wrong-one"},
		{ID: "bad2", Username: "labuser", Password: "wrong-two"},
		{ID: "good", Username: "labuser", Password: "labpass"},
		{ID: "after", Username: "labuser", Password: "labpass"},
	}
	policy := CredentialPolicy{MaxAttemptsPerTarget: 3, PerTargetDelayMs: 10, BackoffBaseMs: 10, BackoffMaxMs: 25, StopOnSuccess: true}
	start := time.Now()
	out, err := engine.TryCredentialsWithPolicy(context.Background(), Target{Address: "127.0.0.1", Port: port, Protocol: "ssh"}, creds, policy)
	elapsed := time.Since(start)
	if err != nil || out == nil || out.Credential.ID != "good" || out.Protocol != "ssh" {
		t.Fatalf("loopback SSH policy: out=%+v err=%v", out, err)
	}
	_ = out.Close()
	// Waits: after failure 1 = 10+10 = 20ms; after failure 2 = 10+20 = 30ms.
	if elapsed < 48*time.Millisecond {
		t.Fatalf("loopback SSH attempts were not paced: elapsed=%v, want >= ~50ms", elapsed)
	}
}
