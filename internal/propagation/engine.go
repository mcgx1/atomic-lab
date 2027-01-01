package propagation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"strings"
	"sync"
	"time"
)

// Engine coordinates protocol connectors with scope enforcement.
type Engine struct {
	Scope      *Scope
	Logger     *slog.Logger
	mu         sync.RWMutex
	connectors map[string]Connector
	limiter    *attemptRateLimiter

	// Test hooks. Nil means production behaviour (time.Now based pacing and
	// math/rand jitter).
	jitterSample func() float64
	sleepFn      func(context.Context, time.Duration) error

	// cooldown remembers per-target lockout windows (until time) recorded by
	// TryCredentialsWithPolicy when LockoutCooldownSec > 0. It is shared
	// across jobs/goroutines using the same Engine.
	cooldownMu sync.Mutex
	cooldown   map[string]time.Time
}

// NewEngine creates an engine and registers the built-in SSH connector.
func NewEngine(scope *Scope, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	e := &Engine{Scope: scope, Logger: logger, connectors: make(map[string]Connector), limiter: &attemptRateLimiter{}}
	_ = e.Register(NewSSHConnector(logger))
	_ = e.Register(NewTelnetConnector(logger))
	return e
}

// Register adds a connector.
func (e *Engine) Register(c Connector) error {
	if c == nil {
		return errors.New("propagation: nil connector")
	}
	p := strings.ToLower(strings.TrimSpace(c.Protocol()))
	if p == "" {
		return errors.New("propagation: connector has empty protocol")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.connectors[p] = c
	return nil
}

// Connector returns the connector for protocol, if registered.
func (e *Engine) Connector(protocol string) (Connector, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	c, ok := e.connectors[strings.ToLower(protocol)]
	return c, ok
}

// Attempt validates target scope and tries exactly one credential.
func (e *Engine) Attempt(ctx context.Context, t Target, cred Credential) (*Outcome, error) {
	if e.Scope == nil {
		return nil, fmt.Errorf("%w: no scope configured", ErrOutOfScope)
	}
	if err := e.Scope.Check(t); err != nil {
		return nil, err
	}
	protocol := InferProtocol(t)
	if protocol == "" {
		return nil, fmt.Errorf("%w: cannot infer protocol for port %d", ErrUnsupportedProtocol, t.Port)
	}
	if !CredentialMatchesProtocol(cred, protocol) {
		return nil, fmt.Errorf("%w: credential service %q does not match target protocol %q", ErrUnsupportedProtocol, cred.Service, protocol)
	}
	connector, ok := e.Connector(protocol)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedProtocol, protocol)
	}
	start := time.Now()
	exec, err := connector.Dial(ctx, t, cred)
	if err != nil {
		// Never log the password: only protocol, target, public username and
		// the connector error (connectors never embed the password).
		e.logger().Debug("propagation attempt failed", "protocol", protocol, "target", t.Address, "port", t.Port, "user", cred.Username, "credential_id", cred.ID, "err", err)
		return nil, err
	}
	out := &Outcome{Target: t, Protocol: protocol, Credential: cred, Executor: exec, Elapsed: time.Since(start)}
	e.logger().Info("propagation login succeeded", "summary", out.Redacted())
	return out, nil
}

func (e *Engine) logger() *slog.Logger {
	if e != nil && e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

// targetCooldownKey identifies a target endpoint for lockout cooldown state.
// It never contains credential material.
func targetCooldownKey(t Target) string {
	addr := strings.TrimSpace(t.Address)
	proto := InferProtocol(t)
	if proto == "" {
		return fmt.Sprintf("%s:%d", addr, t.Port)
	}
	port := t.Port
	if port == 0 {
		port = DefaultPort(proto)
	}
	return fmt.Sprintf("%s:%d/%s", addr, port, proto)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// sleep uses the test hook when present and otherwise waits on the context.
func (e *Engine) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if e.sleepFn != nil {
		return e.sleepFn(ctx, d)
	}
	return sleepContext(ctx, d)
}

func (e *Engine) jitterValue() float64 {
	if e.jitterSample != nil {
		return e.jitterSample()
	}
	return rand.Float64()
}

// attemptRateLimiter is a tiny token-bucket style pacer shared by every
// target/job using one Engine. Each caller reserves the next attempt slot and
// sleeps for its reservation, so concurrent workers cannot burst past the
// configured global rate. A rate change simply applies the new interval to
// subsequent reservations.
type attemptRateLimiter struct {
	mu   sync.Mutex
	next time.Time
}

func (l *attemptRateLimiter) reserve(now time.Time, interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.next.IsZero() || l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(interval)
	return wait
}

func (e *Engine) globalLimiter() *attemptRateLimiter {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.limiter == nil {
		e.limiter = &attemptRateLimiter{}
	}
	return e.limiter
}

func (e *Engine) waitGlobalAttempt(ctx context.Context, perSecond int) error {
	if perSecond <= 0 {
		return nil
	}
	interval := time.Second / time.Duration(perSecond)
	if interval <= 0 {
		return nil
	}
	wait := e.globalLimiter().reserve(time.Now(), interval)
	return e.sleep(ctx, wait)
}

// lockoutIndicators are lower-case substrings that identify a lockout or
// rate-limit response. Detection is best-effort: SSH libraries often collapse
// server-side lockout banners into a generic authentication failure, so a
// missed indicator just falls back to the normal auth-failure path.
var lockoutIndicators = []string{
	"locked out", "account locked", "user locked", "login locked", "account disabled",
	"too many failed", "too many login", "too many attempts", "too many authentication",
	"rate limit", "rate-limit", "try again later", "temporarily blocked", "temporarily locked",
}

func isLockoutError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, ind := range lockoutIndicators {
		if strings.Contains(msg, ind) {
			return true
		}
	}
	return false
}

// isTerminalCredentialError reports errors that trying another credential
// cannot fix: definite transport, timeout, scope, protocol or session errors.
// These keep their existing classification and end the credential loop.
func isTerminalCredentialError(err error) bool {
	switch {
	case err == nil, errors.Is(err, ErrAuthFailed), errors.Is(err, ErrTargetLocked):
		return false
	case errors.Is(err, ErrUnreachable), errors.Is(err, ErrTimeout), errors.Is(err, ErrOutOfScope),
		errors.Is(err, ErrUnsupportedProtocol), errors.Is(err, ErrHostKeyMismatch), errors.Is(err, ErrClosed),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return true
	default:
		return false
	}
}

func lockedOutError(t Target, remaining time.Duration) error {
	if remaining < 0 {
		remaining = 0
	}
	return fmt.Errorf("%w: target %s is cooling down for %s", ErrTargetLocked, targetCooldownKey(t), remaining.Round(time.Millisecond))
}

// cooldownRemaining returns how much cooldown is left for t (0 when none or
// expired). Expired entries are dropped lazily.
func (e *Engine) cooldownRemaining(t Target, now time.Time) time.Duration {
	e.cooldownMu.Lock()
	defer e.cooldownMu.Unlock()
	if len(e.cooldown) == 0 {
		return 0
	}
	key := targetCooldownKey(t)
	until, ok := e.cooldown[key]
	if !ok {
		return 0
	}
	if !now.Before(until) {
		delete(e.cooldown, key)
		return 0
	}
	return until.Sub(now)
}

func (e *Engine) recordCooldown(t Target, d time.Duration, now time.Time) {
	if d <= 0 {
		return
	}
	e.cooldownMu.Lock()
	defer e.cooldownMu.Unlock()
	if e.cooldown == nil {
		e.cooldown = make(map[string]time.Time)
	}
	e.cooldown[targetCooldownKey(t)] = now.Add(d)
}

func (e *Engine) clearCooldown(t Target) {
	e.cooldownMu.Lock()
	defer e.cooldownMu.Unlock()
	delete(e.cooldown, targetCooldownKey(t))
}

// TryCredentials tries credentials in order until one succeeds or all fail.
// It returns the successful Outcome and the last error otherwise. It uses the
// zero CredentialPolicy and therefore preserves the historical behaviour.
func (e *Engine) TryCredentials(ctx context.Context, t Target, creds []Credential) (*Outcome, error) {
	return e.TryCredentialsWithPolicy(ctx, t, creds, CredentialPolicy{})
}

// TryCredentialsWithPolicy tries credentials in order under policy until one
// succeeds, the policy stops the target, or all credentials have been tried.
// It returns the successful Outcome, otherwise the last error (wrapped with
// ErrTargetLocked when the target is locked out or cooling down).
//
// Per-attempt behaviour:
//   - MaxAttemptsPerTarget caps attempts (0 = unlimited).
//   - Between attempts the engine waits PerTargetDelayMs plus an exponential
//     backoff (BackoffBaseMs doubling up to BackoffMaxMs) driven by the number
//     of consecutive failed attempts.
//   - A successful login always ends the loop and returns the live executor
//     (the historical stop-on-success behaviour, made explicit by
//     StopOnSuccess in serialisable policies).
//   - Authentication failures continue to the next credential.
//   - Definite transport/scope/timeout/protocol errors return immediately,
//     preserving the existing auth_failed/unreachable classification.
//   - Other ("unknown") errors return immediately unless MaxUnknownErrors > 0;
//     then the target is skipped once that many unknown errors accumulate.
//   - With LockoutCooldownSec > 0, lockout-looking errors skip the target,
//     record a cooldown on the Engine, and later calls for the same target are
//     skipped without dialing until the cooldown expires.
//
// Passwords are never logged.
func (e *Engine) TryCredentialsWithPolicy(ctx context.Context, t Target, creds []Credential, policy CredentialPolicy) (*Outcome, error) {
	policy = policy.sanitized()
	logger := e.logger()
	// Service-tagged credentials only reach their matching connector. Generic
	// credentials (empty Service) remain valid for every supported protocol.
	creds = FilterCredentialsForProtocol(creds, InferProtocol(t))
	cooldown := time.Duration(policy.LockoutCooldownSec) * time.Second
	if cooldown > 0 {
		if remaining := e.cooldownRemaining(t, time.Now()); remaining > 0 {
			logger.Debug("credential target skipped during lockout cooldown", "target", targetCooldownKey(t), "remaining_ms", remaining.Milliseconds())
			return nil, lockedOutError(t, remaining)
		}
	}
	var lastErr error = ErrAuthFailed
	attempts := 0
	consecutiveFailures := 0
	unknownErrors := 0
	for _, cred := range creds {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if policy.MaxAttemptsPerTarget > 0 && attempts >= policy.MaxAttemptsPerTarget {
			break
		}
		if attempts > 0 {
			if wait := policy.waitAfterFailuresWithJitter(consecutiveFailures, e.jitterValue()); wait > 0 {
				logger.Debug("credential attempt pacing wait", "target", targetCooldownKey(t), "wait_ms", wait.Milliseconds(), "consecutive_failures", consecutiveFailures)
				if err := e.sleep(ctx, wait); err != nil {
					return nil, err
				}
			}
			// Another goroutine may have recorded a lockout while we waited.
			if cooldown > 0 {
				if remaining := e.cooldownRemaining(t, time.Now()); remaining > 0 {
					return nil, lockedOutError(t, remaining)
				}
			}
		}
		if err := e.waitGlobalAttempt(ctx, policy.GlobalAttemptsPerSecond); err != nil {
			return nil, err
		}
		attempts++
		out, err := e.Attempt(ctx, t, cred)
		if err == nil {
			if cooldown > 0 {
				e.clearCooldown(t)
			}
			return out, nil
		}
		lastErr = err
		consecutiveFailures++
		credID := cred.ID
		// Lockout handling is opt-in through LockoutCooldownSec so that the
		// zero policy keeps the historical error classification unchanged.
		if cooldown > 0 && isLockoutError(err) {
			e.recordCooldown(t, cooldown, time.Now())
			logger.Warn("credential target locked out; skipping target", "target", targetCooldownKey(t), "credential_id", credID, "attempt", attempts, "cooldown_sec", policy.LockoutCooldownSec, "err", err)
			return nil, fmt.Errorf("%w: %w", ErrTargetLocked, err)
		}
		if errors.Is(err, ErrAuthFailed) {
			logger.Debug("credential rejected", "target", targetCooldownKey(t), "credential_id", credID, "attempt", attempts, "consecutive_failures", consecutiveFailures)
			continue
		}
		if isTerminalCredentialError(err) {
			return nil, err
		}
		// Unknown/ambiguous error: only continue when the policy allows a
		// bounded number of them before skipping the target.
		unknownErrors++
		if policy.MaxUnknownErrors <= 0 || unknownErrors >= policy.MaxUnknownErrors {
			logger.Debug("credential target skipped after unknown error", "target", targetCooldownKey(t), "credential_id", credID, "attempt", attempts, "unknown_errors", unknownErrors, "err", err)
			return nil, err
		}
		logger.Debug("credential attempt returned unknown error; continuing per policy", "target", targetCooldownKey(t), "credential_id", credID, "attempt", attempts, "unknown_errors", unknownErrors, "err", err)
	}
	return nil, lastErr
}
