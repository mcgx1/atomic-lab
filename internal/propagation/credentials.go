package propagation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"atomic-lab/internal/vault"
)

// credentialProfileFile is the on-disk format for an encrypted lab credential
// profile. Username and password are encrypted with AES-256-GCM; only
// ciphertext is written.
type credentialProfileFile struct {
	Version int                      `json:"version"`
	Profile string                   `json:"profile"`
	Entries []credentialProfileEntry `json:"entries"`
}

type credentialProfileEntry struct {
	ID          string   `json:"id"`
	Service     string   `json:"service,omitempty"`
	Vendor      string   `json:"vendor,omitempty"`
	Weight      int      `json:"weight,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	UsernameEnc []byte   `json:"username_enc"`
	PasswordEnc []byte   `json:"password_enc"`
}

// SaveCredentialProfile encrypts credentials and writes them to path (0600).
func SaveCredentialProfile(v *vault.Vault, path, profile string, creds []Credential) error {
	if v == nil {
		return errors.New("propagation: nil vault")
	}
	if strings.TrimSpace(profile) == "" {
		return errors.New("propagation: profile name required")
	}
	if len(creds) == 0 {
		return errors.New("propagation: no credentials to save")
	}
	doc := credentialProfileFile{Version: 1, Profile: profile}
	for i, c := range creds {
		if c.Username == "" || c.Password == "" {
			return fmt.Errorf("propagation: credential %d has empty username/password", i)
		}
		ue, err := v.EncryptString(c.Username)
		if err != nil {
			return err
		}
		pe, err := v.EncryptString(c.Password)
		if err != nil {
			return err
		}
		id := c.ID
		if id == "" {
			id = fmt.Sprintf("cred-%d", i+1)
		}
		var tags []string
		if len(c.Tags) > 0 {
			tags = append([]string(nil), c.Tags...)
		}
		doc.Entries = append(doc.Entries, credentialProfileEntry{
			ID: id, Service: c.Service, Vendor: c.Vendor, Weight: c.Weight, Tags: tags,
			UsernameEnc: ue, PasswordEnc: pe,
		})
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("propagation: mkdir profile dir: %w", err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("propagation: write profile: %w", err)
	}
	return nil
}

// LoadCredentialProfile reads and decrypts an encrypted profile file.
func LoadCredentialProfile(v *vault.Vault, path string) ([]Credential, error) {
	if v == nil {
		return nil, errors.New("propagation: nil vault")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("propagation: read profile: %w", err)
	}
	var doc credentialProfileFile
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("propagation: parse profile: %w", err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("propagation: unsupported profile version %d", doc.Version)
	}
	if doc.Profile == "" || len(doc.Entries) == 0 {
		return nil, errors.New("propagation: empty profile")
	}
	out := make([]Credential, 0, len(doc.Entries))
	for i, e := range doc.Entries {
		user, err := v.DecryptString(e.UsernameEnc)
		if err != nil {
			return nil, fmt.Errorf("propagation: decrypt credential %d username: %w", i, err)
		}
		pass, err := v.DecryptString(e.PasswordEnc)
		if err != nil {
			return nil, fmt.Errorf("propagation: decrypt credential %d password: %w", i, err)
		}
		id := e.ID
		if id == "" {
			id = fmt.Sprintf("cred-%d", i+1)
		}
		var tags []string
		if len(e.Tags) > 0 {
			tags = append([]string(nil), e.Tags...)
		}
		out = append(out, Credential{
			ID: id, Profile: doc.Profile, Service: e.Service, Vendor: e.Vendor, Weight: e.Weight, Tags: tags,
			Username: user, Password: pass,
		})
	}
	return out, nil
}

// CredentialPolicy bounds and paces credential attempts against one target.
// The zero value preserves the engine's historical behaviour: try every
// credential in order, stop on the first success, stop on the first non-auth
// error, and never sleep.
type CredentialPolicy struct {
	// MaxAttemptsPerTarget caps credential attempts per target. 0 = unlimited.
	MaxAttemptsPerTarget int `json:"max_attempts_per_target,omitempty"`
	// PerTargetDelayMs is a fixed pause between two attempts for the same target.
	PerTargetDelayMs int `json:"per_target_delay_ms,omitempty"`
	// BackoffBaseMs is the first exponential backoff step after a failed
	// attempt. Each consecutive failure doubles the step up to BackoffMaxMs.
	// The backoff is added to PerTargetDelayMs. 0 = no exponential backoff.
	BackoffBaseMs int `json:"backoff_base_ms,omitempty"`
	// BackoffMaxMs caps the exponential backoff step. 0 = same as Base (no growth).
	BackoffMaxMs int `json:"backoff_max_ms,omitempty"`
	// StopOnSuccess ends the credential loop on the first successful login.
	// The engine always stops on success because it returns the live executor,
	// and the zero value must keep that historical behaviour; false therefore
	// does not mean "keep guessing after a successful login".
	StopOnSuccess bool `json:"stop_on_success,omitempty"`
	// LockoutCooldownSec enables lockout handling: an attempt error that looks
	// like a lockout or rate limit stops the target and records a cooldown on
	// the Engine, and attempts for that target are skipped until it expires.
	// 0 = disabled (historical behaviour).
	LockoutCooldownSec int `json:"lockout_cooldown_sec,omitempty"`
	// MaxUnknownErrors skips the target after this many "unknown" errors
	// (errors that are neither authentication failures nor definite
	// transport/scope/timeout/protocol failures). 0 = stop on the first
	// non-auth error, which is the historical behaviour.
	MaxUnknownErrors int `json:"max_unknown_errors,omitempty"`
	// JitterPercent randomises each pacing wait by +/- this percentage so
	// repeated attempts do not share an exact fixed cadence. 0 = no jitter
	// (historical behaviour). Clamped to 0..100.
	JitterPercent int `json:"jitter_percent,omitempty"`
	// GlobalAttemptsPerSecond caps credential attempts per Engine across all
	// targets and jobs sharing that Engine (a token-bucket style pacer).
	// 0 = disabled (historical behaviour).
	GlobalAttemptsPerSecond int `json:"global_attempts_per_second,omitempty"`
}

// Hard ceilings so a bad job spec cannot produce absurd sleeps or cooldowns.
const (
	maxCredentialDelayMs        = 5 * 60 * 1000 // 5 minutes per delay/backoff step
	maxCredentialCooldownSec    = 24 * 60 * 60  // 24 hours
	maxCredentialJitterPercent  = 100
	maxCredentialGlobalRate     = 1000 // attempts per second, hard ceiling
	maxCredentialJitteredWaitMs = 2 * maxCredentialDelayMs
)

// IsZero reports whether p is the zero policy (historical behaviour).
func (p CredentialPolicy) IsZero() bool { return p == CredentialPolicy{} }

// sanitized clamps negative values to zero and oversized delays/cooldowns to
// safe ceilings.
func (p CredentialPolicy) sanitized() CredentialPolicy {
	clamp := func(v, max int) int {
		if v < 0 {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}
	p.PerTargetDelayMs = clamp(p.PerTargetDelayMs, maxCredentialDelayMs)
	p.BackoffBaseMs = clamp(p.BackoffBaseMs, maxCredentialDelayMs)
	p.BackoffMaxMs = clamp(p.BackoffMaxMs, maxCredentialDelayMs)
	p.LockoutCooldownSec = clamp(p.LockoutCooldownSec, maxCredentialCooldownSec)
	p.JitterPercent = clamp(p.JitterPercent, maxCredentialJitterPercent)
	p.GlobalAttemptsPerSecond = clamp(p.GlobalAttemptsPerSecond, maxCredentialGlobalRate)
	if p.MaxAttemptsPerTarget < 0 {
		p.MaxAttemptsPerTarget = 0
	}
	if p.MaxUnknownErrors < 0 {
		p.MaxUnknownErrors = 0
	}
	return p
}

// backoff returns the exponential backoff step after failures consecutive
// failed attempts (1-based): Base, 2*Base, 4*Base, ... capped at Max.
// BackoffMaxMs == 0 means no growth (the step stays at Base).
func (p CredentialPolicy) backoff(failures int) time.Duration {
	if failures <= 0 || p.BackoffBaseMs <= 0 {
		return 0
	}
	base := p.BackoffBaseMs
	limit := p.BackoffMaxMs
	if limit <= 0 {
		limit = base
	}
	if limit > maxCredentialDelayMs {
		limit = maxCredentialDelayMs
	}
	if base > limit {
		base = limit
	}
	step := base
	for i := 1; i < failures && step < limit; i++ {
		if step > limit/2 {
			step = limit
			break
		}
		step *= 2
	}
	return time.Duration(step) * time.Millisecond
}

// waitAfterFailures returns how long to wait before the next attempt after
// failures consecutive failed attempts: PerTargetDelayMs plus exponential backoff.
func (p CredentialPolicy) waitAfterFailures(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	s := p.sanitized()
	return time.Duration(s.PerTargetDelayMs)*time.Millisecond + s.backoff(failures)
}

// waitAfterFailuresWithJitter applies the policy's +/- JitterPercent to the
// deterministic wait, using sample in [0,1] (normally a uniform random value).
// With JitterPercent=0 it is identical to waitAfterFailures, preserving the
// historical deterministic behaviour and existing tests.
func (p CredentialPolicy) waitAfterFailuresWithJitter(failures int, sample float64) time.Duration {
	base := p.waitAfterFailures(failures)
	if base <= 0 {
		return base
	}
	pct := p.sanitized().JitterPercent
	if pct == 0 {
		return base
	}
	if sample < 0 {
		sample = 0
	} else if sample > 1 {
		sample = 1
	}
	spread := base * time.Duration(pct) / 100
	if spread <= 0 {
		return base
	}
	offset := time.Duration((2*sample - 1) * float64(spread))
	wait := base + offset
	if wait < 0 {
		return 0
	}
	limit := time.Duration(maxCredentialJitteredWaitMs) * time.Millisecond
	if wait > limit {
		return limit
	}
	return wait
}
