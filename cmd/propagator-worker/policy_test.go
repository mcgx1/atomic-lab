package main

import (
	"encoding/json"
	"testing"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagatorrpc"
)

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }

func workerFlagPolicy() propagation.CredentialPolicy {
	return propagation.CredentialPolicy{
		MaxAttemptsPerTarget: 3,
		PerTargetDelayMs:     25,
		BackoffBaseMs:        50,
		BackoffMaxMs:         400,
		StopOnSuccess:        true,
		LockoutCooldownSec:   30,
		MaxUnknownErrors:     2,
	}
}

func TestResolveCredentialPolicyInheritsFlagsWithoutJobOverride(t *testing.T) {
	defaults := workerFlagPolicy()
	cases := []struct {
		name string
		job  *propagatorrpc.Job
	}{
		{"nil job", nil},
		{"empty job", &propagatorrpc.Job{ID: "j-empty"}},
		{"spec without policy", &propagatorrpc.Job{ID: "j-spec", Spec: json.RawMessage(`{"protocol":"ssh","per_target_timeout_sec":10}`)}},
		{"spec without policy field", &propagatorrpc.Job{ID: "j-raw", Spec: json.RawMessage(`{"credential_policy":{}}`)}},
		{"malformed spec", &propagatorrpc.Job{ID: "j-bad", Spec: json.RawMessage(`{"credential_policy":`)}},
		{"spec not an object", &propagatorrpc.Job{ID: "j-array", Spec: json.RawMessage(`[1,2,3]`)}},
	}
	for _, tc := range cases {
		if got := resolveCredentialPolicy(tc.job, defaults); got != defaults {
			t.Fatalf("%s: got %+v, want worker defaults %+v", tc.name, got, defaults)
		}
	}
	// Zero worker flags + no job policy = historical zero-value policy.
	if got := resolveCredentialPolicy(&propagatorrpc.Job{ID: "j-zero"}, propagation.CredentialPolicy{}); !got.IsZero() {
		t.Fatalf("zero defaults should resolve to zero policy, got %+v", got)
	}
}

func TestResolveCredentialPolicyNestedSpecOverridesAndInherits(t *testing.T) {
	defaults := workerFlagPolicy()
	job := &propagatorrpc.Job{
		ID:   "j-nested",
		Spec: json.RawMessage(`{"protocol":"ssh","credential_policy":{"max_attempts_per_target":1,"per_target_delay_ms":0,"backoff_base_ms":100,"backoff_max_ms":800,"stop_on_success":false,"lockout_cooldown_sec":120,"max_unknown_errors":5}}`),
	}
	want := propagation.CredentialPolicy{
		MaxAttemptsPerTarget: 1,
		PerTargetDelayMs:     0, // explicit zero overrides the 25ms flag default
		BackoffBaseMs:        100,
		BackoffMaxMs:         800,
		StopOnSuccess:        false, // explicit false overrides the true flag default
		LockoutCooldownSec:   120,
		MaxUnknownErrors:     5,
	}
	if got := resolveCredentialPolicy(job, defaults); got != want {
		t.Fatalf("nested override: got %+v, want %+v", got, want)
	}

	// Partial override: only named fields change, the rest inherit the flags.
	partial := &propagatorrpc.Job{ID: "j-partial", Spec: json.RawMessage(`{"credential_policy":{"max_attempts_per_target":7}}`)}
	wantPartial := defaults
	wantPartial.MaxAttemptsPerTarget = 7
	if got := resolveCredentialPolicy(partial, defaults); got != wantPartial {
		t.Fatalf("partial override: got %+v, want %+v", got, wantPartial)
	}

	// Negative/invalid values pass through to propagation, which sanitises
	// them (0 = unlimited/disabled); merging itself must not crash.
	neg := &propagatorrpc.Job{ID: "j-neg", Spec: json.RawMessage(`{"credential_policy":{"max_attempts_per_target":-1,"per_target_delay_ms":-5,"backoff_base_ms":-7}}`)}
	got := resolveCredentialPolicy(neg, defaults)
	if got.MaxAttemptsPerTarget != -1 || got.PerTargetDelayMs != -5 || got.BackoffBaseMs != -7 || got.BackoffMaxMs != defaults.BackoffMaxMs {
		t.Fatalf("negative override merge unexpected: %+v", got)
	}
}

func TestResolveCredentialPolicyFlatAliasesAndPrecedence(t *testing.T) {
	defaults := workerFlagPolicy()
	job := &propagatorrpc.Job{
		ID:   "j-flat",
		Spec: json.RawMessage(`{"max_attempts_per_target":2,"per_target_delay_ms":10,"backoff_base_ms":60,"backoff_max_ms":300,"stop_on_success":true,"lockout_cooldown_sec":45,"max_unknown_errors":4,"credential_policy":{"max_attempts_per_target":1,"stop_on_success":false}}`),
	}
	// Flat aliases override flags; the nested object overrides flat aliases.
	want := propagation.CredentialPolicy{
		MaxAttemptsPerTarget: 1,
		PerTargetDelayMs:     10,
		BackoffBaseMs:        60,
		BackoffMaxMs:         300,
		StopOnSuccess:        false,
		LockoutCooldownSec:   45,
		MaxUnknownErrors:     4,
	}
	if got := resolveCredentialPolicy(job, defaults); got != want {
		t.Fatalf("flat+nested: got %+v, want %+v", got, want)
	}

	// The typed Job.CredentialPolicy field, when populated, wins over the raw spec.
	job.CredentialPolicy = &propagatorrpc.CredentialPolicy{
		MaxAttemptsPerTarget: intPtr(9),
		StopOnSuccess:        boolPtr(true),
	}
	want.MaxAttemptsPerTarget = 9
	want.StopOnSuccess = true
	if got := resolveCredentialPolicy(job, defaults); got != want {
		t.Fatalf("typed DTO precedence: got %+v, want %+v", got, want)
	}

	// Only flat aliases, no nested object.
	flatOnly := &propagatorrpc.Job{ID: "j-flat-only", Spec: json.RawMessage(`{"backoff_base_ms":15,"backoff_max_ms":90,"max_unknown_errors":0}`)}
	wantFlat := defaults
	wantFlat.BackoffBaseMs = 15
	wantFlat.BackoffMaxMs = 90
	wantFlat.MaxUnknownErrors = 0
	if got := resolveCredentialPolicy(flatOnly, defaults); got != wantFlat {
		t.Fatalf("flat only: got %+v, want %+v", got, wantFlat)
	}
}

func TestResolveCredentialPolicyZeroFlagsWithJobPolicy(t *testing.T) {
	// Flags left at their zero defaults; a job spec alone enables pacing.
	job := &propagatorrpc.Job{
		ID:   "j-zero-flags",
		Spec: json.RawMessage(`{"credential_policy":{"max_attempts_per_target":2,"per_target_delay_ms":5,"backoff_base_ms":10,"backoff_max_ms":40,"stop_on_success":true,"lockout_cooldown_sec":9,"max_unknown_errors":3}}`),
	}
	want := propagation.CredentialPolicy{
		MaxAttemptsPerTarget: 2,
		PerTargetDelayMs:     5,
		BackoffBaseMs:        10,
		BackoffMaxMs:         40,
		StopOnSuccess:        true,
		LockoutCooldownSec:   9,
		MaxUnknownErrors:     3,
	}
	got := resolveCredentialPolicy(job, propagation.CredentialPolicy{})
	if got != want {
		t.Fatalf("job policy with zero flags: got %+v, want %+v", got, want)
	}
}

func TestWorkerFlagPolicyIsUsableByPropagation(t *testing.T) {
	// The flag-built policy has the same shape propagation consumes; its
	// zero-default form must remain the historical zero policy.
	if !(propagation.CredentialPolicy{}).IsZero() {
		t.Fatal("propagation zero policy must report IsZero")
	}
	p := workerFlagPolicy()
	if p.IsZero() {
		t.Fatal("non-zero worker flag policy reported IsZero")
	}
}
