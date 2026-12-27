package propagatorrpc

import (
	"encoding/json"
	"strings"
	"testing"

	"atomic-lab/internal/store"
)

func TestCredentialPolicyDTOJSON(t *testing.T) {
	body := `{"id":"job-1","credential_policy":{"max_attempts_per_target":3,"per_target_delay_ms":250,"backoff_base_ms":100,"backoff_max_ms":2000,"stop_on_success":true,"lockout_cooldown_sec":60,"max_unknown_errors":2}}`
	var job Job
	if err := json.Unmarshal([]byte(body), &job); err != nil {
		t.Fatalf("unmarshal job: %v", err)
	}
	cp := job.CredentialPolicy
	if cp == nil {
		t.Fatal("credential_policy not decoded into Job.CredentialPolicy")
	}
	if cp.MaxAttemptsPerTarget == nil || *cp.MaxAttemptsPerTarget != 3 ||
		cp.PerTargetDelayMs == nil || *cp.PerTargetDelayMs != 250 ||
		cp.BackoffBaseMs == nil || *cp.BackoffBaseMs != 100 ||
		cp.BackoffMaxMs == nil || *cp.BackoffMaxMs != 2000 ||
		cp.StopOnSuccess == nil || !*cp.StopOnSuccess ||
		cp.LockoutCooldownSec == nil || *cp.LockoutCooldownSec != 60 ||
		cp.MaxUnknownErrors == nil || *cp.MaxUnknownErrors != 2 {
		t.Fatalf("credential policy fields decoded wrong: %+v", cp)
	}

	// Explicit zero/false overrides must stay non-nil; omitted fields stay nil
	// so the worker knows to inherit its flag defaults.
	var zero Job
	if err := json.Unmarshal([]byte(`{"id":"job-2","credential_policy":{"max_attempts_per_target":0,"stop_on_success":false}}`), &zero); err != nil {
		t.Fatal(err)
	}
	z := zero.CredentialPolicy
	if z == nil || z.MaxAttemptsPerTarget == nil || *z.MaxAttemptsPerTarget != 0 {
		t.Fatalf("explicit zero max_attempts_per_target lost: %+v", z)
	}
	if z.StopOnSuccess == nil || *z.StopOnSuccess {
		t.Fatalf("explicit false stop_on_success lost: %+v", z)
	}
	if z.PerTargetDelayMs != nil || z.BackoffBaseMs != nil || z.BackoffMaxMs != nil || z.LockoutCooldownSec != nil || z.MaxUnknownErrors != nil {
		t.Fatalf("omitted policy fields should remain nil: %+v", z)
	}

	// A job without the field leaves it nil (old jobs/servers unaffected).
	var plain Job
	if err := json.Unmarshal([]byte(`{"id":"job-3","mode":"credential"}`), &plain); err != nil {
		t.Fatal(err)
	}
	if plain.CredentialPolicy != nil {
		t.Fatalf("absent credential_policy should decode as nil: %+v", plain.CredentialPolicy)
	}

	// Wire round trip.
	raw, err := json.Marshal(cp)
	if err != nil {
		t.Fatal(err)
	}
	var back CredentialPolicy
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if *back.MaxAttemptsPerTarget != 3 || *back.StopOnSuccess != true || *back.MaxUnknownErrors != 2 || *back.LockoutCooldownSec != 60 {
		t.Fatalf("wire round trip changed policy: %+v", back)
	}
}

func TestJobSpecJSONCarriesCredentialPolicy(t *testing.T) {
	specJSON := `{"protocol":"ssh","targets":[{"address":"127.0.0.1","port":22,"protocol":"ssh"}],"per_target_timeout_sec":20,"credential_policy":{"max_attempts_per_target":4,"per_target_delay_ms":50,"backoff_base_ms":100,"backoff_max_ms":800,"stop_on_success":true,"lockout_cooldown_sec":120,"max_unknown_errors":3}}`
	var spec jobSpecJSON
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		t.Fatalf("unmarshal jobSpecJSON: %v", err)
	}
	if spec.Protocol != "ssh" || spec.PerTargetTimeoutSec != 20 {
		t.Fatalf("existing spec fields lost: %+v", spec)
	}
	cp := spec.CredentialPolicy
	if cp == nil {
		t.Fatal("jobSpecJSON.CredentialPolicy not decoded")
	}
	if cp.MaxAttemptsPerTarget == nil || *cp.MaxAttemptsPerTarget != 4 ||
		cp.PerTargetDelayMs == nil || *cp.PerTargetDelayMs != 50 ||
		cp.BackoffBaseMs == nil || *cp.BackoffBaseMs != 100 ||
		cp.BackoffMaxMs == nil || *cp.BackoffMaxMs != 800 ||
		cp.StopOnSuccess == nil || !*cp.StopOnSuccess ||
		cp.LockoutCooldownSec == nil || *cp.LockoutCooldownSec != 120 ||
		cp.MaxUnknownErrors == nil || *cp.MaxUnknownErrors != 3 {
		t.Fatalf("jobSpecJSON policy fields decoded wrong: %+v", cp)
	}

	// Old spec_json without credential_policy still parses unchanged.
	var old jobSpecJSON
	if err := json.Unmarshal([]byte(`{"protocol":"telnet","per_target_timeout_sec":5}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.CredentialPolicy != nil || old.Protocol != "telnet" || old.PerTargetTimeoutSec != 5 {
		t.Fatalf("old spec parsed wrong: %+v", old)
	}
}

func TestJobFromStoreKeepsCredentialPolicyInSpec(t *testing.T) {
	rawSpec := `{"protocol":"ssh","targets":[{"address":"127.0.0.1","port":2222,"protocol":"ssh"}],"credential_policy":{"max_attempts_per_target":2,"per_target_delay_ms":10,"stop_on_success":true}}`
	job, err := jobFromStore(&store.PropagationJob{ID: "job-cred-pol", Mode: "credential", SpecJSON: rawSpec})
	if err != nil {
		t.Fatalf("jobFromStore: %v", err)
	}
	if !strings.Contains(string(job.Spec), `"credential_policy"`) {
		t.Fatalf("raw Spec lost credential_policy: %s", string(job.Spec))
	}
	// The worker's jobSpec decoder must be able to read the policy back from
	// the raw spec handed over by the server.
	var spec jobSpecJSON
	if err := json.Unmarshal(job.Spec, &spec); err != nil {
		t.Fatalf("unmarshal Job.Spec: %v", err)
	}
	if spec.CredentialPolicy == nil || spec.CredentialPolicy.MaxAttemptsPerTarget == nil || *spec.CredentialPolicy.MaxAttemptsPerTarget != 2 {
		t.Fatalf("credential_policy not recoverable from Job.Spec: %+v", spec.CredentialPolicy)
	}
	if job.Protocol != "ssh" || len(job.Targets) != 1 || job.Targets[0].Port != 2222 {
		t.Fatalf("existing Job fields changed: %+v", job)
	}
}
