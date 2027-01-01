// Package propagatorrpc implements the mTLS HTTPS JSON RPC used by
// Atomic-Lab propagation workers to lease jobs, heartbeat and report results.
package propagatorrpc

import "encoding/json"

type LeaseRequest struct {
	WorkerID string `json:"worker_id"`
}

type TargetDTO struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol,omitempty"`
}

// CredentialPolicy is the wire form of a per-job credential attempt policy.
// Pointer fields distinguish "not set" (nil, inherit the worker flag) from an
// explicit zero/false override (e.g. max_attempts_per_target: 0 = unlimited,
// stop_on_success: false). It is carried in Job.Spec (spec_json) under
// "credential_policy" and, when populated, in Job.CredentialPolicy.
type CredentialPolicy struct {
	MaxAttemptsPerTarget    *int  `json:"max_attempts_per_target,omitempty"`
	PerTargetDelayMs        *int  `json:"per_target_delay_ms,omitempty"`
	BackoffBaseMs           *int  `json:"backoff_base_ms,omitempty"`
	BackoffMaxMs            *int  `json:"backoff_max_ms,omitempty"`
	StopOnSuccess           *bool `json:"stop_on_success,omitempty"`
	LockoutCooldownSec      *int  `json:"lockout_cooldown_sec,omitempty"`
	MaxUnknownErrors        *int  `json:"max_unknown_errors,omitempty"`
	JitterPercent           *int  `json:"jitter_percent,omitempty"`
	GlobalAttemptsPerSecond *int  `json:"global_attempts_per_second,omitempty"`
}

type Job struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	Mode                  string            `json:"mode"`
	CIDRs                 []string          `json:"cidrs,omitempty"`
	Ports                 []int             `json:"ports,omitempty"`
	Protocol              string            `json:"protocol,omitempty"`
	Targets               []TargetDTO       `json:"targets,omitempty"`
	PluginIDs             []string          `json:"plugin_ids,omitempty"`
	Concurrency           int               `json:"concurrency,omitempty"`
	CheckOnly             bool              `json:"check_only"`
	MaxExploitAttempts    int               `json:"max_exploit_attempts,omitempty"`
	PayloadOptions        map[string]string `json:"payload_options,omitempty"`
	CallbackListen        string            `json:"callback_listen,omitempty"`
	CallbackAdvertiseHost string            `json:"callback_advertise_host,omitempty"`
	CallbackTimeoutSec    int               `json:"callback_timeout_sec,omitempty"`
	ArtifactID            string            `json:"artifact_id,omitempty"`
	ArtifactPath          string            `json:"artifact_path,omitempty"`
	RemotePath            string            `json:"remote_path,omitempty"`
	PerTargetTimeoutSec   int               `json:"per_target_timeout_sec,omitempty"`
	// CredentialPolicy is the optional job-level credential attempt policy.
	// Workers also read the raw Spec for "credential_policy" so jobs stored
	// before this DTO field existed still take effect.
	CredentialPolicy *CredentialPolicy `json:"credential_policy,omitempty"`
	// CredentialProfile selects a named worker-local encrypted profile.
	// Empty means the worker's global credential set is used.
	CredentialProfile string          `json:"credential_profile,omitempty"`
	Spec              json.RawMessage `json:"spec,omitempty"`
	LeaseUntil        int64           `json:"lease_until,omitempty"`
	LeaseID           string          `json:"lease_id,omitempty"`
}

type LeaseResponse struct {
	Job           *Job `json:"job,omitempty"`
	RetryAfterSec int  `json:"retry_after_sec,omitempty"`
}

type HeartbeatRequest struct {
	WorkerID string `json:"worker_id"`
	LeaseID  string `json:"lease_id,omitempty"`
}

type HeartbeatResponse struct {
	OK         bool  `json:"ok"`
	LeaseUntil int64 `json:"lease_until,omitempty"`
}

type TargetResult struct {
	Address      string `json:"address"`
	Port         int    `json:"port"`
	Protocol     string `json:"protocol,omitempty"`
	Status       string `json:"status"`
	CredentialID string `json:"credential_id,omitempty"`
	RemotePath   string `json:"remote_path,omitempty"`
	Error        string `json:"error,omitempty"`
	ElapsedMs    int64  `json:"elapsed_ms,omitempty"`
	// AgentID/VerifiedAt/Verification are populated only when the worker
	// itself confirmed a fresh agent check-in for this target. A delivered
	// artifact without that confirmation must not carry these fields.
	AgentID      string `json:"agent_id,omitempty"`
	VerifiedAt   int64  `json:"verified_at,omitempty"`
	Verification string `json:"verification,omitempty"`
}

type FindingReport struct {
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol,omitempty"`
	PluginID      string `json:"plugin_id"`
	CVE           string `json:"cve,omitempty"`
	CheckStatus   string `json:"check_status"`
	ExploitStatus string `json:"exploit_status,omitempty"`
	Evidence      string `json:"evidence,omitempty"`
	ErrorClass    string `json:"error_class,omitempty"`
}

type ReportRequest struct {
	WorkerID string          `json:"worker_id"`
	LeaseID  string          `json:"lease_id,omitempty"`
	Final    bool            `json:"final"`
	Stats    map[string]int  `json:"stats,omitempty"`
	Results  []TargetResult  `json:"results,omitempty"`
	Findings []FindingReport `json:"findings,omitempty"`
}

type ReportResponse struct {
	OK             bool   `json:"ok"`
	Error          string `json:"error,omitempty"`
	AssetsUpdated  int    `json:"assets_updated,omitempty"`
	FindingsStored int    `json:"findings_stored,omitempty"`
}

type ErrorResponse struct {
	Error string `json:"error"`
}

// jobSpecJSON is the optional per-job worker spec stored in propagation_jobs.spec_json.
type jobSpecJSON struct {
	Protocol              string            `json:"protocol,omitempty"`
	Targets               []TargetDTO       `json:"targets,omitempty"`
	PluginIDs             []string          `json:"plugin_ids,omitempty"`
	PayloadOptions        map[string]string `json:"payload_options,omitempty"`
	CallbackListen        string            `json:"callback_listen,omitempty"`
	CallbackAdvertiseHost string            `json:"callback_advertise_host,omitempty"`
	CallbackTimeoutSec    int               `json:"callback_timeout_sec,omitempty"`
	ArtifactID            string            `json:"artifact_id,omitempty"`
	ArtifactPath          string            `json:"artifact_path,omitempty"`
	RemotePath            string            `json:"remote_path,omitempty"`
	PerTargetTimeoutSec   int               `json:"per_target_timeout_sec,omitempty"`
	CredentialPolicy      *CredentialPolicy `json:"credential_policy,omitempty"`
	CredentialProfile     string            `json:"credential_profile,omitempty"`
}
