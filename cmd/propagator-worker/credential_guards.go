package main

import (
	"strings"

	"atomic-lab/internal/credpack"
	"atomic-lab/internal/propagation"
)

// workerCredentialOptions mirrors the credential-related worker flags. The
// defaults below are deliberately conservative for the lab: a small attempt
// budget, human-scale pacing with bounded jitter, a global engine-wide rate
// cap, and a target-level lockout cooldown. Operators can override any value
// with flags, or explicitly opt back into the historical unlimited behaviour
// with -cred-legacy.
type workerCredentialOptions struct {
	MaxAttemptsPerTarget    int
	PerTargetDelayMs        int
	BackoffBaseMs           int
	BackoffMaxMs            int
	StopOnSuccess           bool
	LockoutCooldownSec      int
	MaxUnknownErrors        int
	JitterPercent           int
	GlobalAttemptsPerSecond int
}

func defaultWorkerCredentialOptions() workerCredentialOptions {
	return workerCredentialOptions{
		MaxAttemptsPerTarget:    5,
		PerTargetDelayMs:        1000,
		BackoffBaseMs:           2000,
		BackoffMaxMs:            30000,
		StopOnSuccess:           true,
		LockoutCooldownSec:      900,
		MaxUnknownErrors:        0,
		JitterPercent:           20,
		GlobalAttemptsPerSecond: 2,
	}
}

func buildWorkerCredentialPolicy(opts workerCredentialOptions, legacy bool) propagation.CredentialPolicy {
	if legacy {
		// Historical behaviour: unlimited attempts, no delay/backoff, no
		// jitter, no global rate cap, no lockout cooldown.
		return propagation.CredentialPolicy{}
	}
	return propagation.CredentialPolicy{
		MaxAttemptsPerTarget:    opts.MaxAttemptsPerTarget,
		PerTargetDelayMs:        opts.PerTargetDelayMs,
		BackoffBaseMs:           opts.BackoffBaseMs,
		BackoffMaxMs:            opts.BackoffMaxMs,
		StopOnSuccess:           opts.StopOnSuccess,
		LockoutCooldownSec:      opts.LockoutCooldownSec,
		MaxUnknownErrors:        opts.MaxUnknownErrors,
		JitterPercent:           opts.JitterPercent,
		GlobalAttemptsPerSecond: opts.GlobalAttemptsPerSecond,
	}
}

// workerPasswordCredential is the -username/-password path. It deliberately
// carries no Service, so it remains a generic operator-supplied credential and
// works for both SSH and Telnet targets.
func workerPasswordCredential(username, password string) propagation.Credential {
	return propagation.Credential{
		ID: "worker-cred", Profile: "lab", Username: username, Password: password,
	}
}

// builtinCredpackCredentials converts the embedded pack into the tagged
// propagation credentials used by the worker. Only SSH and Telnet are loaded
// today because only those password connectors exist; each entry keeps its
// service plus vendor/weight/tags so the propagation engine can filter and
// order it correctly.
func builtinCredpackCredentials(pack *credpack.Pack) []propagation.Credential {
	if pack == nil {
		return nil
	}
	var out []propagation.Credential
	for _, svc := range []string{"ssh", "telnet"} {
		for _, e := range pack.EntriesForService(svc) {
			var tags []string
			if len(e.Tags) > 0 {
				tags = append([]string(nil), e.Tags...)
			}
			out = append(out, propagation.Credential{
				ID:       "builtin:" + e.ID,
				Profile:  "builtin-credpack",
				Service:  strings.ToLower(strings.TrimSpace(e.Service)),
				Vendor:   e.Vendor,
				Weight:   e.Weight,
				Tags:     tags,
				Username: e.Username,
				Password: e.Password,
			})
		}
	}
	return out
}
