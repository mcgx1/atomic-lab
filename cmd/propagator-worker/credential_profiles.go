package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagatorrpc"
	"atomic-lab/internal/vault"
)

type resolvedCredentialSet struct {
	Credentials []propagation.Credential
	Profile     string
	Source      string // "default" or "profile"
	Fallback    bool
}

// workerCredentialResolver keeps the worker's global credential set as the
// fallback and lazily loads named encrypted profiles from a local directory.
// A job selects a profile by name only; secrets never travel over RPC.
//
// Mapping: <profiles-dir>/<name>.json, then <profiles-dir>/<name>-profile.json.
// A missing valid mapping falls back to the global credentials. A malformed
// name or an unreadable/mismatching encrypted file fails the job instead of
// silently using the wrong credentials.
type workerCredentialResolver struct {
	defaultCreds []propagation.Credential
	profilesDir  string
	vaultKeyPath string

	mu    sync.Mutex
	v     *vault.Vault
	cache map[string][]propagation.Credential
}

func newWorkerCredentialResolver(defaultCreds []propagation.Credential, profilesDir, vaultKeyPath string) *workerCredentialResolver {
	return &workerCredentialResolver{
		defaultCreds: append([]propagation.Credential(nil), defaultCreds...),
		profilesDir:  strings.TrimSpace(profilesDir),
		vaultKeyPath: vaultKeyPath,
		cache:        make(map[string][]propagation.Credential),
	}
}

func validCredentialProfileName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return false
		}
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return !strings.Contains(name, "..")
}

func requestedCredentialProfile(job *propagatorrpc.Job) string {
	if job == nil {
		return ""
	}
	if name := strings.TrimSpace(job.CredentialProfile); name != "" {
		return name
	}
	if len(job.Spec) > 0 {
		var spec struct {
			CredentialProfile string `json:"credential_profile,omitempty"`
		}
		if json.Unmarshal(job.Spec, &spec) == nil {
			return strings.TrimSpace(spec.CredentialProfile)
		}
	}
	return ""
}

func findCredentialProfileFile(dir, name string) (string, bool, error) {
	for _, file := range []string{name + ".json", name + "-profile.json"} {
		p := filepath.Join(dir, file)
		fi, err := os.Lstat(p)
		if err == nil {
			if !fi.Mode().IsRegular() {
				return "", false, fmt.Errorf("credential profile file %s is not a regular file", p)
			}
			return p, true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", false, fmt.Errorf("stat credential profile %s: %w", p, err)
		}
	}
	return "", false, nil
}

func (r *workerCredentialResolver) defaultSet(profile string, fallback bool) resolvedCredentialSet {
	return resolvedCredentialSet{
		Credentials: append([]propagation.Credential(nil), r.defaultCreds...),
		Profile:     profile, Source: "default", Fallback: fallback,
	}
}

func (r *workerCredentialResolver) vaultLocked() (*vault.Vault, error) {
	if r.v != nil {
		return r.v, nil
	}
	// LoadFromEnvOrFile creates a new key when none exists. Never create a
	// fresh key merely because a job selected an existing profile: that would
	// guarantee a decrypt failure and leave an unwanted key file behind.
	if strings.TrimSpace(os.Getenv("ATOMIC_VAULT_KEY")) == "" {
		if _, err := os.Stat(r.vaultKeyPath); err != nil {
			return nil, fmt.Errorf("vault key %q not available: %w", r.vaultKeyPath, err)
		}
	}
	v, err := vault.LoadFromEnvOrFile("ATOMIC_VAULT_KEY", r.vaultKeyPath)
	if err != nil {
		return nil, err
	}
	r.v = v
	return v, nil
}

// Resolve returns the credential set for a job. The returned slice is a copy
// and must be treated as read-only by the caller.
func (r *workerCredentialResolver) Resolve(job *propagatorrpc.Job) (resolvedCredentialSet, error) {
	if r == nil {
		return resolvedCredentialSet{Source: "default"}, nil
	}
	name := requestedCredentialProfile(job)
	if name == "" {
		return r.defaultSet("", false), nil
	}
	if !validCredentialProfileName(name) {
		return resolvedCredentialSet{}, fmt.Errorf("invalid credential_profile %q", name)
	}
	if r.profilesDir == "" {
		return r.defaultSet(name, true), nil
	}
	path, found, err := findCredentialProfileFile(r.profilesDir, name)
	if err != nil {
		return resolvedCredentialSet{}, err
	}
	if !found {
		return r.defaultSet(name, true), nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if creds, ok := r.cache[name]; ok {
		return resolvedCredentialSet{Credentials: append([]propagation.Credential(nil), creds...), Profile: name, Source: "profile"}, nil
	}
	v, err := r.vaultLocked()
	if err != nil {
		return resolvedCredentialSet{}, fmt.Errorf("credential profile %q: load vault: %w", name, err)
	}
	creds, err := propagation.LoadCredentialProfile(v, path)
	if err != nil {
		return resolvedCredentialSet{}, fmt.Errorf("credential profile %q: %w", name, err)
	}
	if len(creds) == 0 {
		return resolvedCredentialSet{}, fmt.Errorf("credential profile %q is empty", name)
	}
	r.cache[name] = append([]propagation.Credential(nil), creds...)
	return resolvedCredentialSet{Credentials: append([]propagation.Credential(nil), creds...), Profile: name, Source: "profile"}, nil
}
