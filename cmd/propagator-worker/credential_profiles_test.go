package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagatorrpc"
	"atomic-lab/internal/vault"
)

func setupProfileResolverTest(t *testing.T) (*workerCredentialResolver, string) {
	t.Helper()
	t.Setenv("ATOMIC_VAULT_KEY", "")
	dir := t.TempDir()
	profilesDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profilesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x5a}, vault.KeySize)
	keyPath := filepath.Join(dir, "vault.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	iot := []propagation.Credential{{
		ID: "iot-cred", Service: "telnet", Vendor: "LabVendor", Weight: 7, Tags: []string{"router"},
		Username: "iotuser", Password: "iot-placeholder-password",
	}}
	if err := propagation.SaveCredentialProfile(v, filepath.Join(profilesDir, "iot.json"), "iot", iot); err != nil {
		t.Fatal(err)
	}
	win := []propagation.Credential{{
		ID: "win-cred", Service: "ssh", Weight: 9, Tags: []string{"windows-lab"},
		Username: "winuser", Password: "win-placeholder-password",
	}}
	// Also exercise the <name>-profile.json naming convention.
	if err := propagation.SaveCredentialProfile(v, filepath.Join(profilesDir, "win-profile.json"), "win", win); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilesDir, "broken.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	defaults := []propagation.Credential{{ID: "global-default", Username: "global", Password: "global-placeholder"}}
	return newWorkerCredentialResolver(defaults, profilesDir, keyPath), profilesDir
}

func TestWorkerCredentialResolverSelectsNamedProfilesAndFallsBack(t *testing.T) {
	resolver, _ := setupProfileResolverTest(t)

	got, err := resolver.Resolve(&propagatorrpc.Job{ID: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "default" || got.Fallback || len(got.Credentials) != 1 || got.Credentials[0].ID != "global-default" {
		t.Fatalf("empty profile selected wrong set: %+v", got)
	}

	// <name>.json
	got, err = resolver.Resolve(&propagatorrpc.Job{ID: "iot", CredentialProfile: "iot"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "profile" || got.Fallback || got.Profile != "iot" || len(got.Credentials) != 1 {
		t.Fatalf("iot profile wrong: %+v", got)
	}
	c := got.Credentials[0]
	if c.ID != "iot-cred" || c.Service != "telnet" || c.Vendor != "LabVendor" || c.Weight != 7 || len(c.Tags) != 1 || c.Tags[0] != "router" {
		t.Fatalf("iot profile metadata lost: %+v", c)
	}

	// <name>-profile.json
	got, err = resolver.Resolve(&propagatorrpc.Job{ID: "win", CredentialProfile: "win"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "profile" || got.Fallback || len(got.Credentials) != 1 || got.Credentials[0].ID != "win-cred" || got.Credentials[0].Service != "ssh" {
		t.Fatalf("win profile wrong: %+v", got)
	}

	// Missing mapping falls back to the global credential set.
	got, err = resolver.Resolve(&propagatorrpc.Job{ID: "missing", CredentialProfile: "does-not-exist"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "default" || !got.Fallback || got.Profile != "does-not-exist" || len(got.Credentials) != 1 || got.Credentials[0].ID != "global-default" {
		t.Fatalf("missing profile should fall back to global: %+v", got)
	}
}

func TestWorkerCredentialResolverSupportsSpecProfileAndRejectsUnsafeNames(t *testing.T) {
	resolver, _ := setupProfileResolverTest(t)

	// Compatibility for jobs whose spec_json carries the selector while the
	// typed/column field is empty.
	job := &propagatorrpc.Job{ID: "spec-selector", Spec: json.RawMessage(`{"credential_profile":"iot"}`)}
	if got := requestedCredentialProfile(job); got != "iot" {
		t.Fatalf("requested profile from spec=%q, want iot", got)
	}
	got, err := resolver.Resolve(job)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "profile" || len(got.Credentials) != 1 || got.Credentials[0].ID != "iot-cred" {
		t.Fatalf("spec profile selection wrong: %+v", got)
	}

	for _, name := range []string{"../iot", "a/b", "a\\b", "..", ".hidden", "with space", "semi;colon", strings.Repeat("a", 65)} {
		if validCredentialProfileName(name) {
			t.Fatalf("unsafe profile name %q accepted", name)
		}
		if _, err := resolver.Resolve(&propagatorrpc.Job{ID: "bad", CredentialProfile: name}); err == nil {
			t.Fatalf("unsafe profile name %q did not fail", name)
		}
	}

	// A file that exists but cannot be decrypted/parsed must fail closed, not
	// silently fall back to a different credential set.
	if _, err := resolver.Resolve(&propagatorrpc.Job{ID: "broken", CredentialProfile: "broken"}); err == nil {
		t.Fatal("broken encrypted profile should fail the job")
	}

	// No profiles directory means no local selection is possible: fallback is
	// explicit and reported in the resolved set.
	fallbackOnly := newWorkerCredentialResolver([]propagation.Credential{{ID: "global-default", Username: "u", Password: "p"}}, "", "")
	got, err = fallbackOnly.Resolve(&propagatorrpc.Job{ID: "nodir", CredentialProfile: "iot"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Fallback || got.Source != "default" || len(got.Credentials) != 1 || got.Credentials[0].ID != "global-default" {
		t.Fatalf("no-dir fallback wrong: %+v", got)
	}
}

func TestWorkerCredentialResolverDoesNotCreateMissingVaultKey(t *testing.T) {
	t.Setenv("ATOMIC_VAULT_KEY", "")
	dir := t.TempDir()
	profilesDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profilesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(bytes.Repeat([]byte{0x6b}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	creds := []propagation.Credential{{ID: "named", Username: "user", Password: "placeholder"}}
	if err := propagation.SaveCredentialProfile(v, filepath.Join(profilesDir, "named.json"), "named", creds); err != nil {
		t.Fatal(err)
	}
	missingKey := filepath.Join(dir, "does-not-exist.key")
	resolver := newWorkerCredentialResolver([]propagation.Credential{{ID: "default", Username: "u", Password: "p"}}, profilesDir, missingKey)
	if _, err := resolver.Resolve(&propagatorrpc.Job{ID: "no-key", CredentialProfile: "named"}); err == nil {
		t.Fatal("selecting an encrypted profile without its vault key should fail")
	}
	if _, err := os.Stat(missingKey); !os.IsNotExist(err) {
		t.Fatalf("resolver created a missing vault key as a side effect: stat err=%v", err)
	}
}
