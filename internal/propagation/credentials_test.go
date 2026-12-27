package propagation

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"atomic-lab/internal/vault"
)

func TestCredentialProfileRoundTripEncrypted(t *testing.T) {
	dir, err := os.MkdirTemp(".", "credprofile-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	key := bytes.Repeat([]byte{0x11}, vault.KeySize)
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lab-profile.json")
	creds := []Credential{
		{ID: "c1", Username: "labuser", Password: "labpass"},
		{ID: "c2", Username: "root", Password: "toor"},
	}
	if err := SaveCredentialProfile(v, path, "lab", creds); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"labuser", "labpass", "toor"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("profile file leaks plaintext %q", secret)
		}
	}
	loaded, err := LoadCredentialProfile(v, path)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if len(loaded) != 2 || loaded[0].ID != "c1" || loaded[0].Username != "labuser" || loaded[0].Password != "labpass" || loaded[0].Profile != "lab" {
		t.Fatalf("unexpected loaded credentials: %+v", loaded)
	}
	// Wrong key must fail authentication.
	wrong, _ := vault.New(bytes.Repeat([]byte{0x22}, vault.KeySize))
	if _, err := LoadCredentialProfile(wrong, path); err == nil {
		t.Fatal("wrong vault key should not decrypt profile")
	}
	// Tampered ciphertext must fail.
	tampered := bytes.Replace(raw, []byte(`"username_enc": "`), []byte(`"username_enc": "AAAA`), 1)
	tamperedPath := filepath.Join(dir, "tampered.json")
	_ = os.WriteFile(tamperedPath, tampered, 0o600)
	if _, err := LoadCredentialProfile(v, tamperedPath); err == nil {
		t.Fatal("tampered profile should fail")
	}
	// Empty credentials rejected.
	if err := SaveCredentialProfile(v, path, "lab", nil); err == nil {
		t.Fatal("empty credentials should be rejected")
	}
	if err := SaveCredentialProfile(nil, path, "lab", creds); err == nil {
		t.Fatal("nil vault should be rejected")
	}
}
