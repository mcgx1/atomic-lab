package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptDecryptAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KeySize)
	v, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("redis lab password")
	c1, err := v.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := v.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c1, c2) {
		t.Fatal("encryption must use a fresh random nonce")
	}
	if bytes.Contains(c1, plain) {
		t.Fatal("ciphertext leaks plaintext")
	}
	got, err := v.Decrypt(c1)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypt: %q err=%v", got, err)
	}
	// Tamper with ciphertext byte.
	bad := append([]byte(nil), c1...)
	bad[len(bad)-1] ^= 0x01
	if _, err := v.Decrypt(bad); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered ciphertext should fail auth: %v", err)
	}
	// Wrong key.
	v2, _ := New(bytes.Repeat([]byte{0x43}, KeySize))
	if _, err := v2.Decrypt(c1); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong key should fail auth: %v", err)
	}
	// Short/invalid input.
	if _, err := v.Decrypt([]byte("short")); !errors.Is(err, ErrInvalidCipher) {
		t.Fatalf("short ciphertext should fail: %v", err)
	}
	if _, err := New([]byte("short")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key should fail: %v", err)
	}
	s, err := v.DecryptString(c1)
	if err != nil || s != string(plain) {
		t.Fatalf("decrypt string: %q err=%v", s, err)
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	dir, err := os.MkdirTemp(".", "vault-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "secrets", "vault.key")
	k1, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != KeySize {
		t.Fatalf("key len=%d", len(k1))
	}
	k2, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("key file should persist")
	}
	v, err := LoadFromEnvOrFile("", path)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := v.EncryptString("hello")
	dec, err := v.DecryptString(enc)
	if err != nil || dec != "hello" {
		t.Fatalf("roundtrip via key file: %q err=%v", dec, err)
	}
	// Bad key file size should be rejected.
	badPath := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(badPath, []byte("tooshort"), 0o600)
	if _, err := LoadOrCreateKey(badPath); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad key file should fail: %v", err)
	}
}
