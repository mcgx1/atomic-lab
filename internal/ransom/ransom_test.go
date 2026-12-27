package ransom

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRansomRoundTrip(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"a.txt":         []byte("important document contents"),
		"sub/b.bin":     bytes.Repeat([]byte{0x00, 0xff, 0x10, 0x20}, 1024),
		"sub/deep/c.md": []byte("# notes\nsecret\n"),
		"sub/empty.dat": {},
		"sub/script.sh": []byte("#!/bin/sh\necho preserved-mode\n"),
	}
	for rel, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	res, err := EncryptDir(context.Background(), EncryptOptions{TargetDir: dir}, &key.PublicKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if res.FilesEncrypted != len(files) || res.FilesFailed != 0 || res.BytesProcessed == 0 {
		t.Fatalf("unexpected encrypt result: %+v", res)
	}
	if res.KeyFingerprint != KeyFingerprint(&key.PublicKey) || res.KeyFingerprint == "" {
		t.Fatalf("fingerprint mismatch: %q", res.KeyFingerprint)
	}
	note, err := os.ReadFile(res.NotePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ATOMIC-LAB RANSOMWARE SIMULATION", DefaultExt, res.KeyFingerprint} {
		if !strings.Contains(string(note), want) {
			t.Errorf("note missing %q", want)
		}
	}
	// Originals gone, ciphertext present and not plaintext.
	for rel, data := range files {
		orig := filepath.Join(dir, filepath.FromSlash(rel))
		if _, err := os.Stat(orig); !os.IsNotExist(err) {
			t.Errorf("original still exists: %s", rel)
		}
		enc, err := os.ReadFile(orig + DefaultExt)
		if err != nil {
			t.Fatalf("ciphertext missing for %s: %v", rel, err)
		}
		if !bytes.HasPrefix(enc, []byte(ContainerMagic)) {
			t.Errorf("%s missing container magic", rel)
		}
		if len(data) >= 8 && strings.Contains(string(enc), "important document") {
			t.Errorf("%s ciphertext leaks plaintext", rel)
		}
	}
	// Re-running encryption must skip already-encrypted files.
	again, err := EncryptDir(context.Background(), EncryptOptions{TargetDir: dir}, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if again.FilesEncrypted != 0 {
		t.Fatalf("already encrypted files were re-encrypted: %+v", again)
	}
	// Wrong key fails and leaves ciphertext intact.
	other, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	if bad, berr := DecryptDir(context.Background(), dir, DefaultExt, other); berr == nil || bad.FilesDecrypted != 0 {
		t.Fatalf("wrong key should fail: %+v %v", bad, berr)
	}
	// Correct key restores everything byte-for-byte.
	dec, err := DecryptDir(context.Background(), dir, DefaultExt, key)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if dec.FilesDecrypted != len(files) || dec.FilesFailed != 0 {
		t.Fatalf("unexpected decrypt result: %+v", dec)
	}
	for rel, want := range files {
		orig := filepath.Join(dir, filepath.FromSlash(rel))
		got, err := os.ReadFile(orig)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("restored %s mismatch: err=%v len=%d", rel, err, len(got))
		}
		if _, err := os.Stat(orig + DefaultExt); !os.IsNotExist(err) {
			t.Errorf("ciphertext still present after decrypt: %s", rel)
		}
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dir, "sub", "script.sh")); err != nil || fi.Mode().Perm()&0o111 == 0 {
			// script was written 0600 so executable bit was never set; just ensure mode 0600 preserved
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("mode not preserved: %v %v", fi.Mode(), err)
			}
		}
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "doc.txt")
	if err := os.WriteFile(p, []byte("tamper me"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := GenerateKeyPair(2048)
	if _, err := EncryptDir(context.Background(), EncryptOptions{TargetDir: dir}, &key.PublicKey); err != nil {
		t.Fatal(err)
	}
	enc, _ := os.ReadFile(p + DefaultExt)
	enc[len(enc)-1] ^= 0x01
	if err := os.WriteFile(p+DefaultExt, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := DecryptDir(context.Background(), dir, DefaultExt, key)
	if err == nil || res.FilesDecrypted != 0 || res.FilesFailed != 1 {
		t.Fatalf("tampered ciphertext should fail: %+v %v", res, err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("tampered file must not be restored")
	}
}

func TestRefusesRootAndBadOptions(t *testing.T) {
	key, _ := GenerateKeyPair(2048)
	root := filepath.VolumeName(os.TempDir()) + string(os.PathSeparator)
	for _, dir := range []string{"", root} {
		if _, err := EncryptDir(context.Background(), EncryptOptions{TargetDir: dir}, &key.PublicKey); err == nil {
			t.Errorf("target %q should be refused", dir)
		}
	}
	dir := t.TempDir()
	if _, err := EncryptDir(context.Background(), EncryptOptions{TargetDir: dir, Ext: "../bad"}, &key.PublicKey); err == nil {
		t.Fatal("bad extension should be rejected")
	}
	if _, err := EncryptDir(context.Background(), EncryptOptions{TargetDir: filepath.Join(dir, "missing")}, &key.PublicKey); err == nil {
		t.Fatal("missing dir should be rejected")
	}
}

func TestKeyPEMRoundTrip(t *testing.T) {
	key, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := EncodePrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePrivateKeyPEM(pemBytes)
	if err != nil || parsed.N.Cmp(key.N) != 0 {
		t.Fatalf("private key roundtrip failed: %v", err)
	}
	pubPEM, err := EncodePublicKeyPEM(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil || pub.N.Cmp(key.PublicKey.N) != 0 {
		t.Fatalf("public key roundtrip failed: %v", err)
	}
}
