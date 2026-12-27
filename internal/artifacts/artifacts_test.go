package artifacts

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorePutReadVerifyTamper(t *testing.T) {
	dir, err := os.MkdirTemp(".", "artifacts-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "sign.pub")
	privPath := filepath.Join(dir, "sign.key")
	if err := WriteKeyPair(pubPath, privPath, pub, priv); err != nil {
		t.Fatal(err)
	}
	loadedPub, err := LoadPublicKey(pubPath)
	if err != nil || !bytes.Equal(loadedPub, pub) {
		t.Fatalf("load pub: %v", err)
	}
	loadedPriv, err := LoadPrivateKey(privPath)
	if err != nil || !bytes.Equal(loadedPriv, priv) {
		t.Fatalf("load priv: %v", err)
	}
	storeDir := filepath.Join(dir, "store")
	st, err := NewStore(storeDir, loadedPub, loadedPriv)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("agent-binary-v1")
	e, err := st.Put("agent-amd64", "0.2.0", "linux", "amd64", data)
	if err != nil {
		t.Fatal(err)
	}
	if e.ID != "agent-amd64" || e.Size != int64(len(data)) || len(e.SHA256) != 64 || e.Signature == "" || e.Filename != "agent-amd64.bin" {
		t.Fatalf("unexpected entry: %+v", e)
	}
	entries, err := st.List()
	if err != nil || len(entries) != 1 || entries[0].ID != "agent-amd64" {
		t.Fatalf("list: %+v err=%v", entries, err)
	}
	got, ge, err := st.ReadVerified("agent-amd64")
	if err != nil || !bytes.Equal(got, data) || ge.ID != "agent-amd64" {
		t.Fatalf("read verified: %v err=%v", got, err)
	}
	// Update existing id replaces manifest entry.
	data2 := []byte("agent-binary-v2-longer")
	if _, err := st.Put("agent-amd64", "0.2.1", "linux", "amd64", data2); err != nil {
		t.Fatal(err)
	}
	entries, _ = st.List()
	if len(entries) != 1 || entries[0].Version != "0.2.1" {
		t.Fatalf("replace failed: %+v", entries)
	}
	if got, _, err := st.ReadVerified("agent-amd64"); err != nil || !bytes.Equal(got, data2) {
		t.Fatalf("read replaced: %v err=%v", got, err)
	}
	// Tamper blob -> digest mismatch.
	blobPath := filepath.Join(storeDir, "agent-amd64.bin")
	if err := os.WriteFile(blobPath, []byte("tampered-binary-v2-longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ReadVerified("agent-amd64"); !errors.Is(err, ErrDigest) {
		t.Fatalf("tampered blob should fail digest: %v", err)
	}
	// Tamper manifest signature -> signature failure.
	manifestPath := filepath.Join(storeDir, "manifest.json")
	raw, _ := os.ReadFile(manifestPath)
	var m Manifest
	_ = json.Unmarshal(raw, &m)
	m.Artifacts[0].Signature = "00" + m.Artifacts[0].Signature[2:]
	bad, _ := json.Marshal(m)
	_ = os.WriteFile(manifestPath, bad, 0o644)
	if _, err := st.Get("agent-amd64"); err != nil {
		t.Fatal(err)
	}
	if err := st.VerifySignature(m.Artifacts[0]); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered signature should fail: %v", err)
	}
	// Wrong public key cannot verify.
	otherPub, _, _ := GenerateKeyPair()
	st2, _ := NewStore(storeDir, otherPub, nil)
	_ = st2
	if err := st2.VerifySignature(entries[0]); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key should fail: %v", err)
	}
	if _, err := st.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing artifact: %v", err)
	}
	if _, err := st.Put("../evil", "", "", "", data); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("invalid id: %v", err)
	}
}

func TestTokenManagerOneTimeAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	m := NewTokenManagerWithClock(5*time.Minute, func() time.Time { return now })
	tok, err := m.Issue("agent-amd64", 10*time.Second)
	if err != nil || tok == "" {
		t.Fatalf("issue: %q %v", tok, err)
	}
	if m.Consume(tok, "other-artifact") {
		t.Fatal("token accepted for wrong artifact")
	}
	if !m.Consume(tok, "agent-amd64") {
		t.Fatal("valid token rejected")
	}
	if m.Consume(tok, "agent-amd64") {
		t.Fatal("token reuse should fail (one-time)")
	}
	expired, err := m.Issue("agent-amd64", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Second)
	if m.Consume(expired, "agent-amd64") {
		t.Fatal("expired token accepted")
	}
	exp2, _ := m.Issue("agent-amd64", 5*time.Second)
	now = now.Add(10 * time.Second)
	if n := m.Cleanup(); n != 1 {
		t.Fatalf("cleanup removed %d, want 1", n)
	}
	if m.Consume(exp2, "agent-amd64") {
		t.Fatal("cleaned token accepted")
	}
	if _, err := m.Issue("../bad", 0); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("invalid id accepted: %v", err)
	}
}
