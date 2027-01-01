package evolution

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManifestCanonicalDigestAndValidation(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 123456789, time.UTC)
	gt := BaselineGenotype()
	m, data, digest, err := NewManifest(gt, "baseline", now)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest || len(digest) != 64 {
		t.Fatalf("manifest digest does not hash canonical bytes: %s", digest)
	}
	if m.CreatedAt != "2027-01-02T03:04:05.123456789Z" || m.Mode != "dry-run" || m.BuildStatus != "not_executed" {
		t.Fatalf("unexpected dry-run manifest fields: %+v", m)
	}
	if strings.Contains(strings.ToLower(string(data)), "token") || strings.Contains(string(data), "password") {
		t.Fatalf("manifest unexpectedly contains a secret-like field: %s", data)
	}
	m2, data2, digest2, err := NewManifest(gt, "baseline", now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, data2) || digest != digest2 || m2.GenotypeSHA256 != m.GenotypeSHA256 {
		t.Fatal("manifest generation is not deterministic for identical input")
	}
	if len(m.GenotypeSHA256) != 64 || len(digest2) != 64 {
		t.Fatal("unexpected digest length")
	}
	if !strings.Contains(string(data), `"build_tags":[]`) {
		t.Fatalf("full profile should serialize explicit empty tags: %s", data)
	}
	m.Genotype.HeartbeatSeconds = 60
	if err := m.Validate(); err == nil {
		t.Fatal("manifest validation must detect a mutated genotype digest")
	}
	bad := m2
	bad.Mode = "execute"
	if err := bad.Validate(); err == nil {
		t.Fatal("live execute manifest must be rejected")
	}
	bad = m2
	bad.BuildStatus = "built"
	if err := bad.Validate(); err == nil {
		t.Fatal("built status must be rejected in this prototype")
	}
	bad = m2
	bad.Schema = "other"
	if err := bad.Validate(); err == nil {
		t.Fatal("unknown manifest schema must be rejected")
	}
	bad = m2
	bad.GenerationID = "evo-g0001"
	if err := bad.Validate(); err == nil {
		t.Fatal("identity mismatch must be rejected")
	}
	if _, _, _, err := NewManifest(gt, "", now); err == nil {
		t.Fatal("empty mutation note must fail")
	}
}

func TestWriteImmutableVerifyAndTamperDetection(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	gt, mutation, _ := CandidateGenotype(1, 2)
	m, data, digest, err := NewManifest(gt, mutation, now)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := WriteImmutableManifest(root, m)
	if err != nil {
		t.Fatal(err)
	}
	wantRel := "generations/evo-g0001/manifest.json"
	if stored.Path != wantRel || stored.SHA256 != digest {
		t.Fatalf("unexpected stored pointer: %+v", stored)
	}
	full := filepath.Join(root, filepath.FromSlash(wantRel))
	onDisk, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, data) {
		t.Fatal("manifest bytes differ from canonical output")
	}
	sidecar, err := os.ReadFile(filepath.Join(filepath.Dir(full), "manifest.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if string(sidecar) != digest+"  manifest.json\n" {
		t.Fatalf("unexpected checksum sidecar %q", sidecar)
	}
	// Idempotent write of identical immutable content is allowed.
	storedAgain, err := WriteImmutableManifest(root, m)
	if err != nil || storedAgain.SHA256 != digest {
		t.Fatalf("identical rewrite should be idempotent: %+v, %v", storedAgain, err)
	}
	// Different content at the same generation path is an immutability error.
	changed, _, _, err := NewManifest(gt, mutation, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteImmutableManifest(root, changed); err == nil || !strings.Contains(err.Error(), "immutability") {
		t.Fatalf("expected immutability violation, got %v", err)
	}
	verified, err := VerifyManifest(root, wantRel, digest)
	if err != nil {
		t.Fatal(err)
	}
	if verified.GenerationID != "evo-g0001" || verified.GenotypeSHA256 != m.GenotypeSHA256 {
		t.Fatalf("verified manifest mismatch: %+v", verified)
	}
	if _, err := VerifyManifest(root, wantRel, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("wrong expected digest should fail: %v", err)
	}
	if _, err := VerifyManifest(root, "../outside", digest); err == nil {
		t.Fatal("path traversal must fail")
	}

	// Flip one byte in the read-only manifest. The state-side expected digest
	// no longer matches, so verification fails closed.
	if err := os.Chmod(full, 0o644); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte(`"heartbeat_seconds":30`), []byte(`"heartbeat_seconds":31`), 1)
	if bytes.Equal(tampered, data) {
		t.Fatal("test setup failed to alter manifest")
	}
	if err := os.WriteFile(full, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(root, wantRel, digest); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("tampered manifest should fail sha check: %v", err)
	}
	// Restore the bytes but corrupt the checksum sidecar; verification must
	// still fail because both checks are required.
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	checksumPath := filepath.Join(filepath.Dir(full), "manifest.sha256")
	if err := os.Chmod(checksumPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checksumPath, []byte(strings.Repeat("a", 64)+"  manifest.json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(root, wantRel, digest); err == nil || !strings.Contains(err.Error(), "sidecar") {
		t.Fatalf("tampered sidecar should fail: %v", err)
	}
}

func TestDecodeManifestStrictRejectsUnknownAndTrailing(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	gt := BaselineGenotype()
	_, data, _, err := NewManifest(gt, "baseline", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeManifestStrict(data); err != nil {
		t.Fatalf("valid manifest decode failed: %v", err)
	}
	unknown := bytes.Replace(data, []byte(`"mode":"dry-run"`), []byte(`"mode":"dry-run","signature":"fake"`), 1)
	if _, err := DecodeManifestStrict(unknown); err == nil {
		t.Fatal("unknown manifest field accepted")
	}
	if _, err := DecodeManifestStrict(append(append([]byte{}, data...), []byte(` {}`)...)); err == nil {
		t.Fatal("trailing manifest JSON accepted")
	}
	pretty := bytes.Replace(data, []byte(`"build_status":"not_executed"`), []byte(`"build_status": "not_executed"`), 1)
	if _, err := DecodeManifestStrict(pretty); err != nil {
		// Whitespace is semantically accepted by the decoder; VerifyManifest
		// is the layer that insists on exact canonical bytes for hashing.
		t.Fatalf("unexpected strict decode error for whitespace variant: %v", err)
	}
}
