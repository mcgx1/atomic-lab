package evolution

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	ManifestSchema      = "atomic.evolution.generation.manifest/v1"
	ManifestModeDryRun  = "dry-run"
	BuildStatusNotBuilt = "not_executed"
)

// Manifest is the immutable, content-addressed record of a planned
// generation. Its SHA-256 is computed over the exact canonical JSON bytes
// returned by CanonicalJSON; the digest lives in state and in manifest.sha256,
// never inside the hashed bytes itself.
//
// A manifest is metadata only. There is deliberately no artifact hash or
// claimed binary: no build, enrollment provisioning or task submission occurs.
type Manifest struct {
	Schema             string   `json:"schema"`
	GenerationID       string   `json:"generation_id"`
	Ordinal            int      `json:"ordinal"`
	ParentGenerationID string   `json:"parent_generation_id"`
	Genotype           Genotype `json:"genotype"`
	GenotypeSHA256     string   `json:"genotype_sha256"`
	Mutation           string   `json:"mutation"`
	CreatedAt          string   `json:"created_at"`
	Mode               string   `json:"mode"`
	BuildStatus        string   `json:"build_status"`
}

func (m Manifest) normalized() Manifest {
	m.Genotype = m.Genotype.Normalize()
	return m
}

// NewManifest builds and self-checks a dry-run manifest for a genotype.
func NewManifest(gt Genotype, mutation string, createdAt time.Time) (Manifest, []byte, string, error) {
	gt = gt.Normalize()
	if err := gt.Validate(); err != nil {
		return Manifest{}, nil, "", err
	}
	if mutation == "" || len(mutation) > 512 {
		return Manifest{}, nil, "", errors.New("manifest: mutation must be a short, non-empty audit note")
	}
	genotypeSHA, err := gt.SHA256Hex()
	if err != nil {
		return Manifest{}, nil, "", err
	}
	m := Manifest{
		Schema:             ManifestSchema,
		GenerationID:       gt.GenerationID,
		Ordinal:            gt.Ordinal,
		ParentGenerationID: gt.ParentGenerationID,
		Genotype:           gt,
		GenotypeSHA256:     genotypeSHA,
		Mutation:           mutation,
		CreatedAt:          createdAt.UTC().Format(time.RFC3339Nano),
		Mode:               ManifestModeDryRun,
		BuildStatus:        BuildStatusNotBuilt,
	}
	data, digest, err := m.canonicalBytes()
	if err != nil {
		return Manifest{}, nil, "", err
	}
	return m, data, digest, nil
}

func (m Manifest) Validate() error {
	m = m.normalized()
	if m.Schema != ManifestSchema {
		return fmt.Errorf("manifest: unsupported schema %q", m.Schema)
	}
	if err := m.Genotype.Validate(); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if m.GenerationID != m.Genotype.GenerationID || m.Ordinal != m.Genotype.Ordinal || m.ParentGenerationID != m.Genotype.ParentGenerationID {
		return errors.New("manifest: identity fields disagree with genotype")
	}
	wantGenotypeSHA, err := m.Genotype.SHA256Hex()
	if err != nil {
		return err
	}
	if m.GenotypeSHA256 != wantGenotypeSHA {
		return errors.New("manifest: genotype_sha256 mismatch")
	}
	if _, err := time.Parse(time.RFC3339Nano, m.CreatedAt); err != nil {
		return errors.New("manifest: created_at must be RFC3339")
	}
	if m.Mode != ManifestModeDryRun {
		return fmt.Errorf("manifest: mode must be %q", ManifestModeDryRun)
	}
	if m.BuildStatus != BuildStatusNotBuilt {
		return fmt.Errorf("manifest: build_status must be %q in this prototype", BuildStatusNotBuilt)
	}
	return nil
}

func (m Manifest) canonicalBytes() ([]byte, string, error) {
	m = m.normalized()
	if err := m.Validate(); err != nil {
		return nil, "", err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, "", fmt.Errorf("manifest: canonical json: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// CanonicalJSON exposes the exact bytes whose SHA-256 is the manifest digest.
func (m Manifest) CanonicalJSON() ([]byte, string, error) {
	return m.canonicalBytes()
}

func DecodeManifestStrict(data []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("manifest: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Manifest{}, errors.New("manifest: trailing JSON value")
		}
		return Manifest{}, fmt.Errorf("manifest: trailing data: %w", err)
	}
	m = m.normalized()
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// StoredManifest is a verified pointer to files under evolution/generations.
type StoredManifest struct {
	GenerationID string
	Path         string // slash-separated, relative to the evolution root
	SHA256       string
	Manifest     Manifest
}

func manifestRelativePath(generationID string) (string, error) {
	if _, ok := generationOrdinal(generationID); !ok {
		return "", errors.New("manifest: unsafe generation id")
	}
	return filepath.ToSlash(filepath.Join("generations", generationID, "manifest.json")), nil
}

func checksumBytes(digest string) []byte {
	return []byte(digest + "  manifest.json\n")
}

// WriteImmutableManifest writes manifest.json and manifest.sha256 with
// exclusive-create semantics and read-only permissions. Repeating the same
// content is idempotent (and checks the checksum sidecar); any different
// content at an existing generation path is an immutability violation.
func WriteImmutableManifest(root string, m Manifest) (StoredManifest, error) {
	m = m.normalized()
	data, digest, err := m.canonicalBytes()
	if err != nil {
		return StoredManifest{}, err
	}
	rel, err := manifestRelativePath(m.GenerationID)
	if err != nil {
		return StoredManifest{}, err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return StoredManifest{}, fmt.Errorf("manifest: create directory: %w", err)
	}
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err == nil {
		if _, werr := f.Write(data); werr != nil {
			_ = f.Close()
			_ = os.Chmod(full, 0o644)
			_ = os.Remove(full)
			return StoredManifest{}, fmt.Errorf("manifest: write: %w", werr)
		}
		if serr := f.Sync(); serr != nil {
			_ = f.Close()
			_ = os.Chmod(full, 0o644)
			_ = os.Remove(full)
			return StoredManifest{}, fmt.Errorf("manifest: sync: %w", serr)
		}
		if cerr := f.Close(); cerr != nil {
			_ = os.Chmod(full, 0o644)
			_ = os.Remove(full)
			return StoredManifest{}, fmt.Errorf("manifest: close: %w", cerr)
		}
	} else if os.IsExist(err) {
		existing, rerr := os.ReadFile(full)
		if rerr != nil {
			return StoredManifest{}, fmt.Errorf("manifest: read existing: %w", rerr)
		}
		if !bytes.Equal(existing, data) {
			return StoredManifest{}, fmt.Errorf("manifest: immutability violation for %s", rel)
		}
	} else {
		return StoredManifest{}, fmt.Errorf("manifest: create: %w", err)
	}
	checksumPath := filepath.Join(dir, "manifest.sha256")
	want := checksumBytes(digest)
	cf, cerr := os.OpenFile(checksumPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if cerr == nil {
		if _, werr := cf.Write(want); werr != nil {
			_ = cf.Close()
			_ = os.Chmod(checksumPath, 0o644)
			_ = os.Remove(checksumPath)
			return StoredManifest{}, fmt.Errorf("manifest: write checksum: %w", werr)
		}
		if err := cf.Close(); err != nil {
			return StoredManifest{}, fmt.Errorf("manifest: close checksum: %w", err)
		}
	} else if os.IsExist(cerr) {
		have, rerr := os.ReadFile(checksumPath)
		if rerr != nil {
			return StoredManifest{}, fmt.Errorf("manifest: read checksum: %w", rerr)
		}
		if !bytes.Equal(have, want) {
			return StoredManifest{}, fmt.Errorf("manifest: checksum sidecar mismatch for %s", rel)
		}
	} else {
		return StoredManifest{}, fmt.Errorf("manifest: create checksum: %w", cerr)
	}
	return StoredManifest{GenerationID: m.GenerationID, Path: rel, SHA256: digest, Manifest: m}, nil
}

// VerifyManifest re-hashes the stored bytes, checks the sidecar, enforces
// canonical JSON and validates all manifest fields.
func VerifyManifest(root, relPath, expectedSHA string) (Manifest, error) {
	if relPath == "" || filepath.IsAbs(relPath) {
		return Manifest{}, errors.New("manifest: path must be relative")
	}
	clean := filepath.Clean(filepath.FromSlash(relPath))
	if clean == ".." || len(clean) >= 3 && clean[:3] == ".."+string(filepath.Separator) {
		return Manifest{}, errors.New("manifest: path escapes evolution root")
	}
	full := filepath.Join(root, clean)
	data, err := os.ReadFile(full)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: read %s: %w", relPath, err)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if expectedSHA == "" || digest != expectedSHA {
		return Manifest{}, fmt.Errorf("manifest: sha256 mismatch for %s", relPath)
	}
	m, err := DecodeManifestStrict(data)
	if err != nil {
		return Manifest{}, err
	}
	canonical, canonicalDigest, err := m.canonicalBytes()
	if err != nil {
		return Manifest{}, err
	}
	if canonicalDigest != digest || !bytes.Equal(canonical, data) {
		return Manifest{}, fmt.Errorf("manifest: %s is not canonical JSON", relPath)
	}
	wantRel, err := manifestRelativePath(m.GenerationID)
	if err != nil {
		return Manifest{}, err
	}
	if filepath.ToSlash(filepath.FromSlash(wantRel)) != relPath {
		return Manifest{}, fmt.Errorf("manifest: path %s does not match generation %s", relPath, m.GenerationID)
	}
	sidecar, err := os.ReadFile(filepath.Join(filepath.Dir(full), "manifest.sha256"))
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: read checksum sidecar: %w", err)
	}
	if !bytes.Equal(sidecar, checksumBytes(digest)) {
		return Manifest{}, fmt.Errorf("manifest: checksum sidecar mismatch for %s", relPath)
	}
	return m, nil
}
