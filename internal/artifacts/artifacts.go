// Package artifacts implements the C2-side lab artifact store: manifest,
// SHA-256, Ed25519 signatures and one-time short-lived download tokens.
package artifacts

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

var (
	ErrInvalidID   = errors.New("artifacts: invalid artifact id")
	ErrNotFound    = errors.New("artifacts: not found")
	ErrSignature   = errors.New("artifacts: signature verification failed")
	ErrDigest      = errors.New("artifacts: digest mismatch")
	ErrNoPublicKey = errors.New("artifacts: no public key configured")
)

type Entry struct {
	ID        string `json:"id"`
	Version   string `json:"version,omitempty"`
	GOOS      string `json:"goos,omitempty"`
	GOARCH    string `json:"goarch,omitempty"`
	Filename  string `json:"filename"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"ed25519_signature,omitempty"`
}

type Manifest struct {
	Version   int     `json:"version"`
	Artifacts []Entry `json:"artifacts"`
}

// Store is a directory of artifact blobs with manifest.json.
type Store struct {
	dir  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	mu   sync.RWMutex
}

// NewStore opens/creates dir. priv is required for Put; pub is required for verification.
func NewStore(dir string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("artifacts: empty directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, pub: pub, priv: priv}, nil
}

func (s *Store) manifestPath() string { return filepath.Join(s.dir, "manifest.json") }

func (s *Store) loadManifestLocked() (*Manifest, error) {
	data, err := os.ReadFile(s.manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		return &Manifest{Version: 1, Artifacts: []Entry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("artifacts: parse manifest: %w", err)
	}
	if m.Version == 0 {
		m.Version = 1
	}
	return &m, nil
}

func (s *Store) saveManifestLocked(m *Manifest) error {
	sort.Slice(m.Artifacts, func(i, j int) bool { return m.Artifacts[i].ID < m.Artifacts[j].ID })
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.manifestPath()), ".manifest-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.manifestPath()); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func signingPayload(e Entry) []byte {
	// v2 canonical JSON encoding avoids newline field-boundary ambiguity.
	type signed struct {
		V        string `json:"v"`
		ID       string `json:"id"`
		Version  string `json:"version"`
		GOOS     string `json:"goos"`
		GOARCH   string `json:"goarch"`
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
		Size     int64  `json:"size"`
	}
	b, _ := json.Marshal(signed{V: "atomic-artifact-v2", ID: e.ID, Version: e.Version, GOOS: e.GOOS, GOARCH: e.GOARCH, Filename: e.Filename, SHA256: strings.ToLower(e.SHA256), Size: e.Size})
	return b
}

func (s *Store) sign(e Entry) (string, error) {
	if len(s.priv) != ed25519.PrivateKeySize {
		return "", errors.New("artifacts: private key not configured")
	}
	return hex.EncodeToString(ed25519.Sign(s.priv, signingPayload(e))), nil
}

// VerifySignature verifies Entry's Ed25519 signature with the store's public key.
func (s *Store) VerifySignature(e Entry) error {
	return VerifySignatureWithKey(s.pub, e)
}

// VerifySignatureWithKey verifies Entry's signature with pub.
func VerifySignatureWithKey(pub ed25519.PublicKey, e Entry) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrNoPublicKey
	}
	sig, err := hex.DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrSignature
	}
	if !ed25519.Verify(pub, signingPayload(e), sig) {
		return ErrSignature
	}
	return nil
}

// VerifyData checks digest, size, filename safety and signature.
func (s *Store) VerifyData(e Entry, data []byte) error {
	return VerifyDataWithKey(s.pub, e, data)
}

// VerifyDataWithKey checks digest, size, filename safety and signature with pub.
func VerifyDataWithKey(pub ed25519.PublicKey, e Entry, data []byte) error {
	if e.Filename == "" || filepath.Base(e.Filename) != e.Filename {
		return ErrInvalidID
	}
	if int64(len(data)) != e.Size {
		return ErrDigest
	}
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(e.SHA256)), []byte(hex.EncodeToString(sum[:]))) != 1 {
		return ErrDigest
	}
	return VerifySignatureWithKey(pub, e)
}

// Put writes artifact data, computes manifest entry, signs and saves manifest.
func (s *Store) Put(id, version, goos, goarch string, data []byte) (*Entry, error) {
	if !idRE.MatchString(id) {
		return nil, ErrInvalidID
	}
	if len(data) == 0 {
		return nil, errors.New("artifacts: empty artifact data")
	}
	if len(s.priv) != ed25519.PrivateKeySize {
		return nil, errors.New("artifacts: private key not configured")
	}
	sum := sha256.Sum256(data)
	e := Entry{ID: id, Version: version, GOOS: goos, GOARCH: goarch, Filename: id + ".bin", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	sig, err := s.sign(e)
	if err != nil {
		return nil, err
	}
	e.Signature = sig
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.WriteFile(filepath.Join(s.dir, e.Filename), data, 0o644); err != nil {
		return nil, err
	}
	m, err := s.loadManifestLocked()
	if err != nil {
		return nil, err
	}
	replaced := false
	for i := range m.Artifacts {
		if m.Artifacts[i].ID == id {
			m.Artifacts[i] = e
			replaced = true
			break
		}
	}
	if !replaced {
		m.Artifacts = append(m.Artifacts, e)
	}
	if err := s.saveManifestLocked(m); err != nil {
		return nil, err
	}
	return &e, nil
}

// List returns all manifest entries sorted by id.
func (s *Store) List() ([]Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, err := s.loadManifestLocked()
	if err != nil {
		return nil, err
	}
	sort.Slice(m.Artifacts, func(i, j int) bool { return m.Artifacts[i].ID < m.Artifacts[j].ID })
	return m.Artifacts, nil
}

// Get returns one entry by id.
func (s *Store) Get(id string) (*Entry, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			e := list[i]
			return &e, nil
		}
	}
	return nil, ErrNotFound
}

// ReadVerified loads the artifact blob and verifies digest/size/signature.
func (s *Store) ReadVerified(id string) ([]byte, *Entry, error) {
	if !idRE.MatchString(id) {
		return nil, nil, ErrInvalidID
	}
	e, err := s.Get(id)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.dir, e.Filename))
	if err != nil {
		return nil, nil, err
	}
	if err := s.VerifyData(*e, data); err != nil {
		return nil, nil, err
	}
	return data, e, nil
}

// GenerateKeyPair creates an Ed25519 key pair.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return pub, priv, err
}

// WriteKeyPair writes hex-encoded public/private key files.
func WriteKeyPair(pubPath, privPath string, pub ed25519.PublicKey, priv ed25519.PrivateKey) error {
	if dir := filepath.Dir(pubPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if dir := filepath.Dir(privPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return err
	}
	return os.WriteFile(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600)
}

// LoadPublicKey reads a hex public key file.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("artifacts: invalid public key file")
	}
	return ed25519.PublicKey(b), nil
}

// LoadPrivateKey reads a hex private key file.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("artifacts: invalid private key file")
	}
	return ed25519.PrivateKey(b), nil
}
