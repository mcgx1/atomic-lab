package propagation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"atomic-lab/internal/propagation/exploit"
)

// Artifact is a lab payload binary with its expected digest.
type Artifact struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	GOOS    string `json:"goos,omitempty"`
	GOARCH  string `json:"goarch,omitempty"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Data    []byte `json:"-"`
}

// NewArtifact builds an Artifact and computes its SHA-256.
func NewArtifact(id, version, goos, goarch string, data []byte) Artifact {
	sum := sha256.Sum256(data)
	return Artifact{ID: id, Version: version, GOOS: goos, GOARCH: goarch, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Data: append([]byte(nil), data...)}
}

// LoadArtifact reads a file and computes its digest.
func LoadArtifact(path, id, version, goos, goarch string) (Artifact, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Artifact{}, fmt.Errorf("propagation: read artifact: %w", err)
	}
	if id == "" {
		id = path
	}
	return NewArtifact(id, version, goos, goarch, data), nil
}

// Validate checks the artifact's size and digest against its data.
func (a Artifact) Validate() error {
	if len(a.Data) == 0 {
		return errors.New("propagation: artifact data is empty")
	}
	if a.Size != 0 && int64(len(a.Data)) != a.Size {
		return fmt.Errorf("propagation: artifact size mismatch: declared %d actual %d", a.Size, len(a.Data))
	}
	sum := sha256.Sum256(a.Data)
	got := hex.EncodeToString(sum[:])
	if a.SHA256 == "" || subtle.ConstantTimeCompare([]byte(strings.ToLower(a.SHA256)), []byte(got)) != 1 {
		return errors.New("propagation: artifact sha256 mismatch")
	}
	return nil
}

// DeliveryResult describes a completed upload+verify+start sequence.
type DeliveryResult struct {
	Path       string
	Verified   bool
	Started    bool
	UploadedBy int
	Elapsed    time.Duration
}

func randomRemoteName() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("/tmp/.atomic-%d", time.Now().UnixNano())
	}
	return "/tmp/.atomic-" + hex.EncodeToString(b)
}

func looksLikeSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Deliver uploads artifact to remotePath with mode, verifies the remote
// sha256sum, then starts it detached with nohup. On verification/start failure
// it removes only the file it uploaded.
func Deliver(ctx context.Context, exec exploit.Executor, artifact Artifact, remotePath string, mode fs.FileMode) (*DeliveryResult, error) {
	if exec == nil {
		return nil, errors.New("propagation: nil executor")
	}
	if err := artifact.Validate(); err != nil {
		return nil, err
	}
	if remotePath == "" {
		remotePath = randomRemoteName()
	}
	if !strings.HasPrefix(remotePath, "/") {
		return nil, errors.New("propagation: remote path must be absolute")
	}
	if mode == 0 {
		mode = 0o700
	}
	start := time.Now()
	res := &DeliveryResult{Path: remotePath}
	cleanup := func() {
		_, _, _ = exec.Run(context.Background(), "rm -f -- "+shellQuote(remotePath), 3*time.Second)
	}
	if err := exec.Upload(ctx, bytes.NewReader(artifact.Data), remotePath, mode); err != nil {
		cleanup()
		return nil, fmt.Errorf("delivery: upload: %w", err)
	}
	out, code, err := exec.Run(ctx, "sha256sum -- "+shellQuote(remotePath), 5*time.Second)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("delivery: remote sha256sum: %w", err)
	}
	if code != 0 {
		cleanup()
		return nil, fmt.Errorf("delivery: remote sha256sum exit=%d", code)
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) == 0 || !looksLikeSHA256(fields[0]) {
		cleanup()
		return nil, errors.New("delivery: remote sha256sum output malformed")
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(fields[0])), []byte(strings.ToLower(artifact.SHA256))) != 1 {
		cleanup()
		return nil, errors.New("delivery: remote digest mismatch")
	}
	res.Verified = true
	startCmd := fmt.Sprintf("nohup %s >/dev/null 2>&1 & echo $!", shellQuote(remotePath))
	out, code, err = exec.Run(ctx, startCmd, 5*time.Second)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("delivery: start: %w", err)
	}
	if code != 0 {
		cleanup()
		return nil, fmt.Errorf("delivery: start exit=%d output=%q", code, strings.TrimSpace(out))
	}
	res.Started = true
	res.Elapsed = time.Since(start)
	return res, nil
}
