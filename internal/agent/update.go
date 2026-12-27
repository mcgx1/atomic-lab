package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type updatePayload struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	Filename  string `json:"filename,omitempty"`
}

func updateError(code, msg string) (string, string, json.RawMessage) {
	out, _ := json.Marshal(map[string]any{"error": msg, "code": code})
	return "error", code, out
}

// updateTask downloads a signed artifact, verifies SHA-256 + Ed25519 signature,
// and stages it in UpdateStagingDir. It deliberately does not hot-swap the
// running binary; replacement is left to the lab operator.
func (a *Agent) updateTask(ctx context.Context, raw json.RawMessage) (string, string, json.RawMessage) {
	pubHex := strings.TrimSpace(a.cfg.UpdatePublicKeyHex)
	if len(pubHex) != 64 {
		return updateError("ERR_UPDATE_NOT_CONFIGURED", "agent UpdatePublicKeyHex is not configured")
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return updateError("ERR_UPDATE_NOT_CONFIGURED", "invalid UpdatePublicKeyHex")
	}
	var spec updatePayload
	if err := json.Unmarshal(raw, &spec); err != nil {
		return updateError("ERR_INVALID_PAYLOAD", "invalid update payload JSON")
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(spec.SHA256))
	if len(expectedSHA) != 64 {
		return updateError("ERR_INVALID_PAYLOAD", "sha256 must be 64 hex characters")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(spec.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return updateError("ERR_UPDATE_SIGNATURE", "invalid ed25519 signature encoding")
	}
	u, err := url.Parse(spec.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return updateError("ERR_INVALID_PAYLOAD", "update url must be http(s)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return updateError("ERR_UPDATE_DOWNLOAD", err.Error())
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return updateError("ERR_UPDATE_DOWNLOAD", err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return updateError("ERR_UPDATE_DOWNLOAD", fmt.Sprintf("download status=%d", resp.StatusCode))
	}
	const maxUpdate = 32 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpdate+1))
	if err != nil {
		return updateError("ERR_UPDATE_DOWNLOAD", err.Error())
	}
	if len(data) > maxUpdate {
		return updateError("ERR_UPDATE_TOO_LARGE", "update exceeds 32 MiB lab limit")
	}
	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return updateError("ERR_UPDATE_DIGEST", "sha256 mismatch")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), data, sig) {
		return updateError("ERR_UPDATE_SIGNATURE", "ed25519 signature verification failed")
	}
	dir := a.cfg.UpdateStagingDir
	if dir == "" {
		created, err := os.MkdirTemp("", "atomic-lab-updates-*")
		if err != nil {
			return updateError("ERR_UPDATE_STAGE", err.Error())
		}
		dir = created
	}
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return updateError("ERR_UPDATE_STAGE", "staging path is not a real directory (symlink rejected)")
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return updateError("ERR_UPDATE_STAGE", err.Error())
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return updateError("ERR_UPDATE_STAGE", "staging directory validation failed")
		}
	} else {
		return updateError("ERR_UPDATE_STAGE", err.Error())
	}
	name := spec.Filename
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		name = "staged-" + actualSHA[:12] + ".bin"
	}
	finalPath := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return updateError("ERR_UPDATE_STAGE", err.Error())
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return updateError("ERR_UPDATE_STAGE", err.Error())
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return updateError("ERR_UPDATE_STAGE", err.Error())
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return updateError("ERR_UPDATE_STAGE", err.Error())
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return updateError("ERR_UPDATE_STAGE", err.Error())
	}
	out, _ := json.Marshal(map[string]any{
		"staged_path": finalPath, "sha256": actualSHA, "size": len(data),
		"signature_verified": true, "note": "staged only; running binary was not replaced (operator-controlled rollout)",
	})
	return "ok", "", out
}
