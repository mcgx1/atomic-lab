// Package rendezvous implements a signed, expiring C2 endpoint bundle so an
// agent can fail over between multiple pinned C2 endpoints without weakening
// transport authentication. A bundle is an ed25519-signed JSON payload; each
// endpoint carries its own TLS SPKI pin.
package rendezvous

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	BundleVersion    = 1
	maxBundleBytes   = 64 << 10
	maxEndpoints     = 32
	maxEndpointName  = 64
	maxEndpointAddr  = 255
	maxClockSkewSecs = 60
)

// Endpoint is one C2 listener. Lower Priority values are tried first.
type Endpoint struct {
	Name     string `json:"name,omitempty"`
	Address  string `json:"address"`
	Priority int    `json:"priority,omitempty"`
	SPKIPin  string `json:"spki_pin"`
}

// Bundle is the signed payload listing ordered C2 endpoints.
type Bundle struct {
	Version   int        `json:"version"`
	Epoch     uint64     `json:"epoch"`
	NotAfter  int64      `json:"not_after"`
	Endpoints []Endpoint `json:"endpoints"`
}

type envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// GenerateKey returns a fresh ed25519 keypair for signing endpoint bundles.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("rendezvous: generate key: %w", err)
	}
	return pub, priv, nil
}

// PublicKeyHex encodes an ed25519 public key as lowercase hex.
func PublicKeyHex(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) }

// ParsePublicKeyHex parses a 64-hex-character ed25519 public key.
func ParsePublicKeyHex(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("rendezvous: public key must be 64 hex chars (ed25519)")
	}
	return ed25519.PublicKey(raw), nil
}

func validateBundle(b *Bundle, now time.Time) error {
	if b == nil {
		return errors.New("rendezvous: nil bundle")
	}
	if b.Version != BundleVersion {
		return fmt.Errorf("rendezvous: unsupported bundle version %d", b.Version)
	}
	if b.NotAfter <= 0 || now.Unix() > b.NotAfter+maxClockSkewSecs {
		return fmt.Errorf("rendezvous: bundle expired at %d", b.NotAfter)
	}
	if len(b.Endpoints) == 0 {
		return errors.New("rendezvous: bundle has no endpoints")
	}
	if len(b.Endpoints) > maxEndpoints {
		return fmt.Errorf("rendezvous: too many endpoints (%d > %d)", len(b.Endpoints), maxEndpoints)
	}
	seenAddr := map[string]bool{}
	for i := range b.Endpoints {
		e := &b.Endpoints[i]
		e.Address = strings.TrimSpace(e.Address)
		e.SPKIPin = strings.ToLower(strings.TrimSpace(e.SPKIPin))
		if e.Address == "" || len(e.Address) > maxEndpointAddr || strings.ContainsAny(e.Address, " \t\r\n/") {
			return fmt.Errorf("rendezvous: endpoint %d has invalid address", i)
		}
		if len(e.Name) > maxEndpointName {
			return fmt.Errorf("rendezvous: endpoint %d name too long", i)
		}
		if len(e.SPKIPin) != 64 {
			return fmt.Errorf("rendezvous: endpoint %d spki_pin must be 64 hex chars", i)
		}
		if _, err := hex.DecodeString(e.SPKIPin); err != nil {
			return fmt.Errorf("rendezvous: endpoint %d spki_pin is not hex", i)
		}
		if e.Priority < 0 {
			return fmt.Errorf("rendezvous: endpoint %d has negative priority", i)
		}
		if seenAddr[e.Address+"|"+e.SPKIPin] {
			return fmt.Errorf("rendezvous: duplicate endpoint %d", i)
		}
		seenAddr[e.Address+"|"+e.SPKIPin] = true
	}
	return nil
}

// SignBundle validates and signs b, returning the envelope JSON bytes that
// VerifyBundle accepts.
func SignBundle(priv ed25519.PrivateKey, b Bundle) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("rendezvous: invalid private key")
	}
	// Structural validation with a permissive clock: NotAfter in the past is
	// allowed at signing time (it will be rejected by VerifyBundle).
	probe := b
	probe.NotAfter = time.Now().Unix() + 1
	if b.NotAfter <= 0 {
		return nil, errors.New("rendezvous: positive not_after required")
	}
	for i := range b.Endpoints {
		e := &b.Endpoints[i]
		e.Address = strings.TrimSpace(e.Address)
		e.SPKIPin = strings.ToLower(strings.TrimSpace(e.SPKIPin))
	}
	if err := validateBundle(&probe, time.Unix(0, 0)); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, payload)
	env := envelope{Payload: base64.RawStdEncoding.EncodeToString(payload), Signature: base64.RawStdEncoding.EncodeToString(sig)}
	return json.Marshal(env)
}

// VerifyBundle verifies the envelope signature and expiry at now and returns
// the bundle with normalized endpoints sorted by priority (stable by name).
func VerifyBundle(pub ed25519.PublicKey, data []byte, now time.Time) (*Bundle, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("rendezvous: invalid public key")
	}
	if len(data) == 0 || len(data) > maxBundleBytes {
		return nil, errors.New("rendezvous: empty or oversized bundle")
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("rendezvous: decode envelope: %w", err)
	}
	payload, err := base64.RawStdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("rendezvous: invalid payload encoding")
	}
	sig, err := base64.RawStdEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("rendezvous: invalid signature encoding")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, errors.New("rendezvous: signature verification failed")
	}
	var b Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return nil, fmt.Errorf("rendezvous: decode payload: %w", err)
	}
	if err := validateBundle(&b, now); err != nil {
		return nil, err
	}
	sort.SliceStable(b.Endpoints, func(i, j int) bool {
		if b.Endpoints[i].Priority != b.Endpoints[j].Priority {
			return b.Endpoints[i].Priority < b.Endpoints[j].Priority
		}
		return b.Endpoints[i].Name < b.Endpoints[j].Name
	})
	return &b, nil
}

// LoadVerifiedFile reads a signed bundle file and verifies it at now.
func LoadVerifiedFile(pub ed25519.PublicKey, path string, now time.Time) (*Bundle, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("rendezvous: bundle path required")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: stat bundle: %w", err)
	}
	if st.Size() <= 0 || st.Size() > maxBundleBytes {
		return nil, errors.New("rendezvous: bundle file empty or too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: read bundle: %w", err)
	}
	return VerifyBundle(pub, data, now)
}
