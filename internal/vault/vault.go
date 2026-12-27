// Package vault implements AES-256-GCM envelope encryption for lab secrets
// such as credential profiles.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	KeySize   = 32
	NonceSize = 12
)

var (
	ErrInvalidKey    = errors.New("vault: invalid master key")
	ErrInvalidCipher = errors.New("vault: invalid ciphertext")
	ErrAuthFailed    = errors.New("vault: decryption authentication failed")
)

// Vault wraps an AES-256-GCM AEAD.
type Vault struct {
	aead cipher.AEAD
}

// New creates a vault from a 32-byte master key.
func New(key []byte) (*Vault, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: need %d bytes, got %d", ErrInvalidKey, KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: gcm: %w", err)
	}
	return &Vault{aead: aead}, nil
}

// LoadOrCreateKey loads a raw 32-byte key file or creates a new random key with
// mode 0600. A new random key is generated with crypto/rand.
func LoadOrCreateKey(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("vault: empty key path")
	}
	if data, err := os.ReadFile(path); err == nil {
		if len(data) != KeySize {
			return nil, fmt.Errorf("%w: key file has %d bytes, want %d", ErrInvalidKey, len(data), KeySize)
		}
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("vault: read key: %w", err)
	}
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("vault: generate key: %w", err)
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("vault: mkdir: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			// Another process won the create race: load and validate its key.
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, fmt.Errorf("vault: read concurrently-created key: %w", rerr)
			}
			if len(data) != KeySize {
				return nil, fmt.Errorf("%w: key file has %d bytes, want %d", ErrInvalidKey, len(data), KeySize)
			}
			return data, nil
		}
		return nil, fmt.Errorf("vault: create key: %w", err)
	}
	if _, werr := f.Write(key); werr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("vault: write key: %w", werr)
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("vault: sync key: %w", serr)
	}
	if cerr := f.Close(); cerr != nil {
		return nil, fmt.Errorf("vault: close key: %w", cerr)
	}
	return key, nil
}

// LoadFromEnvOrFile resolves the master key from an environment variable
// containing 64 hex characters, otherwise from/creating keyPath.
func LoadFromEnvOrFile(envVar, keyPath string) (*Vault, error) {
	if envVar != "" {
		if raw := strings.TrimSpace(os.Getenv(envVar)); raw != "" {
			key, err := hex.DecodeString(raw)
			if err != nil {
				return nil, fmt.Errorf("%w: env %s is not hex", ErrInvalidKey, envVar)
			}
			return New(key)
		}
	}
	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	return New(key)
}

// Encrypt returns nonce||ciphertext. A fresh random nonce is used each call.
func (v *Vault) Encrypt(plaintext []byte) ([]byte, error) {
	if v == nil || v.aead == nil {
		return nil, errors.New("vault: nil vault")
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vault: nonce: %w", err)
	}
	out := make([]byte, 0, NonceSize+len(plaintext)+v.aead.Overhead())
	out = append(out, nonce...)
	out = v.aead.Seal(out, nonce, plaintext, nil)
	return out, nil
}

// Decrypt verifies and decrypts nonce||ciphertext.
func (v *Vault) Decrypt(data []byte) ([]byte, error) {
	if v == nil || v.aead == nil {
		return nil, errors.New("vault: nil vault")
	}
	if len(data) < NonceSize+v.aead.Overhead() {
		return nil, ErrInvalidCipher
	}
	nonce := data[:NonceSize]
	ciphertext := data[NonceSize:]
	plain, err := v.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plain, nil
}

// EncryptString encrypts a UTF-8 string.
func (v *Vault) EncryptString(s string) ([]byte, error) { return v.Encrypt([]byte(s)) }

// DecryptString decrypts to a UTF-8 string.
func (v *Vault) DecryptString(data []byte) (string, error) {
	b, err := v.Decrypt(data)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
