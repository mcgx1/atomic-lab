package artifacts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"
)

type tokenState struct {
	artifactID string
	expiresAt  time.Time
}

// TokenManager issues and consumes one-time download tokens in memory.
type TokenManager struct {
	mu     sync.Mutex
	ttl    time.Duration
	tokens map[string]tokenState
	now    func() time.Time
}

// NewTokenManager creates a manager with default TTL (5 minutes if <= 0).
func NewTokenManager(defaultTTL time.Duration) *TokenManager {
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	return &TokenManager{ttl: defaultTTL, tokens: make(map[string]tokenState), now: time.Now}
}

// NewTokenManagerWithClock is for deterministic tests.
func NewTokenManagerWithClock(defaultTTL time.Duration, now func() time.Time) *TokenManager {
	m := NewTokenManager(defaultTTL)
	if now != nil {
		m.now = now
	}
	return m
}

func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Issue returns a random token bound to artifactID and TTL (<=0 uses default).
func (m *TokenManager) Issue(artifactID string, ttl time.Duration) (string, error) {
	if artifactID == "" || !idRE.MatchString(artifactID) {
		return "", ErrInvalidID
	}
	if ttl <= 0 {
		ttl = m.ttl
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.tokens) > 1024 {
		now := m.now()
		for k, st := range m.tokens {
			if now.After(st.expiresAt) {
				delete(m.tokens, k)
			}
		}
	}
	m.tokens[tokenKey(token)] = tokenState{artifactID: artifactID, expiresAt: m.now().Add(ttl)}
	return token, nil
}

// Consume validates token for artifactID and removes it (one-time use).
// Expired tokens are removed and rejected.
func (m *TokenManager) Consume(token, artifactID string) bool {
	if token == "" || artifactID == "" {
		return false
	}
	key := tokenKey(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.tokens[key]
	if !ok {
		return false
	}
	if m.now().After(st.expiresAt) {
		delete(m.tokens, key)
		return false
	}
	if st.artifactID != artifactID {
		return false
	}
	delete(m.tokens, key)
	return true
}

// Cleanup removes expired tokens.
func (m *TokenManager) Cleanup() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	n := 0
	for k, st := range m.tokens {
		if now.After(st.expiresAt) {
			delete(m.tokens, k)
			n++
		}
	}
	return n
}
