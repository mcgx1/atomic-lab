package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// NewRandomBytes returns n cryptographically-random bytes.
func NewRandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New("auth: non-positive random length")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("auth: rand: %w", err)
	}
	return b, nil
}

// NewToken returns a URL-safe random token with nBytes of entropy.
func NewToken(nBytes int) (string, error) {
	b, err := NewRandomBytes(nBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NewNonce returns a lowercase hex nonce of nBytes random bytes.
func NewNonce(nBytes int) (string, error) {
	b, err := NewRandomBytes(nBytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// HashToken returns the lowercase hex SHA-256 of a token for storage/lookup.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// BotAuthInput builds the canonical message signed by an agent:
// nonceA|nonceS|sessionID|agentID. Nonces are expected to be fixed-length hex.
func BotAuthInput(nonceA, nonceS, sessionID, agentID string) []byte {
	return []byte(nonceA + "|" + nonceS + "|" + sessionID + "|" + agentID)
}

// ComputeBotHMAC returns lowercase hex HMAC-SHA256(enrollSecret, canonical message).
func ComputeBotHMAC(enrollSecret, nonceA, nonceS, sessionID, agentID string) string {
	mac := hmac.New(sha256.New, []byte(enrollSecret))
	mac.Write(BotAuthInput(nonceA, nonceS, sessionID, agentID))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyBotHMAC checks a hex HMAC in constant time.
func VerifyBotHMAC(enrollSecret, nonceA, nonceS, sessionID, agentID, providedHex string) bool {
	expected := ComputeBotHMAC(enrollSecret, nonceA, nonceS, sessionID, agentID)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(providedHex)) == 1
}

// HMACToken computes an HMAC-SHA256 for short-lived download tokens.
func HMACToken(secret []byte, message string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}
