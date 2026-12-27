package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	p := Params{Time: 1, Memory: 1024, Threads: 1, KeyLen: 32, SaltLen: 16}
	h1, err := HashPassword("CorrectHorse#Battery", &p)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	h2, err := HashPassword("CorrectHorse#Battery", &p)
	if err != nil {
		t.Fatalf("hash2: %v", err)
	}
	if h1 == h2 {
		t.Fatal("hash must use a random salt")
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("unexpected encoding: %s", h1)
	}
	if strings.Contains(h1, "CorrectHorse") {
		t.Fatal("hash leaks the password")
	}
	ok, err := VerifyPassword("CorrectHorse#Battery", h1)
	if err != nil || !ok {
		t.Fatalf("verify good: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong", h1)
	if err != nil || ok {
		t.Fatalf("verify bad: ok=%v err=%v", ok, err)
	}
	if _, err := HashPassword("", &p); err == nil {
		t.Fatal("empty password should be rejected")
	}
	if _, err := VerifyPassword("x", "not-a-hash"); err == nil {
		t.Fatal("malformed hash should error")
	}
}

func TestTokenAndHMAC(t *testing.T) {
	tok, err := NewToken(32)
	if err != nil || len(tok) < 32 {
		t.Fatalf("token: %q %v", tok, err)
	}
	if HashToken(tok) == tok || len(HashToken(tok)) != 64 {
		t.Fatalf("token hash malformed")
	}
	suffix, err := NewNonce(32)
	if err != nil || len(suffix) != 64 {
		t.Fatalf("nonce: %q %v", suffix, err)
	}
	got := ComputeBotHMAC("secret", "aa", "bb", "sid", "agent-1")
	if len(got) != 64 {
		t.Fatalf("hmac length=%d", len(got))
	}
	if !VerifyBotHMAC("secret", "aa", "bb", "sid", "agent-1", got) {
		t.Fatal("valid HMAC rejected")
	}
	if VerifyBotHMAC("other", "aa", "bb", "sid", "agent-1", got) {
		t.Fatal("HMAC with wrong secret accepted")
	}
	if VerifyBotHMAC("secret", "aa", "bb", "sid", "agent-2", got) {
		t.Fatal("HMAC bound to wrong agent accepted")
	}
	if got[:10] != ComputeBotHMAC("secret", "aa", "bb", "sid", "agent-1")[:10] {
		t.Fatal("HMAC not deterministic")
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewRateLimiterWithClock(1, 2, func() time.Time { return now })
	if !l.Allow("a") || !l.Allow("a") {
		t.Fatal("burst should allow two events")
	}
	if l.Allow("a") {
		t.Fatal("third immediate event should be denied")
	}
	if !l.Allow("b") {
		t.Fatal("different key should have its own bucket")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") {
		t.Fatal("refilled token should be allowed")
	}
	now = now.Add(time.Hour)
	if !l.Allow("a") {
		t.Fatal("refilled bucket should allow after an hour")
	}
	l.Cleanup(time.Minute)
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n != 1 {
		t.Fatalf("cleanup left %d buckets", n)
	}
}
