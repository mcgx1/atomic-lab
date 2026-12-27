package auth

import (
	"sync"
	"time"
)

// RateLimiter is a per-key token bucket. It is safe for concurrent use.
type RateLimiter struct {
	mu          sync.Mutex
	rate        float64 // tokens per second
	burst       float64
	buckets     map[string]*bucket
	now         func() time.Time
	lastCleanup time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter creates a limiter with ratePerSec refill and burst capacity.
func NewRateLimiter(ratePerSec, burst float64) *RateLimiter {
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &RateLimiter{
		rate:    ratePerSec,
		burst:   burst,
		buckets: make(map[string]*bucket),
		now:     time.Now,
	}
}

// NewRateLimiterWithClock is intended for deterministic tests.
func NewRateLimiterWithClock(ratePerSec, burst float64, now func() time.Time) *RateLimiter {
	l := NewRateLimiter(ratePerSec, burst)
	if now != nil {
		l.now = now
	}
	return l
}

// Allow reports whether one event is permitted for key.
func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// Opportunistic cleanup prevents unbounded bucket growth when clients use
	// many distinct keys/IPs. Keep it cheap: at most every 5 minutes or when
	// the map becomes large.
	if len(l.buckets) > 1024 || now.Sub(l.lastCleanup) > 5*time.Minute {
		cutoff := now.Add(-10 * time.Minute)
		for k, b := range l.buckets {
			if b.last.Before(cutoff) {
				delete(l.buckets, k)
			}
		}
		l.lastCleanup = now
	}
	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// Cleanup removes buckets idle longer than maxIdle.
func (l *RateLimiter) Cleanup(maxIdle time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := l.now().Add(-maxIdle)
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}
