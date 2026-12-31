package toxnet

import (
	"math"
	"sync"
	"time"
)

const maxRateBuckets = 1024

// rateBucket is one admin's token bucket. tokens is fractional so refill can
// be continuous; refill is computed lazily using the injected clock.
type rateBucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a bounded, concurrency-safe collection of per-admin token
// buckets keyed by the canonical 32-byte Tox public key.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[[32]byte]*rateBucket
	perMin  float64
	burst   float64
	max     int
	idleTTL time.Duration
}

func newRateLimiter(perMin, burst int) *rateLimiter {
	if perMin <= 0 {
		perMin = DefaultRateLimitPerMin
	}
	if burst <= 0 {
		burst = DefaultRateBurst
	}
	// Time to refill an empty bucket, doubled to decide when a bucket is stale.
	refill := time.Duration(float64(time.Minute) * float64(burst) / float64(perMin))
	idleTTL := 2 * refill
	if idleTTL < 2*time.Minute {
		idleTTL = 2 * time.Minute
	}
	return &rateLimiter{
		buckets: make(map[[32]byte]*rateBucket),
		perMin:  float64(perMin),
		burst:   float64(burst),
		max:     maxRateBuckets,
		idleTTL: idleTTL,
	}
}

// allow consumes one token for key at now. When no token is available it
// returns false and how long until the next token becomes available.
func (l *rateLimiter) allow(key [32]byte, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.max {
			l.evictLocked(now)
		}
		b = &rateBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.last)
		if elapsed > 0 {
			b.tokens += elapsed.Seconds() * l.perMin / 60
			if b.tokens > l.burst {
				b.tokens = l.burst
			}
			b.last = now
		} else if elapsed < 0 {
			// Defensive: a backwards clock must not freeze the bucket forever.
			b.last = now
		}
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return true, 0
	}
	// Round the retry hint up to the next millisecond so the error never
	// promises a retry sooner than the bucket allows.
	waitMs := math.Ceil((1 - b.tokens) * 60000 / l.perMin)
	wait := time.Duration(waitMs) * time.Millisecond
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return false, wait
}

// evictLocked removes stale buckets when the map is full, then falls back to
// evicting the least recently used bucket so the table stays bounded.
func (l *rateLimiter) evictLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.last) >= l.idleTTL {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < l.max {
		return
	}
	var oldestKey [32]byte
	var oldest time.Time
	first := true
	for k, b := range l.buckets {
		if first || b.last.Before(oldest) {
			oldestKey, oldest, first = k, b.last, false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}
