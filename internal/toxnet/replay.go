package toxnet

import (
	"sync"
	"time"
)

// replayCache is a bounded, in-memory reservation table. Begin atomically
// claims a key for ttl; a second Begin for the same live key returns false.
// Expired entries are purged so expired ids do not consume capacity forever.
type replayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	max     int
}

func newReplayCache(maxEntries int) *replayCache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxReplayEntries
	}
	return &replayCache{entries: make(map[string]time.Time), max: maxEntries}
}

// Begin returns true exactly once for a key while its reservation is live.
// The comparison uses the supplied time (which carries a monotonic reading when
// it comes from time.Now), so wall-clock jumps cannot extend the window.
func (c *replayCache) Begin(key string, ttl time.Duration, now time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
	if exp, ok := c.entries[key]; ok && now.Before(exp) {
		return false
	}
	if len(c.entries) >= c.max {
		// Evict the entry that expires first. This keeps the table bounded even
		// under a flood of unique envelope ids.
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, exp := range c.entries {
			if first || exp.Before(oldestExp) {
				oldestKey, oldestExp, first = k, exp, false
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = now.Add(ttl)
	return true
}
