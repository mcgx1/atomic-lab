package toxnet

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplayCacheTTL(t *testing.T) {
	c := newReplayCache(8)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !c.Begin("k", 10*time.Minute, t0) {
		t.Fatal("first claim was denied")
	}
	if c.Begin("k", 10*time.Minute, t0) {
		t.Fatal("immediate replay was allowed")
	}
	if c.Begin("k", 10*time.Minute, t0.Add(9*time.Minute)) {
		t.Fatal("replay inside TTL was allowed")
	}
	if !c.Begin("k", 10*time.Minute, t0.Add(10*time.Minute)) {
		t.Fatal("claim at TTL expiry should be allowed")
	}
	if c.Begin("k", 10*time.Minute, t0.Add(10*time.Minute)) {
		t.Fatal("replay after re-claim was allowed")
	}
}

func TestReplayCacheBoundedEviction(t *testing.T) {
	c := newReplayCache(2)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !c.Begin("a", time.Minute, t0) || !c.Begin("b", 2*time.Minute, t0) {
		t.Fatal("initial claims denied")
	}
	if !c.Begin("c", 3*time.Minute, t0) {
		t.Fatal("third claim denied at capacity")
	}
	if c.Begin("c", 3*time.Minute, t0) {
		t.Fatal("live newest entry was not retained")
	}
	// "a" had the earliest expiry and was evicted, so it can be claimed again
	// (which evicts "b", the next earliest).
	if !c.Begin("a", time.Minute, t0) {
		t.Fatal("evicted key was not claimable again")
	}
	if c.Begin("c", 3*time.Minute, t0) {
		t.Fatal("live entry c was unexpectedly evicted")
	}
}

func TestReplayCacheExpiredEntriesDoNotEvictLive(t *testing.T) {
	c := newReplayCache(2)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !c.Begin("old", time.Second, t0) {
		t.Fatal("old claim denied")
	}
	t1 := t0.Add(2 * time.Second)
	if !c.Begin("one", 10*time.Minute, t1) || !c.Begin("two", 10*time.Minute, t1) {
		t.Fatal("live claims denied after expired entry should have been purged")
	}
	if c.Begin("one", 10*time.Minute, t1.Add(time.Minute)) {
		t.Fatal("live entry one was evicted")
	}
	if c.Begin("two", 10*time.Minute, t1.Add(time.Minute)) {
		t.Fatal("live entry two was evicted")
	}
}

func TestReplayCacheConcurrentBeginIsAtomic(t *testing.T) {
	c := newReplayCache(1024)
	now := time.Now()
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Begin("same", time.Minute, now) {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("Begin wins=%d, want exactly 1", wins.Load())
	}
}
