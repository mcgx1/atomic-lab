package stress

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func TestHTTPCacheBusterQueryUnique(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var bad atomic.Int64
	var mu sync.Mutex
	seen := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/api" || q.Get("x") != "1" {
			bad.Add(1)
		}
		token := q.Get("_cb")
		if token == "" {
			bad.Add(1)
		} else {
			mu.Lock()
			seen[token]++
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL + "/api?x=1"}, Scope: scope,
		Concurrency: 3, Duration: 3 * time.Second, MaxRequests: 64, RateLimit: 100000,
		CacheBust: "query", CacheBustBytes: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad.Load() != 0 {
		t.Fatalf("handler saw %d bad requests", bad.Load())
	}
	if stats.Attempts != 64 || stats.Sent != 64 || stats.Responses != 64 || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.StatusClasses["2xx"] != 64 {
		t.Fatalf("status classes=%v, want 2xx=64", stats.StatusClasses)
	}
	mu.Lock()
	unique := len(seen)
	dups := 0
	for _, n := range seen {
		if n != 1 {
			dups++
		}
	}
	mu.Unlock()
	if unique != 64 || dups != 0 {
		t.Fatalf("cache-buster uniqueness: unique=%d duplicates=%d", unique, dups)
	}
}

func TestHTTPCacheBusterPathUnique(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var bad atomic.Int64
	var mu sync.Mutex
	seen := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Query().Get("x") != "1" {
			bad.Add(1)
		}
		token := strings.TrimPrefix(r.URL.Path, "/api/")
		if token == "" || strings.Contains(token, "/") {
			bad.Add(1)
		} else {
			mu.Lock()
			seen[token]++
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL + "/api?x=1"}, Scope: scope,
		Concurrency: 2, Duration: 3 * time.Second, MaxRequests: 40, RateLimit: 100000,
		CacheBust: "path", CacheBustBytes: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad.Load() != 0 {
		t.Fatalf("handler saw %d bad requests", bad.Load())
	}
	if stats.Attempts != 40 || stats.Sent != 40 || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	mu.Lock()
	unique := len(seen)
	mu.Unlock()
	if unique != 40 {
		t.Fatalf("unique path tokens=%d, want 40", unique)
	}
}

func TestHTTPCacheBusterInvalidOptionsBeforeDial(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cases := []struct {
		name  string
		mode  string
		param string
		bytes int
	}{
		{name: "bad mode", mode: "cookie"},
		{name: "bad param", mode: "query", param: "bad&x"},
		{name: "path with param", mode: "path", param: "_cb"},
		{name: "too few random bytes", mode: "query", bytes: 3},
		{name: "too many random bytes", mode: "query", bytes: 33},
		{name: "bytes without mode", bytes: 8},
		{name: "param without mode", param: "_cb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RunVector(context.Background(), VectorConfig{
				Vector: "http", URLs: []string{srv.URL}, Scope: scope,
				Concurrency: 1, Duration: time.Second, MaxRequests: 1, RateLimit: 100000,
				CacheBust: tc.mode, CacheBustParam: tc.param, CacheBustBytes: tc.bytes,
			})
			if err == nil {
				t.Fatal("RunVector succeeded with invalid cache-buster options")
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid options reached server %d times", hits.Load())
	}
}

func TestHTTPFailedRequestsAreNotSent(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{"http://" + addr + "/"}, Scope: scope,
		Concurrency: 2, Duration: 2 * time.Second, MaxRequests: 4, RateLimit: 100000,
		Timeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != 4 || stats.Sent != 0 || stats.Responses != 0 || stats.Errors == 0 {
		t.Fatalf("failed HTTP stats=%+v, want attempts=4 sent=0 responses=0 errors>0", stats)
	}
}

func TestHTTPRandomizeDefaultIsFalse(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var xff atomic.Int64
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-Forwarded-For") != "" {
			xff.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 1,
		Duration: 2 * time.Second, MaxRequests: 3, RateLimit: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 3 || hits.Load() != 3 || xff.Load() != 0 {
		t.Fatalf("default randomize changed: stats=%+v hits=%d xff=%d", stats, hits.Load(), xff.Load())
	}
	stats, err = RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 1,
		Duration: 2 * time.Second, MaxRequests: 3, RateLimit: 100000, Randomize: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 3 || xff.Load() == 0 {
		t.Fatalf("explicit randomize did not add headers: stats=%+v xff=%d", stats, xff.Load())
	}
}

func TestRateLimitValidationAndSafeDefault(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	for _, rate := range []int{-1, maxRateLimit + 1} {
		_, err := RunVector(context.Background(), VectorConfig{
			Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 1,
			Duration: time.Second, MaxRequests: 1, RateLimit: rate,
		})
		if err == nil {
			t.Fatalf("RateLimit=%d accepted, want validation error", rate)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid rate limits reached server %d times", hits.Load())
	}

	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 2,
		Duration: 2 * time.Second, MaxRequests: 5,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 5 || hits.Load() != 5 {
		t.Fatalf("default-rate stats=%+v hits=%d", stats, hits.Load())
	}
	// 100/s: first request is immediate, the other four are spaced by ~10ms.
	if elapsed < 25*time.Millisecond {
		t.Fatalf("RateLimit=0 did not apply safe default: 5 requests took %v", elapsed)
	}
}
