package stress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func TestStressScopeAndCaps(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), Config{URLs: []string{"http://127.0.0.1/"}, Concurrency: 1, MaxRequests: 1}); !errors.Is(err, ErrScopeRequired) {
		t.Fatalf("missing scope: %v", err)
	}
	if _, err := Run(context.Background(), Config{Scope: scope, URLs: []string{"http://8.8.8.8/"}, Concurrency: 1, MaxRequests: 1}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope URL: %v", err)
	}
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	stats, err := Run(context.Background(), Config{Scope: scope, URLs: []string{srv.URL}, Concurrency: 2, Duration: 2 * time.Second, MaxRequests: 7})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Requests != 7 || atomic.LoadInt32(&hits) != 7 || stats.Errors != 0 {
		t.Fatalf("stress stats=%+v hits=%d", stats, hits)
	}
}
