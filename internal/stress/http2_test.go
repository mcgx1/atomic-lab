package stress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestHTTP2BaselineTLSALPN(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits, bad atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			bad.Add(1)
		}
		if r.URL.Path != "/h2" {
			bad.Add(1)
		}
		if r.Header.Get("X-Forwarded-For") != "" {
			bad.Add(1)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	ca := writeServerCAPEM(t, srv)

	const attempts = 8
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http2", URLs: []string{srv.URL + "/h2"}, Scope: scope,
		H2Mode: "tls-alpn", TLSCAFile: ca,
		Concurrency: 2, Duration: 3 * time.Second, MaxRequests: attempts, RateLimit: 100000,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Vector != "http2" || stats.Attempts != attempts || stats.Sent != attempts ||
		stats.Responses != attempts || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.StatusClasses["2xx"] != attempts || hits.Load() != attempts || bad.Load() != 0 {
		t.Fatalf("status=%v hits=%d bad=%d", stats.StatusClasses, hits.Load(), bad.Load())
	}
}

func TestHTTP2BaselineH2CPriorKnowledge(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits, bad atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			bad.Add(1)
		}
		if r.URL.Path != "/h2c" || r.URL.Query().Get("x") != "1" {
			bad.Add(1)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(h2c.NewHandler(handler, &http2.Server{}))
	defer srv.Close()

	const attempts = 6
	// Empty H2Mode is inferred from the http:// URL scheme.
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http2", URLs: []string{srv.URL + "/h2c?x=1"}, Scope: scope,
		Concurrency: 2, Duration: 3 * time.Second, MaxRequests: attempts, RateLimit: 100000,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Responses != attempts || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if hits.Load() != attempts || bad.Load() != 0 {
		t.Fatalf("hits=%d bad=%d", hits.Load(), bad.Load())
	}
}

func TestHTTP2BaselineRejectsALPNDowngrade(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.EnableHTTP2 = false
	srv.StartTLS()
	defer srv.Close()
	ca := writeServerCAPEM(t, srv)

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http2", URLs: []string{srv.URL}, Scope: scope, H2Mode: "tls-alpn",
		TLSCAFile: ca, Concurrency: 2, Duration: 300 * time.Millisecond,
		MaxRequests: 4, RateLimit: 100000, Timeout: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Responses != 0 || stats.Errors == 0 || stats.Sent != 0 {
		t.Fatalf("ALPN downgrade stats=%+v, want no HTTP responses and errors", stats)
	}
	if hits.Load() != 0 {
		t.Fatalf("HTTP/1.1 handler reached %d times", hits.Load())
	}
}

func TestHTTP2BaselineContextCancellation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	srv := httptest.NewServer(h2c.NewHandler(handler, &http2.Server{}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	stats, err := RunVector(ctx, VectorConfig{
		Vector: "http2", URLs: []string{srv.URL + "/blocked"}, Scope: scope,
		H2Mode: "h2c-prior", Concurrency: 2, Duration: 5 * time.Second,
		MaxRequests: 100, RateLimit: 100000, Timeout: 5 * time.Second,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("cancelled HTTP/2 baseline took %v", elapsed)
	}
	if stats.Attempts < 1 || stats.Attempts >= 100 || stats.Responses != 0 {
		t.Fatalf("cancelled baseline stats=%+v", stats)
	}
}

func TestHTTP2BaselineInvalidOptionsBeforeDial(t *testing.T) {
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
	hostPort := stringsTrimPrefix(srv.URL, "http://")

	base := VectorConfig{
		Vector: "http2", URLs: []string{srv.URL}, Scope: scope, H2Mode: "h2c-prior",
		Concurrency: 1, Duration: 200 * time.Millisecond, MaxRequests: 1, RateLimit: 100000,
	}
	cases := []struct {
		name  string
		edit  func(*VectorConfig)
		scope bool
	}{
		{name: "bad h2 mode", edit: func(c *VectorConfig) { c.H2Mode = "h2-upgrade" }},
		{name: "empty urls", edit: func(c *VectorConfig) { c.URLs = nil }},
		{name: "hostname rejected", edit: func(c *VectorConfig) { c.URLs = []string{"http://localhost:" + portOf(t, hostPort) + "/"} }, scope: true},
		{name: "out of scope", edit: func(c *VectorConfig) { c.URLs = []string{"http://192.0.2.1:80/"} }, scope: true},
		{name: "mode scheme mismatch", edit: func(c *VectorConfig) { c.URLs = []string{"https://" + hostPort + "/"} }},
		{name: "mixed scheme", edit: func(c *VectorConfig) {
			c.URLs = []string{srv.URL, "https://" + hostPort + "/"}
		}},
		{name: "h2c with tls ca", edit: func(c *VectorConfig) { c.TLSCAFile = "unused.pem" }},
		{name: "tls alpn wrong", edit: func(c *VectorConfig) {
			c.URLs = []string{"https://" + hostPort + "/"}
			c.H2Mode = "tls-alpn"
			c.TLSALPN = []string{"http/1.1"}
		}},
		{name: "tls handshake mode invalid", edit: func(c *VectorConfig) {
			c.URLs = []string{"https://" + hostPort + "/"}
			c.H2Mode = "tls-alpn"
			c.TLSHandshakeMode = "clienthello"
		}},
		{name: "missing ca file", edit: func(c *VectorConfig) {
			c.URLs = []string{"https://" + hostPort + "/"}
			c.H2Mode = "tls-alpn"
			c.TLSCAFile = "missing-ca-file.pem"
		}},
		{name: "continuation knobs on baseline", edit: func(c *VectorConfig) { c.H2ContinuationFrames = 2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			_, err := RunVector(context.Background(), cfg)
			if err == nil {
				t.Fatal("RunVector accepted invalid HTTP/2 config")
			}
			if tc.scope && !errors.Is(err, ErrOutOfScope) {
				t.Fatalf("error=%v, want ErrOutOfScope", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid HTTP/2 configs reached server %d times", hits.Load())
	}
}

func stringsTrimPrefix(s, prefix string) string {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):]
	}
	return s
}

func portOf(t *testing.T, hostPort string) string {
	t.Helper()
	u, err := url.Parse("http://" + hostPort)
	if err != nil || u.Port() == "" {
		t.Fatalf("cannot parse host:port %q", hostPort)
	}
	return u.Port()
}
