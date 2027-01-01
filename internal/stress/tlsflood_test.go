package stress

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func newCountingTLSServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	hellos := &atomic.Int64{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.EnableHTTP2 = false
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			hellos.Add(1)
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, hellos
}

func writeServerCAPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("test TLS server has no certificate")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	path := filepath.Join(t.TempDir(), "lab-ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitAtomicAtLeast(v *atomic.Int64, want int64, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for v.Load() < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return v.Load() >= want
}

func TestTLSHandshakeFull(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, hellos := newCountingTLSServer(t)
	ca := writeServerCAPEM(t, srv)
	const attempts = 8
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "tls-handshake", Targets: []string{srv.Listener.Addr().String()}, Scope: scope,
		Concurrency: 3, Duration: 3 * time.Second, MaxRequests: attempts, RateLimit: 100000,
		Timeout: 2 * time.Second, TLSCAFile: ca,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Vector != "tls-handshake" || stats.Attempts != attempts || stats.Sent != attempts ||
		stats.HandshakesOK != attempts || stats.HandshakesFailed != 0 || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.ConnectionsOpened != attempts || stats.Bytes == 0 || stats.PeakActive == 0 {
		t.Fatalf("connection/byte stats=%+v", stats)
	}
	if !waitAtomicAtLeast(hellos, attempts, time.Second) {
		t.Fatalf("server observed %d ClientHellos, want at least %d", hellos.Load(), attempts)
	}
}

func TestTLSHandshakeClientHelloOnly(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, hellos := newCountingTLSServer(t)
	ca := writeServerCAPEM(t, srv)
	const attempts = 6
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "tls-handshake", Targets: []string{srv.Listener.Addr().String()}, Scope: scope,
		Concurrency: 2, Duration: 3 * time.Second, MaxRequests: attempts, RateLimit: 100000,
		Timeout: 2 * time.Second, TLSCAFile: ca, TLSHandshakeMode: "clienthello",
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != attempts || stats.Sent != attempts || stats.HandshakesOK != 0 ||
		stats.HandshakesFailed != 0 || stats.Errors != 0 {
		t.Fatalf("clienthello stats=%+v", stats)
	}
	if stats.Bytes == 0 || stats.ConnectionsOpened != attempts {
		t.Fatalf("clienthello byte/connection stats=%+v", stats)
	}
	if !waitAtomicAtLeast(hellos, attempts, time.Second) {
		t.Fatalf("server observed %d ClientHellos, want at least %d", hellos.Load(), attempts)
	}
}

func TestTLSHandshakeRejectsUntrustedSelfSigned(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := newCountingTLSServer(t)
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "tls-handshake", Targets: []string{srv.Listener.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: 2 * time.Second, MaxRequests: 2, RateLimit: 100000,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != 2 || stats.HandshakesOK != 0 || stats.HandshakesFailed == 0 || stats.Errors == 0 {
		t.Fatalf("untrusted self-signed stats=%+v, want failed handshakes", stats)
	}
	if stats.Sent == 0 {
		t.Fatalf("ClientHello bytes should still count as sent on verification failure: %+v", stats)
	}
}

func TestTLSHandshakeValidationBeforeDial(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	badCA := filepath.Join(t.TempDir(), "bad-ca.pem")
	if err := os.WriteFile(badCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := VectorConfig{
		Vector: "tls-handshake", Targets: []string{"127.0.0.1:1"}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, RateLimit: 100000,
	}
	cases := []struct {
		name string
		edit func(*VectorConfig)
	}{
		{name: "bad mode", edit: func(c *VectorConfig) { c.TLSHandshakeMode = "half-open" }},
		{name: "bad alpn count", edit: func(c *VectorConfig) {
			c.TLSALPN = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
		}},
		{name: "bad alpn byte", edit: func(c *VectorConfig) { c.TLSALPN = []string{"a\x01b"} }},
		{name: "bad server name", edit: func(c *VectorConfig) { c.TLSServerName = "bad/name" }},
		{name: "missing ca file", edit: func(c *VectorConfig) { c.TLSCAFile = filepath.Join(t.TempDir(), "missing.pem") }},
		{name: "invalid ca pem", edit: func(c *VectorConfig) { c.TLSCAFile = badCA }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			if _, err := RunVector(context.Background(), cfg); err == nil {
				t.Fatal("RunVector accepted invalid TLS config")
			}
		})
	}
}
