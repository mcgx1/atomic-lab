package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/rendezvous"
)

// TestAgentFailsOverAcrossSignedPinnedEndpoints verifies that the agent tries
// endpoints in bundle priority order: a closed primary, then an endpoint with
// a mismatched SPKI pin (handshake rejected), then the real secondary. It must
// register on the secondary without any plaintext/unpinned fallback.
func TestAgentFailsOverAcrossSignedPinnedEndpoints(t *testing.T) {
	env, cleanup := startE2E(t)
	defer cleanup()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	pub, priv, err := rendezvous.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	bundle := rendezvous.Bundle{
		Version: rendezvous.BundleVersion, Epoch: 42, NotAfter: now.Add(time.Hour).Unix(),
		Endpoints: []rendezvous.Endpoint{
			{Name: "real-secondary", Address: env.addr, Priority: 30, SPKIPin: env.pin},
			{Name: "closed-primary", Address: closedAddr, Priority: 1, SPKIPin: strings.Repeat("a", 64)},
			{Name: "bad-pin", Address: env.addr, Priority: 2, SPKIPin: strings.Repeat("0", 64)},
		},
	}
	envJSON, err := rendezvous.SignBundle(priv, bundle)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "endpoints.json")
	if err := os.WriteFile(path, envJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(Config{
		RendezvousFile: path, RendezvousPublicKeyHex: rendezvous.PublicKeyHex(pub),
		EnrollID: env.enroll.EnrollmentID, EnrollToken: env.token, AgentID: "agent-failover",
		Version: "test-failover", HeartbeatInterval: 80 * time.Millisecond,
		ReconnectBase: 50 * time.Millisecond, ReconnectMax: 200 * time.Millisecond, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.endpoints) != 3 || a.endpoints[0].Name != "closed-primary" || a.endpoints[2].Name != "real-secondary" {
		t.Fatalf("endpoint order wrong: %+v", a.endpoints)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitFor(t, 5*time.Second, "agent registered via secondary endpoint", func() bool { return env.h.Get("agent-failover") != nil })
	stored, err := env.st.GetAgent(context.Background(), "agent-failover")
	if err != nil || stored.State != "online" {
		t.Fatalf("stored agent after failover: %+v err=%v", stored, err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("agent Run did not stop after cancel")
	}

	// Tampered bundle must be rejected at New(), before any dial.
	tampered := append([]byte(nil), envJSON...)
	tampered = append(tampered, ' ')
	// Trailing whitespace is harmless JSON; flip a character inside the payload instead.
	idx := strings.Index(string(tampered), `"payload":"`)
	if idx < 0 {
		t.Fatal("unexpected envelope format")
	}
	pos := idx + len(`"payload":"`) + 4
	if tampered[pos] == 'A' {
		tampered[pos] = 'B'
	} else {
		tampered[pos] = 'A'
	}
	badPath := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(badPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{RendezvousFile: badPath, RendezvousPublicKeyHex: rendezvous.PublicKeyHex(pub), EnrollID: env.enroll.EnrollmentID, EnrollToken: env.token, Logger: logger}); err == nil {
		t.Fatal("tampered rendezvous bundle accepted by New")
	}
}
