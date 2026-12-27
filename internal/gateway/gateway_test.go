package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

type testIdentity struct {
	serverTLS *tls.Config
	clientTLS *tls.Config
}

func makeTestIdentity(t *testing.T) testIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "atomic-lab-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return testIdentity{
		serverTLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		clientTLS: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13},
	}
}

func startTestGateway(t *testing.T) (*Server, *store.Store, *hub.Hub, string, *tls.Config, context.CancelFunc) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "gw-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "test.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(logger, 8, 100)
	id := makeTestIdentity(t)
	srv := NewServer(st, h, logger, id.serverTLS)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Log("gateway Serve did not stop in time")
		}
	})
	return srv, st, h, ln.Addr().String(), id.clientTLS, cancel
}

func dialTLS(t *testing.T, addr string, cfg *tls.Config) *tls.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(&d, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func writeFrame(t *testing.T, conn net.Conn, f *protocol.Frame) {
	t.Helper()
	if err := protocol.WriteFrame(conn, f); err != nil {
		t.Fatalf("write frame: %v", err)
	}
}

func readFrame(t *testing.T, conn net.Conn) *protocol.Frame {
	t.Helper()
	f, err := protocol.ReadFrame(conn, protocol.DefaultMaxPayload)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return f
}

func newHello(t *testing.T, agentID, enrollID string) protocol.Hello {
	t.Helper()
	nonce, err := auth.NewNonce(32)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Hello{Versions: []uint8{protocol.Version}, AgentID: agentID, EnrollID: enrollID, Arch: "amd64", OS: "linux", Kernel: "6.8", AgentVersion: "0.1.0", NonceA: nonce}
}

func TestGatewayRegistrationHeartbeatAndOffline(t *testing.T) {
	_, st, h, addr, clientTLS, _ := startTestGateway(t)
	ctx := context.Background()
	token := "enroll-secret-token"
	enr, err := st.CreateEnrollment(ctx, "lab", auth.HashToken(token), 5, time.Now().Add(time.Hour).Unix(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertAsset(ctx, store.Asset{Address: "127.0.0.1", Port: 2222, Protocol: "ssh", Status: "delivered", JobID: "job-1"}); err != nil {
		t.Fatal(err)
	}
	conn := dialTLS(t, addr, clientTLS)
	defer conn.Close()
	hello := newHello(t, "agent-1", enr.EnrollmentID)
	hf, _ := protocol.NewJSONFrame(protocol.TypeHello, 1, 0, hello)
	writeFrame(t, conn, hf)
	cf := readFrame(t, conn)
	if cf.Type != protocol.TypeChallenge {
		t.Fatalf("expected CHALLENGE, got %s", cf.Type)
	}
	var ch protocol.Challenge
	if err := protocol.UnmarshalPayload(cf.Payload, &ch); err != nil {
		t.Fatal(err)
	}
	mac := auth.ComputeBotHMAC(enr.TokenHash, hello.NonceA, ch.NonceS, ch.SessionID, hello.AgentID)
	af, _ := protocol.NewJSONFrame(protocol.TypeAuth, 2, 0, protocol.AuthMessage{SessionID: ch.SessionID, AgentID: hello.AgentID, HMAC: mac})
	writeFrame(t, conn, af)
	okf := readFrame(t, conn)
	if okf.Type != protocol.TypeAuthOK {
		t.Fatalf("expected AUTH_OK, got %s payload=%s", okf.Type, okf.Payload)
	}
	var ok protocol.AuthOK
	if err := protocol.UnmarshalPayload(okf.Payload, &ok); err != nil {
		t.Fatal(err)
	}
	if ok.SessionID != ch.SessionID || ok.HeartbeatIntervalSec != 30 {
		t.Fatalf("unexpected AUTH_OK: %+v", ok)
	}
	// Give the handler a moment to register the session before inspecting hub.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.Get("agent-1") == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if h.Get("agent-1") == nil {
		t.Fatal("agent not registered in hub")
	}
	agent, err := st.GetAgent(ctx, "agent-1")
	if err != nil || agent.State != "online" || agent.Arch != "amd64" {
		t.Fatalf("agent record: %+v err=%v", agent, err)
	}
	asset, err := st.GetAsset(ctx, "127.0.0.1", 2222)
	if err != nil || asset.Status != "online" || asset.AgentID != "agent-1" {
		t.Fatalf("gateway registration should confirm delivered asset online: %+v err=%v", asset, err)
	}
	// Heartbeat gets an ACK echoing seq_hb.
	hb, _ := protocol.NewJSONFrame(protocol.TypeHeartbeat, 3, 0, protocol.Heartbeat{SeqHB: 7, TS: time.Now().Unix()})
	writeFrame(t, conn, hb)
	ackf := readFrame(t, conn)
	if ackf.Type != protocol.TypeHeartbeatAck {
		t.Fatalf("expected HEARTBEAT_ACK, got %s", ackf.Type)
	}
	var ack protocol.HeartbeatAck
	if err := protocol.UnmarshalPayload(ackf.Payload, &ack); err != nil || ack.SeqHB != 7 {
		t.Fatalf("unexpected ACK: %+v err=%v", ack, err)
	}
	// Check enrollment use incremented once.
	after, _ := st.GetEnrollmentByID(ctx, enr.EnrollmentID)
	if after.Uses != 1 {
		t.Fatalf("enrollment uses=%d", after.Uses)
	}
	_ = conn.Close()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.Get("agent-1") == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if h.Get("agent-1") != nil {
		t.Fatal("agent still in hub after disconnect")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		a, err := st.GetAgent(ctx, "agent-1")
		if err == nil && a.State == "offline" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	a, err := st.GetAgent(ctx, "agent-1")
	if err != nil || a.State != "offline" {
		t.Fatalf("agent not marked offline: %+v err=%v", a, err)
	}
}

func TestGatewayRejectsBadHMACAndBadVersion(t *testing.T) {
	_, st, h, addr, clientTLS, _ := startTestGateway(t)
	ctx := context.Background()
	token := "enroll-secret-token"
	enr, err := st.CreateEnrollment(ctx, "lab", auth.HashToken(token), 5, time.Now().Add(time.Hour).Unix(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	// Bad HMAC.
	conn := dialTLS(t, addr, clientTLS)
	hello := newHello(t, "bad-agent", enr.EnrollmentID)
	hf, _ := protocol.NewJSONFrame(protocol.TypeHello, 1, 0, hello)
	writeFrame(t, conn, hf)
	cf := readFrame(t, conn)
	var ch protocol.Challenge
	if err := protocol.UnmarshalPayload(cf.Payload, &ch); err != nil {
		t.Fatal(err)
	}
	af, _ := protocol.NewJSONFrame(protocol.TypeAuth, 2, 0, protocol.AuthMessage{SessionID: ch.SessionID, AgentID: hello.AgentID, HMAC: strings.Repeat("0", 64)})
	writeFrame(t, conn, af)
	ef := readFrame(t, conn)
	if ef.Type != protocol.TypeAuthErr {
		t.Fatalf("expected AUTH_ERR, got %s", ef.Type)
	}
	var ae protocol.AuthErr
	if err := protocol.UnmarshalPayload(ef.Payload, &ae); err != nil || ae.Code != "ERR_AUTH_FAILED" {
		t.Fatalf("unexpected auth error: %+v err=%v", ae, err)
	}
	_ = conn.Close()
	if h.Get("bad-agent") != nil {
		t.Fatal("bad agent registered")
	}
	after, _ := st.GetEnrollmentByID(ctx, enr.EnrollmentID)
	if after.Uses != 0 {
		t.Fatalf("failed auth consumed enrollment use: %d", after.Uses)
	}

	// Unsupported version.
	conn2 := dialTLS(t, addr, clientTLS)
	defer conn2.Close()
	badHello := protocol.Hello{Versions: []uint8{1}, AgentID: "old-agent", EnrollID: enr.EnrollmentID, Arch: "amd64", AgentVersion: "0.1.0", NonceA: strings.Repeat("a", 64)}
	hf2, _ := protocol.NewJSONFrame(protocol.TypeHello, 1, 0, badHello)
	writeFrame(t, conn2, hf2)
	ef2 := readFrame(t, conn2)
	if ef2.Type != protocol.TypeAuthErr {
		t.Fatalf("expected AUTH_ERR for bad version, got %s", ef2.Type)
	}
	var ae2 protocol.AuthErr
	_ = protocol.UnmarshalPayload(ef2.Payload, &ae2)
	if ae2.Code != "ERR_UNSUPPORTED_VERSION" {
		t.Fatalf("unexpected code=%s", ae2.Code)
	}
}

func TestGatewayRejectsExhaustedEnrollment(t *testing.T) {
	_, st, h, addr, clientTLS, _ := startTestGateway(t)
	ctx := context.Background()
	token := "one-use-token"
	enr, err := st.CreateEnrollment(ctx, "once", auth.HashToken(token), 1, time.Now().Add(time.Hour).Unix(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	// Consume the only use up-front.
	if _, err := st.ConsumeEnrollment(ctx, enr.EnrollmentID, 0); err != nil {
		t.Fatal(err)
	}
	conn := dialTLS(t, addr, clientTLS)
	defer conn.Close()
	hello := newHello(t, "agent-exhausted", enr.EnrollmentID)
	hf, _ := protocol.NewJSONFrame(protocol.TypeHello, 1, 0, hello)
	writeFrame(t, conn, hf)
	ef := readFrame(t, conn)
	if ef.Type != protocol.TypeAuthErr {
		t.Fatalf("expected AUTH_ERR, got %s", ef.Type)
	}
	if h.Get("agent-exhausted") != nil {
		t.Fatal("exhausted enrollment registered")
	}
}
