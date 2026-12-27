package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/gateway"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/labcert"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

type e2e struct {
	st     *store.Store
	h      *hub.Hub
	addr   string
	pin    string
	token  string
	enroll *store.Enrollment
}

func startE2E(t *testing.T) (*e2e, func()) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "agent-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "agent.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	id, err := labcert.GenerateSelfSigned([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(id.CertPEM, id.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(logger, 16, 100)
	gw := gateway.NewServer(st, h, logger, serverTLS)
	gw.HeartbeatInterval = 30
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = gw.Serve(ctx, ln)
	}()
	token := "agent-enroll-secret-token"
	enr, err := st.CreateEnrollment(context.Background(), "e2e", auth.HashToken(token), 5, time.Now().Add(time.Hour).Unix(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		cancel()
		<-done
		_ = st.Close()
		_ = os.RemoveAll(dir)
	}
	return &e2e{st: st, h: h, addr: ln.Addr().String(), pin: id.PinSHA256, token: token, enroll: enr}, cleanup
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestAgentEndToEndRegisterHeartbeatAndTasks(t *testing.T) {
	env, cleanup := startE2E(t)
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(Config{
		C2Addr: env.addr, EnrollID: env.enroll.EnrollmentID, EnrollToken: env.token,
		ServerPinSHA256: env.pin, AgentID: "agent-e2e", Version: "test-0.1",
		HeartbeatInterval: 80 * time.Millisecond, ReconnectBase: 50 * time.Millisecond, ReconnectMax: 200 * time.Millisecond,
		Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- a.Run(ctx) }()
	waitFor(t, 3*time.Second, "agent online in hub", func() bool { return env.h.Get("agent-e2e") != nil })
	storedAgent, err := env.st.GetAgent(context.Background(), "agent-e2e")
	if err != nil || storedAgent.AgentVersion != "test-0.1" || storedAgent.State != "online" {
		t.Fatalf("stored agent: %+v err=%v", storedAgent, err)
	}
	waitFor(t, 2*time.Second, "heartbeat ack", func() bool { return !a.LastAck().IsZero() })

	// Create a noop task and dispatch it to the live agent.
	now := time.Now().Unix()
	if _, err := env.st.CreateTask(context.Background(), store.Task{ID: "task-noop", Type: "noop", Payload: []byte(`{}`), CreatedBy: "test", ExpiresAt: now + 60}); err != nil {
		t.Fatal(err)
	}
	assign, _ := protocol.NewJSONFrame(protocol.TypeTaskAssign, 0, 0, protocol.TaskAssign{TaskID: "task-noop", Type: "noop", Payload: json.RawMessage(`{}`), TTLSeconds: 10})
	if err := env.h.SendToAgent("agent-e2e", assign); err != nil {
		t.Fatalf("send task: %v", err)
	}
	waitFor(t, 3*time.Second, "noop task succeeded", func() bool {
		task, err := env.st.GetTask(context.Background(), "task-noop")
		return err == nil && task.State == "succeeded"
	})
	task, _ := env.st.GetTask(context.Background(), "task-noop")
	if task.Result != `{"pong":true}` {
		t.Fatalf("unexpected task result: %q", task.Result)
	}

	// Unsupported task type fails cleanly with ERR_UNSUPPORTED_TASK.
	if _, err := env.st.CreateTask(context.Background(), store.Task{ID: "task-unsupported", Type: "attack", Payload: []byte(`{}`), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	assign2, _ := protocol.NewJSONFrame(protocol.TypeTaskAssign, 0, 0, protocol.TaskAssign{TaskID: "task-unsupported", Type: "unsupported_probe", Payload: json.RawMessage(`{}`), TTLSeconds: 10})
	if err := env.h.SendToAgent("agent-e2e", assign2); err != nil {
		t.Fatalf("send unsupported task: %v", err)
	}
	waitFor(t, 3*time.Second, "unsupported task failed", func() bool {
		task, err := env.st.GetTask(context.Background(), "task-unsupported")
		return err == nil && task.State == "failed"
	})
	task2, _ := env.st.GetTask(context.Background(), "task-unsupported")
	if task2.Error != "ERR_UNSUPPORTED_TASK" {
		t.Fatalf("unsupported task error=%q", task2.Error)
	}

	// Shutdown agent cleanly.
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("agent Run returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agent did not stop on context cancel")
	}
	waitFor(t, 3*time.Second, "agent offline in hub", func() bool { return env.h.Get("agent-e2e") == nil })
}

func TestAgentRejectsWrongPin(t *testing.T) {
	env, cleanup := startE2E(t)
	defer cleanup()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	badPin := "0000000000000000000000000000000000000000000000000000000000000000"
	if env.pin == badPin {
		t.Fatal("test pin collision")
	}
	a, err := New(Config{C2Addr: env.addr, EnrollID: env.enroll.EnrollmentID, EnrollToken: env.token, ServerPinSHA256: badPin, AgentID: "agent-bad-pin", ReconnectBase: 50 * time.Millisecond, ReconnectMax: 100 * time.Millisecond, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	if err := a.Run(ctx); err != nil {
		t.Fatalf("Run on timeout should return nil, got %v", err)
	}
	if env.h.Get("agent-bad-pin") != nil {
		t.Fatal("agent with wrong TLS pin registered")
	}
	if _, err := New(Config{C2Addr: env.addr, EnrollID: "x", EnrollToken: "y", ServerPinSHA256: "short"}); err == nil {
		t.Fatal("New should reject malformed pin")
	}
}
