package propagation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type mockSSH struct {
	ln      net.Listener
	addr    string
	mu      sync.Mutex
	uploads map[string][]byte
	modes   map[string]string
	started map[string]bool
	removed map[string]bool
	user    string
	pass    string
}

func startMockSSH(t *testing.T, user, pass string) *mockSSH {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(p) == pass {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad credentials")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockSSH{ln: ln, addr: ln.Addr().String(), uploads: make(map[string][]byte), modes: make(map[string]string), started: make(map[string]bool), removed: make(map[string]bool), user: user, pass: pass}
	go m.acceptLoop(cfg)
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockSSH) acceptLoop(cfg *ssh.ServerConfig) {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handleConn(conn, cfg)
	}
}

func (m *mockSSH) handleConn(conn net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go m.handleSession(ch, requests)
	}
}

func (m *mockSSH) handleSession(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for req := range requests {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		cmd := payload.Command
		var exit uint32
		switch {
		case cmd == "id":
			_, _ = io.WriteString(ch, "uid=0(root) gid=0(root) groups=0(root)\n")
		case cmd == "whoami":
			_, _ = io.WriteString(ch, "root\n")
		case strings.HasPrefix(cmd, "base64 -d > "):
			path := strings.TrimPrefix(cmd, "base64 -d > ")
			path = strings.Trim(path, "'")
			raw, err := io.ReadAll(ch)
			if err != nil {
				exit = 1
				break
			}
			data, err := base64.StdEncoding.DecodeString(string(raw))
			if err != nil {
				exit = 1
				break
			}
			m.mu.Lock()
			m.uploads[path] = data
			m.mu.Unlock()
		case strings.HasPrefix(cmd, "chmod "):
			fields := strings.Fields(cmd)
			if len(fields) == 3 {
				m.mu.Lock()
				m.modes[strings.Trim(fields[2], "'")] = fields[1]
				m.mu.Unlock()
			} else {
				exit = 1
			}
		case strings.HasPrefix(cmd, "sha256sum -- "):
			path := strings.Trim(strings.TrimPrefix(cmd, "sha256sum -- "), "'")
			m.mu.Lock()
			data, ok := m.uploads[path]
			m.mu.Unlock()
			if !ok {
				_, _ = io.WriteString(ch, "sha256sum: "+path+": No such file or directory\n")
				exit = 1
			} else {
				sum := sha256.Sum256(data)
				_, _ = io.WriteString(ch, hex.EncodeToString(sum[:])+"  "+path+"\n")
			}
		case strings.HasPrefix(cmd, "nohup "):
			fields := strings.SplitN(cmd, " ", 2)
			if len(fields) == 2 {
				path := strings.Trim(strings.SplitN(fields[1], " ", 2)[0], "'")
				m.mu.Lock()
				m.started[path] = true
				m.mu.Unlock()
				_, _ = io.WriteString(ch, "4242\n")
			} else {
				exit = 1
			}
		case strings.HasPrefix(cmd, "rm -f -- "):
			path := strings.Trim(strings.TrimPrefix(cmd, "rm -f -- "), "'")
			m.mu.Lock()
			delete(m.uploads, path)
			m.removed[path] = true
			m.mu.Unlock()
		default:
			_, _ = io.WriteString(ch, "unknown command\n")
			exit = 127
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
		return
	}
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestScopeFailClosed(t *testing.T) {
	s, err := NewScope([]string{"127.0.0.0/8"}, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAddr("127.0.0.2"); err != nil {
		t.Fatalf("allowed addr rejected: %v", err)
	}
	if err := s.CheckAddr("127.0.0.1"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("protected addr: %v", err)
	}
	if err := s.CheckAddr("192.168.56.21"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("outside addr: %v", err)
	}
	if err := s.CheckAddr("example.com"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("hostname should be rejected: %v", err)
	}
	if err := s.Check(Target{Address: "127.0.0.2", Port: 0}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("bad port: %v", err)
	}
	empty, err := NewScope(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.CheckAddr("127.0.0.2"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("empty scope must deny all: %v", err)
	}
	if _, err := NewScope([]string{"not-a-cidr"}, nil); err == nil {
		t.Fatal("invalid CIDR accepted")
	}
}

func TestSSHConnectorLoginRunUpload(t *testing.T) {
	srv := startMockSSH(t, "labuser", "labpass")
	conn := NewSSHConnector(quietLogger())
	conn.Timeout = 2 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := Target{Address: "127.0.0.1", Port: srv.ln.Addr().(*net.TCPAddr).Port}
	cred := Credential{ID: "lab-1", Username: "labuser", Password: "labpass"}
	if strings.Contains(cred.String(), "labpass") {
		t.Fatal("credential String leaked password")
	}
	exec, err := conn.Dial(ctx, target, cred)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer exec.Close()
	if exec.Kind() != "ssh" {
		t.Fatalf("kind=%q", exec.Kind())
	}
	out, code, err := exec.Run(ctx, "id", 3*time.Second)
	if err != nil || code != 0 || !strings.Contains(out, "uid=0(root)") {
		t.Fatalf("run id: out=%q code=%d err=%v", out, code, err)
	}
	// Non-zero exit is reported as exit code without transport error.
	out, code, err = exec.Run(ctx, "no-such-command", 3*time.Second)
	if err != nil || code != 127 || !strings.Contains(out, "unknown command") {
		t.Fatalf("run unknown: out=%q code=%d err=%v", out, code, err)
	}
	payload := []byte("lab-agent-bytes\x00\x01")
	if err := exec.Upload(ctx, bytes.NewReader(payload), "/tmp/.lab-agent", 0o700); err != nil {
		t.Fatalf("upload: %v", err)
	}
	srv.mu.Lock()
	got := srv.uploads["/tmp/.lab-agent"]
	mode := srv.modes["/tmp/.lab-agent"]
	srv.mu.Unlock()
	if !bytes.Equal(got, payload) {
		t.Fatalf("uploaded payload mismatch: %q", got)
	}
	if mode != "0700" {
		t.Fatalf("mode=%q", mode)
	}
	if err := exec.Upload(ctx, bytes.NewReader(payload), "relative/path", 0o700); err == nil {
		t.Fatal("relative upload path should be rejected")
	}
	// Wrong password.
	conn2 := NewSSHConnector(quietLogger())
	conn2.Timeout = 2 * time.Second
	if _, err := conn2.Dial(ctx, target, Credential{Username: "labuser", Password: "wrong"}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}
	// Closed port -> unreachable or timeout depending on OS.
	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	_, err = conn2.Dial(ctx, Target{Address: "127.0.0.1", Port: closedPort}, cred)
	if !errors.Is(err, ErrUnreachable) && !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected unreachable/timeout, got %v", err)
	}
}

func TestTOFUHostKeyMismatch(t *testing.T) {
	store := NewTOFUStore()
	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	pub1, _ := ssh.NewPublicKey(priv1.Public())
	pub2, _ := ssh.NewPublicKey(priv2.Public())
	if err := store.Check("127.0.0.1:22", pub1); err != nil {
		t.Fatal(err)
	}
	if err := store.Check("127.0.0.1:22", pub1); err != nil {
		t.Fatalf("same key should pass: %v", err)
	}
	if err := store.Check("127.0.0.1:22", pub2); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("changed key should mismatch: %v", err)
	}
}

func TestEngineScopeAndTryCredentials(t *testing.T) {
	srv := startMockSSH(t, "labuser", "labpass")
	scope, err := NewScope([]string{"127.0.0.0/8"}, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	// 127.0.0.1 is protected in this scope; use 127.0.0.2? Mock listens on
	// 127.0.0.1 only; create a scope allowing it for the login test.
	scope, _ = NewScope([]string{"127.0.0.0/8"}, []string{"127.0.0.99"})
	engine := NewEngine(scope, quietLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	port := srv.ln.Addr().(*net.TCPAddr).Port
	// Out of scope first.
	if _, err := engine.Attempt(ctx, Target{Address: "192.168.56.21", Port: 22}, Credential{Username: "labuser", Password: "labpass"}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected out of scope, got %v", err)
	}
	creds := []Credential{
		{ID: "bad", Username: "labuser", Password: "wrong"},
		{ID: "good", Username: "labuser", Password: "labpass"},
	}
	out, err := engine.TryCredentials(ctx, Target{Address: "127.0.0.1", Port: port, Protocol: "ssh"}, creds)
	if err != nil {
		t.Fatalf("try creds: %v", err)
	}
	if out.Protocol != "ssh" || out.Credential.ID != "good" || out.Executor == nil {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if strings.Contains(out.Redacted(), "labpass") {
		t.Fatal("outcome redacted leaked password")
	}
	_ = out.Close()
	// All wrong credentials -> ErrAuthFailed.
	badOnly := []Credential{{Username: "labuser", Password: "wrong"}}
	if _, err := engine.TryCredentials(ctx, Target{Address: "127.0.0.1", Port: port, Protocol: "ssh"}, badOnly); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected auth failed, got %v", err)
	}
}
