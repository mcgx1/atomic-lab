package propagation

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockTelnet struct {
	ln      net.Listener
	mu      sync.Mutex
	uploads map[string][]byte
	user    string
	pass    string
}

func startMockTelnet(t *testing.T, user, pass string) *mockTelnet {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockTelnet{ln: ln, uploads: make(map[string][]byte), user: user, pass: pass}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockTelnet) handle(c net.Conn) {
	defer c.Close()
	// Send Telnet WILL ECHO and WILL SGA to exercise IAC negotiation.
	_, _ = c.Write([]byte{telnetIAC, telnetWILL, optEcho, telnetIAC, telnetWILL, optSGA})
	br := bufio.NewReaderSize(c, 1<<20)
	readLine := func() (string, error) {
		var buf []byte
		for {
			b, err := br.ReadByte()
			if err != nil {
				return "", err
			}
			if b == telnetIAC {
				cmd, err := br.ReadByte()
				if err != nil {
					return "", err
				}
				if cmd == telnetWILL || cmd == telnetWONT || cmd == telnetDO || cmd == telnetDONT {
					if _, err := br.ReadByte(); err != nil {
						return "", err
					}
				}
				continue
			}
			if b == '\n' {
				return strings.TrimRight(string(buf), "\r"), nil
			}
			buf = append(buf, b)
		}
	}
	for {
		_, _ = io.WriteString(c, "\r\nlogin: ")
		user, err := readLine()
		if err != nil {
			return
		}
		if user != m.user {
			_, _ = io.WriteString(c, "\r\nLogin incorrect\r\n")
			continue
		}
		_, _ = io.WriteString(c, "\r\npassword: ")
		pass, err := readLine()
		if err != nil {
			return
		}
		if pass != m.pass {
			_, _ = io.WriteString(c, "\r\nLogin incorrect\r\n")
			continue
		}
		break
	}
	_, _ = io.WriteString(c, "\r\n$ ")
	lastExit := 0
	uploadRe := regexp.MustCompile(`^printf '%s' '([^']*)' \| base64 -d > '([^']*)' && chmod (\d{4}) '([^']*)'$`)
	markerRe := regexp.MustCompile(`ATOMIC_[0-9a-f]+`)
	for {
		line, err := readLine()
		if err != nil {
			return
		}
		switch {
		case line == "id":
			_, _ = io.WriteString(c, "uid=0(root) gid=0(root)\r\n$ ")
			lastExit = 0
		case strings.HasPrefix(line, "printf ") && markerRe.MatchString(line):
			marker := markerRe.FindString(line)
			_, _ = io.WriteString(c, marker+string(rune('0'+lastExit%10))+"\r\n$ ")
			lastExit = 0
		case uploadRe.MatchString(line):
			parts := uploadRe.FindStringSubmatch(line)
			data, decodeErr := base64.StdEncoding.DecodeString(parts[1])
			if decodeErr != nil {
				_, _ = io.WriteString(c, "bad base64\r\n$ ")
				lastExit = 1
				continue
			}
			m.mu.Lock()
			m.uploads[parts[2]] = data
			m.mu.Unlock()
			_, _ = io.WriteString(c, "$ ")
			lastExit = 0
		default:
			_, _ = io.WriteString(c, "sh: not found\r\n$ ")
			lastExit = 7
		}
	}
}

func TestTelnetConnectorLoginRunUpload(t *testing.T) {
	srv := startMockTelnet(t, "labuser", "labpass")
	conn := NewTelnetConnector(quietLogger())
	conn.Timeout = 2 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := Target{Address: "127.0.0.1", Port: srv.ln.Addr().(*net.TCPAddr).Port, Protocol: "telnet"}
	exec, err := conn.Dial(ctx, target, Credential{ID: "tel-1", Username: "labuser", Password: "labpass"})
	if err != nil {
		t.Fatalf("telnet dial: %v", err)
	}
	defer exec.Close()
	if exec.Kind() != "telnet" {
		t.Fatalf("kind=%q", exec.Kind())
	}
	out, code, err := exec.Run(ctx, "id", 3*time.Second)
	if err != nil || code != 0 || !strings.Contains(out, "uid=0(root)") {
		t.Fatalf("run id: out=%q code=%d err=%v", out, code, err)
	}
	out, code, err = exec.Run(ctx, "bogus-cmd", 3*time.Second)
	if err != nil || code != 7 || !strings.Contains(out, "not found") {
		t.Fatalf("run bogus: out=%q code=%d err=%v", out, code, err)
	}
	payload := []byte("telnet-dropper-bytes")
	if err := exec.Upload(ctx, bytes.NewReader(payload), "/tmp/.lab-telnet", 0o700); err != nil {
		t.Fatalf("upload: %v", err)
	}
	srv.mu.Lock()
	got := srv.uploads["/tmp/.lab-telnet"]
	srv.mu.Unlock()
	if !bytes.Equal(got, payload) {
		t.Fatalf("upload mismatch: %q", got)
	}
	// Wrong password -> ErrAuthFailed.
	conn2 := NewTelnetConnector(quietLogger())
	conn2.Timeout = 2 * time.Second
	if _, err := conn2.Dial(ctx, target, Credential{Username: "labuser", Password: "wrong"}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}
	// Engine chooses telnet connector for explicit protocol.
	scope, _ := NewScope([]string{"127.0.0.0/8"}, nil)
	engine := NewEngine(scope, quietLogger())
	outcome, err := engine.Attempt(ctx, target, Credential{ID: "tel-ok", Username: "labuser", Password: "labpass"})
	if err != nil || outcome.Protocol != "telnet" || outcome.Executor == nil {
		t.Fatalf("engine telnet attempt: %+v err=%v", outcome, err)
	}
	_ = outcome.Close()
}

func TestTelnetConnectorTimeoutAndClosed(t *testing.T) {
	// Server that accepts but never sends a prompt: connector must time out.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }(c)
		}
	}()
	conn := NewTelnetConnector(quietLogger())
	conn.Timeout = 250 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addr := ln.Addr().(*net.TCPAddr)
	_, err = conn.Dial(ctx, Target{Address: "127.0.0.1", Port: addr.Port, Protocol: "telnet"}, Credential{Username: "u", Password: "p"})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout, got %v", err)
	}
}
