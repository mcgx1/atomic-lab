package autospread

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type activityTracker struct {
	mu     sync.Mutex
	active int
	max    int
}

func (a *activityTracker) inc() {
	a.mu.Lock()
	a.active++
	if a.active > a.max {
		a.max = a.active
	}
	a.mu.Unlock()
}

func (a *activityTracker) dec() {
	a.mu.Lock()
	a.active--
	a.mu.Unlock()
}

func (a *activityTracker) maximum() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.max
}

type mockSSH struct {
	ln       net.Listener
	mu       sync.Mutex
	uploads  map[string][]byte
	modes    map[string]string
	started  map[string]bool
	startCmd []string
	accepts  int
	user     string
	pass     string
	delay    time.Duration
	activity *activityTracker
}

func startAutospreadMockSSH(t *testing.T, user, pass string, delay time.Duration, activity *activityTracker) *mockSSH {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockSSH{
		uploads: make(map[string][]byte), modes: make(map[string]string), started: make(map[string]bool),
		user: user, pass: pass, delay: delay, activity: activity,
	}
	serverCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.activity != nil {
				m.activity.inc()
				defer m.activity.dec()
			}
			if m.delay > 0 {
				time.Sleep(m.delay)
			}
			if c.User() == user && string(p) == pass {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad credentials")
		},
	}
	serverCfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.accepts++
			m.mu.Unlock()
			go m.handleConn(conn, serverCfg)
		}
	}()
	return m
}

func (m *mockSSH) port() int { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *mockSSH) acceptCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.accepts
}

func (m *mockSSH) snapshot() (uploads map[string][]byte, started map[string]bool, cmds []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uploads = make(map[string][]byte, len(m.uploads))
	for k, v := range m.uploads {
		uploads[k] = append([]byte(nil), v...)
	}
	started = make(map[string]bool, len(m.started))
	for k, v := range m.started {
		started[k] = v
	}
	cmds = append([]string(nil), m.startCmd...)
	return uploads, started, cmds
}

func (m *mockSSH) modeSnapshot() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.modes))
	for k, v := range m.modes {
		out[k] = v
	}
	return out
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

var mockNohupPathRE = regexp.MustCompile(`nohup '([^']+)'`)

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
		case strings.HasPrefix(cmd, "base64 -d > "):
			path := strings.Trim(strings.TrimPrefix(cmd, "base64 -d > "), "'")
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
		case strings.Contains(cmd, "nohup"):
			match := mockNohupPathRE.FindStringSubmatch(cmd)
			if len(match) != 2 {
				exit = 2
				break
			}
			m.mu.Lock()
			m.started[match[1]] = true
			m.startCmd = append(m.startCmd, cmd)
			m.mu.Unlock()
			_, _ = io.WriteString(ch, "4242\n")
		case strings.HasPrefix(cmd, "chmod "):
			fields := strings.Fields(cmd)
			if len(fields) == 3 {
				m.mu.Lock()
				m.modes[strings.Trim(fields[2], "'")] = fields[1]
				m.mu.Unlock()
			} else {
				exit = 2
			}
		case strings.HasPrefix(cmd, "rm -f -- "):
			// Not used by autospread, retained for a realistic minimal session.
		default:
			_, _ = io.WriteString(ch, "unknown command\n")
			exit = 127
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
		return
	}
}

// Minimal Telnet server with IAC negotiation, login prompts, base64 upload and
// command marker support matching propagation.TelnetExecutor.
type mockTelnet struct {
	ln       net.Listener
	mu       sync.Mutex
	uploads  map[string][]byte
	modes    map[string]string
	started  map[string]bool
	startCmd []string
	accepts  int
	user     string
	pass     string
}

const (
	mockIAC  = 255
	mockWILL = 251
	mockWONT = 252
	mockDO   = 253
	mockDONT = 254
	mockECHO = 1
	mockSGA  = 3
)

func startAutospreadMockTelnet(t *testing.T, user, pass string) *mockTelnet {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockTelnet{ln: ln, uploads: make(map[string][]byte), modes: make(map[string]string), started: make(map[string]bool), user: user, pass: pass}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.accepts++
			m.mu.Unlock()
			go m.handle(c)
		}
	}()
	return m
}

func (m *mockTelnet) port() int { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *mockTelnet) acceptCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.accepts
}

func (m *mockTelnet) handle(c net.Conn) {
	defer c.Close()
	_, _ = c.Write([]byte{mockIAC, mockWILL, mockECHO, mockIAC, mockWILL, mockSGA})
	br := bufio.NewReaderSize(c, 256<<10)
	readLine := func() (string, error) {
		var buf []byte
		for {
			b, err := br.ReadByte()
			if err != nil {
				return "", err
			}
			if b == mockIAC {
				cmd, err := br.ReadByte()
				if err != nil {
					return "", err
				}
				if cmd == mockWILL || cmd == mockWONT || cmd == mockDO || cmd == mockDONT {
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
			m.modes[parts[2]] = parts[3]
			m.mu.Unlock()
			_, _ = io.WriteString(c, "$ ")
			lastExit = 0
		case strings.Contains(line, "nohup"):
			match := mockNohupPathRE.FindStringSubmatch(line)
			if len(match) != 2 {
				_, _ = io.WriteString(c, "bad start\r\n$ ")
				lastExit = 2
				continue
			}
			m.mu.Lock()
			m.started[match[1]] = true
			m.startCmd = append(m.startCmd, line)
			m.mu.Unlock()
			_, _ = io.WriteString(c, "4242\r\n$ ")
			lastExit = 0
		default:
			_, _ = io.WriteString(c, "sh: not found\r\n$ ")
			lastExit = 7
		}
	}
}

func (m *mockTelnet) snapshot() (uploads map[string][]byte, started map[string]bool, cmds []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uploads = make(map[string][]byte, len(m.uploads))
	for k, v := range m.uploads {
		uploads[k] = append([]byte(nil), v...)
	}
	started = make(map[string]bool, len(m.started))
	for k, v := range m.started {
		started[k] = v
	}
	cmds = append([]string(nil), m.startCmd...)
	return uploads, started, cmds
}

func (m *mockTelnet) modeSnapshot() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.modes))
	for k, v := range m.modes {
		out[k] = v
	}
	return out
}
