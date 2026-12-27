package propagation

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"atomic-lab/internal/propagation/exploit"
)

// TOFUStore remembers the first SSH host key seen for each host:port and
// rejects later changes. It is in-memory and lab-scoped.
type TOFUStore struct {
	mu   sync.Mutex
	keys map[string]string
}

// NewTOFUStore creates an empty trust-on-first-use store.
func NewTOFUStore() *TOFUStore { return &TOFUStore{keys: make(map[string]string)} }

// Check verifies key against the stored key, recording it on first use.
func (s *TOFUStore) Check(host string, key ssh.PublicKey) error {
	fp := base64.RawStdEncoding.EncodeToString(key.Marshal())
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.keys[host]
	if !ok {
		s.keys[host] = fp
		return nil
	}
	if old != fp {
		return fmt.Errorf("%w: %s", ErrHostKeyMismatch, host)
	}
	return nil
}

// HostKeyCallback returns an ssh.HostKeyCallback backed by this store.
func (s *TOFUStore) HostKeyCallback() ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		return s.Check(hostname, key)
	}
}

// SSHConnector dials SSH with a password credential and returns an Executor.
type SSHConnector struct {
	Timeout   time.Duration
	HostKeys  *TOFUStore
	Logger    *slog.Logger
	ClientVer string
}

// NewSSHConnector builds an SSH connector with lab-safe defaults.
func NewSSHConnector(logger *slog.Logger) *SSHConnector {
	if logger == nil {
		logger = slog.Default()
	}
	return &SSHConnector{Timeout: 5 * time.Second, HostKeys: NewTOFUStore(), Logger: logger, ClientVer: "SSH-2.0-AtomicLab"}
}

// Protocol implements Connector.
func (c *SSHConnector) Protocol() string { return "ssh" }

func (c *SSHConnector) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 5 * time.Second
}

func classifyDialError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrHostKeyMismatch) || errors.Is(err, ErrAuthFailed) || errors.Is(err, ErrTimeout) || errors.Is(err, ErrUnreachable) {
		return err
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "unable to authenticate") || strings.Contains(low, "no supported methods remain") || strings.Contains(low, "permission denied") || strings.Contains(low, "authentication failed") {
		return fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	if strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused") || strings.Contains(low, "no route to host") || strings.Contains(low, "network is unreachable") {
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	return err
}

// Dial connects and authenticates. It never reads any file or runs commands on
// the target; it returns an Executor for the caller to use after login.
func (c *SSHConnector) Dial(ctx context.Context, t Target, cred Credential) (exploit.Executor, error) {
	port := t.Port
	if port == 0 {
		port = DefaultPort("ssh")
	}
	addr := net.JoinHostPort(t.Address, strconv.Itoa(port))
	d := net.Dialer{Timeout: c.timeout()}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, classifyDialError(err)
	}
	stopClose := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopClose()
	_ = raw.SetDeadline(time.Now().Add(c.timeout()))
	hostKeys := c.HostKeys
	if hostKeys == nil {
		hostKeys = NewTOFUStore()
	}
	cfg := &ssh.ClientConfig{
		User:            cred.Username,
		Auth:            []ssh.AuthMethod{ssh.Password(cred.Password)},
		HostKeyCallback: hostKeys.HostKeyCallback(),
		Timeout:         c.timeout(),
		ClientVersion:   c.ClientVer,
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		return nil, classifyDialError(err)
	}
	stopClose()
	_ = raw.SetDeadline(time.Time{})
	return &SSHExecutor{client: ssh.NewClient(clientConn, chans, reqs), addr: addr}, nil
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.max - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// SSHExecutor implements exploit.Executor over an SSH client.
type SSHExecutor struct {
	client *ssh.Client
	addr   string
	mu     sync.Mutex
	closed bool
}

// Kind implements Executor.
func (e *SSHExecutor) Kind() string { return "ssh" }

func (e *SSHExecutor) ensureOpen() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.client == nil {
		return ErrClosed
	}
	return nil
}

// Run executes one command on the remote host, returning combined stdout+stderr
// truncated to 1 MiB. A non-zero remote exit status is returned as exitCode
// with nil error; transport/timeout errors return an error.
func (e *SSHExecutor) Run(ctx context.Context, cmd string, timeout time.Duration) (string, int, error) {
	if err := e.ensureOpen(); err != nil {
		return "", -1, err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	sess, err := e.client.NewSession()
	if err != nil {
		return "", -1, fmt.Errorf("ssh executor: new session: %w", err)
	}
	defer sess.Close()
	out := &limitedBuffer{max: 1 << 20}
	sess.Stdout = out
	sess.Stderr = out
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		_ = sess.Close()
		return out.String(), -1, ctx.Err()
	case <-timer.C:
		_ = sess.Close()
		return out.String(), -1, fmt.Errorf("%w: ssh command timed out", ErrTimeout)
	case err := <-done:
		if err == nil {
			return out.String(), 0, nil
		}
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			return out.String(), ee.ExitStatus(), nil
		}
		return out.String(), -1, fmt.Errorf("ssh executor: run: %w", err)
	}
}

// Upload streams base64-encoded data into remotePath and chmods it.
func (e *SSHExecutor) Upload(ctx context.Context, r io.Reader, remotePath string, mode fs.FileMode) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	if !strings.HasPrefix(remotePath, "/") && !strings.HasPrefix(remotePath, "./") && !strings.HasPrefix(remotePath, "~/") {
		return errors.New("propagation: remote path must be absolute, ./relative or ~/relative")
	}
	data, err := io.ReadAll(io.LimitReader(r, (64<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 64<<20 {
		return errors.New("propagation: upload exceeds 64 MiB limit")
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	// Use stdin so large payloads never exceed command-line argument limits.
	cmd := "base64 -d > " + shellQuote(remotePath)
	if err := e.runWithInput(ctx, cmd, strings.NewReader(encoded), 15*time.Second); err != nil {
		return fmt.Errorf("propagation: upload write %s: %w", remotePath, err)
	}
	if err := e.runWithInput(ctx, fmt.Sprintf("chmod %04o %s", mode.Perm(), shellQuote(remotePath)), nil, 5*time.Second); err != nil {
		return fmt.Errorf("propagation: upload chmod %s: %w", remotePath, err)
	}
	return nil
}

func (e *SSHExecutor) runWithInput(ctx context.Context, cmd string, stdin io.Reader, timeout time.Duration) error {
	sess, err := e.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = stdin
	var stderr limitedBuffer
	stderr.max = 64 << 10
	sess.Stdout = io.Discard
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		_ = sess.Close()
		return ctx.Err()
	case <-timer.C:
		_ = sess.Close()
		return fmt.Errorf("%w: ssh upload timed out", ErrTimeout)
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
}

// Close closes the SSH client.
func (e *SSHExecutor) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.client != nil {
		return e.client.Close()
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
