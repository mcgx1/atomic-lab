// Package propagation implements credential-based reachability in the lab:
// scope enforcement, SSH/Telnet weak-credential connectors and a small engine
// that returns an exploit.Executor for post-exploitation delivery.
package propagation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"atomic-lab/internal/propagation/exploit"
)

var (
	ErrOutOfScope          = errors.New("propagation: target outside allowed lab scope")
	ErrUnsupportedProtocol = errors.New("propagation: unsupported protocol")
	ErrAuthFailed          = errors.New("propagation: authentication failed")
	ErrTimeout             = errors.New("propagation: timeout")
	ErrUnreachable         = errors.New("propagation: unreachable")
	ErrHostKeyMismatch     = errors.New("propagation: ssh host key mismatch")
	ErrClosed              = errors.New("propagation: session closed")
	// ErrTargetLocked reports that a target is locked out or still in its
	// lockout cooldown window, so no further credential attempt was made.
	// When the underlying error was an authentication failure, the returned
	// error wraps both ErrTargetLocked and ErrAuthFailed.
	ErrTargetLocked = errors.New("propagation: target locked out")
)

// Target is one network endpoint to reach.
type Target struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol,omitempty"` // "ssh" or "telnet"; inferred from port when empty
}

// Credential is one lab username/password pair. Never log Password.
type Credential struct {
	ID       string `json:"id,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// String returns a redacted representation safe for logs.
func (c Credential) String() string {
	return fmt.Sprintf("credential{id=%q profile=%q user=%q password=***}", c.ID, c.Profile, c.Username)
}

// Outcome reports a successful login.
type Outcome struct {
	Target     Target
	Protocol   string
	Credential Credential
	Executor   exploit.Executor
	Elapsed    time.Duration
}

// Redacted returns a log-safe summary.
func (o Outcome) Redacted() string {
	return fmt.Sprintf("protocol=%s target=%s:%d user=%q credential_id=%q elapsed=%s", o.Protocol, o.Target.Address, o.Target.Port, o.Credential.Username, o.Credential.ID, o.Elapsed.Round(time.Millisecond))
}

// Close releases the executor.
func (o *Outcome) Close() error {
	if o == nil || o.Executor == nil {
		return nil
	}
	return o.Executor.Close()
}

// Connector performs protocol-specific credential login.
type Connector interface {
	Protocol() string
	Dial(ctx context.Context, target Target, cred Credential) (exploit.Executor, error)
}

// InferProtocol returns explicit protocol or a default from the port.
func InferProtocol(t Target) string {
	if p := strings.ToLower(strings.TrimSpace(t.Protocol)); p != "" {
		return p
	}
	switch t.Port {
	case 22, 2222:
		return "ssh"
	case 23, 2323, 23231:
		return "telnet"
	default:
		return ""
	}
}

// DefaultPort returns the conventional port for a protocol.
func DefaultPort(protocol string) int {
	switch strings.ToLower(protocol) {
	case "ssh":
		return 22
	case "telnet":
		return 23
	default:
		return 0
	}
}
