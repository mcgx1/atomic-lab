package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// Hello is sent by an agent before authentication.
type Hello struct {
	Versions     []uint8  `json:"versions"`
	AgentID      string   `json:"agent_id"`
	EnrollID     string   `json:"enroll_id,omitempty"`
	Arch         string   `json:"arch"`
	OS           string   `json:"os,omitempty"`
	Kernel       string   `json:"kernel,omitempty"`
	AgentVersion string   `json:"agent_version"`
	NonceA       string   `json:"nonce_a"`
	Caps         []string `json:"caps,omitempty"`
}

// Challenge is sent by C2 in response to Hello.
type Challenge struct {
	SessionID  string `json:"session_id"`
	NonceS     string `json:"nonce_s"`
	TS         int64  `json:"ts"`
	EnrollID   string `json:"enroll_id,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

// AuthMessage is the agent's challenge response.
type AuthMessage struct {
	SessionID string `json:"session_id"`
	AgentID   string `json:"agent_id"`
	HMAC      string `json:"hmac"`
	PubKey    string `json:"pubkey,omitempty"`
}

// AuthOK acknowledges a successful bot registration.
type AuthOK struct {
	SessionID            string `json:"session_id"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	IdleTimeoutSec       int    `json:"idle_timeout_sec"`
	ServerTime           int64  `json:"server_time"`
}

// AuthErr reports an authentication failure.
type AuthErr struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// Heartbeat is sent periodically by an agent.
type Heartbeat struct {
	SeqHB uint64 `json:"seq_hb"`
	TS    int64  `json:"ts"`
	Load  string `json:"load,omitempty"`
}

// HeartbeatAck acknowledges a heartbeat.
type HeartbeatAck struct {
	SeqHB      uint64 `json:"seq_hb"`
	ServerTime int64  `json:"server_time"`
}

// TaskAssign sends a task to an agent.
type TaskAssign struct {
	TaskID         string          `json:"task_id"`
	Type           string          `json:"type"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	TTLSeconds     int             `json:"ttl_sec,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	// LeaseID optionally fences the assignment attempt that produced this
	// task. It is empty for legacy senders.
	LeaseID           string `json:"lease_id,omitempty"`
	Attempt           int    `json:"attempt,omitempty"`
	ExecutionDeadline int64  `json:"execution_deadline,omitempty"`
}

// TaskPoll asks the C2 to lease any pending assignments for this agent.
// Supported by agents advertising the "task_lease_v1" capability.
type TaskPoll struct {
	Limit int `json:"limit,omitempty"`
}

// TaskAccept is an optional acknowledgment from an agent.
type TaskAccept struct {
	TaskID   string `json:"task_id"`
	Accepted bool   `json:"accepted"`
	LeaseID  string `json:"lease_id,omitempty"`
	Attempt  int    `json:"attempt,omitempty"`
}

// TaskResult reports task completion.
type TaskResult struct {
	TaskID    string          `json:"task_id"`
	Status    string          `json:"status"`
	ErrorCode string          `json:"error_code,omitempty"`
	Output    json.RawMessage `json:"output,omitempty"`
	// IdempotencyKey and LeaseID optionally echo the assignment fields so a
	// replayed result still carries the identity of the current assignment.
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	LeaseID        string `json:"lease_id,omitempty"`
	Attempt        int    `json:"attempt,omitempty"`
}

// Telemetry carries periodic agent metrics.
type Telemetry struct {
	AgentID  string         `json:"agent_id"`
	Metrics  map[string]any `json:"metrics,omitempty"`
	Interval int            `json:"interval_sec,omitempty"`
}

// ErrorMessage is the generic error payload.
type ErrorMessage struct {
	Code      string `json:"code"`
	Message   string `json:"message,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// MarshalPayload JSON-encodes a message payload.
func MarshalPayload(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal payload: %w", err)
	}
	return b, nil
}

// UnmarshalPayload decodes JSON strictly (unknown fields are rejected).
func UnmarshalPayload(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("protocol: unmarshal payload: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return fmt.Errorf("protocol: trailing payload data: %w", err)
	}
	return nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err == nil {
		return fmt.Errorf("unexpected extra JSON value")
	}
	return err
}

// NewJSONFrame builds a frame whose payload is JSON-encoded v.
func NewJSONFrame(t MessageType, seq uint64, flags uint16, v any) (*Frame, error) {
	p, err := MarshalPayload(v)
	if err != nil {
		return nil, err
	}
	return NewFrame(t, seq, flags, p), nil
}
