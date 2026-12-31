// Package protocol defines the newline-delimited JSON contract used between
// Atomic's relay daemon and the tox-transport sidecar.
//
// This package deliberately has no cgo or toxcore dependency so that framing,
// key validation, command validation, and allowlist handling can be unit tested
// without libtoxcore installed.
package protocol

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxLineBytes is the maximum size of one inbound JSONL line, excluding
	// its trailing newline (and optional CR).
	MaxLineBytes = 64 * 1024

	PublicKeyHexLen  = 64
	ToxAddressHexLen = 76

	// These match the vendored toxcore-0.2.25 headers:
	// TOX_MAX_MESSAGE_LENGTH = 1372, TOX_MAX_FRIEND_REQUEST_LENGTH = 921.
	MaxMessageBytes       = 1372
	MaxFriendRequestBytes = 921
)

const (
	CommandSend         = "send"
	CommandAddFriend    = "add_friend"
	CommandAcceptFriend = "accept_friend"
	CommandRemoveFriend = "remove_friend"
	CommandStatus       = "status"
)

var (
	ErrEmptyLine   = errors.New("empty command line")
	ErrLineTooLong = fmt.Errorf("inbound line exceeds %d bytes", MaxLineBytes)
)

// Command is one inbound JSONL object from the relay.
//
// Address is an optional extension to the add_friend command. libtoxcore's
// tox_friend_add() requires a full 76-hex-digit Tox address (public key,
// nospam, checksum); a 64-hex-digit public key alone is not sufficient.
type Command struct {
	Type      string `json:"type"`
	To        string `json:"to,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	Address   string `json:"address,omitempty"`
	Message   string `json:"message,omitempty"`
}

// Allowlist is a set of normalised (lower-case) 64-hex-digit public keys.
type Allowlist map[string]struct{}

// NormalizePublicKey validates a 64-hex-digit Tox public key and returns its
// lower-case form. It never includes the input value in an error message.
func NormalizePublicKey(s string) (string, error) {
	return normalizeHex(s, "public_key", PublicKeyHexLen)
}

// NormalizeToxAddress validates a 76-hex-digit Tox address and returns its
// lower-case form. It never includes the input value in an error message.
func NormalizeToxAddress(s string) (string, error) {
	return normalizeHex(s, "address", ToxAddressHexLen)
}

func normalizeHex(s, field string, n int) (string, error) {
	if len(s) != n {
		return "", fmt.Errorf("%s must be exactly %d hex characters", field, n)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("%s must be valid hex", field)
	}
	return strings.ToLower(s), nil
}

// ParseAllowlist parses a comma-separated list of public keys. Whitespace
// around each entry is ignored. An empty flag value yields an empty allowlist,
// which denies every peer.
func ParseAllowlist(raw string) (Allowlist, error) {
	allow := make(Allowlist)
	for i, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		key, err := NormalizePublicKey(entry)
		if err != nil {
			return nil, fmt.Errorf("allowlist entry %d: %w", i+1, err)
		}
		allow[key] = struct{}{}
	}
	return allow, nil
}

// Allowed reports whether pubkey is in the allowlist. Comparisons are
// case-insensitive for hex digits.
func (a Allowlist) Allowed(pubkey string) bool {
	_, ok := a[strings.ToLower(pubkey)]
	return ok
}

// ParseCommand validates one inbound JSONL line. Unknown fields, trailing
// JSON, malformed keys, unknown command types, and out-of-range messages are
// rejected. The returned Command has its public_key/address/to fields
// normalised to lower case; message text is preserved byte-for-byte.
func ParseCommand(line []byte) (Command, error) {
	if len(line) > MaxLineBytes {
		return Command{}, ErrLineTooLong
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return Command{}, ErrEmptyLine
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var cmd Command
	if err := dec.Decode(&cmd); err != nil {
		return Command{}, fmt.Errorf("invalid JSON command: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Command{}, errors.New("invalid JSON command: trailing data")
		}
		return Command{}, fmt.Errorf("invalid JSON command: %w", err)
	}

	switch cmd.Type {
	case CommandSend:
		if len(cmd.Message) == 0 {
			return Command{}, errors.New("send requires a non-empty message")
		}
		if len(cmd.Message) > MaxMessageBytes {
			return Command{}, fmt.Errorf("send message exceeds %d bytes", MaxMessageBytes)
		}
		to, err := NormalizePublicKey(cmd.To)
		if err != nil {
			return Command{}, fmt.Errorf("send: %w", err)
		}
		cmd.To = to

	case CommandAddFriend:
		key, err := NormalizePublicKey(cmd.PublicKey)
		if err != nil {
			return Command{}, fmt.Errorf("add_friend: %w", err)
		}
		cmd.PublicKey = key
		if cmd.Message == "" {
			return Command{}, errors.New("add_friend requires a non-empty message")
		}
		if len(cmd.Message) > MaxFriendRequestBytes {
			return Command{}, fmt.Errorf("add_friend message exceeds %d bytes", MaxFriendRequestBytes)
		}
		if cmd.Address != "" {
			address, err := NormalizeToxAddress(cmd.Address)
			if err != nil {
				return Command{}, fmt.Errorf("add_friend: %w", err)
			}
			if !strings.HasPrefix(address, key) {
				return Command{}, errors.New("add_friend: address does not match public_key")
			}
			cmd.Address = address
		}

	case CommandAcceptFriend, CommandRemoveFriend:
		key, err := NormalizePublicKey(cmd.PublicKey)
		if err != nil {
			return Command{}, fmt.Errorf("%s: %w", cmd.Type, err)
		}
		cmd.PublicKey = key

	case CommandStatus:
		// No required fields.

	default:
		return Command{}, fmt.Errorf("unknown command type %q", cmd.Type)
	}

	return cmd, nil
}

// Outbound event types. The relay consumes these on the sidecar's stdout.

type ReadyEvent struct {
	Type      string `json:"type"`
	ToxID     string `json:"tox_id"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
}

type MessageEvent struct {
	Type    string `json:"type"`
	From    string `json:"from"`
	Message string `json:"message"`
}

type FriendRequestEvent struct {
	Type    string `json:"type"`
	From    string `json:"from"`
	Message string `json:"message"`
}

type StatusEvent struct {
	Type   string `json:"type"`
	Online bool   `json:"online"`
	Friend string `json:"friend,omitempty"`
}

type ErrorEvent struct {
	Type  string `json:"type"`
	Error string `json:"error"`
}

func NewReadyEvent(toxID, publicKey, name string) ReadyEvent {
	return ReadyEvent{Type: "ready", ToxID: toxID, PublicKey: publicKey, Name: name}
}

func NewMessageEvent(from, message string) MessageEvent {
	return MessageEvent{Type: "message", From: from, Message: message}
}

func NewFriendRequestEvent(from, message string) FriendRequestEvent {
	return FriendRequestEvent{Type: "friend_request", From: from, Message: message}
}

func NewStatusEvent(online bool, friend string) StatusEvent {
	return StatusEvent{Type: "status", Online: online, Friend: friend}
}

func NewErrorEvent(message string) ErrorEvent {
	return ErrorEvent{Type: "error", Error: message}
}

// MarshalLine encodes one event as a single JSON line terminated by '\n'.
// encoding/json escapes any newlines inside message strings, so a message
// can never split into multiple protocol lines.
func MarshalLine(v any) ([]byte, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// WriteLine writes one JSONL event to w in a single Write call.
func WriteLine(w io.Writer, v any) error {
	line, err := MarshalLine(v)
	if err != nil {
		return err
	}
	_, err = w.Write(line)
	return err
}

// ReadLine reads one line from r with a bounded amount of retained memory.
//
// The returned slice excludes the trailing '\n' and an optional '\r'. A line
// longer than max bytes (excluding those terminators) is fully discarded up to
// the next newline and reported as ErrLineTooLong; the caller can continue
// reading subsequent lines. A final line without a newline is returned when
// EOF is reached. If there is no data before EOF, ReadLine returns io.EOF.
func ReadLine(r *bufio.Reader, max int) ([]byte, error) {
	if max < 0 {
		return nil, errors.New("line limit must not be negative")
	}

	var line []byte
	tooLong := false

readLoop:
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 && !tooLong {
			// Keep room for "\n" and "\r\n" terminators; the limit is
			// applied to the content after terminators are stripped.
			if len(line)+len(frag) > max+2 {
				tooLong = true
				line = nil
			} else {
				line = append(line, frag...)
			}
		}

		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err == nil:
			break readLoop
		case errors.Is(err, io.EOF):
			if tooLong {
				return nil, ErrLineTooLong
			}
			if len(line) == 0 {
				return nil, io.EOF
			}
			break readLoop
		default:
			return nil, err
		}
	}

	if tooLong {
		return nil, ErrLineTooLong
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) > max {
		return nil, ErrLineTooLong
	}
	return line, nil
}
