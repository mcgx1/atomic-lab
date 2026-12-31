package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func testKey(hexByte string) string {
	return strings.Repeat(hexByte, PublicKeyHexLen/2)
}

func TestParseCommandValid(t *testing.T) {
	key := testKey("ab")
	upperKey := strings.ToUpper(key)
	addr := key + "01020304" + "abcd"
	upperAddr := strings.ToUpper(addr)

	tests := []struct {
		name string
		line string
		want Command
	}{
		{
			name: "send normalises key and preserves message",
			line: fmt.Sprintf(`{"type":"send","to":"%s","message":"hello\nworld"}`, upperKey),
			want: Command{Type: CommandSend, To: key, Message: "hello\nworld"},
		},
		{
			name: "send accepts whitespace-only body",
			line: fmt.Sprintf(`{"type":"send","to":"%s","message":"   "}`, key),
			want: Command{Type: CommandSend, To: key, Message: "   "},
		},
		{
			name: "add_friend with optional address",
			line: fmt.Sprintf(`{"type":"add_friend","public_key":"%s","address":"%s","message":"request text"}`, upperKey, upperAddr),
			want: Command{Type: CommandAddFriend, PublicKey: key, Address: addr, Message: "request text"},
		},
		{
			name: "add_friend parses without address for engine-side error",
			line: fmt.Sprintf(`{"type":"add_friend","public_key":"%s","message":"request text"}`, key),
			want: Command{Type: CommandAddFriend, PublicKey: key, Message: "request text"},
		},
		{
			name: "accept_friend",
			line: fmt.Sprintf(`{"type":"accept_friend","public_key":"%s"}`, upperKey),
			want: Command{Type: CommandAcceptFriend, PublicKey: key},
		},
		{
			name: "remove_friend",
			line: fmt.Sprintf(`{"type":"remove_friend","public_key":"%s"}`, key),
			want: Command{Type: CommandRemoveFriend, PublicKey: key},
		},
		{
			name: "status",
			line: `{"type":"status"}`,
			want: Command{Type: CommandStatus},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseCommand([]byte(tt.line))
			if err != nil {
				t.Fatalf("ParseCommand() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("ParseCommand() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestParseCommandInvalid(t *testing.T) {
	key := testKey("ab")
	otherKey := testKey("cd")
	longMessage := strings.Repeat("m", MaxMessageBytes+1)
	longRequest := strings.Repeat("r", MaxFriendRequestBytes+1)

	tests := []struct {
		name string
		line string
	}{
		{"empty line", ""},
		{"whitespace line", " \t\r"},
		{"oversized line", strings.Repeat("a", MaxLineBytes+1)},
		{"malformed JSON", `{"type":"send"`},
		{"trailing JSON", `{"type":"status"}{"type":"status"}`},
		{"unknown field", `{"type":"status","extra":1}`},
		{"unknown command", `{"type":"bogus"}`},
		{"null document", `null`},
		{"array document", `[]`},
		{"non-string type", `{"type":1}`},
		{"send missing to", `{"type":"send","message":"hi"}`},
		{"send short key", `{"type":"send","to":"abcd","message":"hi"}`},
		{"send non-hex key", fmt.Sprintf(`{"type":"send","to":"%s","message":"hi"}`, strings.Repeat("zz", 32))},
		{"send empty message", fmt.Sprintf(`{"type":"send","to":"%s","message":""}`, key)},
		{"send missing message", fmt.Sprintf(`{"type":"send","to":"%s"}`, key)},
		{"send message too long", fmt.Sprintf(`{"type":"send","to":"%s","message":"%s"}`, key, longMessage)},
		{"add_friend short key", `{"type":"add_friend","public_key":"abcd","message":"hi"}`},
		{"add_friend empty message", fmt.Sprintf(`{"type":"add_friend","public_key":"%s"}`, key)},
		{"add_friend message too long", fmt.Sprintf(`{"type":"add_friend","public_key":"%s","message":"%s"}`, key, longRequest)},
		{"add_friend short address", fmt.Sprintf(`{"type":"add_friend","public_key":"%s","message":"hi","address":"%s"}`, key, key+"01020304abc")},
		{"add_friend non-hex address", fmt.Sprintf(`{"type":"add_friend","public_key":"%s","message":"hi","address":"%s"}`, key, key+"01020304zzzz")},
		{"add_friend mismatched address", fmt.Sprintf(`{"type":"add_friend","public_key":"%s","message":"hi","address":"%s"}`, key, otherKey+"01020304abcd")},
		{"accept_friend invalid key", `{"type":"accept_friend","public_key":"abcd"}`},
		{"remove_friend invalid key", `{"type":"remove_friend","public_key":"zzzz"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseCommand([]byte(tt.line)); err == nil {
				t.Fatalf("ParseCommand() accepted invalid input %q", tt.name)
			}
		})
	}

	if _, err := ParseCommand([]byte(strings.Repeat("a", MaxLineBytes+1))); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("oversized line error = %v, want ErrLineTooLong", err)
	}
}

func TestAllowlist(t *testing.T) {
	key := testKey("ab")
	upperKey := strings.ToUpper(key)

	empty, err := ParseAllowlist("")
	if err != nil {
		t.Fatalf("ParseAllowlist(empty) error = %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("ParseAllowlist(empty) len = %d, want 0", len(empty))
	}
	if empty.Allowed(key) {
		t.Fatal("empty allowlist unexpectedly allowed a key")
	}

	allow, err := ParseAllowlist("  " + upperKey + " ,, " + key + " , ")
	if err != nil {
		t.Fatalf("ParseAllowlist() error = %v", err)
	}
	if len(allow) != 1 {
		t.Fatalf("ParseAllowlist() len = %d, want 1", len(allow))
	}
	if !allow.Allowed(key) || !allow.Allowed(upperKey) {
		t.Fatal("allowlist should match both lower- and upper-case hex")
	}

	for _, raw := range []string{"not-a-key", key + ",zzzz", key + ",abcd"} {
		if _, err := ParseAllowlist(raw); err == nil {
			t.Fatalf("ParseAllowlist(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestReadLineBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		max     int
		want    string
		wantErr error
	}{
		{name: "exact LF", input: "0123456789\n", max: 10, want: "0123456789"},
		{name: "exact CRLF", input: "0123456789\r\n", max: 10, want: "0123456789"},
		{name: "one over LF", input: "0123456789X\n", max: 10, wantErr: ErrLineTooLong},
		{name: "one over CRLF", input: "0123456789X\r\n", max: 10, wantErr: ErrLineTooLong},
		{name: "final line without newline", input: "0123456789", max: 10, want: "0123456789"},
		{name: "final line one over without newline", input: "0123456789X", max: 10, wantErr: ErrLineTooLong},
		{name: "blank line", input: "\n", max: 10, want: ""},
		{name: "empty input", input: "", max: 10, wantErr: io.EOF},
		{name: "CRLF only", input: "\r\n", max: 10, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			br := bufio.NewReaderSize(strings.NewReader(tt.input), 4)
			got, err := ReadLine(br, tt.max)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadLine() error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && string(got) != tt.want {
				t.Fatalf("ReadLine() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadLineDiscardsOversizedAndContinues(t *testing.T) {
	input := strings.Repeat("x", 5000) + "\nnext\n" + "final"
	br := bufio.NewReaderSize(strings.NewReader(input), 64)

	if _, err := ReadLine(br, 10); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("first ReadLine() error = %v, want ErrLineTooLong", err)
	}
	got, err := ReadLine(br, 10)
	if err != nil || string(got) != "next" {
		t.Fatalf("second ReadLine() = %q, %v; want \"next\", nil", got, err)
	}
	got, err = ReadLine(br, 10)
	if err != nil || string(got) != "final" {
		t.Fatalf("third ReadLine() = %q, %v; want \"final\", nil", got, err)
	}
	if _, err := ReadLine(br, 10); !errors.Is(err, io.EOF) {
		t.Fatalf("final ReadLine() error = %v, want io.EOF", err)
	}
}

func TestReadLineAtProtocolMaximum(t *testing.T) {
	content := strings.Repeat("a", MaxLineBytes)
	br := bufio.NewReaderSize(strings.NewReader(content+"\r\n"), 4096)
	got, err := ReadLine(br, MaxLineBytes)
	if err != nil {
		t.Fatalf("ReadLine() error = %v", err)
	}
	if len(got) != MaxLineBytes {
		t.Fatalf("ReadLine() len = %d, want %d", len(got), MaxLineBytes)
	}
}

func TestReadLineNegativeLimit(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("x\n"))
	if _, err := ReadLine(br, -1); err == nil {
		t.Fatal("ReadLine() with negative limit unexpectedly succeeded")
	}
}

func TestMarshalLineEvents(t *testing.T) {
	key := testKey("ab")

	line, err := MarshalLine(NewReadyEvent("toxid", key, "bridge"))
	if err != nil {
		t.Fatalf("MarshalLine(ready) error = %v", err)
	}
	var ready map[string]any
	if err := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &ready); err != nil {
		t.Fatalf("ready event is not valid JSON: %v", err)
	}
	if ready["type"] != "ready" || ready["tox_id"] != "toxid" || ready["public_key"] != key || ready["name"] != "bridge" {
		t.Fatalf("ready event = %#v", ready)
	}

	line, err = MarshalLine(NewMessageEvent(key, "line one\nline two"))
	if err != nil {
		t.Fatalf("MarshalLine(message) error = %v", err)
	}
	if bytes.Count(line, []byte("\n")) != 1 || line[len(line)-1] != '\n' {
		t.Fatalf("message event must be exactly one JSON line: %q", line)
	}
	var msg MessageEvent
	if err := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &msg); err != nil {
		t.Fatalf("message event is not valid JSON: %v", err)
	}
	if msg.Type != "message" || msg.From != key || msg.Message != "line one\nline two" {
		t.Fatalf("message event = %#v", msg)
	}

	line, err = MarshalLine(NewStatusEvent(false, ""))
	if err != nil {
		t.Fatalf("MarshalLine(status) error = %v", err)
	}
	var status map[string]any
	if err := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &status); err != nil {
		t.Fatalf("status event is not valid JSON: %v", err)
	}
	if status["type"] != "status" || status["online"] != false {
		t.Fatalf("status event = %#v", status)
	}
	if _, exists := status["friend"]; exists {
		t.Fatalf("self status must omit friend: %#v", status)
	}

	line, err = MarshalLine(NewStatusEvent(true, key))
	if err != nil {
		t.Fatalf("MarshalLine(friend status) error = %v", err)
	}
	if err := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &status); err != nil {
		t.Fatalf("friend status event is not valid JSON: %v", err)
	}
	if status["friend"] != key || status["online"] != true {
		t.Fatalf("friend status event = %#v", status)
	}

	var buf bytes.Buffer
	if err := WriteLine(&buf, NewErrorEvent("boom")); err != nil {
		t.Fatalf("WriteLine() error = %v", err)
	}
	if bytes.Count(buf.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("WriteLine() must write one line: %q", buf.Bytes())
	}
}
