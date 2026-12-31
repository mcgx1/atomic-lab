package toxnet

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestParseCommandBasics(t *testing.T) {
	r := newTestRouter(t, newFakeStore(), newTestClock())
	for _, tc := range []struct {
		input string
		name  string
	}{
		{"HELP", "help"},
		{"  stats  ", "stats"},
		{"LIST", "list"},
		{"tasks", "tasks"},
		{"TASKS 7", "tasks"},
	} {
		cmd, err := r.parseCommand(tc.input)
		if err != nil {
			t.Fatalf("parseCommand(%q): %v", tc.input, err)
		}
		if cmd.name != tc.name {
			t.Errorf("parseCommand(%q).name=%q, want %q", tc.input, cmd.name, tc.name)
		}
		if tc.name == "tasks" {
			want := defaultTaskLimit
			if tc.input == "TASKS 7" {
				want = 7
			}
			if cmd.taskLimit != want {
				t.Errorf("tasks limit=%d, want %d", cmd.taskLimit, want)
			}
		}
	}

	cmd, err := r.parseCommand("EXEC agent-1 PING")
	if err != nil {
		t.Fatalf("parse exec: %v", err)
	}
	if cmd.name != "exec" || cmd.agentID != "agent-1" || cmd.taskType != "ping" || string(cmd.payload) != "{}" {
		t.Fatalf("unexpected exec parse: %+v payload=%q", cmd, cmd.payload)
	}

	cmd, err = r.parseCommand(`exec agent-1 telemetry {"path": "a  b", "n": 1}`)
	if err != nil {
		t.Fatalf("parse exec JSON: %v", err)
	}
	wantPayload := `{"path": "a  b", "n": 1}`
	if string(cmd.payload) != wantPayload {
		t.Errorf("JSON payload not preserved: got %q, want %q", cmd.payload, wantPayload)
	}

	cmd, err = r.parseCommand("cancel task-123")
	if err != nil || cmd.name != "cancel" || cmd.taskID != "task-123" {
		t.Fatalf("parse cancel: %+v err=%v", cmd, err)
	}

	cmd, err = r.parseCommand("masslinux ping")
	if err != nil || cmd.osFilter != "linux" || cmd.taskType != "ping" || string(cmd.payload) != "{}" {
		t.Fatalf("parse masslinux: %+v err=%v", cmd, err)
	}
	cmd, err = r.parseCommand("masswin telemetry")
	if err != nil || cmd.osFilter != "windows" || cmd.taskType != "telemetry" {
		t.Fatalf("parse masswin: %+v err=%v", cmd, err)
	}
	cmd, err = r.parseCommand(`mass evasion_check {"level":2}`)
	if err != nil || cmd.osFilter != "" || cmd.taskType != "evasion_check" || string(cmd.payload) != `{"level":2}` {
		t.Fatalf("parse mass: %+v err=%v payload=%q", cmd, err, cmd.payload)
	}
}

func TestParseKVPayload(t *testing.T) {
	r := newTestRouter(t, newFakeStore(), newTestClock())
	cmd, err := r.parseCommand(`exec agent-1 update mode=fast count=3 ratio=0.5 enabled=true disabled=false missing=null name="hello=world" empty=`)
	if err != nil {
		t.Fatalf("parse k=v: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(cmd.payload, &got); err != nil {
		t.Fatalf("payload is not valid JSON: %v (%s)", err, cmd.payload)
	}
	want := map[string]any{
		"mode":     "fast",
		"count":    float64(3),
		"ratio":    0.5,
		"enabled":  true,
		"disabled": false,
		"missing":  nil,
		"name":     "hello=world",
		"empty":    "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("k=v payload mismatch:\n got=%#v\nwant=%#v", got, want)
	}
}

func TestParseEnvelope(t *testing.T) {
	r := newTestRouter(t, newFakeStore(), newTestClock())
	cmd, err := r.parseCommand(`{"id":"abc_DEF-1.2:3","cmd":"STATS"}`)
	if err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	if !cmd.envelope || cmd.envelopeID != "abc_DEF-1.2:3" || cmd.name != "stats" {
		t.Fatalf("unexpected envelope parse: %+v", cmd)
	}
	// An envelope without an id is still a command, and falls back to the
	// two-second plain duplicate window.
	cmd, err = r.parseCommand(`{"cmd":"help"}`)
	if err != nil || !cmd.envelope || cmd.envelopeID != "" || cmd.name != "help" {
		t.Fatalf("envelope without id: %+v err=%v", cmd, err)
	}

	bad := []string{
		`{"cmd":""}`,
		`{"cmd":123}`,
		`{"id":"x","cmd":"stats","extra":1}`,
		`{"id":"bad id","cmd":"stats"}`,
		`{"id":"x","cmd":"stats"} trailing`,
		`{"id":"x","cmd":"stats"}{"a":1}`,
		`{"id":"x"}`,
		`{"id":"` + strings.Repeat("x", 129) + `","cmd":"stats"}`,
	}
	for _, in := range bad {
		if _, err := r.parseCommand(in); err == nil {
			t.Errorf("parseCommand(%q) succeeded, want error", in)
		}
	}
}

func TestParseCommandRejectsMalformedInput(t *testing.T) {
	r := newTestRouter(t, newFakeStore(), newTestClock())
	bad := []string{
		"",
		"   ",
		"bogus",
		"help extra",
		"stats extra",
		"list extra",
		"exec",
		"exec agent-1",
		"exec bad/id ping",
		"exec agent-1 local_privesc_run",
		"exec agent-1 persist_",
		"exec agent-1 unknown_type",
		"exec agent-1 ping {bad}",
		`exec agent-1 ping {"a":1,}`,
		`exec agent-1 ping {"a":1} {"b":2}`,
		`exec agent-1 ping {"a":1,"a":2}`,
		`exec agent-1 ping {"a":{"x":1,"x":2}}`,
		`exec agent-1 ping k={"a":[1,2]}`,
		`exec agent-1 ping [1,2]`,
		"exec agent-1 ping a=1 a=2",
		"exec agent-1 ping notpair",
		"exec agent-1 ping =1",
		"exec agent-1 ping a",
		`exec agent-1 ping key={"a":1}`,
		`exec agent-1 ping key=[1]`,
		`exec agent-1 ping key="unterminated`,
		"mass",
		"masslinux",
		"masswin",
		"mass local_privesc_run",
		"mass ping {bad}",
		"cancel",
		"cancel task-1 extra",
		"cancel bad/id",
		"tasks 0",
		"tasks 101",
		"tasks -1",
		"tasks abc",
		"tasks 5 6",
	}
	for _, in := range bad {
		if _, err := r.parseCommand(in); err == nil {
			t.Errorf("parseCommand(%q) succeeded, want error", in)
		}
	}
}

func TestParsePayloadBounds(t *testing.T) {
	r := newTestRouter(t, newFakeStore(), newTestClock(), func(c *Config) {
		c.MaxPayloadBytes = 32
	})
	if _, err := r.parseCommand("exec agent-1 ping k=" + strings.Repeat("v", 40)); err == nil {
		t.Fatal("oversized k=v payload accepted")
	}
	if _, err := r.parseCommand(`exec agent-1 ping {"k":"` + strings.Repeat("v", 40) + `"}`); err == nil {
		t.Fatal("oversized JSON payload accepted")
	}
	cmd, err := r.parseCommand(`exec agent-1 ping {"k":"` + strings.Repeat("v", 10) + `"}`)
	if err != nil {
		t.Fatalf("payload within limit rejected: %v", err)
	}
	if len(cmd.payload) > 32 {
		t.Fatalf("payload len=%d exceeds configured max", len(cmd.payload))
	}
}

func TestParsePayloadJSONDepth(t *testing.T) {
	r := newTestRouter(t, newFakeStore(), newTestClock())
	deep := `{"a":` + strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1) + `}`
	if _, err := r.parseCommand("exec agent-1 ping " + deep); err == nil {
		t.Fatal("over-deep JSON payload accepted")
	}
	ok := `{"a":` + strings.Repeat("[", 8) + "1" + strings.Repeat("]", 8) + `}`
	if _, err := r.parseCommand("exec agent-1 ping " + ok); err != nil {
		t.Fatalf("nested JSON within depth limit rejected: %v", err)
	}
}

func TestAllowedTaskTypes(t *testing.T) {
	allowed := []string{
		"noop", "ping", "telemetry", "local_privesc_check", "update", "attack", "harvest_credentials",
		"persist_install", "persist_uninstall", "persist_status", "persist_custom",
		"evasion_check", "evasion_clean", "evasion_timestomp", "evasion_masquerade", "evasion_x",
		"keylog_start", "keylog_stop", "keylog_dump", "keylog_x",
		"ransom_encrypt", "ransom_decrypt", "ransom_x",
	}
	for _, typ := range allowed {
		if !isAllowedTaskType(typ) {
			t.Errorf("isAllowedTaskType(%q)=false, want true", typ)
		}
	}
	disallowed := []string{
		"", "local_privesc_run", "persist_", "evasion_", "keylog_", "ransom_",
		"persist_bad-name", "persist_BAD", "PING", "stress", "propagate", "shell",
		"persist_" + strings.Repeat("x", 65),
	}
	for _, typ := range disallowed {
		if isAllowedTaskType(typ) {
			t.Errorf("isAllowedTaskType(%q)=true, want false", typ)
		}
	}
}
