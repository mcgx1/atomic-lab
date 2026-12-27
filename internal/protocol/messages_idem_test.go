package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTaskAssignIdempotencyAndLeaseFields(t *testing.T) {
	const raw = `{"task_id":"t-1","type":"noop","payload":{"n":1},"ttl_sec":30,"idempotency_key":"idem-1","lease_id":"lease-7"}`
	var ta TaskAssign
	if err := UnmarshalPayload([]byte(raw), &ta); err != nil {
		t.Fatalf("strict decode with optional fields: %v", err)
	}
	if ta.TaskID != "t-1" || ta.Type != "noop" || ta.TTLSeconds != 30 || ta.IdempotencyKey != "idem-1" || ta.LeaseID != "lease-7" {
		t.Fatalf("decoded TaskAssign = %+v", ta)
	}

	// Old messages without the optional fields still decode strictly as "".
	var legacy TaskAssign
	if err := UnmarshalPayload([]byte(`{"task_id":"t-old","type":"ping","payload":{"x":true},"ttl_sec":5}`), &legacy); err != nil {
		t.Fatalf("strict decode of legacy assignment: %v", err)
	}
	if legacy.TaskID != "t-old" || legacy.IdempotencyKey != "" || legacy.LeaseID != "" {
		t.Fatalf("legacy TaskAssign = %+v", legacy)
	}

	// Empty optional fields stay off the wire (omitempty).
	b, err := MarshalPayload(TaskAssign{TaskID: "t-2", Type: "noop"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "idempotency_key") || strings.Contains(string(b), "lease_id") {
		t.Fatalf("empty optional fields were serialized: %s", b)
	}
	b, err = MarshalPayload(ta)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"idempotency_key":"idem-1"`) || !strings.Contains(string(b), `"lease_id":"lease-7"`) {
		t.Fatalf("set optional fields missing from wire form: %s", b)
	}

	// Strict mode still rejects fields that were never declared.
	if err := UnmarshalPayload([]byte(`{"task_id":"t-3","type":"noop","unknown_field":1}`), &TaskAssign{}); err == nil {
		t.Fatal("strict decode accepted an unknown TaskAssign field")
	}
}

func TestTaskResultOptionalEchoFields(t *testing.T) {
	const raw = `{"task_id":"t-1","status":"ok","output":{"pong":true},"idempotency_key":"idem-1","lease_id":"lease-7"}`
	var tr TaskResult
	if err := UnmarshalPayload([]byte(raw), &tr); err != nil {
		t.Fatalf("strict decode with echo fields: %v", err)
	}
	if tr.TaskID != "t-1" || tr.Status != "ok" || tr.IdempotencyKey != "idem-1" || tr.LeaseID != "lease-7" {
		t.Fatalf("decoded TaskResult = %+v", tr)
	}
	if string(tr.Output) != `{"pong":true}` {
		t.Fatalf("decoded TaskResult output = %s", tr.Output)
	}

	// Results without echo fields keep the exact legacy wire form.
	b, err := MarshalPayload(TaskResult{TaskID: "t-2", Status: "ok", Output: json.RawMessage(`{"pong":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "idempotency_key") || strings.Contains(string(b), "lease_id") {
		t.Fatalf("empty echo fields were serialized: %s", b)
	}
	var legacy TaskResult
	if err := UnmarshalPayload(b, &legacy); err != nil {
		t.Fatalf("strict decode of legacy result: %v", err)
	}
	if legacy.TaskID != "t-2" || legacy.Status != "ok" || legacy.IdempotencyKey != "" || legacy.LeaseID != "" {
		t.Fatalf("legacy TaskResult = %+v", legacy)
	}
}
