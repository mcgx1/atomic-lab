package api

import (
	"context"
	"encoding/json"
	"testing"

	"atomic-lab/internal/store"
)

func TestTaskCreateRejectsUnsupportedAgentCapability(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, _ := bootstrapTokens(t, st)
	ctx := context.Background()
	if err := st.UpsertAgent(ctx, store.Agent{AgentID: "agent-cap", Arch: "amd64", OS: "linux", AgentVersion: "t", State: "online", Caps: []string{"noop", "ping", "task_lease_v1"}}); err != nil {
		t.Fatal(err)
	}
	// Explicit target: unsupported type is rejected before any task is created.
	rec := doReq(t, srv, "POST", "/api/v1/tasks", adminToken, map[string]any{"type": "attack", "target_selector": "agent-cap"})
	if rec.Code != 400 {
		t.Fatalf("unsupported task status=%d body=%s", rec.Code, rec.Body.String())
	}
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.Error.Code != "agent_unsupported_task" {
		t.Fatalf("unexpected error body: %s", rec.Body.String())
	}
	if tasks, _ := st.ListTasks(ctx, 50); len(tasks) != 0 {
		t.Fatalf("rejected task was persisted: %+v", tasks)
	}
	// Supported type is accepted.
	rec = doReq(t, srv, "POST", "/api/v1/tasks", adminToken, map[string]any{"type": "noop", "target_selector": "agent-cap"})
	if rec.Code != 201 {
		t.Fatalf("supported task status=%d body=%s", rec.Code, rec.Body.String())
	}
	// "all" filters out agents that do not advertise the type; if none remain -> 400.
	rec = doReq(t, srv, "POST", "/api/v1/tasks", adminToken, map[string]any{"type": "attack", "target_selector": "all"})
	if rec.Code != 400 {
		t.Fatalf("all-unsupported status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Legacy agent without recorded caps remains allowed (backward compatibility).
	if err := st.UpsertAgent(ctx, store.Agent{AgentID: "agent-legacy", Arch: "amd64", OS: "linux", AgentVersion: "old", State: "online"}); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, srv, "POST", "/api/v1/tasks", adminToken, map[string]any{"type": "attack", "target_selector": "agent-legacy"})
	if rec.Code != 201 {
		t.Fatalf("legacy task status=%d body=%s", rec.Code, rec.Body.String())
	}
	// mixed "all": only capable/legacy agents receive assignments; the filtered
	// agent-cap is skipped for attack, legacy is kept, so request succeeds.
	rec = doReq(t, srv, "POST", "/api/v1/tasks", adminToken, map[string]any{"type": "attack", "target_selector": "all"})
	if rec.Code != 201 {
		t.Fatalf("mixed all status=%d body=%s", rec.Code, rec.Body.String())
	}
}
