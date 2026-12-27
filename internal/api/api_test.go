package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

func setupAPI(t *testing.T) (*Server, *store.Store, *hub.Hub) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "api-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "api.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(logger, 8, 100)
	srv := NewServer(st, h, logger, nil)
	return srv, st, h
}

func doReq(t *testing.T, srv *Server, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = bytes.NewBufferString(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "192.0.2.10:12345"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func bootstrapTokens(t *testing.T, st *store.Store) (adminToken, viewerToken string) {
	t.Helper()
	adminToken = "admin-token-0123456789"
	viewerToken = "viewer-token-0123456789"
	exp := time.Now().Add(time.Hour).Unix()
	if _, err := st.CreateAPIToken(context.Background(), "admin-cli", auth.HashToken(adminToken), "admin", exp, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAPIToken(context.Background(), "viewer-ci", auth.HashToken(viewerToken), "viewer", exp, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	return
}

func TestAPIAuthAndRBAC(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, viewerToken := bootstrapTokens(t, st)

	rec := doReq(t, srv, http.MethodGet, "/api/v1/healthz", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/agents", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no auth=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/agents", "invalid-token", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad auth=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/agents", viewerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer list agents=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks", viewerToken, map[string]any{"type": "noop"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create task=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/audit", viewerToken, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer audit=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/audit", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin audit=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAPITaskLifecycleAndDispatch(t *testing.T) {
	srv, st, h := setupAPI(t)
	adminToken, _ := bootstrapTokens(t, st)

	// Invalid JSON / unknown field / unknown type.
	rec := doReq(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, `{"type":"noop","surprise":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, map[string]any{"type": "nope"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown type=%d", rec.Code)
	}

	// Task with no selector stays pending.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, map[string]any{"type": "noop", "payload": map[string]any{"hello": "world"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create pending=%d body=%s", rec.Code, rec.Body.String())
	}
	var pending taskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	if pending.ID == "" || pending.State != "pending" || pending.Type != "noop" {
		t.Fatalf("pending task: %+v", pending)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/tasks/"+pending.ID, adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get task=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/tasks/does-not-exist", adminToken, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing task=%d", rec.Code)
	}

	// Register an online agent session and dispatch a task to it.
	sess := h.NewSession("sess-1", "agent-1", nil)
	if err := h.Register(sess); err != nil {
		t.Fatal(err)
	}
	defer h.Remove(sess)
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, map[string]any{
		"type": "noop", "payload": map[string]any{"n": 1}, "target_selector": "agent-1", "ttl_seconds": 60, "idempotency_key": "k1",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create dispatched=%d body=%s", rec.Code, rec.Body.String())
	}
	var assigned taskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &assigned); err != nil {
		t.Fatal(err)
	}
	if assigned.State != "assigned" {
		t.Fatalf("assigned task state=%q", assigned.State)
	}
	select {
	case f := <-sess.Send:
		if f.Type != protocol.TypeTaskAssign {
			t.Fatalf("queued frame type=%s", f.Type)
		}
		var ta protocol.TaskAssign
		if err := protocol.UnmarshalPayload(f.Payload, &ta); err != nil {
			t.Fatal(err)
		}
		if ta.TaskID != assigned.ID || ta.Type != "noop" {
			t.Fatalf("queued task=%+v", ta)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task was not queued to agent session")
	}
	// Simulate gateway updating result, then read via API.
	if err := st.UpdateTaskState(context.Background(), assigned.ID, "succeeded", `{"ok":true}`, ""); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/tasks/"+assigned.ID, adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get succeeded=%d", rec.Code)
	}
	var done taskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &done)
	if done.State != "succeeded" || string(done.Result) != `{"ok":true}` {
		t.Fatalf("done task: %+v", done)
	}
	// Cancel a fresh pending task.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, map[string]any{"type": "noop"})
	var toCancel taskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &toCancel)
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks/"+toCancel.ID+"/cancel", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel=%d body=%s", rec.Code, rec.Body.String())
	}
	var cancelled taskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &cancelled)
	if cancelled.State != "cancelled" {
		t.Fatalf("cancel state=%q", cancelled.State)
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tasks/"+toCancel.ID+"/cancel", adminToken, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("double cancel=%d", rec.Code)
	}

	// Audit trail contains task actions.
	rec = doReq(t, srv, http.MethodGet, "/api/v1/audit?limit=20", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit=%d", rec.Code)
	}
	var auditResp struct {
		Audit []store.AuditEntry `json:"audit"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &auditResp); err != nil {
		t.Fatal(err)
	}
	if len(auditResp.Audit) < 2 {
		t.Fatalf("expected audit entries, got %d", len(auditResp.Audit))
	}
}

func TestAPIAgentsList(t *testing.T) {
	srv, st, h := setupAPI(t)
	adminToken, _ := bootstrapTokens(t, st)
	ctx := context.Background()
	if err := st.UpsertAgent(ctx, store.Agent{AgentID: "agent-a", Arch: "amd64", AgentVersion: "0.1.0", SourceIP: "192.168.56.21", State: "offline"}); err != nil {
		t.Fatal(err)
	}
	sess := h.NewSession("s-a", "agent-a", nil)
	if err := h.Register(sess); err != nil {
		t.Fatal(err)
	}
	defer h.Remove(sess)
	rec := doReq(t, srv, http.MethodGet, "/api/v1/agents", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("agents=%d", rec.Code)
	}
	var resp struct {
		Agents      []agentDTO `json:"agents"`
		Count       int        `json:"count"`
		OnlineCount int        `json:"online_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Count != 1 || resp.OnlineCount != 1 || len(resp.Agents) != 1 || !resp.Agents[0].Online || resp.Agents[0].State != "online" {
		t.Fatalf("unexpected agents response: %+v", resp)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/agents/agent-a", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get agent=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/agents/missing", adminToken, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing agent=%d", rec.Code)
	}
}
