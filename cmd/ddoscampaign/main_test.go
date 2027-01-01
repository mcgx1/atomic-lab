package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"atomic-lab/internal/campaign"
)

type cliMockC2 struct {
	mu      sync.Mutex
	token   string
	agents  []campaign.Agent
	tasks   map[string]campaign.Task
	creates []campaign.TaskRequest
	cancels []string
	srv     *httptest.Server
}

func newCLIMock(t *testing.T) *cliMockC2 {
	t.Helper()
	m := &cliMockC2{
		token: "test-token",
		tasks: make(map[string]campaign.Task),
		agents: []campaign.Agent{
			{AgentID: "lab-a1", Arch: "amd64", OS: "linux", Online: true, Labels: json.RawMessage(`{"env":"lab","team":"blue"}`)},
			{AgentID: "lab-a2", Arch: "amd64", OS: "linux", Online: true, Labels: json.RawMessage(`{"env":"lab","team":"red"}`)},
			{AgentID: "lab-b1", Arch: "arm64", OS: "linux", Online: true},
			{AgentID: "lab-a3", Arch: "amd64", OS: "linux", Online: false},
		},
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *cliMockC2) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *cliMockC2) writeErr(w http.ResponseWriter, code int, errCode, msg string) {
	m.writeJSON(w, code, map[string]any{"error": map[string]any{"code": errCode, "message": msg}})
}

func (m *cliMockC2) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.token {
		m.writeErr(w, http.StatusUnauthorized, "unauthorized", "bad token")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents":
		m.mu.Lock()
		agents := append([]campaign.Agent(nil), m.agents...)
		m.mu.Unlock()
		m.writeJSON(w, http.StatusOK, map[string]any{"agents": agents, "count": len(agents)})
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tasks":
		var req campaign.TaskRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			m.writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
		m.mu.Lock()
		m.creates = append(m.creates, req)
		task := campaign.Task{ID: req.ID, Type: req.Type, State: "pending", Priority: req.Priority, TargetSelector: req.TargetSelector, CreatedAt: 1700000000}
		m.tasks[req.ID] = task
		m.mu.Unlock()
		m.writeJSON(w, http.StatusCreated, task)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/tasks/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
		m.mu.Lock()
		task, ok := m.tasks[id]
		m.mu.Unlock()
		if !ok {
			m.writeErr(w, http.StatusNotFound, "not_found", "task not found")
			return
		}
		m.writeJSON(w, http.StatusOK, task)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/tasks/") && strings.HasSuffix(r.URL.Path, "/cancel"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/"), "/cancel")
		m.mu.Lock()
		m.cancels = append(m.cancels, id)
		task, ok := m.tasks[id]
		if !ok {
			m.mu.Unlock()
			m.writeErr(w, http.StatusNotFound, "not_found", "task not found")
			return
		}
		if campaign.Terminal(task.State) {
			m.mu.Unlock()
			m.writeErr(w, http.StatusConflict, "conflict", "task is already terminal")
			return
		}
		task.State = "cancelled"
		m.tasks[id] = task
		m.mu.Unlock()
		m.writeJSON(w, http.StatusOK, task)
	default:
		m.writeErr(w, http.StatusNotFound, "not_found", "route not found")
	}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func baseCLIArgs(mock *cliMockC2) []string {
	return []string{"--api-base", mock.srv.URL, "--token", "test-token"}
}

func TestPlanAndAgentsAreReadOnly(t *testing.T) {
	mock := newCLIMock(t)
	args := []string{
		"plan", "--name", "lab-plan", "--vector", "http",
		"--url", "http://127.0.0.1:8080/x", "--allowed-cidr", "127.0.0.0/8",
		"--agent-prefix", "lab-a", "--arch", "amd64", "--tag", "env=lab", "--max-agents", "1",
		"--rate", "250", "--concurrency", "3", "--duration-sec", "12", "--max-requests", "600",
		"--timeout-ms", "1500", "--start-at", "2030-01-01T00:00:00Z", "--output", "json",
	}
	args = append(args, baseCLIArgs(mock)...)
	code, stdout, stderr := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("plan exit=%d stderr=%s", code, stderr)
	}
	var plan campaign.Plan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
		t.Fatalf("decode plan: %v\n%s", err, stdout)
	}
	if plan.Name != "lab-plan" || plan.NodeCount != 1 || len(plan.Nodes) != 1 || plan.Nodes[0].AgentID != "lab-a1" {
		t.Fatalf("plan=%+v", plan)
	}
	if plan.Rate != 250 || plan.Concurrency != 3 || plan.DurationSec != 12 || plan.MaxRequests != 600 || plan.TimeoutMs != 1500 {
		t.Fatalf("plan core fields=%+v", plan)
	}
	if plan.StartAt == nil || plan.StartAt.Format("2006-01-02T15:04:05Z") != "2030-01-01T00:00:00Z" ||
		plan.APIScheduling != "client_wait_until_start_at" {
		t.Fatalf("plan start_at=%v scheduling=%s", plan.StartAt, plan.APIScheduling)
	}
	var payload map[string]any
	if err := json.Unmarshal(plan.Nodes[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["vector"] != "http" || payload["rate"].(float64) != 250 || payload["concurrency"].(float64) != 3 {
		t.Fatalf("payload=%v", payload)
	}
	if _, exists := payload["start_at"]; exists {
		t.Fatal("plan payload unexpectedly contains start_at")
	}
	mock.mu.Lock()
	creates := len(mock.creates)
	mock.mu.Unlock()
	if creates != 0 {
		t.Fatalf("plan created %d tasks, want 0", creates)
	}

	agentCode, agentOut, agentErr := runCLI(t, append([]string{"agents", "--arch", "arm64", "--output", "table"}, baseCLIArgs(mock)...)...)
	if agentCode != 0 {
		t.Fatalf("agents exit=%d stderr=%s", agentCode, agentErr)
	}
	if !strings.Contains(agentOut, "lab-b1") || strings.Contains(agentOut, "lab-a1") || !strings.Contains(agentOut, "matched_online_agents=1") {
		t.Fatalf("agents table=%s", agentOut)
	}
}

func TestLaunchRequiresConfirmationAndDryRunDoesNotPost(t *testing.T) {
	mock := newCLIMock(t)
	common := []string{
		"launch", "--name", "lab-guard", "--vector", "http",
		"--url", "http://127.0.0.1:8080/x", "--allowed-cidr", "127.0.0.0/8",
		"--agent-prefix", "lab-a", "--output", "json",
	}
	args := append(append([]string{}, common...), baseCLIArgs(mock)...)
	code, _, stderr := runCLI(t, args...)
	if code == 0 || !strings.Contains(stderr, "refusing to launch without --yes") {
		t.Fatalf("launch without --yes exit=%d stderr=%s", code, stderr)
	}
	args = append(append(append([]string{}, common...), "--dry-run"), baseCLIArgs(mock)...)
	code, stdout, stderr := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("launch --dry-run exit=%d stderr=%s", code, stderr)
	}
	var plan campaign.Plan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil || plan.NodeCount != 2 {
		t.Fatalf("dry-run plan err=%v plan=%+v output=%s", err, plan, stdout)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.creates) != 0 {
		t.Fatalf("dry-run posted %d tasks", len(mock.creates))
	}
}

func TestLaunchStatusCancelFlow(t *testing.T) {
	mock := newCLIMock(t)
	dir := t.TempDir()
	campaignID := "lab-flow-20300101T000000Z-01020304"
	launchArgs := []string{
		"launch", "--name", "lab-flow", "--campaign-id", campaignID, "--vector", "http",
		"--url", "http://127.0.0.1:8080/x", "--allowed-cidr", "127.0.0.0/8",
		"--agent-prefix", "lab-a", "--rate", "100000", "--concurrency", "2",
		"--duration-sec", "2", "--max-requests", "5", "--timeout-ms", "1000",
		"--campaigns-dir", dir, "--output", "json", "--yes",
	}
	launchArgs = append(launchArgs, baseCLIArgs(mock)...)
	code, stdout, stderr := runCLI(t, launchArgs...)
	if code != 0 {
		t.Fatalf("launch exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	var rec campaign.CampaignRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("decode launch record: %v\n%s", err, stdout)
	}
	path := filepath.Join(dir, "lab-flow.json")
	fileBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fileBytes), "test-token") {
		t.Fatal("campaign record leaked the API bearer token")
	}
	var fromFile campaign.CampaignRecord
	if err := json.Unmarshal(fileBytes, &fromFile); err != nil {
		t.Fatal(err)
	}
	if rec.CampaignID != campaignID || len(rec.Nodes) != 2 || len(fromFile.Nodes) != 2 {
		t.Fatalf("record=%+v file=%+v", rec, fromFile)
	}
	if rec.Nodes[0].AgentID != "lab-a1" || rec.Nodes[1].AgentID != "lab-a2" {
		t.Fatalf("agent order=%+v", rec.Nodes)
	}
	mock.mu.Lock()
	if len(mock.creates) != 2 {
		mock.mu.Unlock()
		t.Fatalf("created %d tasks, want 2", len(mock.creates))
	}
	for i, req := range mock.creates {
		if req.Type != "attack" || req.ID != rec.Nodes[i].TaskID || req.TargetSelector != rec.Nodes[i].AgentID {
			mock.mu.Unlock()
			t.Fatalf("create[%d]=%+v", i, req)
		}
		if strings.Contains(string(req.Payload), "start_at") {
			mock.mu.Unlock()
			t.Fatal("task payload contains start_at")
		}
		var payload map[string]any
		if err := json.Unmarshal(req.Payload, &payload); err != nil || payload["vector"] != "http" {
			mock.mu.Unlock()
			t.Fatalf("payload[%d]=%s err=%v", i, req.Payload, err)
		}
	}
	t1, t2 := rec.Nodes[0].TaskID, rec.Nodes[1].TaskID
	// Simulate agent results, then fetch status.
	mock.tasks[t1] = campaign.Task{ID: t1, Type: "attack", State: "succeeded", Result: json.RawMessage(`{"stats":{"vector":"http","attempts":10,"sent":9,"bytes":900,"errors":1}}`)}
	mock.tasks[t2] = campaign.Task{ID: t2, Type: "attack", State: "failed", Error: "ERR_ATTACK_FAILED: boom", Result: json.RawMessage(`{"stats":{"vector":"http","attempts":4,"sent":1,"bytes":100,"errors":3}}`)}
	mock.mu.Unlock()

	statusArgs := append([]string{"status", "--name", "lab-flow", "--campaigns-dir", dir, "--output", "json"}, baseCLIArgs(mock)...)
	code, stdout, stderr = runCLI(t, statusArgs...)
	if code != 0 {
		t.Fatalf("status exit=%d stderr=%s", code, stderr)
	}
	var report campaign.StatusReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("decode status: %v\n%s", err, stdout)
	}
	if report.Summary.Total != 2 || report.Summary.Succeeded != 1 || report.Summary.Failed != 1 {
		t.Fatalf("summary=%+v", report.Summary)
	}
	if report.Summary.Stats.Attempts != 14 || report.Summary.Stats.Sent != 10 ||
		report.Summary.Stats.Bytes != 1000 || report.Summary.Stats.Errors != 4 || report.Summary.Stats.NodesWithStat != 2 {
		t.Fatalf("aggregate stats=%+v", report.Summary.Stats)
	}
	if len(report.Failed) != 1 || report.Failed[0].TaskID != t2 || report.Failed[0].ErrorCode != "ERR_ATTACK_FAILED" {
		t.Fatalf("failed nodes=%+v", report.Failed)
	}

	// Make both tasks active again so cancel can exercise the API success path.
	mock.mu.Lock()
	mock.tasks[t1] = campaign.Task{ID: t1, Type: "attack", State: "pending"}
	mock.tasks[t2] = campaign.Task{ID: t2, Type: "attack", State: "assigned"}
	mock.mu.Unlock()
	cancelArgs := append([]string{"cancel", "--name", "lab-flow", "--campaigns-dir", dir, "--output", "json", "--yes"}, baseCLIArgs(mock)...)
	code, stdout, stderr = runCLI(t, cancelArgs...)
	if code != 0 {
		t.Fatalf("cancel exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	var cancelRep cancelReport
	if err := json.Unmarshal([]byte(stdout), &cancelRep); err != nil {
		t.Fatalf("decode cancel: %v\n%s", err, stdout)
	}
	if len(cancelRep.Results) != 2 || cancelRep.Summary["cancelled"] != 2 {
		t.Fatalf("cancel report=%+v", cancelRep)
	}
	mock.mu.Lock()
	cancelCount := len(mock.cancels)
	mock.mu.Unlock()
	if cancelCount != 2 {
		t.Fatalf("cancel API calls=%d, want 2", cancelCount)
	}
	updated, err := campaign.LoadRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range updated.Nodes {
		if node.State != "cancelled" || node.CancelledAt == nil {
			t.Fatalf("node not updated as cancelled: %+v", node)
		}
	}
}
