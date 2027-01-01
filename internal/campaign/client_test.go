package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadCredentialsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lab-credentials.txt")
	content := strings.Join([]string{
		"# comment",
		"admin.password = super-secret-value",
		"api.base_url = https://127.0.0.1:8443",
		"api.token = test-token-abc",
		"unrelated = ignored",
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := LoadCredentialsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if creds.APIBaseURL != "https://127.0.0.1:8443" || creds.APIToken != "test-token-abc" {
		t.Fatalf("credentials mismatch: base=%q token_len=%d", creds.APIBaseURL, len(creds.APIToken))
	}
	bad := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(bad, []byte("admin.password = only-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentialsFile(bad); err == nil {
		t.Fatal("credentials file without API fields accepted")
	}
	if _, err := LoadCredentialsFile(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Fatal("missing credentials file accepted")
	}
}

type mockC2 struct {
	t       *testing.T
	mu      sync.Mutex
	token   string
	agents  []Agent
	tasks   map[string]Task
	creates []TaskRequest
	cancels []string
	srv     *httptest.Server
}

func newMockC2(t *testing.T, token string) *mockC2 {
	t.Helper()
	m := &mockC2{t: t, token: token, tasks: make(map[string]Task)}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockC2) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.token {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "bad bearer token")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents":
		m.mu.Lock()
		agents := append([]Agent(nil), m.agents...)
		m.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]any{"agents": agents, "count": len(agents)})
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tasks":
		var req TaskRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAPIError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
		m.mu.Lock()
		m.creates = append(m.creates, req)
		task := Task{ID: req.ID, Type: req.Type, State: "pending", Priority: req.Priority, TargetSelector: req.TargetSelector, CreatedAt: 1700000000}
		m.tasks[req.ID] = task
		m.mu.Unlock()
		writeTestJSON(w, http.StatusCreated, task)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/tasks/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
		m.mu.Lock()
		task, ok := m.tasks[id]
		m.mu.Unlock()
		if !ok {
			writeAPIError(w, http.StatusNotFound, "not_found", "task not found")
			return
		}
		writeTestJSON(w, http.StatusOK, task)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/tasks/") && strings.HasSuffix(r.URL.Path, "/cancel"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/"), "/cancel")
		m.mu.Lock()
		m.cancels = append(m.cancels, id)
		task, ok := m.tasks[id]
		if !ok {
			m.mu.Unlock()
			writeAPIError(w, http.StatusNotFound, "not_found", "task not found")
			return
		}
		if Terminal(task.State) {
			m.mu.Unlock()
			writeAPIError(w, http.StatusConflict, "conflict", "task is already terminal")
			return
		}
		task.State = "cancelled"
		m.tasks[id] = task
		m.mu.Unlock()
		writeTestJSON(w, http.StatusOK, task)
	default:
		writeAPIError(w, http.StatusNotFound, "not_found", "route not found")
	}
}

func writeTestJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, code int, errCode, msg string) {
	writeTestJSON(w, code, map[string]any{"error": map[string]any{"code": errCode, "message": msg}})
}

func TestClientHTTPInteraction(t *testing.T) {
	mock := newMockC2(t, "test-token")
	mock.agents = []Agent{
		{AgentID: "agent-a", Arch: "amd64", Online: true},
		{AgentID: "agent-b", Arch: "arm64", Online: false},
	}
	client, err := NewClient(mock.srv.URL+"/", "test-token", ClientOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	agents, err := client.ListAgents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 2 || agents[0].AgentID != "agent-a" || agents[1].Online {
		t.Fatalf("agents=%+v", agents)
	}
	payload := json.RawMessage(`{"vector":"http","urls":["http://127.0.0.1:80/"],"allowed_cidrs":["127.0.0.0/8"],"concurrency":2}`)
	task, err := client.CreateTask(context.Background(), TaskRequest{
		ID: "task-one", Type: "attack", Payload: payload, Priority: 5, TargetSelector: "agent-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.ID != "task-one" || task.State != "pending" || task.TargetSelector != "agent-a" {
		t.Fatalf("task=%+v", task)
	}
	mock.mu.Lock()
	if len(mock.creates) != 1 {
		t.Fatalf("create count=%d", len(mock.creates))
	}
	created := mock.creates[0]
	mock.mu.Unlock()
	if created.Type != "attack" || created.ID != "task-one" || created.TargetSelector != "agent-a" ||
		created.Priority != 5 || string(created.Payload) != string(payload) {
		t.Fatalf("create request=%+v payload=%s", created, created.Payload)
	}
	got, err := client.GetTask(context.Background(), "task-one")
	if err != nil || got.ID != "task-one" {
		t.Fatalf("GetTask=%+v err=%v", got, err)
	}
	cancelled, err := client.CancelTask(context.Background(), "task-one")
	if err != nil || cancelled.State != "cancelled" {
		t.Fatalf("CancelTask=%+v err=%v", cancelled, err)
	}
	if _, err := client.CancelTask(context.Background(), "task-one"); err == nil {
		t.Fatal("second cancel should return conflict")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.Code != "conflict" {
			t.Fatalf("conflict error=%#v", err)
		}
	}
	if _, err := client.GetTask(context.Background(), "missing"); err == nil {
		t.Fatal("missing task should fail")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("not-found error=%#v", err)
		}
	}
	if _, err := NewClient(mock.srv.URL, "", ClientOptions{}); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := NewClient("ftp://127.0.0.1", "token", ClientOptions{}); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
}

func TestClientRedirectRejected(t *testing.T) {
	var redirected bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agents" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		redirected = true
		_, _ = io.WriteString(w, `{"agents":[]}`)
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL, "token", ClientOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListAgents(context.Background()); err == nil {
		t.Fatal("API redirect was followed")
	}
	if redirected {
		t.Fatal("redirect target was requested")
	}
}

func TestClientTLSBackend(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "bad token")
			return
		}
		writeTestJSON(w, http.StatusOK, map[string]any{"agents": []Agent{{AgentID: "tls-agent", Online: true}}})
	}))
	defer srv.Close()
	// httptest.NewTLSServer uses its own self-signed cert on 127.0.0.1.
	client, err := NewClient(srv.URL, "token", ClientOptions{Timeout: 2 * time.Second, AllowLoopbackSelfSigned: true})
	if err != nil {
		t.Fatal(err)
	}
	agents, err := client.ListAgents(context.Background())
	if err != nil || len(agents) != 1 || agents[0].AgentID != "tls-agent" {
		t.Fatalf("TLS agents=%+v err=%v", agents, err)
	}
	strict, err := NewClient(srv.URL, "token", ClientOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.ListAgents(context.Background()); err == nil {
		t.Fatal("strict TLS client accepted unknown self-signed certificate")
	}
}
