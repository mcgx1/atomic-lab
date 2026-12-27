// Package api implements the HTTPS REST API v1 for Atomic-Lab C2.
package api

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	artifactstore "atomic-lab/internal/artifacts"
	"atomic-lab/internal/auth"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/propagation"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

// Server serves the HTTPS API.
type Server struct {
	Store             *store.Store
	Hub               *hub.Hub
	Logger            *slog.Logger
	TLSConfig         *tls.Config
	MaxBodyBytes      int64
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	Limiter           *auth.RateLimiter
	Artifacts         *artifactstore.Store
	Policy            *propagation.Scope
	ArtifactTokens    *artifactstore.TokenManager
	ArtifactTokenTTL  time.Duration
	idemMu            sync.Mutex
	idemInflight      map[string]*idemCall
	mux               *http.ServeMux
	now               func() time.Time
}

// NewServer constructs an API server with safe defaults.
func NewServer(st *store.Store, h *hub.Hub, logger *slog.Logger, tlsCfg *tls.Config) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		Store: st, Hub: h, Logger: logger, TLSConfig: tlsCfg,
		MaxBodyBytes: 1 << 20, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		Limiter: auth.NewRateLimiter(20, 40), now: time.Now,
		ArtifactTokens: artifactstore.NewTokenManager(5 * time.Minute), ArtifactTokenTTL: 5 * time.Minute,
		idemInflight: make(map[string]*idemCall),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agents", s.handleListAgents)
	mux.HandleFunc("GET /api/v1/agents/{id}", s.handleGetAgent)
	mux.HandleFunc("GET /api/v1/tasks", s.handleListTasks)
	mux.HandleFunc("POST /api/v1/tasks", s.handleCreateTask)
	mux.HandleFunc("GET /api/v1/tasks/{id}", s.handleGetTask)
	mux.HandleFunc("POST /api/v1/tasks/{id}/cancel", s.handleCancelTask)
	mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /api/v1/metrics", s.handleMetrics)
	mux.HandleFunc("GET /api/v1/plugins", s.handleListPlugins)
	mux.HandleFunc("GET /api/v1/assets", s.handleListAssets)
	mux.HandleFunc("GET /api/v1/findings", s.handleListFindings)
	mux.HandleFunc("GET /api/v1/propagation/jobs", s.handleListPropagationJobs)
	mux.HandleFunc("POST /api/v1/propagation/jobs", s.handleCreatePropagationJob)
	mux.HandleFunc("GET /api/v1/propagation/jobs/{id}", s.handleGetPropagationJob)
	mux.HandleFunc("GET /api/v1/artifacts", s.handleListArtifacts)
	mux.HandleFunc("POST /api/v1/artifacts/{id}/download-token", s.handleIssueArtifactToken)
	mux.HandleFunc("GET /api/v1/artifacts/{id}/download", s.handleArtifactDownload)
	mux.HandleFunc("GET /api/v1/users", s.handleListUsers)
	mux.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	mux.HandleFunc("PATCH /api/v1/users/{username}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /api/v1/users/{username}", s.handleDeleteUser)
	mux.HandleFunc("GET /api/v1/tokens", s.handleListTokens)
	mux.HandleFunc("POST /api/v1/tokens", s.handleCreateToken)
	mux.HandleFunc("POST /api/v1/tokens/{id}/revoke", s.handleRevokeToken)
	s.mux = mux
}

// Handler returns the authenticated HTTP handler.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// ListenAndServe serves TLS until ctx is cancelled. TLSConfig is mandatory.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	if s.TLSConfig == nil {
		return errors.New("api: TLSConfig is required")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("api: listen %s: %w", addr, err)
	}
	tlsLn := tls.NewListener(ln, s.TLSConfig)
	srv := &http.Server{
		Handler: s.Handler(), ReadHeaderTimeout: s.ReadHeaderTimeout, ReadTimeout: s.ReadTimeout,
		WriteTimeout: s.WriteTimeout, IdleTimeout: s.IdleTimeout, MaxHeaderBytes: 64 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		_ = ln.Close()
	}()
	if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("api: serve: %w", err)
	}
	return nil
}

type ctxKey int

const actorKey ctxKey = 1

type actor struct {
	Name     string
	TokenID  int64
	Scopes   string
	RemoteIP string
	ReqID    string
}

func (a *actor) has(scope string) bool {
	for _, sc := range strings.FieldsFunc(a.Scopes, func(r rune) bool { return r == ' ' || r == ',' }) {
		if sc == "admin" || sc == scope {
			return true
		}
		if scope == "read" && (sc == "operator" || sc == "viewer") {
			return true
		}
		if scope == "write" && sc == "operator" {
			return true
		}
	}
	return false
}

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	w.Header().Set("X-Request-ID", reqID)
	if r.URL.Path == "/api/v1/healthz" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only", reqID)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
		return
	}
	// Artifact download uses a one-time token in the query string instead of
	// the normal Bearer header so agents/workers can fetch payloads directly.
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/artifacts/") && strings.HasSuffix(r.URL.Path, "/download") {
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/artifacts/"), "/download")
		r.SetPathValue("id", id)
		s.handleArtifactDownload(w, r)
		return
	}
	ac, status, code, msg := s.authenticate(r, reqID)
	if ac == nil {
		writeError(w, status, code, msg, reqID)
		return
	}
	ctx := context.WithValue(r.Context(), actorKey, ac)
	if r.Method == http.MethodPost && (r.URL.Path == "/api/v1/tasks" || r.URL.Path == "/api/v1/propagation/jobs") {
		if key := r.Header.Get("Idempotency-Key"); key != "" {
			s.serveIdempotent(w, r.WithContext(ctx), ac, key)
			return
		}
	}
	s.mux.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) authenticate(r *http.Request, reqID string) (*actor, int, string, string) {
	authz := r.Header.Get("Authorization")
	if !strings.HasPrefix(authz, "Bearer ") {
		return nil, http.StatusUnauthorized, "unauthorized", "missing bearer token"
	}
	raw := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if raw == "" {
		return nil, http.StatusUnauthorized, "unauthorized", "missing bearer token"
	}
	ip := remoteIP(r)
	if s.Limiter != nil && !s.Limiter.Allow("api:"+ip) {
		return nil, http.StatusTooManyRequests, "rate_limited", "too many requests"
	}
	tok, err := s.Store.GetAPITokenByHash(r.Context(), auth.HashToken(raw))
	if err != nil {
		return nil, http.StatusUnauthorized, "unauthorized", "invalid token"
	}
	now := s.now().Unix()
	if tok.RevokedAt != 0 || tok.ExpiresAt <= now {
		return nil, http.StatusUnauthorized, "unauthorized", "token expired or revoked"
	}
	return &actor{Name: fmt.Sprintf("token:%s", tok.Name), TokenID: tok.ID, Scopes: tok.Scopes, RemoteIP: ip, ReqID: reqID}, 0, "", ""
}

func getActor(r *http.Request) *actor {
	a, _ := r.Context().Value(actorKey).(*actor)
	return a
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type apiError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func writeError(w http.ResponseWriter, status int, code, msg, reqID string) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: msg, RequestID: reqID}})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, v any) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Reject trailing tokens.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return err
	}
	return nil
}

func (s *Server) audit(r *http.Request, ac *actor, action, target, result, detail string) {
	if s.Store == nil || ac == nil {
		return
	}
	_ = s.Store.AppendAudit(r.Context(), store.AuditEntry{
		Actor: ac.Name, ActorType: "api", Action: action, Target: target, Result: result,
		RequestID: ac.ReqID, SourceIP: ac.RemoteIP, Detail: detail,
	})
}

// ---------- agents ----------

type agentDTO struct {
	AgentID      string `json:"agent_id"`
	EnrollID     string `json:"enroll_id,omitempty"`
	Arch         string `json:"arch"`
	OS           string `json:"os,omitempty"`
	Kernel       string `json:"kernel,omitempty"`
	AgentVersion string `json:"agent_version"`
	SourceIP     string `json:"source_ip,omitempty"`
	State        string `json:"state"`
	FirstSeen    int64  `json:"first_seen"`
	LastSeen     int64  `json:"last_seen"`
	Online       bool   `json:"online"`
}

func (s *Server) toAgentDTO(a store.Agent) agentDTO {
	state := a.State
	online := s.Hub != nil && s.Hub.Get(a.AgentID) != nil
	if online {
		state = "online"
	}
	return agentDTO{a.AgentID, a.EnrollID, a.Arch, a.OS, a.Kernel, a.AgentVersion, a.SourceIP, state, a.FirstSeen, a.LastSeen, online}
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	agents, err := s.Store.ListAgents(r.Context(), 1000)
	if err != nil {
		s.Logger.Error("api: list agents", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	out := make([]agentDTO, 0, len(agents))
	for _, a := range agents {
		out = append(out, s.toAgentDTO(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": out, "count": len(out), "online_count": s.Hub.Count()})
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	id := r.PathValue("id")
	a, err := s.Store.GetAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "agent not found", ac.ReqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, s.toAgentDTO(*a))
}

// ---------- tasks ----------

type taskDTO struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	State          string          `json:"state"`
	Priority       int             `json:"priority"`
	TargetSelector string          `json:"target_selector,omitempty"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      int64           `json:"created_at"`
	UpdatedAt      int64           `json:"updated_at"`
	ExpiresAt      int64           `json:"expires_at,omitempty"`
	Attempts       int             `json:"attempts"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          string          `json:"error,omitempty"`
}

// agentSupportsTask checks the agent's persisted HELLO.caps list. An agent with
// no recorded capabilities predates the runtime capability contract and is
// treated as legacy-compatible (allowed).
func agentSupportsTask(ag store.Agent, taskType string) bool {
	if len(ag.Caps) == 0 {
		return true
	}
	for _, c := range ag.Caps {
		if c == taskType {
			return true
		}
	}
	return false
}

func toTaskDTO(t store.Task) taskDTO {
	dto := taskDTO{ID: t.ID, Type: t.Type, State: t.State, Priority: t.Priority, TargetSelector: t.TargetSelector, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, ExpiresAt: t.ExpiresAt, Attempts: t.Attempts, Error: t.Error}
	if strings.TrimSpace(t.Result) != "" && json.Valid([]byte(t.Result)) {
		dto.Result = json.RawMessage(t.Result)
	}
	return dto
}

type createTaskRequest struct {
	ID             string          `json:"id,omitempty"`
	Type           string          `json:"type"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	Priority       int             `json:"priority,omitempty"`
	TargetSelector string          `json:"target_selector,omitempty"`
	TTLSeconds     int             `json:"ttl_seconds,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
}

func newTaskID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "task-" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

var allowedTaskTypes = map[string]bool{
	"noop": true, "ping": true, "telemetry": true,
	"local_privesc_check": true, "local_privesc_run": true, "update": true, "attack": true,
	"persist_install": true, "persist_uninstall": true, "persist_status": true,
	"evasion_check": true, "evasion_clean": true, "evasion_timestomp": true, "evasion_masquerade": true,
	"harvest_credentials": true, "ransom_encrypt": true, "ransom_decrypt": true,
	"keylog_start": true, "keylog_stop": true, "keylog_dump": true,
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("write") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	var req createTaskRequest
	if err := decodeJSON(w, r, s.MaxBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body", ac.ReqID)
		return
	}
	if req.Type == "" || !allowedTaskTypes[req.Type] {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown or missing task type", ac.ReqID)
		return
	}
	payload := []byte(req.Payload)
	if len(payload) == 0 || req.Payload == nil {
		payload = []byte("{}")
	}
	if !json.Valid(payload) {
		writeError(w, http.StatusBadRequest, "bad_request", "payload must be valid JSON", ac.ReqID)
		return
	}
	if req.Priority < 0 || req.Priority > 100 || req.TTLSeconds < 0 || req.TTLSeconds > 86400 {
		writeError(w, http.StatusBadRequest, "bad_request", "priority or ttl out of range", ac.ReqID)
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = newTaskID()
	}
	if len(id) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "task id too long", ac.ReqID)
		return
	}
	now := s.now().Unix()
	t := store.Task{ID: id, Type: req.Type, Payload: payload, Priority: req.Priority, TargetSelector: req.TargetSelector, CreatedBy: ac.Name, ExpiresAt: 0, IdempotencyKey: req.IdempotencyKey}
	if req.TTLSeconds > 0 {
		t.ExpiresAt = now + int64(req.TTLSeconds)
	}
	// Expand the selector into per-agent assignments at creation time ("all"
	// snapshots the currently known agents; an explicit agent id gets an
	// assignment even if currently offline, for delivery on its next poll).
	// Agents that advertise a capability list (HELLO.caps) only accept task
	// types they support; agents with no recorded caps predate the contract
	// and are allowed for backward compatibility.
	var targetAgents []string
	if req.TargetSelector != "" {
		if req.TargetSelector == "all" {
			agents, lerr := s.Store.ListAgents(r.Context(), 2000)
			if lerr != nil {
				s.Logger.Error("api: list agents for task expansion", "err", lerr)
				writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
				return
			}
			rejected := 0
			for _, ag := range agents {
				if agentSupportsTask(ag, req.Type) {
					targetAgents = append(targetAgents, ag.AgentID)
				} else {
					rejected++
				}
			}
			if rejected > 0 && len(targetAgents) == 0 {
				writeError(w, http.StatusBadRequest, "agent_unsupported_task", "no targeted agent advertises support for task type "+req.Type, ac.ReqID)
				return
			}
			s.audit(r, ac, "task.capability_filter", "selector=all", "ok", fmt.Sprintf("type=%s eligible=%d filtered=%d", req.Type, len(targetAgents), rejected))
		} else {
			if ag, gerr := s.Store.GetAgent(r.Context(), req.TargetSelector); gerr == nil {
				if !agentSupportsTask(*ag, req.Type) {
					writeError(w, http.StatusBadRequest, "agent_unsupported_task", "agent does not advertise support for task type "+req.Type, ac.ReqID)
					return
				}
			}
			targetAgents = []string{req.TargetSelector}
		}
	}
	created, err := s.Store.CreateTaskWithAssignments(r.Context(), t, targetAgents)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "task id already exists", ac.ReqID)
			return
		}
		s.Logger.Error("api: create task", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	// Best-effort immediate dispatch: lease pending assignments for online
	// targets and push them. Offline targets keep a pending assignment and are
	// served when the agent registers or polls (gateway task_lease_v1).
	queued := false
	if req.TargetSelector != "" && s.Hub != nil {
		for _, agentID := range targetAgents {
			if s.Hub.Get(agentID) == nil {
				continue
			}
			leased, lerr := s.Store.LeaseTaskAssignments(r.Context(), agentID, now, 60*time.Second, 16)
			if lerr != nil {
				s.Logger.Warn("api: lease task assignments", "err", lerr, "agent", agentID)
				continue
			}
			for _, le := range leased {
				assign := protocol.TaskAssign{TaskID: le.Assignment.TaskID, Type: le.Type, Payload: json.RawMessage(le.Payload), TTLSeconds: le.TTLSeconds, IdempotencyKey: le.IdempotencyKey, LeaseID: le.Assignment.LeaseID, Attempt: le.Assignment.Attempt, ExecutionDeadline: le.Assignment.ExecutionDeadline}
				frame, ferr := protocol.NewJSONFrame(protocol.TypeTaskAssign, 0, protocol.FlagRequestACK, assign)
				if ferr != nil {
					continue
				}
				if s.Hub.SendToAgent(agentID, frame) == nil {
					queued = true
				}
			}
		}
	}
	if refreshed, gerr := s.Store.GetTask(r.Context(), created.ID); gerr == nil {
		created = refreshed
	}
	s.audit(r, ac, "task.create", created.ID, "ok", fmt.Sprintf("type=%s selector=%q queued=%v", created.Type, req.TargetSelector, queued))
	writeJSON(w, http.StatusCreated, toTaskDTO(*created))
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	_ = s.Store.RequeueExpiredTaskAssignments(r.Context(), s.now().Unix())
	tasks, err := s.Store.ListTasks(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	out := make([]taskDTO, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, toTaskDTO(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": out})
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	_ = s.Store.RequeueExpiredTaskAssignments(r.Context(), s.now().Unix())
	t, err := s.Store.GetTask(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "task not found", ac.ReqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, toTaskDTO(*t))
}

func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("write") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	id := r.PathValue("id")
	_ = s.Store.RequeueExpiredTaskAssignments(r.Context(), s.now().Unix())
	t, err := s.Store.GetTask(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "task not found", ac.ReqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	if t.State == "succeeded" || t.State == "failed" || t.State == "cancelled" || t.State == "expired" || t.State == "needs_reconcile" {
		writeError(w, http.StatusConflict, "conflict", "task is already terminal", ac.ReqID)
		return
	}
	if err := s.Store.CancelTaskAssignments(r.Context(), id, s.now().Unix()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	// Notify connected agent if selector was a single agent.
	if t.TargetSelector != "" && s.Hub != nil {
		if f, err := protocol.NewJSONFrame(protocol.TypeTaskCancel, 0, 0, map[string]string{"task_id": id}); err == nil {
			if t.TargetSelector == "all" {
				s.Hub.Broadcast(f)
			} else {
				_ = s.Hub.SendToAgent(t.TargetSelector, f)
			}
		}
	}
	s.audit(r, ac, "task.cancel", id, "ok", "")
	updated, _ := s.Store.GetTask(r.Context(), id)
	if updated == nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, toTaskDTO(*updated))
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("admin") {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", ac.ReqID)
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	entries, err := s.Store.ListAudit(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit": entries})
}
