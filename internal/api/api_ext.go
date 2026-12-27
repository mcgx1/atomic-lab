package api

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/artifacts"
	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagation/exploit"
	"atomic-lab/internal/store"
)

func (s *Server) handleListPlugins(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	reg, err := exploit.DefaultRegistry()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "plugin registry unavailable", ac.ReqID)
		return
	}
	var metas []exploit.VulnMeta
	for _, p := range reg.List() {
		metas = append(metas, p.Meta())
	}
	writeJSON(w, http.StatusOK, map[string]any{"plugins": metas})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	ctx := r.Context()
	snap, err := s.Store.SnapshotMetrics(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	total := func(m map[string]int64) int64 {
		var n int64
		for _, v := range m {
			n += v
		}
		return n
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"collected_at":     time.Now().Unix(),
		"agents":           map[string]any{"total": total(snap.AgentsByState), "by_state": snap.AgentsByState},
		"tasks":            map[string]any{"total": total(snap.TasksByState), "by_state": snap.TasksByState},
		"propagation_jobs": map[string]any{"total": total(snap.JobsByState), "by_state": snap.JobsByState},
		"assets":           map[string]any{"total": total(snap.AssetsByStatus), "by_status": snap.AssetsByStatus},
		"findings":         map[string]any{"total": snap.FindingsTotal},
	})
}

type assetDTO struct {
	ID          int64  `json:"id"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Status      string `json:"status"`
	JobID       string `json:"job_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	items, err := s.Store.ListAssets(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	out := make([]assetDTO, 0, len(items))
	for _, a := range items {
		out = append(out, assetDTO{ID: a.ID, Address: a.Address, Port: a.Port, Protocol: a.Protocol, Fingerprint: a.Fingerprint, Status: a.Status, JobID: a.JobID, AgentID: a.AgentID, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen})
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": out, "count": len(out)})
}

type findingDTO struct {
	ID            int64  `json:"id"`
	AssetID       int64  `json:"asset_id"`
	JobID         string `json:"job_id,omitempty"`
	PluginID      string `json:"plugin_id"`
	CVE           string `json:"cve,omitempty"`
	CheckStatus   string `json:"check_status"`
	ExploitStatus string `json:"exploit_status"`
	Evidence      string `json:"evidence,omitempty"`
	ErrorClass    string `json:"error_class,omitempty"`
	UpdatedAt     int64  `json:"updated_at"`
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	jobID := r.URL.Query().Get("job_id")
	items, err := s.Store.ListExploitFindings(r.Context(), jobID, 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	var assetID int64
	if raw := r.URL.Query().Get("asset_id"); raw != "" {
		assetID, _ = strconv.ParseInt(raw, 10, 64)
	}
	out := make([]findingDTO, 0, len(items))
	for _, f := range items {
		if assetID > 0 && f.AssetID != assetID {
			continue
		}
		out = append(out, findingDTO{ID: f.ID, AssetID: f.AssetID, JobID: f.JobID, PluginID: f.PluginID, CVE: f.CVE, CheckStatus: f.CheckStatus, ExploitStatus: f.ExploitStatus, Evidence: f.Evidence, ErrorClass: f.ErrorClass, UpdatedAt: f.UpdatedAt})
		if len(out) >= limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": out, "count": len(out)})
}

type targetDTO struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol,omitempty"`
}

type createPropagationJobRequest struct {
	ID                    string            `json:"id,omitempty"`
	Name                  string            `json:"name"`
	Mode                  string            `json:"mode,omitempty"`
	CIDRs                 []string          `json:"cidrs,omitempty"`
	Ports                 []int             `json:"ports,omitempty"`
	Protocol              string            `json:"protocol,omitempty"`
	Targets               []targetDTO       `json:"targets,omitempty"`
	PluginIDs             []string          `json:"plugin_ids,omitempty"`
	CheckOnly             *bool             `json:"check_only,omitempty"`
	MaxExploitAttempts    int               `json:"max_exploit_attempts,omitempty"`
	PayloadOptions        map[string]string `json:"payload_options,omitempty"`
	CallbackListen        string            `json:"callback_listen,omitempty"`
	CallbackAdvertiseHost string            `json:"callback_advertise_host,omitempty"`
	CallbackTimeoutSec    int               `json:"callback_timeout_sec,omitempty"`
	ArtifactID            string            `json:"artifact_id,omitempty"`
	ArtifactPath          string            `json:"artifact_path,omitempty"`
	RemotePath            string            `json:"remote_path,omitempty"`
	PerTargetTimeoutSec   int               `json:"per_target_timeout_sec,omitempty"`
	Concurrency           int               `json:"concurrency,omitempty"`
	CredentialProfile     string            `json:"credential_profile,omitempty"`
	CredentialPolicy      json.RawMessage   `json:"credential_policy,omitempty"`
}

type propagationJobDTO struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	Mode               string          `json:"mode"`
	State              string          `json:"state"`
	WorkerID           string          `json:"worker_id,omitempty"`
	CIDRs              []string        `json:"cidrs,omitempty"`
	Ports              []int           `json:"ports,omitempty"`
	PluginIDs          []string        `json:"plugin_ids,omitempty"`
	CheckOnly          bool            `json:"check_only"`
	MaxExploitAttempts int             `json:"max_exploit_attempts"`
	Concurrency        int             `json:"concurrency"`
	CredentialProfile  string          `json:"credential_profile,omitempty"`
	Stats              json.RawMessage `json:"stats,omitempty"`
	Spec               json.RawMessage `json:"spec,omitempty"`
	CreatedBy          string          `json:"created_by"`
	CreatedAt          int64           `json:"created_at"`
	FinishedAt         int64           `json:"finished_at,omitempty"`
	LeaseUntil         int64           `json:"lease_until,omitempty"`
}

func toPropagationJobDTO(j *store.PropagationJob) propagationJobDTO {
	dto := propagationJobDTO{ID: j.ID, Name: j.Name, Mode: j.Mode, State: j.State, WorkerID: j.WorkerID, CheckOnly: j.CheckOnly, MaxExploitAttempts: j.MaxExploitAttempts, Concurrency: j.Concurrency, CredentialProfile: j.CredentialProfile, CreatedBy: j.CreatedBy, CreatedAt: j.CreatedAt, FinishedAt: j.FinishedAt, LeaseUntil: j.LeaseUntil}
	_ = json.Unmarshal([]byte(j.CIDRs), &dto.CIDRs)
	_ = json.Unmarshal([]byte(j.Ports), &dto.Ports)
	_ = json.Unmarshal([]byte(j.PluginIDs), &dto.PluginIDs)
	if json.Valid([]byte(j.Stats)) {
		dto.Stats = json.RawMessage(j.Stats)
	}
	if json.Valid([]byte(j.SpecJSON)) {
		dto.Spec = json.RawMessage(j.SpecJSON)
	}
	return dto
}

func newJobID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("job-%d", time.Now().UnixNano())
	}
	return "job-" + fmt.Sprintf("%x", b)
}

func (s *Server) handleCreatePropagationJob(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("write") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	var req createPropagationJobRequest
	if err := decodeJSON(w, r, s.MaxBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body", ac.ReqID)
		return
	}
	if strings.TrimSpace(req.Name) == "" || (len(req.CIDRs) == 0 && len(req.Targets) == 0) {
		writeError(w, http.StatusBadRequest, "bad_request", "name and at least one of cidrs/targets required", ac.ReqID)
		return
	}
	if req.Concurrency < 0 || req.Concurrency > 100 || req.MaxExploitAttempts < 0 || req.MaxExploitAttempts > 10 {
		writeError(w, http.StatusBadRequest, "bad_request", "concurrency or max_exploit_attempts out of range", ac.ReqID)
		return
	}
	for _, t := range req.Targets {
		if t.Address == "" || t.Port < 1 || t.Port > 65535 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid target", ac.ReqID)
			return
		}
	}
	for _, p := range req.Ports {
		if p < 1 || p > 65535 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid port", ac.ReqID)
			return
		}
	}
	if s.Policy != nil {
		for _, cidr := range req.CIDRs {
			if err := s.Policy.CheckCIDR(cidr); err != nil {
				writeError(w, http.StatusForbidden, "out_of_scope", err.Error(), ac.ReqID)
				return
			}
		}
		for _, t := range req.Targets {
			if err := s.Policy.Check(propagation.Target{Address: t.Address, Port: t.Port, Protocol: req.Protocol}); err != nil {
				writeError(w, http.StatusForbidden, "out_of_scope", err.Error(), ac.ReqID)
				return
			}
		}
	}
	mode := req.Mode
	if mode == "" {
		mode = "credential"
	}
	if mode != "credential" && mode != "exploit" && mode != "auto" {
		writeError(w, http.StatusBadRequest, "bad_request", "mode must be credential, exploit or auto", ac.ReqID)
		return
	}
	checkOnly := true
	if req.CheckOnly != nil {
		checkOnly = *req.CheckOnly
	}
	if mode != "exploit" && mode != "auto" {
		checkOnly = true
	}
	concurrency := req.Concurrency
	if concurrency == 0 {
		concurrency = 4
	}
	maxAttempts := req.MaxExploitAttempts
	if maxAttempts == 0 {
		maxAttempts = 1
	}
	spec := map[string]any{
		"protocol": req.Protocol, "artifact_id": req.ArtifactID, "artifact_path": req.ArtifactPath, "remote_path": req.RemotePath,
		"per_target_timeout_sec": req.PerTargetTimeoutSec, "targets": req.Targets,
		"plugin_ids": req.PluginIDs, "payload_options": req.PayloadOptions,
		"callback_listen": req.CallbackListen, "callback_advertise_host": req.CallbackAdvertiseHost,
		"callback_timeout_sec": req.CallbackTimeoutSec,
	}
	if len(req.CredentialPolicy) > 0 {
		spec["credential_policy"] = json.RawMessage(req.CredentialPolicy)
	}
	specJSON, _ := json.Marshal(spec)
	cidrsJSON, _ := json.Marshal(req.CIDRs)
	portsJSON, _ := json.Marshal(req.Ports)
	pluginsJSON, _ := json.Marshal(req.PluginIDs)
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = newJobID()
	}
	job, err := s.Store.CreatePropagationJob(r.Context(), store.PropagationJob{
		ID: id, Name: req.Name, Mode: mode, CIDRs: string(cidrsJSON), Ports: string(portsJSON),
		PluginIDs: string(pluginsJSON), CheckOnly: checkOnly, MaxExploitAttempts: maxAttempts,
		CredentialProfile: req.CredentialProfile, Concurrency: concurrency, CreatedBy: ac.Name, SpecJSON: string(specJSON),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "job id already exists", ac.ReqID)
			return
		}
		s.Logger.Error("api: create propagation job", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	s.audit(r, ac, "propagation_job.create", job.ID, "ok", fmt.Sprintf("mode=%s check_only=%v", job.Mode, job.CheckOnly))
	writeJSON(w, http.StatusCreated, toPropagationJobDTO(job))
}

func (s *Server) handleListPropagationJobs(w http.ResponseWriter, r *http.Request) {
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
	jobs, err := s.Store.ListPropagationJobs(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	out := make([]propagationJobDTO, 0, len(jobs))
	for i := range jobs {
		out = append(out, toPropagationJobDTO(&jobs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out, "count": len(out)})
}

func (s *Server) handleGetPropagationJob(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	job, err := s.Store.GetPropagationJob(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "job not found", ac.ReqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, toPropagationJobDTO(job))
}

func (s *Server) handleListArtifacts(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("read") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	if s.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "artifacts_disabled", "artifact store not configured", ac.ReqID)
		return
	}
	entries, err := s.Artifacts.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot list artifacts", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifacts": entries, "count": len(entries)})
}

func (s *Server) handleIssueArtifactToken(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !ac.has("write") {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", ac.ReqID)
		return
	}
	if s.Artifacts == nil || s.ArtifactTokens == nil {
		writeError(w, http.StatusServiceUnavailable, "artifacts_disabled", "artifact store not configured", ac.ReqID)
		return
	}
	id := r.PathValue("id")
	entry, err := s.Artifacts.Get(id)
	if errors.Is(err, artifacts.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "artifact not found", ac.ReqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	ttl := s.ArtifactTokenTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	token, err := s.ArtifactTokens.Issue(id, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot issue token", ac.ReqID)
		return
	}
	s.audit(r, ac, "artifact.download_token", id, "ok", "ttl="+ttl.String())
	writeJSON(w, http.StatusOK, map[string]any{"artifact_id": id, "sha256": entry.SHA256, "size": entry.Size, "token": token, "artifact": entry, "expires_in_sec": int(ttl.Seconds())})
}

func (s *Server) handleArtifactDownload(w http.ResponseWriter, r *http.Request) {
	reqID := w.Header().Get("X-Request-ID")
	if s.Artifacts == nil || s.ArtifactTokens == nil {
		writeError(w, http.StatusServiceUnavailable, "artifacts_disabled", "artifact store not configured", reqID)
		return
	}
	id := r.PathValue("id")
	token := r.URL.Query().Get("token")
	if !s.ArtifactTokens.Consume(token, id) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid, reused or expired download token", reqID)
		return
	}
	data, entry, err := s.Artifacts.ReadVerified(id)
	if errors.Is(err, artifacts.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "artifact not found", reqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "artifact verification failed", reqID)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+entry.Filename+`"`)
	w.Header().Set("X-Artifact-SHA256", entry.SHA256)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
