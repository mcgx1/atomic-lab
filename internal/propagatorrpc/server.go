package propagatorrpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"atomic-lab/internal/store"
)

// Server serves the mTLS propagation worker RPC.
type Server struct {
	Store         *store.Store
	Logger        *slog.Logger
	ListenAddr    string
	ServerCert    string
	ServerKey     string
	ClientCA      string
	LeaseDuration time.Duration
	mux           *http.ServeMux
}

func NewServer(st *store.Store, logger *slog.Logger, listenAddr, serverCert, serverKey, clientCA string) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{Store: st, Logger: logger, ListenAddr: listenAddr, ServerCert: serverCert, ServerKey: serverKey, ClientCA: clientCA, LeaseDuration: 2 * time.Minute}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /rpc/v1/lease", s.handleLease)
	mux.HandleFunc("POST /rpc/v1/jobs/{id}/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("POST /rpc/v1/jobs/{id}/results", s.handleResults)
	mux.HandleFunc("GET /rpc/v1/healthz", s.handleHealth)
	s.mux = mux
	return s
}

// Handler returns the mTLS-authenticated HTTP handler.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeError(w, http.StatusForbidden, "client certificate required")
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) tlsConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(s.ServerCert, s.ServerKey)
	if err != nil {
		return nil, fmt.Errorf("propagatorrpc: load server cert/key: %w", err)
	}
	caBytes, err := os.ReadFile(s.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("propagatorrpc: read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("propagatorrpc: invalid client CA PEM")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// Serve accepts connections on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	cfg, err := s.tlsConfig()
	if err != nil {
		return err
	}
	httpSrv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		_ = ln.Close()
	}()
	if err := httpSrv.Serve(tls.NewListener(ln, cfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("propagatorrpc: serve: %w", err)
	}
	return nil
}

// ListenAndServe listens on ListenAddr and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return fmt.Errorf("propagatorrpc: listen %s: %w", s.ListenAddr, err)
	}
	return s.Serve(ctx, ln)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, ErrorResponse{Error: msg})
}

func decodeStrict(r *http.Request, maxBytes int64, v any) error {
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func certCN(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return r.TLS.PeerCertificates[0].Subject.CommonName
}

// resolveWorker binds the request worker_id to the client certificate CN when
// the certificate has a CN. An empty request worker_id uses the CN.
func resolveWorker(r *http.Request, requested string) (string, error) {
	cn := certCN(r)
	if requested == "" {
		requested = cn
	}
	if requested == "" {
		return "", errors.New("worker_id required")
	}
	if cn != "" && requested != cn {
		return "", fmt.Errorf("worker_id %q does not match client certificate CN %q", requested, cn)
	}
	return requested, nil
}

func (s *Server) leaseDuration() time.Duration {
	if s.LeaseDuration <= 0 {
		return 2 * time.Minute
	}
	return s.LeaseDuration
}

func jobFromStore(j *store.PropagationJob) (*Job, error) {
	out := &Job{ID: j.ID, Name: j.Name, Mode: j.Mode, Concurrency: j.Concurrency, CheckOnly: j.CheckOnly, MaxExploitAttempts: j.MaxExploitAttempts, CredentialProfile: j.CredentialProfile, LeaseUntil: j.LeaseUntil, LeaseID: j.LeaseID}
	if j.CIDRs != "" {
		if err := json.Unmarshal([]byte(j.CIDRs), &out.CIDRs); err != nil {
			return nil, fmt.Errorf("job %s cidrs: %w", j.ID, err)
		}
	}
	if j.Ports != "" {
		if err := json.Unmarshal([]byte(j.Ports), &out.Ports); err != nil {
			return nil, fmt.Errorf("job %s ports: %w", j.ID, err)
		}
	}
	if j.PluginIDs != "" && j.PluginIDs != "[]" {
		if err := json.Unmarshal([]byte(j.PluginIDs), &out.PluginIDs); err != nil {
			return nil, fmt.Errorf("job %s plugin_ids: %w", j.ID, err)
		}
	}
	if j.SpecJSON != "" && j.SpecJSON != "{}" {
		var spec jobSpecJSON
		if err := json.Unmarshal([]byte(j.SpecJSON), &spec); err != nil {
			return nil, fmt.Errorf("job %s spec: %w", j.ID, err)
		}
		out.Protocol = spec.Protocol
		out.Targets = spec.Targets
		if len(spec.PluginIDs) > 0 {
			out.PluginIDs = spec.PluginIDs
		}
		out.PayloadOptions = spec.PayloadOptions
		out.CallbackListen = spec.CallbackListen
		out.CallbackAdvertiseHost = spec.CallbackAdvertiseHost
		out.CallbackTimeoutSec = spec.CallbackTimeoutSec
		out.ArtifactID = spec.ArtifactID
		out.ArtifactPath = spec.ArtifactPath
		out.RemotePath = spec.RemotePath
		out.PerTargetTimeoutSec = spec.PerTargetTimeoutSec
		out.CredentialPolicy = spec.CredentialPolicy
		if out.CredentialProfile == "" {
			out.CredentialProfile = spec.CredentialProfile
		}
		out.Spec = json.RawMessage(j.SpecJSON)
	}
	return out, nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleLease(w http.ResponseWriter, r *http.Request) {
	var req LeaseRequest
	if err := decodeStrict(r, 64<<10, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	workerID, err := resolveWorker(r, req.WorkerID)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	job, err := s.Store.LeasePropagationJob(r.Context(), workerID, time.Now().Unix(), s.leaseDuration())
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, LeaseResponse{RetryAfterSec: 2})
		return
	}
	if err != nil {
		s.Logger.Error("propagatorrpc: lease failed", "err", err)
		writeError(w, http.StatusInternalServerError, "lease failed")
		return
	}
	dto, err := jobFromStore(job)
	if err != nil {
		s.Logger.Error("propagatorrpc: job decode failed", "err", err)
		writeError(w, http.StatusInternalServerError, "job decode failed")
		return
	}
	s.Logger.Info("propagatorrpc: job leased", "job_id", job.ID, "worker", workerID)
	writeJSON(w, http.StatusOK, LeaseResponse{Job: dto})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req HeartbeatRequest
	if err := decodeStrict(r, 64<<10, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	workerID, err := resolveWorker(r, req.WorkerID)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	now := time.Now().Unix()
	leaseUntil := now + int64(s.leaseDuration().Seconds())
	if req.LeaseID == "" {
		writeError(w, http.StatusConflict, "lease_id required")
		return
	}
	if err := s.Store.HeartbeatPropagationJobLease(r.Context(), id, workerID, req.LeaseID, leaseUntil, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "stale lease or job not owned by worker")
			return
		}
		writeError(w, http.StatusInternalServerError, "heartbeat failed")
		return
	}
	writeJSON(w, http.StatusOK, HeartbeatResponse{OK: true, LeaseUntil: leaseUntil})
}

func (s *Server) handleResults(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req ReportRequest
	if err := decodeStrict(r, 4<<20, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	workerID, err := resolveWorker(r, req.WorkerID)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	job, err := s.Store.GetPropagationJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job lookup failed")
		return
	}
	if job.WorkerID != workerID || job.State != "running" {
		writeError(w, http.StatusConflict, "job not owned by worker or not running")
		return
	}
	// Lease fencing: every write must present the exact lease_id issued at
	// claim time. A worker whose lease expired and was re-issued a new lease
	// (or a duplicate worker reusing the same certificate) is rejected before
	// any asset/finding is written.
	if req.LeaseID == "" || job.LeaseID == "" || req.LeaseID != job.LeaseID {
		writeError(w, http.StatusConflict, "stale lease: lease_id mismatch")
		return
	}
	now := time.Now().Unix()
	assetsUpdated := 0
	for _, rr := range req.Results {
		if rr.Address == "" || rr.Port < 1 || rr.Port > 65535 || rr.Status == "" {
			continue
		}
		fpFields := map[string]any{"credential_id": rr.CredentialID, "remote_path": rr.RemotePath, "elapsed_ms": rr.ElapsedMs}
		agentID := ""
		if rr.Status == "online" && rr.AgentID != "" {
			agentID = rr.AgentID
			fpFields["agent_id"] = rr.AgentID
			if rr.VerifiedAt != 0 {
				fpFields["verified_at"] = rr.VerifiedAt
			}
			if rr.Verification != "" {
				fpFields["verification"] = rr.Verification
			}
		}
		fp, _ := json.Marshal(fpFields)
		proto := rr.Protocol
		if proto == "" {
			proto = "tcp"
		}
		if _, err := s.Store.UpsertAsset(r.Context(), store.Asset{Address: rr.Address, Port: rr.Port, Protocol: proto, Fingerprint: string(fp), Status: rr.Status, JobID: id, AgentID: agentID, LastSeen: now}); err != nil {
			s.Logger.Error("propagatorrpc: upsert asset", "err", err)
			writeError(w, http.StatusInternalServerError, "asset upsert failed")
			return
		}
		assetsUpdated++
	}
	findingsStored := 0
	for _, fr := range req.Findings {
		if fr.Address == "" || fr.Port < 1 || fr.PluginID == "" || fr.CheckStatus == "" {
			continue
		}
		asset, err := s.Store.GetAsset(r.Context(), fr.Address, fr.Port)
		if errors.Is(err, store.ErrNotFound) {
			proto := fr.Protocol
			if proto == "" {
				proto = "tcp"
			}
			asset, err = s.Store.UpsertAsset(r.Context(), store.Asset{Address: fr.Address, Port: fr.Port, Protocol: proto, Status: "discovered", JobID: id, LastSeen: now})
		}
		if err != nil {
			s.Logger.Error("propagatorrpc: finding asset", "err", err)
			writeError(w, http.StatusInternalServerError, "finding asset failed")
			return
		}
		if err := s.Store.UpsertExploitFinding(r.Context(), store.ExploitFinding{AssetID: asset.ID, JobID: id, PluginID: fr.PluginID, CVE: fr.CVE, CheckStatus: fr.CheckStatus, ExploitStatus: fr.ExploitStatus, Evidence: fr.Evidence, ErrorClass: fr.ErrorClass}); err != nil {
			s.Logger.Error("propagatorrpc: upsert finding", "err", err)
			writeError(w, http.StatusInternalServerError, "finding upsert failed")
			return
		}
		findingsStored++
	}
	stats := req.Stats
	if stats == nil {
		stats = map[string]int{}
	}
	statsJSON, _ := json.Marshal(stats)
	if err := s.Store.UpdatePropagationJobProgressLease(r.Context(), id, workerID, req.LeaseID, string(statsJSON), req.Final, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "stale lease or job not owned by worker")
			return
		}
		writeError(w, http.StatusInternalServerError, "job update failed")
		return
	}
	s.Logger.Info("propagatorrpc: results stored", "job_id", id, "worker", workerID, "final", req.Final, "assets", assetsUpdated, "findings", findingsStored)
	writeJSON(w, http.StatusOK, ReportResponse{OK: true, AssetsUpdated: assetsUpdated, FindingsStored: findingsStored})
}
