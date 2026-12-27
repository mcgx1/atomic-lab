package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/artifacts"
	"atomic-lab/internal/store"
)

func setupArtifacts(t *testing.T, s *Server) *artifacts.Entry {
	t.Helper()
	dir, err := os.MkdirTemp(".", "api-artifacts-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pub, priv, err := artifacts.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	st, err := artifacts.NewStore(dir, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := st.Put("agent-amd64", "0.2.0", "linux", "amd64", []byte("artifact-bytes-v1"))
	if err != nil {
		t.Fatal(err)
	}
	s.Artifacts = st
	s.ArtifactTokens = artifacts.NewTokenManager(5 * time.Minute)
	return entry
}

func TestAPIPropagationJobsAssetsFindingsPlugins(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, viewerToken := bootstrapTokens(t, st)

	// Plugins list (viewer read).
	rec := doReq(t, srv, http.MethodGet, "/api/v1/plugins", viewerToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "V-01-shellshock") || !strings.Contains(rec.Body.String(), "V-21-docker-api-unauthorized") {
		t.Fatalf("plugins=%d body=%s", rec.Code, rec.Body.String())
	}
	// Viewer cannot create propagation jobs.
	body := map[string]any{"name": "exploit-demo", "mode": "exploit", "cidrs": []string{"192.168.56.0/30"}, "ports": []int{80}, "plugin_ids": []string{"V-01-shellshock"}, "check_only": false, "targets": []map[string]any{{"address": "192.168.56.21", "port": 80, "protocol": "http"}}}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/propagation/jobs", viewerToken, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create job=%d body=%s", rec.Code, rec.Body.String())
	}
	// Admin creates exploit job.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create job=%d body=%s", rec.Code, rec.Body.String())
	}
	var job propagationJobDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	if job.ID == "" || job.Mode != "exploit" || job.CheckOnly || len(job.PluginIDs) != 1 || job.PluginIDs[0] != "V-01-shellshock" || job.Concurrency != 4 || job.MaxExploitAttempts != 1 {
		t.Fatalf("job dto wrong: %+v", job)
	}
	stored, err := st.GetPropagationJob(context.Background(), job.ID)
	if err != nil || stored.State != "pending" || stored.Mode != "exploit" || stored.CheckOnly {
		t.Fatalf("stored job: %+v err=%v", stored, err)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/propagation/jobs?limit=10", viewerToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), job.ID) {
		t.Fatalf("list jobs=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/propagation/jobs/"+job.ID, viewerToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "exploit-demo") {
		t.Fatalf("get job=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/propagation/jobs/missing", viewerToken, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing job=%d", rec.Code)
	}
	// Seed asset + finding and read them.
	asset, err := st.UpsertAsset(context.Background(), store.Asset{Address: "192.168.56.21", Port: 80, Protocol: "http", Status: "exploited", JobID: job.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertExploitFinding(context.Background(), store.ExploitFinding{AssetID: asset.ID, JobID: job.ID, PluginID: "V-01-shellshock", CVE: "CVE-2014-6271", CheckStatus: "vulnerable", ExploitStatus: "success", Evidence: "marker"}); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/assets?limit=10", viewerToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "192.168.56.21") || !strings.Contains(rec.Body.String(), "exploited") {
		t.Fatalf("assets=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/findings?job_id="+url.QueryEscape(job.ID), viewerToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "V-01-shellshock") || !strings.Contains(rec.Body.String(), "CVE-2014-6271") {
		t.Fatalf("findings=%d body=%s", rec.Code, rec.Body.String())
	}
	// Create with strict JSON: unknown field rejected.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, map[string]any{"name": "x", "cidrs": []string{"192.168.56.0/30"}, "surprise": true})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field should be rejected: %d", rec.Code)
	}
}

func TestAPIArtifactListTokenOneTimeDownload(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, viewerToken := bootstrapTokens(t, st)
	entry := setupArtifacts(t, srv)

	rec := doReq(t, srv, http.MethodGet, "/api/v1/artifacts", viewerToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "agent-amd64") || !strings.Contains(rec.Body.String(), entry.SHA256) {
		t.Fatalf("artifacts list=%d body=%s", rec.Code, rec.Body.String())
	}
	// Viewer cannot issue download tokens.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/artifacts/agent-amd64/download-token", viewerToken, map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer token issue=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/artifacts/missing/download-token", adminToken, map[string]any{})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing artifact token=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/artifacts/agent-amd64/download-token", adminToken, map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("issue token=%d body=%s", rec.Code, rec.Body.String())
	}
	var tr struct {
		Token    string           `json:"token"`
		Artifact *artifacts.Entry `json:"artifact"`
		Expires  int              `json:"expires_in_sec"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tr); err != nil {
		t.Fatal(err)
	}
	if tr.Token == "" || tr.Artifact == nil || tr.Artifact.ID != "agent-amd64" || tr.Expires <= 0 {
		t.Fatalf("token response wrong: %+v", tr)
	}
	// Download with token, no Bearer header.
	dlPath := "/api/v1/artifacts/agent-amd64/download?token=" + url.QueryEscape(tr.Token)
	rec = doReq(t, srv, http.MethodGet, dlPath, "", nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "artifact-bytes-v1" || rec.Header().Get("X-Artifact-SHA256") != entry.SHA256 {
		t.Fatalf("download=%d body=%q headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	// Reuse of one-time token rejected.
	rec = doReq(t, srv, http.MethodGet, dlPath, "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("reused token=%d", rec.Code)
	}
	// Wrong artifact id with token rejected.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/artifacts/agent-amd64/download-token", adminToken, map[string]any{})
	_ = json.Unmarshal(rec.Body.Bytes(), &tr)
	rec = doReq(t, srv, http.MethodGet, "/api/v1/artifacts/other/download?token="+url.QueryEscape(tr.Token), "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong artifact id token=%d", rec.Code)
	}
}

func TestArtifactsDownloadClientAgainstAPI(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, _ := bootstrapTokens(t, st)
	entry := setupArtifacts(t, srv)
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	caFile := filepath.Join(t.TempDir(), "api-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := artifacts.NewDownloadClient(ts.URL, caFile, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	blob, got, err := client.Fetch(context.Background(), "agent-amd64")
	if err != nil || string(blob) != "artifact-bytes-v1" || got.ID != entry.ID || got.SHA256 != entry.SHA256 {
		t.Fatalf("fetch: blob=%q entry=%+v err=%v", blob, got, err)
	}
	// Wrong bearer token must fail before download token issuance.
	bad, err := artifacts.NewDownloadClient(ts.URL, caFile, "wrong-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bad.Fetch(context.Background(), "agent-amd64"); err == nil {
		t.Fatal("wrong bearer token should fail")
	}
}

func TestAPIMetricsSnapshot(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, viewerToken := bootstrapTokens(t, st)
	rec := doReq(t, srv, http.MethodGet, "/api/v1/metrics", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("metrics no auth=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/metrics", viewerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics viewer=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, key := range []string{"agents", "tasks", "propagation_jobs", "assets", "findings", "collected_at"} {
		if !strings.Contains(rec.Body.String(), `"`+key+`"`) {
			t.Fatalf("metrics missing %s: %s", key, rec.Body.String())
		}
	}
	// Create one pending job and confirm total increments.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, map[string]any{"name": "metric-job", "cidrs": []string{"192.168.56.0/30"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create job=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/metrics", viewerToken, nil)
	var snap struct {
		Jobs struct {
			Total   int            `json:"total"`
			ByState map[string]int `json:"by_state"`
		} `json:"propagation_jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Jobs.Total != 1 || snap.Jobs.ByState["pending"] != 1 {
		t.Fatalf("metrics jobs snapshot: %+v body=%s", snap.Jobs, rec.Body.String())
	}
}
