package autopilot

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/automation"
	"atomic-lab/internal/config"
	"atomic-lab/internal/propagation"
	"atomic-lab/internal/store"
)

func TestSchedulerTickCreatesOneActiveAutoJob(t *testing.T) {
	dir, err := os.MkdirTemp(".", "autopilot-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(filepath.Join(dir, "c2.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(st, logger, config.AutopilotConfig{
		Enabled: true, IntervalSec: 1, CIDRs: []string{"127.0.0.1/32"}, Ports: []int{80, 443},
		CheckOnly: true, Concurrency: 2, MaxExploitAttempts: 1, NamePrefix: "auto-test", ArtifactID: "agent-amd64",
	})
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := st.ListPropagationJobs(ctx, 100)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs after first tick=%d err=%v", len(jobs), err)
	}
	j := jobs[0]
	if j.Mode != "auto" || j.State != "pending" || !j.CheckOnly || j.CreatedBy != "autopilot" || j.Concurrency != 2 {
		t.Fatalf("unexpected auto job: %+v", j)
	}
	// While pending, a second tick must not create another pipeline job.
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, _ = st.ListPropagationJobs(ctx, 100)
	if len(jobs) != 1 {
		t.Fatalf("second tick created duplicate jobs: %d", len(jobs))
	}
	// Lease and complete it, then the next tick may queue the next pipeline cycle.
	leased, err := st.LeasePropagationJob(ctx, "worker-1", time.Now().Unix(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePropagationJobProgress(ctx, leased.ID, "worker-1", `{"auto_probed":1}`, true, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, _ = st.ListPropagationJobs(ctx, 100)
	if len(jobs) != 2 {
		t.Fatalf("jobs after completed cycle tick=%d, want 2", len(jobs))
	}
}

func TestSchedulerFollowsOnlineAssetSubnets(t *testing.T) {
	dir, err := os.MkdirTemp(".", "autopilot-follow-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(filepath.Join(dir, "c2.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertAsset(ctx, store.Asset{Address: "10.1.2.3", Port: 22, Protocol: "ssh", Status: "online", AgentID: "agent-online-1"}); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(st, logger, config.AutopilotConfig{
		Enabled: true, CIDRs: []string{"127.0.0.0/24"}, Ports: []int{22}, CheckOnly: true,
		NamePrefix: "follow-test", FollowDiscoveredSubnets: true,
	})
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := st.ListPropagationJobs(ctx, 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs=%d err=%v", len(jobs), err)
	}
	var cidrs []string
	if err := json.Unmarshal([]byte(jobs[0].CIDRs), &cidrs); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"127.0.0.0/24": true, "10.1.2.0/24": true}
	for _, c := range cidrs {
		if want[c] {
			delete(want, c)
		}
	}
	if len(want) != 0 {
		t.Fatalf("CIDRs=%v missing=%v", cidrs, want)
	}
}

func TestSchedulerAddsShodanDiscoveredTargets(t *testing.T) {
	dir, err := os.MkdirTemp(".", "autopilot-shodan-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(filepath.Join(dir, "c2.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var shodanHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&shodanHits, 1)
		_, _ = w.Write([]byte(`{"matches":[{"ip_str":"8.8.8.8","port":2222,"data":"SSH"}]}`))
	}))
	defer srv.Close()
	scope, err := propagation.NewScope([]string{"8.8.8.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(st, logger, config.AutopilotConfig{
		Enabled: true, CIDRs: []string{"8.8.8.0/24"}, Ports: []int{22}, CheckOnly: true,
		NamePrefix: "shodan-test", ShodanQueries: []string{"port:22"}, DiscoveryCacheSec: 3600,
	})
	s.Shodan = &automation.ShodanClient{BaseURL: srv.URL, APIKey: "test-key", Scope: scope}
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := st.ListPropagationJobs(ctx, 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs=%d err=%v", len(jobs), err)
	}
	var cidrs []string
	if err := json.Unmarshal([]byte(jobs[0].CIDRs), &cidrs); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range cidrs {
		if c == "8.8.8.8/32" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Shodan discovered target missing from CIDRs: %v", cidrs)
	}
	var jobPorts []int
	if err := json.Unmarshal([]byte(jobs[0].Ports), &jobPorts); err != nil {
		t.Fatal(err)
	}
	portFound := false
	for _, p := range jobPorts {
		if p == 2222 {
			portFound = true
		}
	}
	if !portFound {
		t.Fatalf("Shodan discovered port 2222 missing from job ports: %v", jobPorts)
	}
	// Complete this cycle and tick again within the discovery cache TTL: the job
	// must still be queued from cached discoveries without another API call.
	leased, err := st.LeasePropagationJob(ctx, "worker-1", time.Now().Unix(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePropagationJobProgress(ctx, leased.ID, "worker-1", `{"auto_probed":1}`, true, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, _ = st.ListPropagationJobs(ctx, 10)
	if len(jobs) != 2 {
		t.Fatalf("second cycle jobs=%d, want 2", len(jobs))
	}
	if got := atomic.LoadInt32(&shodanHits); got != 1 {
		t.Fatalf("Shodan API hits=%d, want 1 (discovery cache failed)", got)
	}
}
