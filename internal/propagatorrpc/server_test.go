package propagatorrpc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/store"
)

type testPKI struct {
	dir        string
	caCert     string
	serverCert string
	serverKey  string
	clientCert string
	clientKey  string
	caPool     *x509.CertPool
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeTestPKI(t *testing.T) *testPKI {
	t.Helper()
	dir, err := os.MkdirTemp(".", "rpc-pki-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := &testPKI{dir: dir}
	p.caCert = filepath.Join(dir, "ca.crt")
	p.serverCert = filepath.Join(dir, "server.crt")
	p.serverKey = filepath.Join(dir, "server.key")
	p.clientCert = filepath.Join(dir, "worker.crt")
	p.clientKey = filepath.Join(dir, "worker.key")

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "atomic-lab-test-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, p.caCert, "CERTIFICATE", caDER)
	caCert, _ := x509.ParseCertificate(caDER)

	issue := func(cn, certPath, keyPath string, isServer bool, serial int64) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames = []string{"localhost"}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		writePEM(t, certPath, "CERTIFICATE", der)
		writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	}
	issue("127.0.0.1", p.serverCert, p.serverKey, true, 2)
	issue("worker-1", p.clientCert, p.clientKey, false, 3)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	p.caPool = pool
	return p
}

func setupRPC(t *testing.T) (*Server, *store.Store, string, *testPKI, context.CancelFunc) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "rpc-test-*")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "rpc.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close(); _ = os.RemoveAll(dir) })
	pki := makeTestPKI(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(st, logger, "127.0.0.1:0", pki.serverCert, pki.serverKey, pki.caCert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	return srv, st, ln.Addr().String(), pki, cancel
}

func TestMTLSLeaseHeartbeatReportAndOnlineConfirmation(t *testing.T) {
	_, st, addr, pki, _ := setupRPC(t)
	ctx := context.Background()
	// Seed a pending job.
	spec := `{"protocol":"ssh","targets":[{"address":"127.0.0.1","port":2222,"protocol":"ssh"}],"per_target_timeout_sec":10}`
	if _, err := st.CreatePropagationJob(ctx, store.PropagationJob{
		ID: "job-rpc-1", Name: "lab", Mode: "credential", CIDRs: `["127.0.0.0/8"]`, Ports: `[2222]`,
		Concurrency: 2, CreatedBy: "test", SpecJSON: spec,
	}); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("https://"+addr, pki.clientCert, pki.clientKey, pki.caCert, "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	job, err := client.Lease(ctx)
	if err != nil || job == nil {
		t.Fatalf("lease: %+v err=%v", job, err)
	}
	if job.ID != "job-rpc-1" || job.Protocol != "ssh" || len(job.Targets) != 1 || job.Targets[0].Port != 2222 || job.Concurrency != 2 || job.LeaseUntil == 0 || job.LeaseID == "" {
		t.Fatalf("unexpected job DTO: %+v", job)
	}
	// No second job available.
	if job2, err := client.Lease(ctx); err != nil || job2 != nil {
		t.Fatalf("expected no second job, got %+v err=%v", job2, err)
	}
	hb, err := client.HeartbeatLease(ctx, job.ID, job.LeaseID)
	if err != nil || !hb.OK || hb.LeaseUntil == 0 {
		t.Fatalf("heartbeat: %+v err=%v", hb, err)
	}
	// Non-final report upserts asset + finding, job still running.
	resp, err := client.Report(ctx, job.ID, ReportRequest{
		WorkerID: "worker-1", LeaseID: job.LeaseID, Final: false, Stats: map[string]int{"delivered": 1},
		Results:  []TargetResult{{Address: "127.0.0.1", Port: 2222, Protocol: "ssh", Status: "delivered", CredentialID: "c1", RemotePath: "/tmp/.lab-agent", ElapsedMs: 42}},
		Findings: []FindingReport{{Address: "127.0.0.1", Port: 2222, Protocol: "ssh", PluginID: "V-20-redis-unauthorized", CVE: "CONFIG-REDIS-UNAUTH", CheckStatus: "vulnerable", ExploitStatus: "not_attempted", Evidence: "probe"}},
	})
	if err != nil || !resp.OK || resp.AssetsUpdated != 1 || resp.FindingsStored != 1 {
		t.Fatalf("report progress: %+v err=%v", resp, err)
	}
	asset, err := st.GetAsset(ctx, "127.0.0.1", 2222)
	if err != nil || asset.Status != "delivered" || asset.JobID != job.ID || asset.Protocol != "ssh" {
		t.Fatalf("asset after report: %+v err=%v", asset, err)
	}
	if findings, err := st.ListExploitFindings(ctx, job.ID, 10); err != nil || len(findings) != 1 {
		t.Fatalf("findings after report: %+v err=%v", findings, err)
	}
	gotJob, _ := st.GetPropagationJob(ctx, job.ID)
	if gotJob.State != "running" || gotJob.Stats != `{"delivered":1}` {
		t.Fatalf("job after progress: %+v", gotJob)
	}
	// Final report completes job.
	resp2, err := client.Report(ctx, job.ID, ReportRequest{WorkerID: "worker-1", LeaseID: job.LeaseID, Final: true, Stats: map[string]int{"delivered": 1}})
	if err != nil || !resp2.OK {
		t.Fatalf("final report: %+v err=%v", resp2, err)
	}
	gotJob, _ = st.GetPropagationJob(ctx, job.ID)
	if gotJob.State != "completed" || gotJob.FinishedAt == 0 {
		t.Fatalf("job not completed: %+v", gotJob)
	}
	// Simulate agent registration callback: delivered -> online.
	n, err := st.MarkAssetsOnlineByIP(ctx, "127.0.0.1", "agent-xyz", 0)
	if err != nil || n != 1 {
		t.Fatalf("mark online: n=%d err=%v", n, err)
	}
	asset, _ = st.GetAsset(ctx, "127.0.0.1", 2222)
	if asset.Status != "online" || asset.AgentID != "agent-xyz" {
		t.Fatalf("asset not online: %+v", asset)
	}
	// Worker ID must match client certificate CN.
	badClient := *client
	badClient.WorkerID = "worker-other"
	if _, err := badClient.Lease(ctx); err == nil {
		t.Fatal("worker ID not matching cert CN should be rejected")
	}
}

func TestMTLSMissingClientCertRejected(t *testing.T) {
	_, _, addr, pki, _ := setupRPC(t)
	// Plain HTTPS without a client certificate must not be able to call RPC.
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.caPool, MinVersion: tls.VersionTLS13}}, Timeout: 2 * time.Second}
	body, _ := json.Marshal(LeaseRequest{WorkerID: "worker-1"})
	req, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/rpc/v1/lease", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected rejection without client cert, got status=%d", resp.StatusCode)
		}
	}
	// The important assertion: the request never got a successful lease.
	if err == nil && resp != nil && resp.StatusCode < 400 {
		t.Fatal("request without client cert unexpectedly succeeded")
	}
}

func TestMTLSExploitFindingsReport(t *testing.T) {
	_, st, addr, pki, _ := setupRPC(t)
	ctx := context.Background()
	spec := `{"protocol":"http","targets":[{"address":"127.0.0.1","port":8080,"protocol":"http"}],"plugin_ids":["V-01-shellshock","V-20-redis-unauthorized"],"payload_options":{"foo":"bar"},"callback_listen":"127.0.0.1:0","callback_advertise_host":"127.0.0.1","callback_timeout_sec":2,"per_target_timeout_sec":10}`
	if _, err := st.CreatePropagationJob(ctx, store.PropagationJob{
		ID: "job-exploit-1", Name: "exploit-lab", Mode: "exploit",
		CIDRs: `["127.0.0.0/8"]`, Ports: `[8080,6379]`, PluginIDs: `["V-01-shellshock","V-20-redis-unauthorized"]`,
		CheckOnly: false, MaxExploitAttempts: 1, Concurrency: 2, CreatedBy: "test", SpecJSON: spec,
	}); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("https://"+addr, pki.clientCert, pki.clientKey, pki.caCert, "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	job, err := client.Lease(ctx)
	if err != nil || job == nil {
		t.Fatalf("lease exploit job: %+v err=%v", job, err)
	}
	if job.Mode != "exploit" || job.CheckOnly || len(job.PluginIDs) != 2 || job.PluginIDs[0] != "V-01-shellshock" || job.PayloadOptions["foo"] != "bar" || job.CallbackTimeoutSec != 2 || job.CallbackListen != "127.0.0.1:0" {
		t.Fatalf("exploit job DTO fields wrong: %+v", job)
	}
	resp, err := client.Report(ctx, job.ID, ReportRequest{
		WorkerID: "worker-1", LeaseID: job.LeaseID, Final: true,
		Stats: map[string]int{"exploited": 1, "vulnerable": 1, "delivered": 1},
		Results: []TargetResult{
			{Address: "127.0.0.1", Port: 8080, Protocol: "http", Status: "exploited", RemotePath: "/tmp/.lab-ss"},
			{Address: "127.0.0.2", Port: 6379, Protocol: "tcp", Status: "vulnerable"},
		},
		Findings: []FindingReport{
			{Address: "127.0.0.1", Port: 8080, Protocol: "http", PluginID: "V-01-shellshock", CVE: "CVE-2014-6271", CheckStatus: "vulnerable", ExploitStatus: "success", Evidence: "marker"},
			{Address: "127.0.0.2", Port: 6379, Protocol: "tcp", PluginID: "V-20-redis-unauthorized", CVE: "CONFIG-REDIS-UNAUTH", CheckStatus: "vulnerable", ExploitStatus: "not_attempted"},
		},
	})
	if err != nil || !resp.OK || resp.AssetsUpdated != 2 || resp.FindingsStored != 2 {
		t.Fatalf("exploit report: %+v err=%v", resp, err)
	}
	a1, err := st.GetAsset(ctx, "127.0.0.1", 8080)
	if err != nil || a1.Status != "exploited" || a1.JobID != job.ID {
		t.Fatalf("asset1: %+v err=%v", a1, err)
	}
	a2, err := st.GetAsset(ctx, "127.0.0.2", 6379)
	if err != nil || a2.Status != "vulnerable" {
		t.Fatalf("asset2: %+v err=%v", a2, err)
	}
	findings, err := st.ListExploitFindings(ctx, job.ID, 10)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings: %+v err=%v", findings, err)
	}
	byPlugin := map[string]store.ExploitFinding{}
	for _, f := range findings {
		byPlugin[f.PluginID] = f
	}
	if byPlugin["V-01-shellshock"].ExploitStatus != "success" || byPlugin["V-20-redis-unauthorized"].CheckStatus != "vulnerable" {
		t.Fatalf("findings content wrong: %+v", byPlugin)
	}
	gotJob, _ := st.GetPropagationJob(ctx, job.ID)
	if gotJob.State != "completed" || gotJob.FinishedAt == 0 || gotJob.Stats == "" {
		t.Fatalf("job not completed: %+v", gotJob)
	}
}

func TestMTLSStaleLeaseRejectedAndZeroWrites(t *testing.T) {
	srv, st, addr, pki, _ := setupRPC(t)
	// Lease expiry has one-second resolution; use a 1s lease and sleep past two
	// second boundaries so the reclaim condition (lease_until < now) is stable.
	srv.LeaseDuration = time.Second
	ctx := context.Background()
	if _, err := st.CreatePropagationJob(ctx, store.PropagationJob{
		ID: "job-fence-1", Name: "fence", Mode: "credential", CIDRs: `["127.0.0.0/8"]`, CreatedBy: "test",
	}); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("https://"+addr, pki.clientCert, pki.clientKey, pki.caCert, "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	jobA, err := client.Lease(ctx)
	if err != nil || jobA == nil || jobA.LeaseID == "" {
		t.Fatalf("lease A: %+v err=%v", jobA, err)
	}
	// Requests without a lease_id must be rejected.
	if _, err := client.Heartbeat(ctx, jobA.ID); err == nil {
		t.Fatal("heartbeat without lease_id should be rejected")
	}
	if _, err := client.Report(ctx, jobA.ID, ReportRequest{WorkerID: "worker-1", Final: true, Stats: map[string]int{"x": 1}}); err == nil {
		t.Fatal("report without lease_id should be rejected")
	}
	// Let the lease expire, then re-lease the same job.
	time.Sleep(2200 * time.Millisecond)
	jobB, err := client.Lease(ctx)
	if err != nil || jobB == nil || jobB.ID != jobA.ID || jobB.LeaseID == jobA.LeaseID {
		t.Fatalf("expected re-lease with a new lease id: A=%+v B=%+v err=%v", jobA, jobB, err)
	}
	// Stale worker A must be fenced out of heartbeat and report.
	if _, err := client.HeartbeatLease(ctx, jobA.ID, jobA.LeaseID); err == nil {
		t.Fatal("stale lease heartbeat should be rejected")
	}
	_, rerr := client.Report(ctx, jobA.ID, ReportRequest{
		WorkerID: "worker-1", LeaseID: jobA.LeaseID, Final: true, Stats: map[string]int{"stale": 1},
		Results:  []TargetResult{{Address: "127.0.0.9", Port: 22, Protocol: "ssh", Status: "delivered"}},
		Findings: []FindingReport{{Address: "127.0.0.9", Port: 22, Protocol: "ssh", PluginID: "V-FENCE", CheckStatus: "vulnerable"}},
	})
	if rerr == nil {
		t.Fatal("stale lease report should be rejected")
	}
	if _, err := st.GetAsset(ctx, "127.0.0.9", 22); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale worker wrote an asset: %v", err)
	}
	got, err := st.GetPropagationJob(ctx, jobA.ID)
	if err != nil || got.State != "running" || got.LeaseID != jobB.LeaseID || strings.Contains(got.Stats, "stale") {
		t.Fatalf("job state changed by stale worker: %+v err=%v", got, err)
	}
	// The fresh lease continues to work and finalizes the job.
	if _, err := client.HeartbeatLease(ctx, jobB.ID, jobB.LeaseID); err != nil {
		t.Fatalf("fresh lease heartbeat failed: %v", err)
	}
	resp, err := client.Report(ctx, jobB.ID, ReportRequest{WorkerID: "worker-1", LeaseID: jobB.LeaseID, Final: true, Stats: map[string]int{"fresh": 1}})
	if err != nil || !resp.OK {
		t.Fatalf("fresh lease report failed: %+v err=%v", resp, err)
	}
	got, err = st.GetPropagationJob(ctx, jobA.ID)
	if err != nil || got.State != "completed" {
		t.Fatalf("job should be completed by fresh lease: %+v err=%v", got, err)
	}
}
