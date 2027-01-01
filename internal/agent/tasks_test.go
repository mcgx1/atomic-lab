package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/protocol"
)

func newTestAgent(t *testing.T, cfg Config) *Agent {
	t.Helper()
	cfg.C2Addr = "127.0.0.1:1"
	cfg.EnrollID = "test-enroll"
	cfg.EnrollToken = "test-token"
	cfg.ServerPinSHA256 = strings.Repeat("ab", 32)
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestExtendedAgentTasks(t *testing.T) {
	dir, err := os.MkdirTemp(".", "agent-tasks-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	osRelease := dir + "/os-release"
	kernelFile := dir + "/kernel"
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("4.4.0-1-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile, Kernel: "4.4.0-1-generic"})
	ctx := context.Background()
	res := a.executeTask(ctx, protocolTask("t1", "local_privesc_check", nil))
	if res.Status != "ok" || res.ErrorCode != "" {
		t.Fatalf("privesc check: %+v", res)
	}
	var check privescCheckResult
	if err := json.Unmarshal(res.Output, &check); err != nil {
		t.Fatalf("decode privesc output: %v output=%s", err, res.Output)
	}
	if check.OS != "ubuntu" || check.OSVersion != "22.04" || check.Kernel != "4.4.0-1-generic" {
		t.Fatalf("privesc info wrong: %+v", check)
	}
	ids := map[string]bool{}
	for _, c := range check.Candidates {
		ids[c.ID] = true
	}
	for _, want := range []string{"dirtycow", "ptrace_traceme", "pwnkit", "sudoedit"} {
		if !ids[want] {
			t.Fatalf("missing candidate %q in %+v", want, check.Candidates)
		}
	}
	// telemetry
	res = a.executeTask(ctx, protocolTask("t2", "telemetry", nil))
	if res.Status != "ok" || !strings.Contains(string(res.Output), `"agent_id"`) || !strings.Contains(string(res.Output), `"goos"`) {
		t.Fatalf("telemetry: %+v %s", res, res.Output)
	}
	// local_privesc_run disabled by default
	// Use a catalog CVE without a built-in harness here so the assertion is
	// identical on Windows and Linux (CVE-2022-0847 has a built-in Linux harness).
	privescPayload := json.RawMessage(`{"cve":"CVE-2023-4911"}`)
	res = a.executeTask(ctx, protocolTask("t3", "local_privesc_run", privescPayload))
	if res.Status != "error" || res.ErrorCode != "ERR_PRIVESC_RUN_DISABLED" {
		t.Fatalf("privesc run disabled: %+v", res)
	}
	aEnabled := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile, EnablePrivescRun: true})
	res = aEnabled.executeTask(ctx, protocolTask("t4", "local_privesc_run", privescPayload))
	if res.Status != "error" || res.ErrorCode != "ERR_LAB_HARNESS_REQUIRED" {
		t.Fatalf("privesc run harness honesty: %+v", res)
	}
	// Enabled but unknown/non-local CVE must be rejected as invalid payload.
	res = aEnabled.executeTask(ctx, protocolTask("t4b", "local_privesc_run", json.RawMessage(`{"cve":"CVE-2024-6387"}`)))
	if res.Status != "error" || res.ErrorCode != "ERR_INVALID_PAYLOAD" {
		t.Fatalf("non-local CVE must not run as local privesc harness: %+v", res)
	}
	// unsupported task
	res = a.executeTask(ctx, protocolTask("t5", "unsupported_probe", nil))
	if res.Status != "error" || res.ErrorCode != "ERR_UNSUPPORTED_TASK" {
		t.Fatalf("unsupported task: %+v", res)
	}
	// cancelled context
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	res = a.executeTask(cctx, protocolTask("t6", "noop", nil))
	if res.Status != "error" || res.ErrorCode != "ERR_CANCELLED" {
		t.Fatalf("cancelled task: %+v", res)
	}
	// deadline exceeded checked after execution as well
	dctx, dcancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dcancel()
	res = a.executeTask(dctx, protocolTask("t7", "noop", nil))
	if res.ErrorCode != "ERR_CANCELLED" && res.ErrorCode != "ERR_TIMEOUT" {
		t.Fatalf("expired task: %+v", res)
	}
	// output limit
	aSmall := newTestAgent(t, Config{TaskOutputLimit: 8})
	res = aSmall.executeTask(ctx, protocolTask("t8", "noop", nil))
	if res.Status != "error" || res.ErrorCode != "ERR_OUTPUT_TOO_LARGE" {
		t.Fatalf("output limit: %+v", res)
	}
}

func protocolTask(id, typ string, payload json.RawMessage) protocol.TaskAssign {
	return protocol.TaskAssign{TaskID: id, Type: typ, Payload: payload}
}

func TestAgentSignedUpdateStaging(t *testing.T) {
	dir, err := os.MkdirTemp(".", "agent-update-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	data := []byte("signed-agent-update-v2")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	sigHex := hex.EncodeToString(ed25519.Sign(priv, data))
	payload, _ := json.Marshal(map[string]any{"url": srv.URL + "/agent", "sha256": shaHex, "signature": sigHex, "filename": "agent-new.bin"})
	a := newTestAgent(t, Config{UpdatePublicKeyHex: hex.EncodeToString(pub), UpdateStagingDir: dir})
	res := a.executeTask(context.Background(), protocolTask("u1", "update", payload))
	if res.Status != "ok" || res.ErrorCode != "" {
		t.Fatalf("update task failed: %+v output=%s", res, res.Output)
	}
	var out struct {
		StagedPath string `json:"staged_path"`
		SHA256     string `json:"sha256"`
		Size       int    `json:"size"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatal(err)
	}
	if out.SHA256 != shaHex || out.Size != len(data) || out.StagedPath == "" {
		t.Fatalf("update output wrong: %+v", out)
	}
	got, err := os.ReadFile(out.StagedPath)
	if err != nil || string(got) != string(data) {
		t.Fatalf("staged file wrong: %q err=%v", got, err)
	}
	// Digest mismatch
	badDigest := strings.Repeat("0", 64)
	payload, _ = json.Marshal(map[string]any{"url": srv.URL + "/agent", "sha256": badDigest, "signature": sigHex})
	res = a.executeTask(context.Background(), protocolTask("u2", "update", payload))
	if res.Status != "error" || res.ErrorCode != "ERR_UPDATE_DIGEST" {
		t.Fatalf("bad digest: %+v", res)
	}
	// Signature mismatch (valid digest, wrong signer)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	payload, _ = json.Marshal(map[string]any{"url": srv.URL + "/agent", "sha256": shaHex, "signature": hex.EncodeToString(ed25519.Sign(otherPriv, data))})
	res = a.executeTask(context.Background(), protocolTask("u3", "update", payload))
	if res.Status != "error" || res.ErrorCode != "ERR_UPDATE_SIGNATURE" {
		t.Fatalf("bad signature: %+v", res)
	}
	// Not configured
	noKey := newTestAgent(t, Config{})
	payload, _ = json.Marshal(map[string]any{"url": srv.URL + "/agent", "sha256": shaHex, "signature": sigHex})
	res = noKey.executeTask(context.Background(), protocolTask("u4", "update", payload))
	if res.Status != "error" || res.ErrorCode != "ERR_UPDATE_NOT_CONFIGURED" {
		t.Fatalf("not configured: %+v", res)
	}
}

func TestDuplicateInflightTaskRunsOnce(t *testing.T) {
	dir, err := os.MkdirTemp(".", "agent-dup-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	data := []byte("signed-update-for-dedupe")
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		time.Sleep(100 * time.Millisecond)
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	payload, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/agent", "sha256": hex.EncodeToString(sum[:]),
		"signature": hex.EncodeToString(ed25519.Sign(priv, data)), "filename": "dup-agent.bin",
	})
	a := newTestAgent(t, Config{UpdatePublicKeyHex: hex.EncodeToString(pub), UpdateStagingDir: dir})
	serverConn, clientConn := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	task := protocol.TaskAssign{TaskID: "dup-update", Type: "update", Payload: payload}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.handleTask(ctx, serverConn, task)
		}()
	}
	// Drain result frames while the handlers run so net.Pipe writes never block.
	go func() {
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := protocol.ReadFrame(clientConn, protocol.DefaultMaxPayload); err != nil {
				return
			}
		}
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("duplicate task handlers did not finish")
	}
	_ = clientConn.Close()
	_ = serverConn.Close()
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("task executed %d times, want 1 (in-flight dedupe failed)", got)
	}
}

func TestPrivescCheckRecentLinuxCandidates(t *testing.T) {
	dir, err := os.MkdirTemp(".", "agent-recent-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	osRelease := dir + "/os-release"
	kernelFile := dir + "/kernel"
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("5.15.0-100-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile})
	res := a.executeTask(context.Background(), protocolTask("recent-1", "local_privesc_check", nil))
	if res.Status != "ok" {
		t.Fatalf("recent privesc check: %+v", res)
	}
	var check privescCheckResult
	if err := json.Unmarshal(res.Output, &check); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, c := range check.Candidates {
		ids[c.ID] = true
	}
	for _, want := range []string{"dirty_pipe", "nf_tables_2024_1086", "nf_tables_2023_32233", "overlayfs_2023_0386", "glibc_tunables", "sudo_chroot"} {
		if !ids[want] {
			t.Fatalf("recent candidate %q missing from %+v", want, check.Candidates)
		}
	}
	// Every candidate now carries the structured, check-only eligibility field
	// (verdict: eligible|ineligible|unknown, plus reasons). Candidate generation
	// itself is unchanged, so the existing IDs above must still be present.
	if !strings.Contains(string(res.Output), `"eligibility":{`) {
		t.Fatalf("privesc check output has no eligibility objects: %s", res.Output)
	}
	for _, c := range check.Candidates {
		if c.Eligibility == nil {
			t.Fatalf("candidate %q is missing its eligibility field", c.ID)
		}
		if !isKnownEligibilityVerdict(c.Eligibility.Verdict) {
			t.Fatalf("candidate %q has invalid eligibility verdict %q", c.ID, c.Eligibility.Verdict)
		}
		if c.Eligibility.Verdict != "eligible" && len(c.Eligibility.Reasons) == 0 {
			t.Fatalf("candidate %q eligibility %q has no reasons", c.ID, c.Eligibility.Verdict)
		}
	}
	// sudoedit (CVE-2021-3156) is now a structured catalog entry. On this
	// fixture (ubuntu 22.04, kernel 5.15.0-100) it must never be eligible:
	// either the installed sudo is already at/above a fixed release
	// (ineligible), the GOOS gate fails on a non-Linux test runner, or the
	// untested distro line leaves it unknown. It is no longer the old
	// "no structured catalog entry" unknown.
	sawSudoedit := false
	for _, c := range check.Candidates {
		if c.ID != "sudoedit" {
			continue
		}
		sawSudoedit = true
		if c.CVE != "CVE-2021-3156" {
			t.Fatalf("sudoedit candidate should carry CVE-2021-3156, got %q", c.CVE)
		}
		if c.Eligibility == nil || len(c.Eligibility.Reasons) == 0 {
			t.Fatalf("sudoedit must carry a structured verdict with reasons, got %+v", c.Eligibility)
		}
		if c.Eligibility.Verdict == "eligible" {
			t.Fatalf("sudoedit must not be eligible on this fixture, got %+v", c.Eligibility)
		}
		if !isKnownEligibilityVerdict(c.Eligibility.Verdict) {
			t.Fatalf("sudoedit has invalid verdict %q", c.Eligibility.Verdict)
		}
	}
	if !sawSudoedit {
		t.Fatal("sudoedit candidate disappeared")
	}
}

func TestPrivescCheckPackageInventoryCandidates(t *testing.T) {
	dir, err := os.MkdirTemp(".", "agent-pkg-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	osRelease := dir + "/os-release"
	kernelFile := dir + "/kernel"
	dpkg := dir + "/status"
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("5.15.0-100-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := "Package: openssh-server\nStatus: install ok installed\nVersion: 1:8.9p1-3ubuntu0.10\n\nPackage: xz-utils\nStatus: install ok installed\nVersion: 5.6.0-1\n\nPackage: sudo\nVersion: 1.9.15p5-3ubuntu5\n\nPackage: unrelated\nVersion: 9.9.9\n\n"
	if err := os.WriteFile(dpkg, []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile, DpkgStatusPath: dpkg})
	res := a.executeTask(context.Background(), protocolTask("pkg-1", "local_privesc_check", nil))
	if res.Status != "ok" {
		t.Fatalf("package inventory check: %+v", res)
	}
	var check privescCheckResult
	if err := json.Unmarshal(res.Output, &check); err != nil {
		t.Fatal(err)
	}
	if check.Software["openssh-server"] != "1:8.9p1-3ubuntu0.10" || check.Software["xz-utils"] != "5.6.0-1" || check.Software["sudo"] != "1.9.15p5-3ubuntu5" {
		t.Fatalf("software inventory wrong: %+v", check.Software)
	}
	if _, ok := check.Software["unrelated"]; ok {
		t.Fatalf("unrelated package should not be collected: %+v", check.Software)
	}
	ids := map[string]bool{}
	for _, c := range check.Candidates {
		ids[c.ID] = true
	}
	for _, want := range []string{"openssh_regresshion_pkg", "xz_backdoor_pkg"} {
		if !ids[want] {
			t.Fatalf("package candidate %q missing from %+v", want, check.Candidates)
		}
	}
}
