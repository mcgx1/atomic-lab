package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/linuxvuln"
)

// TestPrivescEligibilityForP0Entries exercises the catalog-backed gate for
// the entries added in this batch (CVE-2021-3156, CVE-2026-31431,
// CVE-2025-32462) plus the pre-existing sudo chroot entry whose feature probe
// was added. Host facts are synthetic; nothing is executed.
func TestPrivescEligibilityForP0Entries(t *testing.T) {
	sudoHost := func(pkg, distroVersion string) linuxvuln.HostInfo {
		return linuxvuln.HostInfo{
			GOOS: "linux", GOARCH: "amd64",
			DistroID: "ubuntu", DistroVersion: distroVersion,
			Packages: map[string]string{"sudo": pkg},
			Features: map[string]bool{"sudo_setuid": true},
		}
	}

	// CVE-2021-3156: vulnerable bionic build is eligible; the vendor-fixed
	// build is not; an untested distro line stays unknown.
	h := sudoHost("1.8.21p2-3ubuntu1", "18.04")
	if got := privescEligibilityFor("cve-2021-3156", h); got.Verdict != "eligible" {
		t.Fatalf("CVE-2021-3156 on ubuntu 18.04 vulnerable build: %+v", got)
	}
	h.Packages["sudo"] = "1.8.21p2-3ubuntu1.4"
	if got := privescEligibilityFor("CVE-2021-3156", h); got.Verdict != "ineligible" {
		t.Fatalf("CVE-2021-3156 on vendor-fixed build should be ineligible: %+v", got)
	}
	h = sudoHost("1.8.31-1ubuntu1", "22.04")
	if got := privescEligibilityFor("CVE-2021-3156", h); got.Verdict != "unknown" {
		t.Fatalf("CVE-2021-3156 on an untested distro line should be unknown: %+v", got)
	}

	// CVE-2026-31431: eligible only when the algif_aead facts are present.
	cf := linuxvuln.HostInfo{
		GOOS: "linux", GOARCH: "amd64", KernelRelease: "6.8.0-101-generic",
		DistroID: "ubuntu", DistroVersion: "24.04",
		Configs:  map[string]bool{"CONFIG_CRYPTO_USER_API_AEAD": true},
		Features: map[string]bool{"algif_aead_available": true},
	}
	if got := privescEligibilityFor("CVE-2026-31431", cf); got.Verdict != "eligible" {
		t.Fatalf("CVE-2026-31431 on ubuntu 24.04 with algif_aead: %+v", got)
	}
	delete(cf.Features, "algif_aead_available")
	if got := privescEligibilityFor("CVE-2026-31431", cf); got.Verdict != "unknown" {
		t.Fatalf("CVE-2026-31431 without probed algif feature should stay unknown: %+v", got)
	}

	// CVE-2025-32463: the sudoers_allows_chroot probe is now a real fact.
	h = sudoHost("1.9.15p5-3ubuntu5", "24.04")
	if got := privescEligibilityFor("CVE-2025-32463", h); got.Verdict != "unknown" {
		t.Fatalf("CVE-2025-32463 without the sudoers fact should be unknown: %+v", got)
	}
	h.Features["sudoers_allows_chroot"] = true
	if got := privescEligibilityFor("CVE-2025-32463", h); got.Verdict != "eligible" {
		t.Fatalf("CVE-2025-32463 with sudoers_allows_chroot should be eligible: %+v", got)
	}

	// CVE-2025-32462: needs the host-scoped sudoers rule fact.
	h = sudoHost("1.9.15p5-3ubuntu5", "24.04")
	if got := privescEligibilityFor("CVE-2025-32462", h); got.Verdict != "unknown" {
		t.Fatalf("CVE-2025-32462 without the host-scoped rule fact should be unknown: %+v", got)
	}
	h.Features["sudoers_host_scoped_rule"] = true
	if got := privescEligibilityFor("CVE-2025-32462", h); got.Verdict != "eligible" {
		t.Fatalf("CVE-2025-32462 with a host-scoped rule should be eligible: %+v", got)
	}
	h.Packages["sudo"] = "1.9.17p1-1"
	if got := privescEligibilityFor("CVE-2025-32462", h); got.Verdict != "ineligible" {
		t.Fatalf("CVE-2025-32462 on the fixed 1.9.17p1 should be ineligible: %+v", got)
	}
}

func TestPrivescCheckP0Candidates(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	kernelFile := filepath.Join(dir, "kernel")
	dpkg := filepath.Join(dir, "status")
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("6.8.0-101-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dpkg, []byte("Package: sudo\nStatus: install ok installed\nVersion: 1.9.15p5-3ubuntu5\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile, DpkgStatusPath: dpkg})
	res := a.executeTask(context.Background(), protocolTask("p0-1", "local_privesc_check", nil))
	if res.Status != "ok" {
		t.Fatalf("privesc check failed: %+v", res)
	}
	var check privescCheckResult
	if err := json.Unmarshal(res.Output, &check); err != nil {
		t.Fatalf("decode: %v output=%s", err, res.Output)
	}
	byID := map[string]privescCandidate{}
	for _, c := range check.Candidates {
		byID[c.ID] = c
		if c.Eligibility == nil {
			t.Fatalf("candidate %q has no eligibility", c.ID)
		}
		if !isKnownEligibilityVerdict(c.Eligibility.Verdict) {
			t.Fatalf("candidate %q has invalid verdict %q", c.ID, c.Eligibility.Verdict)
		}
		if c.Eligibility.Verdict != "eligible" && len(c.Eligibility.Reasons) == 0 {
			t.Fatalf("candidate %q verdict %q without reasons", c.ID, c.Eligibility.Verdict)
		}
	}
	want := map[string]string{
		"copyfail_2026_31431": "CVE-2026-31431",
		"sudoedit":            "CVE-2021-3156",
		"sudo_chroot":         "CVE-2025-32463",
		"sudo_host_option":    "CVE-2025-32462",
	}
	for id, cve := range want {
		c, ok := byID[id]
		if !ok {
			t.Fatalf("candidate %q missing from %+v", id, check.Candidates)
		}
		if c.CVE != cve {
			t.Fatalf("candidate %q carries CVE %q, want %q", id, c.CVE, cve)
		}
		if c.Confidence != "low" {
			t.Fatalf("candidate %q should stay a low-confidence hint, got %q", id, c.Confidence)
		}
	}
	// No real host facts are probed on a non-Linux test runner, so the new
	// kernel entry must not claim eligibility there.
	if runtime.GOOS != "linux" {
		if c := byID["copyfail_2026_31431"]; c.Eligibility.Verdict == "eligible" {
			t.Fatalf("copyfail must not be eligible on %s: %+v", runtime.GOOS, c.Eligibility)
		}
	}
	// The JSON keeps every legacy candidate field and adds eligibility.
	for _, key := range []string{`"id":"copyfail_2026_31431"`, `"cve":"CVE-2026-31431"`, `"eligibility":{`} {
		if !strings.Contains(string(res.Output), key) {
			t.Fatalf("check output missing %s: %s", key, res.Output)
		}
	}
}

func TestPrivescRunTimeoutResolution(t *testing.T) {
	cases := []struct {
		cve  string
		req  int
		want time.Duration
	}{
		{"CVE-2024-1086", 0, 60 * time.Second},    // default
		{"CVE-2021-3156", 0, 90 * time.Second},    // catalog HarnessTimeoutSec
		{"CVE-2021-3156", 5, 5 * time.Second},     // payload may lower it
		{"CVE-2021-3156", 120, 120 * time.Second}, // payload overrides the entry
		{"CVE-2021-3156", 9999, 600 * time.Second},
		{"CVE-2024-1086", 9999, 600 * time.Second}, // clamped to the cap
		{"CVE-2024-1086", 1, 1 * time.Second},
		{"CVE-2024-1086", -5, 60 * time.Second}, // non-positive ignored
		{"CVE-2026-31431", 0, 60 * time.Second},
	}
	for _, tc := range cases {
		if got := privescRunTimeout(tc.cve, tc.req); got != tc.want {
			t.Errorf("privescRunTimeout(%q, %d) = %v, want %v", tc.cve, tc.req, got, tc.want)
		}
	}
}

func TestPrivescRunAcceptsTimeoutSecPayload(t *testing.T) {
	// The new payload field must decode without breaking the legacy shape.
	// Without a harness directory the run stops at ERR_LAB_HARNESS_REQUIRED,
	// which proves the payload was accepted and the CVE was resolved.
	a := newTestAgent(t, Config{EnablePrivescRun: true})
	res := a.executeTask(context.Background(), protocolTask("p0-timeout-1", "local_privesc_run", json.RawMessage(`{"cve":"CVE-2026-31431","timeout_sec":300}`)))
	if res.Status != "error" || res.ErrorCode != "ERR_LAB_HARNESS_REQUIRED" {
		t.Fatalf("timeout_sec payload should be accepted and then fail on the missing harness: %+v", res)
	}
}

// TestPrivescRunTimeoutPartialOutput needs a POSIX shell to run a harness
// script; it is skipped on the Windows test runner.
func TestPrivescRunTimeoutPartialOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script harness requires a POSIX runner")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "CVE-2021-3156")
	script := "#!/bin/sh\necho before-timeout\necho still-running >&2\nsleep 30\n"
	if err := os.WriteFile(harness, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{EnablePrivescRun: true, PrivescHarnessDir: dir})
	res := a.executeTask(context.Background(), protocolTask("p0-timeout-2", "local_privesc_run", json.RawMessage(`{"cve":"CVE-2021-3156","timeout_sec":1}`)))
	if res.Status != "error" || res.ErrorCode != "ERR_TIMEOUT" {
		t.Fatalf("expected ERR_TIMEOUT, got %+v output=%s", res, res.Output)
	}
	var out struct {
		CVE             string              `json:"cve"`
		Code            string              `json:"code"`
		Output          string              `json:"output"`
		TimeoutSec      int                 `json:"timeout_sec"`
		Eligibility     *privescEligibility `json:"eligibility"`
		EligibilityNote string              `json:"eligibility_note"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("timeout result must be structured JSON: %v output=%s", err, res.Output)
	}
	if out.CVE != "CVE-2021-3156" || out.Code != "ERR_TIMEOUT" || out.TimeoutSec != 1 {
		t.Fatalf("timeout result fields wrong: %+v", out)
	}
	if !strings.Contains(out.Output, "before-timeout") {
		t.Fatalf("partial output captured before the kill must be returned: %q", out.Output)
	}
	if out.Eligibility == nil || len(out.Eligibility.Reasons) == 0 || out.EligibilityNote == "" {
		t.Fatalf("timeout result must still carry the advisory verdict: %s", res.Output)
	}
}

// TestPrivescRunEchoesTimeoutSec runs a trivial harness to completion and
// checks the new timeout_sec / elapsed_ms fields on the success result.
func TestPrivescRunEchoesTimeoutSec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script harness requires a POSIX runner")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "CVE-2024-1086")
	if err := os.WriteFile(harness, []byte("#!/bin/sh\necho lab-harness-ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{EnablePrivescRun: true, PrivescHarnessDir: dir})
	res := a.executeTask(context.Background(), protocolTask("p0-timeout-3", "local_privesc_run", json.RawMessage(`{"cve":"CVE-2024-1086","timeout_sec":30}`)))
	if res.Status != "ok" || res.ErrorCode != "" {
		t.Fatalf("expected ok, got %+v output=%s", res, res.Output)
	}
	var out struct {
		CVE        string `json:"cve"`
		ExitCode   int    `json:"exit_code"`
		TimeoutSec int    `json:"timeout_sec"`
		ElapsedMS  int64  `json:"elapsed_ms"`
		Output     string `json:"output"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("decode run output: %v output=%s", err, res.Output)
	}
	if out.CVE != "CVE-2024-1086" || out.ExitCode != 0 || out.TimeoutSec != 30 || !strings.Contains(out.Output, "lab-harness-ran") {
		t.Fatalf("run result fields wrong: %+v", out)
	}
	if out.ElapsedMS < 0 {
		t.Fatalf("elapsed_ms should be non-negative: %d", out.ElapsedMS)
	}
}
