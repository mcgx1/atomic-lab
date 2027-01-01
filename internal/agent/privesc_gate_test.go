package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"atomic-lab/internal/linuxvuln"
)

func TestPrivescEligibilityForUsesCatalog(t *testing.T) {
	host := linuxvuln.HostInfo{
		GOOS: "linux", GOARCH: "amd64",
		KernelRelease: "5.13.0-34-generic",
		DistroID:      "ubuntu", DistroVersion: "21.10",
	}
	// CVE lookup is case-insensitive and evaluates against the pure gate.
	got := privescEligibilityFor("cve-2022-0847", host)
	if got.Verdict != "eligible" {
		t.Fatalf("CVE-2022-0847 on ubuntu 21.10 5.13.0-34-generic: verdict %q, want eligible; reasons=%v", got.Verdict, got.Reasons)
	}
	if len(got.Reasons) == 0 {
		t.Fatal("eligible verdict should still carry evidence/notes")
	}

	// Kernel below the 1086 window -> ineligible with an explanatory reason.
	got = privescEligibilityFor("CVE-2024-1086", host)
	if got.Verdict != "ineligible" {
		t.Fatalf("CVE-2024-1086 on kernel 5.13.0-34-generic: verdict %q, want ineligible; reasons=%v", got.Verdict, got.Reasons)
	}
	if !strings.Contains(strings.Join(got.Reasons, " | "), "5.13.0-34-generic") {
		t.Fatalf("ineligible reasons should mention the host kernel: %v", got.Reasons)
	}

	// Remote-service catalog entries carry no structured local gate.
	got = privescEligibilityFor("CVE-2024-6387", host)
	if got.Verdict != "unknown" || !strings.Contains(strings.Join(got.Reasons, " "), "no structured eligibility metadata") {
		t.Fatalf("CVE-2024-6387 should stay ungated/unknown: %+v", got)
	}

	// CVEs outside the catalog are unknown (no gate) rather than silently eligible.
	got = privescEligibilityFor("CVE-2016-5195", host)
	if got.Verdict != "unknown" || !strings.Contains(strings.Join(got.Reasons, " "), "no structured catalog entry") {
		t.Fatalf("uncatalogued CVE should be unknown: %+v", got)
	}
}

func TestPrivescCandidateEligibilityJSONShape(t *testing.T) {
	withGate := privescCandidate{ID: "dirty_pipe", CVE: "CVE-2022-0847", Name: "n", Confidence: "low", Reason: "r",
		Eligibility: &privescEligibility{Verdict: "unknown", Reasons: []string{"missing distro"}}}
	raw, err := json.Marshal(withGate)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	el, ok := decoded["eligibility"].(map[string]any)
	if !ok || el["verdict"] != "unknown" {
		t.Fatalf("eligibility JSON shape wrong: %s", raw)
	}
	if reasons, ok := el["reasons"].([]any); !ok || len(reasons) != 1 {
		t.Fatalf("eligibility reasons missing: %s", raw)
	}
	for _, key := range []string{"id", "cve", "name", "confidence", "reason"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("original candidate field %q missing from JSON: %s", key, raw)
		}
	}

	// Candidates built without the gate keep the old JSON shape (omitempty).
	withoutGate := privescCandidate{ID: "x", CVE: "CVE-X", Name: "n", Confidence: "low", Reason: "r"}
	raw, _ = json.Marshal(withoutGate)
	if strings.Contains(string(raw), "eligibility") {
		t.Fatalf("nil eligibility must be omitted from JSON: %s", raw)
	}
}

func TestPrivescCheckAttachesEligibilityToEveryCandidate(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	kernelFile := filepath.Join(dir, "kernel")
	dpkg := filepath.Join(dir, "status")
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("5.15.0-100-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := "Package: openssh-server\nVersion: 1:8.9p1-3ubuntu0.10\n\nPackage: xz-utils\nVersion: 5.6.0-1\n\nPackage: sudo\nVersion: 1.9.15p5-3ubuntu5\n\nPackage: policykit-1\nVersion: 0.105-26ubuntu1.1\n\n"
	if err := os.WriteFile(dpkg, []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile, DpkgStatusPath: dpkg})
	res := a.executeTask(context.Background(), protocolTask("gate-1", "local_privesc_check", nil))
	if res.Status != "ok" {
		t.Fatalf("privesc check failed: %+v", res)
	}
	if !strings.Contains(string(res.Output), `"eligibility":{`) {
		t.Fatalf("check output has no eligibility objects: %s", res.Output)
	}
	var check privescCheckResult
	if err := json.Unmarshal(res.Output, &check); err != nil {
		t.Fatal(err)
	}
	if len(check.Candidates) == 0 {
		t.Fatal("expected candidates")
	}
	byID := map[string]privescCandidate{}
	for _, c := range check.Candidates {
		byID[c.ID] = c
		if c.Eligibility == nil {
			t.Fatalf("candidate %q has no eligibility: %+v", c.ID, c)
		}
		if !isKnownEligibilityVerdict(c.Eligibility.Verdict) {
			t.Fatalf("candidate %q has invalid verdict %q", c.ID, c.Eligibility.Verdict)
		}
		if c.Eligibility.Verdict != "eligible" && len(c.Eligibility.Reasons) == 0 {
			t.Fatalf("candidate %q verdict %q without reasons", c.ID, c.Eligibility.Verdict)
		}
	}
	// sudoedit (CVE-2021-3156) now carries a structured catalog entry. With
	// this fixture's sudo 1.9.15p5-3ubuntu5 it is at/above the 1.9.5p2 series
	// fix, so the verdict is ineligible; on a non-Linux runner the GOOS gate
	// alone is decisive. It must never remain the old "no entry" unknown.
	sudoedit, ok := byID["sudoedit"]
	if !ok {
		t.Fatal("legacy candidate \"sudoedit\" disappeared")
	}
	if sudoedit.Eligibility == nil || sudoedit.Eligibility.Verdict != "ineligible" {
		t.Fatalf("sudoedit should be ineligible via the 1.9.5p2 series fix, got %+v", sudoedit.Eligibility)
	}
	if len(sudoedit.Eligibility.Reasons) == 0 {
		t.Fatalf("sudoedit ineligible verdict needs reasons")
	}
	// Remote/inventory catalog candidates are not part of the local gate.
	for _, id := range []string{"openssh_regresshion_pkg", "xz_backdoor_pkg"} {
		c, ok := byID[id]
		if !ok {
			t.Fatalf("inventory candidate %q disappeared", id)
		}
		if c.Eligibility.Verdict != "unknown" {
			t.Fatalf("inventory candidate %q should be unknown, got %+v", id, c.Eligibility)
		}
	}
	// The host-dependent verdicts must agree with the pure gate for this snapshot.
	host := a.privescCurrentHost()
	if host.DistroID != "ubuntu" || host.DistroVersion != "22.04" || host.KernelRelease != "5.15.0-100-generic" {
		t.Fatalf("fixture host facts were not applied: %+v", host)
	}
	for _, c := range check.Candidates {
		want := privescEligibilityFor(c.CVE, host)
		if c.Eligibility.Verdict != want.Verdict {
			t.Fatalf("candidate %q verdict %q disagrees with Evaluate %q", c.ID, c.Eligibility.Verdict, want.Verdict)
		}
	}
	// On a non-Linux test runner the GOOS gate alone already makes every gated
	// candidate ineligible.
	if runtime.GOOS != "linux" {
		if k := byID["dirty_pipe"]; k.Eligibility.Verdict != "ineligible" {
			t.Fatalf("dirty_pipe on %s should be ineligible via the GOOS gate: %+v", runtime.GOOS, k.Eligibility)
		}
	}
}

func TestPrivescRunEligibilityIsAdvisoryOnly(t *testing.T) {
	dir := t.TempDir()
	// CVE-2024-1086 has no built-in harness. The fixture kernel is far below
	// the 5.14 lower bound, so the gate verdict is deterministically
	// "ineligible" on every platform; the operator-supplied harness must still
	// be attempted and the result must carry the advisory verdict.
	harness := filepath.Join(dir, "CVE-2024-1086")
	if err := os.WriteFile(harness, []byte("#!/bin/sh\necho lab-harness-ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	osRelease := filepath.Join(dir, "os-release")
	kernelFile := filepath.Join(dir, "kernel")
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("4.4.0-1-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{
		OSReleasePath: osRelease, KernelReleasePath: kernelFile,
		EnablePrivescRun: true, PrivescHarnessDir: dir,
	})
	res := a.executeTask(context.Background(), protocolTask("gate-run-1", "local_privesc_run", json.RawMessage(`{"cve":"CVE-2024-1086"}`)))
	var out struct {
		CVE             string              `json:"cve"`
		Output          string              `json:"output"`
		Eligibility     *privescEligibility `json:"eligibility"`
		EligibilityNote string              `json:"eligibility_note"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("decode run output: %v output=%s", err, res.Output)
	}
	if out.CVE != "CVE-2024-1086" || out.Eligibility == nil {
		t.Fatalf("run result missing eligibility: %s", res.Output)
	}
	if out.Eligibility.Verdict != "ineligible" {
		t.Fatalf("expected ineligible verdict for a 4.4 kernel, got %+v", out.Eligibility)
	}
	if len(out.Eligibility.Reasons) == 0 || out.EligibilityNote == "" {
		t.Fatalf("eligibility reasons/note missing: %s", res.Output)
	}
	if runtime.GOOS == "linux" {
		if res.Status != "ok" || !strings.Contains(out.Output, "lab-harness-ran") {
			t.Fatalf("operator-supplied harness must run even when the gate says ineligible: %+v output=%s", res, out.Output)
		}
	} else {
		// Non-Linux cannot execute the script; the attempt still reached the
		// harness and the failure result still carries the advisory verdict.
		if res.Status != "error" || res.ErrorCode != "ERR_HARNESS_FAILED" {
			t.Fatalf("expected an execution failure on %s, got %+v output=%s", runtime.GOOS, res, res.Output)
		}
	}
}

func TestPrivescCurrentHostPrefersConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	kernelFile := filepath.Join(dir, "kernel")
	if err := os.WriteFile(osRelease, []byte("ID=Ubuntu\nVERSION_ID=\"20.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelFile, []byte("5.13.0-34-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, Config{OSReleasePath: osRelease, KernelReleasePath: kernelFile})
	host := a.privescCurrentHost()
	if host.GOOS != runtime.GOOS || host.GOARCH != runtime.GOARCH {
		t.Fatalf("runtime platform not reported: %+v", host)
	}
	if host.DistroID != "ubuntu" || host.DistroVersion != "20.04" || host.KernelRelease != "5.13.0-34-generic" {
		t.Fatalf("configured fixture paths were not preferred: %+v", host)
	}
}

func TestIsKnownEligibilityVerdict(t *testing.T) {
	for _, v := range []string{"eligible", "ineligible", "unknown"} {
		if !isKnownEligibilityVerdict(v) {
			t.Fatalf("%q should be a known verdict", v)
		}
	}
	for _, v := range []string{"", "ELIGIBLE", "maybe", "error"} {
		if isKnownEligibilityVerdict(v) {
			t.Fatalf("%q should not be a known verdict", v)
		}
	}
}
