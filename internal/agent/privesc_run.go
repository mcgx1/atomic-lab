package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"atomic-lab/internal/linuxvuln"
)

type privescRunRequest struct {
	CVE string `json:"cve,omitempty"`
	ID  string `json:"id,omitempty"`
	// TimeoutSec optionally overrides the harness timeout for this run
	// (seconds). Zero keeps the default (60s, or the catalog entry's
	// HarnessTimeoutSec when it raises it). Values are clamped to [1, 600].
	TimeoutSec int `json:"timeout_sec,omitempty"`
}

const (
	// defaultPrivescTimeoutSec is the historical hard limit for one harness run.
	defaultPrivescTimeoutSec = 60
	// maxPrivescTimeoutSec bounds the per-request override.
	maxPrivescTimeoutSec = 600
)

// privescRunTimeout resolves the timeout for one harness run. Precedence:
// per-request timeout_sec > catalog HarnessTimeoutSec > 60s default; the
// result is clamped to [1s, 600s].
func privescRunTimeout(cve string, requestedSec int) time.Duration {
	sec := defaultPrivescTimeoutSec
	if e, ok := privescCatalogIndex()[strings.ToUpper(strings.TrimSpace(cve))]; ok && e.HarnessTimeoutSec > 0 {
		sec = e.HarnessTimeoutSec
	}
	if requestedSec > 0 {
		sec = requestedSec
	}
	if sec < 1 {
		sec = 1
	}
	if sec > maxPrivescTimeoutSec {
		sec = maxPrivescTimeoutSec
	}
	return time.Duration(sec) * time.Second
}

// privescRunMu serializes local privesc lab runs inside one Agent process.
// Builtin Dirty Pipe and external harnesses must never run concurrently.
var privescRunMu sync.Mutex

func privescHarnessError(code, msg string) (string, string, json.RawMessage) {
	out, _ := json.Marshal(map[string]any{"error": msg, "code": code})
	return "error", code, out
}

func resolvePrivescCVE(req privescRunRequest) (string, bool) {
	for _, e := range linuxvuln.Catalog() {
		if !e.LocalPrivesc {
			continue
		}
		if (req.CVE != "" && strings.EqualFold(req.CVE, e.CVE)) || (req.ID != "" && strings.EqualFold(req.ID, e.ID)) {
			return e.CVE, true
		}
	}
	return "", false
}

// privescRun executes a built-in lab harness when available (Linux amd64
// CVE-2022-0847 Dirty Pipe) or an operator-supplied lab harness named by CVE
// from Config.PrivescHarnessDir. EnablePrivescRun must be explicitly enabled
// and only CVEs from the LocalPrivesc catalog are allowed.
func (a *Agent) privescRun(ctx context.Context, raw json.RawMessage) (string, string, json.RawMessage) {
	if !a.cfg.EnablePrivescRun {
		return privescHarnessError("ERR_PRIVESC_RUN_DISABLED", "local_privesc_run is disabled by default (lab-only explicit EnablePrivescRun required)")
	}
	privescRunMu.Lock()
	defer privescRunMu.Unlock()
	var req privescRunRequest
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &req); err != nil {
			return privescHarnessError("ERR_INVALID_PAYLOAD", "invalid local_privesc_run payload (expect {\"cve\"} or {\"id\"})")
		}
	}
	cve, ok := resolvePrivescCVE(req)
	if !ok {
		return privescHarnessError("ERR_INVALID_PAYLOAD", "cve/id is missing or not in the local privesc catalog")
	}
	if status, code, out, handled := a.runBuiltinPrivesc(ctx, cve); handled {
		return status, code, out
	}
	dir := strings.TrimSpace(a.cfg.PrivescHarnessDir)
	if dir == "" {
		return privescHarnessError("ERR_LAB_HARNESS_REQUIRED", "PrivescHarnessDir is not configured; operator must supply a lab harness named <CVE>")
	}
	path := ""
	for _, name := range []string{cve, cve + ".exe"} {
		candidate := filepath.Join(dir, name)
		info, err := os.Lstat(candidate)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
			continue
		}
		path = candidate
		break
	}
	if path == "" {
		return privescHarnessError("ERR_LAB_HARNESS_REQUIRED", fmt.Sprintf("no executable lab harness for %s in %s", cve, dir))
	}
	started := time.Now()
	timeout := privescRunTimeout(cve, req.TimeoutSec)
	timeoutSec := int(timeout / time.Second)
	// Eligibility is advisory only for operator-supplied harnesses: a manually
	// supplied harness may target an environment the catalog does not model, so
	// the gate never blocks execution here. The verdict is attached to the
	// result JSON for the operator to read. It is computed before the run so a
	// timeout result can still carry it together with the partial output.
	eligibility := privescEligibilityFor(cve, a.privescCurrentHost())
	const eligibilityNote = "advisory only: operator-supplied lab harness was executed regardless of the eligibility verdict"
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path)
	// Never invoke through a shell; the harness is an operator-controlled binary.
	cmd.Dir = dir
	// Use a real *os.File (not an io.Pipe-backed buffer): if the harness forks
	// a background child that inherits stdout/stderr, Wait must still return
	// when the direct child exits. WaitDelay bounds any remaining pipe cleanup.
	tmp, err := os.CreateTemp("", "atomic-lab-harness-*.log")
	if err != nil {
		return privescHarnessError("ERR_LAB_HARNESS_REQUIRED", "cannot create harness output file: "+err.Error())
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	defer tmp.Close()
	cmd.Stdout = tmp
	cmd.Stderr = tmp
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	_, _ = tmp.Seek(0, 0)
	data, _ := io.ReadAll(io.LimitReader(tmp, 512<<10))
	output := string(data)
	if runCtx.Err() != nil {
		code := "ERR_CANCELLED"
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			code = "ERR_TIMEOUT"
		}
		// Partial output captured before the kill is still returned, together
		// with the advisory verdict and the effective timeout, so a truncated
		// kernel harness run is diagnosable instead of opaque.
		result, _ := json.Marshal(map[string]any{
			"cve": cve, "harness": filepath.Base(path), "exit_code": -1, "output": output,
			"error": runCtx.Err().Error(), "code": code, "timeout_sec": timeoutSec,
			"elapsed_ms":  time.Since(started).Milliseconds(),
			"eligibility": eligibility, "eligibility_note": eligibilityNote,
		})
		return "error", code, result
	}
	if err != nil {
		exitCode := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		}
		result, _ := json.Marshal(map[string]any{"cve": cve, "harness": filepath.Base(path), "exit_code": exitCode, "output": output, "error": err.Error(), "timeout_sec": timeoutSec, "elapsed_ms": time.Since(started).Milliseconds(), "eligibility": eligibility, "eligibility_note": eligibilityNote})
		return "error", "ERR_HARNESS_FAILED", result
	}
	result, _ := json.Marshal(map[string]any{"cve": cve, "harness": filepath.Base(path), "exit_code": 0, "output": output, "note": "operator-supplied lab harness executed", "timeout_sec": timeoutSec, "elapsed_ms": time.Since(started).Milliseconds(), "eligibility": eligibility, "eligibility_note": eligibilityNote})
	return "ok", "", result
}
