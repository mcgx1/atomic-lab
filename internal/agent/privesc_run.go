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
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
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
		return privescHarnessError(code, runCtx.Err().Error())
	}
	// Eligibility is advisory only for operator-supplied harnesses: a manually
	// supplied harness may target an environment the catalog does not model, so
	// the gate never blocks execution here. The verdict is attached to the
	// result JSON for the operator to read.
	eligibility := privescEligibilityFor(cve, a.privescCurrentHost())
	const eligibilityNote = "advisory only: operator-supplied lab harness was executed regardless of the eligibility verdict"
	if err != nil {
		exitCode := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		}
		result, _ := json.Marshal(map[string]any{"cve": cve, "harness": filepath.Base(path), "exit_code": exitCode, "output": output, "error": err.Error(), "eligibility": eligibility, "eligibility_note": eligibilityNote})
		return "error", "ERR_HARNESS_FAILED", result
	}
	result, _ := json.Marshal(map[string]any{"cve": cve, "harness": filepath.Base(path), "exit_code": 0, "output": output, "note": "operator-supplied lab harness executed", "eligibility": eligibility, "eligibility_note": eligibilityNote})
	return "ok", "", result
}
