//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"strings"
)

// runBuiltinPrivesc dispatches built-in local privilege escalation harnesses.
// Every harness is a real exploitation attempt (no fake success): it reports
// ok only after verifying a root-owned marker or uid=0 output, and returns
// ERR_HARNESS_FAILED with captured output when the target is not vulnerable.
// All built-ins are lab-only and gated by EnablePrivescRun.
//
//	CVE-2022-0847  Dirty Pipe SUID page-cache overwrite (linux/amd64)
//	CVE-2021-4034  PwnKit pkexec GCONV_PATH (linux/amd64, linux/arm64)
//	CVE-2019-14287 sudo -u#-1 uid confusion (all Linux architectures)
func (a *Agent) runBuiltinPrivesc(ctx context.Context, cve string) (string, string, json.RawMessage, bool) {
	switch strings.ToUpper(strings.TrimSpace(cve)) {
	case "CVE-2022-0847":
		return runDirtyPipeBuiltin(ctx)
	case "CVE-2021-4034":
		status, code, out := runPwnKitHarness(ctx)
		return status, code, out, true
	case "CVE-2019-14287":
		status, code, out := runSudoUidMinusOneHarness(ctx)
		return status, code, out, true
	default:
		return "", "", nil, false
	}
}
