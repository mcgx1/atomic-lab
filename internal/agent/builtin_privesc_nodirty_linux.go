//go:build linux && !amd64

package agent

import (
	"context"
	"encoding/json"
)

// runDirtyPipeBuiltin is unavailable on non-amd64 Linux: the Dirty Pipe SUID
// payload builder emits x86_64 machine code only. Returning handled=false lets
// privescRun fall back to an operator-supplied PrivescHarnessDir/<CVE> harness.
func runDirtyPipeBuiltin(ctx context.Context) (string, string, json.RawMessage, bool) {
	return "", "", nil, false
}
