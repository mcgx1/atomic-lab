//go:build !linux

package agent

import (
	"context"
	"encoding/json"
)

// runBuiltinPrivesc has no non-Linux implementations; operator-supplied
// harnesses in PrivescHarnessDir are still supported by privescRun.
func (a *Agent) runBuiltinPrivesc(ctx context.Context, cve string) (string, string, json.RawMessage, bool) {
	return "", "", nil, false
}
