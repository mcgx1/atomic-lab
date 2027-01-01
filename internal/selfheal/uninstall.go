package selfheal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// LocalOptions configures UninstallLocal. It is only reachable from the local
// CLI (-uninstall), never from a C2 task.
type LocalOptions struct {
	Name     string
	Root     string
	StateDir string
	Binary   string
	// Grace is how long to wait for the guardian to stop its child before it
	// is SIGKILLed. Default 12s.
	Grace time.Duration
}

// LocalReport is the outcome of UninstallLocal.
type LocalReport struct {
	StoppedPID      int      `json:"stopped_pid,omitempty"`
	RegistryRemoved bool     `json:"registry_removed"`
	Changes         []Change `json:"changes"`
}

// UninstallLocal stops the recorded guardian/agent process (if any), then
// removes the guard script, local.d hook, managed crontab block, log and
// registry. It is the only disable/uninstall path for self-heal.
func UninstallLocal(ctx context.Context, opt LocalOptions) (LocalReport, error) {
	var rep LocalReport
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	name := SanitizeName(opt.Name)
	if opt.Grace <= 0 {
		opt.Grace = 12 * time.Second
	}
	reg, regErr := ReadRegistry(opt.StateDir, name)
	switch {
	case regErr == nil && reg.PID > 0:
		if err := stopProcess(reg.PID, opt.Binary, opt.Grace); err != nil {
			return rep, fmt.Errorf("selfheal: stop pid %d: %w", reg.PID, err)
		}
		rep.StoppedPID = reg.PID
		RemoveRegistry(opt.StateDir, name, 0)
		rep.RegistryRemoved = true
		if reg.LockPath != "" {
			_ = os.Remove(reg.LockPath)
		}
	default:
		if _, statErr := os.Stat(RegistryPath(opt.StateDir, name)); statErr == nil {
			// Stale or unreadable registry: the process is gone, drop the file.
			if rmErr := os.Remove(RegistryPath(opt.StateDir, name)); rmErr == nil {
				rep.RegistryRemoved = true
			}
		}
		if regErr != nil && !errors.Is(regErr, os.ErrNotExist) {
			// Corrupt registry is removed above; not fatal for artifact cleanup.
			rep.RegistryRemoved = true
		}
	}
	o := Options{Name: name, Root: opt.Root}
	changes, err := o.RemoveArtifacts()
	rep.Changes = changes
	return rep, err
}
