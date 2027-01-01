//go:build !linux

package selfheal

import (
	"errors"
	"os"
	"os/exec"
	"time"
)

// Non-Linux fallback: no process groups and no Pdeathsig. The supervisor still
// works (it kills the direct child), which keeps Windows unit tests able to
// exercise restart/backoff logic. The production agent targets Linux.
func setChildProcAttr(cmd *exec.Cmd) {}

func requestStop(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func forceKill(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// stopProcess is best-effort outside Linux: it kills the recorded PID.
func stopProcess(pid int, binary string, grace time.Duration) error {
	if pid <= 0 {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := p.Kill(); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return nil
		}
		return err
	}
	return nil
}

// WatchParent is a no-op outside Linux (no reparenting signal is observed).
func WatchParent(parentPID int, interval time.Duration, onLost func()) {}
