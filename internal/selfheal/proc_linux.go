//go:build linux

package selfheal

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// setChildProcAttr puts the child in its own process group (so signals can
// reach the whole task tree) and asks the kernel to SIGTERM it if the
// guardian dies unexpectedly (SIGKILL, OOM).
func setChildProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}

func signalChildGroup(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return
	}
	if err := syscall.Kill(-pid, sig); err != nil {
		_ = syscall.Kill(pid, sig)
	}
}

func requestStop(cmd *exec.Cmd) { signalChildGroup(cmd, syscall.SIGTERM) }
func forceKill(cmd *exec.Cmd)   { signalChildGroup(cmd, syscall.SIGKILL) }

func processCmdline(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(string(data), "\x00", " ")
}

func processGone(pid int) bool {
	if pid <= 0 {
		return true
	}
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	// A zombie has an empty cmdline; it is already dead for our purposes.
	return processCmdline(pid) == ""
}

func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if processGone(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// stopProcess terminates a previously recorded guardian/agent PID. It only
// signals the process when its command line looks like our agent (binary base
// name, -watchdog, or -child) to avoid hitting an unrelated reused PID.
func stopProcess(pid int, binary string, grace time.Duration) error {
	if pid <= 0 || processGone(pid) {
		return nil
	}
	cmdline := processCmdline(pid)
	base := filepath.Base(binary)
	match := strings.Contains(cmdline, "-watchdog") || strings.Contains(cmdline, "-child")
	if !match && base != "" && base != "." && base != string(filepath.Separator) {
		match = strings.Contains(cmdline, base)
	}
	if !match {
		return fmt.Errorf("pid %d does not look like the agent (cmdline %q); refusing to signal", pid, strings.TrimSpace(cmdline))
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	if waitGone(pid, grace) {
		return nil
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	if waitGone(pid, 3*time.Second) {
		return nil
	}
	return fmt.Errorf("pid %d did not exit after SIGKILL", pid)
}

// WatchParent exits the supervised child when its guardian disappears: after
// the guardian is SIGKILLed the child is reparented, so getppid() changes.
// It blocks until the parent is lost (call it in a goroutine).
func WatchParent(parentPID int, interval time.Duration, onLost func()) {
	if parentPID <= 0 || onLost == nil {
		return
	}
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		if os.Getppid() != parentPID {
			onLost()
			return
		}
	}
}
