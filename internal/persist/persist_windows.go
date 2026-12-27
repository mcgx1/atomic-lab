//go:build windows

package persist

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

func taskName(o Options) string { return "AtomicLab-" + o.Name }

// installRunKey writes HKCU\...\Run\<name> so the agent starts at logon.
func installRunKey(o Options) (Result, error) {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return Result{Method: "runkey", Status: "error", Detail: err.Error()}, err
	}
	defer k.Close()
	if err := k.SetStringValue(o.Name, o.CommandLineWindows()); err != nil {
		return Result{Method: "runkey", Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "runkey", Path: `HKCU\` + runKeyPath + `\` + o.Name, Status: "installed", Detail: o.CommandLineWindows()}, nil
}

func uninstallRunKey(o Options) (Result, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return Result{Method: "runkey", Path: `HKCU\` + runKeyPath + `\` + o.Name, Status: "absent"}, nil
		}
		return Result{Method: "runkey", Status: "error", Detail: err.Error()}, err
	}
	defer k.Close()
	if err := k.DeleteValue(o.Name); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return Result{Method: "runkey", Path: `HKCU\` + runKeyPath + `\` + o.Name, Status: "absent"}, nil
		}
		return Result{Method: "runkey", Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "runkey", Path: `HKCU\` + runKeyPath + `\` + o.Name, Status: "removed"}, nil
}

func runKeyStatus(o Options) (Result, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return Result{Method: "runkey", Status: "absent"}, nil
		}
		return Result{Method: "runkey", Status: "error", Detail: err.Error()}, nil
	}
	defer k.Close()
	val, _, err := k.GetStringValue(o.Name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return Result{Method: "runkey", Path: `HKCU\` + runKeyPath + `\` + o.Name, Status: "absent"}, nil
		}
		return Result{Method: "runkey", Status: "error", Detail: err.Error()}, nil
	}
	return Result{Method: "runkey", Path: `HKCU\` + runKeyPath + `\` + o.Name, Status: "present", Detail: val}, nil
}

func schtaskCreateArgs(o Options) []string {
	return []string{"/Create", "/TN", taskName(o), "/SC", "ONLOGON", "/TR", o.CommandLineWindows(), "/RL", "HIGHEST", "/F"}
}

// installSchtask registers an ONLOGON scheduled task running with highest
// privileges available to the current user.
func installSchtask(o Options) (Result, error) {
	out, err := exec.Command("schtasks.exe", schtaskCreateArgs(o)...).CombinedOutput()
	detail := strings.TrimSpace(string(out))
	if err != nil {
		return Result{Method: "schtask", Status: "error", Detail: detail + ": " + err.Error()}, fmt.Errorf("schtasks create: %w: %s", err, detail)
	}
	return Result{Method: "schtask", Path: `\` + taskName(o), Status: "installed", Detail: detail}, nil
}

func uninstallSchtask(o Options) (Result, error) {
	out, err := exec.Command("schtasks.exe", "/Delete", "/TN", taskName(o), "/F").CombinedOutput()
	detail := strings.TrimSpace(string(out))
	if err != nil {
		return Result{Method: "schtask", Path: `\` + taskName(o), Status: "absent", Detail: detail}, nil
	}
	return Result{Method: "schtask", Path: `\` + taskName(o), Status: "removed", Detail: detail}, nil
}

func schtaskStatus(o Options) (Result, error) {
	out, err := exec.Command("schtasks.exe", "/Query", "/TN", taskName(o)).CombinedOutput()
	if err != nil {
		return Result{Method: "schtask", Path: `\` + taskName(o), Status: "absent"}, nil
	}
	return Result{Method: "schtask", Path: `\` + taskName(o), Status: "present", Detail: strings.TrimSpace(string(out))}, nil
}
