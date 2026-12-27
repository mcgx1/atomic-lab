//go:build windows

package persist

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// startupDir resolves the per-user Startup folder. Tests override the user
// profile via Options.HomeDir (treated as the profile root); the real host
// uses %APPDATA%.
func startupDir(o Options) string {
	if o.HomeDir != "" {
		return filepath.Join(o.HomeDir, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		return filepath.Join(base, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	}
	return ""
}

func startupPath(o Options) string {
	dir := startupDir(o)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, o.Name+".cmd")
}

func startupContent(o Options) string {
	var b strings.Builder
	b.WriteString("@echo off\r\n")
	fmt.Fprintf(&b, "start \"\" %s\r\n", o.CommandLineWindows())
	return b.String()
}

// installStartup drops <name>.cmd into the per-user Startup folder so the
// agent launches at interactive logon without touching the registry or
// schtasks (both are visible in autoruns; a Startup .cmd blends in).
func installStartup(o Options) (Result, error) {
	path := startupPath(o)
	if path == "" {
		return Result{Method: "startup", Status: "error", Detail: "cannot resolve Startup folder"}, fmt.Errorf("persist: Startup folder unknown")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(path, []byte(startupContent(o)), 0o644); err != nil {
		return Result{Method: "startup", Path: path, Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "startup", Path: path, Status: "installed", Detail: "Startup folder .cmd launcher"}, nil
}

func uninstallStartup(o Options) (Result, error) {
	path := startupPath(o)
	if path == "" {
		return Result{Method: "startup", Status: "error", Detail: "cannot resolve Startup folder"}, fmt.Errorf("persist: Startup folder unknown")
	}
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return Result{Method: "startup", Path: path, Status: "absent", Detail: "nothing to remove"}, nil
		}
		return Result{Method: "startup", Path: path, Status: "error", Detail: err.Error()}, err
	}
	return Result{Method: "startup", Path: path, Status: "removed"}, nil
}

func startupStatus(o Options) (Result, error) {
	path := startupPath(o)
	if path == "" {
		return Result{Method: "startup", Status: "error", Detail: "cannot resolve Startup folder"}, nil
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		data, _ := os.ReadFile(path)
		return Result{Method: "startup", Path: path, Status: "present", Detail: strings.TrimSpace(string(data))}, nil
	} else if err == nil {
		return Result{Method: "startup", Path: path, Status: "error", Detail: "not a regular file"}, nil
	}
	return Result{Method: "startup", Path: path, Status: "absent"}, nil
}
