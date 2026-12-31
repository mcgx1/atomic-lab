package persist

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ---- systemd --user persistence (no root required on Linux) ----

func userUnitPath(o Options) string {
	return filepath.Join(o.homeDir(), ".config", "systemd", "user", o.Name+".service")
}

func userUnitWantPath(o Options) string {
	return filepath.Join(o.homeDir(), ".config", "systemd", "user", "default.target.wants", o.Name+".service")
}

func userUnitContent(o Options) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n\n", o.Name)
	b.WriteString("[Service]\nType=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", o.CommandLine())
	b.WriteString("Restart=always\nRestartSec=10\n")
	b.WriteString(envLines(o.Env))
	b.WriteString("\n[Install]\nWantedBy=default.target\n")
	return b.String()
}

func installUserUnit(o Options) (Result, error) {
	home := o.homeDir()
	if home == "" {
		return Result{Method: "userunit", Status: "error", Detail: "home directory unknown"}, errors.New("persist: home directory unknown")
	}
	unit, want := userUnitPath(o), userUnitWantPath(o)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.MkdirAll(filepath.Dir(want), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(unit, []byte(userUnitContent(o)), 0o644); err != nil {
		return Result{Method: "userunit", Path: unit, Status: "error", Detail: err.Error()}, err
	}
	_ = os.Remove(want)
	detail := "user unit written and enabled via default.target.wants"
	if err := os.Symlink("../"+o.Name+".service", want); err != nil {
		_ = os.WriteFile(want, []byte("../"+o.Name+".service\n"), 0o644)
		detail = "user unit written; wants link fallback: " + err.Error()
	}
	if systemdShouldCall(o) {
		var rep systemctlReport
		rep.run(true, "daemon-reload")
		rep.run(true, "enable", o.Name+".service")
		if d := rep.detail(); d != "" {
			detail += "; " + d
		}
		if err := rep.err(); err != nil {
			detail += "; user unit written but activation failed: " + err.Error()
			return Result{Method: "userunit", Path: unit, Status: "error", Detail: detail}, err
		}
	}
	return Result{Method: "userunit", Path: unit, Status: "installed", Detail: detail}, nil
}

func uninstallUserUnit(o Options) (Result, error) {
	unit, want := userUnitPath(o), userUnitWantPath(o)
	existed := pathExists(unit) || pathExists(want)
	var rep systemctlReport
	if existed && systemdShouldCall(o) {
		rep.run(true, "disable", o.Name+".service")
	}
	var errs []error
	removed := false
	for _, p := range []string{want, unit} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		} else if err == nil {
			removed = true
		}
	}
	if len(errs) > 0 {
		return Result{Method: "userunit", Path: unit, Status: "error", Detail: errors.Join(errs...).Error()}, errors.Join(errs...)
	}
	if removed && systemdShouldCall(o) {
		rep.run(true, "daemon-reload")
		rep.run(true, "reset-failed", o.Name+".service")
	}
	if sysErr := rep.err(); sysErr != nil {
		base := "removed"
		if !removed {
			base = "absent"
		}
		return Result{Method: "userunit", Path: unit, Status: "error", Detail: base + "; " + rep.detail() + "; " + sysErr.Error()}, sysErr
	}
	if !removed {
		return Result{Method: "userunit", Path: unit, Status: "absent", Detail: joinedDetail("nothing to remove", rep.detail())}, nil
	}
	return Result{Method: "userunit", Path: unit, Status: "removed", Detail: rep.detail()}, nil
}

func userUnitStatus(o Options) (Result, error) {
	unit := userUnitPath(o)
	res, err := fileStatus("userunit", unit)
	if err != nil || res.Status != "present" {
		return res, err
	}
	if _, err := os.Lstat(userUnitWantPath(o)); err == nil {
		res.Detail = "enabled in default.target.wants"
	} else {
		res.Detail = "user unit present but not enabled"
	}
	return res, nil
}
