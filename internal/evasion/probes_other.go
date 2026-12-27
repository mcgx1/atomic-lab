//go:build !windows && !linux

package evasion

func platformChecks() []Check {
	return []Check{{Category: "environment", Name: "unsupported_platform", Detected: false, Detail: "no probes for this OS"}}
}
