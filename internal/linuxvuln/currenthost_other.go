//go:build !linux

package linuxvuln

import "runtime"

// CurrentHost returns only the runtime platform on non-Linux systems. Kernel
// release, os-release, glibc, kernel config, feature and package probes are
// Linux-specific reads; leaving them empty makes Evaluate answer "ineligible"
// when the GOOS itself is decisive and "unknown" for every Linux-only fact.
func CurrentHost() HostInfo {
	return HostInfo{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
}
