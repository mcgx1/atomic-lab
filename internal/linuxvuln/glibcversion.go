package linuxvuln

import (
	"regexp"
	"strings"
)

var (
	// "ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35" / "GNU C Library (Debian GLIBC 2.36-9+deb12u7) ..."
	glibcTaggedRE = regexp.MustCompile(`GLIBC ([0-9][^\s)]*)`)
	// "ldd (GNU libc) 2.38" / "stable release version 2.38."
	glibcPlainRE = regexp.MustCompile(`(?:version\s+|\)\s+)([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

// parseGLIBCVersion extracts the glibc version (including any distro revision,
// e.g. "2.35-0ubuntu3.8") from the first line of `ldd --version` or
// `libc.so.6` output. It is a pure function so it can be tested on any OS.
func parseGLIBCVersion(out string) string {
	first := out
	if i := strings.IndexByte(out, '\n'); i >= 0 {
		first = out[:i]
	}
	first = strings.TrimSpace(first)
	if m := glibcTaggedRE.FindStringSubmatch(first); len(m) == 2 {
		return strings.TrimRight(m[1], ".,;")
	}
	if m := glibcPlainRE.FindStringSubmatch(first); len(m) == 2 {
		return m[1]
	}
	return ""
}
