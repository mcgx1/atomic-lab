//go:build linux

package linuxvuln

import (
	"bufio"
	"compress/gzip"
	"context"
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// probedConfigs is the finite CONFIG_* subset collected by CurrentHost from
// /proc/config.gz or /boot/config-<release>. Any other CONFIG_* key is ignored;
// options that cannot be read stay absent (Evaluate answers unknown).
var probedConfigs = []string{
	"CONFIG_USER_NS",
	"CONFIG_NF_TABLES",
	"CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
	"CONFIG_OVERLAY_FS",
	"CONFIG_FUSE_FS",
	"CONFIG_IO_URING",
	"CONFIG_IKCONFIG",
	"CONFIG_IKCONFIG_PROC",
	"CONFIG_STATIC_USERMODEHELPER",
	"CONFIG_CRYPTO_USER_API_AEAD", // CopyFail CVE-2026-31431 reachability (algif_aead)
}

// watchedDpkgPackages maps dpkg package names to canonical HostInfo.Packages
// keys. The first installed package of a canonical key wins.
var watchedDpkgPackages = map[string]string{
	"sudo":        "sudo",
	"policykit-1": "polkit",
	"pkexec":      "polkit",
	"polkitd":     "polkit",
}

var watchedRPMPackages = map[string]string{
	"sudo":   "sudo",
	"polkit": "polkit",
}

// CurrentHost collects read-only host facts on Linux: kernel release,
// os-release identification, glibc version (ldd --version or libc.so.6 output),
// a finite subset of kernel CONFIG_* options, probed capability features and
// the versions of the few packages used by the eligibility gate.
//
// Nothing is modified; the only external commands executed are read-only
// version queries (ldd --version, libc.so.6, rpm -q) with a 2s timeout each.
// Unavailable facts are left zero/absent so Evaluate returns unknown.
func CurrentHost() HostInfo {
	host := HostInfo{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		host.KernelRelease = strings.TrimSpace(string(data))
	}
	host.DistroID, host.DistroVersion = readOSReleaseFile("/etc/os-release")
	host.GLIBCVersion = detectGLIBCVersion()
	host.Configs = readKernelConfigs(host.KernelRelease)
	host.Features = probeFeatures(host.KernelRelease, host.Configs)
	host.Packages = readPackageVersions()
	return host
}

// readOSReleaseFile parses ID and VERSION_ID from an os-release style file.
func readOSReleaseFile(path string) (id, version string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
		switch key {
		case "ID":
			id = strings.ToLower(val)
		case "VERSION_ID":
			version = val
		}
	}
	return id, version
}

// libcCandidatePaths are the usual dynamic loader/libc locations tried when
// `ldd --version` does not yield a version.
var libcCandidatePaths = []string{
	"/lib/x86_64-linux-gnu/libc.so.6",
	"/lib/aarch64-linux-gnu/libc.so.6",
	"/lib64/libc.so.6",
	"/lib/libc.so.6",
	"/usr/lib/x86_64-linux-gnu/libc.so.6",
	"/usr/lib/aarch64-linux-gnu/libc.so.6",
	"/usr/lib64/libc.so.6",
	"/usr/lib/libc.so.6",
}

// detectGLIBCVersion runs `ldd --version` (read-only) and falls back to
// executing libc.so.6, which prints its version banner. Empty when unknown.
func detectGLIBCVersion() string {
	if out, ok := runReadOnly(2000*time.Millisecond, "ldd", "--version"); ok {
		if v := parseGLIBCVersion(out); v != "" {
			return v
		}
	}
	for _, p := range libcCandidatePaths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		if out, ok := runReadOnly(2000*time.Millisecond, p); ok {
			if v := parseGLIBCVersion(out); v != "" {
				return v
			}
		}
	}
	return ""
}

// runReadOnly executes a read-only version query with a hard timeout. It never
// invokes a shell.
func runReadOnly(timeout time.Duration, name string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

type readCloser struct {
	io.Reader
	io.Closer
}

// readKernelConfigs reads the finite probedConfigs subset from /proc/config.gz
// or /boot/config-<release> (then /lib/modules/<release>/build/.config).
// Returns nil when no source could be read; options not present in a readable
// file stay absent.
func readKernelConfigs(release string) map[string]bool {
	var rc io.ReadCloser
	if f, err := os.Open("/proc/config.gz"); err == nil {
		if gz, gerr := gzip.NewReader(f); gerr == nil {
			rc = readCloser{gz, f}
		} else {
			_ = f.Close()
		}
	}
	if rc == nil && release != "" {
		for _, p := range []string{"/boot/config-" + release, filepath.Join("/lib/modules", release, "build", ".config")} {
			if f, err := os.Open(p); err == nil {
				rc = f
				break
			}
		}
	}
	if rc == nil {
		return nil
	}
	defer rc.Close()

	want := make(map[string]bool, len(probedConfigs))
	for _, c := range probedConfigs {
		want[c] = true
	}
	out := map[string]bool{}
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "# ") && strings.HasSuffix(line, " is not set") {
			name := strings.TrimSuffix(strings.TrimPrefix(line, "# "), " is not set")
			if want[name] {
				out[name] = false
			}
			continue
		}
		if i := strings.IndexByte(line, '='); i > 0 {
			name, val := line[:i], strings.TrimSpace(line[i+1:])
			if !want[name] {
				continue
			}
			out[name] = val == "y" || val == "m"
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// probeFeatures populates the HostInfo.Features map. Booleans are always
// written when the probe could run; facts that need root (sudoers rules) are
// only asserted when positively observed, leaving them absent (= unknown).
// algif_aead_available is tri-state: it is written only when the probe can
// decide, otherwise it stays absent so the gate answers unknown.
func probeFeatures(release string, configs map[string]bool) map[string]bool {
	f := map[string]bool{}
	f["pkexec_setuid"] = isSetuidRegular("/usr/bin/pkexec")
	f["suid_glibc_binary"] = hasDynamicSetuidBinary()
	f["unprivileged_userns"] = unprivilegedUsernsAllowed()
	if restricted, known := apparmorRestrictsUserns(); known {
		f["apparmor_restrict_userns"] = restricted
	}
	f["fuse"] = pathExists("/dev/fuse")
	f["io_uring_enabled"] = ioUringEnabled()
	// sudo userland facts (CVE-2021-3156 / CVE-2025-32463 / CVE-2025-32462).
	// sudo_setuid is always reported once the probe ran: false means both
	// well-known sudo paths were observed without the setuid bit, which makes
	// the sudo LPE entries ineligible rather than unknown.
	f["sudo_setuid"] = isSetuidRegular("/usr/bin/sudo") || isSetuidRegular("/bin/sudo")
	if hasSudoersNegatedRootRule() {
		f["sudoers_allow_all_except_root"] = true
	}
	// Best-effort sudoers probes: only a positive read asserts true. An
	// unreadable sudoers file (the normal case for a non-root agent) leaves
	// the key absent, so the gate answers unknown instead of guessing.
	if hasSudoersChrootRule() {
		f["sudoers_allows_chroot"] = true
	}
	if hasSudoersHostScopedRule() {
		f["sudoers_host_scoped_rule"] = true
	}
	// AF_ALG AEAD availability: true/false only when the facts decide.
	if available, known := algifAeadAvailable(release, configs); known {
		f["algif_aead_available"] = available
	}
	return f
}

func isSetuidRegular(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return info.Mode()&os.ModeSetuid != 0
}

// suidCandidates are common dynamically linked setuid-root binaries (the
// Looney Tunables target set).
var suidCandidates = []string{
	"/usr/bin/su", "/usr/bin/passwd", "/usr/bin/sudo", "/usr/bin/mount",
	"/usr/bin/umount", "/usr/bin/chsh", "/usr/bin/newgrp", "/usr/bin/gpasswd",
	"/bin/su", "/bin/mount", "/bin/umount", "/usr/bin/pkexec",
}

// hasDynamicSetuidBinary reports whether any well-known SUID binary exists,
// is a regular setuid file and requests a dynamic loader (PT_INTERP).
func hasDynamicSetuidBinary() bool {
	for _, p := range suidCandidates {
		if !isSetuidRegular(p) {
			continue
		}
		f, err := elf.Open(p)
		if err != nil {
			continue
		}
		dynamic := false
		for _, prog := range f.Progs {
			if prog.Type == elf.PT_INTERP {
				dynamic = true
				break
			}
		}
		_ = f.Close()
		if dynamic {
			return true
		}
	}
	return false
}

// unprivilegedUsernsAllowed checks the two knobs distros use to restrict
// unprivileged user namespaces: kernel.unprivileged_userns_clone and
// user.max_user_namespaces. Missing files mean "not restricted".
func unprivilegedUsernsAllowed() bool {
	// Ubuntu 24.04+ restricts unprivileged user namespace creation through
	// AppArmor unless the calling process is confined by a profile that
	// allows it. For the agent's own (unconfined) context this behaves as
	// "not allowed", so report the feature as absent rather than eligible.
	if restricted, known := apparmorRestrictsUserns(); known && restricted {
		return false
	}
	if data, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if strings.TrimSpace(string(data)) == "0" {
			return false
		}
	}
	if data, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && n <= 0 {
			return false
		}
	}
	return true
}

// ioUringEnabled checks kernel.io_uring_disabled (0 or absent means enabled).
func ioUringEnabled() bool {
	data, err := os.ReadFile("/proc/sys/kernel/io_uring_disabled")
	if err != nil {
		return true
	}
	return strings.TrimSpace(string(data)) == "0"
}

// readPackageVersions returns canonical package versions from dpkg status, or
// falls back to `rpm -q` on non-dpkg systems. nil means "inventory unavailable".
func readPackageVersions() map[string]string {
	if out := readDpkgVersions("/var/lib/dpkg/status"); out != nil {
		return out
	}
	return readRPMVersions()
}

// readDpkgVersions parses /var/lib/dpkg/status for the watched packages. It
// returns nil when the file cannot be read.
func readDpkgVersions(path string) map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]string{}
	var pkg, ver string
	flush := func() {
		if pkg != "" && ver != "" {
			if canonical, ok := watchedDpkgPackages[pkg]; ok {
				if _, exists := out[canonical]; !exists {
					out[canonical] = ver
				}
			}
		}
		pkg, ver = "", ""
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "Package:") {
			pkg = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		} else if strings.HasPrefix(line, "Version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	flush()
	return out
}

// readRPMVersions queries the installed versions of the watched packages via
// `rpm -q` (read-only). Missing rpm or unreadable output yields nil.
func readRPMVersions() map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
	defer cancel()
	// rpm exits non-zero when any queried package is absent; stdout still
	// lists the installed ones, so the exit status is intentionally ignored.
	out, _ := exec.CommandContext(ctx, "rpm", "-q", "--qf", "%{NAME} %{EVR}\n", "sudo", "polkit", "polkitd").Output()
	if len(out) == 0 {
		return nil
	}
	versions := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if canonical, ok := watchedRPMPackages[fields[0]]; ok {
			if _, exists := versions[canonical]; !exists {
				versions[canonical] = fields[1]
			}
		}
	}
	if len(versions) == 0 {
		return nil
	}
	return versions
}
