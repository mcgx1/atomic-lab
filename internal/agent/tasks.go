package agent

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

type privescCandidate struct {
	ID         string `json:"id"`
	CVE        string `json:"cve"`
	Name       string `json:"name"`
	Confidence string `json:"confidence"`
	Reason     string `json:"reason"`
	// Eligibility is the structured, check-only gate verdict for this
	// candidate (verdict: eligible|ineligible|unknown, plus reasons). It is
	// informational only: candidates are still generated and listed exactly
	// as before. Omitted when a candidate is built without the gate.
	Eligibility *privescEligibility `json:"eligibility,omitempty"`
}

type privescCheckResult struct {
	OS         string             `json:"os"`
	OSVersion  string             `json:"os_version,omitempty"`
	Kernel     string             `json:"kernel,omitempty"`
	Software   map[string]string  `json:"software,omitempty"`
	Candidates []privescCandidate `json:"candidates"`
	Note       string             `json:"note"`
}

var interestingPackages = map[string]bool{
	"openssh-server": true, "openssh-client": true, "sudo": true, "libc6": true, "xz-utils": true, "liblzma5": true,
}

// parseDpkgStatus reads /var/lib/dpkg/status and returns versions of a few
// security-relevant packages. Missing/unreadable files simply return nil.
func parseDpkgStatus(path string) map[string]string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	var pkg, ver string
	flush := func() {
		if pkg != "" && ver != "" && interestingPackages[pkg] {
			out[pkg] = ver
		}
		pkg, ver = "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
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
	if len(out) == 0 {
		return nil
	}
	return out
}

func stripPkgEpoch(v string) string {
	if i := strings.Index(v, ":"); i > 0 {
		allDigits := true
		for _, r := range v[:i] {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return v[i+1:]
		}
	}
	return v
}

var pkgOpenSSHRE = regexp.MustCompile(`^(\d+)\.(\d+)p(\d+)`)

func opensshPackageCandidate(v string) bool {
	m := pkgOpenSSHRE.FindStringSubmatch(stripPkgEpoch(v))
	if len(m) != 4 {
		return false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	pat, _ := strconv.Atoi(m[3])
	ver := sshPkgVersion{maj, min, pat}
	return !sshPkgLess(ver, sshPkgVersion{8, 5, 1}) && sshPkgLess(ver, sshPkgVersion{9, 8, 0})
}

type sshPkgVersion struct{ major, minor, patch int }

func sshPkgLess(a, b sshPkgVersion) bool {
	if a.major != b.major {
		return a.major < b.major
	}
	if a.minor != b.minor {
		return a.minor < b.minor
	}
	return a.patch < b.patch
}

func xzPackageCandidate(v string) bool {
	v = stripPkgEpoch(v)
	return regexp.MustCompile(`^5\.6\.(0|1)(-|$)`).MatchString(v)
}

// dirtyPipeKernelCandidate checks upstream branch fix thresholds: 5.10.102,
// 5.15.25, 5.16.11 (and 5.17+ fixed). Distro kernels often backport fixes with
// different version strings, so this remains a hint only.
func dirtyPipeKernelCandidate(major, minor, patch int) bool {
	switch {
	case major == 5 && (minor == 8 || minor == 9):
		return true
	case major == 5 && minor == 10:
		return patch < 102
	case major == 5 && minor >= 11 && minor < 15:
		return true
	case major == 5 && minor == 15:
		return patch < 25
	case major == 5 && minor == 16:
		return patch < 11
	default:
		return false
	}
}

func parseOSReleaseFile(path string) (id, version string) {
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

var kernelRE = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.(\d+))?`)

func parseKernelVersion(kernel string) (major, minor, patch int, ok bool) {
	m := kernelRE.FindStringSubmatch(strings.TrimSpace(kernel))
	if len(m) < 3 {
		return 0, 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	if len(m) >= 4 && m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	return major, minor, patch, true
}

func kernelLess(a, b, c, x, y, z int) bool {
	if a != x {
		return a < x
	}
	if b != y {
		return b < y
	}
	return c < z
}

func kernelAtLeast(a, b, c, x, y, z int) bool {
	return !kernelLess(a, b, c, x, y, z)
}

// privescCheck is read-only: it only reads os-release/kernel release files and
// returns candidate CVEs that require manual verification in a disposable lab.
// It never executes a privilege escalation payload.
func (a *Agent) privescCheck() privescCheckResult {
	osID, osVer := parseOSReleaseFile(a.cfg.OSReleasePath)
	kernel := ""
	if data, err := os.ReadFile(a.cfg.KernelReleasePath); err == nil {
		kernel = strings.TrimSpace(string(data))
	}
	if kernel == "" {
		kernel = strings.TrimSpace(a.cfg.Kernel)
	}
	res := privescCheckResult{OS: osID, OSVersion: osVer, Kernel: kernel, Candidates: []privescCandidate{}, Note: "read-only candidate list; verify package/kernel versions in a disposable lab VM before any test; per-candidate eligibility is a heuristic version-based gate (eligible|ineligible|unknown) and never proves exploitability"}
	if res.OS == "" {
		res.OS = "unknown"
	}
	if major, minor, patch, ok := parseKernelVersion(kernel); ok {
		// Dirty COW affected Linux kernels 2.6.22 through 4.8.3 (lab hint only).
		if kernelAtLeast(major, minor, patch, 2, 6, 22) && kernelLess(major, minor, patch, 4, 8, 4) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "dirtycow", CVE: "CVE-2016-5195", Name: "Dirty COW race condition", Confidence: "medium", Reason: "kernel release falls in the historical affected range"})
		}
		if kernelLess(major, minor, patch, 5, 1, 17) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "ptrace_traceme", CVE: "CVE-2019-13272", Name: "PTRACE_TRACEME local privilege escalation", Confidence: "low", Reason: "kernel release is older than 5.1.17; distro backports may differ"})
		}
		// Recent kernel LPE candidates (2022-2024). These are version-range hints;
		// distro backports/vendor kernels must be verified before testing.
		if dirtyPipeKernelCandidate(major, minor, patch) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "dirty_pipe", CVE: "CVE-2022-0847", Name: "Dirty Pipe page-cache overwrite", Confidence: "low", Reason: "upstream branch hint (5.10<102, 5.15<25, 5.16<11); distro backports may differ"})
		}
		if kernelAtLeast(major, minor, patch, 5, 0, 0) && kernelLess(major, minor, patch, 6, 9, 0) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "nf_tables_2024_1086", CVE: "CVE-2024-1086", Name: "netfilter nf_tables use-after-free/double-free", Confidence: "low", Reason: "kernel range hint only; requires unprivileged user namespaces + nf_tables and vendor patch-level verification"})
		}
		if kernelAtLeast(major, minor, patch, 5, 0, 0) && kernelLess(major, minor, patch, 6, 3, 2) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "nf_tables_2023_32233", CVE: "CVE-2023-32233", Name: "nf_tables anonymous set use-after-free", Confidence: "low", Reason: "upstream affected through 6.3.1; distro backports may differ"})
		}
		if kernelAtLeast(major, minor, patch, 5, 11, 0) && kernelLess(major, minor, patch, 6, 3, 0) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "overlayfs_2023_0386", CVE: "CVE-2023-0386", Name: "OverlayFS capability copy-up uid mapping", Confidence: "low", Reason: "OverlayFS uid-mapping flaw; verify distro kernel fix status"})
		}
		// CopyFail (CVE-2026-31431): algif_aead in-place decrypt on
		// splice-pinned pages, page-cache write. 4.17+ has algif_aead; the
		// real gate is the structured eligibility attached below (AF_ALG
		// AEAD reachable, upstream fix window, tested distro line).
		if kernelAtLeast(major, minor, patch, 4, 17, 0) && kernelLess(major, minor, patch, 7, 1, 0) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "copyfail_2026_31431", CVE: "CVE-2026-31431", Name: "CopyFail algif_aead page-cache write", Confidence: "low", Reason: "kernel 4.17+ with algif_aead present on most builds; requires AF_ALG AEAD and an unpatched vendor kernel; eligibility below is a hint only"})
		}
	}
	if osID != "" && osID != "unknown" {
		res.Candidates = append(res.Candidates,
			privescCandidate{ID: "pwnkit", CVE: "CVE-2021-4034", Name: "polkit pkexec PwnKit", Confidence: "low", Reason: "verify installed polkit package version and pkexec setuid bit manually"},
			privescCandidate{ID: "sudo_uid_neg1", CVE: "CVE-2019-14287", Name: "sudo -u#-1 uid confusion", Confidence: "low", Reason: "sudo before 1.8.28 with a sudoers rule such as ALL=(ALL, !root); verify sudo version and rules"},
			privescCandidate{ID: "sudoedit", CVE: "CVE-2021-3156", Name: "sudo Baron Samedit", Confidence: "low", Reason: "verify installed sudo package version manually"},
			privescCandidate{ID: "glibc_tunables", CVE: "CVE-2023-4911", Name: "glibc ld.so GLIBC_TUNABLES Looney Tunables", Confidence: "low", Reason: "verify installed glibc version (2.34+ affected range) and SUID binaries manually"},
			privescCandidate{ID: "sudo_chroot", CVE: "CVE-2025-32463", Name: "sudo --chroot nsswitch.conf local root", Confidence: "low", Reason: "sudo 1.9.14-1.9.17 affected; fixed in 1.9.17p1; also needs a sudoers rule that allows -R"},
			privescCandidate{ID: "sudo_host_option", CVE: "CVE-2025-32462", Name: "sudo --host option host-scoped sudoers rule", Confidence: "low", Reason: "sudo 1.8.8-1.9.17 with a host-scoped sudoers rule (host field neither ALL nor the current host); verify sudo version and rules manually"},
		)
	}
	if software := parseDpkgStatus(a.cfg.DpkgStatusPath); len(software) > 0 {
		res.Software = software
		if v := software["openssh-server"]; v != "" && opensshPackageCandidate(v) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "openssh_regresshion_pkg", CVE: "CVE-2024-6387", Name: "OpenSSH regreSSHion (package inventory candidate)", Confidence: "low", Reason: "installed openssh-server " + v + " is in upstream 8.5p1-9.7p1 range; verify distro backport level"})
		}
		if v := software["xz-utils"]; v != "" && xzPackageCandidate(v) {
			res.Candidates = append(res.Candidates, privescCandidate{ID: "xz_backdoor_pkg", CVE: "CVE-2024-3094", Name: "xz/liblzma backdoor (package inventory candidate)", Confidence: "low", Reason: "installed xz-utils " + v + " matches upstream 5.6.0/5.6.1; verify package provenance and distro advisory"})
		}
	}
	// Attach the structured eligibility verdict (eligible|ineligible|unknown +
	// reasons) to every candidate. This is pure read-only evaluation against
	// linuxvuln.Catalog() and the collected host facts; it never removes a
	// candidate and never runs anything.
	a.applyPrivescGate(&res, a.privescCurrentHost())
	return res
}
