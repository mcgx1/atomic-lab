package linuxvuln

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// This file holds the read-only host probes that are shared by the Linux
// collector and by unit tests on any OS. None of them executes a command or
// loads a kernel module; they only stat paths and read files that the
// unprivileged agent can already read. When a fact cannot be read the probe
// reports "unknown" by leaving the corresponding HostInfo feature absent.

// pathExists reports whether a path can be stat'ed. It is used by the AF_ALG
// probe (/sys/module/algif_aead) and by the Linux-only io_uring / fuse probes.
func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// apparmorRestrictsUserns reads Ubuntu's AppArmor knob for unprivileged user
// namespaces. known is false when the file does not exist (older kernels and
// non-Ubuntu distributions), which means "no restriction from this knob".
func apparmorRestrictsUserns() (restricted, known bool) {
	data, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(string(data)) == "1", true
}

// The two variables below are the only kernel-state paths the AF_ALG probe
// reads; they are variables so unit tests can point them at fixtures.
// /proc/crypto is deliberately not used: it lists registered crypto
// algorithms/templates, not AF_ALG sockets, so it cannot prove algif_aead is
// reachable.
var (
	algifAeadSysfsPath = "/sys/module/algif_aead"
	moduleIndexRoots   = []string{"/lib/modules", "/usr/lib/modules"}
)

// algifAeadAvailable reports whether the AF_ALG AEAD interface (algif_aead,
// the CVE-2026-31431 CopyFail surface) is reachable. known is false when the
// available read-only facts cannot decide; callers then leave the feature
// unreported so the gate answers unknown rather than ineligible.
//
// Facts, in order: a loaded module (or built-in module with parameters) shows
// up as /sys/module/algif_aead; the kernel config (CONFIG_CRYPTO_USER_API_AEAD,
// =y or =m) decides both ways; finally the modules index files cover built-in
// and autoloadable modules when no config is readable.
func algifAeadAvailable(release string, configs map[string]bool) (available, known bool) {
	if pathExists(algifAeadSysfsPath) {
		return true, true
	}
	if configs != nil {
		if v, reported := configs["CONFIG_CRYPTO_USER_API_AEAD"]; reported {
			return v, true
		}
	}
	if release != "" && modulesMetadataMentions(release, "algif_aead") {
		return true, true
	}
	return false, false
}

// modulesMetadataMentions scans the read-only module index files of the
// running kernel for a module name. It never modprobes anything.
func modulesMetadataMentions(release, token string) bool {
	for _, root := range moduleIndexRoots {
		dir := filepath.Join(root, release)
		for _, name := range []string{"modules.builtin", "modules.dep", "modules.alias"} {
			if fileContainsToken(filepath.Join(dir, name), token) {
				return true
			}
		}
	}
	return false
}

func fileContainsToken(path, token string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if strings.Contains(sc.Text(), token) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// sudoers best-effort probes (CVE-2019-14287 / CVE-2025-32463 / CVE-2025-32462)
// ---------------------------------------------------------------------------

var sudoersNegatedRootRE = regexp.MustCompile(`(?i)\(\s*ALL\s*,\s*!\s*root\s*\)`)

// sudoersPaths lists /etc/sudoers plus up to 64 non-hidden files from
// /etc/sudoers.d. Only files the current user can read are actually opened by
// scanSudoers; sudoers is normally 0440 root:root, so a non-root agent sees
// none of them and every sudoers feature stays unreported (unknown).
func sudoersPaths() []string {
	paths := []string{"/etc/sudoers"}
	if entries, err := os.ReadDir("/etc/sudoers.d"); err == nil {
		for i, e := range entries {
			if i >= 64 || e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), "~") {
				continue
			}
			paths = append(paths, filepath.Join("/etc/sudoers.d", e.Name()))
		}
	}
	return paths
}

// scanSudoers calls fn for every non-comment line it can read and stops at
// the first line for which fn returns true. It returns true only on a
// positive match.
func scanSudoers(fn func(line string) bool) bool {
	for _, p := range sudoersPaths() {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		found := false
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if fn(line) {
				found = true
				break
			}
		}
		_ = f.Close()
		if found {
			return true
		}
	}
	return false
}

// hasSudoersNegatedRootRule is a best-effort read of /etc/sudoers and
// /etc/sudoers.d/* for a "(ALL, !root)"-style runas list. It only reports
// true when positively observed; an unreadable file yields false (= the
// feature stays unreported/unknown in Evaluate).
func hasSudoersNegatedRootRule() bool {
	return scanSudoers(func(line string) bool { return sudoersNegatedRootRE.MatchString(line) })
}

// sudoersLineAllowsChroot reports whether one sudoers line grants the right
// to use -R/--chroot: either the CHROOT= command tag or a runchroot= default
// or per-user setting. Tokens such as "!runchroot=..." are ignored. This is
// a heuristic used only to turn an unknown into "eligible" when positively
// observed (CVE-2025-32463); it never turns a host ineligible.
func sudoersLineAllowsChroot(line string) bool {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return false
	}
	for _, tok := range strings.Fields(line) {
		t := strings.ToLower(strings.Trim(tok, ",()"))
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "!") {
			continue
		}
		if strings.HasPrefix(t, "chroot=") || strings.HasPrefix(t, "runchroot=") {
			return true
		}
	}
	return false
}

func hasSudoersChrootRule() bool {
	return scanSudoers(sudoersLineAllowsChroot)
}

// sudoersLineHasHostScopedRule reports whether a user specification such as
// "alice cerebus = ALL" scopes the grant to a host that is neither ALL nor the
// current host (CVE-2025-32462). Alias definitions, Defaults lines and
// @include directives are ignored, and the second field must be followed by
// an "=" token so that malformed lines never match. It is positive-only: a
// missed match leaves the feature unknown.
func sudoersLineHasHostScopedRule(line, hostname string) bool {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return false
	}
	head := strings.ToLower(fields[0])
	if strings.HasPrefix(head, "@") {
		return false
	}
	for _, kw := range []string{"defaults", "user_alias", "runas_alias", "host_alias", "cmnd_alias"} {
		if strings.HasPrefix(head, kw) {
			return false
		}
	}
	hasEq := false
	for _, f := range fields[2:] {
		if strings.HasPrefix(f, "=") {
			hasEq = true
			break
		}
	}
	if !hasEq {
		return false
	}
	for _, h := range strings.Split(fields[1], ",") {
		h = strings.TrimSpace(h)
		if h == "" || strings.EqualFold(h, "ALL") || strings.HasPrefix(h, "!") {
			continue
		}
		if strings.ContainsAny(h, "=:") {
			continue
		}
		if strings.EqualFold(h, "localhost") || (hostname != "" && strings.EqualFold(h, hostname)) {
			continue
		}
		return true
	}
	return false
}

func hasSudoersHostScopedRule() bool {
	hostname, _ := os.Hostname()
	return scanSudoers(func(line string) bool { return sudoersLineHasHostScopedRule(line, hostname) })
}
