package linuxvuln

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Verdict is the outcome of the structured check-only eligibility gate.
//
//	eligible   - every modeled gate passed with host evidence
//	ineligible - at least one gate is definitively violated
//	unknown    - no definitive violation, but at least one precondition could
//	             not be confirmed (missing facts, untested distro line, or a
//	             vendor backport level that version strings cannot prove)
//
// "eligible" never means "known exploitable": it only means the host matches
// the curated, version-based gates. Vendor advisories remain authoritative.
type Verdict string

const (
	VerdictEligible   Verdict = "eligible"
	VerdictIneligible Verdict = "ineligible"
	VerdictUnknown    Verdict = "unknown"
)

// HostInfo is the read-only host fact snapshot consumed by Evaluate.
//
// Configs, Features and Packages are tri-state maps: a key that is absent
// means "not observed" (Evaluate answers unknown for it); a present key with
// value false / empty string means "observed absent".
type HostInfo struct {
	GOOS          string            `json:"goos,omitempty"`
	GOARCH        string            `json:"goarch,omitempty"`
	KernelRelease string            `json:"kernel_release,omitempty"` // e.g. "5.15.0-100-generic"
	DistroID      string            `json:"distro_id,omitempty"`      // os-release ID, lower-case, e.g. "ubuntu"
	DistroVersion string            `json:"distro_version,omitempty"` // os-release VERSION_ID, e.g. "22.04"
	GLIBCVersion  string            `json:"glibc_version,omitempty"`  // e.g. "2.35-0ubuntu3.8" or "2.35"
	Configs       map[string]bool   `json:"configs,omitempty"`        // kernel CONFIG_* -> enabled
	Features      map[string]bool   `json:"features,omitempty"`       // probed host capabilities
	Packages      map[string]string `json:"packages,omitempty"`       // canonical package key -> installed version ("sudo", "polkit")
}

// hasStructuredGate reports whether the entry carries any structured gate.
func (e Entry) hasStructuredGate() bool {
	return len(e.Arch) > 0 || e.KernelMin != "" || e.KernelMax != "" || len(e.KernelFixed) > 0 ||
		e.GLIBCMin != "" || e.GLIBCMax != "" || len(e.GLIBCFixed) > 0 ||
		e.Package != "" || e.PackageMin != "" || e.PackageMax != "" || len(e.PackageFixed) > 0 || len(e.PackageFixedSeries) > 0 ||
		len(e.RequiredConfig) > 0 || len(e.ExcludedConfig) > 0 || e.ExcludedConfigMinKernel != "" ||
		len(e.RequiredFeatures) > 0 || len(e.TestedDistros) > 0 || len(e.DistroFixes) > 0
}

// Gated reports whether the catalog entry has structured eligibility metadata.
// Entries without it (remote-service, supply-chain, inventory-only) are not
// part of the local privesc execution gate and Evaluate returns unknown.
func (e Entry) Gated() bool { return e.hasStructuredGate() }

// Evaluate is a pure function that checks the structured gates of one catalog
// entry against host facts. It never executes anything and never treats a
// version-range match alone as proof of exploitability: when a required fact
// is missing or a distro backport level cannot be confirmed, the verdict is
// unknown with the concrete reasons.
//
// The returned reasons list the passed evidence, the failed/unconfirmed
// checks, and operator-facing notes (side effects, reliability, crash risk).
func Evaluate(entry Entry, host HostInfo) (Verdict, []string) {
	label := strings.TrimSpace(entry.CVE)
	if label == "" {
		label = strings.TrimSpace(entry.ID)
	}
	if !entry.hasStructuredGate() {
		reasons := []string{fmt.Sprintf("entry %s has no structured eligibility metadata (not gated; manual verification required)", label)}
		return VerdictUnknown, append(reasons, entryNotes(entry)...)
	}

	var fail, uncertain, pass []string
	bad := func(format string, a ...any) { fail = append(fail, fmt.Sprintf(format, a...)) }
	unk := func(format string, a ...any) { uncertain = append(uncertain, fmt.Sprintf(format, a...)) }
	ok := func(format string, a ...any) { pass = append(pass, fmt.Sprintf(format, a...)) }

	// --- OS -----------------------------------------------------------------
	switch {
	case strings.TrimSpace(host.GOOS) == "":
		unk("host GOOS was not reported (cannot confirm the host is Linux)")
	case !strings.EqualFold(host.GOOS, "linux"):
		bad("host GOOS %q is not linux", host.GOOS)
	default:
		ok("host GOOS is linux")
	}

	// --- architecture -------------------------------------------------------
	if len(entry.Arch) > 0 {
		switch {
		case strings.TrimSpace(host.GOARCH) == "":
			unk("host GOARCH was not reported (cannot confirm arch is one of %v)", entry.Arch)
		case !containsFold(entry.Arch, host.GOARCH):
			bad("arch %s is not in the supported set %v", host.GOARCH, entry.Arch)
		default:
			ok("arch %s is in the supported set %v", host.GOARCH, entry.Arch)
		}
	}

	// --- kernel release window ---------------------------------------------
	kernel := strings.TrimSpace(host.KernelRelease)
	if entry.KernelMin != "" || entry.KernelMax != "" || len(entry.KernelFixed) > 0 {
		switch {
		case kernel == "":
			unk("kernel release was not reported (cannot compare against the affected kernel window)")
		case len(versionTokens(kernel)) < 2:
			unk("kernel release %q is not parseable (cannot compare against the affected kernel window)", kernel)
		default:
			kfail := false
			if entry.KernelMin != "" && compareBound(kernel, entry.KernelMin) < 0 {
				bad("kernel %s is below the minimum affected kernel %s", kernel, entry.KernelMin)
				kfail = true
			}
			if entry.KernelMax != "" && compareBound(kernel, entry.KernelMax) > 0 {
				bad("kernel %s is above the maximum affected kernel %s", kernel, entry.KernelMax)
				kfail = true
			}
			for _, f := range entry.KernelFixed {
				if sameMajorMinor(kernel, f) && compareBound(kernel, f) >= 0 {
					bad("kernel %s is at or above the upstream fixed release %s for its kernel series", kernel, f)
					kfail = true
				}
			}
			if !kfail {
				ok("kernel %s is inside the affected window (min=%q max=%q) and below every known fixed release for its series", kernel, entry.KernelMin, entry.KernelMax)
			}
		}
	}

	// --- glibc version window ----------------------------------------------
	if entry.GLIBCMin != "" || entry.GLIBCMax != "" || len(entry.GLIBCFixed) > 0 {
		g := strings.TrimSpace(host.GLIBCVersion)
		switch {
		case g == "":
			unk("glibc version was not reported (cannot compare against the affected glibc window)")
		case len(versionTokens(g)) < 2:
			unk("glibc version %q is not parseable (cannot compare against the affected glibc window)", g)
		default:
			gfail := false
			if entry.GLIBCMin != "" && compareBound(g, entry.GLIBCMin) < 0 {
				bad("glibc %s is below the minimum affected glibc %s", g, entry.GLIBCMin)
				gfail = true
			}
			if entry.GLIBCMax != "" && compareBound(g, entry.GLIBCMax) > 0 {
				bad("glibc %s is above the maximum affected glibc %s", g, entry.GLIBCMax)
				gfail = true
			}
			for _, f := range entry.GLIBCFixed {
				if sameMajorMinor(g, f) && compareBound(g, f) >= 0 {
					bad("glibc %s is at or above the upstream fixed release %s for its glibc series", g, f)
					gfail = true
				}
			}
			if !gfail {
				ok("glibc %s is inside the affected window (min=%q max=%q) and below every known fixed release for its series", g, entry.GLIBCMin, entry.GLIBCMax)
			}
		}
	}

	// --- package version window ---------------------------------------------
	if entry.Package != "" && (entry.PackageMin != "" || entry.PackageMax != "" || len(entry.PackageFixed) > 0 || len(entry.PackageFixedSeries) > 0) {
		v := strings.TrimSpace(host.Packages[entry.Package])
		switch {
		case v == "":
			unk("package %s version was not reported by the host inventory (cannot confirm the affected package window)", entry.Package)
		case len(versionTokens(v)) == 0:
			unk("package %s version %q is not parseable", entry.Package, v)
		default:
			pfail := false
			if entry.PackageMin != "" && compareBound(v, entry.PackageMin) < 0 {
				bad("package %s %s is below the minimum affected version %s", entry.Package, v, entry.PackageMin)
				pfail = true
			}
			if entry.PackageMax != "" && compareBound(v, entry.PackageMax) > 0 {
				bad("package %s %s is above the maximum affected version %s", entry.Package, v, entry.PackageMax)
				pfail = true
			}
			for _, f := range entry.PackageFixed {
				if compareBound(v, f) >= 0 {
					bad("package %s %s is at or above the fixed upstream version %s", entry.Package, v, f)
					pfail = true
				}
			}
			// Series-scoped fixes: 1.8.32 only fixes the 1.8 line, 1.9.5p2
			// only fixes the 1.9 line. This keeps PackageFixed's original
			// monotonic meaning (e.g. polkit "0.120") intact.
			for _, f := range entry.PackageFixedSeries {
				if sameMajorMinor(v, f) && compareBound(v, f) >= 0 {
					bad("package %s %s is at or above the fixed release %s for its series", entry.Package, v, f)
					pfail = true
				}
			}
			if !pfail {
				if len(entry.PackageFixed) > 0 {
					ok("package %s %s is inside the affected window (min=%q max=%q) and below every known upstream fix", entry.Package, v, entry.PackageMin, entry.PackageMax)
				}
				if len(entry.PackageFixedSeries) > 0 {
					ok("package %s %s is inside the affected window (min=%q max=%q) and below every series-scoped fix %v", entry.Package, v, entry.PackageMin, entry.PackageMax, entry.PackageFixedSeries)
				}
			}
		}
	}

	// --- required kernel config ---------------------------------------------
	for _, c := range entry.RequiredConfig {
		val, reported := host.Configs[c]
		switch {
		case !reported:
			unk("kernel config %s was not reported (cannot confirm it is enabled)", c)
		case !val:
			bad("required kernel config %s is not enabled", c)
		default:
			ok("required kernel config %s is enabled", c)
		}
	}

	// --- excluded kernel config (optionally only on newer kernels) -----------
	if len(entry.ExcludedConfig) > 0 {
		applies := true
		if entry.ExcludedConfigMinKernel != "" && kernel != "" && len(versionTokens(kernel)) >= 2 {
			if compareBound(kernel, entry.ExcludedConfigMinKernel) < 0 {
				applies = false
				ok("excluded-config checks apply only to kernels >= %s; host kernel %s predates them", entry.ExcludedConfigMinKernel, kernel)
			}
		}
		if applies {
			for _, c := range entry.ExcludedConfig {
				val, reported := host.Configs[c]
				switch {
				case !reported:
					unk("kernel config %s was not reported (cannot confirm it is disabled)", c)
				case val:
					bad("excluded kernel config %s is enabled; the exploit path is not viable on this host", c)
				default:
					ok("excluded kernel config %s is disabled", c)
				}
			}
		}
	}

	// --- required features ----------------------------------------------------
	for _, f := range entry.RequiredFeatures {
		val, reported := host.Features[f]
		switch {
		case !reported:
			unk("required feature %s was not reported by the host (cannot confirm it is present)", f)
		case !val:
			bad("required feature %s is reported absent", f)
		default:
			ok("required feature %s is present", f)
		}
	}

	// --- vendor fixed versions for the host's distro line ---------------------
	if len(entry.DistroFixes) > 0 {
		if strings.TrimSpace(host.DistroID) == "" || strings.TrimSpace(host.DistroVersion) == "" {
			unk("distro identification is missing; vendor fixed-version data cannot be applied")
		} else {
			value, source := primaryVersion(entry, host)
			for _, key := range sortedKeys(entry.DistroFixes) {
				if !distroMatchesKey(host.DistroID, host.DistroVersion, key) {
					continue
				}
				if value == "" {
					unk("%s version was not reported; cannot compare it with the vendor-fixed version(s) %v for %s", source, entry.DistroFixes[key], key)
					continue
				}
				compared, fixed := false, false
				for _, f := range entry.DistroFixes[key] {
					// Vendor backport thresholds only apply to hosts on the
					// same upstream release line (text before the first '-').
					if !sameUpstreamPrefix(value, f) {
						continue
					}
					compared = true
					if compareBound(value, f) >= 0 {
						bad("%s %s is at or above the %s vendor-fixed version %s", source, value, key, f)
						fixed = true
					}
				}
				if compared && !fixed {
					ok("%s %s is below the %s vendor-fixed version(s) %v", source, value, key, entry.DistroFixes[key])
				}
			}
		}
	}

	// --- tested distro lines --------------------------------------------------
	if len(entry.TestedDistros) > 0 {
		switch {
		case strings.TrimSpace(host.DistroID) == "":
			unk("distro ID was not reported; cannot confirm the host is on one of the tested distro lines %v", entry.TestedDistros)
		case strings.TrimSpace(host.DistroVersion) == "":
			unk("distro version was not reported for %s; cannot confirm the host is on one of the tested distro lines %v", host.DistroID, entry.TestedDistros)
		default:
			if matched, found := matchTestedDistro(host.DistroID, host.DistroVersion, entry.TestedDistros); found {
				ok("distro %s %s matches tested distro line %q", host.DistroID, host.DistroVersion, matched)
			} else {
				unk("distro %s %s is not in the tested set %v; vendor backport/fix status is unconfirmed and version ranges remain upstream hints only", host.DistroID, host.DistroVersion, entry.TestedDistros)
			}
		}
	}

	notes := entryNotes(entry)
	switch {
	case len(fail) > 0:
		return VerdictIneligible, append(fail, notes...)
	case len(uncertain) > 0:
		return VerdictUnknown, append(append([]string{}, pass...), append(uncertain, notes...)...)
	default:
		return VerdictEligible, append(pass, notes...)
	}
}

// entryNotes renders operator-facing metadata (never gate conditions).
func entryNotes(entry Entry) []string {
	var notes []string
	if r := strings.TrimSpace(entry.Reliability); r != "" {
		notes = append(notes, "exploit reliability is rated "+r)
	}
	if entry.RiskOfCrash {
		notes = append(notes, "risk_of_crash=true: a failed exploitation attempt may crash or panic the host")
	}
	if entry.NeedsReboot {
		notes = append(notes, "needs_reboot=true: reboot the lab VM after running the exploit")
	}
	if entry.NeedsRoot {
		notes = append(notes, "needs_root=true: this technique requires an existing root context")
	}
	for _, s := range entry.SideEffects {
		notes = append(notes, "side effect: "+s)
	}
	return notes
}

// primaryVersion returns the host version string that DistroFixes thresholds
// are compared against: the package version for package-gated entries, else
// the glibc version, else the kernel release.
func primaryVersion(entry Entry, host HostInfo) (value, source string) {
	if entry.Package != "" {
		return strings.TrimSpace(host.Packages[entry.Package]), "package " + entry.Package
	}
	if entry.GLIBCMin != "" || entry.GLIBCMax != "" || len(entry.GLIBCFixed) > 0 {
		return strings.TrimSpace(host.GLIBCVersion), "glibc"
	}
	if entry.KernelMin != "" || entry.KernelMax != "" || len(entry.KernelFixed) > 0 || len(entry.DistroFixes) > 0 {
		return strings.TrimSpace(host.KernelRelease), "kernel"
	}
	return "", ""
}

// sortedKeys returns the DistroFixes keys in deterministic order.
func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), want) {
			return true
		}
	}
	return false
}

// splitDistroLine splits "<distro-id> <version>[ (note)]".
func splitDistroLine(line string) (id, version string) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return "", ""
	}
	id = strings.ToLower(fields[0])
	if len(fields) > 1 {
		version = fields[1]
	}
	return id, version
}

// versionCompatible matches two release versions exactly or at a '.' boundary
// so that "22.04" and "22.04.3" are compatible in both directions.
func versionCompatible(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
}

// distroMatchesKey reports whether the host distro matches a DistroFixes key.
func distroMatchesKey(hostID, hostVersion, key string) bool {
	id, version := splitDistroLine(key)
	if id == "" || !strings.EqualFold(strings.TrimSpace(hostID), id) {
		return false
	}
	return versionCompatible(strings.TrimSpace(hostVersion), version)
}

// matchTestedDistro returns the tested-distro line that matches the host.
func matchTestedDistro(hostID, hostVersion string, tested []string) (string, bool) {
	hostID = strings.ToLower(strings.TrimSpace(hostID))
	hostVersion = strings.TrimSpace(hostVersion)
	for _, line := range tested {
		id, version := splitDistroLine(line)
		if id == "" || id != hostID {
			continue
		}
		if versionCompatible(hostVersion, version) {
			return strings.TrimSpace(line), true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Version comparison helpers
// ---------------------------------------------------------------------------

func isDigitToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// versionTokens splits a version into alternating numeric and alphabetic
// tokens; every other character is a separator, and '~' is kept as its own
// token because it sorts before everything else (Debian convention).
//
//	"1.9.15p5-3ubuntu5.24.04.1" -> [1 9 15 p 5 3 ubuntu 5 24 04 1]
//	"2.36-9+deb12u3"            -> [2 36 9 deb 12 u 3]
//	"5.15.0-101-generic"        -> [5 15 0 101 generic]
func versionTokens(v string) []string {
	var out []string
	cur := make([]byte, 0, 16)
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '~':
			flush()
			out = append(out, "~")
		case c >= '0' && c <= '9':
			if len(cur) > 0 && !isDigitToken(string(cur[len(cur)-1])) {
				flush()
			}
			cur = append(cur, c)
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			if len(cur) > 0 && isDigitToken(string(cur[len(cur)-1])) {
				flush()
			}
			cur = append(cur, c)
		default:
			flush()
		}
	}
	flush()
	return out
}

// compareVersionTokens compares two token lists. Numeric tokens compare
// numerically; alphabetic tokens compare case-insensitively; "~" sorts first;
// a numeric token sorts after an alphabetic token; a proper prefix sorts
// before the longer list.
func compareVersionTokens(a, b []string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if c := compareVersionToken(a[i], b[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

func compareVersionToken(a, b string) int {
	if a == b {
		return 0
	}
	if a == "~" || b == "~" {
		if a == "~" {
			return -1
		}
		return 1
	}
	an, aNum := parseUint(a)
	bn, bNum := parseUint(b)
	switch {
	case aNum && bNum:
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		default:
			return 0
		}
	case aNum:
		return 1 // numeric sorts after alphabetic
	case bNum:
		return -1
	default:
		la, lb := strings.ToLower(a), strings.ToLower(b)
		switch {
		case la < lb:
			return -1
		case la > lb:
			return 1
		default:
			return 0
		}
	}
}

func parseUint(s string) (uint64, bool) {
	if !isDigitToken(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		// Overflow: fall back to length-then-lexicographic comparison.
		return 0, false
	}
	return n, true
}

// compareBound compares host against a bound string. It returns:
//
//	-1 when host is below the bound,
//	 0 when host equals the bound or extends it (the bound is a prefix),
//	+1 when host is above the bound.
//
// Because a bound that runs out of tokens accepts every extension,
// KernelMax "5.16" accepts 5.16.11, and "5.15.0-101" is reached by
// "5.15.0-101-generic".
func compareBound(host, bound string) int {
	ht := versionTokens(host)
	bt := versionTokens(bound)
	if len(bt) == 0 {
		return 0
	}
	for i := 0; i < len(bt); i++ {
		if i >= len(ht) {
			return -1
		}
		if c := compareVersionToken(ht[i], bt[i]); c != 0 {
			return c
		}
	}
	return 0
}

// sameMajorMinor reports whether host and threshold share the first two
// numeric tokens (major.minor), used to scope branch fixes such as 5.15.25 to
// 5.15.x kernels.
func sameMajorMinor(host, threshold string) bool {
	ht := versionTokens(host)
	bt := versionTokens(threshold)
	if len(ht) < 2 || len(bt) < 2 {
		return false
	}
	if !isDigitToken(ht[0]) || !isDigitToken(ht[1]) || !isDigitToken(bt[0]) || !isDigitToken(bt[1]) {
		return false
	}
	return compareVersionToken(ht[0], bt[0]) == 0 && compareVersionToken(ht[1], bt[1]) == 0
}

// upstreamPrefix returns the part of a version before the first '-' (the
// upstream release, without vendor packaging revision).
func upstreamPrefix(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, '-'); i >= 0 {
		return v[:i]
	}
	return v
}

// sameUpstreamPrefix reports whether both versions belong to the same upstream
// release line, e.g. "5.15.0-100-generic" and "5.15.0-101" both have the
// prefix "5.15.0", while "5.15.148" does not. Vendor backport thresholds in
// Entry.DistroFixes only apply when this holds.
func sameUpstreamPrefix(a, b string) bool {
	pa, pb := upstreamPrefix(a), upstreamPrefix(b)
	if pa == "" || pb == "" {
		return false
	}
	return compareVersionTokens(versionTokens(pa), versionTokens(pb)) == 0
}
