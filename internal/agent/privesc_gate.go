package agent

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"atomic-lab/internal/linuxvuln"
)

// privescEligibility is the structured, check-only gate result attached to
// each local_privesc_check candidate and to operator-supplied local_privesc_run
// results.
//
// Verdict is one of "eligible", "ineligible" or "unknown". Reasons list the
// passed evidence, the failed or unconfirmed checks, and operator-facing notes
// (side effects, reliability, crash risk). It never proves exploitability.
type privescEligibility struct {
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons,omitempty"`
}

// privescCatalogIndex indexes linuxvuln.Catalog() by upper-case CVE (falling
// back to ID when CVE is empty).
func privescCatalogIndex() map[string]linuxvuln.Entry {
	catalog := linuxvuln.Catalog()
	idx := make(map[string]linuxvuln.Entry, len(catalog))
	for _, e := range catalog {
		key := strings.ToUpper(strings.TrimSpace(e.CVE))
		if key == "" {
			key = strings.ToUpper(strings.TrimSpace(e.ID))
		}
		if _, exists := idx[key]; !exists {
			idx[key] = e
		}
	}
	return idx
}

// privescCurrentHost builds the HostInfo used by the privesc gate. Facts come
// from linuxvuln.CurrentHost(); the agent's configured os-release/kernel paths
// take precedence when they yield values (tests point them at fixtures).
func (a *Agent) privescCurrentHost() linuxvuln.HostInfo {
	host := linuxvuln.CurrentHost()
	if id, ver := parseOSReleaseFile(a.cfg.OSReleasePath); id != "" {
		host.DistroID = id
		host.DistroVersion = ver
	}
	kernel := ""
	if data, err := os.ReadFile(a.cfg.KernelReleasePath); err == nil {
		kernel = strings.TrimSpace(string(data))
	}
	if kernel == "" {
		kernel = strings.TrimSpace(a.cfg.Kernel)
	}
	if kernel != "" {
		host.KernelRelease = kernel
	}
	if pkgs := readWatchedDpkgPackages(a.cfg.DpkgStatusPath); pkgs != nil {
		host.Packages = pkgs
	}
	return host
}

// privescWatchedDpkgPackages maps dpkg package names to the canonical
// HostInfo.Packages keys used by the catalog gates (mirrors the collector in
// linuxvuln).
var privescWatchedDpkgPackages = map[string]string{
	"sudo":        "sudo",
	"policykit-1": "polkit",
	"pkexec":      "polkit",
	"polkitd":     "polkit",
}

// readWatchedDpkgPackages parses a dpkg status file for the few packages the
// eligibility gate reads. It returns nil when the file cannot be opened, so
// the caller keeps whatever linuxvuln.CurrentHost() reported.
func readWatchedDpkgPackages(path string) map[string]string {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]string{}
	var pkg, ver string
	flush := func() {
		if pkg != "" && ver != "" {
			if canonical, ok := privescWatchedDpkgPackages[pkg]; ok {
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

// privescEligibilityFor evaluates one CVE against its catalog entry and the
// host snapshot. CVEs without a structured catalog entry (e.g. the legacy
// dirtycow/ptrace/sudoedit hints) are reported as unknown: not gated, manual
// verification required. Remote-service and inventory-only catalog entries
// carry no structured gate either and therefore also stay unknown.
func privescEligibilityFor(cve string, host linuxvuln.HostInfo) privescEligibility {
	key := strings.ToUpper(strings.TrimSpace(cve))
	if e, ok := privescCatalogIndex()[key]; ok {
		verdict, reasons := linuxvuln.Evaluate(e, host)
		return privescEligibility{Verdict: string(verdict), Reasons: reasons}
	}
	return privescEligibility{
		Verdict: string(linuxvuln.VerdictUnknown),
		Reasons: []string{fmt.Sprintf("no structured catalog entry for %q; no automated eligibility gate (manual verification required)", cve)},
	}
}

// applyPrivescGate attaches eligibility to every candidate of a check result.
func (a *Agent) applyPrivescGate(res *privescCheckResult, host linuxvuln.HostInfo) {
	for i := range res.Candidates {
		elig := privescEligibilityFor(res.Candidates[i].CVE, host)
		res.Candidates[i].Eligibility = &elig
	}
}

// isKnownEligibilityVerdict reports whether v is one of the three verdicts.
func isKnownEligibilityVerdict(v string) bool {
	switch linuxvuln.Verdict(v) {
	case linuxvuln.VerdictEligible, linuxvuln.VerdictIneligible, linuxvuln.VerdictUnknown:
		return true
	default:
		return false
	}
}
