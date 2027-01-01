package linuxvuln

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- CVE-2021-3156 sudo Baron Samedit --------------------------------------

func host3156(pkg, distroID, distroVersion, arch string, setuid bool) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: arch,
		DistroID: distroID, DistroVersion: distroVersion,
		Packages: map[string]string{"sudo": pkg},
		Features: map[string]bool{"sudo_setuid": setuid},
	}
}

func TestCatalog3156Metadata(t *testing.T) {
	e := mustEntry(t, "CVE-2021-3156")
	if !e.LocalPrivesc || !e.LabOnly || e.RemoteService {
		t.Fatalf("3156 must be a lab-only local privesc entry: %+v", e)
	}
	if !e.Gated() {
		t.Fatal("3156 must carry structured gates")
	}
	if e.Package != "sudo" || e.PackageMin != "1.7.7" || e.PackageMax != "1.9" {
		t.Fatalf("3156 package window wrong: %q %q..%q", e.Package, e.PackageMin, e.PackageMax)
	}
	// The two upstream fixes cannot be expressed as one monotonic threshold;
	// they must be series-scoped and PackageFixed must stay empty.
	if len(e.PackageFixed) != 0 {
		t.Fatalf("3156 must not use monotonic PackageFixed: %v", e.PackageFixed)
	}
	if len(e.PackageFixedSeries) != 2 || e.PackageFixedSeries[0] != "1.8.32" || e.PackageFixedSeries[1] != "1.9.5p2" {
		t.Fatalf("3156 series-scoped fixes wrong: %v", e.PackageFixedSeries)
	}
	if !containsFold(e.RequiredFeatures, "sudo_setuid") {
		t.Fatalf("3156 must gate on sudo_setuid: %v", e.RequiredFeatures)
	}
	if e.RiskOfCrash || e.NeedsReboot || e.NeedsRoot {
		t.Fatalf("3156 is userland-only: crash=%v reboot=%v root=%v", e.RiskOfCrash, e.NeedsReboot, e.NeedsRoot)
	}
	if e.HarnessTimeoutSec != 90 {
		t.Fatalf("3156 harness timeout hint = %d, want 90", e.HarnessTimeoutSec)
	}
	if !strings.Contains(e.ExploitSupport, "PrivescHarnessDir/CVE-2021-3156") || !strings.Contains(e.ExploitSupport, "no builtin") {
		t.Fatalf("3156 exploit support must point at the external harness: %q", e.ExploitSupport)
	}
	// The vendor fix levels are the public-advisory values we are willing to
	// assert; nothing may be extrapolated to other distro lines.
	if len(e.TestedDistros) == 0 || len(e.DistroFixes) == 0 {
		t.Fatalf("3156 should carry tested distro lines and their fix levels: %v %v", e.TestedDistros, e.DistroFixes)
	}
}

func TestEvaluate3156(t *testing.T) {
	e := mustEntry(t, "CVE-2021-3156")

	// Vulnerable builds inside the tested lines.
	wantVerdict(t, "3156 ubuntu 20.04 vulnerable", e, host3156("1.8.31-1ubuntu1", "ubuntu", "20.04", "amd64", true), VerdictEligible)
	wantVerdict(t, "3156 ubuntu 18.04 vulnerable", e, host3156("1.8.21p2-3ubuntu1", "ubuntu", "18.04", "amd64", true), VerdictEligible)
	wantVerdict(t, "3156 debian 10 vulnerable", e, host3156("1.8.27-1", "debian", "10", "amd64", true), VerdictEligible)

	// Vendor-fixed builds (DistroFixes) inside the tested lines.
	reasons := wantVerdict(t, "3156 ubuntu 20.04 fixed", e, host3156("1.8.31-1ubuntu1.2", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 ubuntu 20.04 fixed", reasons, "vendor-fixed version 1.8.31-1ubuntu1.2")
	reasons = wantVerdict(t, "3156 ubuntu 18.04 fixed", e, host3156("1.8.21p2-3ubuntu1.4", "ubuntu", "18.04", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 ubuntu 18.04 fixed", reasons, "vendor-fixed version 1.8.21p2-3ubuntu1.4")
	reasons = wantVerdict(t, "3156 debian 10 fixed", e, host3156("1.8.27-1+deb10u3", "debian", "10", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 debian 10 fixed", reasons, "vendor-fixed version 1.8.27-1+deb10u3")

	// Upstream fixes are series-scoped: 1.8.32 fixes only the 1.8 line,
	// 1.9.5p2 fixes the 1.9 line. A 1.9.5p1 host is NOT fixed just because
	// 1.8.32 is listed (that is exactly what PackageFixed would have done).
	reasons = wantVerdict(t, "3156 1.8.32 fixed", e, host3156("1.8.32-1", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 1.8.32 fixed", reasons, "fixed release 1.8.32 for its series")
	wantVerdict(t, "3156 1.8.32p1 fixed", e, host3156("1.8.32p1-1", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantVerdict(t, "3156 1.9.5p1 still vulnerable", e, host3156("1.9.5p1", "ubuntu", "20.04", "amd64", true), VerdictEligible)
	reasons = wantVerdict(t, "3156 1.9.5p2 fixed", e, host3156("1.9.5p2-1", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 1.9.5p2 fixed", reasons, "fixed release 1.9.5p2 for its series")
	// Newer sudo releases inherit the 1.9 series fix (1.9.15p5 >= 1.9.5p2).
	wantVerdict(t, "3156 1.9.15p5 fixed", e, host3156("1.9.15p5-3ubuntu5", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantVerdict(t, "3156 1.9.17p1 fixed", e, host3156("1.9.17p1-1", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	// A hypothetical future 1.10 line is outside the affected 1.x window.
	reasons = wantVerdict(t, "3156 1.10 out of window", e, host3156("1.10.0-1", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 1.10 out of window", reasons, "above the maximum affected version 1.9")
	// Below the window.
	reasons = wantVerdict(t, "3156 1.7.6 below min", e, host3156("1.7.6-1", "ubuntu", "20.04", "amd64", true), VerdictIneligible)
	wantReason(t, "3156 1.7.6 below min", reasons, "below the minimum affected version 1.7.7")

	// Distro lines without asserted vendor fix levels stay unknown, never
	// eligible, even when the upstream range matches.
	reasons = wantVerdict(t, "3156 untested distro line", e, host3156("1.9.5p1-0ubuntu1", "ubuntu", "24.04", "amd64", true), VerdictUnknown)
	wantReason(t, "3156 untested distro line", reasons, "not in the tested set")

	// Feature tri-state: missing -> unknown, absent -> ineligible.
	h := host3156("1.8.31-1ubuntu1", "ubuntu", "20.04", "amd64", true)
	delete(h.Features, "sudo_setuid")
	reasons = wantVerdict(t, "3156 setuid feature unknown", e, h, VerdictUnknown)
	wantReason(t, "3156 setuid feature unknown", reasons, "required feature sudo_setuid was not reported")
	reasons = wantVerdict(t, "3156 setuid feature absent", e, host3156("1.8.31-1ubuntu1", "ubuntu", "20.04", "amd64", false), VerdictIneligible)
	wantReason(t, "3156 setuid feature absent", reasons, "required feature sudo_setuid is reported absent")

	// Missing package inventory -> unknown.
	h = host3156("1.8.31-1ubuntu1", "ubuntu", "20.04", "amd64", true)
	h.Packages = nil
	reasons = wantVerdict(t, "3156 package unknown", e, h, VerdictUnknown)
	wantReason(t, "3156 package unknown", reasons, "package sudo version was not reported")

	// Arch gate stays narrow (public exploits are x86-64 build specific).
	reasons = wantVerdict(t, "3156 arm64", e, host3156("1.8.31-1ubuntu1", "ubuntu", "20.04", "arm64", true), VerdictIneligible)
	wantReason(t, "3156 arm64", reasons, "arch arm64 is not in the supported set")
}

// --- CVE-2026-31431 CopyFail -----------------------------------------------

func host31431(kernel, distroID, distroVersion string, cfg, feature bool) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: "amd64", KernelRelease: kernel,
		DistroID: distroID, DistroVersion: distroVersion,
		Configs:  map[string]bool{"CONFIG_CRYPTO_USER_API_AEAD": cfg},
		Features: map[string]bool{"algif_aead_available": feature},
	}
}

func TestCatalog31431Metadata(t *testing.T) {
	e := mustEntry(t, "CVE-2026-31431")
	if !e.LocalPrivesc || !e.LabOnly {
		t.Fatalf("31431 must be a lab-only local privesc entry: %+v", e)
	}
	if e.Category != "kernel-lpe" || e.KernelMin != "4.17" || e.KernelMax != "7.0" {
		t.Fatalf("31431 kernel window wrong: %q %q..%q", e.Category, e.KernelMin, e.KernelMax)
	}
	for _, f := range []string{"5.10.254", "5.15.204", "6.1.170", "6.6.137", "6.12.85", "6.18.22", "6.19.12", "7.0"} {
		if !containsFold(e.KernelFixed, f) {
			t.Fatalf("31431 missing upstream fix %s in %v", f, e.KernelFixed)
		}
	}
	if !containsFold(e.RequiredConfig, "CONFIG_CRYPTO_USER_API_AEAD") || !containsFold(e.RequiredFeatures, "algif_aead_available") {
		t.Fatalf("31431 gates wrong: config=%v features=%v", e.RequiredConfig, e.RequiredFeatures)
	}
	if e.RiskOfCrash || !e.NeedsReboot {
		t.Fatalf("31431 flags wrong: crash=%v reboot=%v", e.RiskOfCrash, e.NeedsReboot)
	}
	if !strings.Contains(e.ExploitSupport, "PrivescHarnessDir/CVE-2026-31431") || !strings.Contains(e.ExploitSupport, "no builtin") {
		t.Fatalf("31431 exploit support must point at the external harness: %q", e.ExploitSupport)
	}
}

func TestEvaluate31431(t *testing.T) {
	e := mustEntry(t, "CVE-2026-31431")

	reasons := wantVerdict(t, "31431 ubuntu 24.04 eligible", e, host31431("6.8.0-101-generic", "ubuntu", "24.04", true, true), VerdictEligible)
	wantReason(t, "31431 ubuntu 24.04 eligible", reasons, "exploit reliability is rated high")
	wantReason(t, "31431 ubuntu 24.04 eligible", reasons, "needs_reboot=true")

	// Upstream fixed releases (same series threshold).
	for _, k := range []string{"5.10.254", "5.15.204", "6.1.170", "6.6.137", "6.12.85", "6.18.22", "6.19.12"} {
		// 6.8.0-101-generic style vendor ABI numbers share only the major.minor
		// series with upstream stable numbers; use an upstream-shaped kernel.
		h := host31431(k, "ubuntu", "24.04", true, true)
		reasons = wantVerdict(t, "31431 fixed "+k, e, h, VerdictIneligible)
		wantReason(t, "31431 fixed "+k, reasons, "upstream fixed release "+k)
	}
	reasons = wantVerdict(t, "31431 7.0 series fixed", e, host31431("7.0.1", "ubuntu", "24.04", true, true), VerdictIneligible)
	wantReason(t, "31431 7.0 series fixed", reasons, "upstream fixed release 7.0")

	// Below the introduction / above the bounded window.
	reasons = wantVerdict(t, "31431 below min", e, host31431("4.16.0", "ubuntu", "24.04", true, true), VerdictIneligible)
	wantReason(t, "31431 below min", reasons, "below the minimum affected kernel 4.17")
	reasons = wantVerdict(t, "31431 above max", e, host31431("7.1.0", "ubuntu", "24.04", true, true), VerdictIneligible)
	wantReason(t, "31431 above max", reasons, "above the maximum affected kernel 7.0")

	// A kernel in the window that is not yet at any fixed threshold stays eligible.
	wantVerdict(t, "31431 6.6.136 in window", e, host31431("6.6.136", "ubuntu", "24.04", true, true), VerdictEligible)

	// Untested distro line -> unknown even inside the upstream window.
	reasons = wantVerdict(t, "31431 untested distro", e, host31431("6.1.0-20-amd64", "debian", "12", true, true), VerdictUnknown)
	wantReason(t, "31431 untested distro", reasons, "not in the tested set")

	// Feature tri-state.
	h := host31431("6.8.0-101-generic", "ubuntu", "24.04", true, true)
	delete(h.Features, "algif_aead_available")
	reasons = wantVerdict(t, "31431 algif feature unknown", e, h, VerdictUnknown)
	wantReason(t, "31431 algif feature unknown", reasons, "required feature algif_aead_available was not reported")
	reasons = wantVerdict(t, "31431 algif feature absent", e, host31431("6.8.0-101-generic", "ubuntu", "24.04", true, false), VerdictIneligible)
	wantReason(t, "31431 algif feature absent", reasons, "required feature algif_aead_available is reported absent")

	// Config tri-state: absent -> unknown, explicitly disabled -> ineligible.
	h = host31431("6.8.0-101-generic", "ubuntu", "24.04", true, true)
	h.Configs = nil
	reasons = wantVerdict(t, "31431 config unknown", e, h, VerdictUnknown)
	wantReason(t, "31431 config unknown", reasons, "CONFIG_CRYPTO_USER_API_AEAD was not reported")
	reasons = wantVerdict(t, "31431 config disabled", e, host31431("6.8.0-101-generic", "ubuntu", "24.04", false, true), VerdictIneligible)
	wantReason(t, "31431 config disabled", reasons, "required kernel config CONFIG_CRYPTO_USER_API_AEAD is not enabled")
}

// --- CVE-2025-32462 sudo --host ---------------------------------------------

func host32462(pkg, distroID, distroVersion string, rule bool) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: "amd64",
		DistroID: distroID, DistroVersion: distroVersion,
		Packages: map[string]string{"sudo": pkg},
		Features: map[string]bool{"sudoers_host_scoped_rule": rule},
	}
}

func TestCatalog32462Metadata(t *testing.T) {
	e := mustEntry(t, "CVE-2025-32462")
	if !e.LocalPrivesc || !e.LabOnly || !e.Gated() {
		t.Fatalf("32462 must be a gated local privesc entry: %+v", e)
	}
	if e.Package != "sudo" || e.PackageMin != "1.8.8" || len(e.PackageFixed) != 1 || e.PackageFixed[0] != "1.9.17p1" {
		t.Fatalf("32462 package window wrong: %q %q fixed=%v", e.Package, e.PackageMin, e.PackageFixed)
	}
	if len(e.PackageFixedSeries) != 0 {
		t.Fatalf("32462 uses the single monotonic fix 1.9.17p1: %v", e.PackageFixedSeries)
	}
	if !containsFold(e.RequiredFeatures, "sudoers_host_scoped_rule") {
		t.Fatalf("32462 must gate on sudoers_host_scoped_rule: %v", e.RequiredFeatures)
	}
	if e.HarnessTimeoutSec != 0 || e.RiskOfCrash || e.NeedsReboot {
		t.Fatalf("32462 flags wrong: %+v", e)
	}
}

func TestEvaluate32462(t *testing.T) {
	e := mustEntry(t, "CVE-2025-32462")

	wantVerdict(t, "32462 ubuntu 24.04 vulnerable", e, host32462("1.9.15p5-3ubuntu5", "ubuntu", "24.04", true), VerdictEligible)
	wantVerdict(t, "32462 1.8.8 vulnerable", e, host32462("1.8.8", "ubuntu", "20.04", true), VerdictEligible)

	reasons := wantVerdict(t, "32462 1.9.17p1 fixed", e, host32462("1.9.17p1-1", "ubuntu", "24.04", true), VerdictIneligible)
	wantReason(t, "32462 1.9.17p1 fixed", reasons, "fixed upstream version 1.9.17p1")
	wantVerdict(t, "32462 1.9.18 fixed", e, host32462("1.9.18-1", "ubuntu", "24.04", true), VerdictIneligible)
	reasons = wantVerdict(t, "32462 1.8.7 below min", e, host32462("1.8.7", "ubuntu", "24.04", true), VerdictIneligible)
	wantReason(t, "32462 1.8.7 below min", reasons, "below the minimum affected version 1.8.8")

	// The sudoers rule fact is required: missing -> unknown, absent -> ineligible.
	h := host32462("1.9.15p5-3ubuntu5", "ubuntu", "24.04", true)
	delete(h.Features, "sudoers_host_scoped_rule")
	reasons = wantVerdict(t, "32462 rule unknown", e, h, VerdictUnknown)
	wantReason(t, "32462 rule unknown", reasons, "required feature sudoers_host_scoped_rule was not reported")
	reasons = wantVerdict(t, "32462 rule absent", e, host32462("1.9.15p5-3ubuntu5", "ubuntu", "24.04", false), VerdictIneligible)
	wantReason(t, "32462 rule absent", reasons, "required feature sudoers_host_scoped_rule is reported absent")

	h = host32462("1.9.15p5-3ubuntu5", "ubuntu", "24.04", true)
	h.Packages = nil
	reasons = wantVerdict(t, "32462 package unknown", e, h, VerdictUnknown)
	wantReason(t, "32462 package unknown", reasons, "package sudo version was not reported")
}

// --- PackageFixedSeries semantics -------------------------------------------

func TestPackageFixedSeriesScoping(t *testing.T) {
	// Synthetic entry: proves the threshold is scoped to the host's series.
	e := Entry{ID: "TEST-PFS", Package: "sudo", PackageMin: "1.7.7", PackageFixedSeries: []string{"1.8.32", "1.9.5p2"}}
	host := func(v string) HostInfo {
		return HostInfo{GOOS: "linux", GOARCH: "amd64", Packages: map[string]string{"sudo": v}}
	}
	wantVerdict(t, "pfs 1.8.31", e, host("1.8.31-1ubuntu1"), VerdictEligible)
	wantVerdict(t, "pfs 1.8.32", e, host("1.8.32-1"), VerdictIneligible)
	wantVerdict(t, "pfs 1.8.32p1", e, host("1.8.32p1-1"), VerdictIneligible)
	reasons := wantVerdict(t, "pfs 1.9.5p1", e, host("1.9.5p1"), VerdictEligible)
	wantReason(t, "pfs 1.9.5p1", reasons, "below every series-scoped fix")
	wantVerdict(t, "pfs 1.9.5p2", e, host("1.9.5p2"), VerdictIneligible)
	wantVerdict(t, "pfs 1.9.17p1", e, host("1.9.17p1-1"), VerdictIneligible)
	// No PackageMax here: 1.10 is still "inside the window" for this synthetic
	// entry, which is exactly what the catalog adds PackageMax for.
	wantVerdict(t, "pfs 1.10 no max", e, host("1.10.0-1"), VerdictEligible)

	// Series scoping in isolation: a 1.9 host must not be "fixed" by a 1.8
	// threshold (the old monotonic PackageFixed would have marked it fixed).
	one := Entry{ID: "TEST-PFS-ONE", Package: "sudo", PackageFixedSeries: []string{"1.8.32"}}
	wantVerdict(t, "pfs single other series", one, host("1.9.5p1"), VerdictEligible)
	wantVerdict(t, "pfs single same series", one, host("1.8.32"), VerdictIneligible)

	// PackageFixed keeps its original monotonic meaning (polkit "0.120").
	mono := Entry{ID: "TEST-MONO", Package: "polkit", PackageFixed: []string{"0.120"}}
	wantVerdict(t, "mono 0.105 below", mono, HostInfo{GOOS: "linux", GOARCH: "amd64", Packages: map[string]string{"polkit": "0.105-33"}}, VerdictEligible)
	wantVerdict(t, "mono 0.120", mono, HostInfo{GOOS: "linux", GOARCH: "amd64", Packages: map[string]string{"polkit": "0.120"}}, VerdictIneligible)
	wantVerdict(t, "mono 122-3 above", mono, HostInfo{GOOS: "linux", GOARCH: "amd64", Packages: map[string]string{"polkit": "122-3"}}, VerdictIneligible)

	// The new field alone must count as a structured gate.
	if !(Entry{Package: "sudo", PackageFixedSeries: []string{"1.9.5p2"}}).Gated() {
		t.Fatal("PackageFixedSeries alone must satisfy Gated()")
	}
}

// --- pure sudoers / AF_ALG probe helpers ------------------------------------

func TestSudoersLineAllowsChroot(t *testing.T) {
	allow := []string{
		"lab ALL=(root) NOPASSWD: CHROOT=* /usr/bin/id",
		"lab ALL=(ALL:ALL) CHROOT=/srv/jail /bin/ls",
		"Defaults runchroot=/srv/jail",
		"Defaults:lab runchroot=*",
		"%devs ALL = (root) NOPASSWD: CHROOT=* /usr/bin/id",
	}
	for _, l := range allow {
		if !sudoersLineAllowsChroot(l) {
			t.Errorf("sudoersLineAllowsChroot(%q) = false, want true", l)
		}
	}
	deny := []string{
		"root ALL=(ALL:ALL) ALL",
		"lab ALL=(root) NOPASSWD: /usr/bin/id",
		"Defaults !runchroot",
		"Defaults !runchroot=*",
		"# runchroot=*",
		"# Defaults runchroot=/srv/jail",
		"Defaults env_reset",
		"alice cerebus = ALL",
	}
	for _, l := range deny {
		if sudoersLineAllowsChroot(l) {
			t.Errorf("sudoersLineAllowsChroot(%q) = true, want false", l)
		}
	}
}

func TestSudoersLineHasHostScopedRule(t *testing.T) {
	scoped := []struct{ line, host string }{
		{"alice cerebus = ALL", "hades"},
		{"alice cerebus = (ALL) ALL", "hades"},
		{"alice cerebus = (root) NOPASSWD: /bin/id", "hades"},
		{"%devs build01,web02 = /bin/bash", "hades"},
		{"bob build01 = ALL", "hades"},
	}
	for _, tc := range scoped {
		if !sudoersLineHasHostScopedRule(tc.line, tc.host) {
			t.Errorf("sudoersLineHasHostScopedRule(%q, %q) = false, want true", tc.line, tc.host)
		}
	}
	notScoped := []struct{ line, host string }{
		{"root ALL=(ALL:ALL) ALL", "hades"},
		{"alice ALL = ALL", "hades"},
		{"%sudo ALL=(ALL:ALL) NOPASSWD: ALL", "hades"},
		{"alice hades = ALL", "hades"},       // rule for the current host
		{"alice localhost = ALL", "hades"},   // loopback alias
		{"alice ALL, !hades = ALL", "hades"}, // ALL wins; negated entry ignored
		{"alice !hades = ALL", "hades"},
		{"User_Alias ADMINS = alice, bob", "hades"},
		{"Host_Alias BUILD = build01, build02", "hades"},
		{"Cmnd_Alias X = /bin/ls, /bin/cat", "hades"},
		{"Defaults env_reset", "hades"},
		{"@includedir /etc/sudoers.d", "hades"},
		{"alice cerebus", "hades"}, // no "=" -> malformed / alias use
	}
	for _, tc := range notScoped {
		if sudoersLineHasHostScopedRule(tc.line, tc.host) {
			t.Errorf("sudoersLineHasHostScopedRule(%q, %q) = true, want false", tc.line, tc.host)
		}
	}
}

func TestAlgifAeadAvailableProbe(t *testing.T) {
	oldSys, oldRoots := algifAeadSysfsPath, moduleIndexRoots
	tmp := t.TempDir()
	algifAeadSysfsPath = filepath.Join(tmp, "sys-module-algif_aead")
	moduleIndexRoots = []string{filepath.Join(tmp, "lib-modules")}
	defer func() { algifAeadSysfsPath, moduleIndexRoots = oldSys, oldRoots }()

	// No sysfs entry, no config, no module index -> unknown (never "absent").
	if _, known := algifAeadAvailable("6.8.0-test", nil); known {
		t.Fatal("algif probe without any fact must stay unknown")
	}
	if _, known := algifAeadAvailable("6.8.0-test", map[string]bool{"CONFIG_OTHER": true}); known {
		t.Fatal("algif probe with unrelated config must stay unknown")
	}

	// Kernel config decides both ways.
	if avail, known := algifAeadAvailable("6.8.0-test", map[string]bool{"CONFIG_CRYPTO_USER_API_AEAD": true}); !known || !avail {
		t.Fatalf("config =y must report available: avail=%v known=%v", avail, known)
	}
	if avail, known := algifAeadAvailable("6.8.0-test", map[string]bool{"CONFIG_CRYPTO_USER_API_AEAD": false}); !known || avail {
		t.Fatalf("config =n must report absent: avail=%v known=%v", avail, known)
	}

	// Module index fallback when no config is readable (built-in / autoloadable).
	dir := filepath.Join(moduleIndexRoots[0], "6.8.0-test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modules.dep"), []byte("kernel/crypto/algif_aead.ko.zst: kernel/crypto/af_alg.ko.zst\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if avail, known := algifAeadAvailable("6.8.0-test", nil); !known || !avail {
		t.Fatalf("module index hit must report available: avail=%v known=%v", avail, known)
	}

	// Loaded module in sysfs wins even if the config says disabled.
	if err := os.WriteFile(algifAeadSysfsPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if avail, known := algifAeadAvailable("6.8.0-test", map[string]bool{"CONFIG_CRYPTO_USER_API_AEAD": false}); !known || !avail {
		t.Fatalf("loaded module must report available: avail=%v known=%v", avail, known)
	}
	if avail, known := algifAeadAvailable("", nil); !known || !avail {
		t.Fatalf("loaded module must report available without release: avail=%v known=%v", avail, known)
	}
}
