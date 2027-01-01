package linuxvuln

import (
	"runtime"
	"strings"
	"testing"
)

func mustEntry(t *testing.T, cve string) Entry {
	t.Helper()
	for _, e := range Catalog() {
		if e.CVE == cve {
			return e
		}
	}
	t.Fatalf("catalog entry %s not found", cve)
	return Entry{}
}

func hasReason(reasons []string, sub string) bool {
	for _, r := range reasons {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

func wantVerdict(t *testing.T, name string, e Entry, h HostInfo, want Verdict) []string {
	t.Helper()
	got, reasons := Evaluate(e, h)
	if got != want {
		t.Fatalf("%s: verdict = %q, want %q; reasons=%v", name, got, want, reasons)
	}
	return reasons
}

func wantReason(t *testing.T, name string, reasons []string, sub string) {
	t.Helper()
	if !hasReason(reasons, sub) {
		t.Fatalf("%s: expected a reason containing %q, got %v", name, sub, reasons)
	}
}

func rejectReason(t *testing.T, name string, reasons []string, sub string) {
	t.Helper()
	if hasReason(reasons, sub) {
		t.Fatalf("%s: did not expect a reason containing %q, got %v", name, sub, reasons)
	}
}

// --- 1086 ---------------------------------------------------------------

func host1086() HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: "amd64",
		KernelRelease: "6.5.0-25-generic",
		DistroID:      "ubuntu", DistroVersion: "23.10",
		GLIBCVersion: "2.38-1ubuntu6",
		Configs: map[string]bool{
			"CONFIG_USER_NS":                  true,
			"CONFIG_NF_TABLES":                true,
			"CONFIG_INIT_ON_ALLOC_DEFAULT_ON": false,
		},
		Features: map[string]bool{"unprivileged_userns": true},
	}
}

func TestEvaluate1086KernelWindow(t *testing.T) {
	e := mustEntry(t, "CVE-2024-1086")

	reasons := wantVerdict(t, "eligible ubuntu 23.10", e, host1086(), VerdictEligible)
	wantReason(t, "eligible notes", reasons, "risk_of_crash=true")
	wantReason(t, "eligible notes", reasons, "needs_reboot=true")
	wantReason(t, "eligible notes", reasons, "exploit reliability is rated high")

	// Microsoft-style marketing names aside: an Ubuntu 22.04 kernel just below
	// the vendor fix level is eligible even without INIT_ON_ALLOC data because
	// the excluded-config rule only applies to kernels >= 6.4.
	h := host1086()
	h.KernelRelease = "5.15.0-100-generic"
	h.DistroVersion = "22.04"
	h.GLIBCVersion = "2.35-0ubuntu3.8"
	h.Configs = map[string]bool{"CONFIG_USER_NS": true, "CONFIG_NF_TABLES": true}
	wantVerdict(t, "eligible ubuntu 22.04 below vendor fix", e, h, VerdictEligible)

	// Vendor-fixed Ubuntu kernels are ineligible.
	h = host1086()
	h.KernelRelease = "6.5.0-26-generic"
	reasons = wantVerdict(t, "fixed ubuntu 23.10", e, h, VerdictIneligible)
	wantReason(t, "fixed ubuntu 23.10", reasons, "vendor-fixed version 6.5.0-26")

	h = host1086()
	h.KernelRelease = "5.15.0-101-generic"
	h.DistroVersion = "22.04"
	reasons = wantVerdict(t, "fixed ubuntu 22.04", e, h, VerdictIneligible)
	wantReason(t, "fixed ubuntu 22.04", reasons, "vendor-fixed version 5.15.0-101")

	// Upstream stable branch fixes.
	for _, k := range []string{"5.15.149", "6.1.76", "6.6.15"} {
		h = host1086()
		h.KernelRelease = k
		reasons = wantVerdict(t, "upstream fixed "+k, e, h, VerdictIneligible)
		wantReason(t, "upstream fixed "+k, reasons, "upstream fixed release")
	}
	h = host1086()
	h.KernelRelease = "5.15.148"
	h.DistroVersion = "22.04"
	h.GLIBCVersion = "2.35-0ubuntu3.8"
	// 5.15.148 is below 5.15.149 (still vulnerable upstream) but is not an
	// Ubuntu 5.15.0-ABI kernel, so the Ubuntu fix threshold does not apply.
	wantVerdict(t, "upstream 5.15.148 still in window", e, h, VerdictEligible)

	// Outside the window.
	h = host1086()
	h.KernelRelease = "6.7.0-generic"
	reasons = wantVerdict(t, "above max", e, h, VerdictIneligible)
	wantReason(t, "above max", reasons, "above the maximum affected kernel 6.6")

	h = host1086()
	h.KernelRelease = "5.13.0"
	reasons = wantVerdict(t, "below min", e, h, VerdictIneligible)
	wantReason(t, "below min", reasons, "below the minimum affected kernel 5.14")
}

func TestEvaluate1086ConfigsAndFeatures(t *testing.T) {
	e := mustEntry(t, "CVE-2024-1086")

	// Excluded config enabled on a kernel >= 6.4 -> ineligible.
	h := host1086()
	h.Configs["CONFIG_INIT_ON_ALLOC_DEFAULT_ON"] = true
	reasons := wantVerdict(t, "init_on_alloc enabled", e, h, VerdictIneligible)
	wantReason(t, "init_on_alloc enabled", reasons, "CONFIG_INIT_ON_ALLOC_DEFAULT_ON")

	// Excluded config not reported -> unknown, not eligible.
	h = host1086()
	delete(h.Configs, "CONFIG_INIT_ON_ALLOC_DEFAULT_ON")
	reasons = wantVerdict(t, "init_on_alloc unknown", e, h, VerdictUnknown)
	wantReason(t, "init_on_alloc unknown", reasons, "CONFIG_INIT_ON_ALLOC_DEFAULT_ON")

	// Required config explicitly disabled -> ineligible.
	h = host1086()
	h.Configs["CONFIG_NF_TABLES"] = false
	reasons = wantVerdict(t, "nf_tables disabled", e, h, VerdictIneligible)
	wantReason(t, "nf_tables disabled", reasons, "required kernel config CONFIG_NF_TABLES is not enabled")

	// Required config missing (e.g. /proc/config.gz and /boot/config-* unreadable).
	h = host1086()
	delete(h.Configs, "CONFIG_NF_TABLES")
	reasons = wantVerdict(t, "nf_tables not reported", e, h, VerdictUnknown)
	wantReason(t, "nf_tables not reported", reasons, "CONFIG_NF_TABLES was not reported")

	h = host1086()
	h.Configs = nil
	wantVerdict(t, "no config info", e, h, VerdictUnknown)

	// Required feature explicitly absent -> ineligible.
	h = host1086()
	h.Features["unprivileged_userns"] = false
	reasons = wantVerdict(t, "userns feature absent", e, h, VerdictIneligible)
	wantReason(t, "userns feature absent", reasons, "required feature unprivileged_userns is reported absent")

	// Required feature not reported -> unknown.
	h = host1086()
	h.Features = nil
	reasons = wantVerdict(t, "userns feature unknown", e, h, VerdictUnknown)
	wantReason(t, "userns feature unknown", reasons, "required feature unprivileged_userns was not reported")
}

// --- 0847 ---------------------------------------------------------------

func TestEvaluate0847KernelWindow(t *testing.T) {
	e := mustEntry(t, "CVE-2022-0847")
	base := func(kernel string) HostInfo {
		return HostInfo{GOOS: "linux", GOARCH: "amd64", KernelRelease: kernel, DistroID: "ubuntu", DistroVersion: "21.10"}
	}

	reasons := wantVerdict(t, "0847 eligible ubuntu 21.10", e, base("5.13.0-34-generic"), VerdictEligible)
	wantReason(t, "0847 side effects", reasons, "side effect:")
	wantReason(t, "0847 side effects", reasons, "page cache")
	rejectReason(t, "0847 no crash risk", reasons, "risk_of_crash")

	// Vendor-fixed Ubuntu 21.10 kernel.
	reasons = wantVerdict(t, "0847 ubuntu 21.10 fixed", e, base("5.13.0-35-generic"), VerdictIneligible)
	wantReason(t, "0847 ubuntu 21.10 fixed", reasons, "vendor-fixed version 5.13.0-35")

	// Ubuntu 20.04 with the focal HWE 5.13 kernel is tracked by the same fix.
	h := base("5.13.0-34-generic")
	h.DistroVersion = "20.04"
	wantVerdict(t, "0847 ubuntu 20.04 HWE 5.13", e, h, VerdictEligible)
	h.KernelRelease = "5.13.0-35-generic"
	wantVerdict(t, "0847 ubuntu 20.04 HWE 5.13 fixed", e, h, VerdictIneligible)

	// A distro line that is not in the tested set stays unknown (backport
	// status cannot be confirmed from the release string).
	h = base("5.15.0-34-generic")
	h.DistroVersion = "22.04"
	reasons = wantVerdict(t, "0847 untested distro", e, h, VerdictUnknown)
	wantReason(t, "0847 untested distro", reasons, "not in the tested set")

	// Upstream stable branch fixes.
	for _, k := range []string{"5.16.11", "5.15.25", "5.10.102"} {
		h = base(k)
		reasons = wantVerdict(t, "0847 upstream fixed "+k, e, h, VerdictIneligible)
		wantReason(t, "0847 upstream fixed "+k, reasons, "upstream fixed release")
	}
	// Just below the fixes: the kernel window passes, so the missing distro
	// confirmation leaves the verdict at unknown.
	for _, k := range []string{"5.16.10", "5.15.24", "5.10.101", "5.8.0"} {
		h = HostInfo{GOOS: "linux", GOARCH: "amd64", KernelRelease: k}
		reasons = wantVerdict(t, "0847 pristine "+k, e, h, VerdictUnknown)
		wantReason(t, "0847 pristine "+k, reasons, "kernel "+k+" is inside the affected window")
	}

	// Outside the window.
	reasons = wantVerdict(t, "0847 above max", e, base("5.17.0"), VerdictIneligible)
	wantReason(t, "0847 above max", reasons, "above the maximum affected kernel 5.16")
	reasons = wantVerdict(t, "0847 below min", e, base("5.7.19"), VerdictIneligible)
	wantReason(t, "0847 below min", reasons, "below the minimum affected kernel 5.8")
}

// --- 4911 ---------------------------------------------------------------

func host4911(glibc, distroID, distroVersion string) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: "amd64",
		GLIBCVersion: glibc,
		DistroID:     distroID, DistroVersion: distroVersion,
		Features: map[string]bool{"suid_glibc_binary": true},
	}
}

func TestEvaluate4911GLIBCWindow(t *testing.T) {
	e := mustEntry(t, "CVE-2023-4911")

	reasons := wantVerdict(t, "4911 eligible ubuntu 22.04", e, host4911("2.35-0ubuntu3.3", "ubuntu", "22.04"), VerdictEligible)
	wantReason(t, "4911 reliability", reasons, "exploit reliability is rated medium")

	// Vendor-fixed glibc builds are ineligible.
	for _, tc := range []struct{ glibc, id, ver string }{
		{"2.35-0ubuntu3.4", "ubuntu", "22.04"},
		{"2.35-0ubuntu3.8", "ubuntu", "22.04"},
		{"2.37-0ubuntu2.1", "ubuntu", "23.04"},
		{"2.36-9+deb12u3", "debian", "12"},
		{"2.36-9+deb12u10", "debian", "12"},
		{"2.31-13+deb11u7", "debian", "11"},
	} {
		wantVerdict(t, "4911 fixed "+tc.id+" "+tc.ver+" "+tc.glibc, e, host4911(tc.glibc, tc.id, tc.ver), VerdictIneligible)
	}

	// Vulnerable distro builds.
	for _, tc := range []struct{ glibc, id, ver string }{
		{"2.37-0ubuntu2", "ubuntu", "23.04"},
		{"2.36-9+deb12u2", "debian", "12"},
		{"2.31-13+deb11u6", "debian", "11"},
	} {
		wantVerdict(t, "4911 eligible "+tc.id+" "+tc.ver+" "+tc.glibc, e, host4911(tc.glibc, tc.id, tc.ver), VerdictEligible)
	}

	// Upstream bounds.
	reasons = wantVerdict(t, "4911 above max", e, host4911("2.39-0ubuntu8", "ubuntu", "22.04"), VerdictIneligible)
	wantReason(t, "4911 above max", reasons, "above the maximum affected glibc 2.38")
	reasons = wantVerdict(t, "4911 below min", e, host4911("2.30-1", "ubuntu", "22.04"), VerdictIneligible)
	wantReason(t, "4911 below min", reasons, "below the minimum affected glibc 2.31")

	// Missing facts -> unknown.
	reasons = wantVerdict(t, "4911 no glibc", e, host4911("", "ubuntu", "22.04"), VerdictUnknown)
	wantReason(t, "4911 no glibc", reasons, "glibc version was not reported")

	reasons = wantVerdict(t, "4911 no distro", e, host4911("2.35-0ubuntu3.3", "", ""), VerdictUnknown)
	wantReason(t, "4911 no distro", reasons, "distro ID was not reported")

	reasons = wantVerdict(t, "4911 no distro version", e, host4911("2.35-0ubuntu3.3", "ubuntu", ""), VerdictUnknown)
	wantReason(t, "4911 no distro version", reasons, "distro version was not reported")

	reasons = wantVerdict(t, "4911 untested distro", e, host4911("2.37", "fedora", "38"), VerdictUnknown)
	wantReason(t, "4911 untested distro", reasons, "not in the tested set")

	// Features.
	h := host4911("2.35-0ubuntu3.3", "ubuntu", "22.04")
	h.Features["suid_glibc_binary"] = false
	reasons = wantVerdict(t, "4911 no suid binary", e, h, VerdictIneligible)
	wantReason(t, "4911 no suid binary", reasons, "required feature suid_glibc_binary is reported absent")

	h = host4911("2.35-0ubuntu3.3", "ubuntu", "22.04")
	h.Features = nil
	wantVerdict(t, "4911 feature unknown", e, h, VerdictUnknown)

	// Architecture.
	h = host4911("2.35-0ubuntu3.3", "ubuntu", "22.04")
	h.GOARCH = "arm64"
	reasons = wantVerdict(t, "4911 arm64 unsupported", e, h, VerdictIneligible)
	wantReason(t, "4911 arm64 unsupported", reasons, "arch arm64 is not in the supported set")
}

func TestEvaluateGLIBCFixedSeries(t *testing.T) {
	// Synthetic entry to exercise GLIBCFixed: only the 2.35 series is fixed at
	// 2.35-2; 2.36 hosts are unaffected by that threshold.
	e := Entry{ID: "TEST-GLIBC", GLIBCMin: "2.34", GLIBCMax: "2.38", GLIBCFixed: []string{"2.35-2"}}
	host := func(glibc string) HostInfo {
		return HostInfo{GOOS: "linux", GOARCH: "amd64", GLIBCVersion: glibc}
	}
	wantVerdict(t, "glibc fixed", e, host("2.35-2"), VerdictIneligible)
	wantVerdict(t, "glibc fixed newer revision", e, host("2.35-2ubuntu1"), VerdictIneligible)
	wantVerdict(t, "glibc below series fix", e, host("2.35-1"), VerdictEligible)
	wantVerdict(t, "glibc other series", e, host("2.36-1"), VerdictEligible)
}

// --- PwnKit 2021-4034 ------------------------------------------------------

func hostPwnKit(pkg, distroID, distroVersion, arch string) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: arch,
		DistroID: distroID, DistroVersion: distroVersion,
		Packages: map[string]string{"polkit": pkg},
		Features: map[string]bool{"pkexec_setuid": true},
	}
}

func TestEvaluate4034PackageAndFeatures(t *testing.T) {
	e := mustEntry(t, "CVE-2021-4034")

	reasons := wantVerdict(t, "pwnkit eligible amd64", e, hostPwnKit("0.105-26ubuntu1.1", "ubuntu", "20.04", "amd64"), VerdictEligible)
	wantReason(t, "pwnkit reliability", reasons, "exploit reliability is rated high")
	wantVerdict(t, "pwnkit eligible arm64", e, hostPwnKit("0.105-26ubuntu1.1", "ubuntu", "20.04", "arm64"), VerdictEligible)

	// Arch not covered by the built-in harness.
	reasons = wantVerdict(t, "pwnkit riscv64", e, hostPwnKit("0.105-26ubuntu1.1", "ubuntu", "20.04", "riscv64"), VerdictIneligible)
	wantReason(t, "pwnkit riscv64", reasons, "arch riscv64 is not in the supported set")

	// Vendor-fixed builds.
	for _, tc := range []struct{ pkg, id, ver string }{
		{"0.105-26ubuntu1.2", "ubuntu", "20.04"},
		{"0.105-26ubuntu1.5", "ubuntu", "20.04"},
		{"0.105-33", "ubuntu", "22.04"},
		{"0.105-31+deb11u1", "debian", "11"},
		{"0.120", "ubuntu", "20.04"},
	} {
		reasons = wantVerdict(t, "pwnkit fixed "+tc.pkg, e, hostPwnKit(tc.pkg, tc.id, tc.ver, "amd64"), VerdictIneligible)
		if tc.pkg == "0.120" {
			wantReason(t, "pwnkit upstream fixed", reasons, "fixed upstream version 0.120")
		}
	}

	// Debian 11 before the backport.
	wantVerdict(t, "pwnkit debian 11 vulnerable", e, hostPwnKit("0.105-31", "debian", "11", "amd64"), VerdictEligible)

	// Untested distro line (18.04) -> unknown even with a vulnerable version.
	reasons = wantVerdict(t, "pwnkit ubuntu 18.04 unknown", e, hostPwnKit("0.105-20ubuntu0.18.04.5", "ubuntu", "18.04", "amd64"), VerdictUnknown)
	wantReason(t, "pwnkit ubuntu 18.04 unknown", reasons, "not in the tested set")

	// Required feature: absent -> ineligible, unreported -> unknown.
	h := hostPwnKit("0.105-26ubuntu1.1", "ubuntu", "20.04", "amd64")
	h.Features["pkexec_setuid"] = false
	reasons = wantVerdict(t, "pwnkit no setuid", e, h, VerdictIneligible)
	wantReason(t, "pwnkit no setuid", reasons, "required feature pkexec_setuid is reported absent")

	h = hostPwnKit("0.105-26ubuntu1.1", "ubuntu", "20.04", "amd64")
	h.Features = nil
	reasons = wantVerdict(t, "pwnkit feature unknown", e, h, VerdictUnknown)
	wantReason(t, "pwnkit feature unknown", reasons, "required feature pkexec_setuid was not reported")

	// Missing package inventory -> unknown.
	h = hostPwnKit("0.105-26ubuntu1.1", "ubuntu", "20.04", "amd64")
	h.Packages = nil
	reasons = wantVerdict(t, "pwnkit package unknown", e, h, VerdictUnknown)
	wantReason(t, "pwnkit package unknown", reasons, "package polkit version was not reported")
}

// --- sudo 2019-14287 -------------------------------------------------------

func hostSudo14287(pkg, distroID, distroVersion string, rule bool) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: "arm64",
		DistroID: distroID, DistroVersion: distroVersion,
		Packages: map[string]string{"sudo": pkg},
		Features: map[string]bool{"sudoers_allow_all_except_root": rule},
	}
}

func TestEvaluate14287SudoRule(t *testing.T) {
	e := mustEntry(t, "CVE-2019-14287")

	// Arch-independent userland entry: arm64 passes the arch gate.
	reasons := wantVerdict(t, "14287 eligible", e, hostSudo14287("1.8.21p2-3ubuntu1", "ubuntu", "18.04", true), VerdictEligible)
	wantReason(t, "14287 side effect", reasons, "side effect:")

	// sudoers rule reported absent -> ineligible; not reported -> unknown.
	reasons = wantVerdict(t, "14287 rule absent", e, hostSudo14287("1.8.21p2-3ubuntu1", "ubuntu", "18.04", false), VerdictIneligible)
	wantReason(t, "14287 rule absent", reasons, "required feature sudoers_allow_all_except_root is reported absent")

	h := hostSudo14287("1.8.21p2-3ubuntu1", "ubuntu", "18.04", true)
	delete(h.Features, "sudoers_allow_all_except_root")
	reasons = wantVerdict(t, "14287 rule not reported", e, h, VerdictUnknown)
	wantReason(t, "14287 rule not reported", reasons, "required feature sudoers_allow_all_except_root was not reported")

	// Fixed upstream versions.
	for _, pkg := range []string{"1.8.28", "1.8.28p1", "1.8.31-1ubuntu1", "1.9.9", "1.9.15p5-3ubuntu5"} {
		reasons = wantVerdict(t, "14287 fixed upgrade "+pkg, e, hostSudo14287(pkg, "ubuntu", "18.04", true), VerdictIneligible)
		wantReason(t, "14287 fixed upgrade "+pkg, reasons, "fixed upstream version 1.8.28")
	}

	// Vendor-fixed bionic build.
	reasons = wantVerdict(t, "14287 bionic fixed", e, hostSudo14287("1.8.21p2-3ubuntu1.1", "ubuntu", "18.04", true), VerdictIneligible)
	wantReason(t, "14287 bionic fixed", reasons, "vendor-fixed version 1.8.21p2-3ubuntu1.1")

	// Ubuntu 16.04 vulnerable build.
	wantVerdict(t, "14287 xenial vulnerable", e, hostSudo14287("1.8.16-0ubuntu1.7", "ubuntu", "16.04", true), VerdictEligible)
	wantVerdict(t, "14287 xenial fixed", e, hostSudo14287("1.8.16-0ubuntu1.8", "ubuntu", "16.04", true), VerdictIneligible)

	// Untested distro -> unknown.
	reasons = wantVerdict(t, "14287 debian 10 unknown", e, hostSudo14287("1.8.27-1+deb10u1", "debian", "10", true), VerdictUnknown)
	wantReason(t, "14287 debian 10 unknown", reasons, "not in the tested set")

	// Missing inventory -> unknown.
	h = hostSudo14287("1.8.21p2-3ubuntu1", "ubuntu", "18.04", true)
	h.Packages = nil
	reasons = wantVerdict(t, "14287 inventory missing", e, h, VerdictUnknown)
	wantReason(t, "14287 inventory missing", reasons, "package sudo version was not reported")
}

// --- sudo 2025-32463 -------------------------------------------------------

func hostSudo32463(pkg, distroID, distroVersion string, chroot bool) HostInfo {
	return HostInfo{
		GOOS: "linux", GOARCH: "amd64",
		DistroID: distroID, DistroVersion: distroVersion,
		Packages: map[string]string{"sudo": pkg},
		Features: map[string]bool{"sudoers_allows_chroot": chroot},
	}
}

func TestEvaluate32463SudoChroot(t *testing.T) {
	e := mustEntry(t, "CVE-2025-32463")

	wantVerdict(t, "32463 eligible ubuntu 24.04", e, hostSudo32463("1.9.15p5-3ubuntu5", "ubuntu", "24.04", true), VerdictEligible)
	// Upstream 1.9.17 (before 1.9.17p1) is vulnerable.
	wantVerdict(t, "32463 eligible 1.9.17", e, hostSudo32463("1.9.17", "ubuntu", "24.04", true), VerdictEligible)

	// Vendor-fixed and upstream-fixed builds.
	reasons := wantVerdict(t, "32463 ubuntu fixed", e, hostSudo32463("1.9.15p5-3ubuntu5.24.04.1", "ubuntu", "24.04", true), VerdictIneligible)
	wantReason(t, "32463 ubuntu fixed", reasons, "vendor-fixed version 1.9.15p5-3ubuntu5.24.04.1")
	for _, pkg := range []string{"1.9.17p1", "1.9.17p1-1", "1.9.18", "1.9.20-1"} {
		reasons = wantVerdict(t, "32463 upstream fixed "+pkg, e, hostSudo32463(pkg, "ubuntu", "24.04", true), VerdictIneligible)
		wantReason(t, "32463 upstream fixed "+pkg, reasons, "fixed upstream version 1.9.17p1")
	}

	// Older sudo without the --chroot feature (Ubuntu 22.04).
	reasons = wantVerdict(t, "32463 ubuntu 22.04 not affected", e, hostSudo32463("1.9.9-1ubuntu2", "ubuntu", "22.04", true), VerdictIneligible)
	wantReason(t, "32463 ubuntu 22.04 not affected", reasons, "below the minimum affected version 1.9.14")

	// Missing sudoers confirmation -> unknown; absent -> ineligible.
	h := hostSudo32463("1.9.15p5-3ubuntu5", "ubuntu", "24.04", true)
	delete(h.Features, "sudoers_allows_chroot")
	reasons = wantVerdict(t, "32463 sudoers unknown", e, h, VerdictUnknown)
	wantReason(t, "32463 sudoers unknown", reasons, "required feature sudoers_allows_chroot was not reported")

	reasons = wantVerdict(t, "32463 sudoers absent", e, hostSudo32463("1.9.15p5-3ubuntu5", "ubuntu", "24.04", false), VerdictIneligible)
	wantReason(t, "32463 sudoers absent", reasons, "required feature sudoers_allows_chroot is reported absent")

	// Untested distro line -> unknown.
	reasons = wantVerdict(t, "32463 ubuntu 24.10 unknown", e, hostSudo32463("1.9.15p5-3ubuntu7", "ubuntu", "24.10", true), VerdictUnknown)
	wantReason(t, "32463 ubuntu 24.10 unknown", reasons, "not in the tested set")
}

// --- 0386 / 0582 / 32233 ---------------------------------------------------

func TestEvaluateOverlayFS0386(t *testing.T) {
	e := mustEntry(t, "CVE-2023-0386")
	host := func(kernel string) HostInfo {
		return HostInfo{
			GOOS: "linux", GOARCH: "amd64", KernelRelease: kernel,
			DistroID: "ubuntu", DistroVersion: "22.04",
			Configs:  map[string]bool{"CONFIG_USER_NS": true, "CONFIG_OVERLAY_FS": true},
			Features: map[string]bool{"unprivileged_userns": true, "fuse": true},
		}
	}
	wantVerdict(t, "0386 eligible", e, host("5.15.0-69-generic"), VerdictEligible)
	reasons := wantVerdict(t, "0386 ubuntu fixed", e, host("5.15.0-70-generic"), VerdictIneligible)
	wantReason(t, "0386 ubuntu fixed", reasons, "vendor-fixed version 5.15.0-70")
	// Upstream stable fixes: 6.1.9 and 6.2 (mainline).
	wantVerdict(t, "0386 6.1.9 fixed", e, host("6.1.9"), VerdictIneligible)
	wantVerdict(t, "0386 6.2 fixed", e, host("6.2.0-generic"), VerdictIneligible)
	// 6.1.8 is still inside the window; without distro identification the
	// backport status stays unknown.
	h618 := host("6.1.8")
	h618.DistroID, h618.DistroVersion = "", ""
	reasons = wantVerdict(t, "0386 6.1.8 unknown", e, h618, VerdictUnknown)
	wantReason(t, "0386 6.1.8 unknown", reasons, "distro ID was not reported")
	reasons = wantVerdict(t, "0386 6.3 above window", e, host("6.3.0"), VerdictIneligible)
	wantReason(t, "0386 6.3 above window", reasons, "above the maximum affected kernel 6.2")

	h := host("5.15.0-69-generic")
	h.Features["fuse"] = false
	reasons = wantVerdict(t, "0386 no fuse", e, h, VerdictIneligible)
	wantReason(t, "0386 no fuse", reasons, "required feature fuse is reported absent")

	h = host("5.15.0-69-generic")
	delete(h.Configs, "CONFIG_OVERLAY_FS")
	reasons = wantVerdict(t, "0386 overlay config unknown", e, h, VerdictUnknown)
	wantReason(t, "0386 overlay config unknown", reasons, "CONFIG_OVERLAY_FS was not reported")
}

func TestEvaluateIoUring0582(t *testing.T) {
	e := mustEntry(t, "CVE-2024-0582")
	host := func(kernel string) HostInfo {
		return HostInfo{
			GOOS: "linux", GOARCH: "amd64", KernelRelease: kernel,
			DistroID: "ubuntu", DistroVersion: "23.10",
			Configs:  map[string]bool{"CONFIG_IO_URING": true},
			Features: map[string]bool{"io_uring_enabled": true},
		}
	}
	reasons := wantVerdict(t, "0582 eligible", e, host("6.5.0-20-generic"), VerdictEligible)
	wantReason(t, "0582 notes", reasons, "risk_of_crash=true")

	reasons = wantVerdict(t, "0582 ubuntu fixed", e, host("6.5.0-21-generic"), VerdictIneligible)
	wantReason(t, "0582 ubuntu fixed", reasons, "vendor-fixed version 6.5.0-21")

	reasons = wantVerdict(t, "0582 upstream fixed", e, host("6.6.5"), VerdictIneligible)
	wantReason(t, "0582 upstream fixed", reasons, "upstream fixed release 6.6.5")

	reasons = wantVerdict(t, "0582 below min", e, host("6.3.0"), VerdictIneligible)
	wantReason(t, "0582 below min", reasons, "below the minimum affected kernel 6.4")

	reasons = wantVerdict(t, "0582 above max", e, host("6.7.0"), VerdictIneligible)
	wantReason(t, "0582 above max", reasons, "above the maximum affected kernel 6.6.4")

	h := host("6.5.0-20-generic")
	h.Features["io_uring_enabled"] = false
	reasons = wantVerdict(t, "0582 io_uring disabled", e, h, VerdictIneligible)
	wantReason(t, "0582 io_uring disabled", reasons, "required feature io_uring_enabled is reported absent")
}

func TestEvaluateNfTables32233(t *testing.T) {
	e := mustEntry(t, "CVE-2023-32233")
	host := func(kernel string) HostInfo {
		return HostInfo{
			GOOS: "linux", GOARCH: "amd64", KernelRelease: kernel,
			DistroID: "ubuntu", DistroVersion: "22.04",
			Configs:  map[string]bool{"CONFIG_USER_NS": true, "CONFIG_NF_TABLES": true},
			Features: map[string]bool{"unprivileged_userns": true},
		}
	}
	wantVerdict(t, "32233 eligible", e, host("5.15.0-72-generic"), VerdictEligible)
	reasons := wantVerdict(t, "32233 ubuntu fixed", e, host("5.15.0-73-generic"), VerdictIneligible)
	wantReason(t, "32233 ubuntu fixed", reasons, "vendor-fixed version 5.15.0-73")
	wantVerdict(t, "32233 6.3.2 fixed", e, host("6.3.2"), VerdictIneligible)
	reasons = wantVerdict(t, "32233 above 6.3.1", e, host("6.4.0"), VerdictIneligible)
	wantReason(t, "32233 above 6.3.1", reasons, "above the maximum affected kernel 6.3.1")
}

// --- arch / OS --------------------------------------------------------------

func TestEvaluateArchAndOS(t *testing.T) {
	e := mustEntry(t, "CVE-2022-0847")

	h := HostInfo{GOOS: "linux", GOARCH: "arm64", KernelRelease: "5.15.0-34-generic", DistroID: "ubuntu", DistroVersion: "21.10"}
	reasons := wantVerdict(t, "0847 arm64", e, h, VerdictIneligible)
	wantReason(t, "0847 arm64", reasons, "arch arm64 is not in the supported set [amd64]")

	h.GOARCH = ""
	reasons = wantVerdict(t, "0847 arch missing", e, h, VerdictUnknown)
	wantReason(t, "0847 arch missing", reasons, "host GOARCH was not reported")

	h = HostInfo{GOOS: "darwin", GOARCH: "amd64", KernelRelease: "5.15.0-34-generic", DistroID: "ubuntu", DistroVersion: "21.10"}
	reasons = wantVerdict(t, "0847 darwin", e, h, VerdictIneligible)
	wantReason(t, "0847 darwin", reasons, `host GOOS "darwin" is not linux`)

	h.GOOS = ""
	reasons = wantVerdict(t, "0847 goos missing", e, h, VerdictUnknown)
	wantReason(t, "0847 goos missing", reasons, "host GOOS was not reported")
}

// --- remote / inventory entries stay ungated --------------------------------

func TestEvaluateUngatedEntries(t *testing.T) {
	host := HostInfo{
		GOOS: "linux", GOARCH: "amd64", KernelRelease: "5.15.0-100-generic",
		DistroID: "ubuntu", DistroVersion: "22.04", GLIBCVersion: "2.35-0ubuntu3.8",
		Configs:  map[string]bool{"CONFIG_USER_NS": true},
		Features: map[string]bool{"unprivileged_userns": true},
	}
	for _, cve := range []string{"CVE-2024-6387", "CVE-2024-3094", "CVE-2022-0543", "CVE-2019-15107", "CVE-2011-2523"} {
		e := mustEntry(t, cve)
		if e.Gated() {
			t.Fatalf("%s should not carry structured local-privesc gates", cve)
		}
		reasons := wantVerdict(t, cve+" ungated", e, host, VerdictUnknown)
		wantReason(t, cve+" ungated", reasons, "no structured eligibility metadata")
	}

	// Original catalog semantics are untouched.
	e6387 := mustEntry(t, "CVE-2024-6387")
	if !e6387.RemoteService || e6387.LocalPrivesc || e6387.ExploitSupport == "" {
		t.Fatalf("CVE-2024-6387 semantics changed: %+v", e6387)
	}
	e3094 := mustEntry(t, "CVE-2024-3094")
	if e3094.RemoteService || e3094.LocalPrivesc || e3094.ExploitSupport == "" {
		t.Fatalf("CVE-2024-3094 semantics changed: %+v", e3094)
	}
	e0847 := mustEntry(t, "CVE-2022-0847")
	if !e0847.LocalPrivesc || !strings.Contains(e0847.ExploitSupport, "builtin-linux-amd64-dirtypipe-suid-elf") {
		t.Fatalf("CVE-2022-0847 semantics changed: %+v", e0847)
	}
	// 14 original entries + CVE-2021-3156 (sudo Baron Samedit),
	// CVE-2025-32462 (sudo --host) and CVE-2026-31431 (CopyFail).
	if got, want := len(Catalog()), 17; got != want {
		t.Fatalf("catalog entry count changed: got %d, want %d", got, want)
	}
}

// --- catalog metadata --------------------------------------------------------

func TestCatalogStructuredMetadata(t *testing.T) {
	e1086 := mustEntry(t, "CVE-2024-1086")
	if !e1086.Gated() || !e1086.RiskOfCrash || !e1086.NeedsReboot || e1086.NeedsRoot {
		t.Fatalf("1086 gate flags wrong: %+v", e1086)
	}
	if !containsFold(e1086.ExcludedConfig, "CONFIG_INIT_ON_ALLOC_DEFAULT_ON") || !containsFold(e1086.RequiredConfig, "CONFIG_USER_NS") || !containsFold(e1086.RequiredConfig, "CONFIG_NF_TABLES") {
		t.Fatalf("1086 config gates wrong: required=%v excluded=%v", e1086.RequiredConfig, e1086.ExcludedConfig)
	}
	if e1086.KernelMin != "5.14" || e1086.KernelMax != "6.6" {
		t.Fatalf("1086 kernel window wrong: %q..%q", e1086.KernelMin, e1086.KernelMax)
	}

	e0847 := mustEntry(t, "CVE-2022-0847")
	if !e0847.Gated() || e0847.RiskOfCrash || e0847.NeedsRoot {
		t.Fatalf("0847 gate flags wrong: %+v", e0847)
	}
	if !strings.Contains(strings.Join(e0847.SideEffects, " | "), "page cache") || !strings.Contains(strings.Join(e0847.SideEffects, " | "), "SUID") {
		t.Fatalf("0847 side effects should mention SUID page cache: %v", e0847.SideEffects)
	}

	e4034 := mustEntry(t, "CVE-2021-4034")
	if !containsFold(e4034.Arch, "amd64") || !containsFold(e4034.Arch, "arm64") || !containsFold(e4034.RequiredFeatures, "pkexec_setuid") {
		t.Fatalf("4034 gates wrong: %+v", e4034)
	}
	e14287 := mustEntry(t, "CVE-2019-14287")
	if e14287.Package != "sudo" || !containsFold(e14287.RequiredFeatures, "sudoers_allow_all_except_root") {
		t.Fatalf("14287 gates wrong: %+v", e14287)
	}
	e4911 := mustEntry(t, "CVE-2023-4911")
	if e4911.GLIBCMin != "2.31" || e4911.GLIBCMax != "2.38" || len(e4911.TestedDistros) == 0 {
		t.Fatalf("4911 glibc gates wrong: %+v", e4911)
	}
	for _, e := range Catalog() {
		if e.LocalPrivesc && !e.Gated() {
			t.Fatalf("%s is a local privesc entry without structured gates", e.CVE)
		}
	}
}

// --- version helpers ----------------------------------------------------------

func TestCompareBound(t *testing.T) {
	cases := []struct {
		host, bound string
		want        int
	}{
		{"5.16.11", "5.16.11", 0},
		{"5.16.12", "5.16.11", 1},
		{"5.16.10", "5.16.11", -1},
		{"5.16.5", "5.16", 0}, // series-prefix max accepts every 5.16.x
		{"5.17.0", "5.16", 1},
		{"5.7.19", "5.8", -1},
		{"5.8.0", "5.8", 0},
		{"5.15.0-100-generic", "5.15.0-101", -1},
		{"5.15.0-101-generic", "5.15.0-101", 0},
		{"6.5.0-26-generic", "6.5.0-26", 0},
		{"5.15.148", "5.15.149", -1},
		{"1.8.28", "1.8.28", 0},
		{"1.8.28p1", "1.8.28", 0},
		{"1.8.27p2", "1.8.28", -1},
		{"2.36-9+deb12u10", "2.36-9+deb12u3", 1},
		{"2.36-9+deb12u2", "2.36-9+deb12u3", -1},
		{"2.35", "2.35-0ubuntu3.4", -1},
		{"2.35-0ubuntu3.4", "2.35-0ubuntu3.4", 0},
		{"2.35-0ubuntu3.8", "2.35-0ubuntu3.4", 1},
		{"1.9.15p5-3ubuntu5", "1.9.15p5-3ubuntu5.24.04.1", -1},
		{"1.9.17p1-1", "1.9.17p1", 0},
		{"0.105-26ubuntu1.1", "0.105-26ubuntu1.2", -1},
		{"0.105-33", "0.120", -1},
		{"0.120", "0.120", 0},
		{"122-3", "0.120", 1},
		{"1.9.17", "1.9.17p1", -1},
	}
	for _, tc := range cases {
		if got := compareBound(tc.host, tc.bound); got != tc.want {
			t.Errorf("compareBound(%q, %q) = %d, want %d", tc.host, tc.bound, got, tc.want)
		}
	}
}

func TestSameMajorMinorAndUpstreamPrefix(t *testing.T) {
	if !sameMajorMinor("5.15.0-100-generic", "5.15.25") {
		t.Error("5.15.0-100-generic should share the 5.15 series with 5.15.25")
	}
	if sameMajorMinor("5.15.0-100-generic", "6.1.76") {
		t.Error("5.15 and 6.1 are different kernel series")
	}
	if !sameMajorMinor("2.35-0ubuntu3.8", "2.35-0ubuntu3.4") {
		t.Error("2.35-0ubuntu3.8 should share the 2.35 series with 2.35-0ubuntu3.4")
	}

	if !sameUpstreamPrefix("5.15.0-100-generic", "5.15.0-101") {
		t.Error("Ubuntu 5.15.0-ABI kernels share the 5.15.0 upstream prefix")
	}
	if sameUpstreamPrefix("5.15.148", "5.15.0-101") {
		t.Error("upstream 5.15.148 must not match the Ubuntu 5.15.0-ABI threshold")
	}
	if !sameUpstreamPrefix("2.35-0ubuntu3.8", "2.35-0ubuntu3.4") {
		t.Error("2.35-0ubuntu3.x should match the 2.35 Ubuntu threshold")
	}
	if sameUpstreamPrefix("2.36-9+deb12u1", "2.35-0ubuntu3.4") {
		t.Error("2.36 must not match the 2.35 Ubuntu threshold")
	}
	if !sameUpstreamPrefix("1.9.15p5-3ubuntu5", "1.9.15p5-3ubuntu5.24.04.1") {
		t.Error("1.9.15p5-3ubuntu5* should match its own vendor threshold")
	}
	if sameUpstreamPrefix("1.9.16p2-3ubuntu1", "1.9.15p5-3ubuntu5.24.04.1") {
		t.Error("1.9.16p2 must not match the 1.9.15p5 vendor threshold")
	}
	if sameUpstreamPrefix("1.8.27-1ubuntu1", "1.8.28") {
		t.Error("distinct upstream releases must not share a vendor prefix")
	}
}

func TestParseGLIBCVersion(t *testing.T) {
	cases := []struct{ out, want string }{
		{"ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35\nCopyright (C) 2022 Free Software Foundation, Inc.\n", "2.35-0ubuntu3.8"},
		{"ldd (Debian GLIBC 2.36-9+deb12u7) 2.36\n", "2.36-9+deb12u7"},
		{"ldd (GNU libc) 2.38\n", "2.38"},
		{"GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.8) stable release version 2.35.\n", "2.35-0ubuntu3.8"},
		{"GNU C Library (GNU libc) stable release version 2.38.\n", "2.38"},
		{"GNU C Library (GNU libc) stable release version 2.39.\n", "2.39"},
		{"ldd: command not found\n", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := parseGLIBCVersion(tc.out); got != tc.want {
			t.Errorf("parseGLIBCVersion(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func TestCurrentHostSmoke(t *testing.T) {
	h := CurrentHost()
	if h.GOOS != runtime.GOOS || h.GOARCH != runtime.GOARCH {
		t.Fatalf("CurrentHost GOOS/GOARCH = %q/%q, want %q/%q", h.GOOS, h.GOARCH, runtime.GOOS, runtime.GOARCH)
	}
	if runtime.GOOS != "linux" {
		if h.KernelRelease != "" || h.DistroID != "" || h.DistroVersion != "" || h.GLIBCVersion != "" || h.Configs != nil || h.Features != nil || h.Packages != nil {
			t.Fatalf("non-linux CurrentHost must only report the runtime platform: %+v", h)
		}
		return
	}
	if h.KernelRelease == "" {
		t.Fatal("linux CurrentHost returned an empty kernel release (/proc/sys/kernel/osrelease unreadable?)")
	}
	if h.Features == nil {
		t.Fatal("linux CurrentHost returned no probed feature map")
	}
	// The gate must accept whatever CurrentHost collects without panicking and
	// produce a well-formed verdict for every catalog entry.
	for _, e := range Catalog() {
		v, reasons := Evaluate(e, h)
		if v != VerdictEligible && v != VerdictIneligible && v != VerdictUnknown {
			t.Fatalf("%s: invalid verdict %q", e.CVE, v)
		}
		if v != VerdictEligible && len(reasons) == 0 {
			t.Fatalf("%s: %s verdict without reasons", e.CVE, v)
		}
	}
}
