// Package linuxvuln is the structured catalog of recent Linux vulnerability
// research used by Atomic-Lab's lab-only detection modules.
package linuxvuln

// Entry is one researched Linux vulnerability candidate. It is metadata and
// detection guidance only; it does not contain exploit payloads.
type Entry struct {
	ID             string   `json:"id"`
	CVE            string   `json:"cve"`
	Name           string   `json:"name"`
	Year           int      `json:"year"`
	Component      string   `json:"component"`
	Category       string   `json:"category"` // kernel-lpe, userland-lpe, remote-service, supply-chain
	Affected       string   `json:"affected"`
	Preconditions  string   `json:"preconditions"`
	Confidence     string   `json:"confidence"` // high, medium, low
	LocalPrivesc   bool     `json:"local_privesc"`
	RemoteService  bool     `json:"remote_service"`
	LabOnly        bool     `json:"lab_only"`
	Sources        []string `json:"sources"`
	ExploitSupport string   `json:"exploit_support"`

	// Structured, optional eligibility gates (check-only metadata). They feed
	// Evaluate/HostInfo and never change LocalPrivesc, RemoteService or
	// ExploitSupport semantics. Every field is omitted from JSON when empty, so
	// existing callers that only read the original fields are unaffected.
	//
	// Version strings are compared with a natural-order comparator: a bound
	// with fewer segments covers all extensions (KernelMax "5.16" accepts
	// 5.16.11), vendor suffixes are significant ("5.15.0-101-generic" >=
	// "5.15.0-101") and "~" sorts lowest.
	Arch                    []string            `json:"arch,omitempty"`                       // supported GOARCH values, e.g. ["amd64"]
	KernelMin               string              `json:"kernel_min,omitempty"`                 // inclusive minimum affected kernel release
	KernelMax               string              `json:"kernel_max,omitempty"`                 // inclusive maximum affected kernel release (series prefix such as "5.16" accepted)
	KernelFixed             []string            `json:"kernel_fixed,omitempty"`               // upstream fixed releases; each applies only to hosts on the same major.minor series
	GLIBCMin                string              `json:"glibc_min,omitempty"`                  // inclusive minimum affected glibc version
	GLIBCMax                string              `json:"glibc_max,omitempty"`                  // inclusive maximum affected glibc version
	GLIBCFixed              []string            `json:"glibc_fixed,omitempty"`                // upstream fixed glibc versions; each applies only to the same major.minor series
	Package                 string              `json:"package,omitempty"`                    // HostInfo.Packages key for the package version window ("sudo", "polkit")
	PackageMin              string              `json:"package_min,omitempty"`                // inclusive minimum affected package version
	PackageMax              string              `json:"package_max,omitempty"`                // inclusive maximum affected package version
	PackageFixed            []string            `json:"package_fixed,omitempty"`              // upstream fixed package versions; monotonic (host >= threshold is fixed)
	RequiredConfig          []string            `json:"required_config,omitempty"`            // kernel CONFIG_* options that must be enabled
	ExcludedConfig          []string            `json:"excluded_config,omitempty"`            // kernel CONFIG_* options that must be disabled
	ExcludedConfigMinKernel string              `json:"excluded_config_min_kernel,omitempty"` // ExcludedConfig is only evaluated for hosts at/above this kernel release
	RequiredFeatures        []string            `json:"required_features,omitempty"`          // HostInfo.Features keys that must be reported true
	TestedDistros           []string            `json:"tested_distros,omitempty"`             // "<distro-id> <version>" lines; hosts outside the set yield "unknown"
	DistroFixes             map[string][]string `json:"distro_fixes,omitempty"`               // vendor backport fixes keyed by "<distro-id> <version>", compared against the entry's primary version source
	SideEffects             []string            `json:"side_effects,omitempty"`               // operator-facing effects of a real run
	Reliability             string              `json:"reliability,omitempty"`                // expected exploit reliability: high, medium, low
	RiskOfCrash             bool                `json:"risk_of_crash,omitempty"`              // failed attempts may crash or panic the host
	NeedsReboot             bool                `json:"needs_reboot,omitempty"`               // reboot the lab VM after a run
	NeedsRoot               bool                `json:"needs_root,omitempty"`                 // requires an existing root context (false for every LPE entry here)
}

func supportFor(id string) string {
	switch id {
	case "CVE-2022-0847":
		return "builtin-linux-amd64-dirtypipe-suid-elf harness in the default agent (EnablePrivescRun=true required; real VM verification pending); external harness supported"
	case "CVE-2021-4034":
		return "builtin-pwnkit-gconv-path harness (linux/amd64 + linux/arm64; embedded gconv module triggers real pkexec argc==0 exploit; EnablePrivescRun=true required; real VM verification pending)"
	case "CVE-2019-14287":
		return "builtin-sudo-uid-minus-one harness (all Linux arches; real `sudo -n -u#-1` attempt; requires vulnerable sudo + matching sudoers rule; EnablePrivescRun=true required; real VM verification pending)"
	case "CVE-2024-6387":
		return "detection-only banner candidate; external harness required for RCE"
	case "CVE-2024-3094":
		return "inventory-only; supply-chain backdoor, not an exploit plugin"
	case "CVE-2022-0543":
		return "exploit plugin V-22-redis-lua-sandbox (EVAL package.loadlib check + io.popen shell executor; mock-tested; real VM verification pending)"
	case "CVE-2019-15107":
		return "exploit plugin V-23-webmin-15107 (expired-password command injection check + HTTP shell executor; mock/TLS-tested; real VM verification pending)"
	case "CVE-2011-2523":
		return "exploit plugin V-24-vsftpd-234-backdoor (banner check + smiley trigger + TCP 6200 shell executor; mock-tested; real VM verification pending)"
	default:
		return "external-harness-required (PrivescHarnessDir/<CVE>); no built-in exploit"
	}
}

// Catalog returns the curated recent Linux CVE catalog (2022-2025).
func Catalog() []Entry {
	entries := []Entry{
		{
			ID: "CVE-2024-1086", CVE: "CVE-2024-1086", Name: "netfilter nf_tables use-after-free/double-free", Year: 2024,
			Component: "Linux kernel netfilter nf_tables", Category: "kernel-lpe",
			Affected:      "Vendor kernel fix status must be checked; Ubuntu 22.04/20.04/18.04 fixed in later kernel packages",
			Preconditions: "Local unprivileged user; CONFIG_USER_NS + CONFIG_NF_TABLES; userns can be disabled as mitigation",
			Confidence:    "medium", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://ubuntu.com/security/CVE-2024-1086", "https://nvd.nist.gov/vuln/detail/CVE-2024-1086"},
			// Public exploit: v5.14-v6.6 inclusive, excluding patched stable
			// branches 5.15.149+/6.1.76+/6.6.15+; tested on x64 only. Does not
			// work on v6.4+ kernels built with CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y.
			Arch:                    []string{"amd64"},
			KernelMin:               "5.14",
			KernelMax:               "6.6",
			KernelFixed:             []string{"5.15.149", "6.1.76", "6.6.15"},
			RequiredConfig:          []string{"CONFIG_USER_NS", "CONFIG_NF_TABLES"},
			ExcludedConfig:          []string{"CONFIG_INIT_ON_ALLOC_DEFAULT_ON"},
			ExcludedConfigMinKernel: "6.4",
			RequiredFeatures:        []string{"unprivileged_userns"},
			TestedDistros:           []string{"ubuntu 22.04", "ubuntu 23.10"},
			DistroFixes: map[string][]string{
				"ubuntu 22.04": {"5.15.0-101"}, // USN-6686-1: linux 5.15.0-101.111
				"ubuntu 23.10": {"6.5.0-26"},   // USN-6686-1: linux 6.5.0-26.26
			},
			SideEffects: []string{
				"public exploit intentionally leaves the kernel in a state that panics the host after the root shell is obtained",
				"requires unprivileged user namespaces and nf_tables; disabling unprivileged userns is a documented mitigation",
				"very unstable on hosts with active WiFi adapters/network load",
			},
			Reliability: "high", RiskOfCrash: true, NeedsReboot: true,
		},
		{
			ID: "CVE-2023-32233", CVE: "CVE-2023-32233", Name: "nf_tables anonymous set use-after-free", Year: 2023,
			Component: "Linux kernel netfilter nf_tables", Category: "kernel-lpe",
			Affected:      "Linux kernel through 6.3.1 (distro backports may differ)",
			Preconditions: "Local unprivileged user; nf_tables batch anonymous set handling",
			Confidence:    "low", LocalPrivesc: true, LabOnly: true,
			Sources:          []string{"https://security-tracker.debian.org/tracker/CVE-2023-32233"},
			Arch:             []string{"amd64"},
			KernelMin:        "5.0",
			KernelMax:        "6.3.1",
			KernelFixed:      []string{"6.3.2"}, // upstream fix landed in 6.3.2 (older stable branches not enumerated yet)
			RequiredConfig:   []string{"CONFIG_USER_NS", "CONFIG_NF_TABLES"},
			RequiredFeatures: []string{"unprivileged_userns"},
			TestedDistros:    []string{"ubuntu 22.04"},
			DistroFixes: map[string][]string{
				"ubuntu 22.04": {"5.15.0-73"}, // Ubuntu: fixed in 5.15.0-73.80
			},
			SideEffects: []string{"requires unprivileged user namespaces and nftables; disabling unprivileged userns is a documented mitigation"},
			Reliability: "medium",
		},
		{
			ID: "CVE-2023-0386", CVE: "CVE-2023-0386", Name: "OverlayFS capability copy-up uid mapping", Year: 2023,
			Component: "Linux kernel OverlayFS", Category: "kernel-lpe",
			Affected:      "Ubuntu 22.04 fixed in 5.15.0-70.77; 22.10 fixed in 5.19.0-41.42",
			Preconditions: "Local user; OverlayFS/userns-capable environment; CVSS 7.8",
			Confidence:    "low", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://ubuntu.com/security/CVE-2023-0386"},
			// Upstream fix released in 6.2-rc6 (included in 6.2 and stable 6.1.9).
			Arch:             []string{"amd64"},
			KernelMax:        "6.2",
			KernelFixed:      []string{"6.1.9", "6.2"},
			RequiredConfig:   []string{"CONFIG_USER_NS", "CONFIG_OVERLAY_FS"},
			RequiredFeatures: []string{"unprivileged_userns", "fuse"},
			TestedDistros:    []string{"ubuntu 22.04"},
			DistroFixes: map[string][]string{
				"ubuntu 22.04": {"5.15.0-70"}, // Ubuntu: fixed in 5.15.0-70.77
			},
			SideEffects: []string{"creates overlay mounts and files in user-writable directories; requires FUSE (fusermount) to craft a capability-bearing file"},
			Reliability: "medium",
		},
		{
			ID: "CVE-2021-4034", CVE: "CVE-2021-4034", Name: "polkit pkexec PwnKit GCONV_PATH local privilege escalation", Year: 2022,
			Component: "polkit pkexec", Category: "userland-lpe",
			Affected:      "polkit pkexec before 0.120 (2009-2022 builds; distro backports differ)",
			Preconditions: "Local unprivileged user; /usr/bin/pkexec installed setuid root; GCONV_PATH module loading available",
			Confidence:    "high", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-4034"},
			// Built-in harness supports linux/amd64 + linux/arm64. Distro fixed
			// versions are backports, so they live in DistroFixes.
			Arch:             []string{"amd64", "arm64"},
			Package:          "polkit",
			PackageFixed:     []string{"0.120"}, // upstream fix
			RequiredFeatures: []string{"pkexec_setuid"},
			TestedDistros:    []string{"ubuntu 20.04", "ubuntu 21.10", "ubuntu 22.04", "debian 10", "debian 11"},
			DistroFixes: map[string][]string{
				"ubuntu 20.04": {"0.105-26ubuntu1.2"},
				"ubuntu 21.10": {"0.105-31ubuntu0.1"},
				"ubuntu 22.04": {"0.105-33"},
				"debian 10":    {"0.105-25+deb10u1"},
				"debian 11":    {"0.105-31+deb11u1"},
			},
			SideEffects: []string{"userland only: no kernel modification or crash expected; /usr/bin/pkexec must still be installed setuid root"},
			Reliability: "high",
		},
		{
			ID: "CVE-2019-14287", CVE: "CVE-2019-14287", Name: "sudo -u#-1 uid confusion local root", Year: 2019,
			Component: "sudo before 1.8.28", Category: "userland-lpe",
			Affected:      "sudo before 1.8.28 with a sudoers rule allowing commands as any user except root, e.g. ALL=(ALL, !root) /bin/sh",
			Preconditions: "Local unprivileged user with sudo permission for the target command (without password, or cached credentials)",
			Confidence:    "high", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://nvd.nist.gov/vuln/detail/CVE-2019-14287"},
			// sudo before 1.8.28 plus a sudoers rule allowing commands as any
			// user except root, e.g. ALL=(ALL, !root) /bin/sh. Arch-independent
			// userland path; the built-in harness supports all Linux arches.
			Package:          "sudo",
			PackageFixed:     []string{"1.8.28"},
			RequiredFeatures: []string{"sudoers_allow_all_except_root"},
			TestedDistros:    []string{"ubuntu 16.04", "ubuntu 18.04", "ubuntu 19.04"},
			DistroFixes: map[string][]string{
				"ubuntu 16.04": {"1.8.16-0ubuntu1.8"},
				"ubuntu 18.04": {"1.8.21p2-3ubuntu1.1"},
				"ubuntu 19.04": {"1.8.27-1ubuntu1.1"},
			},
			SideEffects: []string{"userland only: invokes `sudo -u#-1` through the installed sudo binary; no files modified; the sudoers rule must also be usable without a password prompt for the built-in harness"},
			Reliability: "high",
		},
		{
			ID: "CVE-2022-0847", CVE: "CVE-2022-0847", Name: "Dirty Pipe page-cache overwrite", Year: 2022,
			Component: "Linux kernel pipe buffer / page cache", Category: "kernel-lpe",
			Affected:      "Linux 5.8+ before 5.16.11 / 5.15.25 / 5.10.102 (distro fixes vary)",
			Preconditions: "Local unprivileged user; overwrite read-only page-cache pages to escalate via SUID binaries",
			Confidence:    "medium", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://security-tracker.debian.org/tracker/CVE-2022-0847"},
			// Upstream: introduced in 5.8, fixed in 5.16.11 / 5.15.25 / 5.10.102.
			// Arch list reflects the built-in harness (linux/amd64).
			Arch:          []string{"amd64"},
			KernelMin:     "5.8",
			KernelMax:     "5.16",
			KernelFixed:   []string{"5.16.11", "5.15.25", "5.10.102"},
			TestedDistros: []string{"ubuntu 21.10", "ubuntu 20.04"},
			DistroFixes: map[string][]string{
				"ubuntu 21.10": {"5.13.0-35"}, // USN-5317-1: linux 5.13.0-35.40
				"ubuntu 20.04": {"5.13.0-35"}, // focal HWE 5.13 kernel (GA 5.4 is below KernelMin)
			},
			SideEffects: []string{
				"overwrites and then restores the first page of a read-only SUID binary's page cache (file on disk is unchanged)",
				"cannot write at offset 0 or across a page boundary and needs at least one byte of writable space before the target offset",
			},
			Reliability: "high",
		},
		{
			ID: "CVE-2023-4911", CVE: "CVE-2023-4911", Name: "Looney Tunables glibc ld.so GLIBC_TUNABLES overflow", Year: 2023,
			Component: "GNU glibc ld.so", Category: "userland-lpe",
			Affected:      "glibc 2.34+ affected ranges; Debian bookworm fixed in 2.36-9+deb12u3",
			Preconditions: "Local user; malicious GLIBC_TUNABLES launching SUID binary",
			Confidence:    "low", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://security-tracker.debian.org/tracker/CVE-2023-4911"},
			// Upstream vulnerable code was introduced in glibc 2.34 and fixed
			// after 2.38; Debian bullseye backported the vulnerable code into
			// 2.31-12+, hence the 2.31 lower bound. Vendor fix levels are in
			// DistroFixes (GLIBCVersion keeps the distro revision, e.g. 2.35-0ubuntu3.4).
			Arch:             []string{"amd64"},
			GLIBCMin:         "2.31",
			GLIBCMax:         "2.38",
			RequiredFeatures: []string{"suid_glibc_binary"},
			TestedDistros:    []string{"ubuntu 22.04", "ubuntu 23.04", "debian 11", "debian 12"},
			DistroFixes: map[string][]string{
				"ubuntu 22.04": {"2.35-0ubuntu3.4"},
				"ubuntu 23.04": {"2.37-0ubuntu2.1"},
				"debian 11":    {"2.31-13+deb11u7"},
				"debian 12":    {"2.36-9+deb12u3"},
			},
			SideEffects: []string{
				"userland only: malformed GLIBC_TUNABLES environment passed to a SUID binary; no kernel modification or panic expected",
				"public exploit brute-forces ASLR and may need several minutes and multiple attempts",
			},
			Reliability: "medium",
		},
		{
			ID: "CVE-2025-32463", CVE: "CVE-2025-32463", Name: "sudo --chroot nsswitch.conf local root", Year: 2025,
			Component: "sudo", Category: "userland-lpe",
			Affected:      "sudo before 1.9.17p1; Ubuntu 24.04/24.10/25.04 fixed, 22.04 and older not affected",
			Preconditions: "Local user with sudo capability/rule allowing the vulnerable chroot path; Ubuntu CVSS 9.3",
			Confidence:    "low", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://ubuntu.com/security/CVE-2025-32463"},
			// sudo 1.9.14 through 1.9.17 inclusive are affected; fixed in
			// 1.9.17p1 (the --chroot feature was reverted). Exploitation needs
			// a sudoers configuration that allows the chroot option.
			Arch:             []string{"amd64"},
			Package:          "sudo",
			PackageMin:       "1.9.14",
			PackageFixed:     []string{"1.9.17p1"},
			RequiredFeatures: []string{"sudoers_allows_chroot"},
			TestedDistros:    []string{"ubuntu 24.04"},
			DistroFixes: map[string][]string{
				"ubuntu 24.04": {"1.9.15p5-3ubuntu5.24.04.1"}, // USN-7604-1
			},
			SideEffects: []string{"userland only: creates a temporary chroot directory with a crafted /etc/nsswitch.conf and NSS library, then invokes sudo --chroot; no kernel modification expected"},
			Reliability: "high",
		},
		{
			ID: "CVE-2024-6387", CVE: "CVE-2024-6387", Name: "regreSSHion OpenSSH server signal race", Year: 2024,
			Component: "OpenSSH server (sshd)", Category: "remote-service",
			Affected:      "OpenSSH 8.5p1 through 9.7p1 (upstream fixed 9.8p1; distro backports differ)",
			Preconditions: "Unauthenticated remote attacker; glibc Linux target; race exploitation is complex/high effort; LoginGraceTime 0 is a DoS-tradeoff mitigation",
			Confidence:    "low", RemoteService: true, LabOnly: true,
			Sources: []string{"https://ubuntu.com/security/CVE-2024-6387", "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"},
		},
		{
			ID: "CVE-2024-3094", CVE: "CVE-2024-3094", Name: "xz/liblzma supply-chain backdoor", Year: 2024,
			Component: "xz-utils / liblzma 5.6.0-5.6.1 upstream tarballs", Category: "supply-chain",
			Affected:      "xz 5.6.0/5.6.1 upstream releases; Ubuntu official releases not affected (noble-proposed only)",
			Preconditions: "Not a normal remotely triggerable protocol vulnerability; perform package version/source inventory only",
			Confidence:    "high", LabOnly: true,
			Sources: []string{"https://ubuntu.com/security/CVE-2024-3094"},
		},
		{
			ID: "CVE-2024-0582", CVE: "CVE-2024-0582", Name: "io_uring pbuf ring memory leak/UAF", Year: 2024,
			Component: "Linux kernel io_uring", Category: "kernel-lpe",
			Affected:      "Vendor kernel fix status must be checked",
			Preconditions: "Local user; IORING_REGISTER_PBUF_RING register/mmap/free path",
			Confidence:    "low", LocalPrivesc: true, LabOnly: true,
			Sources: []string{"https://security-tracker.debian.org/tracker/CVE-2024-0582"},
			// io_uring provided-buffer-ring bug introduced in 6.4; fixed in
			// stable 6.6.5 (mainline 6.7). Ubuntu 23.10 fixed in 6.5.0-21.21.1.
			Arch:             []string{"amd64"},
			KernelMin:        "6.4",
			KernelMax:        "6.6.4",
			KernelFixed:      []string{"6.6.5"},
			RequiredConfig:   []string{"CONFIG_IO_URING"},
			RequiredFeatures: []string{"io_uring_enabled"},
			TestedDistros:    []string{"ubuntu 23.10"},
			DistroFixes: map[string][]string{
				"ubuntu 23.10": {"6.5.0-21"},
			},
			SideEffects: []string{"kernel UAF via io_uring provided-buffer rings; a failed attempt may crash the host"},
			Reliability: "low", RiskOfCrash: true, NeedsReboot: true,
		},
		{
			ID: "CVE-2022-0543", CVE: "CVE-2022-0543", Name: "Redis Lua sandbox escape (Debian/Ubuntu package.loadlib)", Year: 2022,
			Component: "Redis + liblua5.1 (Debian/Ubuntu packaged builds)", Category: "remote-service",
			Affected:      "Debian/Ubuntu redis-server linked against shared liblua5.1 before the fixed package (Debian 10/11, Ubuntu 20.04/22.04 era)",
			Preconditions: "Redis reachable without password; Lua sandbox leaves package.loadlib reachable; liblua5.1 path loadable (x86_64/aarch64/armhf/i386)",
			Confidence:    "medium", RemoteService: true, LabOnly: true,
			Sources: []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-0543"},
		},
		{
			ID: "CVE-2019-15107", CVE: "CVE-2019-15107", Name: "Webmin password_change.cgi command injection", Year: 2019,
			Component: "Webmin 1.890-1.920", Category: "remote-service",
			Affected:      "Webmin 1.890 through 1.920 with expired-password mode enabled (passwd_mode=2)",
			Preconditions: "Unauthenticated /password_change.cgi reachable; expired password change enabled; self-signed TLS on port 10000 by default",
			Confidence:    "high", RemoteService: true, LabOnly: true,
			Sources: []string{"https://nvd.nist.gov/vuln/detail/CVE-2019-15107"},
		},
		{
			ID: "CVE-2011-2523", CVE: "CVE-2011-2523", Name: "vsftpd 2.3.4 smiley backdoor", Year: 2011,
			Component: "vsftpd 2.3.4", Category: "remote-service",
			Affected:      "vsftpd 2.3.4 built from the compromised 2011 source archive",
			Preconditions: "FTP banner contains vsFTPd 2.3.4; USER anonymous:) + PASS opens a root shell on TCP 6200",
			Confidence:    "high", RemoteService: true, LabOnly: true,
			Sources: []string{"https://nvd.nist.gov/vuln/detail/CVE-2011-2523"},
		},
	}
	for i := range entries {
		entries[i].ExploitSupport = supportFor(entries[i].ID)
	}
	return entries
}
