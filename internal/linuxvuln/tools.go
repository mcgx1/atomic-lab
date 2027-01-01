package linuxvuln

// ExternalTool is a GitHub-hosted Linux privilege-escalation/enumeration tool
// that an operator may fetch and run manually in an isolated lab. Atomic-Lab
// does not bundle or auto-download these third-party binaries/scripts.
type ExternalTool struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Repo         string   `json:"repo"`
	RawScript    string   `json:"raw_script,omitempty"`
	ReleaseURL   string   `json:"release_url,omitempty"`
	Kind         string   `json:"kind"` // shell-script, python-script, go-binary, c-source, reference
	CVEs         []string `json:"cves,omitempty"`
	Description  string   `json:"description"`
	AtomicLabUse string   `json:"atomic_lab_use"`
}

// Tools returns the curated GitHub tool list used for lab-only Linux auditing.
func Tools() []ExternalTool {
	return []ExternalTool{
		{
			ID: "linux-exploit-suggester", Name: "Linux Exploit Suggester (LES)", Repo: "https://github.com/The-Z-Labs/linux-exploit-suggester",
			RawScript: "https://raw.githubusercontent.com/The-Z-Labs/linux-exploit-suggester/master/linux-exploit-suggester.sh",
			Kind:      "shell-script", CVEs: []string{"kernel-version-suggestions"},
			Description:  "Linux privilege-escalation auditing tool; fingerprints kernel/distro and ranks known exploit exposure.",
			AtomicLabUse: "Run read-only on target from an operator shell, or compare its output with Agent local_privesc_check candidates; not an exploit harness",
		},
		{
			ID: "linux-smart-enumeration", Name: "Linux Smart Enumeration (LSE)", Repo: "https://github.com/diego-treitos/linux-smart-enumeration",
			Kind: "shell-script", CVEs: []string{"linux-enumeration"},
			Description:  "Shell enumeration script for local Linux privilege-escalation checks (lse.sh -l1/-l2).",
			AtomicLabUse: "Read-only enumeration only; run manually in the lab target, not via remote mode=auto",
		},
		{
			ID: "traitor", Name: "Traitor", Repo: "https://github.com/liamg/traitor",
			Kind: "go-binary", CVEs: []string{"misconfiguration-lpe"},
			Description:  "Go binary packaging local Linux privilege-escalation/misconfiguration techniques.",
			AtomicLabUse: "Operator-supplied lab binary; not bundled. Review code and run only in disposable VM",
		},
		{
			ID: "CVE-2024-1086", Name: "Notselwyn CVE-2024-1086 LPE PoC", Repo: "https://github.com/Notselwyn/CVE-2024-1086",
			ReleaseURL: "https://github.com/Notselwyn/CVE-2024-1086/releases/download/v1.0.0/exploit",
			Kind:       "c-source", CVEs: []string{"CVE-2024-1086"},
			Description:  "Universal local privilege escalation proof-of-concept exploit for nf_tables CVE-2024-1086.",
			AtomicLabUse: "Fetch/build in a disposable lab, verify kernel match, rename executable to PrivescHarnessDir/CVE-2024-1086 for local_privesc_run",
		},
		{
			ID: "CVE-2022-0847", Name: "Dirty Pipe CVE-2022-0847 PoC (GitHub reference)", Repo: "https://github.com/vudangducminh/CVE-2022-0847",
			Kind: "c-source", CVEs: []string{"CVE-2022-0847"},
			Description:  "Third-party Dirty Pipe proof-of-concept reference for Linux kernels 5.8-5.16.",
			AtomicLabUse: "Reference only: Atomic-Lab already has built-in linux/amd64 SUID ELF lab harness; external harness also supported at PrivescHarnessDir/CVE-2022-0847",
		},
		{
			ID: "CVE-2021-3156", Name: "sudo Baron Samedit public PoC reference (blasty/CVE-2021-3156)", Repo: "https://github.com/blasty/CVE-2021-3156",
			Kind: "c-source", CVEs: []string{"CVE-2021-3156"},
			Description:  "Public exploit for the sudoedit shell-mode argument unescaping heap overflow (sudo 1.7.7-1.9.5p1). Carries build-specific layouts for a few x86-64 sudo packages.",
			AtomicLabUse: "Reference only: operator builds it in a disposable lab, wraps it as PrivescHarnessDir/CVE-2021-3156 (non-interactive, root-owned marker check); not bundled, not auto-downloaded. The sudo build must match the PoC target.",
		},
		{
			ID: "CVE-2026-31431", Name: "CopyFail public PoC (theori-io/copy-fail-CVE-2026-31431)", Repo: "https://github.com/theori-io/copy-fail-CVE-2026-31431",
			Kind: "python-script", CVEs: []string{"CVE-2026-31431"},
			Description:  "Deterministic algif_aead page-cache write (CVE-2026-31431): a small Python 3.10+ PoC that rewrites the page cache of a setuid binary without touching the disk.",
			AtomicLabUse: "Operator-supplied lab harness only: place an executable wrapper named PrivescHarnessDir/CVE-2026-31431 that runs the PoC and verifies a root-owned marker; not bundled, not auto-downloaded. Reboot or drop_caches the disposable VM afterwards.",
		},
		{
			ID: "linux-kernel-exploitation", Name: "xairy/linux-kernel-exploitation", Repo: "https://github.com/xairy/linux-kernel-exploitation",
			Kind: "reference", CVEs: []string{"kernel-exploitation-research"},
			Description:  "Large curated collection of Linux kernel exploitation papers, writeups, and tools.",
			AtomicLabUse: "Research/reference index; not executable",
		},
	}
}
