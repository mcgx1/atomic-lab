// Package labmodules lists optional automation modules and their actual
// implementation status. Everything here is lab-only and disabled by default.
package labmodules

type Descriptor struct {
	Name           string `json:"name"`
	Category       string `json:"category"`
	LabOnly        bool   `json:"lab_only"`
	DefaultEnabled bool   `json:"default_enabled"`
	Status         string `json:"status"`
	Description    string `json:"description"`
}

func List() []Descriptor {
	return []Descriptor{
		{Name: "autopilot", Category: "c2-pipeline", LabOnly: true, Status: "implemented", Description: "internal/autopilot: continuously queues scope-bounded mode=auto jobs; optional online-asset /24 follow-up"},
		{Name: "masscan", Category: "external-scanner", LabOnly: true, Status: "wrapped-external-binary", Description: "internal/automation.MasscanRunner: scope-guarded argv + open-port parser; requires masscan binary"},
		{Name: "zmap", Category: "external-scanner", LabOnly: true, Status: "wrapped-external-binary", Description: "internal/automation.ZmapRunner: scope-guarded argv + IP list parser; requires zmap binary"},
		{Name: "shodan", Category: "intelligence-api", LabOnly: true, Status: "wrapped-api-client", Description: "internal/automation.ShodanClient: host search results filtered by lab Scope; requires API key"},
		{Name: "censys", Category: "intelligence-api", LabOnly: true, Status: "wrapped-api-client", Description: "internal/automation.CensysClient: host search results filtered by lab Scope; requires API id/secret"},
		{Name: "hydra", Category: "external-bruter", LabOnly: true, Status: "wrapped-external-binary", Description: "internal/automation.HydraRunner: ssh/telnet argv builder/runner, scope-guarded; requires hydra binary"},
		{Name: "medusa", Category: "external-bruter", LabOnly: true, Status: "wrapped-external-binary", Description: "internal/automation.MedusaRunner: ssh/telnet argv builder/runner, scope-guarded; requires medusa binary"},
		{Name: "irc-bot", Category: "command-channel", LabOnly: true, Status: "implemented", Description: "internal/ircbot: minimal plain-TCP IRC registration/PING/PONG/PRIVMSG client for isolated mock IRC servers"},
		{Name: "http-stress", Category: "load-generator", LabOnly: true, Status: "implemented", Description: "internal/stress + cmd/stress: scope-guarded DDoS vectors http (GET/POST, random headers, bodies, keep-alive/no-cache), udp, tcp, slowloris, slowpost (RUDY-style dribble), dnsq, raw-socket syn (Linux, root/CAP_NET_RAW), and protocol UDP vectors teamspeak, raknet, raknet-handshake, openvpn, vse (fixed wire shapes, optional preflight response validation, no spoofing/reflection); concurrency/duration/request caps; agent task attack"},
		{Name: "credential-theft", Category: "collection", LabOnly: true, Status: "implemented", Description: "internal/stealer: /etc/shadow hashes, SSH private keys, cloud/credential files, shell history, sensitive environment variables, wallet/key files, Chromium saved passwords AND cookies (Windows DPAPI + AES-256-GCM Local State key, v10 host-hash prefix stripping; Linux legacy v10), and Windows Credential Manager enumeration (CredEnumerateW generic/domain credentials); agent task harvest_credentials"},
		{Name: "ransomware", Category: "impact", LabOnly: true, Status: "implemented", Description: "internal/ransom + cmd/ransom: per-file AES-256-GCM with RSA-2048-OAEP wrapped keys, .atomiclocked ciphertext, recovery note, full decryptor; agent tasks ransom_encrypt/ransom_decrypt keep the private key for operator recovery; optional disable_recovery (-disable-recovery) removes Windows shadow copies and disables automatic repair"},
		{Name: "keylogger", Category: "collection", LabOnly: true, Status: "implemented", Description: "internal/keylog: Windows GetAsyncKeyState polling + ToUnicodeEx with foreground-window thread layout + foreground window titles + clipboard monitoring (GetClipboardSequenceNumber -> CF_UNICODETEXT); Linux evdev /dev/input/event* keycode translation (Shift/Caps) + xclip/wl-paste clipboard polling; buffered 0600 log; agent tasks keylog_start (clipboard flag)/keylog_stop/keylog_dump"},
		{Name: "packer", Category: "evasion", LabOnly: true, Status: "implemented", Description: "internal/pack + cmd/packer + cmd/loader: AES-256-GCM encrypted payload container (scrypt key derivation) appended to a loader stub with optional random padding between stub and container (-pad) to defeat fixed-offset carving; Linux executes decrypted ELF from memfd without touching disk; Windows runs decrypted PE from a temp file"},
		{Name: "persistence", Category: "agent", LabOnly: true, Status: "implemented", Description: "internal/persist: Linux cron.d (@reboot + schedule), systemd system unit + multi-user.target.wants, rc.local hook, shell startup files (~/.bashrc/.profile/.zshrc), systemd --user unit + default.target.wants, per-user crontab (crontab -, no root), XDG autostart, SSH authorized_keys; Windows HKCU Run key + ONLOGON scheduled task + Startup-folder .cmd launcher; install/status/uninstall; agent tasks persist_install/persist_status/persist_uninstall behind -enable-post-exploit"},
		{Name: "anti-forensics", Category: "evasion", LabOnly: true, Status: "implemented", Description: "internal/evasion: anti-debug (Linux TracerPid/parent tracer/LD_PRELOAD/maps; Windows IsDebuggerPresent/CheckRemoteDebuggerPresent/NtQueryInformationProcess), anti-VM/sandbox probes, secure log+history wipe, journalctl vacuum/wevtutil clear, timestomping, process masquerade; agent tasks evasion_check/evasion_clean/evasion_timestomp/evasion_masquerade"},
		{Name: "miner", Category: "compute", LabOnly: true, Status: "descriptor-only-deferred", Description: "not implemented in this build: mining was explicitly deferred by the operator; no miner/cryptocoin code is bundled"},
	}
}
