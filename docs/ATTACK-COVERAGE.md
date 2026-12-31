# Atomic-Lab ATT&CK coverage mapping (offline baseline)

This is a static mapping of implemented Atomic-Lab tasks/modules to MITRE ATT&CK
techniques. It is intended as an offline planning and detection-regression baseline;
it does not claim that every technique is exercised in CI or that tests are safe
against real targets. Run lab modules only in disposable isolated lab VMs.

| Atomic-Lab task / module | ATT&CK tactic | Technique IDs | Notes |
|---|---|---|---|
| `noop`, `ping`, `telemetry` | Discovery / Command and Control | T1033 (System Owner/User Discovery), T1082 (System Information Discovery), T1105 (Ingress Tool Transfer) | Core reachability/health tasks; telemetry reports host metrics. |
| `local_privesc_check` | Discovery | T1068 (Exploitation for Privilege Escalation), T1082, T1014 (Rootkit) | Read-only inventory/kernel/package candidate hints with three-state eligibility (`eligible`/`ineligible`/`unknown`). |
| `local_privesc_run` (Dirty Pipe CVE-2022-0847, PwnKit CVE-2021-4034, sudo CVE-2019-14287; external harnesses) | Privilege Escalation | T1068 | Built-in real exploit harnesses on Linux; gated by `-enable-privesc-run`. External harnesses cover heavier kernel/userland LPEs. |
| `persist_install` / `persist_uninstall` / `persist_status` | Persistence / Privilege Escalation | T1053.003 (Cron), T1053.005 (Scheduled Task), T1037.004 (RC Scripts), T1543.002 (Systemd Service), T1547.001 (Registry Run Keys / Startup Folder), T1098.004 (SSH Authorized Keys), T1546.004 (Unix Shell Configuration Modification) | Module `internal/persist`; opt-in via `-enable-post-exploit`. |
| `evasion_check`, `evasion_clean`, `evasion_timestomp`, `evasion_masquerade` | Defense Evasion | T1497 (Virtualization/Sandbox Evasion), T1070.001/.002/.003 (Clear Logs / Timestomping), T1036 (Masquerading) | Module `internal/evasion`; roots bounded by `PostExploitRoots`. |
| `harvest_credentials` | Credential Access / Collection | T1552.001 (Credentials In Files), T1552.004 (Private Keys), T1555.003 (Credentials from Web Browsers), T1555.005 (Password Managers), T1539 (Steal Web Session Cookie), T1115 (Clipboard Data), T1119 (Automated Collection) | Module `internal/stealer`; includes Linux/Windows credential sources. |
| `ransom_encrypt` / `ransom_decrypt` | Impact | T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery), T1489 (Service Stop) | Simulation-only module `internal/ransom`; recoverable RSA-2048-OAEP + AES-256-GCM, bounded roots. |
| `keylog_start` / `keylog_stop` / `keylog_dump` | Collection | T1056.001 (Keylogging), T1115 (Clipboard Data) | Module `internal/keylog`; Windows GetAsyncKeyState/clipboard, Linux evdev. |
| `attack` / `stress` (`http`, `udp`, `tcp`, `slowloris`, `slowpost`, `syn`, `dnsq`, `teamspeak`, `raknet`, `raknet-handshake`, `openvpn`, `vse`) | Impact | T1498.001 (Direct Network Flood), T1498.002 (Reflection Amplification), T1499.002 (Service Exhaustion Flood), T1499.003 (Application Exhaustion Flood), T1499.004 (Application or System Exploitation) | Module `internal/stress`; scope-limited lab vectors. `teamspeak`/`raknet`/`raknet-handshake`/`openvpn`/`vse` are direct-fire protocol UDP vectors with no source spoofing/reflection; optional `ValidateResponse` sends one preflight probe. `slowpost` is a RUDY-style dribble vector. |
| `update` | Command and Control / Execution | T1105, T1072 (Software Deployment Tools) | Ed25519+SHA-256 verified staging; no in-place hot swap yet. |
| Packer/loader (`cmd/packer`, `cmd/loader`, `internal/pack`) | Defense Evasion / Execution | T1027 (Obfuscated Files or Information), T1027.009 (Embedded Payloads), T1620 (Reflective Code Loading), T1059 (Command and Scripting Interpreter) | AES-256-GCM + scrypt v2 container bound to the stub hash; v1 backward read; Linux memfd with seals/CLOEXEC and `ALPK_*` env scrubbing; optional padding. |
| Propagation: credential SSH/Telnet stages + `internal/credpack` + `CredentialPolicy` | Initial Access / Lateral Movement | T1078 (Valid Accounts), T1110.001 (Password Guessing), T1021.004 (SSH), T1021.005? / T1059.008 (Network Device CLI), T1570 (Lateral Tool Transfer) | Worker RPC mTLS + lease fencing + scope CIDR allowlist; bounded attempts/backoff/lockout. |
| Exploit plugins: Shellshock CVE-2014-6271, Apache 2.4.49/50, Struts2 S2-045, Drupalgeddon2, Redis unauth, Docker API unauth, Redis Lua CVE-2022-0543, Webmin CVE-2019-15107, vsftpd 2.3.4 backdoor, Ghostcat AJP, Log4Shell/regreSSHion detection, TBK DVR CVE-2024-3721, D-Link DIR-823X CVE-2025-29635, React2Shell CVE-2025-55182, XWiki CVE-2025-24893 (new four are check-only) | Initial Access / Execution / Lateral Movement | T1190 (Exploit Public-Facing Application), T1203 (Exploitation for Client Execution), T1210 (Exploitation of Remote Services), T1059 (Command and Scripting Interpreter), T1046 (Network Service Discovery) | Modules under `internal/propagation/exploit`; loopback/mock verified, gated CheckOnly/exploit-attempt limits. `V-25`..`V-28` return candidates or a non-destructive crash side-channel only and never execute commands. |
| `autopilot` | Resource Development / Execution | T1587.001 (Develop Capabilities), T1105 | Scheduled scoped auto propagation jobs; one active job per scope. |
| Admin SSH / HTTPS API / RBAC / audit | Command and Control / Collection | T1078 (Valid Accounts), T1562.008 (Disable or Modify Cloud Logs — analogy: audit) | Operator control plane; SQLite audit log, Ed25519 artifact signing, mTLS worker RPC. |
| Optional Tox operator channel (`internal/toxnet`, `tox-relay`, `integrations/toxnetv2`) | Command and Control | T1071 (Application Layer Protocol), T1573.002 (Asymmetric Cryptography) | Tox DHT + friend allowlist; full vs read-only admins, per-admin rate limit, optional mandatory envelope IDs, task-level audit; Tox 0.2.25 sidecar; Agent data plane remains TLS/ATM2. |
| Built-in HTTP/UDP/TCP/DNS beacon + optional `u`-style future transports (`internal/rendezvous`) | Command and Control | T1071.001 (Web Protocols), T1071.004 (DNS), T1573.002 (Asymmetric Cryptography), T1573.001 (Symmetric Cryptography), T1665 (Hide Infrastructure) | TLS 1.3 SPKI pin, HMAC enrollment, signed endpoint bundle failover. |
| Miner (descriptor only, deferred) | Resource Hijacking | T1496 | Intentionally not implemented per operator deferral. |

## Offline detection-regression baseline (`scripts/detect-bench.ps1`)

Run `.\scripts\detect-bench.ps1 -RulesDir <rules> -OutFile detect-report.json` (omit
`-RulesDir` to record artifacts without YARA hits; missing `capa`/`yara` are reported
as skipped). The script records each artifact's name, size and SHA-256, runs `capa -j`
and the available YARA binary against a caller-supplied rules directory, and never
bundles tools or rules into the agent.

- Tools: YARA/YARA-X, `capa`, optionally an EQL-capable engine; keep them external to
  the agent and do not bundle external rule repositories (`elastic/protections-artifacts`
  is ELv2; `Neo23x0/signature-base` is DRL 1.1).
- Inputs: only artifacts produced by this repo (`bin/`, artifact store) recorded with
  profile (`full`/`atomiccore`), Go version, build flags, SHA-256 and packer flags.
- Outputs: per-artifact rule hits, ATT&CK capability mapping (capa), crash/residual
  status, and false-positive baseline on a clean binary built from the same tree.
- Do not download real malware samples as a prerequisite.
