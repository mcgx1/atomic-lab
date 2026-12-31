# Hack Forums 发帖文案（English · 手机可直接复制）

> Hack Forums 是英文论坛，以下为可直接粘贴的英文帖；仓库地址已按 `mcgx1/atomic-lab` 填好。
> 建议发在 **Software / Coding / Releases / Marketplace 的 Free 区**（按论坛当前板块规则选释放/分享类标签）。

---

## 1) Thread Title（标题，选一个）

**A（推荐，信息量足）**
```text
[FREE] Atomic-Lab — Open-Source Go Botnet Framework | Full C2 + Multi-Arch Agents + Auto-Propagation | 21 Prebuilt Binaries
```

**B（短标题）**
```text
[FREE] Atomic-Lab — The Free Open-Source Botnet Lab Framework (Go) | Windows / Linux / ARM / MIPS
```

**C（更口语）**
```text
[FREE] Stop paying for botnets — Atomic-Lab is 100% free, open source, written in Go
```

---

## 2) Thread Body（正文 · 纯文本版，手机直接复制粘贴）

```text
ATOMIC-LAB
The FREE, open-source botnet lab framework written in Go.

No license key. No subscription. No "pro edition" upsell. Full source code + 21 prebuilt binaries, all in one repo.


WHY IT'S DIFFERENT

Most "free botnets" are free until you need a real feature. Atomic-Lab is not a demo or a trial build — the whole thing is open:
- Full-featured control plane, agents, propagation engine and post-exploitation modules are all in the repo.
- Source + prebuilt binaries together. gofmt clean, go vet exit 0, go test: 28 packages ok on the build host.
- No activation, no license server, no "join my group to unlock".
- 21 prebuilt artifacts covering Windows, Linux x86/amd64/arm64/armv5/armv7 and MIPS/MIPSle (softfloat).


WHAT YOU GET

[1] FULL C2 — not a bunch of glued scripts
- One c2.exe brings up the TLS agent gateway + HTTPS REST API + Admin SSH at once.
- TLS 1.3 with SPKI certificate pinning, custom ATM2 binary framing (21-byte header), HMAC challenge-response enrollment.
- Bearer token API auth (server stores SHA-256 hashes only), scope checks, token-bucket rate limiting, Argon2id password hashing.
- Public-key-only Admin SSH, key-comment to C2 user mapping, RBAC and full audit log.
- Pure-Go SQLite persistence with transactional migrations.
- Ed25519 artifact signing (manifest.json + SHA-256), one-time short-lived download tokens.
- c2-tool.exe bootstraps admins, API tokens, enrollments, lab certs, RPC certs, jobs, artifacts and encrypted credential profiles.

[2] RELIABLE TASKING — tasks don't get lost or run twice
- task_assignments + task_lease_v1 (TASK_POLL / TASK_ACCEPT) with lease fencing.
- Offline redelivery when an agent re-registers or polls.
- Idempotent duplicate results.
- Safe-task retry vs needs_reconcile for side-effect tasks.
- TTL expiry and cancel support.
- HELLO.caps capability contract: the API rejects task types an agent didn't advertise (400 agent_unsupported_task).
- Idempotency-Key persisted response replay for POST tasks/jobs.

[3] MULTI-ENDPOINT FAILOVER
- Ed25519-signed, expiring rendezvous endpoint bundles with per-endpoint SPKI pins.
- Agents support -rendezvous-file / -rendezvous-pubkey with automatic failover across endpoints.
- Jittered reconnect, heartbeat ACK tracking.

[4] 21 PREBUILT BINARIES — just download and run
- Windows x64: agent.exe
- Linux amd64: agent-linux-amd64 / agent-linux-amd64-experimental
- Linux amd64 core: agent-core-linux-amd64 (~7.8 MB, drops post-exploit modules and SQLite deps)
- Linux 386, arm64, armv5, armv7: agent-linux-386 / -arm64 / -armv5 / -armv7
- Linux MIPS / MIPSle softfloat core: agent-core-linux-mips / agent-core-linux-mipsle
- Tools: c2.exe, c2-tool.exe, enumerator.exe, packer.exe, loader.exe, loader-linux-amd64, propagator.exe, propagator-worker.exe, ransom.exe, stress.exe, stress-linux-amd64

[5] AUTO-PROPAGATION — credentials + exploits
- SSH connector (x/crypto/ssh, password auth, TOFU host keys, Run/Upload) and Telnet connector (full IAC negotiation, login state machine).
- CredentialPolicy: attempt limits, delays, backoff and lockout avoidance, with a 68-entry credpack.
- Check-only by default; exploit plugins:
  * Shellshock (CVE-2014-6271)
  * Apache RCE
  * Struts2
  * Drupal
  * Redis unauthorized access
  * Redis Lua sandbox escape (CVE-2022-0543)
  * Docker API unauthorized (privileged container technique)
  * Log4Shell
  * Ghostcat (CVE-2020-1938)
  * OpenSSH regreSSHion
  * Webmin command injection (CVE-2019-15107)
  * vsftpd 2.3.4 backdoor (CVE-2011-2523)
  * Plus a fictional FileDump 1.4.2 reference plugin showing the full Check -> Exploit -> Executor flow.
- Delivery chain: SHA-256 manifest -> upload -> remote sha256sum verification -> nohup start -> cleanup on failure.
- Fail-closed CIDR allowlist, protected IPs, bounded concurrent workers, redacted reports.

[6] INTERNAL AUTOMATION — mTLS worker + autopilot
- propagator-worker connects over mTLS HTTPS JSON-RPC; client cert required, CN bound to worker_id.
- Leases, heartbeats, atomic reclaim of expired leases; reports assets, findings and job stats.
- mode=auto: scoped TCP probe -> protocol inference -> plugin checks (exploit only when check_only=false) -> optional SSH/Telnet credential propagation -> optional artifact delivery.
- Workers fetch artifacts from the C2 API with one-time tokens and verify SHA-256 + Ed25519 independently.
- Autopilot scheduler can create one mode=auto job per cycle and follow discovered /24 subnets; worker-side allowed-cidrs is still enforced.

[7] POST-EXPLOITATION MODULES (all opt-in, off by default)
- persist: Windows startup entries, Linux shell init, systemd user units
- evasion: process masquerading, timestomping (Windows), trace cleanup, anti-analysis probes
- packer / loader: packer.exe + loader.exe / loader-linux-amd64
- stealer: browser credentials, Windows Credential Manager, Linux crypto wallet files (lab demo)
- keylog: Windows and Linux
- ransom: ransomware simulator with recovery helper (lab only)
- stress: capped HTTP / DNS / SYN (Linux) stress vectors
- ircbot: minimal IRC command channel
- automation: scope-filtered wrappers around masscan / zmap / hydra / medusa / Shodan / Censys API clients

[8] BUILT-IN LINUX PRIVESC LAB
- Dirty Pipe (CVE-2022-0847, amd64 default)
- PwnKit (CVE-2021-4034, amd64/arm64 embedded gconv modules)
- sudo -u#-1 (CVE-2019-14287)
- Structured eligibility gates + ATT&CK mapping (docs/ATTACK-COVERAGE.md).
- local_privesc_check is read-only; local_privesc_run is disabled by default. Core build drops these heavy modules entirely.

[9] DOCS & ENGINEERING
- docs/: PROTOCOL (ATM2), ARCHITECTURE, TESTING, OPERATIONS, PLUGIN-DEV, ATTACK-COVERAGE, LINUX-VULNS, BOTNET-MARKET-INTELLIGENCE, LAB-VM, GITHUB-TOOLS, DEVELOPMENT-PLAN, CHANGELOG.
- Example config: configs/c2.example.toml (unknown keys rejected).
- Offline detection benchmark: scripts/detect-bench.ps1.
- Verified on build host: gofmt clean, go vet -unsafeptr=false ./... exit 0, go test -count=1 ./... 28 packages ok, build-all.ps1 -Matrix OK. Runtime verification on real vulnerable VMs is still in progress.

[10] QUICK START — 3 COMMANDS
git clone https://github.com/mcgx1/atomic-lab.git
cd atomic-lab
.\scripts\check-all.ps1
.\scripts\build-all.ps1 -Matrix

Then copy configs\c2.example.toml to configs\c2.toml, bootstrap admin/API token/enrollment/lab certs with c2-tool.exe, start c2.exe, and run agents in isolated VMs. See docs/OPERATIONS.md and docs/LAB-VM.md.


WHY FREE?

Because tools shouldn't have paywalls. No locked "premium" tier, no activation server, no modified repack. If it helps you, a Star on GitHub and a reply in this thread is all I ask.


LINKS
GitHub: https://github.com/mcgx1/atomic-lab
Telegram: @hacknetmcgx -> https://t.me/hacknetmcgx
Community: Hack Forums -> https://hackforums.net/

Drop a reply below with questions, feedback or feature requests. Star the repo if you want more updates.


IMPORTANT
Atomic-Lab is for isolated local VM labs and authorized environments only. Propagation, exploitation and post-exploitation are guarded by fail-closed CIDR allowlists, protected IPs and capability contracts. Do not use it against systems you don't own or lack written permission to test.
```

---

## 3) BBCode 版（想要加粗/颜色/代码块排版时用）

```text
[size=xx-large][b]ATOMIC-LAB[/b][/size]
[size=large][b]The FREE, open-source botnet lab framework written in Go.[/b][/size]

[b][color=#00b050]100% FREE — no license key, no subscription, no "pro edition" upsell.[/color][/b]

[hr]

[b][size=x-large]WHY IT'S DIFFERENT[/size][/b]
[list]
[*]Full-featured control plane, agents, propagation engine and post-exploitation modules — all in the repo.
[*]Source + prebuilt binaries together. gofmt clean, go vet exit 0, go test: 28 packages ok on the build host.
[*]No activation, no license server, no "join my group to unlock".
[*]21 prebuilt artifacts: Windows, Linux x86/amd64/arm64/armv5/armv7, MIPS/MIPSle (softfloat).
[/list]

[b][size=x-large]WHAT YOU GET[/size][/b]

[b]1. FULL C2[/b] — c2.exe brings up TLS agent gateway + HTTPS REST API + Admin SSH. TLS 1.3 SPKI pinning, ATM2 binary framing, HMAC enrollment, Bearer token API auth, RBAC + audit log, pure-Go SQLite, Ed25519 artifact signing. c2-tool.exe bootstraps admins, tokens, enrollments and certs.

[b]2. RELIABLE TASKING[/b] — task_assignments, task_lease_v1 (TASK_POLL / TASK_ACCEPT), lease fencing, offline redelivery, idempotent dedupe, TTL/cancel, HELLO.caps capability contract, Idempotency-Key replay.

[b]3. MULTI-ENDPOINT FAILOVER[/b] — Ed25519-signed expiring rendezvous bundles with per-endpoint SPKI pins.

[b]4. 21 PREBUILT BINARIES[/b] — Windows x64; Linux 386 / amd64 / arm64 / armv5 / armv7; MIPS/MIPSle softfloat core; core agent ~7.8 MB without post-exploit or SQLite deps.

[b]5. AUTO-PROPAGATION[/b] — SSH/Telnet connectors, CredentialPolicy backoff/lockout control, 68-entry credpack, and 12+ exploit plugins: Shellshock, Apache RCE, Struts2, Drupal, Redis unauth, Redis Lua CVE-2022-0543, Docker API, Log4Shell, Ghostcat, OpenSSH regreSSHion, Webmin CVE-2019-15107, vsftpd 2.3.4. Fail-closed CIDR allowlist + protected IPs.

[b]6. INTERNAL AUTOMATION[/b] — mTLS JSON-RPC worker (CN bound to worker_id), mode=auto probe -> check -> exploit -> credential propagation -> delivery, autopilot scheduler with /24 subnet following.

[b]7. OPT-IN POST-EXPLOITATION[/b] — persist, evasion, packer/loader, stealer, keylog, ransom simulator, capped stress, IRC bot, scope-filtered external automation wrappers.

[b]8. LINUX PRIVESC LAB[/b] — Dirty Pipe CVE-2022-0847, PwnKit CVE-2021-4034, sudo CVE-2019-14287 with eligibility gates and ATT&CK mapping.

[b]9. DOCS[/b] — PROTOCOL, ARCHITECTURE, TESTING, OPERATIONS, PLUGIN-DEV, ATTACK-COVERAGE, LINUX-VULNS and more. Build host: go test 28 packages ok, build matrix OK.

[b][size=x-large]QUICK START[/size][/b]
[code]git clone https://github.com/mcgx1/atomic-lab.git
cd atomic-lab
.\scripts\check-all.ps1
.\scripts\build-all.ps1 -Matrix[/code]

[b][size=x-large]LINKS[/size][/b]
GitHub: [url=https://github.com/mcgx1/atomic-lab]https://github.com/mcgx1/atomic-lab[/url]
Telegram: [url=https://t.me/hacknetmcgx]@hacknetmcgx[/url]
Community: Hack Forums — [url=https://hackforums.net/]https://hackforums.net/[/url]

[b][color=#c00000]Lab use only.[/color][/b] For isolated local VM labs and authorized environments only. Do not use against systems you don't own or lack written permission to test.
```

---

## 4) Short Reply / Bump（回帖、顶帖、评论区用 · 英文）

```text
Still 100% free — no license key, no paywall, source + 21 prebuilt binaries in one repo. Atomic-Lab: full Go C2 (TLS 1.3 + SPKI pin + RBAC/audit), reliable leased tasking, Windows/Linux/ARM/MIPS agents, auto-propagation and mTLS autopilot. Lab and authorized environments only. Repo: https://github.com/mcgx1/atomic-lab — feedback welcome, and feel free to reply here or over at https://hackforums.net/
```

```text
Bumping this. Atomic-Lab is free and open source: C2 + multi-arch agents + propagation engine + 21 prebuilt binaries, go test 28 packages ok. If you're a lab/CTF/AV-detection person, give it a spin and tell me what you think. GitHub: https://github.com/mcgx1/atomic-lab
```

---

## 5) 中文对照速览（自己看懂用，不用发）

- 标题：`[免费] Atomic-Lab —— 开源 Go 僵尸网络实验框架｜完整 C2 + 多架构 Agent + 自动传播｜21 个预编译二进制`
- 正文主线：先打"真免费、无付费墙"→ 10 个能力块（C2 / 任务可靠 / 多端点容灾 / 21 个二进制 / 自动传播 / 内网自动化 / 可选后渗透 / 提权实验 / 文档质量 / 三步上手）→ 为什么免费 → GitHub + Hack Forums 链接 → 实验室合规使用声明。
- 发布前无需再改仓库地址：已统一为 `https://github.com/mcgx1/atomic-lab`。
