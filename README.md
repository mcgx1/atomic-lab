<div align="center">
  <img src="assets/banner.svg" alt="Atomic-Lab — The FREE open-source botnet lab framework written in Go" width="100%" />
</div>

<div align="center">

![FREE](https://img.shields.io/badge/PRICE-100%25%20FREE-00ff9d?style=for-the-badge)
![GO](https://img.shields.io/badge/GO-1.x-00add8?style=for-the-badge&logo=go&logoColor=white)
![PLATFORMS](https://img.shields.io/badge/PLATFORMS-Windows%20%7C%20Linux%20%7C%20ARM%20%7C%20MIPS-38bdf8?style=for-the-badge)
![BINARIES](https://img.shields.io/badge/PREBUILT-35%20BINARIES-ffb020?style=for-the-badge)
![BUILD](https://img.shields.io/badge/go%20build%20%2B%20vet-OK-00ff9d?style=for-the-badge)
[![TELEGRAM](https://img.shields.io/badge/Telegram-@hacknetmcgx-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/hacknetmcgx)

# Atomic-Lab

### The FREE, open-source botnet lab framework written in Go

**Full C2, multi-arch agents, auto-propagation and internal automation — all in one repo.**
No license key · No subscription · No "pro edition" upsell · Source + 35 prebuilt binaries, given away in full

[⚡ Quick start](#-quick-start) · [🧩 What's inside](#-whats-inside) · [🌐 Community](#-community) · [❓ FAQ](#-faq)

</div>

---

> [!NOTE]
> Atomic-Lab is built for **isolated local VM labs and authorized environments only**. Propagation, exploitation and post-exploitation are guarded by a fail-closed CIDR allowlist, protected IPs and capability contracts. Only use it on systems you own or have explicit written permission to test.

---

## 🖥️ Web C2 Console

Atomic-Lab now ships with a self-hosted **Web Operations Console** in [`dashboard/`](dashboard/). It is built with Node.js built-ins + vanilla HTML/CSS/JS (no npm install, no external CDN) and binds to `127.0.0.1:3088` only. The panel backend talks to the local C2 HTTPS API and reads the bearer token from the local lab credentials file on the server side — the token is never exposed to the browser.

![Atomic-Lab Web Console — Overview](assets/c2-console/c2-console-en-overview.png)

| Attack & Stress | Agents + GeoIP |
|---|---|
| ![Attack and stress panel](assets/c2-console/c2-console-en-attack.png) | ![Agents and country column](assets/c2-console/c2-console-en-agents.png) |

![Propagation jobs](assets/c2-console/c2-console-en-propagation.png)

### What the console gives you

- **Overview** — global health strip (C2 / Worker / online Agents / failed tasks), live activity stream translated from C2 JSON logs, recent task ledger, 3-second polling with reconnecting/stale state preservation.
- **Agents** — per-node OS/arch/version, source IP, last heartbeat, quick **Ping / Telemetry / Info** buttons, and a realtime **country / region column** with flag, localized country name, region/city/ISP (public IPs via cached GeoIP lookup, private/loopback shown honestly as local/LAN).
- **Attack & Stress** — point-and-click dispatch for the built-in `internal/stress` engine: **22 vectors** covering HTTP/1.1 (cache-buster, Slowloris, RUDY, chunked slow POST, Slow Read), **HTTP/2** (`http2`, Rapid Reset, CONTINUATION, SETTINGS, PING, empty DATA), TLS handshake flood, TCP/UDP/SYN/ACK, DNS water-torture with suffix + EDNS0, and protocol-specific UDP vectors (TeamSpeak, RakNet, OpenVPN, Valve A2S). Strict fail-closed `allowed_cidrs` scope, concurrency/duration/request/rate guards, per-vector dynamic options and client-side validation.
- **Propagation** — start/stop the mTLS `propagator-worker` from the panel, create `credential` / `exploit` / `auto` jobs (name, CIDR/targets, ports, protocol, plugins, check-only mode), watch the worker log tail and job cards with delivered counters.
- **Task Console** — choose an online Agent, pick a task type (`ping`, `telemetry`, `local_privesc_check`, `persist_status`, `evasion_check`, `harvest_credentials`, custom…) or paste raw JSON payload; response and task ID shown inline.
- **Task ledger** — filter by succeeded / active / failed or cancelled, click any row for full payload/result JSON.
- **6 languages** — 简体中文 (default), English, 日本語, 한국어, Русский, Español. Switch via the globe selector in the top bar; choice persists in `localStorage`, or use `?lang=en`.
- **Ctrl/Cmd + K command palette** — jump to any page, refresh data, search Agents or Tasks.
- **Health first** — if a poll fails the last snapshot is kept and the bar shows `DEGRADED` / `RECONNECTING` instead of clearing the screen.

### Run it

Requirements: Node.js 18+ and a working C2 with local lab credentials (`lab-credentials.txt`, see [`docs/LAB-VM.md`](docs/LAB-VM.md)).

```powershell
# from the repository root
node dashboard\server.mjs
# open http://127.0.0.1:3088/
```

On Windows you can also double-click [`dashboard/start-dashboard.cmd`](dashboard/start-dashboard.cmd); it starts the hidden local server if needed and opens the correct HTTP URL in Edge. Optional port override: set `C2_UI_PORT`. Never open `index.html` directly via `file://` — the API is served by the local Node backend.

> Runtime secrets, browser profiles, GeoIP cache, logs and evidence are excluded by `.gitignore`; only the console source and README screenshots are committed.

---

## 💸 Why is it free?

Because tools shouldn't have paywalls.

Most "free botnets" are free right up until you need a real feature: download the demo, get a locked build, join a group and pay to unlock the rest. **Atomic-Lab doesn't play that game.**

| What you might expect | What Atomic-Lab actually does |
|---|---|
| "Free edition" has features cut | **Fully open**: control plane, agents, propagation engine and post-exploitation modules are all in the repo |
| Binaries only, no source | **Go source + prebuilt binaries** together; `gofmt` clean, `go vet` exit 0, `go test` all green on the build host |
| Activation server or license key | **None.** No license, no activation code, no license server |
| Windows only, Linux costs extra | **35 prebuilt artifacts** (23 core + 12 opt-in Mirai lab): Windows, Linux x86 / amd64 / arm64 / armv5 / armv7, MIPS / MIPSle (softfloat) |
| Author disappears, repo dies | Full docs + design notes + changelog in the repo; community discussion on [Hack Forums](https://hackforums.net/) |

> **One line: a free botnet lab framework — not a trial build.** A Star ⭐ is the only thing we ask for.

---

## 🧩 What's inside

### 1. Control center — a real C2, not glued-together scripts

One `c2.exe` brings up the **TLS agent gateway + HTTPS REST API + Admin SSH** at once:

- **Transport & auth**: TLS 1.3 with SPKI certificate pinning, custom **ATM2** binary framing (21-byte header), **HMAC challenge-response** agent enrollment
- **API security**: Bearer token auth (server stores SHA-256 hashes only), scope checks, token-bucket rate limiting, Argon2id password hashing
- **Admin plane**: public-key-only Admin SSH, authorized-key comment mapped to C2 user, **RBAC + full audit log** (`audit`)
- **Persistence**: pure-Go SQLite (`modernc.org/sqlite`), transactional migrations; users / API tokens / enrollments / agents / tasks / audit / exploit findings all stored
- **Artifact signing**: `manifest.json` + SHA-256 + **Ed25519 signature verification**, one-time short-lived download tokens
- **Observability**: `/metrics` snapshot, JSON/text logs, optional `log.file`
- **Helper tool**: `c2-tool.exe` bootstraps admins, API tokens, enrollments, lab certs, RPC certs, jobs, artifacts and encrypted credential profiles

### 2. Reliable tasking — nothing lost, nothing run twice

| Mechanism | What it does |
|---|---|
| `task_assignments` + `task_lease_v1` | Per-agent task ledger with `TASK_POLL / TASK_ACCEPT` lease acknowledgment |
| Offline redelivery | Unfinished tasks are re-sent when an agent re-registers or polls |
| Lease fencing + idempotent dedupe | Duplicate results never run twice and are persisted idempotently |
| Safe-task retry | Only safe tasks auto-retry; side-effect tasks move to `needs_reconcile` for manual reconciliation |
| TTL expiry / cancel | Tasks can expire or be cancelled mid-flight, with the agent notified |
| `HELLO.caps` capability contract | API refuses task types an agent didn't advertise (`400 agent_unsupported_task`) — legacy agents allowed |
| `Idempotency-Key` | Persisted response replay for POST tasks/jobs so network hiccups don't create duplicates |

### 3. Multi-endpoint failover — if one C2 path dies, agents switch

- **Ed25519-signed, expiring rendezvous endpoint bundles**, each endpoint with its own SPKI pin
- Agents take `-rendezvous-file` / `-rendezvous-pubkey` and fail over automatically across endpoints
- Jittered reconnect and heartbeat ACK tracking

### 4. Agent matrix — prebuilt binaries, ready to run

| Target | Artifact | Notes |
|---|---|---|
| Windows x64 | `agent.exe` | Full-feature build |
| Linux amd64 | `agent-linux-amd64` / `agent-linux-amd64-experimental` | Full / experimental |
| Linux amd64 (core) | `agent-core-linux-amd64` | `-tags atomiccore`, ~**7.8 MB**, drops post-exploit modules and SQLite deps |
| Linux 386 | `agent-linux-386` | 32-bit x86 |
| Linux arm64 | `agent-linux-arm64` | ARMv8 |
| Linux armv5 / armv7 | `agent-linux-armv5` / `agent-linux-armv7` | Routers / embedded / Pi |
| Linux mips / mipsle | `agent-core-linux-mips` / `agent-core-linux-mipsle` | softfloat, aimed at MIPS routing gear |

Other prebuilt tools: `c2.exe`, `c2-tool.exe`, `enumerator.exe`, `packer.exe`, `loader.exe`, `loader-linux-amd64`, `propagator.exe`, `propagator-worker.exe`, `ransom.exe`, `stress.exe`, `stress-linux-amd64`.

Agent built-ins: heartbeat, idempotency cache, TTL/cancel, 1 MiB output cap, panic recover, `noop / ping / telemetry` tasks, plus:
- `local_privesc_check` — read-only scan of local OS/kernel privesc candidates
- `local_privesc_run` — **disabled by default**; runs built-in Linux privesc lab harnesses when explicitly enabled
- `update` — download → SHA-256 → Ed25519 verify → stage, no hot-swap

### 5. Auto-propagation — credentials and exploits

- **Connectors**: SSH (`x/crypto/ssh`, password auth, TOFU host keys, Run/Upload) and Telnet (full IAC negotiation and login state machine)
- **CredentialPolicy**: attempt limits / delays / backoff / lockout avoidance, with a 68-entry default credpack
- **Exploit plugins** (check-only by default; delivery only when a check hits):

| Plugin | Target |
|---|---|
| `V-01-shellshock` | Shellshock (CVE-2014-6271) |
| Apache RCE | Apache remote command execution surface |
| Struts2 | Struts2 OGNL RCE family |
| Drupal | Drupal vulnerability surface |
| `V-20-redis-unauthorized` | Redis unauthorized access |
| `V-22-redis-lua-sandbox` | Redis Lua sandbox escape (CVE-2022-0543) |
| `V-21-docker-api-unauthorized` | Docker API unauthorized (`/version` fingerprint → lab privileged container) |
| Log4Shell | Log4j2 JNDI |
| Ghostcat | Apache Tomcat AJP file read/include (CVE-2020-1938) |
| regreSSHion | OpenSSH server vulnerability surface |
| `V-23-webmin-15107` | Webmin expired-password command injection (CVE-2019-15107) |
| `V-24-vsftpd-234-backdoor` | vsftpd 2.3.4 backdoor (CVE-2011-2523) |
| `filedump_142` | Fictional lab service FileDump 1.4.2 reference plugin showing the full Check → Exploit → Executor flow |

- **Delivery loop**: artifact SHA-256 manifest → upload → remote `sha256sum` verification → `nohup` start → cleanup on failure
- **Safety valves**: fail-closed CIDR allowlist, protected IPs, bounded concurrent workers, redacted reports

### 6. Internal automation — mTLS worker + autopilot

- `propagator-worker` connects over **mTLS HTTPS JSON-RPC**; client cert required, CN bound to `worker_id`
- Leases, heartbeats, atomic reclaim of expired leases; reports assets, findings and job stats
- `mode=auto`: scoped TCP probe → protocol inference → all/specified plugin checks (exploit only when `check_only=false`) → optional SSH/Telnet credential propagation → optional artifact delivery
- Workers fetch artifacts from the C2 API with one-time tokens and verify SHA-256 + Ed25519 independently
- **Autopilot scheduler** (opt-in): creates one `mode=auto` job per cycle; with `follow_discovered_subnets=true` it appends the `/24` of online assets to the next cycle — worker-side `allowed-cidrs` remains enforced
- Agents auto-mark online when a matching delivered asset registers

### 7. Post-exploitation modules (all opt-in, off by default)

| Module | Capability |
|---|---|
| `persist` | Windows startup entries / Linux shell init / systemd user unit persistence lab |
| `evasion` | Process masquerading, timestomping (Windows), trace cleanup, anti-analysis probes (debugger/VM/sandbox artifacts) |
| `packer` / `loader` | `packer.exe` packing and `loader.exe` / `loader-linux-amd64` loading |
| `stealer` | Browser credentials, Windows Credential Manager, Linux crypto wallet files (lab demo) |
| `keylog` | Windows and Linux keylogging lab module |
| `ransom` | Ransomware simulator with recovery helper (`ransom.exe`, lab only) |
| `stress` | Capped HTTP / UDP / TCP / DNS / SYN (Linux) and ToxNetV2-derived protocol UDP vectors (`teamspeak`, `raknet`, `openvpn`, `vse`) (`stress.exe` / `stress-linux-amd64`) |
| `ircbot` | Minimal IRC command channel |
| `automation` | Scope-filtered wrappers for masscan / zmap / hydra / medusa / Shodan / Censys API clients |

### 8. Built-in Linux privesc lab — eligibility-gated, not blind firing

- **Dirty Pipe** (CVE-2022-0847, amd64 default)
- **PwnKit** (CVE-2021-4034, embedded gconv modules for amd64 / arm64)
- **sudo -u#-1** (CVE-2019-14287)

Structured eligibility gates + ATT&CK mapping (`docs/ATTACK-COVERAGE.md`). `local_privesc_check` only lists candidates; `local_privesc_run` is disabled by default. The slim core agent drops these heavy modules entirely.

### 9. Engineering & docs — ready to hack on

- **Verified on the build host (2026-12-31)**: `gofmt` clean, `go build ./...` and `go vet -unsafeptr=false ./...` pass, `go test -count=1 ./...` passes except the environment-bound Windows HKCU registry test (`internal/persist.TestWindowsRegistryRunKey`, access denied in the sandbox), `build-all.ps1 -Matrix` and `scripts/build-mirai.ps1` pass
- **Docs included**: `docs/PROTOCOL.md` (ATM2), `ARCHITECTURE.md`, `TESTING.md`, `OPERATIONS.md`, `PLUGIN-DEV.md`, `ATTACK-COVERAGE.md`, `LINUX-VULNS.md`, `BOTNET-MARKET-INTELLIGENCE.md`, `BOTNET-ATTACK-TECHNIQUES.md`, `BOTNET-VULNERABILITY-MATRIX.md`, `BOTNET-ECOSYSTEM.md`, `research/README.md` (GitHub ecosystem + 2025–2026 campaigns), `TOXNET-V2-RESEARCH.md`, `TOXNET-V2-INTEGRATION.md`, `MIRAI-LAB-EDITION.md`, `security/README.md`（后门审计）, `LAB-VM.md`, `GITHUB-TOOLS.md`, `DEVELOPMENT-PLAN.md`, `CHANGELOG.md`
- **Detection benchmark**: `scripts/detect-bench.ps1` offline bench (external capa / yara optional)
- **Example config**: `configs/c2.example.toml`, unknown keys rejected, fail-closed defaults
- Note: runtime verification on real vulnerable VMs is still in progress (see `PACKAGE-INFO.txt`)

---

### 10. Optional Mirai lab edition (opt-in, modernized 2016 stack)

`mirai/` is a separate, opt-in lab stack for exercising the 2016 Mirai protocol; it is **not** wired into Atomic-Lab's TLS/ATM2 agent gateway or `c2`:

- **CNC** (`mirai/mirai/cnc/`): Go module with env/flag configuration, mandatory DB credentials (DSN redacted in logs), parameterized SQL, `sha256:` password verification with legacy plaintext upgrade, loopback-only listeners, bounded connections, default 300 s / 4 concurrent attack limits, and an idempotent `schema.sql` bootstrap (50 top-level Go tests).
- **Bot** (`mirai/mirai/bot/`): C99 build with compile-time `MIRAI_CNC_HOST/PORT` and `MIRAI_SCAN_CALLBACK_HOST/PORT` (loopback defaults), XOR-encoded endpoint table, and a runtime fail-closed `MIRAI_SCAN_CIDRS` scan allowlist (default `127.0.0.0/8`).
- **Loader / DLR / tools**: configurable loopback defaults, compile-time macro validation, bounded connections/timeouts/downloads, Go `scanListen` plus C helpers.
- **Build / verification**: `scripts/build-mirai.ps1` cross-builds the C components with Zig and CNC/scanListen with Go into `bin/mirai/`; the POSIX `mirai/build.sh` wrapper covers host bot + CNC + tools + loader + DLR. The untouched upstream snapshot remains in `third_party/_mirai-2016/`.

Details, quick start and runtime-verification status: [docs/MIRAI-LAB-EDITION.md](docs/MIRAI-LAB-EDITION.md) · component README: [mirai/README.md](mirai/README.md).

---

## 🚀 Quick start

```powershell
# 0) Clone
git clone https://github.com/mcgx1/atomic-lab.git
cd atomic-lab

# 1) Self-check: gofmt / go vet / go test in one shot
.\scripts\check-all.ps1

# 2) Rebuild the full platform matrix; artifacts land in bin\
.\scripts\build-all.ps1 -Matrix
```

```text
bin\
 ├─ agent.exe                    <- Windows full agent
 ├─ agent-core-linux-amd64       <- ~7.8 MB slim core (no SQLite / post-exploit)
 ├─ agent-linux-arm64 / armv5 / armv7 / 386
 ├─ c2.exe   c2-tool.exe         <- control center + bootstrap tool
 ├─ propagator.exe / propagator-worker.exe
 └─ packer.exe / loader.exe / ransom.exe / stress.exe ...
```

**Bootstrap order**: copy `configs\c2.example.toml` to `configs\c2.toml` and edit per comments → use `c2-tool.exe` to bootstrap admin, API token, enrollment, lab certs and RPC certs → start `c2.exe` → run agents inside isolated VMs. Full steps in `docs/OPERATIONS.md` and `docs/LAB-VM.md`.

---

## 🌐 Community

<div align="center">

### ✈️ Telegram: [@hacknetmcgx](https://t.me/hacknetmcgx)

### 🏴 Recommended community: Hack Forums

### 👉 [https://hackforums.net/](https://hackforums.net/)

</div>

**Hack Forums** is a free online discussion community for hackers and penetration-testing enthusiasts, founded in **2005**. It spans everything from computer security and programming to tool sharing and tutorials — a place to exchange ideas, share write-ups, and find resources ranging from legitimate pentest tooling to malware research.

- 🧵 When you post or reply on Hack Forums, feel free to drop the repo link so more people discover **the free Atomic-Lab**
- ✈️ Telegram contact: [@hacknetmcgx](https://t.me/hacknetmcgx)
- 🐙 GitHub repo (source & issues): `https://github.com/mcgx1/atomic-lab`
- 📣 Promo copy is ready to paste: [Forum post (English)](FORUM-POST.md) · [README (中文)](README.zh-CN.md)

> If Atomic-Lab helped you: **leave a Star ⭐ and reply on Hack Forums** — that's the best way to ask for more updates.

---

## ❓ FAQ

<details>
<summary><b>Is it really 100% free?</b></summary>
<br>
Yes. No license key, no subscription, no feature wall — the source and all 35 prebuilt binaries are in the repo. If it's useful, just give it a Star.
</details>

<details>
<summary><b>Which platforms are supported?</b></summary>
<br>
Windows x64; Linux 386 / amd64 / arm64 / armv5 / armv7; and MIPS / MIPSle (softfloat slim core). That's 8 platform/arch targets and 35 prebuilt artifacts (23 core + 12 opt-in Mirai lab).
</details>

<details>
<summary><b>Is it lab-only?</b></summary>
<br>
Yes — for isolated labs you own or are explicitly authorized to use, such as local VM ranges and authorized red-team exercises. The CIDR allowlist is fail-closed with protected IPs to keep impact inside the lab. Never use it against systems you don't own or lack written permission to test.
</details>

<details>
<summary><b>Why does it ship ransomware and stealer modules?</b></summary>
<br>
They exist to rehearse detection and response in isolated ranges. Every one is an opt-in switch and off by default; the slim core build strips those modules and the SQLite dependency entirely.
</details>

<details>
<summary><b>Where can I discuss, ask questions and meet people?</b></summary>
<br>
<a href="https://t.me/hacknetmcgx">Telegram — @hacknetmcgx</a> for direct contact, or <a href="https://hackforums.net/">Hack Forums — https://hackforums.net/</a>, a free and open online community founded in 2005. You can also open a GitHub Issue.
</details>

---

<div align="center">

**Atomic-Lab** · Free forever · Written in Go 🧪

Telegram · [@hacknetmcgx](https://t.me/hacknetmcgx) · Hack Forums · [https://hackforums.net/](https://hackforums.net/) · GitHub · `https://github.com/mcgx1/atomic-lab`

<sub>For isolated lab and authorized environments only · Use responsibly and legally.</sub>

</div>
