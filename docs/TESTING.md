# Atomic-Lab Testing Guide

All tests use loopback sockets, `httptest`, or in-memory mocks. No test contacts external hosts. Use the isolated lab VM only; never point the propagation CLIs at public targets.

## Toolchain

A portable Go 1.27.5 is in `../.tools/go` (next to the repository). From PowerShell:

```powershell
cd Y:\新建文件夹\atomic-lab
Set-ExecutionPolicy -Scope Process Bypass
. .\scripts\goenv.ps1
go version
```

## Commands

```powershell
go build ./...
go vet ./...
go test ./...
go test -v ./internal/propagation/exploit
```

`go test -race ./...` requires CGO and a C compiler; this host has no gcc, so the race variant currently reports `-race requires cgo`. Run it in an environment with gcc to get race coverage.

## Packages and test coverage summary

| Package | Tests / coverage highlights |
|---|---|
| `internal/protocol` | frame round-trip, bad magic/version, oversized/truncated frames, strict JSON, consecutive frames |
| `internal/auth` | Argon2id hash/verify/salt, token/HMAC binding, token-bucket limiter with fake clock |
| `internal/config` | defaults, TOML override, unknown key rejection, invalid values/CIDRs |
| `internal/store` | migrations idempotent, users/conflicts, login state, API tokens, enrollment consumption/exhaustion, agents upsert/offline, tasks, audit |
| `internal/hub` | register/replace/remove, queue-full, max agents, broadcast non-blocking, idle sweep, concurrent access |
| `internal/gateway` | real TLS 1.3 registration/heartbeat/offline, bad HMAC, bad version, exhausted enrollment |
| `internal/api` | auth/RBAC 401/403, task create/dispatch/cancel, audit, agents online flags, strict JSON |
| `internal/api` (ext) | `/plugins`, `/assets`, `/findings`, `/propagation/jobs` create/list/get RBAC; `/artifacts` list, one-time download token, token download, reuse/wrong id rejected; DownloadClient against httptest TLS API |
| `internal/api` (admin) | users list/create/patch/delete (one-time password verifies with Argon2id, duplicate 409, invalid role 400, last-admin protect 409, self protection), tokens create/list/revoke (plaintext returned once, hash stored, revoke) |
| `internal/api` (idempotency/metrics) | `TestAPIIdempotencyPropagationJobsAndTasks`: repeated key returns identical 201 + `Idempotency-Replayed`, one job/task created, different key creates new, viewer 403 not cached, invalid key length 400, failed 400 not cached; `TestAPIMetricsSnapshot`: read metrics totals/state maps update after job creation |
| `internal/artifacts` | Put/List/Get/ReadVerified, manifest replace, blob tamper digest failure, manifest signature tamper, wrong public key, invalid id; one-time token/wrong artifact/expiry/cleanup |
| `internal/admin` | SSH public-key auth, unauthorized key rejection, RBAC viewer/operator/admin, task dispatch/cancel/audit, host key persistence |
| `internal/agent` | real TLS end-to-end: registration, heartbeat ACK, noop success, unsupported task failure, context cancellation, wrong pin rejection; `TestExtendedAgentTasks`: local_privesc_check read-only candidates, telemetry, privesc_run disabled/honest, cancel/deadline, output limit; `TestAgentSignedUpdateStaging`: signed update staging, digest/signature/not-configured rejection |
| `internal/agent` (post-exploit) | `TestPostExploit*`: every new task returns `ERR_POST_EXPLOIT_DISABLED` by default; persistence install/status/uninstall on a fake root; evasion check/clean/timestomp; credential harvest on a fake home; ransom encrypt→store key→decrypt round-trip; UDP attack vector stats and missing-scope rejection; keylog start/duplicate/stop/dump lifecycle |
| `internal/persist` | cron.d contents (`@reboot` + schedule), systemd unit + wants link, rc.local insertion before `exit 0`/no duplicate/clean uninstall, XDG desktop file, authorized_keys block idempotent + preserves existing keys, `profile` block in existing `~/.bashrc` (duplicate-safe, exact restore, fresh homedir creates `~/.profile`), `userunit` systemd --user service + `default.target.wants` link install/status/uninstall, `usercron` against in-memory fake crontab (preserves other jobs, duplicate-safe, exact restore), Windows HKCU Run key lifecycle, Windows Startup-folder `.cmd` launcher (content + quoted command line, install/status/uninstall), shell quoting, unknown method rejection |
| `internal/evasion` | `Inspect` returns probes; secure log/history wipe on fake root leaves unrelated files intact; directories refused; timestomp/spoof mtime; wipe overwrites+removes; masquerade rewrites argv (and comm on Linux) |
| `internal/pack` | AES-256-GCM round-trip, plaintext absent from container, wrong-key/tamper/truncation rejected, bundle append/extract round-trip, plain stub not packed, corrupted trailer length rejected, random padding 0..65536 still extracts/decrypts and removes the container magic from the fixed offset, negative/oversized padding rejected |
| `internal/stress` (vectors) | HTTP POST randomized headers/body; HTTP RateLimit enforced (5 requests at 50/s take ≥70 ms); UDP loopback packet/byte counts; TCP connect flood; slowloris sends incomplete header block; DNS query flood (`dnsq`) packet shape (RD, QDCOUNT=1, QTYPE=A, QCLASS=IN, random qname) + loopback counts; ToxNetV2-derived protocol UDP vectors (`teamspeak`, `raknet`, `openvpn`, `vse`) exact wire-shape + loopback counts, out-of-scope rejection before send, payload-size validation, rate-limit/cancel behavior; scope required, out-of-scope/hostname rejected, concurrency/duration caps, unknown vector, raw SYN unsupported on non-Linux |
| `internal/toxnet` + `cmd/toxrelayd` | 42 + 4 tests: 64-hex admin allowlist/constant-time auth, default-deny, command parsing and payload bounds (32 KiB, duplicate keys, nesting 64), task-type allowlist/capability rules, exec/mass OS filters, cancel, replay/duplicate suppression, UTF-8 reply chunking, JSONL framing/line bounds, real SQLite store + real hub + `HubNotifier` lease/push/cancel, audit rows, helper-process `RunWithTransport`; standalone CLI flags and smoke path |
| `internal/toxnet` policy extension | Read-only vs full admin roles, invalid/overlap/65-key validation, per-admin token-bucket burst/refill/independence with injected clock, mandatory envelope IDs for all mutation commands, default-false compatibility, audit/log role+rate-limit distinction without payloads; CLI/config wiring |
| `internal/stress` evolution | HTTPS Scope port helper, HTTP keep-alive/no-cache mode and reuse, `slowpost` RUDY headers/dribble/cancel/scope, `raknet-handshake` wire shape, optional protocol preflight response validation (`vse`/`raknet`/`raknet-handshake`/`openvpn`; teamspeak skipped), mismatch/short/timeout cases |
| `internal/botnet` + `cmd/botnet-catalog` | 15 package tests + 8 CLI tests: embedded 122 entries, 120 downloaded/1 too_large/1 not_found, filters/search/stats, 27 family profiles, verify of real collection (120 ZIP sizes match catalog, 2 skipped) and temp-fixture failures; generator reproducibility |
| `internal/pack` / `cmd/loader` / `internal/evasion` / `internal/persist` hardening | Packer v2 stub-bound AAD + obfuscated trailer/padding, v1 compatibility, boundary-leak/AAD/truncation tests; loader memfd seals/CLOEXEC + env filtering + argv name unit tests; Linux real `/proc/self/cmdline` masquerade test (compile-only on Windows); persist unterminated-block refusal, original-mode restore, systemctl error aggregation |
| `internal/propagation/exploit` recent CVEs | `V-25` TBK DVR, `V-26` D-Link DIR-823X, `V-27` React2Shell, `V-28` XWiki: 16 plugin tests with httptest/malformed/oversize/cross-host-redirect mocks, check-only/no-RCE assertions, registry/enumerator coverage |
| `integrations/toxnetv2` (nested module) | Pure-Go tests with `CGO_ENABLED=0`: protocol JSONL strict validation/allowlist/limits and bootstrap node parsing; cgo transport main is compile-checked via API stubs only, real libtoxcore link/DHT left to Linux |
| `internal/hub` / `internal/gateway` | Broadcast queued/dropped counts with open/full/closed sessions, zero-snapshot fan-out benchmark; 32-frame write-burst ordering + coalescing, flush-before-encode-error test, write pump benchmark; read-loop single timestamp |
| `mirai/mirai/cnc` (nested module) | 50 top-level tests / 62 PASS lines: config redaction, attack parsing/ranges/caps, whitelist prefix math, client-list concurrency, attack gate, sqlmock DB login/plaintext upgrade/transactional attack gate, net.Pipe API/bot handshake |
| `mirai/mirai/bot/tests` | Standalone C scanner allowlist test: 13,203 checks, 0 failures (default loopback, fail-closed malformed env, `/0` and network 0 rejection, host-bit masking, /32) |
| `internal/stealer` | fake root/home harvest: passwd/shadow hashes, SSH private key (pub/known_hosts skipped), AWS credential file, bash+PowerShell history, sensitive env names only, wallet/kdbx/pem extra-dir scan, budget/truncation; Windows fake Chrome profile built with DPAPI-protected Local State key + AES-256-GCM `v10` blob, legacy `v10`+DPAPI and raw DPAPI rows decrypt correctly; `Cookies` DB rows: GCM with SHA-256(host) prefix stripped, legacy v10+DPAPI, plaintext value, unsupported v20 reported with note |
| `internal/ransom` | nested tree encrypt→ciphertext has magic/no plaintext/originals removed→re-encrypt skipped→wrong key fails leaving ciphertext→correct key restores byte-for-byte; tampered ciphertext rejected; root/empty/bad extension refused; PEM key round-trip |
| `internal/keylog` | buffer auto-flush, stats, 0600 log (non-Windows), Run stops on context cancel; Windows plainASCII + special keys/modifiers, synthetic `scanKeys` pass exercising press/hold/release, Enter and Shift with foreground-layout translation, clipboard set→snapshot→sequence-advance round trip (restores original clipboard) and `clipboardMonitor` baseline/change/no-change logging; Linux US keymap Shift/Caps + evdev event state machine (compile/cross-vet) |
| `internal/stealer` (Credential Manager) | `TestWindowsCredentialManagerRoundTrip`: `CredWriteW` throwaway generic credential → `CredEnumerateW` finding with target/username/UTF-16 secret/type note → `CredDeleteW` removes it |
| `internal/labcert` | exercised by gateway/agent tests (self-signed cert + SPKI pin) |
| `internal/vault` | AES-GCM round-trip, random nonce, tamper/wrong key/short input, key file persist/bad key |
| `internal/propagation` | scope fail-closed, SSH/Telnet login+Run+Upload via local mock servers, TOFU mismatch, credential loop, artifact validate/tamper, delivery upload→sha256sum→nohup, CIDR expansion, concurrent job report redaction/online/outside-scope/auth-fail, encrypted credential profile |
| `internal/propagation/exploit` | FileDump 1.4.2 (4 tests), Redis unauth (2), Docker API unauth (2), Shellshock (2), Apache 2.4.49/2.4.50 (2), Log4Shell (2), Ghostcat AJP13 (2), Struts2 S2-045 (2), Drupalgeddon2 (2), OpenSSH regreSSHion (banner fingerprint/candidate Check 9.6p1 vs 9.8p1/10.0p1, honest lab_harness_required, Enumerator), registry errors |
| `internal/store` (jobs) | propagation job create/lease/heartbeat/progress/completion, lease expiry reclaim, scoped `ExpireStaleAutopilotJobs` expiry (operator pending jobs untouched), asset upsert/MarkAssetsOnlineByIP, exploit finding upsert/list |
| `internal/propagatorrpc` | mTLS server/client with generated CA/server/worker certs: lease, no-second-job, heartbeat, progress/final report, asset/finding persistence, delivered→online via MarkAssetsOnlineByIP, CN mismatch 403, missing client cert rejected; `TestMTLSStaleLeaseRejectedAndZeroWrites`: missing lease_id rejected, lease expiry→re-lease with new lease_id, stale heartbeat/report 409 with zero asset/finding writes, fresh lease completes |
| `cmd/propagator-worker` | `TestRunExploitJobShellshockCheckAndExploit` (mock Shellshock: exploit mode → asset exploited + finding success; check-only → vulnerable/not_attempted; out-of-scope skipped), status priority/delivery-capability tests |
| `cmd/propagator-worker` (auto) | `TestRunAutoJobProbesAndExploitsOpenPort`: auto mode TCP-probes an open mock Shellshock port, infers http protocol, runs plugin exploit, reports finding success + `auto_probed=1/open_ports=1/exploited=1`; closed port yields `open_ports=0/no_open_ports=1` and no plugin findings; `TestRunAutoCheckOnlyDoesNotAttemptCredentialsOrDelivery`: check-only auto job with credentials+artifact sends zero bytes to an SSH listener |

## Mock services

- Mock SSH server: password `labuser/labpass`, handles `id`, `whoami`, `base64 -d > path`, `chmod`, `sha256sum -- path`, `nohup path ...`, `rm -f -- path`.
- Mock Telnet server: IAC WILL ECHO/SGA, login/password prompts, shell prompt, marker printf, `id`, base64 upload.
- Mock Redis: RESP PING/INFO/SET/GET/DEL, optional NOAUTH mode.
- Mock Docker: `httptest` Engine API `/version`, `/containers/create`, `/start`, `/exec`, `/exec/{id}/start`, `DELETE /containers/{id}`.
- Mock Shellshock CGI: `httptest` server executes only lab echo/id commands when Shellshock header is present; patched mode ignores payload.
- FileDump mock: 1.4.2 answers `/backup` overflow with reverse callback; 1.4.3 patched version does not callback.

## Manual smoke examples

```powershell
# CLI binaries already built under bin\
.\bin\c2-tool.exe certgen -cert certs\c2-server.crt -key certs\c2-server.key -hosts "127.0.0.1,localhost"
.\bin\c2-tool.exe bootstrap-admin -db data\c2.sqlite3 -username admin
.\bin\c2-tool.exe create-token -db data\c2.sqlite3 -name lab-admin -scopes admin -ttl-hours 24
.\bin\c2-tool.exe create-enrollment -db data\c2.sqlite3 -name lab -max-uses 10 -ttl-hours 72
.\bin\c2-tool.exe sshkey -out configs\admin_ed25519_key -comment admin
# append printed ssh-ed25519 line to configs\admin_authorized_keys
Copy-Item configs\c2.example.toml configs\c2.toml
.\bin\c2.exe -config configs\c2.toml

# Agent (other terminal, lab host)
$env:ATOMIC_C2="127.0.0.1:1995"; $env:ATOMIC_ENROLL_ID="enr_..."; $env:ATOMIC_ENROLL_TOKEN="..."
$env:ATOMIC_SERVER_PIN="<spki_pin_sha256>"
.\bin\agent.exe

# Standalone propagation job (requires allow-list; lab only)
$env:ATOMIC_LAB_PASSWORD="<lab-password>"
.\bin\propagator.exe -targets 127.0.0.1:2222 -protocol ssh -username labuser -allowed-cidrs 127.0.0.0/8 -concurrency 2

# C2 mTLS RPC + worker
.\bin\c2-tool.exe rpccerts -dir certs -hosts "127.0.0.1,localhost" -client-cn worker-1
.\bin\c2-tool.exe create-job -db data\c2.sqlite3 -name lab-job -cidrs 192.168.56.0/30 -ports 22 -protocol ssh -targets 192.168.56.21 -concurrency 2
.\bin\c2-tool.exe list-jobs -db data\c2.sqlite3
.\bin\propagator-worker.exe -rpc-url https://127.0.0.1:7443 -worker-id worker-1 -allowed-cidrs 192.168.56.0/24 -username labuser -password "<lab-password>" -once
```

## CI recommendation

Run `go vet ./...`, `go test ./...`, `go build ./...`; on a gcc-enabled runner add `go test -race ./...` and `govulncheck ./...`. Keep all integration targets on loopback or Host-only lab VMs.

## Task lease, idempotency and rendezvous tests (pass 10)

New in this iteration:

```powershell
. .\scripts\goenv.ps1
go test ./internal/store -run 'TaskAssignment' -count=1 -v
go test ./internal/agent -run 'TestAgentDeliversOfflineTaskAssignmentOnReconnect|TestAgentFailsOverAcrossSignedPinnedEndpoints|Idempotency|Journal' -count=1 -v
go test ./internal/rendezvous -count=1 -v
go test -count=1 ./...
.\scripts\build-all.ps1 -Matrix
```

- `internal/store/task_assignments_test.go`: lease acceptance, stale lease/attempt/agent
  rejection with zero state change, duplicate-result idempotency, terminal immutability,
  safe-task lease expiry requeue vs side-effect `needs_reconcile`, task TTL expiry, cancel,
  multi-agent `all` aggregation.
- `internal/agent/tasklease_test.go`: full loopback gateway+agent flow where a task created
  for an offline agent stays pending, then is leased/pushed after registration, accepted
  with lease fencing, and completed (`attempt=1`, lease cleared, `{"pong":true}`).
- `internal/agent/rendezvous_test.go`: signed bundle with closed primary endpoint, wrong-pin
  endpoint and live secondary; agent fails over to the secondary and registers; tampered
  bundle rejected at construction.
- `internal/rendezvous/rendezvous_test.go`: sign/verify round trip, priority sorting, pin
  normalization, tamper, wrong key, expiry, invalid bundles.
- `internal/agent/taskdedupe_test.go` updated to ignore `TASK_ACCEPT` frames before
  `TASK_RESULT` when drive-testing `handleTask` over `net.Pipe`.
