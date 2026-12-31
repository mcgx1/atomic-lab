# Atomic-Lab Architecture (implemented milestone)

```
Admin SSH (internal/admin) ──┐
HTTPS API (internal/api)  ──┼──► SQLite store (internal/store) + Hub (internal/hub)
Agent TLS gateway (internal/gateway) ──► ATM2 protocol (internal/protocol)
                                          │
                    cmd/agent (internal/agent) ◄── TLS 1.3 SPKI pin + HMAC enrollment
                                          │
  Optional Tox operator channel           │
  Tox client → tox-transport (cgo)        │
    → internal/toxnet → store/hub ────────┘
                                          │
                    cmd/propagator (internal/propagation)
                      ├─ Scope allow-list / protected IPs
                      ├─ Engine: SSH connector, Telnet connector
                      ├─ Artifact: manifest + sha256 + upload/verify/nohup
                      ├─ Job runner: concurrent workers, classified results
                      └─ exploit plugin registry + enumerator
                           ├─ V-FileDump-1.4.2-stack-overflow
                           ├─ V-20-redis-unauthorized
                           ├─ V-21-docker-api-unauthorized
                           └─ V-01-shellshock
```

## Package responsibilities

| Package | Responsibility |
|---|---|
| `internal/protocol` | ATM2 21-byte header framing, strict JSON payloads, message structs |
| `internal/auth` | Argon2id password hashing, tokens/nonces, bot HMAC, rate limiter |
| `internal/config` | TOML config defaults, strict decode (unknown keys rejected), validation |
| `internal/store` | Pure-Go SQLite (`modernc.org/sqlite`), WAL, single writer, transactional migrations; users/API tokens/enrollments/agents/tasks/audit/exploit_findings schema |
| `internal/hub` | Thread-safe session registry, bounded per-agent queue, non-blocking send/broadcast, idle sweep |
| `internal/gateway` | TLS 1.3 agent ingress, challenge/HMAC handshake, heartbeat ACK, task result persistence, offline marking |
| `internal/api` | HTTPS REST v1, bearer token hash auth, RBAC scopes, task dispatch/cancel, audit |
| `internal/admin` | SSH public-key admin server, command registry/RBAC, audit, Ed25519 host key auto-create |
| `internal/agent` | TLS pin verification, HMAC enrollment, heartbeat, task executor (noop/ping), idempotency cache, jittered reconnect |
| `internal/toxnet` | Optional ToxNetV2-derived operator router: Tox public-key allowlist, SQLite store task creation, replay/idempotency, audit, bounded JSONL relay; `HubNotifier` pushes leases to live sessions |
| `integrations/toxnetv2` | Separate nested Go module: cgo `tox-transport` sidecar (libtoxcore 0.2.25, savedata, friend allowlist, JSONL) plus pure-Go protocol/bootstrap tests |
| `cmd/toxrelayd` | Standalone store-only JSONL relay (shares SQLite, no live hub push) |
| `internal/labcert` | self-signed ECDSA P-256 cert + SPKI pin, TLS 1.3 config |
| `internal/vault` | AES-256-GCM secret encryption, key file/env management |
| `internal/artifacts` | manifest.json, SHA-256, Ed25519 signatures, one-time short-lived download tokens, TLS download client |
| `internal/propagation` | Scope, SSH/Telnet connectors + Executors, credential profiles, artifact delivery, concurrent job runner |
| `internal/propagation/exploit` | Plugin interfaces/registry, enumerator, FileDump/Redis/Docker/Shellshock plugins |
| `internal/propagatorrpc` | mTLS HTTPS JSON RPC: worker lease/heartbeat/results; client cert CN bound to worker_id; client helper |
| `cmd/c2` | Runs gateway + API + admin SSH with graceful shutdown |
| `cmd/c2-tool` | certgen, sshkey, bootstrap-admin, create-token, create-enrollment, list-users |
| `cmd/agent` | Linux agent binary with env/flag config |
| `cmd/propagator` | Standalone lab propagation CLI (scope required) |
| `cmd/propagator-worker` | Leases C2 jobs over mTLS, runs local propagation, reports assets/stats, heartbeats lease |
| `cmd/enumerator` | Standalone exploit plugin enumerator CLI (check-only default) |

## Security properties implemented

- No default accounts or seed tokens; admin bootstrap via local `c2-tool`.
- Passwords Argon2id (admin accounts); API token/enrollment token stored only as SHA-256 hex.
- TLS 1.3 on agent gateway and API; agent verifies SPKI pin against constant-time comparison.
- `bot` HMAC challenge bound to nonceA, nonceS, session_id, agent_id; enrollment use atomic; replay of old challenge fails.
- Admin SSH only authorized public keys mapped to enabled DB users; role checked per command.
- Outbound propagation is fail-closed: empty `allowed_cidrs` denies everything; hostnames rejected; protected IPs excluded; no destructive `rm -rf` of system directories; only artifact path cleanup.
- Vault AES-256-GCM with random nonce; tamper/wrong-key detected.
- Artifact sha256 verified remotely before start.
- Logging/report redaction of passwords/tokens; no plaintext credentials in audit.

## Known limitations (next milestones)

- Worker RPC handles both credential (`mode=credential`) and plugin (`mode=exploit`) jobs; exploit mode reports findings and can deliver artifacts via shell-capable Executors (`redis` executor is not delivery-capable).
- Online confirmation is by source-IP match when an agent registers (`MarkAssetsOnlineByIP`); NAT/proxied callback addresses would need an explicit asset token binding.
- Agent tasks: `noop`/`ping`/`telemetry`/`local_privesc_check`/`local_privesc_run`/`update`; optional post-exploitation families (persist/evasion/harvest/ransom/keylog/attack) are gated behind `-enable-post-exploit` and return `ERR_POST_EXPLOIT_DISABLED` by default.
- Redis exploit is safe SET/GET/DEL primitive, not file-write RCE; Docker plugin creates privileged container (lab only).
- HTTP API `Idempotency-Key` is persisted (migration v3) for POST tasks/jobs; non-2xx responses are not cached.
- `go test -race` requires CGO/gcc; current environment lacks it; regular test/vet pass.
- No full vulnerable-firmware VM images or automated lab provisioning scripts included.
- Optional Tox channel: `transport_bin` cgo sidecar requires Linux + libtoxcore >= 0.2.23 (baseline 0.2.25); see `docs/TOXNET-V2-INTEGRATION.md`. It is disabled by default and does not replace the TLS agent transport.
- `mirai/` is an opt-in, separately built optimized Mirai lab edition (C bot/loader/dlr + Go CNC), not part of the root Go module or wired into Atomic agent tasks. See `docs/MIRAI-LAB-EDITION.md`.
