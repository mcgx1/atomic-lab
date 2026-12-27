# Atomic-Lab 架构评审与优化报告

> 评审对象：`Y:\新建文件夹\atomic-lab` 当前工作区文件快照。  
> 评审角色：软件架构师 / 安全架构评审。  
> 方法：静态阅读全部关键入口、数据模型、调度/执行/插件/交付链路，辅以只读的 `gofmt -l`、`go build`、`go vet`、`go test -count=1 -cover`、Linux 交叉编译与 race 探测。除本报告外未修改任何源码、配置、脚本或二进制。  
> 说明：仓库当前没有 `.git` 目录，PATH 中也没有 `git`，因此无法核对提交历史、工作树差异或“某修复是否已提交”；以下结论全部以当前文件内容为准。工作量是熟悉代码后的单人估算，单位为“人日”，包含实现与自动化测试，不包含采购/搭建真实 VM 环境。

---

## 1. 执行摘要

**成熟度结论：这是一个功能面很宽、单机演示链路已经打通、测试也较扎实的“实验室原型/Beta”，还不是可以无人值守运行的安全自动化平台。** 它已经具备真实可用的协议框架、mTLS Worker、资产/漏洞/任务模型、签名制品与多种插件，但控制面的策略与调度、租约一致性、任务归属、制品交付能力仍停留在原型语义；尤其是“C2 配置宣称的 Scope”与“真正生效的 Scope”不一致、HTTP 重定向可绕过目标范围、租约无 fencing、以及未经真实 VM 验证的 SUID 覆盖 harness，属于使用前必须处理的问题。当前最合适的运行方式是：**人工值守、默认 `check_only=true`、仅一次性 Host-only/隔离 VM、仅由显式 Worker `-allowed-cidrs` 兜底**。

### Top 5 优先事项

| 优先级 | 事项 | 对应问题 | 为什么排前面 |
|---|---|---|---|
| 1 | 建立唯一、可执行的策略面，并在每个出站 HTTP 跳转上复核 Scope | P0-1、P0-2 | 当前 C2 的 Scope 配置大多不生效，且已校验的首跳可被 302 带到任意主机；这是范围边界本身 |
| 2 | 给 Worker 租约加 fencing token，把结果/发现/完成做成一个受租约约束的事务 | P0-3 | 无 fencing 的过期 Worker 与重租 Worker 可并存；报告分多次提交，失租后仍可能产生不可回滚的副作用 |
| 3 | 内置 Dirty Pipe SUID harness 设为显式实验构建，并补齐互斥、持久恢复与真实 VM 验证 | P0-4 | 失败/被 kill 时可能留下被改写的 setuid 二进制；并发任务无锁，外部 harness 还可经符号链接越界执行 |
| 4 | 把“能力声明—制品大小—上传方式—退出码”对齐，修通真实 10.49 MiB Agent 的端到端投递 | P1-1 | 只有 SSH 能可靠承载真实 Agent；多个 HTTP/Telnet Executor 上限仅 4 MiB，自动流水线会在“已利用但投递失败”处断开 |
| 5 | 补齐调度生命周期与任务归属：autopilot 可恢复、任务按 Agent 分配、资产状态不被覆盖 | P1-2、P1-3、P1-4、P1-6 | 一个卡死的 job 会让 autopilot 永久停工；任务结果可被任一 Agent 覆盖；资产 online 状态会在下一轮被降级 |

---

## 2. 系统架构全景

### 2.1 组件图

```mermaid
flowchart LR
    subgraph Ops["运维面（应仅限管理网/Loopback）"]
        CLI["c2-tool\n本地 DB/密钥/制品管理"]
        SSH["Admin SSH\ninternal/admin"]
        REST["HTTPS API\ninternal/api"]
    end

    subgraph C2["cmd/c2 单进程控制面"]
        SCHED["autopilot.Scheduler\n定时 Tick"]
        APP["应用适配层\nAPI/SSH handlers"]
        HUB["hub.Hub\n内存会话表"]
        GW["gateway.Server\nTLS 1.3 + ATM2"]
        RPC["propagatorrpc.Server\nmTLS JSON RPC"]
        ART["artifacts.Store\nmanifest + blobs + Ed25519"]
    end

    DB[("SQLite\nWAL / 单连接")]
    FS[("本地文件\ncerts / secrets / artifacts / logs")]
    INTEL["Shodan / Censys\n可选情报 API"]
    WORKER["cmd/propagator-worker\nmTLS 客户端 + 本地 Scope + 租约心跳"]
    TARGETS["隔离 Lab 目标\nSSH/Telnet/HTTP/AJP/Redis/Docker..."]
    AGENT["cmd/agent\nLinux/amd64 为主"]
    OPTS["可选库/CLI\nmasscan/zmap/hydra/medusa/IRC/stress"]

    CLI --> DB
    CLI --> FS
    SSH --> APP
    REST --> APP
    APP --> DB
    APP --> HUB
    HUB --> GW
    GW --> DB
    GW <--> AGENT
    SCHED --> DB
    SCHED -. HTTPS .-> INTEL
    RPC --> DB
    RPC <--> WORKER
    WORKER --> TARGETS
    TARGETS -. callback/后门会话 .-> WORKER
    WORKER -->|"下载制品（Bearer + 一次性 Token）"| REST
    WORKER -->|"交付 Agent 并启动"| TARGETS
    TARGETS -->|"Agent 注册/心跳/结果"| GW
    APP --> ART
    ART --> FS
    OPTS -. 尚未接入调度主链 .-> DB
```

### 2.2 数据流

1. **引导与凭据**：`c2-tool` 直接打开 SQLite 做迁移并创建用户、API Token、Enrollment；`certgen`/`rpccerts`/`artifact-keygen`/`profile-create` 在本地生成证书、签名密钥、加密凭据 profile。Admin SSH 使用 `authorized_keys` 注释映射用户名；API 使用 Bearer Token 的 SHA-256 哈希查库。
2. **任务（Agent 通道）**：Operator 通过 API/Admin 创建 `tasks` 行。若 selector 在线，C2 立即把 `TASK_ASSIGN` 放入 Hub 内存发送队列；否则任务留在 `pending`，没有后台补偿投递。Agent 回 `TASK_RESULT`，Gateway 直接按 `task_id` 更新 `tasks`。
3. **传播 Job**：API、Admin `c2-tool` 或 autopilot 写 `propagation_jobs`（pending）。Worker 用 mTLS 调 `/rpc/v1/lease` 取最老的 pending 或租约过期的 running；本地按 `-allowed-cidrs`/`-protected-ips` 执行，期间心跳续租，最后把 `TargetResult`、`FindingReport`、`stats` 一次性 `Final=true` 上报，Job 标为 `completed`。
4. **Worker 执行模式**：
   - `credential`：`Propagator.RunJob → Engine.TryCredentials → SSH/Telnet Connector → Deliver`。
   - `exploit`：`exploit.DefaultRegistry().Enumerate`，每个 target×plugin 做 Fingerprint → Check →（可选）Exploit/重试；成功且存在可用 Executor 时自动 `Deliver(artifact)`。
   - `auto`：先做有界 TCP connect 探测（端口推断协议）→ 对存活目标执行 exploit 枚举 → 对存活 SSH/Telnet 目标执行凭据传播并可顺带交付制品。实际投递次数取决于哪条路径先成功及报告聚合。
5. **结果落库**：RPC 对每个 `TargetResult` 做 `UpsertAsset(address,port,status)`；对每个 finding 找/建 asset 后 upsert `exploit_findings`；最后写 stats/state。没有独立“投递事实”“资源清理台账”或“每 Agent 任务分配”表。
6. **Agent 上线确认**：Gateway 校验 enrollment HMAC 后消费一次使用额度，`UpsertAgent(online)`，随即按**来源 IP** 把该地址上状态为 `delivered/delivered_no_callback/login_ok/auth_ok` 的**所有端口资产**标为 `online`，再把会话放入 Hub。
7. **反馈环**：autopilot 每周期若不存在 `mode=auto` 且 `name LIKE prefix%` 的 pending/running Job，就用配置 CIDR、在线资产 `/24`、Shodan/Censys 命中（`/32` + 端口）构造下一 Job。因此资产状态、Job 终止语义和发现结果都会反向影响下一轮扫描面。
8. **制品**：C2 的 `artifacts.Store` 以目录 + `manifest.json` 保存；Worker 用带 write scope 的 API Token 申请一次性下载 Token（默认 5 分钟、仅内存、重启失效），下载后校验 size/SHA-256，再以本地固定的 Ed25519 公钥验签；本地 `-artifact` 或 `job.ArtifactPath` 没有同样强制的签名校验。

### 2.3 信任边界

| 边界 | 认证/授权现状 | 主要风险 |
|---|---|---|
| Operator → API | TLS 服务端证书（无客户端证书）+ Bearer Token；Token 只存 SHA-256；按 `admin/operator/viewer` scope 字符串判定 | scope 未做枚举校验；限流只覆盖已进入认证函数的路径；管理员变更用户非原子（P2-5） |
| Operator → Admin SSH | 公钥认证；`authorized_keys` 注释 → 用户名；角色在连接建立时写入 `ssh.Permissions` | 连接内角色/禁用状态不复查，降权不即时生效（P1-10）；`authorized_keys` 只在启动时读取 |
| Worker → C2 RPC | TLS 1.3 mTLS；CA 校验客户端证书；非空 CN 必须等于请求 `worker_id` | 空 CN 证书可用任意 `worker_id`；租约仅按可重复的 worker_id 识别，无 fencing（P0-3）；报告内容基本被信任 |
| Agent → C2 Gateway | 服务端证书 SPKI pin；Enrollment Token 派生的 HMAC；共享 enrollment 可多次注册；无 Agent 客户端证书 | DB 中 `token_hash` 同时是 HMAC 密钥，是“口令等价物”；同 enrollment 持有者可声明任意 `agent_id` 覆盖他人会话；上线确认只看来源 IP（P1-6） |
| Worker → Lab 目标 | 本地 `Scope` 对 IP 字面量做允许 CIDR + 保护 IP 校验；拒绝主机名；Worker 还决定 callback 监听地址 | C2 的控制面策略不生效；HTTP 302 可越界；callback advertise 固定 loopback 使远端 callback 插件失效；Docker/自定义 Extra 参数可扩大行为（P0-1、P0-2、P1-3、P2-3） |
| 目标回调 → Worker listener | 插件临时监听；Log4Shell 校验 peer IP，FileDump 接受任意 peer | 监听地址不做范围限制；FileDump 可被第三方连接抢占成 Executor（P1-7） |
| 本机文件/密钥边界 | 证书、vault key、artifact 私钥、profile、更新 staging 都为本地文件，部分 0600 | 已存在文件不纠正权限；生成命令会无提示覆盖旧密钥；update staging 有可预测临时路径/符号链接风险（P1-8、P1-9、P1-11） |

### 2.4 存储模型

| 存储 | 内容 | 现状/问题 |
|---|---|---|
| SQLite `users` | 用户名、Argon2id 哈希、角色、disabled、failed_attempts、locked_until、TOTP 密文字段 | 生产路径从未校验密码或更新失败计数/TOTP；实际认证只有 SSH 公钥和 API Token（P1-10） |
| SQLite `api_tokens` / `agent_enrollments` | 仅哈希、scope、TTL、使用次数、撤销时间 | 设计正确；但 enrollment 哈希被直接当 HMAC 密钥；API Token 最小权限依赖运维自律 |
| SQLite `agents` | 最新注册元数据、source_ip、state、时间戳、labels、public_key | public_key 未使用；state 与 Hub 实时状态双源；在线判定存在竞态（P1-6） |
| SQLite `tasks` | 单行任务、payload、state、selector、result/error | 没有 assignee/lease/per-assignment 结果；结果和状态无 CAS（P1-4） |
| SQLite `propagation_jobs` | 模式、CIDR/Port/Plugin JSON、check_only、并发、worker_id、lease_until、spec_json、stats/state | 只有 pending/running/completed，没有 failed/cancelled/timed-out；无 epoch/fencing（P0-3、P1-2） |
| SQLite `assets` | `UNIQUE(address,port)`、protocol、fingerprint、status、job/agent | 一个 status 混合“最近观测结果”和“控制状态”，upsert 直接覆盖；IP 级别上线确认粒度错误（P1-6） |
| SQLite `exploit_findings` | asset/plugin/job 三元组、check/exploit 状态、evidence | 每个周期新 job_id 产生新行；无状态机约束、无保留策略；evidence 无长度语义约束（P1-13） |
| SQLite `audit_log` / `idempotency_keys` | 审计与幂等响应缓存 | 审计写入错误被忽略、缺少关键关联 ID；幂等键无请求指纹、跨进程无原子 claim、有 7 天清理（P1-12、P2-6） |
| SQLite `credentials` | 用户名/口令密文列 | **全仓没有任何生产代码读写该表**；真实凭据走本地加密 profile 文件，schema 属死模型 |
| 文件 `artifacts/` | `manifest.json` + `<id>.bin` | 每 entry 独立签名，manifest 不签；写入/读取并非完整原子快照；keygen 可覆盖密钥（P1-8） |
| 文件 `certs/ secrets/ configs/*profile* logs/` | TLS/mTLS/SSH 密钥、Ed25519 私钥、vault key、加密 profile、日志 | 权限创建为 0600/0700，但 keygen/certgen 可覆盖、vault key 创建有竞态、日志可能含外部 API key（P1-11） |
| 内存态 | Hub 会话/发送队列、artifact 一次性 Token、idempotency in-flight、Agent result/inflight/cancel map、TOFU host keys | 均为单进程；重启丧失；Agent cache 可达约 1 GiB（P1-5）；TOFU 重启后重新信任首见主机密钥 |

---

## 3. 当前能力与代码映射

| 能力 | 包 / 入口 | 关键函数/结构 | 评审备注 |
|---|---|---|---|
| ATM2 帧与 JSON 消息 | `internal/protocol` | `frame.go:ReadFrame/WriteFrame`、`messages.go:UnmarshalPayload/NewJSONFrame` | 严格 JSON、硬上限 16 MiB；`WriteFrame` 只调用一次 `w.Write` 未检查短写 |
| 密码/Token/HMAC/限流 | `internal/auth` | `password.go:HashPassword/VerifyPassword`、`token.go`、`ratelimit.go` | 算法实现完整，但密码验证在生产路径未接线 |
| TLS/证书/mTLS | `internal/labcert` | `GenerateSelfSigned`、`TLSConfigFromFiles`、`GenerateMTLSBundle` | TLS 1.3；自签与内部 CA 均无存在性保护，重复生成会轮换身份 |
| 配置 | `internal/config`、`configs/c2.example.toml` | `Load/Parse/Validate/ValidateFiles`、`AutopilotConfig` | 严格 TOML；`ValidateFiles` 未被调用；大量字段未接线（P0-1） |
| SQLite 持久化 | `internal/store` | `store.go:Open/Migrate/...`、`jobs.go:Lease/Heartbeat/Report...`、`metrics.go` | modernc 纯 Go、WAL、单连接；应用事务边界不足、无保留策略 |
| Agent 会话表 | `internal/hub` | `Hub.Register/SendToAgent/Broadcast/Sweep`、`Session.enqueue/Close` | `SendToAgent/Broadcast` 的 `sendMu` 修复有效；Gateway 自己绕过该封装 |
| Agent 接入与上线确认 | `internal/gateway` | `handleConn`、`writePump`、`enqueue` | TLS+HMAC 完整；TaskResult 无归属校验；在线状态有残留竞态 |
| Agent 运行时 | `cmd/agent`、`internal/agent` | `Agent.Run/runSession/handleTask/executeTask`、`updateTask`、`privescRun`、`privescCheck` | TLS pin、心跳 ACK、TTL/cancel、重复 in-flight 去重已实现；缓存/并发无总预算 |
| Linux 提权实验 | `internal/agent/builtin_privesc_linux.go`、`privesc_run.go`、`internal/linuxvuln` | `runDirtyPipeLabHarness`、`buildDirtyPipeELF`、`dirtyPipeOverwrite`、`Catalog` | 构造与页边界有单测；真实内核/回滚未验证（P0-4） |
| 管理 API | `internal/api` | `api.go:handleCreateTask/Cancel`、`api_idempotency.go`、`api_ext.go`、`api_admin.go` | 路由、RBAC、幂等基本齐；查询/校验/局部事务有缺口 |
| Admin SSH | `internal/admin` | `Serve/handleConn/RunCommand`、`manage.go:cmdUser/cmdToken` | 公钥→用户映射严格；角色缓存；审计缺 remote |
| 凭据传播 | `internal/propagation` | `scope.go:Scope`、`engine.go:TryCredentials/Attempt`、`ssh.go`、`telnet.go`、`job.go:RunJob` | IP 字面量 Scope fail-closed；SSH 输出/上传有上限；Telnet 上传仅 4 MiB |
| 制品本地交付 | `internal/propagation/artifact.go` | `Deliver`、`LoadArtifact/Validate` | 上传→远端 sha256sum→nohup；固定 POSIX shell 依赖；清理可能删除预存路径 |
| 漏洞插件框架 | `internal/propagation/exploit` | `types.go`、`registry.go`、`enumerator.go:Enumerate/runOne` | 10 个内置插件；`SetPayload` 可变共享、`Cleanup` 未被调用、Exploit 重复 Check |
| 传播 Worker | `cmd/propagator-worker` | `processJob`、`runExploitJob`、`auto.go:probeLiveTargets/runAutoJob` | mTLS 租约/心跳/上报闭环；租约无 fencing、真实 Agent 交付能力不匹配 |
| Worker RPC | `internal/propagatorrpc` | `server.go:handleLease/Heartbeat/Results`、`client.go` | CN 绑定、TLS1.3、严格 JSON；无 epoch、非事务、报告信任过度 |
| 自动流水线 | `internal/autopilot` | `Scheduler.Tick/Run/discover`、`cmd/c2/main.go:130-150` | 单活去重、缓存、max_targets 有实现；生命周期与策略不完整 |
| 外部工具/情报 | `internal/automation` | `MasscanRunner/ZmapRunner/HydraRunner/MedusaRunner/ShodanClient/CensysClient` | 只做 argv/客户端包装，未接入 C2 调度；`Extra`、输出解析、分页/重定向有缺口 |
| IRC / HTTP stress / 模块清单 | `internal/ircbot`、`internal/stress`、`internal/labmodules` | `Client.Run`、`stress.Run`、`List` | 可选库；stress 有范围/上限但重定向越界；IRC 读取超时/行长问题 |
| 制品库/下载 | `internal/artifacts`、API、Worker | `Store.Put/ReadVerified`、`TokenManager`、`DownloadClient.Fetch`、`VerifyDataWithKey` | Ed25519 链存在；签名规范化、原子性、staging 需加固 |
| Vault/凭据 profile | `internal/vault`、`propagation/credentials.go` | `LoadFromEnvOrFile`、`Encrypt/Decrypt`、`Save/LoadCredentialProfile` | AES-256-GCM 正确；key 创建与 profile 写入非原子、无 key 版本/AAD 绑定 |
| 指标/审计/日志 | `store/metrics.go`、`store.AppendAudit`、`cmd/c2/main.go`、Worker | `SnapshotMetrics`、各 handler `s.audit`、slog/`fmt.Printf` | 指标已改为 SQL 聚合；审计尽力而为；Worker 日志非结构化 |

---

## 4. 详细问题清单

> 定级标准：**P0** = 使用前必须处理的范围/安全/不可恢复一致性问题；**P1** = 影响无人值守可靠性、端到端功能或明显安全加固的事项；**P2** = 可维护性、健壮性、可观测性与边界质量问题。行号均为当前文件行号。

### P0-1　控制面 Scope/限额配置名存实亡，策略只靠 Worker 命令行兜底

- **问题**：`[lab]` 的 `allowed_cidrs/protected_ips/max_targets_per_job/auto_expand`、`[orchestrator]` 全部、`Agent.ClientCA/CertPinSHA256`、`Hub.ReadDeadlineSec`、`Artifacts.SigningKeyFile`、`Vault` 配置以及 `ValidateFiles` 在 C2 生产路径没有消费者。C2 创建 API Job 时不按服务端策略校验目标；autopilot 追加在线资产 `/24` 后以 `scope=nil` 做目标计数并直接入队。
- **证据**：`internal/config/config.go:21-27,40-58,78-105,142-147`；全仓 grep 显示 `Lab.*`、`Orchestrator.*`、`ValidateFiles`、`SigningKeyFile` 等只出现在 `config.go` 与测试中。`cmd/c2/main.go:130-150` 仅把 `cfg.Autopilot` 交给调度器，发现客户端 Scope 也只含 `cfg.Autopilot.CIDRs`。`internal/api/api_ext.go:222-307` 只校验少量字段，未校验 CIDR/协议/插件/范围/制品；`internal/autopilot/scheduler.go:186-213` 将任意 `AgentID`/online 资产所在 `/24` 追加后调用 `ExpandTargets(..., nil, maxTargets)`。真正拦截在 `cmd/propagator-worker/main.go:57-70` 的必填 `-allowed-cidrs` 和 `auto.go:56-60` 的范围检查。`docs/OPERATIONS.md:18-19,165` 却把 `lab.*` 列为有效控制并要求配置。
- **影响**：运维按文档配置 C2 后误以为控制面已限域；API/c2-tool/autopilot 可接受并持久化越界 Job，只是到 Worker 才被拒（或合法 Worker 范围较宽时真的执行）。自动跟进会把在线资产所在 `/24` 扩到配置范围之外；`protected_ips` 在 C2 完全无效。这是安全边界“单点且被文档误导”，属于 P0。
- **修复建议**：引入唯一的 `Policy`/`ScopeEngine`，由 C2 配置编译，包含允许 CIDR、保护 IP、端口、协议、每 Job/周期目标预算、callback 允许网段；在 API/c2-tool/调度器/RPC 入队与 Worker 执行前统一调用。对调度器发现的资产和自动 `/24` 必须仍在策略内；Worker 最终有效范围为“C2 策略 ∩ 本地 `-allowed-cidrs`”，移除 `allowlist` 为空时的隐式依赖，配置启动时一次性校验所有启用的依赖文件；删除未实现字段或将其真正接线，不能保留“装饰性安全旋钮”。`scanner`/`update` 等其他出站客户端也应复用该 Policy。
- **涉及文件**：`internal/config/config.go`、`cmd/c2/main.go`、`internal/api/api_ext.go`、`internal/autopilot/scheduler.go`、`internal/propagation/scope.go`、`cmd/propagator-worker/main.go`、`configs/c2.example.toml`、`docs/OPERATIONS.md`。
- **工作量估计**：3–5 人日。
- **验收标准**：配置 `lab.allowed_cidrs=["10.0.0.0/24"]`、autopilot `cidrs=["10.0.1.0/24"]` 时启动失败或明确告警且不会建 Job；API 提交范围外 CIDR 返回稳定 4xx 且无记录；在线资产在范围外时下一周期 `cidrs` 不包含其 `/24`；Worker 本地范围更窄时实际只访问交集；`[lab].[orchestrator]` 每个字段要么有生效测试要么已从示例/文档删除。

### P0-2　HTTP 出站重定向绕过已校验 Scope（stress / Docker / 插件 / 情报 / 更新）

- **问题**：所有 `http.Client` 都使用默认重定向策略。Scope 只在首跳 URL/目标 IP 上检查，若范围内的靶机返回 `302 Location: http://范围外/...`，客户端会继续访问范围外主机；URL 中还可能带凭据或探测载荷。
- **证据**：`internal/stress/stress.go:46-57` 仅校验首跳，`:83` 默认 `&http.Client{Timeout: timeout}`，`:115` 直接 `Do`；`internal/propagation/exploit/docker_api.go:107-108,126`（Docker API 无重定向必要）；HTTP 插件 `apache_rce.go:82-83`、`shellshock.go:95`、`struts2.go:63,82`、`drupal.go:64,94`、`log4shell.go:90,143`；`internal/automation/automation.go:364,420` 对 Shodan/Censys；`internal/agent/update.go:63`。这些客户端均未设置 `CheckRedirect`，插件也拿不到 Scope。
- **影响**：Worker/Agent 会向任意主机发出 GET/POST/OGNL/JNDI 请求，违反“只在隔离 Lab 目标内”的核心约束，可用于把本机当跳板；`stress` 模块甚至会把重定向目标变成持续负载对象；更新任务还可被重定向到任意地址下载（虽有签名校验，仍构成 SSRF 与流量越界）。
- **修复建议**：提供统一 `labhttp.NewClient(policy, purpose)`：`CheckRedirect` 对每一跳解析 IP 字面量（禁止主机名、userinfo、非允许 scheme/端口），重新跑 Policy；超限拒绝。对 Docker/原始协议 API 直接 `CheckRedirect: func(...) error { return http.ErrUseLastResponse }`。更稳妥的是自定义 `DialContext` 对实际拨号 IP 做一次策略校验，并在重定向后再次校验，防止 DNS 重绑定；禁用环境代理或显式纳入策略。插件改用注入的受限客户端，不再各自 new client。`stress`、`update`、Shodan/Censys 同样处理。
- **涉及文件**：`internal/stress/stress.go`、`internal/automation/automation.go`、`internal/agent/update.go`、`internal/artifacts/client.go`、`internal/propagation/exploit/{apache_rce,shellshock,struts2,drupal,log4shell,docker_api}.go`、新增公共 `labhttp` 包。
- **工作量估计**：3–4 人日。
- **验收标准**：允许域 A 返回 302 到不允许域 B，所有客户端对 B 的请求计数为 0 且返回分类化 `ErrOutOfScope`（或更新场景 `ERR_UPDATE_OUT_OF_SCOPE`）；重定向到允许域可工作；`Location: http://127.0.0.1@evil/`、`//host`、`file://`、IPv6、十进制 IP 等绕过样例被拒；Docker 3xx 不跟随。

### P0-3　Worker 租约/报告无 fencing 且非原子，失租 Worker 仍可造成重复副作用

- **问题**：租约归属只用 `worker_id`，没有每次领取唯一的 lease/epoch token；`worker_id` 默认为主机名，可重复。心跳不校验当前租约是否过期/是否仍归该领取；`/results` 先 `GetPropagationJob` 检查所有者，再循环 upsert asset/finding，最后才更新状态，整个流程不是事务。Worker 心跳失败会取消本地上下文，但仍以 `Final=true` 把部分结果上报为完成。
- **证据**：`internal/store/jobs.go:180-187` 领取；`:205-213` 心跳仅 `WHERE id=? AND worker_id=? AND state='running'`；`:217-241` 完成；`internal/propagatorrpc/server.go:275-287` 先读、`:290-330` 多步写、`:336-343` 最后写状态；`cmd/propagator-worker/main.go:72-77` 主机名默认，`:226-243` 心跳失败 `cancelJob()`，`:275-280` 无条件尝试 Final 报告。`server_test.go` 只测单 Worker 顺序流程，没有“失租后旧 Worker 迟到写入”。
- **影响**：租约过期后 Job 被重租给另一 Worker，旧 Worker 仍可能完成网络利用/上传并写部分结果；新 Worker 会重复同一副作用。若两个进程共用 `worker-id`（同主机默认值或同一证书），旧进程的 heartbeat/final 可续上甚至完成新租约，直接造成 split-brain。即使 worker_id 不同，旧报告的资产/finding 也可能已部分落库后才在最终更新处得到 409，留下未完成 Job 的“幽灵结果”。重复利用/上传不是幂等操作，这比“结果重复”更严重。
- **修复建议**：schema 增加 `lease_epoch/lease_id`（每次领取生成随机 UUID，单调递增更好）和 `lease_started_at`；`Claim` 返回 claim；Heartbeat/Progress/Results 全部以 `id + worker_id_instance + lease_id + state=running` 做 CAS。`Report` 请求带 `LeaseID` 与递增 `ReportSeq`；单事务内完成“校验归属→写结果/发现→更新 stats/状态”。Worker 启动生成每进程唯一实例 ID（证书 CN 与实例 ID 分离），心跳或 CAS 失租立即停止派发新动作，不把被取消任务写成 `completed`，而是使用显式 `failed/cancelled/interrupted` 终态。客户端重试报告需幂等（同 ReportSeq/内容哈希去重）。若追求 exactly-once 副作用，需要把“执行意图”先落持久 outbox 并让目标侧/插件幂等，否则至少明确 at-least-once 语义并限制重试。
- **涉及文件**：`internal/store/schema.go`、`internal/store/jobs.go`、`internal/propagatorrpc/{types,server,client}.go`、`cmd/propagator-worker/main.go`、相关测试与迁移。
- **工作量估计**：5–8 人日。
- **验收标准**：并发测试：Worker A 领取→租约过期→Worker B 重租→A 的 heartbeat/final 均 409，A 对 assets/findings 零写入；两个进程同 CN/同 `-worker-id` 但不同 claim 同样互斥；报告在任意中间步骤注入 DB 错误时事务回滚；心跳失败后 Job 不标 completed，A 不再发起新目标动作；`go test -race` 通过（Linux CI）。

### P0-4　Dirty Pipe SUID 覆盖 harness：未经真实 VM 验证，无互斥/持久回滚，外部 harness 可越界执行

- **问题**：内置 harness 直接覆盖系统 setuid ELF 的第一页为自制 payload，再用同一 Dirty Pipe 原语从内存中的 `orig` 恢复；没有全局/目标锁，没有持久化备份或启动恢复；目标选择只检查“regular + setuid bit”，未校验 owner UID=0；仅在进程正常退出时 defer 恢复。外部 `PrivescHarnessDir/<CVE>` 仅靠路径名与 `os.Stat` 选可执行文件，跟随符号链接、不校验哈希/签名/属主，`ExecCommandContext` 只杀直接子进程。仓库/更新日志明确承认尚未在真实 Linux VM 运行。
- **证据**：`internal/agent/builtin_privesc_linux.go:185-278`，尤其 `:189-199` 目标检查、`:203-223` 读取/备份、`:223-243` restore、`:244-250` 覆盖并执行、`:270-272` 恢复；`internal/agent/privesc_run.go:45-61,67-101` 外部 harness；`CHANGELOG.md:13,15,67-73` 写明“runtime not executed in this Windows environment”“real VM verification pending”。`Agent` 没有 harness mutex；任务按 TaskID 去重，不同 TaskID 可并发。
- **影响**：进程被 kill -9、OOM、断电或恢复写入失败，会留下损坏的 `/usr/bin/su`、`passwd` 等 setuid 二进制；恢复本身再次依赖漏洞原语，在补丁内核/文件系统变化时可能失败；两个并发 `local_privesc_run` 可分别读取“已经被覆盖的 orig”，相互覆盖并永久破坏目标。若 Agent 以高权限运行且 harness 目录被低权限用户可写，任意可执行文件（或符号链接）会以 Agent 权限运行；子进程逃逸超时继续影响系统。默认 `EnablePrivescRun=false` 只是缓解，不改变 harness 本身不可交付。
- **修复建议**：把该 harness 移到显式实验 build tag（如 `atomicexperimental`）并在默认 Agent 中返回 `ERR_LAB_HARNESS_REQUIRED`；或至少在运行前要求“一次性 lab 标记文件 + 用户确认 + 内核/文件系统白名单”与全局单飞锁。运行前用 `fstat`/`lstat` 验证目标是 root 属主、已知路径与已知哈希，维护 root-owned 持久备份和日志，启动时先检测/恢复上次中断；设计可避免依赖同漏洞的恢复路径，恢复失败必须阻止继续并告警。外部 harness 用签名 manifest + 固定路径白名单（Lstat、非符号链接、root 属主、0700 目录、0660/0600 文件），用进程组/cgroup 或作业对象管理子进程并设 CPU/内存/文件大小/输出上限。没有真实 Linux VM 的绿灯测试，不得在发布说明中称其“已实现可用”。
- **涉及文件**：`internal/agent/builtin_privesc_linux.go`、`internal/agent/privesc_run.go`、`internal/agent/agent.go`、`internal/linuxvuln/catalog.go`、`docs/LAB-VM.md`、`docs/LINUX-VULNS.md`、构建标签/脚本。
- **工作量估计**：4–6 人日（不含准备多内核 VM 的时间）。
- **验收标准**：在至少一个受影响内核快照与一个已修补内核快照上：受影响时成功验证 UID 0 且目标文件逐字节恢复；并发两个任务第二个被拒绝；覆盖后 `kill -9` Worker/Agent 并重启能自动恢复或明确阻止后续运行；补丁内核不修改目标、返回诚实错误；版本/哈希不符的 setuid 文件拒绝；外部 harness 的符号链接、非 root 属主、哈希不符、超时后子进程残留等测试全部通过。

### P1-1　制品交付能力与实际 Agent 大小不匹配；HTTP Executor 退出码不可信

- **问题**：自动/利用链路把“有 Executor”当成“可交付”，但多数 Executor 的上传限制只有 4 MiB，而仓库现有 Agent Linux 二进制约 10.49 MiB；Docker/ConnExecutor 用单条超长 base64 命令/行协议，只有 SSH 是流式 stdin。HTTP Executor 的 `Run` 把任意 2xx 映射成退出码 0（不反映远端命令退出码），Docker TTY exec 也直接返回 0。
- **证据**：`Get-ChildItem bin` 显示 `agent-linux-amd64=11,004,568` 字节（10.49 MiB）。`internal/propagation/telnet.go:366-383` 上限 4 MiB；`internal/propagation/exploit/apache_rce.go:312-329` 4 MiB；`drupal.go:152-169`、`struts2.go:147-169`、`shellshock.go:267-284` 同为 4 MiB；`docker_api.go:299-315` 把至多 64 MiB base64 后塞进一条 `printf ... | base64 -d` exec JSON（`DockerExecutor.Run` 的 HTTP 超时还受 `p.timeout()` 5s 限制，`:288-296` 未检查 exec 退出码）；`conn_executor.go:70-97` 上限 64 MiB 但 `io.LimitReader(r, 64<<20)` 没有 +1 检测截断，单行写入；`ssh.go:227-251` 才是 stdin 流式 base64。`cmd/propagator-worker/main.go:309-316,464-490` 把上述 kind 都列为可交付，并在失败时记 `exploit_delivery_failed`。
- **影响**：自动流水线最核心的“Worker 利用成功→投递真实 Agent→上线→下一周期”只有在 SSH 凭据路径可完整走通；Telnet、Apache、Struts2、Drupal、Shellshock 等对真实 Agent 都会在 Upload 阶段失败（大文件直接拒绝，或 base64 命令超过 HTTP/Docker/行协议限制）。Docker 路径可能把上传失败当退出码 0；Deliver 的远端 `sha256sum` 验证可兜底发现部分失败，但分类为“交付失败”之前已产生无效上传/容器残留。测试用的 payload 都很小，无法暴露该问题。
- **修复建议**：给 `Executor` 增加能力描述（`MaxUploadBytes`、是否流式、是否支持分块/下载器、退出码是否可靠、是否需要交互 shell），Job 在开始利用前就按所选制品大小筛选可交付插件/路径或明确降级为仅检测；上传接口改为分块或让目标从 Worker 临时 HTTP 服务/ C2 拉取（需一次性令牌 + 大小/摘要）；避免把大块 base64 放入命令行。HTTP Executor 至少返回真实退出状态（若不可得，不要把 2xx 当 0；用唯一标记 + 远端状态查询），Docker 应查询 exec inspect 的 ExitCode；ConnExecutor 加 +1 截断检测与行长度上限。状态统计区分 `exploited_not_delivered`、`delivery_unsupported_size`、`delivery_failed`。
- **涉及文件**：`internal/propagation/exploit/types.go`、各 Executor、`internal/propagation/artifact.go`、`cmd/propagator-worker/main.go`、`auto.go`、Worker 测试、Agent 构建产物测试。
- **工作量估计**：5–8 人日。
- **验收标准**：用真实 `bin/agent-linux-amd64`（或同尺寸测试二进制）分别经 SSH、Telnet、Docker、至少一种 HTTP Executor 投递并在隔离 VM 注册上线；超限在上传前产生确定的能力不足状态且无远端文件/容器残留；HTTP/Docker 远端 `false`/`exit 7`/缺命令能被识别为非零；大文件不会导致 Worker OOM 或 HTTP 413 超时。

### P1-2　autopilot Job 生命周期只有 completed，卡死即永久停工

- **问题**：`propagation_jobs.state` 事实上的写入只有 pending→running→completed（`UpdatePropagationJobProgress` 的 final 分支）。没有领取超时、最长运行时间、最大尝试次数、failed/cancelled/timed-out 状态，也没有 API/SSH 取消 Job。`HasActivePropagationJob` 把任何 pending/running 当成“流水线仍活跃”，所以无 Worker、Worker 崩溃、反复解码失败或永远不 final 的 Job 会让调度器此后每个 Tick 都直接 return nil。
- **证据**：`internal/store/jobs.go:142-159`（只查 pending/running）、`:224-241`（final 直接 completed，没有任何失败更新）；全仓生产代码没有其它 `UPDATE propagation_jobs SET state`；`internal/autopilot/scheduler.go:111-117` active 即返回；`internal/propagatorrpc/server.go:218-235` 先提交租约再 `jobFromStore`，解码失败仅返回 500，Job 已变 running。Worker 没有 job 总时长/最大尝试，只有 per-target/心跳。
- **影响**：无人值守自动流水线的可用性完全依赖首个 Job 必然有 Worker 且必然 final；一个损坏 spec、代码 panic、网络隔离或 Worker 停机就会永久停掉发现循环，且没有 UI 状态可区分“在跑”与“卡死”。重租只在有人来领取时发生，没有看门狗把 Job 标失败。Worker 心跳失败仍可能以 Final 标记 completed，使“被中断”被误报为成功周期。
- **修复建议**：定义显式状态机 `pending → leased/running → completed | failed | cancelled | expired`，记录 `attempts/max_attempts/lease_started_at/last_heartbeat_at/finished_at/failure_class`；调度器/Tick 前做恢复：过期 running 超 N 次/超时转 failed，pending 超时转 expired；`jobFromStore` 的规范校验应在领取事务前/内完成，无法解码直接标 failed 并审计。增加暂停/恢复/取消 Job API 与控制面命令；Worker 失租上报 `interrupted` 而不是 completed。指标给出最老 pending 年龄、最老 running 心跳年龄、连续 Tick 失败数。
- **涉及文件**：`internal/store/jobs.go`、`schema.go`、`internal/autopilot/scheduler.go`、`internal/propagatorrpc/server.go`、`cmd/propagator-worker/main.go`、API/Admin 管理入口。
- **工作量估计**：3–5 人日。
- **验收标准**：无 Worker 时超过阈值 Job 自动失败/过期并允许新周期创建；租约被领取后持续无心跳超时转失败；解码损坏 Job 不再永久阻塞；中断 Worker 不产生 completed；测试覆盖重试上限、取消与恢复；仪表盘能区分 active/stuck/failed。

### P1-3　autopilot 目标构造/发现算法会失效或越界：loopback callback、预算冲突、负缓存

- **问题**：
  1. 调度器生成 Job 时把 `callback_listen=127.0.0.1:0`、`callback_advertise_host=127.0.0.1` 硬编码（`:214-217`）。对远端 Lab 目标，Log4Shell/FileDump 让目标回连到目标自己的 loopback，永远收不到 Worker callback；配置层也没有 callback advertise 选项。
  2. 跟随在线资产的 `/24` 不受 autopilot 配置 CIDR 约束（见 P0-1），且把非 IP 资产/agent 状态混淆。
  3. `max_targets` 在调度器按“CIDR×ports”累计检查（最大允许 1,048,576），但 Worker auto 展开 CIDR 时硬编码 8192；调度器发现最多 512 个 host、最多扩到 64 个 port，最坏情况下 512×64=32768 个目标，超过默认 8192，之后每次 Tick 都因 expansion 超限返回 error；缓存 TTL 到了仍会得到相同结果，可能永久无法再入队。`max_targets` 对 API 显式 `targets` 完全没有约束。
  4. `discover` 任何来源全部失败时仍把空结果与 `discAt=now` 写入缓存，TTL 内不再重试；多查询无分页、无每查询预算；`ListAssets(ctx,5000)` 只取最近 5000 且忽略错误；`HasActive... LIKE prefix%` 未转义 `%/_`。
- **证据**：`internal/autopilot/scheduler.go:56-96,118-213,224-228`；`cmd/propagator-worker/auto.go:63-75`（8192）；`internal/config/config.go:284-285`（允许到 1<<20）；`internal/automation/automation.go:346-390,401-454`（每查询单请求、无下一页）；`internal/store/jobs.go:142-149`（LIKE）；`internal/agent`/插件 callback 见 `filedump_142.go:164-200`、`log4shell.go:100-143`。
- **影响**：基于回调确认的插件在默认 autopilot 下对真实远端目标是“必然未命中”；发现结果稍多就使调度器连续报错停摆；失败的外部 API 负缓存降低发现新鲜度；资产多时跟进不完整。功能表现是“配置打开了，但流水线悄悄什么也不做/只做一半”。
- **修复建议**：把目标规划抽成纯函数 `PlanCycle(policy, cfg, discoveries, onlineAssets, budget) (spec, drops, reasons)`：固定优先级（显式配置→已确认在线→情报发现）、逐项策略过滤、确定性排序、总量/每源配额、截断原因落审计/metrics；C2 配置增加 `callback_listen`/`callback_advertise_host`（或自动从 Worker 注册信息推导并由 Worker 覆盖为自身可路由地址），且将 callback 地址纳入 Worker 策略校验；把 `max_targets` 传给 Worker并统一所有路径；只缓存成功结果，按来源 TTL/指数退避/失败重试；分页有上限且每页计数，在线资产用 SQL 只查询 online/agent 绑定且在策略内的地址；转义 LIKE 或改用精确前缀/专用字段。
- **涉及文件**：`internal/autopilot/scheduler.go`、`internal/config/config.go`、`cmd/c2/main.go`、`cmd/propagator-worker/auto.go`、`internal/automation/automation.go`、`internal/store/jobs.go`、`internal/propagation/exploit/{filedump_142,log4shell}.go`。
- **工作量估计**：4–6 人日。
- **验收标准**：跨主机 mock callback（advertise 为 Worker 可达 IP）Log4Shell 能命中；配置 callback 为空时启动时拒绝而不是静默失败；构造 600 个发现 host×多端口时按预算截断、记录 dropped 且不报错停工；API 显式 targets 超过预算被拒；失败 API 退避后可重试、成功响应才缓存；`ListAssets` 不因 5000 上限漏掉符合条件资产；带 `%` 的 prefix 不会错误命中其它 Job。

### P1-4　任务模型没有“每 Agent 分配/回执/所有权”，结果可被任意 Agent 覆盖

- **问题**：`tasks` 只有单行任务，`target_selector="all"` 时 API/Admin 把同一 `TASK_ASSIGN` 广播给所有在线 Agent，但没有 per-Agent assignment 记录或聚合结果。只有 `POST /api/v1/tasks` 时在线立即入队；离线/稍后上线的 Agent 不会收到 pending 任务，`assigned` 丢失后也不重试。Gateway 收到任何已认证 Agent 的 `TASK_RESULT` 都直接按 `TaskID` 更新，未检查该任务是否分配给此 Agent、当前状态是否允许迁移；取消是“读状态→无条件 UPDATE”，可与已完成结果竞争。
- **证据**：`internal/api/api.go:438-457,504-545`；`internal/admin/admin.go:453-535`；`internal/gateway/gateway.go:300-309`；`internal/store/store.go:801-816`（任意 state 写入，无 WHERE 当前状态）；`schema.go:67-82` 无 assignee；`protocol/messages.go:68-80` 无 assignment ID/lease。`allowedTaskTypes` 还接受 Agent 不实现的 `attack`/`legacy_attack`（`api.go:386`）。
- **影响**：广播任务多 Agent 执行后只保留最后一个结果，无法知道谁成功/谁未执行；离线 Agent 可能永远收不到任务；任一被控/低权限 Agent 可用别的 `task_id` 覆盖结果或把已取消任务改成功；取消与结果竞态导致终态不稳定。对于通过 Agent 执行 `local_privesc_run`/`update` 的高影响任务，这是完整性问题。
- **修复建议**：新增 `task_assignments(id, task_id, agent_id, state, attempt, lease_until, idempotency_key, payload_hash, result, error)`；创建时生成每 Agent 行（或支持显式单播），Agent 上线/心跳时拉取或由持久 outbox 重投，ACK→running→终态带 CAS 与重试上限；Gateway 结果校验 `(assignment_id, task_id, agent_id, session)` 归属；取消按 assignment 原子 CAS；广播结果聚合到任务；拒绝不支持类型或在 Agent Hello 的 caps 与任务类型间协商。幂等键应覆盖 payload 哈希。
- **涉及文件**：`internal/store/schema.go`、`internal/store` 新任务方法、`internal/api/api.go`、`internal/admin/admin.go`、`internal/gateway/gateway.go`、`internal/agent/agent.go`、`internal/protocol/messages.go`。
- **工作量估计**：6–9 人日。
- **验收标准**：两 Agent 分别上线/离线：离线者重连后收到其 assignment 且只执行一次；每个 assignment 的结果独立可查，任务聚合显示 n/m；Agent B 提交 A 的 assignment 返回 403/409 且任务无变化；取消与结果并发仅一个终态；重复分配按 assignment id+payload hash 幂等；不支持类型在创建时 400。

### P1-5　Agent 任务资源无总预算，缓存键不覆盖 payload，输出可触发断连

- **问题**：Agent 对每个不同 TaskID 启动一个 goroutine，没有并发上限；完成后把完整 `TaskResult`（输出上限默认 1 MiB）放内存 cache，`len(cache)>1024` 时整个清空再继续，理论上可常驻约 1 GiB；cache 仅按 TaskID，不比较 type/payload/TTL，ID 重用会直接回放旧结果。任务上下文用 `context.WithoutCancel(sessionCtx)`，断线后仍继续执行但只会尝试写旧连接；新连接只有 C2 再发同一 TaskID 才回放。输出限制等于协议默认读帧 1 MiB，未扣 JSON 外壳，接近上限的结果会被对端 `ReadFrame` 判超限并断开。
- **证据**：`internal/agent/agent.go:356`（每 TaskAssign 起 goroutine）、`:390-444`（cache/inflight/WithoutCancel/回放）、`:148-150,503-508`（默认 1 MiB 上限）；`internal/protocol/frame.go:20,191-193`（默认 1 MiB 读上限）；`internal/gateway/gateway.go:281` 与 `cmd/c2` 设置 `gw.MaxFrameBytes=cfg.Agent.MaxFrameBytes` 默认 1 MiB；`agent.go:344` 同样读 1 MiB。`TaskID` 是 API 可指定值（`api.go:368-384,415-422`）。
- **影响**：受损/失控 C2 可发大量唯一任务使 Agent 内存/goroutine 线性膨胀；正常长时间运行积累大输出 cache 可被恶意/偶然 TaskID 冲突污染结果（跨重连），内存上限在容器/VM 中可能触发 OOM；output 长度 1 MiB−ε 的成功结果可能让 Agent 断线而非返回。断线后完成的结果无确认机制，可能永久丢失。
- **修复建议**：设置每 Agent 最大并发任务数（信号量，例如 4–8）与每任务总 deadline；cache 改为有总字节预算的 LRU/TTL（例如 ≤32–64 MiB），键用 assignment_id + `sha256(type,payload,ttl)`；保留已完成结果直到收到 C2 结果 ACK 或租约过期，重连时按 assignment 重传；取消/关闭 context 应能终止本会话任务（或明确本地持久执行策略）；`TaskOutputLimit` 由协议最大帧减去最坏信封开销得出，或让协议按协商帧上限检查；写结果时若超限先返回紧凑错误而不是发送超帧。
- **涉及文件**：`internal/agent/agent.go`、`cmd/agent/main.go`、`internal/protocol/frame.go,messages.go`、`internal/gateway/gateway.go`、`internal/api`/`admin` 任务 ID 规则。
- **工作量估计**：3–5 人日。
- **验收标准**：并发提交 N≫上限任务时 goroutine 数/内存有硬上限；总 cache 字节不超预算且淘汰最旧；同 TaskID 不同 payload 不会回放旧结果；输出恰在限制附近时连接不断且状态正确；断线重连后未 ACK 的 assignment 能重传一次且不重复执行；`go test -race` 覆盖 cache/inflight/cancel。

### P1-6　资产状态混合“观测结果/控制状态”，按来源 IP 上线确认会误标/被覆盖

- **问题**：`assets` 的 `status` 同时被扫描结果（`delivered/vulnerable/exploited/error/...`）与 Agent 在线状态（`online/offline`）写入；`UpsertAsset ON CONFLICT` 无条件 `status=excluded.status`，所以一次后续检查会把 `online` 降级成 `vulnerable` 或 `delivered`。Gateway 在 `UpsertAgent` 后、`Hub.Register` 前调用 `MarkAssetsOnlineByIP`，把所有状态为 `delivered/delivered_no_callback/login_ok/auth_ok` 的该 IP **所有端口**标成 online；旧连接 defer 若在新连接尚未 Register 时看到 Hub.Get==nil，会把新连接的 DB 状态写成 offline。没有交付 token/端口绑定，NAT/共享出口下任意注册 Agent 可“认领”同 IP 资产。
- **证据**：`internal/store/jobs.go:259-287`（status 覆盖）、`:330-343`（按 IP/状态批量上线，未带端口条件）；`internal/gateway/gateway.go:233-260`（UpsertAgent→MarkOnline→Send AuthOK→NewSession/Register，defer 判 Hub.Get ），`:262-271`；`internal/gateway/gateway.go:242` 用 `sourceIP`；`docs/ARCHITECTURE.md:63` 已承认 NAT 限制，但当前实现还包含 login_ok 与全端口误标。autopilot `scheduler.go:194-208` 用 `AgentID` 或 `status=="online"` 决定跟随。
- **影响**：资产列表/指标显示“不是 online”，但 Agent 实际在线；下一轮自动跟进和运维判断基于错误状态。同 IP 上仅 22 端口交付成功，却把 23/80 的 login_ok 资产也标成 online；一个来自该 IP 的其他 Agent 注册即可“确认”并非其植入的资产；重连竞态会造成 DB offline 与 Hub online 短暂甚至整段会话不一致。自动流水线的范围放大依赖该错误状态，风险叠加。
- **修复建议**：拆分 `observed_status`（最近一次探测/利用结果，带来源 job/时间/置信度）与 `agent_binding`（agent_id、port、绑定证据、绑定时间、last_seen），API 的展示状态由二者派生；upsert 用明确状态机/事件追加，不覆盖更高优先级事实。上线确认使用交付时写入的随机 `asset_token`/job+port 绑定，由 Agent 在注册/心跳中声明并由 C2 校验，而不是仅按 IP；至少只匹配实际交付的 `(address,port)` 并限定 delivered 状态。Gateway 把“DB 在线状态”更新与 Hub 注册放在同一受锁/可回滚序列，旧会话 defer 用会话版本号比较后再离线。
- **涉及文件**：`internal/store/jobs.go`、`schema.go`、`internal/gateway/gateway.go`、`internal/api/api_ext.go`、`internal/autopilot/scheduler.go`、`cmd/propagator-worker/main.go`。
- **工作量估计**：4–6 人日。
- **验收标准**：port22 delivered→Agent 注册→后续 check 报告后，该端口仍为 online 且有最后观测独立字段；同 IP 仅有 login_ok 的端口不被标 online；来自同 NAT 的未绑定 Agent 不能确认资产；重连并发 100 次没有数据库 offline/online 翻转；API/指标/调度器对 online 的判断一致。

### P1-7　插件/Executor 生命周期缺陷：共享可变 payload、重复 Check、Cleanup 从不执行、Docker 资源泄漏

- **问题**：`PayloadConfigurable.SetPayload` 把 callback 配置写进共享插件实例；`Enumerate` 在并发 worker 启动前调用一次，但同一 Registry 并发 `Enumerate` 时会相互覆盖且没有恢复原值。每个 `Exploit` 实现几乎都再次调用 `Check`（如 Redis/Docker/Apache/Struts2/Drupal/Log4Shell），造成重复探测/回调等待。`ExploitPlugin.Cleanup` 接口存在，但全仓生产代码没有任何 `p.Cleanup` 调用；重试过程中较早尝试返回的 Executor 会被后续 `last` 覆盖、无人 Close，只有 Enumerator 返回的最后一个 `f.Exploit.Executor` 才由 Worker `Close()`。Docker 插件创建 `Privileged + host root bind + host network` 容器，无 labels/TTL/自动清理，Close 删除失败也把 `closed=true`；FileDump Exploit 接受任意来源的第一个 callback 连接。
- **证据**：`internal/propagation/exploit/enumerator.go:68-72,123-187`；`log4shell.go:53-66,107-132,168-181`；`redis_unauth.go:209-246`；`docker_api.go:181-243,323-338`；`filedump_142.go:235-275`；Worker `main.go:464-493`；全仓 grep `.Cleanup(` 在 exploit 生产代码中零命中。
- **影响**：现在 Worker 单进程一次只处理一个 Job，所以共享 SetPayload 的跨 Job 竞争暂未在主链暴露；一旦并行 Job/库调用/测试并发，就会把一个 Job 的 callback 地址/端口用给另一个 Job。重复 Check 使网络噪声、时间预算和漏洞面扩大一倍，对 callback 插件还会二次等待。Worker 崩溃、OOM、网络失败或 Delivered 失败后，Docker 特权容器可能残留一小时（sleep 3600），保留宿主根挂载，是高风险资源泄漏；FileDump listener 可被无关 TCP 连接“成功”利用。
- **修复建议**：把插件改为无共享可变状态：`Enumerate(runCtx)` 为每次运行构造实例或通过参数把 `PayloadSpec` 传给每个方法；`Exploit` 接收已确认的 `CheckResult/Fingerprint`，不再重跑 Check。统一 `Executor` 生命周期：无论 Exploit 返回、重试、Deliver 失败、ctx 取消都 `defer Close`，并调用 Cleanup；用持久 `resources` 台账 + 后台 janitor 回收 Docker 容器/临时文件（labels 带 job/expiry）。Docker 容器增加 TTL/AutoRemove/资源限制，Close 删除失败要重试并报错；callback 插件校验 peer 属于目标 IP/端口，并只接受一次且带 token。`SetPayload` 若必须保留，应改为每次调用 `Clone` 的 `PayloadConfigurable` 并禁止跨运行复用。
- **涉及文件**：`internal/propagation/exploit/{types,enumerator,log4shell,redis_unauth,docker_api,filedump_142,...}.go`、`cmd/propagator-worker/main.go`、`internal/store` 资源台账。
- **工作量估计**：4–6 人日。
- **验收标准**：同一 Registry 并发两个不同 callback 配置的 Enumerate，互不污染且 `go test -race` 通过；每个 target/plugin 的 Check 调用次数为 1；Exploit 失败/ctx 取消/Deliver 失败路径 Executor 均被 Close 且 Docker mock 收到 DELETE；Worker 模拟崩溃后 janitor 在 TTL 内删除带标签容器；FileDump 接受错误来源连接后不返回成功。

### P1-8　制品签名规范化、存储原子性与密钥生命周期不严谨

- **问题**：`signingPayload` 用换行简单拼接 `ID/Version/GOOS/GOARCH/Filename/SHA256/Size`，只校验 ID，不校验 Version/GOOS/GOARCH 中是否有换行；不同字段切分可能得到相同签名字节串。`Store.Put` 先覆盖写 blob，再读写 manifest；`ReadVerified` 先 `Get`→读文件（读时未持锁，也不先校验 Filename），之后才 `VerifyData`；并发 Put/Read 可让读者拿到旧 entry + 新 blob 而校验失败。`artifact-keygen`、`certgen`、`sshkey`、`rpccerts` 直接覆盖已有密钥/证书，无确认/备份。
- **证据**：`internal/artifacts/artifacts.go:101-106`（拼接签名）、`:140-153`（`VerifyDataWithKey` 内先查 Filename 再校验 size/digest/签名，但 `ReadVerified` 在调用它之前已读文件）、`:155-196`（先写 blob 后加载/保存 manifest）、`:227-242`（读文件后验证）；`cmd/c2-tool/main.go:207-224,425-458,605-646`；`internal/labcert/mtls.go:31-107`。
- **影响**：签名 canonicalization 在恶意/误填 metadata 下存在歧义（供应链完整性加固项，不直接等价于远程攻击）；并发更新同 ID artifact 时 API 下载可能 500/校验失败；写到一半崩溃会留下 manifest 与 blob 不一致。重复运行 keygen/certgen 会静默使所有已发布 artifact 或已注册 Agent/Worker 的 pin/证书失效，恢复需重新分发，属于高风险运维陷阱。
- **修复建议**：使用明确版本化的规范编码（带长度前缀的 CBOR/确定 JSON，字段类型+长度；或直接签整个 immutable manifest entry 的 canonical bytes），并校验版本/OS/架构字符集与长度；artifact 文件以内容哈希命名（不可变），manifest 更新使用临时文件+fsync+rename+目录 fsync，Put 全部成功后再切换引用；读路径在一次锁/不可变快照下取 entry+blob 并先做路径/Filename 校验；密钥生成默认 `O_EXCL` 拒绝覆盖，轮换必须显式 `--new-dir`/`--rotate` 并备份；提供 key id/指纹与旧公钥并行验证窗口。
- **涉及文件**：`internal/artifacts/artifacts.go`、`cmd/c2-tool/main.go`、`internal/labcert/mtls.go`、相关 API 下载与 Worker 验签。
- **工作量估计**：3–4 人日。
- **验收标准**：同一 artifact entry 的签名对特殊字段（含换行/空字段/Unicode）不能再产生歧义；并发 Put 同 ID 与 ReadVerified 的 race/压力测试无错误内容、无部分 manifest；写入失败注入后旧版本仍可验证；重复 keygen 默认失败并提示轮换，只有显式参数才覆盖且保留备份；旧 key 能在迁移窗口验签。

### P1-9　Agent 更新 staging 的可预测临时路径/符号链接风险与回滚、平台绑定缺失

- **问题**：`updateTask` 把内容写到 `filepath.Join(UpdateStagingDir, name)` 的 `.tmp`，目录默认 `/tmp/atomic-lab-updates`；`os.MkdirAll(dir,0700)` 对已存在目录/符号链接不校验属主/权限，`os.WriteFile(tmpPath,...)` 跟随预置符号链接；`name` 只做 basename 过滤。允许 `http://` 下载；签名只覆盖 blob，不绑定 URL、版本、GOOS/GOARCH、最小版本或目标文件名，无单调版本/防降级。更新仅 staging 是诚实限制，但 staging 本身不安全。
- **证据**：`internal/agent/update.go:55-63`（允许 http+默认 client）、`:72-87`（只验证 digest/signature 对 data）、`:88-107`（MkdirAll/WriteFile(tmp)/Rename）；`update.go:19-24` payload 字段；`docs/OPERATIONS.md`/CHANGELOG 的“staged only”说明。
- **影响**：Agent 若以高权限运行而 `/tmp` 中默认 staging 目录被低权限用户预建为可写目录，可借 `.tmp` 符号链接让 Agent 以高权限写任意文件（典型本地提权）；同名并发更新会互相覆盖 tmp；中间人可重放旧版合法签名二进制或诱导下载不匹配平台，造成降级/破坏；HTTP 仅影响机密性但仍不利于 Lab 卫生。
- **修复建议**：不在公共 `/tmp` 使用固定名字；优先在 Agent 自身 0700 工作目录下 `MkdirTemp`（用 `O_EXCL`、校验父目录/属主/非符号链接），临时文件用 `os.OpenFile(O_CREATE|O_EXCL|O_WRONLY,0600)` 或 `openat`，`fsync` 后原子 rename，目录亦 fsync；拒绝已有非预期目录；更新 payload 增加 `version/min_version/goos/goarch/artifact_id`，签名覆盖规范化的清单（不仅 blob），拒绝版本回退/平台不匹配；默认 `https` 或明确 Lab 模式才允许 http；限制并发更新并持锁。
- **涉及文件**：`internal/agent/update.go`、`cmd/agent/main.go`、`internal/artifacts` 签名格式、`docs/OPERATIONS.md`。
- **工作量估计**：2–3 人日。
- **验收标准**：预置同名 `.tmp` 符号链接或非安全目录时更新拒绝且不写目标外文件；并发两个 update 只有一个成功且无部分文件；伪造平台/旧版本/回退被拒；默认 http 拒绝（或需显式实验开关）；成功 staging 文件 0600 且重启后仍可验证。

### P1-10　Admin SSH 会话角色缓存不复查，密码/TOTP/失败计数是死模型

- **问题**：Admin 在握手阶段把 `role` 写入 `ssh.Permissions`，整个连接后续命令使用缓存的 `actor{Username,Role}`，不再查数据库；管理员降权/禁用/删除用户不会使已建立会话的写权限立即失效。`authorized_keys` 仅启动时读，撤销 key 需重启。另一方面 `users.password_hash` 只在创建/重置时写入，生产认证路径从未调用 `VerifyPassword`；`failed_attempts/locked_until/totp_secret_enc` 无更新逻辑，密码/TOTP 安全表象是空壳。API Token 的 `scopes` 字段接受任意非空字符串，没有枚举/规范化。
- **证据**：`internal/admin/admin.go:162-176`（公钥回调取角色）、`:231-233,273-274`（actor 缓存）、`:376-382`（命令直接用 ac）；grep `VerifyPassword` 只在 `auth_test.go`、`api_admin_test.go`、`admin_test.go` 出现，生产仅 `HashPassword`；`UpdateUserLoginState` 也只在 store 测试；`internal/api/api_admin.go:259-284` 创建 token 只 Trim 后直接入库；`internal/admin/admin.go:85-117` authorized_keys 一次性加载。
- **影响**：被降权/禁用/删除的管理员 SSH 会话仍可在连接存活期间执行 admin 命令（直到 15 分钟 idle 或断开），与“禁用立即生效”的直觉相悖；运维以为已启用密码/TOTP/锁定，实际没有入口；不可识别的 scope 字符串可能被误配置为过宽或不可用。审计/合规上会高估认证强度。
- **修复建议**：每条命令/短 TTL 缓存重新查用户，校验存在、未禁用、角色未变；用户角色/禁用/删除/重置后主动注入撤销/关闭其 SSH 会话并轮换 authorized_keys（或监听文件变更）；如果短期不做密码/TOTP 登录，就删除/隐藏这些字段与提示，不要生成“无人能用的密码”；若保留则接入真实认证入口并测试失败锁定/TOTP。Token scopes 采用枚举（admin/read/write 或 viewer/operator/admin）并规范化拒绝未知 scope。
- **涉及文件**：`internal/admin/admin.go`、`manage.go`、`internal/api/api_admin.go`、`internal/store/store.go`、`internal/config`、`cmd/c2-tool/main.go`、`docs/OPERATIONS.md`。
- **工作量估计**：2–3 人日。
- **验收标准**：admin 会话期间被降为 viewer/禁用，下一条写命令立即拒绝；删除用户后会话不能继续列审计；authorized_keys 删除后新连接失败（已有连接按策略失效）；文档不再声称未接线的密码/MFA；token scope 非法组合创建返回 400。

### P1-11　密钥/外部凭据处理：Shodan Key 可能进日志、vault/凭据 profile 写入竞态、秘密以命令行暴露

- **问题**：Shodan 把 API Key 放在 URL query；`http.Client.Do` 的网络错误（`*url.Error`）通常包含完整 URL，autopilot 的 `Logger.Warn("shodan discovery failed", "err", err)` 会把 key 写日志。Worker/Agent 支持 `-password`/`-enroll-token` 等命令行 flag，Shell 历史与进程表可见；文档示例直接用 `-password`。`vault.LoadOrCreateKey` 先 ReadFile 判断不存在再 WriteFile，两个并发进程可各自生成不同 key，一个进程最终用未落盘的 key 加密 profile 后丢失。`SaveCredentialProfile` 直接覆盖写，无临时文件+rename；加密未绑定 profile/entry 上下文（AAD）。
- **证据**：`internal/automation/automation.go:353-374`；`internal/autopilot/scheduler.go:72-77`；`cmd/propagator-worker/main.go:44-45`、`cmd/agent/main.go:31-41`；`internal/vault/vault.go:51-75`；`internal/propagation/credentials.go:30-71`；`docs/OPERATIONS.md:75` 自己提醒命令行历史风险；`cmd/c2-tool/main.go:579-580` 打印 enrollment token 的 HMAC key（口令等价物）。
- **影响**：外部情报 API Key 泄漏到应用日志/集中日志；Lab 口令进入 PowerShell 历史或进程列表；并发 profile-create 可生成无法解密的凭据；崩溃留下截断 profile；enrollment token_hash 被打印后，有日志读权限的人可据此计算 HMAC 并冒充 Agent（因为服务器用同一 hash 验证）。
- **修复建议**：Shodan 使用 `X-Api-Key`/Authorization 头（如 API 支持）或自定义 RoundTripper/错误封装只输出 host+状态码，统一 redact query/Authorization；凭据只从 env/受保护文件/秘密管理器读取，CLI 仅支持 `@file`/prompt，不在示例中写 `-password`。Vault key 用 `O_CREATE|O_EXCL` 原子创建（失败则重读并校验），已有文件检查权限/属主；profile 写临时文件 fsync+rename；用 AEAD AAD 绑定 `version/profile/entry-id`。不要打印 token_hash/HMAC key；日志中永不输出 enrollment 明文/等价物，撤销/轮换文档化。
- **涉及文件**：`internal/automation/automation.go`、`internal/autopilot/scheduler.go`、`cmd/propagator-worker/main.go`、`cmd/agent/main.go`、`internal/vault/vault.go`、`internal/propagation/credentials.go`、`cmd/c2-tool/main.go`。
- **工作量估计**：2–3 人日。
- **验收标准**：模拟 Shodan 413/连接错误，日志全文不出现 API key；CLI `-h`/文档不再鼓励明文密码参数；并发 20 个 `profile-create` 进程得到一致可解密 profile 或明确冲突，不丢 key；中断写入后旧 profile 仍完整；`-race` 下 vault 创建安全；输入日志扫描无 token/HMAC 关键字。

### P1-12　API 幂等只在单进程内有效，持久化失败/请求内容变化/跨进程竞态仍可能重复副作用

- **问题**：正向修复已到位：键为 `TokenID|method|path|header key`，同键首个请求在 `idemInflight` 中串行，等待者共享内存响应并写入 `idempotency_keys`，成功 2xx 才缓存。但（1）只在进程内互斥，两个 C2 进程（文档禁止但同时运行 c2-tool/重启切换存在窗口）会各自执行；（2）缓存写入失败仅 `Logger.Error`，仍向客户端成功，崩溃重启后同键重试会重新执行；（3）不绑定请求体哈希，同一 key 换不同 body 会静默重放旧 201；（4）副作用（Hub 广播/入任务队列）发生在响应持久化之前，崩溃窗口无法靠缓存消除；（5）`PutIdempotency` 是 `ON CONFLICT DO UPDATE`，并发重复执行时“后写覆盖”。
- **证据**：`internal/api/api_idempotency.go:54-68,74-105,107-135`；`internal/store/idempotency.go:24-54`；`internal/api/api.go:195-200`；`docs/OPERATIONS.md:81,103`（禁止两个 C2、幂等表说明）；测试 `api_idempotency_test.go:108` 只覆盖单进程并发。
- **影响**：Lab 单进程正常时幂等行为符合预期；一次 DB 繁忙/磁盘错误/崩溃即可让“同键只创建一次”失效，重复创建并（若 selector 在线）重复向 Agent 下发任务。相同幂等键误用于不同请求体时静默返回旧响应，掩盖客户端 bug。对传播 Job 来说重复创建 Job 还会绕过 autopilot 单活语义。
- **修复建议**：把幂等记录作为数据库中的 claim：`INSERT ... ON CONFLICT DO NOTHING` 先占位（状态 in-progress + request_hash），同一事务或 outbox 内创建业务记录；完成时更新 response；重复键但 request_hash 不同返回 409/422；未完成/过期记录可被安全接管。至少保证业务写入与幂等完成在同一 DB 事务（对任务/Job 可行）；对 Hub 实时发送改为持久 outbox 异步投递，使业务事务先成功再尽力发送。持久化失败必须返回可重试错误/不确认成功（或明确 202+追踪），不能只记日志。多实例明确不支持时启动时用单实例文件锁防误起第二个 C2。
- **涉及文件**：`internal/api/api_idempotency.go`、`api.go`、`internal/store/idempotency.go`、`schema.go`、`cmd/c2/main.go`、`docs/OPERATIONS.md`。
- **工作量估计**：2–3 人日。
- **验收标准**：同键同体并发在单/双进程都只执行一次；同键异体返回 409；DB 写失败不返回会误导的成功且重试不会重复创建；模拟崩溃在业务提交后、响应缓存前不会重复；测试覆盖失败唤醒、接管过期 in-progress、请求哈希冲突；单实例锁阻止第二 C2 启动并清晰报错。

### P1-13　SQLite 单写模型可用但缺少迁移前向保护、单实例护栏与数据保留策略

- **问题**：SQLite 单进程内设计合理（WAL、`MaxOpenConns(1)`、busy_timeout、外键、事务迁移、Close 时 checkpoint）。但 `Migrate` 先读已应用版本，再逐条 `BeginTx`；没有校验数据库版本是否高于二进制支持的最大版本，没有迁移校验和/锁；`ALTER TABLE` 迁移并发执行会失败。`c2-tool` 每次 `openStore` 都跑 Migrate，可在 C2 运行时并发。`exploit_findings` 按 job_id 每周期新增，audit/idempotency/finding 无保留/归档/清理 API；`Close` 忽略 checkpoint 错误；没有在线备份。应用层多步写（Admin PATCH 的 role 再 disabled、Task cancel 等）未在同事务。
- **证据**：`internal/store/store.go:45-64,68-76,83-128`；`cmd/c2-tool/main.go:460-470` 运行 Migrate；`internal/store/jobs.go:361-404`；`schema.go:140-182`；`internal/api/api_admin.go:147-185` 分开调用 `SetUserRole`/`SetUserDisabled`；`docs/OPERATIONS.md:100-103` 禁止两 C2，但 CLI 未阻止。
- **影响**：二进制回滚到旧版本后若 DB 已升级，旧代码不会拒绝新 schema，可能按错误语义运行；两个管理/迁移进程可让迁移失败或数据损坏；长期 autopilot 每周期写入 findings/audit 使 DB 无限增长、备份变慢；部分管理变更失败留下“角色已改但禁用未改”的半状态。当前 Lab 规模小可接受，但无人值守前必须补。
- **修复建议**：迁移表增加校验和与 `max_supported_version` 检查；迁移用 SQLite `BEGIN IMMEDIATE`/应用级互斥，启动前获取单实例锁（数据库旁 lockfile 或 OS 文件锁），c2-tool 写操作在 C2 运行时拒绝迁移/写或使用短事务+WAL 兼容；所有多字段管理变更用单事务/CAS。设计 findings 当前态表 + 历史事件表/TTL、audit 分页/归档、idempotency TTL；提供离线 VACUUM/在线 `VACUUM INTO` 备份脚本；checkpoint 错误日志化。无需为当前规模迁 PostgreSQL；只有要多 C2 副本/高吞吐时再换。
- **涉及文件**：`internal/store/store.go`、`schema.go`、`jobs.go`、`internal/api/api_admin.go`、`cmd/c2/main.go`、`cmd/c2-tool/main.go`、`docs/OPERATIONS.md`。
- **工作量估计**：3–5 人日。
- **验收标准**：旧二进制打开新 schema 明确拒绝启动；并发启动/迁移测试只有一个成功，失败者不破坏 DB；Admin 同时改 role+disabled 失败时零变更；连续模拟 100 个自动周期后提供可配置保留/归档且 DB 大小稳定；备份恢复演练验证 WAL/checkpoint 与数据一致。

### P1-14　发布验证仍有实质性缺口：无 race、无真实 Linux VM、无真实尺寸/故障注入测试、无 CI

- **问题**：核心并发/安全能力依赖 `-race`、真实内核和真实尺寸数据，但当前仅 Windows 无 CGO 的单元/模拟测试通过；没有仓库 CI 配置（只有本地 PowerShell `scripts/check-all.ps1`），`cmd/c2`,`cmd/c2-tool`,`cmd/enumerator`,`cmd/agent`,`cmd/propagator`,`internal/labcert/internal/linuxvuln/internal/labmodules` 命令级覆盖为 0；测试只证明 mock 语义，不证明真实 Linux harness、真实制品尺寸、长时租约、网络故障下不会数据丢失。
- **证据**：本轮执行 `CGO_ENABLED=1 go test -race -run '^$' ./internal/hub` 失败：`cgo: C compiler "gcc" not found`；`go test -count=1 -cover ./...` 通过但覆盖率如下：`cmd/propagator-worker 36.3%`、`internal/autopilot 73.8%`、`store 62.7%`、`gateway 61.0%`、`api 71.2%`、`agent 72.7%`、`propagation 71.0%`、`exploit 76.4%`、`propagatorrpc 66.3%`、`admin 55.9%`、`automation 51.6%`、`stress 77.9%`；其余 cmd/labcert/linuxvuln/labmodules 无自身测试。`CHANGELOG.md:63-73` 自认无 race/真实 VM。
- **影响**：P0-3/P0-4/P1-3 等恰是“并发+真实环境”问题，现有绿灯不能作为发布依据；mock SSH/Docker/HTTP 的语义偏差（如小 payload、退出码常为 0）会系统性掩盖缺陷。无人值守自动 exploit 在真实环境中的失败模式未被测过。
- **修复建议**：建立 Linux CI：`go test -race ./...`、`go vet`、`go build`、Linux/amd64 交叉编译、`govulncheck`（可用时）；增加真实尺寸（11 MiB）artifact 交付、`_test` 进程级 C2+Worker+Agent 闭环、故障注入/时钟/租约测试；用可丢弃 Host-only VM 快照做 nightly/手动门禁 harness 测试与重启恢复；对 `cmd/*` 抽薄 main 进入可测 `run(args) error`，至少覆盖参数校验与关键编排。覆盖率目标按风险包设置（核心调度/租约/store/api ≥80%，不能用总行数堆砌）。无真实 VM 时发布说明继续明确“未验证”，不得把 mock 通过写成 harness 可交付。
- **涉及文件**：新增 `.github/workflows` 或等价 CI、`scripts/check-all.ps1`、各 `cmd/*/main.go`、测试辅助包、`docs/TESTING.md`、`docs/LAB-VM.md`。
- **工作量估计**：5–8 人日（含 CI/VM 脚本，不含 VM 基础设施采购）。
- **验收标准**：CI 在 Linux+cgo 实际跑完 race 全绿，Windows 交叉/单测稳定；真实 11 MiB 链路测试至少 SSH 路通过、超限路径明确失败；故障注入覆盖“失租、报告中途失败、重启接管、回调重定向”；VM 夜间套件有日志/快照/可重复销毁；发布门禁禁止 race/VM 红线失败时发布。

### P2-1　API 查询/过滤语义在数据量大时返回错误结果且无分页游标

- **问题**：`GET /findings?asset_id=...` 先取全局最新 1000 条，再在内存按 asset_id 过滤并截断 limit；目标资产的旧发现可能不在前 1000 条而被漏掉。Admin `status` 只统计 `ListTasks(ctx,500)` 当前 500 条，非全量状态。列表 API 只有 `limit` 无 cursor/offset/total，且 `/metrics` 已是 SQL 聚合但 `/findings` 不是。
- **证据**：`internal/api/api_ext.go:127-146`（store 固定 1000 后内存过滤）；`internal/admin/admin.go:388-394`；`internal/api/api.go:311,474,553-558`。
- **影响**：自动化和报告可能误显示“无发现/数量不对”，尤其旧资产或任务多时；用户无法可靠翻页导出。属正确性/可用性缺陷，不直接破坏安全。
- **修复建议**：把过滤/分页下推 SQL：`WHERE job_id=? AND asset_id=? ORDER BY id DESC LIMIT ? OFFSET/cursor`，返回 `next_cursor` 与实际 total（COUNT 可缓存）；Admin status 用 `SnapshotMetrics` 同类聚合；为列表加索引并压测。为 `/findings` 提供 `plugin_id/check_status/exploit_status` 过滤。
- **涉及文件**：`internal/api/api_ext.go`、`internal/api/api.go`、`internal/admin/admin.go`、`internal/store/jobs.go`、`metrics.go`。
- **工作量估计**：1–2 人日。
- **验收标准**：构造 >1000 条发现，目标 asset 仅在最早 10 条中，`?asset_id=...` 仍返回；按 job/asset/plugin/状态过滤与 count 一致；limit 边界与 cursor 不漏不重；Admin status 与 `/metrics` 同数据一致。

### P2-2　协议与服务器加固细节：短写、连接/头部/行长上限与 Gateway 封装一致性

- **问题**：`protocol.WriteFrame` 只执行一次 `w.Write` 并返回 err，未检查 short write（`io.ErrShortWrite`），尽管 `net.Conn` 通常写满；Gateway 的 `enqueue()` 直接操作 `sess.Send/Done`，绕过 `Session.enqueue` 的 `sendMu` TOCTOU 封装（`Send` 未关闭故不会 panic，但可能把帧入队到已关闭会话）；Gateway/API/RPC/Admin 各服务的连接排空/最大头部/最大行长度不统一，RPC 没有 Gateway 式并发连接上限，Admin 交互行 `bufio.ReadString` 无长度上限，SSH authenticated 用户可发超长行。API health 免认证只读合理。
- **证据**：`internal/protocol/frame.go:154-162`；`internal/gateway/gateway.go:319-326` 对比 `internal/hub/hub.go:73-90`；`internal/propagatorrpc/server.go:84`（只设超时，无 MaxConns/MaxHeaderBytes）；`internal/api/api.go:110-113`（无 MaxHeaderBytes）；`internal/admin/admin.go:312,349`（ReadString 无上限）。
- **影响**：正常环境很少暴露 short write，但协议实现不严谨；已关闭会话可能积累不可达帧/违反封装不变量；受信运维/Worker 或失陷连接可制造缓冲区/内存压力。当前 API 已有 `MaxBytesReader`、Gateway 有 MaxConns，整体方向正确。
- **修复建议**：`WriteFrame` 用 `writeFull`/循环并检查 n；Gateway 统一调用 `sess.enqueue` 或公开带锁的 `TryEnqueue`，关闭时丢弃；`http.Server` 统一设 `MaxHeaderBytes`、超时、连接/请求并发限制；RPC 增加 mTLS 同源连接上限与严格 body 截断检测；Admin 用 `bufio.Reader.ReadSlice`/`ReadLimitedLine`，超长拒绝并审计。
- **涉及文件**：`internal/protocol/frame.go`、`internal/gateway/gateway.go`、`internal/hub/hub.go`、`internal/propagatorrpc/server.go`、`internal/api/api.go`、`internal/admin/admin.go`。
- **工作量估计**：1–2 人日。
- **验收标准**：用短写 writer 的 framing 单测返回 `io.ErrShortWrite`；Gateway 在 Session.Close 并发时 `go test -race` 无入队泄漏/竞态；超长 Header/body/行被 4xx/断开且有上限断言；并发连接超限被拒绝。

### P2-3　外部工具/情报 wrapper 的“Scope 保障”可被 Extra 参数、无界输出与未复滤结果削弱

- **问题**：`validateTargets` 只检查 targets；随后 `Extra []string` 原样追加到 masscan/zmap/hydra/medusa 参数，调用方（库 API）可加入额外目标、配置、模块、线程等绕过范围/资源约束；`exec.Output/CombinedOutput` 无输出大小限制；masscan/zmap 解析结果不再经 Scope 复滤；hydra/medusa 明文结果原样返回；Shodan/Censys 只取第一页且不检查响应体超限（LimitReader 截断仅导致 decode 错误）；这些 wrapper 尚未接入 C2 调度，实际影响限于库调用者/未来接入。
- **证据**：`internal/automation/automation.go:30-47,92-140,152-199,217-257,268-315,346-390,401-454`。
- **影响**：未来若把 `Extra` 暴露给 UI/Job，Scope 检查形同虚设；大量扫描输出/API 响应可占满 Worker 内存；结果里可能出现范围外主机，后续自动跟进会再放大；情报结果只第一页意味着发现不完整。
- **修复建议**：禁止/白名单化 `Extra`（至少禁止目标、config、output、rate/thread 上限覆盖），由 wrapper 生成全部安全参数；限制 stdout 大小并流式解析；解析后再次 `filterScope`；为子进程设置 context timeout + 进程组清理；Shodan/Censys 支持分页游标、页数/结果上限、逐页 scope 过滤与 429 退避。文档明确它们不是主链的一部分。
- **涉及文件**：`internal/automation/automation.go`、相关测试、`internal/labmodules`、未来 Job 接入层。
- **工作量估计**：2–3 人日。
- **验收标准**：`Extra` 尝试注入 `--max-rate`/额外目标/`--config` 时返回校验错误；1 GiB 输出被截断且进程被终止；mock 扫描器返回范围外主机不会出现在结果；情报多页可完整/有预算地拉取，失败有退避和指标。

### P2-4　IRC 客户端 30 秒静默即断、单行无界且目标字段可注入 CRLF

- **问题**：`Run` 每轮 `SetReadDeadline(now+30s)`，读超时直接返回错误，而常见 IRC 服务器 PING 周期约 90 秒，正常静默会断线；`bufio.Reader.ReadString('\n')` 对不含换行的超长输入会持续累积字符串，无长度上限；`Send(target,message)` 仅清洗 message 的 CR/LF，未清洗 target；cfg.Nick/Password/Channel 直接拼进命令未拒 CRLF。明文 TCP、无自动重连/注册完成等待。
- **证据**：`internal/ircbot/irc.go:31-63,66-77,89-123`。
- **影响**：真实/长时间 mock 服务器连接不稳定；恶意 IRC 服务端可用超长行耗内存或注入命令；仅作为可选模块，但当前“已实现”标签会让人误用于真实场景。
- **修复建议**：读 deadline 设为可配置且大于 PING 周期，超时后继续/发心跳而非直接退出；用 `bufio.Reader.ReadSlice` 限长行，超长丢弃/断开；对 target/Nick/Channel 做 RFC 风格 token 校验并禁用 CRLF；提供 TLS 变体或明确仅 mock；可选重连与注册超时。
- **涉及文件**：`internal/ircbot/irc.go`、`irc_test.go`、`internal/labmodules/labmodules.go`。
- **工作量估计**：0.5–1 人日。
- **验收标准**：mock 服务器静默 >30s 连接仍活且收到迟到 PING 正确 PONG；超长/含 CRLF 的 target/配置被拒；单测覆盖注册、重连/超时与限长。

### P2-5　输入校验与“死任务类型”不一致，API/c2-tool/RPC 接受不可执行或超限配置

- **问题**：API `allowedTaskTypes` 包含 `attack`/`legacy_attack`（Agent `executeTask` 不实现，只返回 `ERR_UNSUPPORTED_TASK`）；API Job 创建接受 `max_exploit_attempts`/concurrency 有限范围但没有校验 CIDR、target 是否 IP、协议与模式/插件匹配；c2-tool `create-job` 对 concurrency/max-exploit-attempts/per-target/callback timeout 无上限校验，store 只把 <=0 改默认；JobSpec 的 `CredentialProfile` 只是标签，Worker 不使用；`PluginIDs` 任意字符串直到执行才报错。`cmd/enumerator` 完全没有 Scope 保护、只需显式 `-exploit`，不是 Worker 边界的一部分但容易被运维直接使用。
- **证据**：`internal/api/api.go:386`；`internal/agent/agent.go:467-495`；`internal/api/api_ext.go:233-295`；`cmd/c2-tool/main.go:307-400`；`internal/store/jobs.go:35-85`；`internal/propagatorrpc/server.go:180-199`；`cmd/enumerator/main.go:26-37,67-78,116-166`。
- **影响**：错误配置延迟到 Worker 才失败/耗费租约，甚至产生大量 goroutine（c2-tool 可设 concurrency 极大）；任务 API 接受必然失败的类型制造噪声；独立 enumerator 若被误用会绕过所有范围保护（虽然 README 定位为 lab CLI）。这些属于输入/产品一致性问题，不直接越过授权 Worker 边界，但会放大误操作。
- **修复建议**：在 API/c2-tool/RPC 共享 validator：CIDR/target IP、端口、协议、concurrency≤100、attempts≤10、timeout 范围、回调地址、插件 ID 存在性、artifact ID/大小、模式与 check_only 关系；API 类型枚举只暴露 Agent 实际支持的类型或 Hello caps 协商。`CredentialProfile` 要么实现服务端 profile 映射/不可下发任何值则拒绝无 profile；要么删除该列/字段。`enumerator` 加必填 `-allowed-cidrs` 或显著实验警告并限制默认 loopback；给所有 CLI 加 `--check-config`/dry-run。
- **涉及文件**：`internal/api/api_ext.go`、`internal/agent/agent.go`、`cmd/c2-tool/main.go`、`internal/store/jobs.go`、`internal/propagatorrpc/server.go`、`cmd/enumerator/main.go`、`internal/config` 公共 validator。
- **工作量估计**：2–3 人日。
- **验收标准**：所有非法输入在任何 DB 写入/租约前返回明确 400/错误；c2-tool 设置超大并发/attempts 被拒；未知插件 ID 在创建时拒绝或明确标记不可用；attack 类型不再被 API 接受除非 Agent 声明支持；enumerator 无 allowlist 拒绝运行。

### P2-6　可观测性与审计：跑批日志非结构化、多处错误被吞、SSH 审计缺来源 IP、缺端到端关联

- **问题**：C2 用 slog 结构化日志，但 Worker 大量 `fmt.Printf/Println` 到 stdout/stderr，无字段/级别，难以采集与按 job 关联；Worker/Gateway 多处 `_ = s.Store.UpdateTaskState`、`_ = s.audit(...)`、`_ = AppendAudit` 忽略错误；Admin `actor.Remote` 从未赋值导致审计 source_ip 空；审计 Detail 只含简短参数，缺 request/trace/worker lease/report seq；无 Prometheus/OpenTelemetry 指标；API metrics 仅 DB 快照，无调度 tick 失败/最老 queued 年龄/租约回收数/RPC 409/插件延迟/交付字节/磁盘/DB busy 指标。`autopilot` 创建后审计失败继续返回成功且无重试；`c2 main` 对 autopilot goroutine 只记录 stopped，不参与整体健康。
- **证据**：`cmd/propagator-worker/main.go:128,173,139,200,283` 等 `fmt`；`internal/gateway/gateway.go:309`；`internal/api/api.go:270-278,398`；`internal/admin/admin.go:267-270,274`；`cmd/c2/main.go:144-150,152-166`；`internal/autopilot/scheduler.go:233-236`；`internal/store/metrics.go`。
- **影响**：出问题的 Job 难从日志还原，审计可能在 DB 压力时静默缺失，无法度量 autopilot 是否在产、是否卡死；事故响应只能人工 grep；无法满足“可重复/可归因”的工程要求。
- **修复建议**：Worker 改 `slog` JSON（stderr/文件），字段含 `job_id/worker_instance/lease_id/target/stage/plugin`，密码/Token/API key 统一 redact；对关键审计写失败至少记录并计数，重要管理动作要求审计成功或明确降级；Admin actor 填 Remote；统一 `request_id/trace_id` 贯穿 API→Job→RPC→finding/audit；在现有 JSON metrics 增加调度/租约/队列/交付/RPC 冲突/DB busy 指标，提供 `/readyz`、文件日志轮转说明；autopilot 连续失败暴露为 health degraded/指标，而非只打日志。
- **涉及文件**：`cmd/propagator-worker/main.go`、`internal/gateway/gateway.go`、`internal/api/api.go`、`internal/admin/admin.go`、`internal/autopilot/scheduler.go`、`internal/store/metrics.go`、`cmd/c2/main.go`、`docs/OPERATIONS.md`。
- **工作量估计**：2–3 人日。
- **验收标准**：一次自动 Job 全链路日志可用 job_id 串起且无敏感值；注入审计写失败有 error 计数/告警而非静默；Admin SSH 审计含真实 source_ip；指标能显示 tick 错误数、最老 pending 年龄、失租报告 409 数、交付失败原因分布；health/ready 反映 DB/证书/调度器状态。

### P2-7　仓库卫生与生成物管理：残留测试目录、无版本控制元数据、文档与实现漂移

- **问题**：`internal/agent` 下残留 17 个 `agent-test-*` 目录（合计约 2.16 MB 的 SQLite 数据库），与测试 `os.MkdirTemp(".", ...)` 在失败早退路径没有注册清理相符；仓库目录没有 `.git`、没有 `.gitignore`/CI，`bin/` 下随工作区放置了约 95 MB 的 7 个构建产物；文档存在多处过期/矛盾描述（详见第 10 节）。当前总文件 153 个（不含本报告），112 个 Go 文件、22,393 行 Go（42 个测试文件 6,686 行），说明文档更新规模已落后于实现。
- **证据**：PowerShell 列目录输出 `internal/agent/agent-test-*` 17 个、每个一个 114–147 KB `agent.sqlite3`；`agent_test.go:32-80` 的 `MkdirTemp` 在 `t.Fatal` 早退时清理未注册；目录无 `.git`。本轮 `go test` 文件数前后均为 153，说明这些目录为既有遗留，不是本轮新增。
- **影响**：测试产物污染工作区、可能被误打包/泄露历史测试数据库；没有版本控制使“近期修复”无法审计、回滚和追责；文档与实现不一致会直接导致错误配置（尤其 Scope）和错误验收。
- **修复建议**：测试统一用 `t.TempDir()` 或在任何可能 Fatal 的操作前 `t.Cleanup(os.RemoveAll)`；清理残留 DB；增加 `.gitignore` 忽略 `data/ certs/ secrets/ artifacts/ logs/ bin/` 及 `*-test-*`；只保留可复现构建脚本，不提交二进制；把文档纳入变更检查（见第 9 节）。
- **涉及文件**：`internal/agent/agent_test.go`、其它测试临时目录用法、仓库根 `.gitignore`、`bin/`、docs。
- **工作量估计**：0.5–1 人日。
- **验收标准**：故意让每个使用临时目录的测试在创建后失败也不会留目录；干净克隆（或当前目录打包）不包含密钥/DB/bin；CI 检查无未跟踪测试产物；文档 stale 项清零。

---

## 5. 专项审查

### 5.1 autopilot 调度 / 去重 / 缓存 / 最大目标数 / loop 控制

- **已做对的部分**：默认 disabled；默认 `check_only=true`；空 CIDR 启动报错；单 goroutine `Run` 先立即 Tick 再按 interval；`HasActivePropagationJob` 用 pending/running + prefix 避免同一调度器重复建 Job；`max_targets` 做展开前校验；`discovery_cache_sec` 对 TTL 内成功结果复用；host /32 最多 512、额外端口最多 64；创建后写审计并打日志；测试覆盖单活、发现目标、缓存命中。  
- **仍然不行的地方**：去重是“应用层 check-then-insert”，没有 DB 唯一约束/单实例锁，多 C2 或多个 Tick 调用者（测试/未来 API）可同时通过 `HasActive` 后各建一个；`LIKE prefix%` 未转义；去重把“卡死 pending/running”也当成活跃（P1-2）；`max_targets` 只约束调度器算出的 CIDR×ports，且 Worker auto 硬编码 8192 与配置上限不一致（P1-3）；显式 `targets` 不受预算限制；`ListAssets(…,5000)` 只覆盖最近 5000 且吞错；发现缓存对“全失败”也记新鲜；loop 内外部 API 查询总时长可超过 interval，Ticker 丢弃 tick，没有单独 cycle timeout/backoff/jitter；`autopilot` 不在 `services` 中，goroutine 退出只记日志，健康检查无法发现调度器死亡；“one active”策略代表串行流水线，上一周期卡住会阻塞新发现，无最大 backlog/放弃策略。  
- **结论**：概念正确、实现仍是原型级；要无人值守，必须实现状态机 + 预算规划器 + DB 级并发护栏 + 健康指标（P0-1、P1-2、P1-3、P1-12、P1-13）。

### 5.2 Scope fail-closed 审查

- **真正有效的部分**：`propagation.NewScope` 对非法 CIDR/保护 IP 报错；`Scope.Contains(nil)` 返回 false；`CheckAddr` 只接受 IP 字面量、拒绝主机名；`Engine.Attempt` 与 `Propagator.processTarget` 都做检查，`Engine` 在 `Scope==nil` 时也返回 OutOfScope；Worker 启动强制 `-allowed-cidrs` 非空；`ExpandTargets` 校验端口、IPv4、单 CIDR 目标数并用 `seen` 去重；测试 `TestScopeFailClosed` 存在。  
- **漏洞/缺口**：C2 不执行策略（P0-1）；HTTP 重定向绕过（P0-2）；Worker callback listen/advertise 不在 Scope 内；`automation.Extra` 可绕过（P2-3）；插件内部的 Docker API/HTTP 子请求不回到 Worker Scope；插件在 Exploit 里直接创建 listener 也不受保护 IP 约束；Docker 容器为 host network 后其攻击/下载流量不经过 Worker dialer；`follow` 故意让 C2 记录超出配置的目标，依赖 Worker 兜底；独立 `cmd/enumerator` 无 Scope，`cmd/propagator` 必须显式 allowlist 但也无默认保护 IP；`update` 任务可下载任意 http(s) URL。  
- **结论**：Worker 主执行器的 scope 检查是当前唯一硬边界且方向正确；但“控制面也校验、每种出站都校验”还没有做到。把 Scope 做成不可绕过的 Policy 层，是任何进一步功能开发的前置条件。

### 5.3 API 幂等

见 P1-12。补充：`serveIdempotent` 只包 POST `/api/v1/tasks` 与 `/api/v1/propagation/jobs`；Admin SSH 创建任务无 Idempotency-Key（SSH 重连重试会重复创建）；用户/Token 创建 API 不参与幂等（预期但需文档说明）。`idempotencyRecorder` 只实现 `Write/WriteHeader`，若未来 handler 用 `Flusher/Hijacker` 会失配。等待者在 leader 客户端取消时循环重试（`:80-89`），可能重复计算但最终只有一次成功记录；可接受。7 天过期意味着同一客户端在很久以后复用同键会再次执行，属 TTL 语义需写清。内存 `idemInflight` 无过期清理，但正常 defer 删除；panic 在 handler 会经 defer finish 删除，之后等待者重试；没有 recover 把 panic 转 500，HTTP server默认会断开连接。

### 5.4 Hub / Gateway 并发

- **有效修复**：`hub.Session.enqueue` 用 `sendMu` 读锁包住 closed 检查与 channel send，`Close` 写锁先置 `sendClosed`，解决了 SendToAgent/Broadcast 的 check-then-send；`Register` 持 `h.mu` 替换旧会话并 Close 旧会话；`Remove` 只在仍是当前会话时删；旧 Gateway defer 检查 `Hub.Get(agentID)==nil` 再标 offline；`MaxConns` semaphore+握手超时限制慢连接；`writePump` 单写者避免并发 Write。  
- **残留问题**：Gateway 的 `enqueue` 绕过 `sendMu`；Agent 注册顺序造成 DB offline 与 Hub online 不一致窗口（P1-6）；`Hub.Register` 在重复 session id 校验失败前已经删除并 Close 旧会话（理论上随机 ID 碰撞极低，但失败不具回滚性）；`Hub.Sweep` 主链未调用（Gateway 靠 read deadline 自行超时，逻辑重复且 LastSeen 只更新在读循环，写-only 活跃不算）；Gateway `MaxConns` 以整个连接生命周期占用，2048 上限与 `Agent.MaxAgents` 1000 独立；C2 shutdown 时 Gateway/Admin 主要只关闭 listener，不等活跃连接结束；RPC 有 3 秒 `http.Server.Shutdown`，但超时后仍会强制中断；Gateway 的 TaskResult 使用 server ctx 写库，ctx 取消时可能丢失结果；Hub `Snapshot` 返回 session 指针，Close 与访问由各自锁保证，但使用方需检查 Done。  
- **结论**：Hub 本身的锁语义已明显改善；Gateway 与 DB 的跨组件一致性、关闭顺序与封装统一仍需修（P1-4、P1-6、P0-3、P2-2）。

### 5.5 Agent 任务生命周期

- 注册：持久随机 AgentID、SPKI pin、HMAC 握手、心跳 ACK、退避重连（认证成功回到 base，抖动 half..full）。  
- 执行：cache→inflight 等待→登记 cancel→WithoutCancel 任务上下文→TTL→handler→缓存→发送结果→清理 map/close done。`defer finish` 在发送结果之后？实际 `handleTask` 先存 cache、`sendTaskResult`，再函数返回触发 defer 清 inflight；期间重复分配会等待 `run.done` 并在 owner 发完结果后回放 cache。  
- 风险：cache 总内存/并发无界、payload 身份不绑定（P1-5）；`sendTaskResult` 失败被忽略且没有 ACK/重传；`context.WithoutCancel` 让断线后任务继续但对不可取消任务（无 TTL）仅能靠 handler 内部超时，进程退出会丢结果；cancel 只调用第一个执行上下文，等待 replay 的 goroutine 不参与；cache 在超过 1024 时整体清空导致等待者重新查 cache 可能缺失、旧任务无法 replay；输出限制与帧限制不匹配。  
- **结论**：正常单连接、小结果的演示路径可行；要可靠执行 update/提权/长任务，必须改成 assignment+ACK+有界执行器。

### 5.6 插件安全边界（命令注入 / 资源上限 / 误报）

- **命令注入**：`shellQuote`（`internal/propagation/ssh.go:298-300`）与 `shellQuoteLocal`（Docker/Apache 等）对单引号做 `'\''` 转义，是可用的 POSIX 硬引用；Deliver 的 remotePath 因此不会直接形成 shell 注入（SSH/Telnet 上传 base64 编码也是安全字符集）。但 rc 注入点仍存在：`RemotePath` 可指向任意绝对路径、Upload 会覆盖既有文件，失败清理 `rm -f` 可能删除预存路径（`artifact.go:100-124`）；FileDump/Struts 的 Hostname 字段、回调 `CallbackListen/AdvertiseHost` 未限制；IRC target/配置字段可 CRLF；Docker `image`/payload options、`ArtifactPath` 来自 C2 的可信度没有策略约束。OS 命令字符串经由 `bash -c` 的路径在 Apache/Struts/Drupal/Shellshock/Docker 均按设计执行，风险是 Executor 来源被伪造/范围越界后成为任意命令通道。  
- **资源上限**：Telnet/HTTP Executor 4 MiB、Docker/Conn 64 MiB 单次发送、SSH 64 MiB 内存+base64 85 MiB；Conn ReadString/Redis readLine 无行上限；HTTP 响应多数用 `io.LimitReader(1MiB)` 但有些只读 1–4KB 指纹/错误 detail；Docker exec cmd 可带 85 MB base64；所有插件按 target×plugin 并发（最高 Worker concurrency 默认 4，但 c2-tool 不设上限）；Plugin `Cleanup` 从不调用。  
- **误报/诚实性**：Log4Shell/Ghostcat/regreSSHion 等已有诚实失败分类值得保留；Apache Check 把任意 2xx + 主机名格式当命中，Redis 只看 PING PONG 即 Confidence .99，Docker 只看 `/version` 是否无认证，OpenSSH 版本范围仅 Confidence .5，均可能误报，应把 `vulnerable` 的置信度/证据/版本前置条件暴露给 API 并在自动利用前做更强确认；HTTP 重定向会让 plug-in 在非目标上发出 payload，既误报也越界。  
- **建议优先级**：P0-2 重定向、P1-1 能力/大小、P1-7 生命周期/清理、P1-9 更新 staging、P2-3 wrapper、P2-2 帧/行长；其余按插件逐个补 golden mock + 真实 lab VM 对照。

### 5.7 SQLite / WAL / 迁移

见 P1-13。补充正向：`SetMaxOpenConns(1)` 避免 SQLITE_BUSY 风暴，外键开启、WAL+NORMAL 对 Lab 吞吐足够；`Migrate` 每个 migration 单独事务且把 schema_migrations 更新同事务，顺序幂等；v4 索引覆盖 assets last_seen/status、finding job_id、job lease 扫描。风险在跨进程并发迁移（ALTER 非幂等）、无前向版本检查、c2-tool 与 c2 同时启动、缺少证据/哈希校验；当前不建议为多实例直接换 DB，先加单实例锁与事务边界；如果未来要多 C2/高并发再抽象 Repository 并迁 PostgreSQL。

### 5.8 密钥 / 证书 / 签名

- TLS：Agent pin 只校验叶证书 SPKI SHA-256，不校验证书有效期/主机名/吊销，这是 SPKI pin 模式的正常取舍，但轮换文档必须明确；Gateway/API 用同一自签证书且服务端无客户端证书；RPC mTLS 有 CA/客户端证书、证书 CN 作为 worker 身份但空 CN 可绕过绑定；鉴权层对 “worker_id 可重复” 没有实例唯一性。  
- Artifact：Ed25519 签名覆盖元数据+摘要（规范化问题见 P1-8），Worker 下载后 `VerifyDataWithKey` 验 size/SHA/signature；本地 `-artifact` 直接 `LoadArtifact` 只计算摘要，无签名，这是“本地操作者自带 payload”的显式例外，需在文档/审计标注。  
- 密钥管理：`c2-tool artifact-keygen`/`certgen`/`sshkey`/`rpccerts` 覆盖无确认；Vault key 创建竞态；profile 加密算法正确但无 AAD/版本；enrollment token hash 打印/HMAC 等价物；Shodan key URL 泄漏；`.env`/CLI 明文参数示例；日志声明“不打印 token”不完整。  
- 结论：密码学原语选择正确（TLS1.3、Ed25519、AES-GCM、Argon2id、SHA-256、crypto/rand），主要问题在生命周期、身份绑定、规范化与运维操作，而非算法替换。

### 5.9 日志 / 审计 / 可观测性

见 P2-6。当前 `log.file` 为 append 0600、JSON/text 可选，slog 默认错误级别；Worker stdout 非结构化；审计是 SQLite 表、无防篡改/哈希链、无保留/导出；没有 OpenTelemetry/Prometheus 文本端点（README 已诚实写明）；metrics JSON 只有粗粒度计数，不能回答“调度器是否卡死、哪个阶段失败、租约冲突多少次、制品为何投递失败”。建议把 metrics 作为一等接口：计数器（autopilot_ticks_total/error、jobs_created、leases_reclaimed、rpc_conflicts、delivery_failed{class}、plugin_findings{plugin,status}）、gauge（oldest_pending_age、running_without_heartbeat、online_agents）、histogram（stage_latency、report_size）；所有日志带 trace/job/agent/worker/lease 标识并做敏感值黑名单。

---

## 6. 架构演进建议（目标架构）

> 不建议把当前 Lab 工具拆成微服务。最优路径是**保持一个可审计的模块化单体（modular monolith）**：控制面、Worker、Agent 在各自治进程内保持清晰模块边界；通过接口隔离，未来才可按需要把 Worker/Agent 独立部署。以下是目标边界与接口草案（伪代码/Go 风格，不是当前代码）。

### 6.1 模块边界

```
cmd/c2 (composition root)
 ├─ transport: API/SSH/Gateway/RPC 仅做协议解码、认证、调用应用服务
 ├─ application: IdentityService / TaskService / JobService / ArtifactService / AgentService
 ├─ policy: PolicyEngine (Scope, budget, callback, rate)
 ├─ scheduler: Reconciler (Job 状态机 + 发现源 + 预算规划 + 指标)
 ├─ persistence: Store 接口 / SQLite repository（事务边界在 service）
 └─ observability: logger/metrics/trace/audit

cmd/propagator-worker
 ├─ transport: mTLS RPC + lease claim/fencing
 ├─ policy: EffectivePolicy = C2 policy ∩ local scope (fail closed)
 ├─ jobrunner: stage state machine / resource governor / report buffer
 ├─ executors: SSH/Telnet/HTTP/Docker registry with capabilities
 └─ artifact: downloader + verifier + staged delivery

internal/agent
 ├─ session: connect/auth/pin/backoff/heartbeat
 ├─ taskworker: bounded pool + assignment cache + ACK
 ├─ harness registry: signed manifests + sandbox/rollback
 └─ update: verified staging + version/rollback policy
```

### 6.2 核心接口

```go
// 策略：任何出站之前都必须调用；nil/未配置 = deny。
type Policy interface {
    AuthorizeTarget(ctx context.Context, t Target) error
    AuthorizeURL(ctx context.Context, u *url.URL, purpose Purpose) error
    AuthorizeCallback(ctx context.Context, listen, advertise string) error
    MaxTargets(mode Mode) int
}

// 作业：不暴露“先查归属再逐条写”的多步 API。
type JobStore interface {
    Enqueue(ctx context.Context, spec JobSpec) (JobID, error)
    Claim(ctx context.Context, workerInstance string, ttl time.Duration) (*Claim, error)
    Heartbeat(ctx context.Context, c Claim, now time.Time) error
    Complete(ctx context.Context, c Claim, report Report) error // 单事务；校验 epoch/seq
    Fail(ctx context.Context, c Claim, class ErrorClass, stats Stats) error
    Reap(ctx context.Context, now time.Time, limits RetryLimits) (ReapResult, error)
}

type Claim struct { JobID, WorkerInstance, LeaseID string; Epoch uint64; Attempt int }

// 执行器能力显式声明；调度器不再猜“有 Executor 就能投递”。
type Capability struct {
    Kind string
    MaxUploadBytes int64
    Streaming bool
    ExitCodeReliable bool
    NeedsCallback bool
    DestructiveRisk string
}

type ExploitRun interface { // 不可变 run context，避免共享可变 SetPayload
    Fingerprint(ctx context.Context, t Target) (*Fingerprint, error)
    Check(ctx context.Context, t Target, fp Fingerprint) (CheckResult, error)
    Exploit(ctx context.Context, t Target, fp Fingerprint, chk CheckResult, p PayloadSpec) (ExploitResult, error)
    Cleanup(ctx context.Context, t Target, evidence string) error
}

// 任务：每 Agent 一行，结果只能由 assignee 提交。
type Assignment struct { ID, TaskID, AgentID, PayloadHash string; State string; LeaseUntil time.Time; Result json.RawMessage }
```

### 6.3 任务 / 插件 / Harness 注册模型

- **插件注册**：编译期静态注册（保留当前安全边界，不做网络下载即插即用）；每个插件声明 `Capability`（需要回调、可交付、最大上传、退出码语义、噪声/破坏性/是否 LabOnly、所需 Access）。Registry 只读共享，插件/Executor 每次运行实例化或无状态；`PayloadSpec` 通过参数传入，禁止在全局 plugin 上 `SetPayload`。  
- **Executor 注册**：按 `Kind()` 注册，能力清单驱动 Job 规划/状态；HTTP 类 Executor 需实现流式分块或显式声明 `MaxUploadBytes`，调度器在 Exploit 前即可选择可用路径/报告 unsupported，而不是先利用后失败。  
- **Harness 注册**：harness 是带 manifest 的受信构建产物：`id/cve/version/goos/goarch/sha256/signature/runtime/limits/restore`；默认只允许签名+哈希匹配；运行在独立 lock + 单飞 + lab 标记 + 强约束进程中，任何会改写系统文件的 harness 必须提供可验证恢复/崩溃恢复。不把“外部二进制名 = CVE”当作信任模型。  
- **任务/作业模型**：Job 与 Task 都采用持久状态机 + CAS；任务拆 assignment；Job 层用 claim epoch fencing。事件/结果采用 append-only 的观测记录（asset_observations/finding_events），当前态表由投影维护，避免“一个 status 覆盖所有语义”。  

### 6.4 调度器（Reconciler 风格）

- 以期望状态（启用、策略、目标源、预算）和当前状态（活跃 Job、租约、发现缓存、在线资产）计算“下一步一个动作”；每轮写 `decision` 指标/审计（为何入队/跳过/丢弃）。  
- 作业生命周期：pending→claimed/running→completed/failed/cancelled/expired；租约到期 reaper 回收并限重试；支持 pause/drain，积压超限时停止新增并告警；全局单实例锁 + DB 部分唯一索引（例如 `WHERE state IN ('pending','running')` 的 partial unique index）防止多实例重复建 Job。  
- 发现：每个 source 独立成功/TTL/退避/预算/去重/来源证据；只缓存成功响应；目标规划纯函数、可单测；loop 循环内为外部查询设单独 context timeout，整个 Tick 有 deadline；周期超时不会阻塞 ticker 无限堆积。  
- 保持默认 disabled/check-only；把“启用”做成显式实验开关并输出安全基线自检结果。

### 6.5 配置分层

1. 内置安全默认值（disabled、loopback bind、TLS1.3、check_only）。  
2. `c2.toml` 控制面策略与功能开关（严格 unknown-key 拒绝）。  
3. 环境变量仅承载秘密（`SHODAN_API_KEY`、`ATOMIC_VAULT_KEY` 等），不写入日志；文件路径权限/属主校验。  
4. Worker/Agent CLI 仅承载本地边界覆盖（`-allowed-cidrs` 与本地证书/端口），有效策略取交集，任何一层缺失/非法启动失败。  
5. 启动时 `--check-config`/`ValidateFiles` 实际调用，校验证书/私钥匹配、DB 版本、必要目录、RPC/API/artifact 互依依赖；不要让“文件不存在”静默降级成半功能服务，除非显式 `required=false` 并告警。  

### 6.6 错误模型

定义稳定错误类而不是字符串匹配：`validation_error`（400）、`policy_denied`（403）、`not_found`（404）、`conflict/lease_lost`（409）、`rate_limited`（429）、`dependency_unavailable`（503）、`target_timeout`、`auth_failed`、`capability_unsupported`、`cancelled`、`internal`。每类标注可重试性、是否计入租约重试、是否产生用户可见结果；保留当前“诚实失败类别”（`lab_harness_required`、`vulnerable_file_read`）并纳入 schema 枚举/文档。HTTP/RPC/CLI 共享映射，禁止用 error string 判断（当前 SSH `classifyDialError` 的字符串匹配应逐步改为 typed error）。

### 6.7 可观测性

- 结构化日志统一 JSON+slog，固定字段 `trace_id/request_id/job_id/claim_id/worker_instance/agent_id/target/plugin/stage`；所有 password/token/API key/auth header 强制脱敏；为敏感 URL query 做 redactor。  
- 指标：调度（tick/decision/age/backlog）、执行（stage latency/result/cancel/retry）、交付（bytes/result_by_executor/failure_class）、一致性和队列（lease_lost、report_409、retry_reclaimed）、资源（goroutines、cache bytes、DB size/busy）。  
- Health：`/healthz` liveness、`/readyz` 检查 store、证书、RPC/artifact 依赖与调度器心跳；autopilot 连续失败标记 degraded。  
- 审计：关键 operator 动作、策略拒绝、自动决策（含丢弃原因）、harness 运行、密钥轮换；审计失败可观测，重要操作 fail-closed 或明确降级。

### 6.8 测试分层

1. **纯函数单测**：Policy、目标规划、状态机、签名规范化、大小预算/能力选择。  
2. **包内集成（loopback/httptest）**：当前 mock SSH/Telnet/Redis/Docker 扩展为可注入失败/延迟/重定向/超大响应的 fixture。  
3. **并发/race（Linux CGO CI）**：租约重租+fencing、报告回滚、cache/inflight、idempotency 同键、Admin 会话降权、Hub 关闭竞态、artifact 并发读写。  
4. **真实 VM 实验室**：Dirty Pipe/harness 多内核、SSH/Telnet/HTTP/Docker 真实服务；每次运行生成 VM 快照并回收。  
5. **故障注入/混沌**：网络中断（取消/重连）、DB 繁忙/磁盘满、Worker 在利用后/报告前 kill、C2 重启、时钟偏移、证书/密钥错误；断言无重复不可逆动作、可恢复状态和审计完整。  
6. **真实尺寸/e2e**：11 MiB Agent、真实 1 MiB 输出边界、长时 heartbeat、1000+ 资产列表/findings 分页。  

---

## 7. 分阶段路线图

> 估算为聚焦最少必要改动，不含产品化大重构；可并行但需先完成 Phase 0 的策略/租约基线。

| 阶段 | 目标 | 关键任务 | 主要风险 | 验收标准 | 预计工作量 |
|---|---|---|---|---|---|
| **Phase 0（止损，先做）** | 让“范围/回滚/失租”不再能悄悄出错；文档与配置说真话 | P0-1 统一 Policy 并删除/接线死字段；P0-2 全部 HTTP 客户端重定向策略；P0-3 claim epoch+fenced 事务报告（先单机实现）；P0-4 内置 harness 移出默认构建/加锁+持久恢复/VM 红线测试；补单实例锁与启动依赖检查 | 现有 Worker 依赖 `-allowed-cidrs` 的运维流程需同步；加 fence 需要 DB 迁移；harness 在 VM 测试前仍不可用 | 范围越界输入入队前被拒；重定向测试 0 外联；失租旧 Worker 零写入且不标 completed；harness VM 测试通过后才可启用；所有启用服务依赖缺失时启动失败/清晰降级 | 8–12 人日 + VM 环境 |
| **Phase 1（自动流水线可用）** | 让 autopilot 真正能对真实 Agent 完成“发现→利用→交付→上线→下一周期”，且不永久卡死 | P1-1 真实制品交付（分块/流式、能力声明、真实退出码，先把至少 SSH + 一个 HTTP/Telnet 路径打通）；P1-2 Job 状态机/reaper/取消/暂停；P1-3 规划器（callback advertise、预算、缓存退避、资产分页）；P1-4 每 Agent task assignment/ACK/归属；P1-6 拆分资产状态与绑定上线 | 交付改造涉及多 Executor；任务 schema 迁移需兼容旧数据；真实 HTTP/Telnet 目标可用性成本 | 真实 10.49 MiB Agent 经至少两种 Executor 上线；12 个周期无人工干预且无卡死；任意 Agent 不能覆盖他人结果；状态/指标一致；测试覆盖 302、无 Worker、失租、超预算 | 18–26 人日 |
| **Phase 2（安全与可运维加固）** | 把“安全属性”从注释变成结构约束 | P1-5 Agent 有界执行/结果确认；P1-7 插件生命周期/Cleanup/Docker janitor；P1-8 制品签名与原子存储；P1-9 update staging/版本防降级；P1-10 认证刷新与死字段清理；P1-11 秘密脱敏/原子 vault；P1-12 幂等 DB claim/请求指纹；P1-13 迁移护栏/保留；P2-2/P2-5 输入/协议加固 | 迁移和签名格式变更可能影响旧制品/pin；需要协调密钥轮换窗口；清理密码字段可能改变用户预期 | 旧制品验签/轮换演练通过；并发 artifact/update 测试无越界写；权限降级即时生效；日志扫描无秘密；双实例启动被拒；保留策略让 DB 稳定 | 14–20 人日 |
| **Phase 3（运营成熟与规模边界）** | 可重复发布、可观测、可回归；明确哪些能力不该进主链 | P1-14 Linux CGO race CI + VM nightly + 真实尺寸/故障注入；P2-3 wrapper、P2-4 IRC、P2-1 查询分页、P2-6 可观测性、P2-7 仓库卫生；评估是否需要多 C2/PostgreSQL（默认不需要） | VM/CI 资源成本；部分可选模块（IRC/stress/外部二进制）可能应移出核心仓库或明确 experimental | CI 必过 race/vet/build/cross-build；VM 套件可重复；Prometheus/JSON 指标可定位卡死；文档/配置/测试与代码版本对齐；发布清单包含安全基线审计 | 8–12 人日 |

**总计粗估：48–70 人日（约 10–14 周 / 2 名工程师，不含 VM 基础设施采购与外部工具安装）**。若只能做最小风控：先完成 Phase 0（约 2 周）并把 autopilot 保持 disabled、仅 check-only、人工值守；不要在没有 Phase 0/1 的情况下扩大扫描范围或启用自动利用。

---

## 8. 测试策略与缺口

### 8.1 已核实的结果（本轮）

| 项目 | 结果 |
|---|---|
| `go version` | `go1.27.5 windows/amd64`，`CGO_ENABLED=0`，`gcc not found` |
| `gofmt -l internal cmd` | 无输出、exit 0 |
| `go build ./...` | exit 0 |
| `go vet ./...` | exit 0 |
| `go test ./...` / `go test -count=1 -cover ./...` | 全部已测包通过；104 个 `Test*`；42 个测试文件 6,686 行；源码 112 个 Go 文件 22,393 行 |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` | exit 0 |
| `go test -race -run '^$' ./internal/hub` | 失败：`cgo: C compiler "gcc" not found`，未执行 race |
| 仓库状态 | 无 `.git`、无 `git` 命令；无法审计提交；`internal/agent/agent-test-*` 有 17 个既有残留目录（约 2.16 MB） |
| 测试前后文件数 | 153 → 153（本轮未新增/删除源文件；报告文件除外） |

### 8.2 覆盖率概览（命令级，`go test -cover`，非 `-coverpkg` 聚合）

| 包 | 覆盖率 | 说明 |
|---|---:|---|
| `cmd/propagator-worker` | 36.3% | 唯一有测试的 cmd 包；主要覆盖 runExploitJob/auto 局部，不覆盖 main 生命周期 |
| `internal/admin` | 55.9% | SSH RBAC 有测；会话降权/长行/并发关闭未覆盖 |
| `internal/agent` | 72.7% | e2e/pin/任务/update/privesc 候选；缓存上限/边界帧/并发预算未覆盖 |
| `internal/api` | 71.2% | 认证/幂等/管理/扩展；请求指纹、跨进程、查询分页/过滤未覆盖 |
| `internal/artifacts` | 60.1% | 签名/tamper/token；并发/规范化/符号链接/失败注入未覆盖 |
| `internal/auth` / `config` | 77.9% / 67.3% | 算法与配置解析；未测字段实际生效性 |
| `internal/automation` | 51.6% | argv/过滤；Extra 绕过/输出上限/重定向/分页未覆盖 |
| `internal/autopilot` | 73.8% | 单活/发现/缓存；卡死/预算冲突/callback/负缓存未覆盖 |
| `internal/gateway` | 61.0% | 注册/心跳/拒绝；旧连接竞态/任务归属/关闭排空未覆盖 |
| `internal/hub` | 84.8% | 有并发测试（但无 race 运行） |
| `internal/ircbot` / `stress` | 74.6% / 77.9% | 未覆盖 IRC 30s 静默/无界行、stress 重定向 |
| `internal/propagation` | 71.0% | Scope/SSH/Telnet/Deliver/CIDR；真实大文件/并发清理未覆盖 |
| `internal/propagation/exploit` | 76.4% | 每个内置插件有 mock；真实协议差异/错误退出码/回调来源/资源清理未覆盖 |
| `internal/propagatorrpc` | 66.3% | 顺序租约/报告；失租 fencing/同 worker-id/事务回滚未覆盖 |
| `internal/store` | 62.7% | 迁移/状态/指标；并发迁移/前向 schema/保留未覆盖 |
| `internal/protocol` | 72.0% | 帧/严格 JSON；短写/1MiB 输出边界未覆盖 |
| `internal/vault` | 71.7% | 算法/round-trip；并发 key 创建/已有目录/崩溃写入未覆盖 |
| `internal/labcert`,`linuxvuln`,`labmodules` | 0%（自身包） | 被其他包间接调用不计入该视图；需补独立单测/契约测试 |
| `cmd/*`（除 worker） | 0% | c2/c2-tool/agent/enumerator/propagator 主流程未被自动化覆盖 |

### 8.3 测试缺口与补充方案

1. **单元测试（优先补高风险纯逻辑）**：Policy 矩阵（空/nil、IPv4/IPv6、mapped、保护 IP、交集）、目标规划预算、Job/Task 状态机 CAS、签名 canonical、请求指纹、错误分类；每个 Executor 能力声明与大小边界。  
2. **集成测试**：用真实进程而非仅 httptest 启 C2+Worker+Agent（测试内分配端口、临时 DB/证书），覆盖 API 创建 Job→Worker 领取→上报→资产 online→下一周期；Worker 重启/租约回收。  
3. **并发/race**：Linux runner 开 CGO；测试两个 Worker 同时 claim、同 worker-id 不同 claim、心跳/报告交错、重复 `Idempotency-Key` 同/异体、Admin 降权与命令并发、Task cancel 与 result、Hub Close/Send、artifact Put/Read、Agent cache/inflight/cancel。  
4. **Linux VM / 真实目标**：至少准备可丢弃的 Ubuntu 22.04/24.04（或等价）Host-only 网络快照；内核分支选择验证 Dirty Pipe 受影响/已修复两种情况；真实 OpenSSH/Apache/Docker/Redis（只在快照内）跑 plugin Smoke；每个测试结束恢复快照；记录 kernel、文件系统、二进制版本与结果。没有 VM 时用 Linux 交叉编译+cgo race（需 gcc 容器）只能覆盖 Go 并发，不覆盖内核 harness。  
5. **真实目标 mock 与协议差异**：mock 必须支持大 payload（>11 MiB 分块）、非零退出码、302 到范围外、慢响应/截断/半关闭、TLS 自签/证书轮换、NAT/共享源 IP、同 IP 多端口；不要只让 mock 返回 200+小输出。  
6. **故障注入**：在报告中间步骤注入 DB 错误/进程 kill；心跳停止/时钟跳变；Shodan/Censys 429/500/超时；磁盘满导致 artifact/manifest/idempotency 写失败；Worker 失网后恢复。验收是“不会重复不可逆动作、不会静默成功、状态可恢复”。  
7. **当前无法执行的项及替代**：`-race` 本机无法（无 gcc），替代为 Linux 容器/CI 安装 gcc 后运行 `CGO_ENABLED=1 go test -race ./...`；真实 Linux VM 本机没有，替代为在可控 Hyper-V/VMware/VirtualBox Host-only 或云隔离环境执行 `docs/LAB-VM.md` 并保留日志；外部 masscan/zmap/hydra/medusa 无安装证据，当前仅验证 argv/解析 mock，若启用须先在一次性 VM 做能力/权限/退出码 smoke；`govulncheck` 未安装/未执行，CI 再补。  
8. **发布门禁建议**：PR 必跑 gofmt/build/vet/test + Linux race + cross-build；涉及 harness/VM 的改动必须附 VM 套件结果；涉及 Scope/交付/租约的改动必须新增对应故障/并发回归；禁止用“Windows 无 gcc”作为跳过 race 的长期理由。

---

## 9. 运维与安全运行建议

### 9.1 部署拓扑与范围

- 只部署在隔离 Host-only/内网 VM：C2（API/Admin/Gateway/RPC 默认 loopback 或 Host-only 地址）、独立 Worker VM、目标快照 VM；不要绑定到公网接口，不使用日常办公宿主机。
- 启用 autopilot 前：先保持 `enabled=false`；仅显式 `check_only=true` 验证发现/上线闭环；任何 `check_only=false` 都必须使用一次性快照和人工值守；`allowed-cidrs` 与 `protected_ips` 同时在 C2 Policy（修复后）与 Worker 本地配置，保护 C2/管理机/网关 IP。
- 使用前记录并保存 VM 快照；Dirty Pipe/外部 harness 只在可销毁且能回滚的 VM；运行后恢复快照，不把“测试过的目标”继续当干净环境。
- 多 Worker 使用每实例唯一 `worker-instance-id` 和独立客户端证书；不要在运行中的 C2 旁并发运行会迁移/写库的 c2-tool；C2 单实例。

### 9.2 配置建议（当前代码下的保守值）

- 复制示例为 `configs/c2.toml`，保持 `autopilot.enabled=false`、`check_only=true`、`max_targets` 不超过 8192（Worker 硬上限），显式设置较小 CIDR/端口集；不要依赖 `[lab]`/`[orchestrator]` 作为实际防护（当前未生效）。
- Agent Gateway/API 使用独立主机名/IP 的证书（当前二者常共用同一证书），TLS pin 记录在密码管理器；`enroll_token_ttl_hours` 短、`max_uses` 小，只在启动参数中临时注入 enrollment token，不写入文件。
- Worker：`-allowed-cidrs` 最小化；`-protected-ips` 包含 C2/管理网/网关/自身；`-concurrency` 保持 2–8（不要用 c2-tool 超大值）；`-api-token` 使用仅 `write`（甚至专用最小权限）而非 admin；`-artifact-pub` 固定；不要传 `-password`，用 `ATOMIC_LAB_PASSWORD` 或受保护文件/profile。
- `SHODAN_API_KEY`/`CENSYS_*` 仅在需要时由安全环境注入，建议先不启用外部情报，避免配额/key 泄漏；`ATOMIC_UPDATE_PUB` 正确配置，`UpdateStagingDir` 放到 Agent 专用 0700 目录并避免 `/tmp` 默认。
- Agent：默认不设 `-enable-privesc-run`；不设置 `-privesc-harness-dir` 直到 P0-4 修复；不要用命令行传 `-enroll-token`，用环境变量并限制 /proc 可见性。

### 9.3 密钥与证书管理

- 生成/备份：artifact 私钥离线保管，不复制到 Worker；保存文件哈希和指纹；当前 `artifact-keygen/certgen/rpccerts` 会覆盖同路径文件，轮换先备份到新目录再替换（在修复 P1-8 前务必人工 `Copy-Item` 备份，禁止直接对生产路径重跑）。
- Vault：`secrets/vault.key` 必须 0600 且由受控单一进程创建；避免并发 `profile-create`；轮换按 `docs/OPERATIONS.md` 的“新 key 重新加密/验证/销毁旧 key”流程，保留离线备份；profile 与 key 不提交仓库。
- Enrollment：`token_hash` 可被用于 HMAC，等同于 bearer secret；创建时不要把 stdout 保存到持久日志；一次使用后/泄露时吊销 enrollment 并轮换新 ID。
- 轮换窗口：当前没有 CRL；Worker mTLS 用同一 CA，更新 CA/证书需重启全部 Worker/C2；计划维护窗口并先验证旧/新证书兼容；Agent pin 更换需同步更新 Agent 启动配置；Artifact 签名 key 轮换需重新发布所有旧制品并用新公钥验证。
- 备份：停机复制 `data/` 下主库 + WAL/SHM（不要只拷 `.sqlite3`）、`certs/`、`secrets/`、`artifacts/`、`configs/`（含 profile）；定期恢复演练；修复前不要期望在线热备份。

### 9.4 回滚、监控与故障处置

- 回滚：升级 C2 前备份 DB；若需回退二进制，必须先确认 DB `schema_migrations` 不超过旧代码支持版本（当前无保护，只能人工检查）；回滚 artifact/证书时保留旧密钥并在维护窗口；Agent 更新只 staging，不自动替换，回滚即删除/保留 staging 并继续运行原二进制。
- 日常检查：`/api/v1/healthz`（存活）、`/api/v1/metrics`（计数）、校验 `audit_log`/日志中 `lease conflict`、`report error`、`artifact_download_error`、autopilot tick error；确认 online agents 与资产状态；检查 DB/WAL 大小与磁盘余量；定期验证备份。
- 告警建议（当前需外部轮询）：无 Worker 领取超过 N 分钟、running 无心跳超过租约、autopilot 连续 Tick 失败、`/metrics` 中 task/job 成功数长期不增长、artifact download error、Docker 容器数量/预算异常、证书/密钥文件 mtime 意外改变、日志出现 out-of-scope/deny。
- 事故处置：立即停止 autopilot/Worker、隔离 Lab 网络、保留 DB/WAL/审计/日志/VM 快照；不要在原始 VM 上重试 Dirty Pipe；若疑似密钥泄漏，按 enrollment/API token/mTLS CA/artifact key 分别吊销或轮换并检查历史日志；若 Job stuck，直接停 C2 前先导出 `propagation_jobs` 状态，修复后由 reaper 处理（当前可手工设置实验环境）。

---

## 10. 文档一致性检查

| 位置 | 文档说法 | 当前代码事实 | 建议 |
|---|---|---|---|
| `README.md:10-12` | “Current status (milestone 1)”“Implemented and tested” | 已远超 milestone 1：有 autopilot、自动化、IRC、stress、10 个插件、完整 worker | 改为“现状/版本”说明，移除 milestone 1 历史标题或加更新日期 |
| `README.md:26` 与 `README.md:129-130` | 26 行列多种任务；129 行称 `cmd/agent` supports `noop` and `ping` tasks | `internal/agent/agent.go:256` Caps 与 `:467-495` 实际支持 telemetry/local_privesc_check/local_privesc_run/update；不支持 `attack/legacy_attack` | 以 Agent Caps/实现为单一事实更新 README，并同步 API 类型枚举 |
| `README.md:48-59` | “Not yet implemented…”后紧接孤立的 “(create/remove/reset), task orchestration beyond immediate dispatch…” 片段 | 文本像是被截断的旧段落；task orchestration 确实仍不完整但描述不完整 | 重写 Known limitations/Next steps 成明确列表，删除断句 |
| `docs/ARCHITECTURE.md:34` | `internal/agent` task executor 仅 `(noop/ping)` | 同上，实际 7 种类型入口（含未实现返回错误的 attack） | 更新包职责表或链接到协议/Caps |
| `docs/ARCHITECTURE.md:39` | exploit package 只列 FileDump/Redis/Docker/Shellshock 四插件 | `exploit/registry.go:68-101` 注册 10 个：还有 Apache/Log4Shell/Ghostcat/Struts2/Drupal/OpenSSH | 改为引用 `DefaultRegistry` /插件表，避免列清单过期 |
| `docs/ARCHITECTURE.md:62-66` | 已知限制称 idempotency header not stored；agent only noop/ping；没有 autopilot/automation 等图 | 当前有 migration v3 `idempotency_keys` 和持久化重放（`api_idempotency.go`、`store/idempotency.go`）；有 autopilot/automation 等 | 重写整篇为当前实现架构；明确哪些限制已解决、哪些仍存在 |
| `docs/OPERATIONS.md:18-19,165` | `lab.*`（allowed_cidrs/protected_ips/max_targets_per_job/auto_expand）与 `orchestrator.*` 为关键配置；安全清单要求配置它们 | 除测试外这些字段无消费者（P0-1）；Worker 仅认 `-allowed-cidrs/-protected-ips`；autopilot 只认 `[autopilot]` | 在修复前明确标注“未生效/历史字段”，修复后写实际生效位置与优先级 |
| `docs/OPERATIONS.md:101` | “当前迁移 v1/v2/v3 只追加” | `schema.go:176-182` 已有 v4 索引迁移 | 更新到 v1–v4 并加迁移版本/回滚说明 |
| `docs/OPERATIONS.md:105-108` | 日志不打印 token/口令/私钥；可安全监控 | Shodan API key 在 URL，错误日志可能带完整 URL（P1-11）；Worker 多为 fmt.Printf 无敏感数据但不可结构化审计；CLI 示例出现 `-password` | 修复 redaction 后保留声明；补充日志字段、禁止把 secret 放 URL/命令行；更新“审计可查”的边界 |
| `docs/OPERATIONS.md:32` | 任一服务异常退出触发整体 shutdown 并等待其余服务 | Gateway/API/Admin/RPC 在 services，但 autopilot goroutine 不在 services，只记日志；部分服务内部 goroutine/连接并不等待排空 | 修正为当前真实生命周期；把 autopilot 纳入 readiness/health 再宣传整体健康语义 |
| `configs/c2.example.toml:46-68` | 示例列出 `[orchestrator]`、`[hub]` 的 read_deadline、`[lab]` 和 `signing_key_file` 看似可调 | 这些字段未实际使用（P0-1；`Hub.WriteDeadlineSec` 除外）；`SigningKeyFile` C2/Worker 不读取 | 删除/注释为“未实现”，或接线并加测试；避免复制配置即获得虚假安全感 |
| `docs/ARCHITECTURE.md:60-68` / `CHANGELOG.md:67-73` | 已知限制承认 race/真实 VM 未跑；与 2026-12-24 “Audit remediation”声称 Dirty Pipe 内置 harness 已实现 | 代码确有构造/harness 但仅 Windows 交叉编译验证；测试仅 `builtin_privesc_linux_test.go` 页边界检查 | CHANGELOG 增补“未验证/实验特性”显著标签；README 首屏不应把 harness 列作可用生产能力 |
| `CHANGELOG.md:63-65` | “recent go build/vet/test pass… all six binaries rebuilt” | 本轮确认 build/vet/test（Windows、无 race）通过；`bin/` 七个文件（含 agent-linux-amd64）；Linux 交叉构建通过但未运行 | 在记录中拆开“编译通过/运行验证/race/真实 VM”，避免把编译等同于功能已验证；列出产物清单 |

**建议**：把 README 的当前状态表改为由代码/测试生成的简短索引，ARCHITECTURE 只描述稳定边界并链接到自动生成的插件清单；OPERATIONS 对每个配置字段标注“生效组件/默认/校验器”；CHANGELOG 保持“已验证/未验证”两栏。每次迁移/功能提交同时更新对应文档，否则下一轮评估仍会以代码为准推翻文档。

---

## 11. 建议的下一步 Top 10 工程任务（可直接建 issue）

| # | Issue 标题（可直接建） | 优先级 | 范围/关键验收 |
|---|---|---|---|
| 1 | 统一 C2/Worker 的 PolicyEngine，接线或删除 `[lab]`/`[orchestrator]` 等死配置 | P0-1 | API/调度器/Worker 共享策略；启动时校验；越界入队 4xx；Worker 有效范围取交集；文档同步 |
| 2 | 为所有 HTTP 出站客户端增加 Scope-aware CheckRedirect/DialContext | P0-2 | stress/Docker/所有 HTTP 插件/Shodan/Censys/update/artifact client；302→范围外零外联；测试覆盖编码绕过 |
| 3 | 给 propagation Job 增加 lease_id/epoch 与事务化 fenced 报告 | P0-3 | 同 worker-id 双进程竞争；旧 Worker 迟到 heartbeat/report 零写入；报告中间失败回滚；中断状态语义清晰 |
| 4 | Dirty Pipe/外部 harness 安全门：实验 build tag、单飞锁、持久备份/启动恢复、VM 测试 | P0-4 | 默认 Agent 不启用；受影响/补丁内核结果；kill -9 恢复；符号链接/哈希/属主拒绝；子进程限制 |
| 5 | 真实尺寸制品分块/流式交付与 Executor 能力清单、真实退出码 | P1-1 | 11 MiB Agent 经至少 SSH+一个非 SSH Executor 上线；超限前置拒绝；HTTP/Docker 非零退出可识别 |
| 6 | autopilot Job 状态机、reaper、dead-letter、pause/cancel 与健康指标 | P1-2 | 无 Worker/garbled spec/心跳中断均能恢复；不把中断标 completed；连续失败可见 |
| 7 | 重写 autopilot 目标规划：callback advertise、预算、成功缓存/退避、资产查询、LIKE 转义 | P1-3 | 远端 callback 命中；发现>预算不卡死；API 显式 targets 受 max_targets；失败 API 退避重试；测试矩阵 |
| 8 | 任务/作业持久化 per-Agent assignments，结果归属校验与 CAS 取消 | P1-4 | 广播每 Agent 独立结果；离线重连收到待办；错误 Agent 提交 403/409；cancel/result 并发单终态 |
| 9 | 拆分 asset 观测状态与 Agent 绑定，取消按 IP 全端口上线 | P1-6 | 交付端口绑定 token；后续扫描不降级 online；NAT 不误标；重连竞态测试；调度器状态一致 |
| 10 | 建立 Linux CGO race + 真实尺寸/故障注入 + VM nightly 发布门禁 | P1-14 | CI race 全绿、真实 11 MiB e2e、失租/重启/重定向/输出边界回归；红线失败阻断发布；清理既有测试目录 |

> 附：若 Top 10 只能先做 3 项，建议顺序为 **#1+#2（范围边界）→ #3（租约一致性）→ #4（不可逆 harness 下线/加固）**；其余功能开发在此之前冻结自动利用范围扩张。

---

*本报告为只读评审产出；所有结论均对应仓库当前文件，不包含对未提供的真实 VM/生产部署的臆测。*
