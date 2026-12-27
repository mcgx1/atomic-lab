# Atomic-Lab 下一阶段详细开发计划（计划模式）

| 项目 | 内容 |
|---|---|
| 计划日期 | 2026-12-24 |
| 基线项目 | `Y:\新建文件夹\atomic-lab`（Go 1.27.5，module `atomic-lab`） |
| 计划模式 | **本文件只制定计划，不修改任何代码或配置** |
| 适用范围 | 本地隔离 Host-only 虚拟机实验环境；不连接公网/未授权目标 |
| 当前状态 | 隔离实验室 MVP 已可构建、测试通过；下一阶段从“单机 MVP”推进到“C2 统一调度 + 漏洞利用插件化 + 更完整的 Agent/运维能力” |

> **执行状态（2026-12-24）**：Phase A **A1–A8 已完成**；Phase B **B4 Apache、B1 Log4Shell 回调检测、B2 Tomcat Ghostcat AJP13 只读检测、B5 Struts2 S2-045、Drupalgeddon2 已完成**（Log4Shell `lab_harness_required`、Ghostcat `vulnerable_file_read` 均诚实不伪造 RCE）；Phase C **Agent 扩展任务（telemetry、local_privesc_check、local_privesc_run disabled/honest、签名 update staging、TTL/cancel/输出上限）已完成**；Phase D **Admin/API用户令牌、Idempotency v3、metrics、日志文件已完成**；Phase E 文档 **PLUGIN-DEV.md / LAB-VM.md / OPERATIONS.md / CHANGELOG.md 已完成**；剩余：Spring4Shell 插件、真实 VM 演练与 `-race` 在 gcc 环境的执行。

---

## 1. 当前基线盘点

### 1.1 已实现并经过测试的能力

| 模块 | 当前实现 | 测试 |
|---|---|---|
| ATM2 协议 | 21 字节帧头（`ATM2` + version + uint16 type + flags + seq + length）、严格 JSON 负载、错误/截断/超大帧拒绝 | `internal/protocol` 全部 PASS |
| 安全原语 | Argon2id 口令哈希、token/nonce、bot HMAC、令牌桶限速 | `internal/auth` PASS |
| SQLite 存储 | `modernc.org/sqlite`，WAL，迁移 v1/v2；users/api_tokens/agent_enrollments/agents/tasks/propagation_jobs/assets/credentials/audit_log/exploit_findings | `internal/store` PASS（含 job/asset/findings 新用例） |
| Hub | 线程安全 registry、单 Agent 替换、非阻塞发送队列、广播、空闲清理 | `internal/hub` PASS |
| Agent TLS 网关 | TLS 1.3、HELLO/CHALLENGE/HMAC/AUTH_OK、心跳 ACK、TASK_RESULT 入库、断线 offline；注册时按源 IP 将 delivered 资产置 online | `internal/gateway` PASS（含在线确认新用例） |
| HTTPS API | Bearer Token（仅存 SHA-256）、viewer/operator/admin scope、agents/tasks/audit 接口、限速、审计 | `internal/api` PASS |
| Admin SSH | 公钥认证、authorized_keys 注释→C2 用户映射、RBAC、交互 shell/exec、create/cancel 任务、审计 | `internal/admin` PASS |
| Go Agent | TLS SPKI pin、HMAC 注册、心跳、任务 `noop`/`ping`、幂等缓存、指数退避重连、上下文取消 | `internal/agent` PASS |
| 凭据传播 | Scope fail-closed；SSH（`x/crypto/ssh`、TOFU 主机密钥、Run/Upload）；Telnet（IAC 状态机、Run/Upload）；Engine 凭据循环 | `internal/propagation` PASS |
| Artifact 投递 | SHA-256 manifest；上传→远程 `sha256sum` 校验→`nohup` 启动→失败清理自身文件 | `internal/propagation` PASS |
| 并发 Job | `ExpandTargets`（CIDR、跳过网络/广播、scope 过滤、4096 上限）；`Propagator.RunJob` 有界 worker pool、状态分类、脱敏报告 | `internal/propagation` PASS |
| 凭据 Vault | AES-256-GCM、随机 nonce、密钥文件（0600）/环境变量、凭据 profile 加密读写 | `internal/vault`、`internal/propagation` PASS |
| 漏洞插件框架 | `ExploitPlugin`/`Executor`/Registry/Enumerator（默认 check-only）；插件元数据、置信度、回调、状态分类 | `internal/propagation/exploit` PASS |
| 已实现插件 | FileDump 1.4.2（自定义溢出参考）、Redis 未授权（SET/GET/DEL 写验证）、Docker API 未授权（lab 特权容器）、Shellshock（HTTP 命令执行） | 10 项测试 PASS |
| C2↔Worker mTLS RPC | `internal/propagatorrpc`：lease / heartbeat / results；客户端证书 CN 绑定 worker_id；SQLite 原子租约/过期回收；结果 upsert assets/findings；Worker 上报 delivered 后由网关按源 IP 置 online | `internal/propagatorrpc` PASS |
| CLI/二进制 | `c2.exe`、`c2-tool.exe`、`agent.exe`、`propagator.exe`、`propagator-worker.exe`、`enumerator.exe` | 全部已构建 |
| 文档 | `README.md`、`docs/PROTOCOL.md`、`docs/ARCHITECTURE.md`、`docs/TESTING.md` | 与已实现代码同步 |

最近一次全量验证：`go build ./...`、`go vet ./...`、`go test ./...` 退出码均为 0；测试均使用 loopback、`httptest` 或内存 mock，无外部网络访问。

### 1.2 当前差距 / 技术债（按优先级）

| 编号 | 差距 | 影响 | 优先级 |
|---|---|---|---:|
| G-01 | Worker RPC 只执行凭据型传播 job；`exploit` 插件任务、findings 上报、在线确认尚未接入 Worker 循环 | C2 无法统一调度漏洞枚举/利用；`exploit_findings` 表仅有存储与测试，生产路径未写入 | P0 |
| G-02 | 漏洞插件只有 4 个：FileDump 为虚构参考；Redis 仅 SET/GET/DEL 写验证而非文件写 RCE；Docker 插件真实 Docker API exec 协议兼容性未在真 Docker 上验证；Shellshock 仅 mock CGI | 对主流 Linux 漏洞覆盖面不足；报告目录中 Log4Shell/Ghostcat/Spring4Shell/Apache/Struts2/Drupal/WebLogic/ActiveMQ 等未实现 | P0 |
| G-03 | Artifact 无 C2 侧集中存储/下载服务/signed manifest；worker 通过本地 `-artifact` 或 job `artifact_path` 读取本地路径 | worker 与 C2 分离部署时无法统一下发；无一次性下载 token、Ed25519 验签、哈希清单 | P0 |
| G-04 | Worker 只处理 `targets/CIDRs/ports/protocol/artifact_path/remote_path/per_target_timeout`，job spec 缺少 `plugin_ids/check_only/max_exploit_attempts/payload options/stdout` | exploit job 无法通过 RPC 下发参数 | P0 |
| G-05 | Agent 只执行 `noop`/`ping`；`attack`/`legacy_attack`/`local_privesc_check`/`local_privesc_run`/`update` 均返回 `ERR_UNSUPPORTED_TASK` | 与报告中的 Agent 能力有差距；本地提权、更新、DDoS 适配未实现（DDoS 非当前重点） | P1 |
| G-06 | Admin SSH 无用户生命周期命令：无 `user create/remove/disable/reset-password/role`、token/enrollment 管理仍需本地 `c2-tool`；无 TOTP/口令登录可选；无密码锁定持久化到 SSH 登录 | 运维依赖本地数据库/CLI；管理员账户变更不便 | P1 |
| G-07 | HTTPS API 只有 agents/tasks/audit；缺 propagation jobs、assets、findings、plugins、artifacts、用户/令牌管理接口；`Idempotency-Key` 只解析未持久化；无指标 `/metrics` | C2 控制面 API 不完整；无法通过 API 查看传播战果 | P1 |
| G-08 | 凭据 profile 只有库函数，无 CLI/API 创建加密 profile；`propagator.exe`/worker 仅能通过 `-profile` 读取，实际生成方式不直观 | 用户不易安全使用 Vault；容易回退到明文 CLI 口令 | P1 |
| G-09 | 在线确认只按源 IP 匹配（`MarkAssetsOnlineByIP`）；NAT/代理/多任务场景可能误匹配或漏匹配 | 结果准确性依赖实验室网络拓扑；缺少 asset/job token 绑定 | P2 |
| G-10 | 本机无 CGO/gcc，`go test -race` 无法运行；无 `govulncheck`、无压测/长时间稳定性报告 | 并发竞态与依赖漏洞未验证 | P1 |
| G-11 | 无真实 VM 靶场镜像/自动化快照脚本；所有测试为 loopback mock；Lab 拓扑只在文档描述 | 无法一键复现真实多主机场景，Docker/SSH/Telnet 插件与真实 Linux 服务差异未验证 | P1 |
| G-12 | Redis 插件不是完整 RCE 链；Docker 插件创建特权容器仅 lab 用途；日志/指标较多依赖 stdout，无集中 slog 文件轮转配置落地到 `cmd/c2` | 功能与运维成熟度仍为 MVP | P2 |
| G-13 | 脚本/文档/配置示例较分散；缺少 `c2.toml` 正式模板校验测试、无版本/变更日志、无插件编写指南 | 后续扩展成本高 | P2 |

---

## 2. 下一阶段目标与原则

### 2.1 目标（Definition of Done）

1. **C2 统一调度插件任务**：创建 `mode=exploit` 的 propagation job，由 mTLS worker 租约、执行 `enumerator`、上报 `findings` 与资产，C2 可在 API/SSH/DB 中查看；成功拿到 shell 的插件可复用 Artifact 投递链完成 `delivered→online`。
2. **漏洞覆盖面达到“主流 Linux 代表性 CVE 首批可演示”**：至少新增 Log4Shell、Tomcat Ghostcat、Spring4Shell、Apache 2.4.49/50 四类中的三类，每类有 mock 靶机测试 + 文档；Redis 增加可选完整投递桥（lab）。
3. **Agent 能力补齐到可承载后渗透**：实现任务取消/超时/输出限制已有；新增 `local_privesc_check/run`（mock/受控测试）、`update`（签名校验）、可选持久化接口；`attack` 适配保持可选不阻塞主线。
4. **控制面/运维补齐**：Admin SSH 用户/token/enrollment 管理、API 传播/资产/findings/插件接口、Vault profile CLI、C2 artifact store + 签名/临时下载 token、基础 `/metrics`。
5. **质量门禁**：新增代码全部有单测/集成测试；在 gcc 环境补跑 `go test -race ./...`、`go vet`、`govulncheck`；形成真实 VM Lab 演练手册与至少一次 2 台 VM 的端到端验收记录。
6. **文档齐全**：`docs/PROTOCOL.md`、`ARCHITECTURE.md`、`TESTING.md` 已存在；新增 `docs/PLUGIN-DEV.md`、`docs/OPERATIONS.md`、`docs/LAB-VM.md`、`CHANGELOG.md`，本 `DEVELOPMENT-PLAN.md` 同步更新。

### 2.2 开发原则

- **先闭环再扩面**：先把 `exploit job → worker → findings → asset → artifact → agent online` 打通，再批量加插件。
- **安全默认**：`check_only` 默认 true；exploit 需显式 job 配置 + worker 允许插件列表；scope fail-closed 不变；不得删除/覆盖目标系统文件。
- **可回滚**：每个插件/任务带元数据与 Lab mock；所有破坏性/内核级测试只在 disposable 快照 VM 上进行。
- **接口稳定**：ATM2 帧/消息兼容现有 v2；RPC JSON 向后兼容（新字段可选）；SQLite migration 只追加不修改。
- **测试与代码同 PR**：每项任务交付测试与文档摘要，不把测试留到最后。

---

## 3. 目标架构增量

```text
                       ┌───────────────────────── C2 (Go) ─────────────────────────┐
[Admin] ──SSH/API──►   │ store: propagation_jobs / assets / exploit_findings / audit │
                       │ internal/artifacts: manifest + sha256 + ed25519 signature   │
                       │ internal/propagatorrpc: mTLS lease/heartbeat/results        │
[Worker] ◄──mTLS──────►│ internal/api: /propagation/jobs /assets /findings /plugins  │
   │                   └───────────────┬──────────────────────────────────────────┘
   │ lease job(mode=credential|exploit|mixed)
   ▼
┌────────────────────────── propagator-worker ──────────────────────────┐
│ credential mode: Scope → Engine(SSH/Telnet) → TryCredentials → Deliver│
│ exploit mode: ExpandTargets → exploit.Registry.Enumerate              │
│     ├─ Fingerprint → Check(read-only) → Exploit(if allowed)            │
│     ├─ Executor (SSH/Telnet/Shellshock/Docker/Redis...)                │
│     ├─ optional Deliver(artifact) for shell-capable Executors          │
│     └─ report findings + assets + stats over mTLS RPC                 │
└────────────────────────────────────────────────────────────────────────┘
```

新增/调整包：

- `internal/propagatorrpc`: `Job` 增加 `PluginIDs`, `CheckOnly`, `MaxExploitAttempts`, `PayloadOptions map[string]string`, `CallbackListen`, `CallbackAdvertiseHost`, `CallbackTimeoutSec`；`ReportRequest` 已有 `Findings`，worker 需填写。
- `internal/artifacts`（新增）：artifact 目录/manifest 管理、Ed25519 签名/验签、一次性 download token、HTTP 下载 handler（挂到 API 或独立 listener）。
- `internal/api`: 新增 propagation jobs/assets/findings/plugins/artifacts 端点；`internal/admin`: 新增用户/令牌命令。
- `internal/agent`: `TaskExecutor` 增加 `local_privesc_check`, `local_privesc_run`, `update`（及可选 `attack` adapter）。
- `internal/propagation/exploit`: 新增 `log4shell.go`, `ghostcat.go`, `spring4shell.go`, `apache_rce.go`, `http_template.go`（可选）、`callback` 支持。
- `cmd/propagator-worker`: 根据 `job.Mode` 分支 credential/exploit；加载插件 registry；上报 findings；可选下载 C2 artifact。
- `cmd/c2-tool`: `profile create`（加密凭据 profile）、`artifact add`、更多 job/asset/finding 查询。
- `cmd/c2`: 启动 `internal/artifacts` 下载端点/metrics（可选 localhost）。

---

## 4. 分阶段详细计划

### Phase A（P0，优先）：Worker RPC 支持 Exploit Job + Artifact Store + Findings 闭环（约 6–8 人日）

**目标**：通过 C2 创建 `mode=exploit` 的 job，worker 能租约、执行插件枚举/利用、上报 findings/assets，C2 可查询；shell-capable Executor 可继续投递 artifact 并等待 online 确认。

| 任务 | 具体改动/文件 | 验收标准 | 估算 |
|---|---|---|---:|
| A1 | `propagatorrpc.Job` 扩展字段：`PluginIDs []PluginID`, `CheckOnly bool`, `MaxExploitAttempts int`, `PayloadOptions map[string]string`, `CallbackListen`, `CallbackAdvertiseHost`, `CallbackTimeoutSec`；`jobFromStore` 解析 `spec_json` 中对应字段 | 单元测试：job JSON 编解码、旧 job 无新字段仍可租约；`go vet` 通过 | 0.5d |
| A2 | `internal/store`：`CreatePropagationJob` 保存 `mode`/`plugin_ids`/`check_only`/`max_exploit_attempts`；RPC report 已有 findings；新增 `ListAssetsByJob` 与 `GetExploitFinding` 查询（可选）；`c2-tool create-job` 增加 `-mode exploit -plugins ... -check-only -max-exploit-attempts -payload-key value` 写入 spec | store/RPC 测试：exploit job 租约返回 plugin 列表/checkOnly；assets/findings 可按 job 查询 | 0.5–1d |
| A3 | `internal/propagatorrpc` ReportRequest/Response 已支持 `Findings`；worker 将 `exploit.Finding` 映射为 `FindingReport`；服务端按 job 固定 `job_id` 落库；补一个 RPC 测试：findings 上报后 `ListExploitFindings(job)` 返回 | 新测试 `TestMTLSExploitFindingsReport`；错误 worker/非 running 仍拒绝 | 0.5d |
| A4 | `cmd/propagator-worker` 分支 `job.Mode`：`credential` 现有逻辑；`exploit` 调 `exploit.DefaultRegistry` + `Enumerate`；构造 `Targets`（job.Targets 或 ExpandTargets）、`ScanSpec`；对每个 finding 生成 `FindingReport`；若有 artifact 且 `finding.Status=="exploited"` 且 `Executor` 支持 `Deliver`（通过 `Kind()` 白名单或新增 `Executor` 可选接口），执行 `Deliver` 更新 asset 状态；捕获 executor.Close | 本地 mock 测试或可运行 `propagator-worker -once`：创建 exploit job（Shellshock/Docker/Redis mock），worker lease→执行→report；findings 入库；不支持的 Executor（如 Redis）标 `delivered_unsupported` 而不崩溃 | 1–1.5d |
| A5 | 新增 `internal/artifacts`：`Store` 目录扫描 manifest（id/version/goos/goarch/sha256/size/ed25519_sig）、`Put/Load/List`、`Sign/Verify`、短时 download token（HMAC/DB token，TTL 5 分钟）；单元测试：篡改验签失败、token 过期/复用拒绝 | `internal/artifacts` 测试全部 PASS；C2 启动可选 `artifacts.dir` 配置，无目录时不影响现有启动 | 1–1.5d |
| A6 | Artifact 下载端点：`GET /api/v1/artifacts/{id}/download?token=...`（或独立 mTLS 下载 listener）；C2 服务配置 `artifacts.dir`、签名公钥；worker 支持 `-artifact-dir` 本地缓存与从 job.artifact_id 下载校验（SHA-256+签名） | httptest 测试正常下载、过期/错 token 拒绝、哈希不符拒绝；worker 下载到本地并校验 | 1d |
| A7 | API 扩展：`POST/GET /api/v1/propagation/jobs`、`GET /api/v1/assets`、`GET /api/v1/findings?job_id=&asset_id=`、`GET /api/v1/plugins`（列出 registry 元数据）；RBAC（read/write）与审计 | httptest 测试：viewer 只读、operator 创建 job、admin 可用；分页/limit 边界 | 1–1.5d |
| A8 | C2 主程序/CLI 更新：`cmd/c2` 注册 artifacts/download/metrics（可选）；`c2-tool create-job` exploit 参数；`list-jobs` 显示 mode/plugins；文档 `docs/PROTOCOL.md` 更新 RPC/API | 全量 build/vet/test；手工冒烟 `create-job -mode exploit` + `list-jobs` | 0.5d |

**Phase A 验收门**：
- 两个 mTLS 测试端（server/client）+ mock Shellshock/Docker/Redis 靶机：C2 创建 exploit job → worker lease → Check/Exploit → findings 入库，`GET /api/v1/findings` 可见；Redis 只写验证返回 `exploited` 但无 shell 投递能力时明确标记，不假报 delivered。
- 旧 credential job、现有全部测试保持通过。

### Phase B（P0/P1）：主流 Linux 漏洞插件扩展（约 8–12 人日，按批次交付）

**目标**：把报告第 15 章的首批目录变成可测试插件；每个插件遵循统一元数据 + 只读 Check + 可验证 Exploit（或明确的写能力 primitives）+ mock 靶机测试。

| 批次 | 插件/工作 | 实现要点 | 测试/验收 | 估算 |
|---|---|---|---|---:|
| B1 | Log4Shell（`V-10-log4shell`） | HTTP 指纹/注入点枚举；回调 token 服务（HTTP/DNS/LDAP 最小记录器）；`Check` 发送唯一 `${jndi:...}` 并等待回调；`Exploit` 采用 lab harness（内置极简 LDAP/RMI/HTTP 响应或可选外部 lab JNDI server配置），`Executor` 复用 `ShellshockExecutor` 风格的 HTTP command executor 或回调 command executor；不能保证通杀的 JDK/Log4j 条件写入元数据 | 单独测试：回调服务收到 token、mock vuln app 触发；patched/mock 不命中；Exploit 成功返回 Executor；`Callback` 服务仅绑定 Host-only；默认不连公网 | 2–3d |
| B2 | Tomcat Ghostcat（`V-12-ghostcat`，CVE-2020-1938） | AJP13 最小客户端：8009 连接、AJP forward/include 请求读取 `WEB-INF/web.xml`；Fingerprint 检测 AJP/Tomcat 版本；Check 只读判断可读；Exploit 若发现可写部署路径才返回 `Executor`，否则标记为 `vulnerable_file_read` 只报告不假冒 RCE | mock AJP server 测试（可读 vs 不可读 vs 已修复版本）；Exploit 文件读取结果、超时/关闭处理 | 2–3d |
| B3 | Spring4Shell（`V-11-spring4shell`，CVE-2022-22965） | HTTP 指纹（Spring/Tomcat WAR/JDK 条件提示）；Check 非破坏性探测特定绑定特征；Exploit 仅针对显式配置的 lab 靶机写临时 JSP 并返回 HTTP command executor；对 Spring Boot JAR/不满足条件返回 `not_vulnerable`/`unknown` | mock Spring/Tomcat 靶机：vuln WAR 模块命中、普通 Spring Boot mock 不命中；测试写临时文件名/清理 | 1–2d |
| B4 | Apache HTTP Server 2.4.49/50（CVE-2021-41773/42013） | 版本指纹 + 路径规范化检测请求（`/.%2e/...`）；Check 只读读取已知文件（不遍历/不泄露敏感内容到日志）；Exploit 仅在 mod_cgi 可用 lab 靶机通过 CGI 路径执行最小命令并返回 Executor | mock httpd（或 Go HTTP server 模拟路径解析）测试 vuln vs patched；不命中返回 not_vulnerable；路径穿越只针对 lab | 1–2d |
| B5 | Struts2 S2-045（CVE-2017-5638）与 Drupalgeddon2（CVE-2018-7600） | HTTP 模板插件：Content-Type OGNL、Form API GET/POST 检测与命令回显/回调；每个都要求 mock vuln/patched；不满足条件返回 unknown | 2 个插件各 2 项测试；HTTP 模板复用到 `http_template.go` | 1–2d |
| B6 | 可选扩展：Laravel Ignition、WebLogic、ActiveMQ、Redis 文件写 RCE bridge、本地提权检查插件 | 按 Lab 可用性选择；每个插件元数据 `LabOnly`、风险等级；本地提权默认 disabled，仅 Agent 任务显式启用 | 至少完成 Laravel/WebLogic/ActiveMQ 中 1 个；Redis bridge 需独立 mock 文件系统/隔离靶机 | 2–4d |

**Phase B 验收门**：
- 每个插件：未修复 mock/vulnerable 目标 `Check=vulnerable`；已修复/不匹配 `not_vulnerable`/`unknown`；`Exploit` 仅命中目标执行；无越界文件写入/删除；`go test ./internal/propagation/exploit` 全绿。
- `enumerator.exe -plugins <id> -exploit` 对 mock 靶机可复现；`docs/PLUGIN-DEV.md` 写插件编写模板与注意事项。

### Phase C（P1）：Go Agent 能力扩展（约 5–7 人日）

| 任务 | 具体改动 | 验收 | 估算 |
|---|---|---|---:|
| C1 | Agent 任务框架：`TaskManager`/`TaskExecutor` 注册表，统一 `task_id` 幂等、TTL/超时、取消（`TASK_CANCEL`）、输出上限 1MiB、panic recover；`noop`/`ping` 保持兼容 | 单测：重复 task 只执行一次、取消返回 `ERR_CANCELLED`、超时返回 `ERR_TIMEOUT`、输出截断；无 goroutine 泄漏（手动/race 环境） | 1d |
| C2 | `local_privesc_check`（只读）：采集 `uname -r`、`/etc/os-release`、包版本（如可用）并匹配内置 `PrivescProfile` 表，返回候选 JSON；不执行任何提权代码 | 单测：mock 内核/发行版返回候选；真实 agent 在非目标内核返回空候选；输出不泄露敏感信息 | 1d |
| C3 | `local_privesc_run`（实验可选）：仅 job 明确允许且在 disposable lab VM 上执行 Lab 验证过的受控测试逻辑（先用 mock/无害脚本验证接口；真实内核 exploit 不在本阶段默认发布） | 单测/mock 验证未授权 task 拒绝、结果 JSON、失败恢复；文档明确风险与快照前提 | 1–2d |
| C4 | `update`：C2/API 下发 `UPDATE_BEGIN{artifact_id/url,sha256,signature}`；Agent 下载到临时文件、验签/哈希、原子替换/保留旧版本回滚；默认关闭 | 单测：正确签名成功、篡改/错签名拒绝、失败保留旧二进制；不执行未签名文件 | 1–2d |
| C5 | `attack`/`legacy_attack` 适配（可选）：先把现有 `Attack` 任务映射为内部结构并返回 `ERR_NOT_IMPLEMENTED` 或仅在 lab 编译 tag 下启用；DDoS 非本阶段主线，不阻塞上线；`telemetry` 任务上报基础负载/版本 | 单元测试接口分发与拒绝路径；不引入 raw socket 权限问题到默认构建 | 1d |
| C6 | 持久化接口 `internal/agent/persist`（默认 disabled）：定义 `Installer` 接口与 systemd/cron 等实验实现骨架（不默认启用）；配置开关仅在 lab 显式开启 | 接口单测；默认构建不产生系统修改；文档警告与清除步骤 | 1d |

### Phase D（P1/P2）：控制面/运维/安全加固（约 5–7 人日）

| 任务 | 具体改动 | 验收 | 估算 |
|---|---|---|---:|
| D1 | Admin SSH 用户管理：`user list/create/remove/disable/enable/reset-password/role`；`token create/revoke/list`；`enrollment create/list/revoke`；全部 RBAC admin + 审计；本地 `c2-tool` 同步 | SSH 集成测试：admin 可建/停/改角色；operator/viewer 403；最后管理员/当前账号保护；审计可查；输出不含 hash/token 明文（token 创建除外一次性显示） | 2d |
| D2 | API 扩展：`/api/v1/users`（admin）、`/api/v1/tokens`（admin）、`/api/v1/enrollments`；分页/过滤；`Idempotency-Key` 持久化表（migration v3）用于 POST 创建任务/作业；统一错误码 | httptest：权限矩阵、幂等重复返回同一对象、未知字段拒绝、审计 | 1.5d |
| D3 | 配置/密钥：`c2.example.toml` 增加 `artifacts`、`metrics` 配置；`ValidateFiles` 用于启动前检查；环境变量覆盖；`c2-tool profile create` 加密凭据 profile；`rpccerts`/证书轮换说明 | 配置测试、profile 创建/加载测试、启动时缺证书明确错误 | 1–1.5d |
| D4 | 日志/指标：`cmd/c2` 支持 `log.file` 轮转/JSON；localhost `/metrics`（agents/tasks/jobs/assets/auth failures）；`STATUS`/`/healthz` 增加版本/uptime（不泄漏敏感信息） | 指标端点单测/冒烟；日志文件轮转配置测试（可选） | 1d |
| D5 | 安全复核：grep 明文密钥/默认账号；`go mod verify`；`govulncheck`（在有网络的构建机）；权限/错误路径审查；更新 `docs/ARCHITECTURE.md` 安全属性与限制 | 安全清单全部勾选；无高危发现或已记录处置 | 1d |

### Phase E（P1）：测试、Lab 与文档（约 4–6 人日，可与 A–D 并行）

| 任务 | 内容 | 验收 | 估算 |
|---|---|---|---:|
| E1 | `go test -race ./...` 在带 gcc 的环境执行并修复竞态；`go test -run` 核心包覆盖率报告（目标核心包 ≥80%） | race 全绿；覆盖率记录在 `docs/TESTING.md` | 1–2d |
| E2 | 真实 Lab VM 演练：Host-only 网络 `lab-c2`/`lab-worker`/`lab-target-*`（Ubuntu/Debian telnetd/故意弱配置 Redis/Docker/Shellshock CGI 等），快照恢复脚本与步骤 `docs/LAB-VM.md` | 至少一次从快照：C2 创建 job → worker 租约 → SSH/Telnet 登录 → 上传 agent → agent 上线 → asset online；另一次 exploit job（Shellshock/Redis/Docker 之一）→ finding/asset 入库；记录命令与预期输出 | 2–3d |
| E3 | 压测/稳定性：本地模拟 200–500 Agents、50 并发 targets、job 重租约/断线重连；内存/goroutine/队列指标 | 30 分钟无 panic/死锁/明显泄漏；记录结果于 docs | 1d |
| E4 | 文档定稿：`docs/PLUGIN-DEV.md`（插件接口/模板/test fixture）、`docs/OPERATIONS.md`（token/cert/vault 轮换、备份恢复、故障排查）、`CHANGELOG.md`、README 更新 | 新人按文档可从零搭 Lab 并跑通 Phase A 演示；文档与代码一致 | 1d |

---

## 5. 关键验收测试矩阵（新增部分）

### 5.1 单元/集成测试

| 测试 | 内容 | 通过标准 |
|---|---|---|
| `TestMTLSExploitFindingsReport` | exploit job 租约 + worker 上报 findings/assets + final | C2 `exploit_findings`/`assets`/job stats/state 正确；错误 worker 409 |
| `TestPropagatorWorkerExploitMode`（可在 cmd 或包内 helper） | mock Shellshock/Docker/Redis 靶机 + 构造 job + worker `processJob` | Shellshock/Docker 成功并可选 deliver；Redis 标记无投递能力不崩溃；findings 正确 |
| `TestArtifactsStore` | Put/List/Load、Ed25519 签名验签、篡改拒绝、download token 过期/复用拒绝、哈希不符拒绝 | 全通过；artifact 文件不泄露私钥 |
| `TestAdminUserManagement` | admin create/disable/reset/remove/role；operator/viewer 拒绝；最后管理员保护；审计 | 全通过；无口令/哈希/token 日志泄露 |
| `TestAgentTasksExtended` | 幂等/取消/超时、local_privesc_check mock、update 验签/回滚 | 全通过；无未签名更新执行 |
| `TestNewPlugins` | 每个新插件 vuln mock true / patched false / exploit 成功/失败路径 | 全通过；不触公网 |

### 5.2 手动/Lab 验收

```powershell
# 示例：完整 C2 + worker + mock 靶场（仅 Host-only lab）
.\bin\c2-tool.exe rpccerts -dir certs -hosts "127.0.0.1,localhost" -client-cn worker-1
.\bin\c2-tool.exe create-job -db data\c2.sqlite3 -name exploit-demo -mode exploit `
  -cidrs 192.168.56.0/30 -ports 80,9999,6379,2375 -protocol http `
  -plugin-ids V-01-shellshock,V-20-redis-unauthorized -check-only=false
.\bin\c2.exe -config configs\c2.toml
.\bin\propagator-worker.exe -rpc-url https://127.0.0.1:7443 -worker-id worker-1 `
  -rpc-cert certs\worker.crt -rpc-key certs\worker.key -rpc-ca certs\internal-ca.crt `
  -allowed-cidrs 192.168.56.0/24 -artifact .\bin\agent.exe -once
# 期望：worker 完成 job；C2 API/DB 可见 assets/findings；日志显示 job completed
```

---

## 6. 工作量、里程碑与依赖

| 阶段 | 主要内容 | 估算（人日） | 依赖 | 里程碑产出 |
|---|---|---:|---|---|
| Phase A | Exploit job RPC + artifacts + API + findings 闭环 | 6–8 | 现有 MVP | `v0.2.0-lab`：C2 可调度 exploit job；findings/assets 可查询；artifact 验签下载；worker 支持 exploit mode |
| Phase B | Log4Shell/Ghostcat/Spring4Shell/Apache/Struts2/Drupal/可选扩展 | 8–12 | Phase A 的 findings 上报 | `v0.3.0-lab`：≥3 个主流 Linux 漏洞插件可演示，mock 全绿 |
| Phase C | Agent TaskManager/local privesc/update/可选 attack/持久化接口 | 5–7 | 现有 Agent/gateway | `v0.4.0-lab`：扩展任务类型与安全更新验证 |
| Phase D | Admin/API 用户管理、幂等、配置、metrics、安全复核 | 5–7 | A 的 API/artifacts | `v0.5.0-lab`：控制面运维可用 |
| Phase E | race、真实 VM 演练、压测、文档 | 4–6 | A–D 各阶段 | `v1.0-lab`：完整 Lab 验收报告与文档 |
| **合计** | | **28–40 人日**（单人约 6–8 周） | | |

**建议并行**：Phase B 插件可与 Phase A 的后半段（A5–A8）并行开发，但每个插件依赖统一 `ExploitPlugin` 接口（已稳定）；Phase D 可与 C 并行；Phase E 的文档/测试随各阶段推进，不等最后。

**推荐执行顺序（单人）**：
1. Day 1–2：A1–A3（RPC 字段/DB/测试）；
2. Day 3–6：A4–A6（worker exploit mode + artifacts/token + 下载/验签）；
3. Day 7–8：A7–A8（API/CLI/文档），打 `v0.2.0-lab`；
4. Day 9–13：B1–B4（Log4Shell/Ghostcat/Spring4Shell/Apache）；
5. Day 14–18：B5–B6 + C1–C3；
6. Day 19–23：C4–C6 + D1–D3；
7. Day 24–28：D4–D5 + E1–E4，最终 Lab 演练，打 `v1.0-lab`。

---

## 7. 风险与缓解

| 风险 | 可能性 | 影响 | 缓解 |
|---|---|---|---|
| 真实漏洞插件与 mock 行为差异（Log4Shell JDK 版本/Spring WAR 条件/AJP 细节） | 高 | 中 | 每插件显式 `AffectedHint`/元数据；先 mock 验证逻辑，再在 `docs/LAB-VM.md` 固定真实易受攻击版本镜像做验收；不夸大“通杀” |
| Worker exploit job 自动投递对 Redis 等非 shell Executor 误操作 | 中 | 高 | `Executor.Kind()`/可选 `DeliveryCapable` 判断；只对 SSH/Telnet/Shellshock/Docker 等支持 Run+Upload 的 Executor 投递；不支持的标 `exploited_no_delivery`；Job `check_only` 默认 true |
| Artifact 下载 token/签名实现漏洞导致任意文件读/伪造更新 | 中 | 高 | token 随机 ≥256bit、绑定 artifact id+过期、一次性；Ed25519 签名覆盖 manifest；测试篡改/过期/重放；下载仅暴露注册 artifact id，不接受任意路径 |
| 新增插件/更新导致旧测试回归 | 中 | 中 | 每批带单测；CI 顺序 `go build/vet/test`；接口版本化；migration 只追加 |
| 真实内核/容器利用在宿主/靶机造成破坏 | 中 | 高 | 仅限 disposable VM 快照；容器插件仅 Host-only `2375` mock/lab；提权默认关闭；每次测试重建快照 |
| Worker/Agent 长时间运行产生 goroutine/句柄泄漏 | 中 | 中 | 每阶段 race/压测；context/Close 审查；指标监控；`go test -race` 在 gcc 环境必跑 |
| 范围蔓延（DDoS/持久化/抗分析）拖延主线 | 中 | 低 | 本计划锁定 A–E；DDoS/反分析等只在 C5/C6 保留接口与可选构建 tag，不作为验收门 |
| 无真实 VM 环境导致只停留在 mock | 中 | 中 | Phase E 强制至少一次真实 VM 端到端记录；提供 `docs/LAB-VM.md` 拓扑/快照/命令 |

---

## 8. 需要确认的决策点（附推荐默认）

| 编号 | 决策 | 推荐 | 备选/影响 |
|---|---|---|---|
| D-1 | 是否先做 Phase A（exploit job RPC + artifacts）再大面积加插件 | **是**：先闭环再扩面 | 先做插件会缺 C2 统一调度与入库，返工大 |
| D-2 | Redis 插件是否在本阶段做完整文件写 RCE 桥 | **先保留安全写验证 + findings**；完整 RCE 桥放 B6 可选 | 完整链需 lab Redis 写 cron/authorized_keys，破坏性和环境依赖高 |
| D-3 | Artifact 下载端点放 API HTTPS 8443 还是独立 mTLS listener | **先放 API 下 `/api/v1/artifacts/{id}/download`（短时 token）**；需要隔离时增加独立 mTLS | 独立 listener 更隔离但多一套证书/端口 |
| D-4 | Agent `local_privesc_run` / `attack` 是否默认构建启用 | **默认关闭/可选 build tag**；只保留接口与 mock 测试；真实内核 exploit 不进默认里程碑 | 默认启用会带来误用/崩溃/权限风险 |
| D-5 | Admin SSH 认证是否增加口令/TOTP | **保持公钥为主；TOTP 作为管理员可选 P2** | 口令登录削弱 SSH 安全性，不推荐 |
| D-6 | 插件模板采用纯 Go 还是 YAML HTTP 模板 | **简单 HTTP CVE 用 YAML/JSON 模板 + 通用 HTTPTemplateExecutor；协议类用 Go** | 纯 Go 更灵活但开发慢；纯 YAML 对 SMB/AJP/MySQL 等协议不足 |

---

## 9. 立即开始的最小 Sprint（建议）

若确认按本计划执行，第一步只做 **Phase A 的 A1–A4**（约 3–4 人日）：

1. 扩展 `internal/propagatorrpc.Job` 与 `internal/store` 的 exploit job 字段，补单元测试；
2. 扩展 `cmd/propagator-worker` 支持 `job.Mode=="exploit"`：调用 `exploit.DefaultRegistry.Enumerate`，把 `exploit.Finding` 转成 `FindingReport` 上报，`Final` 完成 job；
3. 增加 `TestMTLSExploitFindingsReport` 与 mock 插件（Shellshock/Redis/Docker）端到端测试；
4. 验证 `go build/vet/test ./...` 全绿后，再进入 A5 artifacts 与 A7 API。

> 本文件是开发计划，不是已实现功能；开始执行时我会按任务编号逐项落地并汇报 diff/测试结果。所有验证与执行仍限于本地隔离 Host-only 实验环境。
