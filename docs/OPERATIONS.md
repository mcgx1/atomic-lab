# Atomic-Lab 运维手册

> 适用于本地隔离实验室实例。所有密钥、数据库、artifact、日志均视为实验室敏感数据，不得提交到公开仓库。

## 1. 配置与启动

配置文件：`configs/c2.toml`（从 `configs/c2.example.toml` 复制并修改）。关键段落：

| 段 | 作用 |
|---|---|
| `database.path` | SQLite 文件路径（WAL，单写连接） |
| `log.level/format/file` | `debug/info/warn/error`，`text/json`，可选追加日志文件（0600，自动建目录；同时输出 stderr） |
| `agent.*` | Agent TLS 网关监听/证书/SPKI pin/心跳/帧上限/队列 |
| `api.*` | HTTPS REST API 证书/监听/超时/最大 body |
| `admin_ssh.*` | 管理 SSH 监听、host key、authorized_keys |
| `propagator_rpc.*` | Worker mTLS RPC：listen、client_ca、server_cert、server_key |
| `artifacts.*` | artifact store：dir、public_key_file、signing_key_file |
| `lab.*` | allowed_cidrs、protected_ips、max_targets_per_job、auto_expand |
| `orchestrator.*` | 任务/心跳等调度参数 |
| `vault.*` | Vault 密钥配置 |

启动：
```powershell
.\bin\c2.exe -config configs\c2.toml
```
C2 自动注册：
- Agent TLS 网关（ATM2 帧）
- HTTPS REST API
- Admin SSH
- 配置了 RPC 证书时启动 mTLS Worker RPC
- 配置了 artifacts dir/public key 时开启 artifact store
- 任一服务异常退出会触发整体 shutdown 并等待其余服务

## 2. 证书与密钥轮换

### 2.1 Agent/API TLS 证书
```powershell
.\bin\c2-tool.exe certgen -cert certs\c2-server.crt -key certs\c2-server.key -hosts "127.0.0.1,localhost,<c2-host>"
```
- Agent 使用 `server_pin_sha256`（SPKI SHA-256）验证；轮换后需同步更新 Agent 配置的 pin 并重启 Agent。
- API 客户端/Worker 的 `-api-ca` 需信任新证书（自签场景指向新 `c2-server.crt`；正式 CA 场景用 CA 证书）。

### 2.2 Worker mTLS RPC 证书
```powershell
.\bin\c2-tool.exe rpccerts -dir certs -hosts "127.0.0.1,localhost,<c2-host>" -client-cn worker-1
```
生成：
- `certs/internal-ca.crt` / `internal-ca.key`（5 年 CA）
- `certs/c2-internal.crt` / `.key`（server，2 年）
- `certs/worker.crt` / `.key`（client，CN=worker-1，2 年）

轮换步骤：
1. 在维护窗口生成新 bundle 到临时目录（如 `certs-new`）
2. 备份旧 `certs/`
3. 替换 server cert/key、CA、worker cert/key
4. 重启 C2 与 Worker；确认 `worker lease` 成功
5. 吊销旧 worker 证书：因为 RPC 使用同一个 client CA 文件，可替换为新的 CA 并重启 C2（所有旧 client 将失效），或使用独立 CA/CRL（当前未实现 CRL）
6. 安全销毁旧私钥（实验室介质清理）

### 2.3 Artifact Ed25519 签名密钥
```powershell
.\bin\c2-tool.exe artifact-keygen -dir secrets
.\bin\c2-tool.exe artifact-add -dir artifacts -key secrets\artifact-signing.key -id agent-amd64 -version 0.2.0 -goos linux -goarch amd64 -file .\bin\agent.exe
```
- `secrets/artifact-signing.key` 是私钥（0600），只在离线构建/管理机使用，不要复制到 Worker
- Worker 只需要 `secrets/artifact-signing.pub` 进行验签
- 轮换：生成新 key pair 到新目录；向 C2/Worker 分发新 pub；用新私钥重新 `artifact-add` 所有已发布 artifact 并更新 manifest；注意旧 manifest 的签名无法用新 pub 验证，需整体重新签名/发布

### 2.4 Vault 主密钥与凭据 profile
```powershell
.\bin\c2-tool.exe profile-create -out configs\lab-profile.json -profile lab -vault-key secrets\vault.key -cred "user:pass"
```
- Vault 密钥：32 字节随机，默认 `secrets/vault.key`（0600）或 `ATOMIC_VAULT_KEY` 环境变量 hex
- 轮换：生成新 vault key → 用旧 key 解密现有 profile、用新 key 重新加密写入新 profile → 分发新 key+profile → 验证 Worker 解密成功 → 销毁旧 key
- 不要在命令行历史/日志中留存明文口令；生产环境建议通过环境变量/秘密管理器注入

### 2.5 API Token
- `c2-tool create-token` 或 Admin SSH `token create` 或 API `POST /api/v1/tokens`；明文仅返回一次，库内只存 SHA-256
- 最短权限原则：只读查询用 `viewer`，创建任务用 `operator`，用户/token 管理用 `admin`
- 轮换：创建新 token → 更新调用方 → `token revoke <id>` 或 `POST /api/v1/tokens/{id}/revoke`
- `Idempotency-Key` 缓存不会因 token 轮换自动清除；表 `idempotency_keys` 可按 `created_at` 清理（`CleanupIdempotency` 库函数，当前未暴露 CLI）

## 3. 备份与恢复

需要备份：
- `data/c2.sqlite3`（以及运行时的 `-wal`/`-shm` 文件；最稳妥是停 C2 后复制）
- `certs/`
- `secrets/`
- `artifacts/`（含 `manifest.json`）
- `configs/c2.toml`、`configs/lab-profile.json`
- `logs/` 可选

恢复步骤：
1. 停止 C2 与所有 Worker
2. 恢复上述目录/文件（保持权限：私钥 0600）
3. 启动 C2，检查日志无 migration/解密错误
4. 验证 `/api/v1/healthz`、`/api/v1/metrics`、`c2-tool list-jobs`、artifact 下载 token 测试
5. 启动 Worker，确认 lease 正常

SQLite 注意：
- 当前迁移 v1/v2/v3 只追加；从旧库启动时 `Migrate` 自动应用缺失迁移
- WAL 模式：不要只复制主 `.sqlite3` 文件而忽略 `-wal`；停机后复制整个 data 目录最安全
- 不要两个 C2 进程同时指向同一个数据库文件

## 4. 日志与监控

- `log.file` 配置后同时写 stderr 与文件；当前未实现内置日志轮转，请使用系统 logrotate/Windows 任务计划按大小切分
- 敏感信息：日志不打印 token/口令/私钥；调用方也不要把这些写入命令行日志
- `GET /api/v1/metrics`（Bearer read）返回 JSON 快照：
  - agents/tasks/propagation_jobs 按 state 统计
  - assets 按 status 统计
  - findings 总数
- 当前未提供 Prometheus 文本格式 `/metrics`；如需接入监控可基于 `/api/v1/metrics` 轮询或后续扩展
- 审计：`audit_log` 表 + API `/api/v1/audit?limit=` + Admin SSH `audit [limit]`

## 5. 常见运维任务

### 任务管理
```powershell
# 创建待租约传播任务
.\bin\c2-tool.exe create-job -db data\c2.sqlite3 -name lab-job -mode credential `
  -cidrs 192.168.56.0/30 -ports 22 -protocol ssh -concurrency 2
.\bin\c2-tool.exe list-jobs -db data\c2.sqlite3
```
API：
- `POST /api/v1/propagation/jobs`（`Idempotency-Key` 可选）
- `GET /api/v1/propagation/jobs`、`GET /api/v1/propagation/jobs/{id}`
- `GET /api/v1/assets`、`GET /api/v1/findings?job_id=...`
- `/api/v1/tasks` 创建/取消/查询 Agent 任务

### 过期租约
- SQLite 租约 `lease_until < now` 的 `running` 任务可被其他 Worker 重新租约（`LeasePropagationJob`）
- Worker 执行期间定时 heartbeat；heartbeat 失败会取消本地任务上下文并尝试上报 partial/final
- 查看 worker 归属：`list-jobs` 的 `worker=` 字段或 API job `worker_id`

### artifact 管理
```powershell
.\bin\c2-tool.exe artifact-add -dir artifacts -key secrets\artifact-signing.key -id agent-amd64 -version 0.2.0 -goos linux -goarch amd64 -file .\bin\agent.exe
.\bin\c2-tool.exe create-job ... -artifact-id agent-amd64
```
- Worker 需 `-api-url/-api-ca/-api-token/-artifact-pub` 才会从 C2 下载；否则只能用本地 `-artifact` 路径
- 下载 token 一次性、默认 5 分钟过期；Worker 拉取后逐项校验 SHA-256/size/Ed25519

### 凭据 profile
- `profile-create` 输出 JSON 中用户名/口令均为 AES-256-GCM 密文（nonce||ciphertext base64）
- Worker `-profile` + `-vault-key`；`-vault-key` 文件权限应为 0600，或使用 `ATOMIC_VAULT_KEY` 环境变量

## 6. 故障排查速查

| 问题 | 处理 |
|---|---|
| C2 启动报 artifact public key 加载失败 | `secrets/artifact-signing.pub` 缺失/非法 → 运行 `artifact-keygen` 或修正 `[artifacts] public_key_file` |
| C2 日志 warning `propagator RPC disabled` | `certs/c2-internal.crt`/`.key`/`internal-ca.crt` 缺失 → 运行 `c2-tool rpccerts` |
| Worker certificate CN mismatch | 重新生成/指定 CN 匹配 `-worker-id` 的客户端证书；或修改 `-worker-id` |
| API 401 | token 是否过期/被撤销；`Authorization: Bearer <token>`；下载接口用 `?token=` 而不是 Bearer |
| API 403 | token scopes 不足（viewer/operator/admin）或资源需要 admin |
| 409 on job create | 指定了重复 `id`；或最后一个 admin 保护 |
| Agent 离线 | Agent 到 C2 :1995 可达、SPKI pin 匹配证书、enrollment 未过期/未耗尽、server 时间正确 |
| 日志过大 | 配置系统 logrotate；当前 C2 不做内置轮转 |

## 7. 安全基线清单

- [ ] 所有密钥/私钥文件权限 0600，目录 0700
- [ ] API/Admin SSH 不暴露到公网；Worker RPC 仅隔离网段
- [ ] `lab.allowed_cidrs` 与 Worker `-allowed-cidrs` 均明确配置，`protected_ips` 包含 C2/管理机
- [ ] 默认 check-only：exploit job 必须显式 `check_only=false`
- [ ] 插件 `LabOnly` 目标限定在隔离快照 VM
- [ ] 定期撤销不再使用的 API token/Worker 证书；监控 `audit_log`
- [ ] 备份经过恢复演练（SQLite + certs + secrets + artifacts）
