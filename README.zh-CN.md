<div align="center">
  <img src="assets/banner.svg" alt="Atomic-Lab — 免费开源的僵尸网络实验框架" width="100%" />
</div>

<div align="center">

![FREE](https://img.shields.io/badge/PRICE-100%25%20FREE-00ff9d?style=for-the-badge)
![GO](https://img.shields.io/badge/GO-1.x-00add8?style=for-the-badge&logo=go&logoColor=white)
![PLATFORMS](https://img.shields.io/badge/PLATFORMS-Windows%20%7C%20Linux%20%7C%20ARM%20%7C%20MIPS-38bdf8?style=for-the-badge)
![BINARIES](https://img.shields.io/badge/PREBUILT-35%20BINARIES-ffb020?style=for-the-badge)
![BUILD](https://img.shields.io/badge/go%20build%20%2B%20vet-OK-00ff9d?style=for-the-badge)
[![TELEGRAM](https://img.shields.io/badge/Telegram-@hacknetmcgx-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/hacknetmcgx)

# Atomic-Lab

### 免费、开源、Go 写的僵尸网络实验框架

**把 C2、Agent、自动传播、内网自动化，全部装进一个仓库。**
不卖会员 · 不搞订阅 · 没有"专业版解锁" · 源码 + 35 个预编译二进制一次给全

[⚡ 快速开始](#-三步上手) · [🧩 能力全景](#-能力全景) · [🌐 社区](#-社区--交流) · [❓ FAQ](#-faq)

</div>

---

> [!NOTE]
> Atomic-Lab 面向**隔离的本地 VM 实验环境与已获授权的靶场**。所有传播、利用与后渗透动作都受 fail-closed CIDR 白名单、受保护 IP 与能力契约约束。请只在你有权使用的环境里使用它。

---

## 💸 为什么是"免费"？

因为工具不该有付费墙。

很多所谓的"免费僵尸网络"最后都是：免费下载 → 关键功能要卡 → 加群付费 → 给你一个改过的二开版。**Atomic-Lab 不玩这套。**

| 你担心的 | Atomic-Lab 的做法 |
|---|---|
| "免费版"功能被砍 | **全功能开源**：控制面、Agent、传播引擎、后渗透模块全在仓库里 |
| 只给二进制，不敢给源码 | **Go 源码 + 预编译二进制**一起给，`gofmt / go vet / go test` 构建主机全绿 |
| 下载完还要加群买授权 | **不需要授权、不需要激活码、没有 License Server** |
| 只支持 Windows，Linux 要加钱 | **35 个预编译产物**（23 个核心 + 12 个可选 Mirai 实验栈）：Windows、Linux x86 / amd64 / arm64 / armv5 / armv7、MIPS / MIPSle（softfloat） |
| 作者跑路、仓库断更 | 完整文档 + 设计报告 + 变更日志都在仓库，社区在 [Hack Forums](https://hackforums.net/) 持续交流 |

> **一句话：免费的僵尸网络框架，不是试用版。** 点个 Star 就是对我们最大的支持 ⭐

---

## 🧩 能力全景

### 1. 控制中心 —— 不是脚本拼凑，是完整的 C2

`c2.exe` 一个进程同时拉起 **TLS Agent 网关 + HTTPS REST API + Admin SSH**：

- **传输与鉴权**：TLS 1.3 + SPKI 证书固定（pin）、自定义 **ATM2** 二进制帧（21 字节头）、Agent 注册走 **HMAC challenge-response**
- **接口安全**：Bearer Token（服务端只存 SHA-256 哈希）、Scope 权限检查、Token Bucket 限流、Argon2id 口令哈希
- **管理面**：仅公钥登录的 Admin SSH，按密钥注释映射 C2 用户，**RBAC + 全量审计日志**（`audit`）
- **持久化**：纯 Go SQLite（`modernc.org/sqlite`），事务化迁移；用户 / API Token / Enrollment / Agent / Task / 审计 / 漏洞发现全落库
- **产物签名**：`manifest.json` + SHA-256 + **Ed25519 签名校验**，下载走一次性短期 Token
- **可观测**：`/metrics` 快照、JSON/文本日志、可选落盘 `log.file`
- **辅助工具**：`c2-tool.exe` 一键引导管理员、API Token、Enrollment、实验证书、RPC 证书、任务、产物与加密凭据配置

### 2. 任务调度 —— 丢不了、重不了、乱不了

| 机制 | 说明 |
|---|---|
| `task_assignments` + `task_lease_v1` | 每个 Agent 独立任务账本，`TASK_POLL / TASK_ACCEPT` 租约确认 |
| 离线重投 | Agent 重新注册 / 轮询时自动补发未完成任务 |
| Lease Fencing + 幂等去重 | 重复上报不会重复执行，结果幂等落库 |
| 安全任务重试 | 只对安全可重试任务自动重试；有副作用的进入 `needs_reconcile` 人工对账 |
| TTL 过期 / 主动取消 | 任务可设生存期，可中途取消，Agent 侧同步感知 |
| 能力契约 HELLO.caps | API 拒绝把 Agent 没声明的任务类型下发给它（`400 agent_unsupported_task`），老 Agent 不乱炸 |
| `Idempotency-Key` | POST 创建任务/任务作业持久化响应重放，网络抖动不产生重复任务 |

### 3. 多端点容灾 —— C2 挂了还能换路

- **Ed25519 签名的可过期端点包**（`rendezvous`），每个端点携带独立 SPKI pin
- Agent 支持 `-rendezvous-file` / `-rendezvous-pubkey`，多端点自动 failover
- 断线重连带抖动（jitter），心跳 ACK 追踪

### 4. Agent 矩阵 —— 预编译二进制开箱即用

| 目标平台 | 产物 | 说明 |
|---|---|---|
| Windows x64 | `agent.exe` | 完整功能版 |
| Linux amd64 | `agent-linux-amd64` / `agent-linux-amd64-experimental` | 完整版 / 实验版 |
| Linux amd64（精简） | `agent-core-linux-amd64` | `-tags atomiccore`，约 **7.8 MB**，剔除后渗透与 SQLite 依赖 |
| Linux 386 | `agent-linux-386` | x86 32 位 |
| Linux arm64 | `agent-linux-arm64` | ARMv8 |
| Linux armv5 / armv7 | `agent-linux-armv5` / `agent-linux-armv7` | 路由器 / 嵌入式 / 树莓派 |
| Linux mips / mipsle | `agent-core-linux-mips` / `agent-core-linux-mipsle` | softfloat，面向 MIPS 路由设备 |

其余预编译工具：`c2.exe`、`c2-tool.exe`、`enumerator.exe`、`packer.exe`、`loader.exe`、`loader-linux-amd64`、`propagator.exe`、`propagator-worker.exe`、`ransom.exe`、`stress.exe`、`stress-linux-amd64`。

Agent 内置：心跳、幂等缓存、TTL/取消、1 MiB 输出上限、panic recover、`noop / ping / telemetry` 基础任务，以及：
- `local_privesc_check`：只读探测本机 OS/内核候选提权面
- `local_privesc_run`：**默认关闭**，显式开启后运行内置 Linux 提权实验
- `update`：下载 → SHA-256 → Ed25519 验签 → 暂存，不热替换

### 5. 自动传播引擎 —— 凭证 + 漏洞双管齐下

- **协议连接器**：SSH（`x/crypto/ssh`，密码认证、TOFU 主机密钥、Run/Upload）、Telnet（完整 IAC 协商与登录状态机）
- **CredentialPolicy**：尝试次数 / 延迟 / 退避 / 锁定规避，默认 68 条 credpack 凭据包
- **漏洞传播插件**（check-only 默认，命中才投递）：

| 插件 | 目标 |
|---|---|
| `V-01-shellshock` | Shellshock（CVE-2014-6271） |
| Apache RCE | Apache 远程命令执行面 |
| Struts2 | Struts2 系列 OGNL 远程执行 |
| Drupal | Drupal 漏洞面 |
| `V-20-redis-unauthorized` | Redis 未授权访问 |
| `V-22-redis-lua-sandbox` | Redis Lua 沙箱逃逸（CVE-2022-0543） |
| `V-21-docker-api-unauthorized` | Docker API 未授权（`/version` 指纹 → 实验性特权容器） |
| Log4Shell | Log4j2 JNDI |
| Ghostcat | Apache Tomcat AJP 文件读取/包含（CVE-2020-1938） |
| regreSSHion | OpenSSH 服务端漏洞面 |
| `V-23-webmin-15107` | Webmin 过期密码命令注入（CVE-2019-15107） |
| `V-24-vsftpd-234-backdoor` | vsftpd 2.3.4 后门（CVE-2011-2523） |
| `filedump_142` | 虚构靶场服务 FileDump 1.4.2 的参考插件，演示 Check → Exploit → Executor 全流程 |

- **投递闭环**：产物 SHA-256 清单 → 上传 → 远端 `sha256sum` 校验 → `nohup` 拉起 → 失败清理
- **安全阀门**：CIDR 白名单 fail-closed、受保护 IP、并发有界 worker、报告脱敏

### 6. 内网自动化 —— mTLS Worker + Autopilot

- `propagator-worker` 通过 **mTLS HTTPS JSON-RPC** 接入，客户端证书必需，CN 绑定 `worker_id`
- 租约 / 心跳 / 原子回收过期租约；上报资产、发现与作业统计
- `mode=auto`：范围内 TCP 探测 → 协议推断 → 全部/指定插件检查（`check_only=false` 才真正利用）→ 可选 SSH/Telnet 凭证传播 → 可选产物投递
- Worker 可凭一次性 Token 从 C2 API 拉取产物并独立校验 SHA-256 + Ed25519
- **Autopilot 调度器**（显式开启）：周期性自动创建 `mode=auto` 作业；`follow_discovered_subnets=true` 时把在线资产的 `/24` 加入下一轮 —— worker 侧 `allowed-cidrs` 仍然强制生效
- Agent 注册时若匹配到已投递资产，自动标记上线

### 7. 后渗透模块（全部 opt-in，按需启用）

| 模块 | 能力 |
|---|---|
| `persist` | Windows 启动项 / Linux shell init / systemd user unit 持久化实验 |
| `evasion` | 进程伪装、时间戳修改（Windows）、痕迹清理、反分析探针（调试器/虚拟机/沙箱特征） |
| `packer` / `loader` | `packer.exe` 打包、`loader.exe` / `loader-linux-amd64` 加载 |
| `stealer` | 浏览器凭据、Windows Credential Manager、Linux 加密钱包文件采集（实验演示） |
| `keylog` | Windows 与 Linux 键盘记录实验模块 |
| `ransom` | 勒索模拟器 + 恢复辅助（`ransom.exe`，仅实验室） |
| `stress` | 受限速上限的 HTTP / UDP / TCP / DNS / SYN（Linux）压力测试向量，以及从 ToxNetV2 移植的协议型 UDP 向量（`teamspeak`、`raknet`、`openvpn`、`vse`）（`stress.exe` / `stress-linux-amd64`） |
| `ircbot` | 极简 IRC 命令通道 |
| `automation` | 作用域过滤的外部工具编排：masscan / zmap / hydra / medusa / Shodan / Censys API 客户端 |

### 8. 内置 Linux 提权实验 —— 带资格门控，不是盲打

- **Dirty Pipe**（CVE-2022-0847，默认 amd64）
- **PwnKit**（CVE-2021-4034，amd64 / arm64 内嵌 gconv 模块）
- **sudo -u#-1**（CVE-2019-14287）

结构化 eligibility gates + ATT&CK 映射（`docs/ATTACK-COVERAGE.md`）；`local_privesc_check` 只读列出候选，`local_privesc_run` 默认禁用。精简 core Agent 直接剔除这些重型模块。

### 9. 工程化与文档 —— 拿来就能改

- **构建主机验证（2026-12-31）**：`gofmt` 干净、`go build ./...` 与 `go vet -unsafeptr=false ./...` 通过、`go test -count=1 ./...` 除环境相关的 Windows HKCU 注册表测试（`internal/persist.TestWindowsRegistryRunKey`，沙箱拒绝写）外通过、`build-all.ps1 -Matrix` 与 `scripts/build-mirai.ps1` 通过
- **文档齐全**：`docs/PROTOCOL.md`（ATM2 协议）、`ARCHITECTURE.md`、`TESTING.md`、`OPERATIONS.md`、`PLUGIN-DEV.md`、`ATTACK-COVERAGE.md`、`LINUX-VULNS.md`、`BOTNET-MARKET-INTELLIGENCE.md`、`BOTNET-ATTACK-TECHNIQUES.md`、`BOTNET-VULNERABILITY-MATRIX.md`、`BOTNET-ECOSYSTEM.md`、`research/README.md`（GitHub 生态 + 2025–2026 活动）、`TOXNET-V2-RESEARCH.md`、`TOXNET-V2-INTEGRATION.md`、`MIRAI-LAB-EDITION.md`、`security/README.md`（后门审计）、`LAB-VM.md`、`GITHUB-TOOLS.md`、`DEVELOPMENT-PLAN.md`、`CHANGELOG.md`
- **检测基准**：`scripts/detect-bench.ps1` 离线检测基准（外部 capa / yara 可选）
- **示例配置**：`configs/c2.example.toml`，未知键直接拒绝，fail-closed 默认值
- 说明：真实漏洞 VM 上的运行时验证仍在推进中（见 `PACKAGE-INFO.txt`）

---

### 10. 可选的 Mirai 实验室版（opt-in，2016 源码现代化）

`mirai/` 是可选的 Mirai 实验栈，与 Atomic-Lab 的 TLS/ATM2 Agent 协议及 `c2` 完全分离：

- **CNC**（`mirai/mirai/cnc/`）：Go 模块；环境变量/flag 配置；数据库凭据必填且 DSN 在日志中脱敏；参数化 SQL；`sha256:` 密码校验（旧明文首次登录透明升级）；admin/API 默认仅监听回环；连接与攻击并发有界，默认单次攻击 300 s、全局并发 4；`schema.sql` 幂等建表与引导账号（50 个顶层 Go 测试）。
- **Bot**（`mirai/mirai/bot/`）：C99 构建；编译期 `MIRAI_CNC_HOST/PORT` 与 `MIRAI_SCAN_CALLBACK_HOST/PORT`（默认回环）；端点表 XOR 混淆；运行时 `MIRAI_SCAN_CIDRS` 扫描白名单，默认 `127.0.0.0/8`，非法值 fail-closed。
- **Loader / DLR / tools**：可配置回环默认值、编译期宏校验、连接/超时/下载上限；Go `scanListen` + C 辅助工具。
- **构建与验证**：`scripts/build-mirai.ps1` 用 Zig 交叉编译 C 组件、用 Go 构建 CNC/scanListen，产物在 `bin/mirai/`；POSIX 包装器 `mirai/build.sh` 覆盖 host bot + CNC + tools + loader + DLR。未改动的上游快照保留在 `third_party/_mirai-2016/`。

快速开始、配置项与运行时验证边界见 [docs/MIRAI-LAB-EDITION.md](docs/MIRAI-LAB-EDITION.md) 与 [mirai/README.md](mirai/README.md)。

---

## 🚀 三步上手

```powershell
# 0) 克隆
git clone https://github.com/mcgx1/atomic-lab.git
cd atomic-lab

# 1) 自检：gofmt / go vet / go test 一把梭
.\scripts\check-all.ps1

# 2) 一键重建全平台矩阵，产物落在 bin\
.\scripts\build-all.ps1 -Matrix
```

```text
bin\
 ├─ agent.exe                    ← Windows 完整版 Agent
 ├─ agent-core-linux-amd64       ← ~7.8 MB 精简 core（无 SQLite / 后渗透）
 ├─ agent-linux-arm64 / armv5 / armv7 / 386
 ├─ c2.exe   c2-tool.exe         ← 控制中心 + 引导工具
 ├─ propagator.exe / propagator-worker.exe
 └─ packer.exe / loader.exe / ransom.exe / stress.exe ...
```

**初始化顺序**：复制 `configs\c2.example.toml` 为 `configs\c2.toml` 并按注释修改 → 用 `c2-tool.exe` 引导管理员、API Token、Enrollment、实验证书与 RPC 证书 → 启动 `c2.exe` → 在隔离 VM 里跑 Agent。详细步骤见仓库 `docs/OPERATIONS.md` 与 `docs/LAB-VM.md`。

---

## 🌐 社区 & 交流

<div align="center">

### ✈️ Telegram：[@hacknetmcgx](https://t.me/hacknetmcgx)

### 🏴 推荐交流社区：Hack Forums

### 👉 [https://hackforums.net/](https://hackforums.net/)

</div>

**Hack Forums** 是一个面向黑客与渗透测试爱好者的免费在线讨论社区，成立于 **2005 年**，涵盖从计算机安全到编程开发、从工具分享到技术教程的广泛话题。你可以在论坛里交流思路、分享教程、获取从合法渗透测试工具到恶意软件研究的各种资源。

- 🧵 在 Hack Forums 发帖 / 回帖时，欢迎附上本仓库地址，让更多人看到 **免费的 Atomic-Lab**
- ✈️ Telegram 联系方式：[@hacknetmcgx](https://t.me/hacknetmcgx)
- 🐙 GitHub 仓库（源码与 Issue）：`https://github.com/mcgx1/atomic-lab`
- 📣 宣传文案已备好：[论坛帖子（English）](FORUM-POST.md)

> 如果 Atomic-Lab 帮到了你：**点一个 Star ⭐，去 Hack Forums 顶一帖，就是最好的催更。**

---

## ❓ FAQ

<details>
<summary><b>真的完全免费吗？</b></summary>
<br>
真的。没有 License Key、没有订阅、没有功能墙，源码和 35 个预编译二进制都在仓库里。觉得好用，给个 Star。
</details>

<details>
<summary><b>支持哪些平台？</b></summary>
<br>
Windows x64，Linux 386 / amd64 / arm64 / armv5 / armv7，以及 MIPS / MIPSle（softfloat 精简 core 版）。共 8 种平台/架构目标、35 个预编译产物（23 个核心 + 12 个可选 Mirai 实验栈）。
</details>

<details>
<summary><b>只能用于实验吗？</b></summary>
<br>
只能用于你拥有或已获明确授权的隔离实验环境，例如本地 VM 靶场、授权攻防演练。CIDR 白名单是 fail-closed 的，并带受保护 IP 保护，目的就是把影响关在实验网内。请勿用于任何未授权系统。
</details>

<details>
<summary><b>为什么还提供勒索、窃密这些模块？</b></summary>
<br>
它们用于在隔离靶场里演练检测与响应能力，全部为 opt-in 开关、默认不启用；精简 core 构建会直接移除这些模块以及 SQLite 依赖。
</details>

<details>
<summary><b>我在哪儿能讨论、提问、找同好？</b></summary>
<br>
<a href="https://t.me/hacknetmcgx">Telegram — @hacknetmcgx</a> 直接联系，或前往 <a href="https://hackforums.net/">Hack Forums — https://hackforums.net/</a>，免费开放的在线技术社区，2005 年成立。也可以在 GitHub Issues 里反馈。
</details>

---

<div align="center">

**Atomic-Lab** · Free forever · Written in Go 🧪

Telegram · [@hacknetmcgx](https://t.me/hacknetmcgx) · Hack Forums · [https://hackforums.net/](https://hackforums.net/) · GitHub · `https://github.com/mcgx1/atomic-lab`

<sub>仅用于隔离实验环境与授权靶场 · Use only in isolated labs and authorized environments.</sub>

</div>
