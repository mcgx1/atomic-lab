# ToxNetV2 → Atomic-Lab 集成说明

本文件说明 2026-12-31 这轮集成的实际落点、启用方式和验证边界。调研依据与外部
资料见 [TOXNET-V2-RESEARCH.md](TOXNET-V2-RESEARCH.md)，上游源码出处见
[`third_party/README.md`](../third_party/README.md)。

## 1. 集成结论

没有把 ToxNetV2 的 C bot、随机公网扫描、硬编码 dropper、持久化或原始 flood
模板搬进 Agent 执行路径。实际采用两半式集成：

1. **C2 侧可选 Tox 管理通道**
   - `integrations/toxnetv2/cmd/tox-transport`：cgo sidecar，只负责 Tox DHT
     连接、savedata、好友白名单和 JSONL 收发。
   - `internal/toxnet`：纯 Go 控制面，校验 64 hex 管理员公钥、解析有界命令、
     做重放抑制和幂等任务 ID，再调用 Atomic 现有 `store` / `hub` / `protocol`。
   - `cmd/c2`：`[toxnet] enabled = true` 时在 C2 进程内启动控制面，并可自动
     拉起 `transport_bin` 子进程，通过 stdin/stdout 管道对接。
   - Agent 继续走原有 TLS 1.3 + SPKI pin + ATM2 + 租约任务通道，因此 Tox
     通道不会成为绕过任务账本、能力契约或审计的第二套状态机。
2. **压力测试引擎移植**
   - `internal/stress/protocol_floods.go`：把 ToxNetV2 的 TeamSpeak、RakNet、
     OpenVPN、VSE 四种 UDP 报文形状重写为 Go 向量；沿用 Atomic 的
     fail-closed CIDR Scope、IP 字面量、并发/时长/尝试数/速率上限。
   - 不伪造源地址、不做反射/放大、不等待响应、不接受任意用户 payload。
3. **上游源码归档**
   - `third_party/toxnetv2/`：ToxNetV2 完整源码快照（含其构建文件），根模块
     的 `go test ./...` 会因嵌套 `go.mod` 自动跳过。
   - `third_party/c-toxcore-0.2.25/` 与
     `third_party/toxcore-0.2.25-windows-x86_64/`：修复版 libtoxcore 源码/
     Windows 发布包。ToxNetV2 自带的 0.2.22 受 GHSA-42vg-9mg3-399f 影响，
     集成构建要求 ≥ 0.2.23，文档基线为 0.2.25。
   - `third_party/_mirai-2016/`：2016 Mirai 泄露源码镜像，仅用于架构对照；
     以下划线开头使 Go 工具忽略其中的旧 CNC `.go` 文件。

## 2. 数据流

```text
管理员 Tox 客户端
      │  Tox 好友消息（端到端加密，单条上限 1372 字节）
      ▼
Tox DHT / TCP relay
      │
      ▼
tox-transport（cgo，libtoxcore 0.2.25；savedata 0600；好友 allowlist）
      │  stdout JSONL: {"type":"message","from":"<64hex>","message":"..."}
      │  stdin  JSONL: {"type":"send","to":"<64hex>","message":"..."}
      ▼
internal/toxnet（C2 进程内）
  ├─ 管理员公钥常量时间比对（默认拒绝）
  ├─ 命令解析 / 32 KiB payload 上限 / 重放与重复抑制
  ├─ store.CreateTaskWithAssignments（现有任务账本 + 幂等键）
  └─ 可选 HubNotifier：立即 LeaseTaskAssignments 并推 TaskAssign
      │
      ▼
现有 TLS 1.3 Agent 网关 → Atomic Agent（Caps 检查、租约、TTL、结果回收）
```

Tox 只承载“管理员 → C2”的短命令和短回执。任务 payload 上限为 32 KiB，回复按
≤1200 字节分片；不把 Tox 好友消息当作大文件或任务结果总线。

## 3. 启用 Tox 管理通道

### 3.1 构建 transport（Linux/amd64，cgo）

完整前提、libtoxcore 0.2.25 构建命令、JSONL 协议和安全说明见
[`integrations/toxnetv2/README.md`](../integrations/toxnetv2/README.md)。最小步骤：

```bash
cd atomic-lab-main/third_party/c-toxcore-0.2.25
cmake -B _build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$HOME/.local/toxcore"
cmake --build _build -j"$(nproc)" && cmake --install _build

export PKG_CONFIG_PATH="$HOME/.local/toxcore/lib/pkgconfig:$HOME/.local/toxcore/lib/x86_64-linux-gnu/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$HOME/.local/toxcore/lib:$HOME/.local/toxcore/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
pkg-config --modversion toxcore   # 必须 >= 0.2.23，本仓库基线 0.2.25

cd ../../integrations/toxnetv2
CGO_ENABLED=1 go build -o tox-transport ./cmd/tox-transport
```

需要 `gcc`、`cmake`、`make`、`pkg-config`、`libsodium-dev`、`libvpx-dev`、
`libopus-dev`（go-toxcore-c v0.2.17 的 cgo 指令即使只用核心库也会链接
`-lvpx`）。

### 3.2 配置 C2

复制 `configs/c2.example.toml` 为 `configs/c2.toml`，设置：

```toml
[toxnet]
enabled = true
admins = ["<64位十六进制管理员 Tox 公钥>"]
transport_bin = "/opt/atomic-lab/tox-transport"
transport_args = [
  "-savedata", "/var/lib/atomic-lab/tox-transport.data",
  "-remote-bootstrap=true",
]
workers = 8
max_reply_bytes = 32768
task_ttl_sec = 300
```

- `admins` 为 64 hex Tox **公钥**（不是 76 hex Tox ID），最多 64 个。启用时至少
  一个；校验只允许十六进制并拒绝重复。
- C2 启动 `transport_bin` 时会在 `transport_args` 末尾追加
  `-allow-pubkeys <admins 逗号列表>`，使 transport 侧好友白名单与控制面白名单
  一致，并覆盖用户参数里可能遗留的旧值。
- `transport_bin` 留空时，C2 把控制面绑定到自己的 stdin/stdout，由外部
  supervisor 接入 transport；适合测试或容器管道。
- `transport_args` 里不要放 `-allow-pubkeys`，它会被 C2 的追加值覆盖。
- transport 发出 `ready` 事件后，C2 会写一条
  `toxnet: transport ready` 日志，带 `tox_id`（76 hex）、`public_key`、`name`；
  从日志取出 `tox_id` 加为管理员 Tox 客户端的好友，再由管理员客户端向 C2
  节点发送命令。也可以单独运行 `tox-transport` 并输入 `{"type":"status"}` 查看。
  管理员客户端自身公钥必须等于 `admins` 中的一项。

### 3.3 独立 relay（可选）

不想把控制面放进 C2 主进程时，可运行：

```bash
bin/toxrelayd -db data/c2.sqlite3 -admins "<64hex>,<64hex>" -workers 8
```

它同样只读写共享的 SQLite 数据库；任务会在 Agent 下一次 `TaskPoll` 或重新注册
时被租约下发，没有 C2 进程内 Hub 的即时推送能力。不要把 standalone relay 与
同一数据库上的多个 C2 主进程混用，除非你清楚 SQLite 单写者语义。

## 4. 命令集

发送给 C2 的文本命令（大小写不敏感；也支持
`{"id":"unique-id","cmd":"..."}` JSON 信封）：

| 命令 | 行为 |
|---|---|
| `help` | 命令与任务类型摘要 |
| `stats` | 在线/总数与 OS 分布（来自 `agents` 表，不信 Tox status message） |
| `list` | 最近最多 100 个 Agent：id、OS/arch、版本、在线状态 |
| `tasks [limit]` | 最近任务，默认 20、上限 100 |
| `exec <agent-id> <task-type> [payload]` | 给单个 Agent 建任务并绑定 assignment |
| `mass <task-type> [payload]` | 给所有在线且声明支持该类型的 Agent 建任务 |
| `masslinux <task-type> [payload]` | 仅在线 Linux Agent |
| `masswin <task-type> [payload]` | 仅在线 Windows Agent |
| `cancel <task-id>` | 取消任务、取消未完成 assignment，并尽力推送 TaskCancel |

`payload` 可以是严格 JSON 对象或 `k=v` 标量简写；对象拒绝重复键，嵌套深度上限
64，总长度上限 32 KiB。允许的任务类型是保守白名单：
`noop`、`ping`、`telemetry`、`local_privesc_check`、`update`、`attack`、
`harvest_credentials`，以及前缀匹配的 `persist_*`、`evasion_*`、`keylog_*`、
`ransom_*`；不映射任意 shell 字符串。

示例：

```text
stats
list
exec agent-abc123 telemetry
exec agent-abc123 attack {"vector":"vse","targets":["192.168.56.20:27015"],"allowed_cidrs":["192.168.56.0/24"],"duration_sec":5,"max_requests":500,"concurrency":4}
mass ping
exec agent-abc123 local_privesc_check
cancel <task-id>
```

任务仍受原有 Agent 能力契约约束：有 `HELLO.caps` 记录的 Agent 只接收其声明的
任务类型；没有 Caps 的旧 Agent 保持兼容。无特权的 `atomiccore` 构建会对后渗透
类型返回 `ERR_POST_EXPLOIT_UNAVAILABLE`。

## 5. 安全边界与重放防护

- **默认拒绝**：空 `admins` 拒绝全部；transport 空 `-allow-pubkeys` 拒绝好友
  请求并在转发前丢弃非白名单消息。两侧都做完整公钥校验，不用前缀匹配。
- **常量时间比较**：控制面为每个白名单 32 字节公钥做 `subtle.ConstantTimeCompare`。
- **重放**：JSON 信封 `id` 在 10 分钟窗口内按 `(sender, id)` 抑制；纯文本按
  `(sender, text)` 做 2 秒重复抑制。带信封 id 的任务 ID 由发送者公钥 + id 确定
  性派生，因此即使内存窗口过期，重复创建也会命中 SQLite 唯一约束。
- **有界输入**：transport 单行上限 64 KiB；控制面默认 512 KiB 上限并丢弃超长
  行，不中断服务；消息内容不写日志。
- **有界输出**：回复总量受 `max_reply_bytes` 限制，单条分片 ≤1200 字节且不切开
  UTF-8 rune。
- **幂等**：任务写入现有 `tasks`/`task_assignments`，保留 IdempotencyKey、
  lease、TTL、取消与结果聚合语义；实时推送失败只降级为“下次 TaskPoll 领取”。
- **审计**：控制面日志走结构化的 slog；当 `Store` 是真实的 `*store.Store` 时，
  每条命令还会写入现有 `audit_log` 表（`actor_type=tox`、`actor=tox:<公钥>`、
  `action=tox.command`，只记录命令名/任务类型/任务 ID，不记录 payload 正文）。
- **攻击向量 Scope**：`attack` 任务仍要求 Agent 侧 payload 内显式
  `allowed_cidrs`，由 Agent 的 `propagation.Scope` 二次校验；Tox 管理员不能
  跳过 Agent 的本机 Scope 检查。给 Agent 下发 payload 本身就是高权限操作，
  因此管理员公钥必须严格保护。
- **不提供的旁路**：Tox 命令不直接执行 shell，不写持久化，不触发自复制，也不
  修改 API/Agent 的鉴权链路。

## 6. 从 ToxNetV2 移植的压力测试向量

`cmd/stress -vector ...` 与 Agent 的 `attack` 任务均支持：

| 向量 | 线格式 | 大小 |
|---|---|---:|
| `teamspeak` | `TS3INIT1\0` + TeamSpeak 初始化/状态字段 + 17 字节零填充 | 34 B |
| `raknet` | RakNet `ID_UNCONNECTED_PING` + 8 字节时间戳 + offline magic + 随机 GUID | 33 B |
| `openvpn` | OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2` 控制头（session id 随机） | 54 B |
| `vse` | Source Engine A2S_INFO 查询 | 25 B |

这四个向量只从本机真实源地址发送固定协议形状的 UDP 数据报；`PayloadSize` 只能
为空/0 或 ≥ 固定包长且 ≤1472。复用并发 ≤256、时长 ≤5 分钟、尝试数 ≤10M、
全局速率限制、context 取消与 scope 校验。

## 7. 工程优化

- `internal/hub`：`Broadcast` 不再先复制 `Snapshot`；在 `RLock` 下直接遍历会话
  表做非阻塞入队，广播零分配（队列满/已关闭的计数语义不变）。
- `internal/gateway`：每个连接复用一个 4 KiB `bufio.Writer`，`writePump` 一次
  最多合并 32 个已排队帧、一次 flush、一次写超时；遇到坏帧会先 flush 已缓冲
  的有效帧再关闭。读循环每帧只取一次时间戳。
- 基准（子代理在构建主机测得，`-benchmem` 3 次均值）：
  Broadcast 8 会话约 1.2–1.4 µs/1 alloc → 0.40–0.42 µs/0 alloc；
  WritePump 32 帧突发约 5.0–5.9 µs/32 次连接写 → 2.9–3.0 µs/1 次连接写。
- 研究报告中 P1 的“`GET /tasks` 触发租约清理写事务 / 广播逐个 Agent 开租约
  事务”未在本轮改动，保留为下一轮优化目标。

## 8. 验证状态

已在本机（Windows amd64，工作区本地 Go 1.27.5）验证：

- 根模块 `go build ./...`、`go vet -unsafeptr=false ./...` 通过；
- `go test -count=1 ./...`：除 `internal/persist` 的
  `TestWindowsRegistryRunKey` 因当前受限环境写 HKCU 返回 `Access is denied`
  外，其余包通过；该失败在未改动的原始压缩包基线上同样出现，属于环境权限问题；
- `integrations/toxnetv2` 的纯 Go 包 `go test ./internal/...` 通过；
- 本轮新增的 `internal/toxnet`、`internal/config`、`internal/stress`、
  `internal/hub`、`internal/gateway` 测试通过（详见 CHANGELOG）。

未在本机验证、需按 `integrations/toxnetv2/README.md` 在 Linux 上补做：

- `CGO_ENABLED=1 go build ./cmd/tox-transport` 与 libtoxcore 0.2.25 实际链接；
- 真实 Tox DHT/TCP relay 引导、双 Tox 客户端加好友、消息往返；
- 真实 DHT 上的 `ready` Tox ID 展示与完整 C2→Agent 任务回归。

本机没有 C 编译器、libtoxcore 头文件/pkg-config，因此 cgo 主程序只完成了源码与
纯 Go 部分测试，未虚报构建成功。
