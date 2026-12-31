# Atomic-Lab Tox Transport Sidecar（tox-transport）

`tox-transport` 是一个可选的独立进程，通过 cgo 绑定 `github.com/TokTok/go-toxcore-c v0.2.17` 和 libtoxcore，把 Tox DHT 的好友消息/好友请求转换成 Atomic relay 可消费的换行分隔 JSON（JSONL）。它只负责传输：引导、savedata、好友请求 allowlist、好友消息收发；**不包含**攻击、传播、持久化、载荷生成或命令执行逻辑。

```
integrations/toxnetv2/
├── go.mod / go.sum
├── cmd/tox-transport/
│   ├── main.go        # flag、stdin 读取、信号、savedata 装载
│   └── engine.go      # 唯一持有 Tox 实例的循环；cgo/toxcore 调用集中在这里
└── internal/
    ├── protocol/      # JSONL 帧、校验、allowlist、事件结构（纯 Go，可单测）
    └── bootstrap/     # 静态节点 + nodes.tox.chat 列表解析（纯 Go，可单测）
```

## 1. Linux 构建前提

- Linux + gcc/make + `pkg-config`；**`CGO_ENABLED=1`**。
- Go 1.21 或更高（本目录 `go.mod` 声明 `go 1.21`）。
- `libsodium-dev`。
- libtoxcore **>= 0.2.23**；请使用仓库内已审计的 `third_party/c-toxcore-0.2.25` 源码构建安装。**不要使用** `third_party/toxnetv2/toxcore-0.2.22`：该版本受 GHSA-42vg-9mg3-399f 影响，0.2.23 才修复。不建议假设发行版自带版本兼容。
- `libvpx-dev`：go-toxcore-c v0.2.17 的 `c.go` 除 `#cgo pkg-config: toxcore` 外还硬编码了 `#cgo LDFLAGS: -lvpx`，所以即使只用核心库也必须能链接 `vpx`。
- `libopus-dev`：构建 toxcore 的 toxav/默认 CMake 目标时需要。
- **Go 绑定显式固定为 `github.com/TokTok/go-toxcore-c v0.2.17`**（`go.mod` 已锁定；这是与 ToxNetV2 相同的绑定版本，绑定版本与 libtoxcore 版本是两件独立的事）。其 `go.mod` 的间接依赖是 `go-deadlock v0.3.1`、`goid`、`concurrent-map`。

> 上游 go-toxcore-c 的 `c.go` 写明 “TODO what about Windows/MacOS?”，本 sidecar 按 Linux + libtoxcore 目标编写。

### 1.1 构建并安装 toxcore 0.2.25

> 安全说明：ToxNetV2 附带的 toxcore 0.2.22 受 GHSA-42vg-9mg3-399f 影响（0.2.23 修复）。本 sidecar 的构建基线是仓库中的 `third_party/c-toxcore-0.2.25`；不要链接 0.2.22。

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libsodium-dev libvpx-dev libopus-dev

cd /path/to/atomic-lab-main/third_party/c-toxcore-0.2.25
cmake -B _build \
  -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_STATIC=OFF \
  -DCMAKE_INSTALL_PREFIX="$HOME/.local/toxcore"
cmake --build _build -j"$(nproc)"
cmake --install _build
```

把安装前缀加入 `pkg-config` / 动态库搜索路径（不同 CMake/GNUInstallDirs 可能把 `.pc` 和 `.so` 放在 `lib/` 或 `lib/x86_64-linux-gnu/`，两个都加上）：

```bash
export PKG_CONFIG_PATH="$HOME/.local/toxcore/lib/pkgconfig:$HOME/.local/toxcore/lib/x86_64-linux-gnu/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$HOME/.local/toxcore/lib:$HOME/.local/toxcore/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

pkg-config --modversion toxcore
pkg-config --cflags --libs toxcore
```

`pkg-config --modversion toxcore` 应输出 `0.2.25`（或至少 >= 0.2.23）。若找不到文件，用 `find "$HOME/.local/toxcore" -name toxcore.pc` 找到实际目录后把它的父目录加入 `PKG_CONFIG_PATH`。也可以把 toxcore 安装到 `/usr/local` 并运行 `sudo ldconfig`。

仓库同时带有 `third_party/toxcore-0.2.25-windows-x86_64`（DLL、导入库、头文件、pkg-config），但当前 sidecar 的文档化构建目标仍是 Linux/amd64；Windows 上未验证 cgo 构建。

### 1.2 构建 sidecar

```bash
cd /path/to/atomic-lab-main/integrations/toxnetv2
export CGO_ENABLED=1

# go.sum 已生成在本目录；只有缺失或依赖变更时才需要
go mod tidy

# 纯 Go 包，无需 libtoxcore
go test ./internal/...

# 需要 CGO、libtoxcore、libsodium、libvpx
go build -o tox-transport ./cmd/tox-transport
```

Linux 上装好 libtoxcore 后也可以运行 `go test ./...` 和 `go vet ./...`。注意 `cmd/tox-transport` 没有单元测试文件，`go test ./...` 的意义是连同 cgo 主程序一起做编译检查。

`go.sum` 由 `go mod tidy` 生成，共 8 行，与 `third_party/toxnetv2/go.sum` 中相同版本的条目一致（包括 `github.com/TokTok/go-toxcore-c v0.2.17` 的 `h1:` 校验和）。若校验和文件被删除，运行 `go mod tidy` 重新生成；不要手工编造 `go.sum`。

## 2. 运行

```bash
./tox-transport \
  -savedata /var/lib/atomic-lab/tox-transport.data \
  -allow-pubkeys 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,<second-64hex-pubkey> \
  -remote-bootstrap=true
```

参数：

| flag | 默认值 | 说明 |
| --- | --- | --- |
| `-savedata` | `./tox-transport.data` | Tox savedata 路径。文件不存在则创建新身份；存在则恢复。**包含私钥，必须按 0600 保护。** |
| `-allow-pubkeys` | 空 | 逗号分隔的 64 位十六进制公钥（大小写不敏感，空白会被忽略）。空值 = 拒绝所有未列入的 peer：不自动接受好友请求、不转发其消息/状态、也不允许向其 `send`/`add_friend`/`accept_friend`。任一 entry 非法则启动失败。 |
| `-remote-bootstrap` | `true` | 启动时额外请求 `https://nodes.tox.chat/json`（2 秒超时、响应上限 1 MiB）；失败只写 stderr，继续使用静态节点。设为 `false` 可完全离线启动（仍会尝试静态节点）。 |

标准输出**只**写 JSONL 事件；诊断信息只写 stderr，且不记录消息正文。进程在 `SIGINT`/`SIGTERM` 或 stdin EOF 时保存 savedata 后退出。

无网络的本地协议冒烟（会创建 savedata 并在 stdin EOF 后退出）：

```bash
printf '%s\n' '{"type":"status"}' | env -u http_proxy -u https_proxy \
  ./tox-transport -savedata ./smoke.data -allow-pubkeys ''
```

预期 stdout 依次包含启动时的 `ready`、自身 `status`，以及 `status` 命令再次触发的 `ready`、自身 `status`；stderr 可能包含引导节点的连接失败日志。该命令不能验证真实 DHT 连通性。

## 3. JSONL 协议

### 3.1 通用规则

- UTF-8、每行一个 JSON 对象、以 LF 结尾；stdout 每个事件立即 flush。
- **入站单行上限 64 KiB（65536 字节，不含行尾 LF / CRLF）**。超长行会被完整丢弃到下一个换行（不会无限占用内存），并输出一个 `error` 事件，随后可继续读取下一行。
- 入站控制命令使用严格 JSON：未知字段、尾随 JSON、非法 hex、长度错误的 key、超长/空消息都会被拒绝并产生 `error` 事件；该行错误不会终止进程。
- 十六进制字段（`tox_id`/`public_key`/`to`/`from`/`address`）出站统一为小写；入站大小写均可，内部会规范化成小写。
- 入站一次处理一行，读端无缓冲 channel 形成天然反压；`status` 命令可随时触发当前身份/连接状态。
- 未定义成功 ACK。`send`/`add_friend`/`accept_friend`/`remove_friend` 成功时静默；失败输出 `error`；后续可用 `status` 或连接状态事件观察结果。

### 3.2 出站事件（stdout，sidecar → relay）

| type | 字段 | 触发 |
| --- | --- | --- |
| `ready` | `tox_id`（76 hex）、`public_key`（64 hex）、`name`（savedata 中的名称，可能为空） | 启动完成（引导尝试后，首次保存 savedata 后）以及每次收到 `status` 命令 |
| `message` | `from`（64 hex）、`message`（任意文本） | 收到来自 allowlist peer 的好友消息；非 allowlist 消息在转发前丢弃 |
| `friend_request` | `from`（64 hex）、`message`（请求文本） | 收到来自 allowlist peer 的好友请求，并已自动 `FriendAddNorequest`（或已是好友）之后；非 allowlist 请求静默忽略 |
| `status` | `online`（bool），可选 `friend`（64 hex） | DHT 自身连接状态变化；或 allowlist 好友的连接状态变化（带 `friend`）。自身状态不带 `friend` |
| `error` | `error`（字符串） | 输入校验/命令失败、stdin 读取失败、savedata 持久化失败等；不包含消息正文 |

示例：

```json
{"type":"ready","tox_id":"<76hex tox address>","public_key":"<64hex pubkey>","name":"atomic-lab"}
{"type":"message","from":"<64hex pubkey>","message":"hello"}
{"type":"friend_request","from":"<64hex pubkey>","message":"please add me"}
{"type":"status","online":true}
{"type":"status","online":true,"friend":"<64hex pubkey>"}
{"type":"error","error":"send failed: recipient is not a friend"}
```

### 3.3 入站命令（stdin，relay → sidecar）

| type | 字段 | 语义 |
| --- | --- | --- |
| `send` | `to`：64 hex；`message`：非空，≤ 1372 字节 | 向**已在 allowlist 且已是好友**的 peer 发送普通 Tox 消息（`FriendSendMessage`）。不满足则 `error`。 |
| `add_friend` | `public_key`：64 hex；`message`：非空，≤ 921 字节；`address`：可选扩展，76 hex | 仅允许 allowlist 内的 key。调用 `FriendAdd(address, message)` 发起好友请求。**实际必须带 `address`**，否则返回 `error`（原因见第 5 节）。`address` 的前 64 hex 必须等于 `public_key`。 |
| `accept_friend` | `public_key`：64 hex | 仅允许 allowlist 内的 key。调用 `FriendAddNorequest(public_key)`；已是好友时为幂等成功。 |
| `remove_friend` | `public_key`：64 hex | 若该 key 当前是好友则 `FriendDelete`；不要求 allowlist（便于清理历史好友）。不是好友则 `error`。 |
| `status` | 无 | 输出当前 `ready`（身份信息）和一条不带 `friend` 的自身 `status`。不受 allowlist 限制。 |

示例：

```json
{"type":"send","to":"<64hex pubkey>","message":"ping"}
{"type":"add_friend","public_key":"<64hex pubkey>","address":"<76hex tox address>","message":"atomic-lab bridge"}
{"type":"accept_friend","public_key":"<64hex pubkey>"}
{"type":"remove_friend","public_key":"<64hex pubkey>"}
{"type":"status"}
```

消息长度上限对应 `third_party/c-toxcore-0.2.25/toxcore/tox.h` 的 `TOX_MAX_MESSAGE_LENGTH=1372`、`TOX_MAX_FRIEND_REQUEST_LENGTH=921`。`message` 的内部换行会由 `encoding/json` 转义，不会拆成多行。

## 4. savedata 与引导行为

- 启动时若 savedata 存在则作为 `SAVEDATA_TYPE_TOX_SAVE` 传入 `NewTox`；不存在则生成新身份，并立即原子写入（临时文件同目录 → fsync → rename → 0600）。
- savedata 为空、损坏或与当前 toxcore 不兼容时：输出 `error` 并非零退出，不会生成覆盖原文件的半成品。
- 好友列表变化（自动接受请求、`add_friend`、`accept_friend`、`remove_friend`）后立即保存；优雅退出（`SIGINT`/`SIGTERM`/stdin EOF）再保存一次。保存失败会输出 `error`；退出阶段保存失败会使退出码为 1。
- 静态引导节点取自 2026-12-31 的 `nodes.tox.chat` 数据，`bootstrap.go` 中固定了 5 个节点（含 TCP relay 端口 33445）。启动时总是先尝试静态节点；`-remote-bootstrap=true` 时再抓取远程列表，过滤掉 `status_udp=false && status_tcp=false`、地址为 `NONE`/`-`、端口或公钥非法的条目，最多采用 12 个。
- `Bootstrap` 和 `AddTcpRelay` 失败只写 stderr，不阻塞启动；sidecar 仍会输出 `ready`，之后 toxcore 继续自己的 DHT 连接/重试流程。全部引导失败时自身 `status.online` 为 `false`。
- 所有 Tox 调用（包括回调）都在同一个 `engine.run` goroutine 中发生：`go-toxcore-c` 在 `Iterate()` 内同步派发回调，stdin 读取和信号处理不直接调用 toxcore。

## 5. API 核对与 `add_friend` 的已知偏差

已直接核对 `github.com/TokTok/go-toxcore-c v0.2.17` 源码及 `third_party/c-toxcore-0.2.25/toxcore/tox.h`（同时确认本 sidecar 使用的 `tox_bootstrap`、`tox_add_tcp_relay`、`tox_friend_add`、`tox_friend_add_norequest`、`tox_friend_by_public_key`、`tox_friend_get_public_key`、`tox_friend_delete`、`tox_friend_send_message`、`tox_get_savedata`、`tox_iterate`、`tox_iteration_interval` 及四个回调注册接口在 0.2.25 中均存在，没有 API 缺失）：

- `go-toxcore-c` 的 `FriendAdd` 签名为 `func (this *Tox) FriendAdd(friendId string, message string) (uint32, error)`，其中 `friendId` 在 C 层传给 `tox_friend_add`；其测试使用 `t.SelfGetAddress()`（76 hex 完整 Tox 地址），**不是** 64 hex 公钥。
- `tox_friend_add` 的 C 声明要求一个 38 字节地址：`[32 字节公钥][4 字节 nospam][2 字节校验和]`；`FriendAddNorequest(friendId string)` 才只要求 64 hex 公钥，且不接受请求消息。
- 因此，仅凭协议原稿中的 64 hex `public_key` + `message` **无法**安全发送 Tox 好友请求：无法从公钥推出对方的 nospam/校验和，猜测会指向错误 Tox ID。
- 实现选择：保留 64 hex `public_key` 校验，并增加可选字段 `address`（76 hex）用于 `add_friend`；缺省 `address` 时命令返回明确 `error`，不会调用 `FriendAdd`。真正建立好友关系可走对端发来请求 → allowlist 自动接受（`FriendAddNorequest`），或由 relay 携带完整 `address` 调用 `add_friend`。

如果后续决定修改 relay 与 sidecar 的 JSON 契约，可把 `address` 改名/并入既有字段，但 `tox_friend_add` 需要完整地址这一事实不变。

其他已核对的上游行为：

- `AddTcpRelay` 在 pubkey 不是大写十六进制时会 `log.Panic`；本实现统一转大写后再调用。
- `CallbackFriendMessage` 的 Go 包装器忽略 `Tox_Message_Type`，normal 与 action 类型都会按 `message` 回调转发；本 sidecar 同样不区分。
- `go-toxcore-c` 的 `Iterate` 在返回前同步执行排队的回调；本实现依赖这一点维持单 goroutine 所有权。
- **链接风险（需在 Linux 真实构建时确认）**：`go-toxcore-c v0.2.17` 的 `group_intern.go` 仍引用 toxcore 0.2.25 已移除的 legacy 会议符号 `tox_conference_get_pubkey` / `tox_conference_get_identifier`。本 sidecar **不使用**这两个方法（也不使用任何群聊/AV/文件 API）；按 Go 链接器的死代码消除它们通常不会被拉入，但本环境没有 cgo 工具链，未能实测最终链接。若 Linux 链接报这两个符号未定义，应改用兼容 0.2.25 的绑定/最小 cgo 封装，**不要**因此回退到受 GHSA-42vg-9mg3-399f 影响的 0.2.22。

## 6. 安全说明

- **allowlist 是 peer 信任边界**：默认空列表拒绝所有 peer。非 allowlist 的好友请求不会自动接受也不会发出 `friend_request`；非 allowlist 的好友消息/连接状态在进入 stdout 前被丢弃；`send`/`add_friend`/`accept_friend` 的目标不在 allowlist 时直接报错。
- 本地 stdin/stdout 是受信任控制面，sidecar 不为其提供额外认证或加密。relay 必须自行保证该管道的访问控制、管理员认证与审计；不要把 stdin 暴露给不可信网络来源。
- `-savedata` 包含 Tox 私钥与好友列表，按 0600 生成/替换，禁止提交到仓库或放入公共备份。
- 默认不记录消息正文、好友请求正文或密钥；错误事件只含受控的通用错误描述（toxcore 错误码文本可能出现在 `send failed:` 等前缀后）。stderr 只输出引导/持久化诊断。
- 64 KiB 入站行上限、消息/请求长度上限、严格 JSON + hex 校验、1 MiB 远程列表响应上限，避免把未校验的 peer 数据直接交给 toxcore。
- 本 sidecar 不执行 shell、不加载外部脚本、不提供攻击/传播/持久化/载荷生成功能。

## 7. 验证状态（如实记录）

本次编写环境为 Windows、Go `1.27.5`、`CGO_ENABLED=0`，没有 libtoxcore/cgo 构建条件：

- 已执行并通过：`gofmt -w`（全部 `.go`）、`go test ./internal/...`（protocol + bootstrap 单测）、`go vet ./internal/...`。
- 主程序 `cmd/tox-transport` 的 Go 代码另用**同签名 API stub** 做了 `go build`/`go vet` 类型检查并通过；该检查不链接真实 libtoxcore，不能替代 Linux cgo 构建。
- 已生成并核对：`go.sum`（8 条，与 `ToxNetV2-main/go.sum` 相同依赖版本一致）；`go.mod` 保持 `go 1.21`。
- **未执行/未验证**：`go build ./cmd/tox-transport`（cgo 主程序与 toxcore 0.2.25 的真实链接，包括上述 legacy 会议符号是否会被链接器丢弃）、`go test ./...` 对 cgo 包的编译、真实 DHT 引导、与另一 Tox 客户端的好友请求/消息联调、Linux 上的 `SIGINT`/`SIGTERM` 保存行为、`-race`（本环境 `-race` 需要 cgo，未运行）。

在 Linux 上仍需完成：

1. 用 `third_party/c-toxcore-0.2.25` 安装 libtoxcore，并确认 `pkg-config --modversion toxcore` 输出 `0.2.25`（至少 >= 0.2.23）。
2. `CGO_ENABLED=1 go build -o tox-transport ./cmd/tox-transport`，解决任何发行版特有的编译/link 报错。
3. `go test ./...`（或至少 `go test ./internal/...` + 编译主程序），再按第 2 节用 `-allow-pubkeys` 启动，与第二个 Tox 客户端验证：请求被拒绝/自动接受、消息双向、状态变化、超长行错误、信号退出后的 savedata 恢复。
