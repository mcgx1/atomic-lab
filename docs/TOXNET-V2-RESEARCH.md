# ToxNetV2 集成与 Atomic-Lab 优化研究报告

> 日期：2026-12-31  
> 研究对象：`Y:\源码\源码\atomic-lab-main`、`Y:\源码\源码\ToxNetV2-main`、`Y:\源码\源码\mirai-source-code-master`  
> 方法：静态阅读关键源码、构建脚本与文档；检索并阅读 Tox/TokTok、Go、SQLite 的一手资料。本报告未构建或运行任何二进制，也未修改上述源码。  
> 记号：下文 `A:` 表示 `atomic-lab-main/`，`T:` 表示 `ToxNetV2-main/`，`M:` 表示 `mirai-source-code-master/`。行号对应撰写时的工作树。研究期间工作树有并行改动，尤其是 `A:internal/stress/protocol_floods.go` 于 2026-12-31 17:27 出现；本报告已按当前状态修正“应移植”的结论。

## 0. 结论摘要

**建议做“可选的 Tox 管理入口”，不要做“把 ToxNetV2 代码搬进 Atomic-Lab 的第二个远控栈”。** 具体决策如下。

1. **拓扑**：在 C2 侧增加一个独立 `toxbridge` 进程，通过 mTLS 调用 C2 的内部命令服务。Tox 只承载管理员到 C2 的控制消息；Agent 继续使用 Atomic 现有的 TLS 1.3 + ATM2 网关。不要给每个 Agent 加 libtoxcore，也不要把 1372 字节的 Tox 好友消息当成任务/结果总线。ToxNetV2 的 C2 仍是中心中继，DHT 去中心化并不等于它的控制面是去中心化的。
2. **cgo 边界**：libtoxcore 只进入 sidecar。核心 C2 和 Agent 保持纯 Go、`CGO_ENABLED=0` 的可交叉编译状态。sidecar 用独立构建标签和独立构建脚本，先只承诺 Linux/amd64（Windows/amd64 可作为第二阶段），不进入现有 ARM/MIPS Agent 矩阵。
3. **不要照搬 ToxNetV2 的 bot 功能**：不移植随机公网扫描、硬编码 dropper、Telnet/IoT 利用、cron/rc.local/systemd 安装、名为 `brick`/`killer`/`locker` 的破坏模块，也不移植原始的 20 余种 flood 实现。Atomic 已有有界 stress 框架、fail-closed Scope、持久化模块和传播任务体系；工作树还已经新增了 TeamSpeak/RakNet/OpenVPN/VSE 四种协议形状的 UDP 向量，继续移植会重复且会削弱现有约束。
4. **不要照搬 ToxNetV2 的命令协议**：它把空白分隔的文本命令直接转成 C 侧 `strtok`/`popen`，没有应用层命令 ID、幂等、回执或审计。新入口必须使用有界长度的 JSON 信封，只映射到现有任务/Job 服务，禁止通用 shell 和被调方自带 Scope。
5. **ToxNetV2 自带依赖已过期且不安全**：仓库内嵌 `toxcore-0.2.22`；该版本处于 GHSA-42vg-9mg3-399f 的受影响范围（>=0.2.18，0.2.23 修复）。上游当前 changelog 最高为 0.2.25。Go 绑定 `go-toxcore-c` 在 ToxNetV2 中固定在 `v0.2.17` 标签，而上游 master 已在 2026-11-28 替换为新的手写 API。集成必须重新锁版本并重新验证，不能沿用 `T:go.mod`。
6. **性能优化先修控制面写放大**：当前每个 `GET /api/v1/tasks` 都执行一次租约清理事务（`A:internal/api/api.go:545,564`）；广播任务对每个在线 Agent 各调用一次 `LeaseTaskAssignments`，每次都重新开启事务并执行清理（`A:internal/api/api.go:503-524`、`A:internal/store/task_assignments.go:338-370`）。先合并批量租约、把 sweep 从读接口移走，收益比微调 21 字节帧头大得多。

### 关键证据速览

| 结论 | 代码/资料证据 |
|---|---|
| Tox 原生通信有身份认证、端到端加密和前向保密，但不承诺匿名 | Tox 规范 Goals；Tox FAQ “Does Tox leak my IP address?” |
| Tox 好友消息最大 1372 字节，消息需要客户端自行分片 | `tox.h` 的 `TOX_MAX_MESSAGE_LENGTH` 与发送函数注释 |
| DHT 只跑 UDP；TCP relay 是另一组端口/地址 | Tox 规范 DHT/TCP server；`tox.h` 的 `tox_bootstrap` 与 `tox_add_tcp_relay` |
| ToxNetV2 用 UDP 端口调 `AddTcpRelay`，且只取第一个 bootstrap 节点 | `T:net/init.go:60-103` |
| ToxNetV2 自动接受所有好友请求，管理命令只靠公钥前缀匹配 | `T:main.go:24-59` |
| ToxNetV2 允许普通好友伪造“机器人回传”并让 C2 转给管理员 | `T:main.go:1329-1330`、`T:net/admin.go:366-391` |
| ToxNetV2 的 C 侧 bot 不保存 Tox identity，重启即换身份 | `T:payloads/linux.go:1136-1151` |
| Atomic 已有有界非阻塞 Hub、租约幂等任务和 mTLS Worker | `A:internal/hub/hub.go:37-45,73-90,220-238`；`A:internal/store/task_assignments.go:74-132,338-370` |
| Atomic 的 `attack` 任务把 Scope 放在调用方提供的 payload 中 | `A:internal/agent/postexploit.go:650-681` |
| 仓库已有优化报告已部分过时 | 例如它称 stress 未复核重定向，但当前 `A:internal/stress/stress.go:133-149` 已设置 `CheckRedirect` |

---

## 1. Atomic-Lab 与 ToxNetV2 能力对照

| 能力 | ToxNetV2 | Atomic-Lab 现状 | 决策 |
|---|---|---|---|
| 管理身份 | Tox 长公钥；管理员列表写死在 `T:net/config.go:3-7`；好友请求自动通过 | SSH 公钥→用户、API Bearer Token、RBAC、mTLS Worker；C2 控制面已有策略接线 `A:cmd/c2/main.go:108-122` | 保留 Atomic 身份模型。Tox 公钥只作为新的**登录方式之一**，映射到现有用户 |
| C2 传输 | DHT + Tox 好友消息；可选 TCP relay；主循环固定 50ms | 自签 TLS 1.3 + SPKI pin、ATM2 帧；Agent 失败切换有签名 rendezvous | 不替换 Agent 传输；只新增 C2 管理入口 |
| 任务语义 | 纯文本、无 ID、无 ACK、无租约、无幂等 | `task_assignments`、lease、TTL、cancel、fail-closed、幂等键、Caps 过滤 | 复用任务/Job 服务，不发明第二套状态机 |
| 注册/在线列表 | `SelfGetFriendList` + 连接状态；平台靠状态消息猜测 | Hub 会话表 + SQLite agents；HELLO 中的 OS/arch 来自真实握手 | 用 DB/Hub 数据，绝不使用 Tox status message 判 OS |
| 命令模型 | `list/names/stats/exec/mass/...` + 20 余攻击命令；部分分支重复复制 | REST/Admin 命令；任务类型白名单；传播 Job | 借用简洁的运维动词，落到 typed API；不映射 raw shell |
| 持久化 | Linux：cron、rc.local、systemd；Windows 代码基本缺失 | `internal/persist` 已覆盖 Linux/Windows 多方法，含安装/卸载/状态与测试 | 不移植 ToxNetV2 持久化 |
| 自复制/传播 | 随机公网 IPv4 + 硬编码 IoT 漏洞 payload + 固定 dropper URL | Worker 租约、Scope、凭据策略、SSH/Telnet、插件 Check/Exploit、签名制品 | 不移植随机扫描；如要 IoT 插件，按 Atomic 插件协议重写 |
| 压力测试 | C 侧原始 flood，线程/秒数由文本参数决定，无 Scope | Go 有界向量、rate/attempt/duration 上限；新增 4 种协议形状向量 | 不再移植原 flood；缺口用模板化、可测的 Go 向量补 |
| 可观测性 | stdout `fmt`，无指标/结构化日志 | slog JSON、SQLite 指标、可选日志文件；尚无 pprof | 新入口必须写现有 audit/metrics，并补 opt-in pprof |

ToxNetV2 的 README 将其描述为“现代、去中心化、完全匿名”的框架（`T:README.md:17-28,190-205`），但代码事实更接近一个实验性脚手架：依赖未固定到安全版本、好友管理开放、控制面没有持久任务状态、攻击与持久化代码主要面向公网目标。它值得借用的是“Tox 的身份/传输思路和紧凑的运维命令集”，不是实现本身。

---

## 2. ToxNetV2 源码审计

### 2.1 传输与身份：有价值的部分

- Tox 长公钥就是身份；`FriendGetPublicKey` 得到的 32 字节公钥在双方之间经 Tox 连接认证。ToxNetV2 用其 64 个十六进制字符的前缀做管理员判断（`T:main.go:52-59`、`T:net/admin.go:100-111`）。这个“公钥即主体”的模型可以借用，但必须改为完整公钥的常量时间比较，并映射到数据库中的禁用状态和角色。
- C2 的 identity 存在 `./c2.data`（`T:net/config.go:7`），启动时作为 savedata 载入（`T:net/init.go:20-28`），退出时写回（`T:net/init.go:137-142`）。**这部分是 C2 侧**，比它的 C bot 完整；可以借鉴 savedata 持久化，但必须原子写、权限 0600、失败不生成新身份。
- 使用多个公共 bootstrap 的思路可借鉴，但 ToxNetV2 的实现有实质错误：`GetBootstraps` 对请求错误只打印不返回，随后仍访问 `res.Body`（`T:net/init.go:60-78`）；`Bootstrap` 只取 `Nodes[0]`（`T:net/init.go:92-103`）；把节点的 UDP `Port` 同时传给 `tox_bootstrap` 和 `AddTcpRelay`（`T:net/init.go:96-100`），而节点 JSON 明明另有 `tcp_ports` 字段（`T:net/init.go:48`）。按 `tox.h`，TCP relay 本来就允许与 UDP 使用不同端口。
- C bot 的 `main` 调用 `tox_new(NULL, NULL)`，没有传入 savedata，也没有保存 identity（`T:payloads/linux.go:1136-1151`）。每个 bot 重启后都是新 Tox 身份，C2 只能靠自动接受好友请求重新接纳。**这不能作为持久身份设计。**

### 2.2 认证与命令模型：高风险，不能原样移植

1. **任何能看到 C2 Tox ID 的人都能加好友。** `CallbackFriendRequest` 无条件 `FriendAddNorequest`（`T:main.go:24-37`）。管理员公钥检查只阻止未知身份执行管理命令，不阻止其成为好友、占用 friend 列表或参与广播。
2. **消息回复的身份绑定错误。** 非管理员发来的任意文本都会进入 `BotResponse`（`T:main.go:1329-1330`）。该函数只取消息末尾 64 个字符作为“relayPub”，如果它等于管理员公钥，就把前面的正文转发给管理员（`T:net/admin.go:366-391`）。发送者自己的公钥从未与这个后缀比较，普通好友可以伪造机器人回传内容。
3. **广播范围错误。** `AdminMass` 和 `AdminMassLinux` 只跳过发送者，不跳过其他管理员，在线管理员也会被当作 bot 收到命令（`T:net/admin.go:265-328`）。
4. **平台识别不可信。** `AdminStats`/`AdminMassWin` 通过好友的 status message 判断 Windows/Linux（`T:net/admin.go:228-239,348-353`）。status message 是 bot 自己设置的，不能作为资产事实。
5. **命令没有应用层凭证与回执。** C2 把管理员公钥前缀拼到正文前发给 bot（`T:net/admin.go:247-262,265-295`），bot 只检查第一 token 是否为 C2 公钥，随后按空格解析（`T:payloads/linux.go:675-681,1092-1108`）。没有 request ID、序号、时间窗、确认、每个命令的签名/审计记录。Tox 连接本身提供加密和身份认证，但不能替代业务层的幂等与归属。
6. **原始 shell。** bot 的最后分支把第二个 token 后的整段内容交给 `popen`（`T:payloads/linux.go:1092-1108`）；C2 的 `exec` 只是把文本拼出来（`T:net/admin.go:247-262`）。这不是任务平台，而是无约束远程 shell。
7. **事件循环里做同步工作。** C2 的消息回调和 C bot 的 `friend_message_cb` 直接执行解析、发送甚至 `popen`（`T:main.go:39-1332`、`T:payloads/linux.go:675-1109`）。新设计必须让回调只复制数据并入有界队列，不能把网络/数据库操作放进 libtoxcore 回调。

### 2.3 C bot、持久化与自复制

- **持久化很粗糙。** `persist()` 无条件执行 cron、rc.local、systemd 三条路径（`T:payloads/linux.go:648-653`）。cron 用字符串拼接和 `grep -v` 去重（`:606-615`），rc.local 直接 append（`:617-629`），systemd 固定写 `toxnet.service` 并立即 enable/start（`:631-645`）。路径含特殊字符时会破坏命令；无回滚、无安装状态校验、无拒绝覆盖。Atomic 的 `internal/persist` 已实现 cron/systemd/rclocal/profile/userunit/xdg/sshkey 及 Windows runkey/schtask/startup 的 install/uninstall/status（`A:internal/persist/persist.go:62-76,240-315`），不应退回到 ToxNetV2 版本。
- **单实例锁形同虚设。** 锁文件固定为 `/tmp/xxeurbmrod`，注释明确写着获取失败也继续运行；锁取得的 fd 只在退出时释放（`T:payloads/linux.go:1123-1125,1208-1209`）。这不能防止多实例。
- **自复制不安全且不可维护。** `dropper_url` 是硬编码 IP（`T:payloads/selfrep.go:28`）；随机 IPv4 直接覆盖整个公网（`:283-330`）；13 个路由器/IoT 利用分支循环运行（`:315-347`）；每个 payload 里包含 `rm -rf`、下载并执行 shell 的命令（如 `:59,105,211`）。它没有 Scope、目标授权、指纹确认、速率限制、下载完整性校验，且依赖已过时的设备漏洞。**绝不移植。** 如果以后需要研究 IoT 漏洞，只能作为静态注册的 Atomic 插件，走 Scope、Check→Exploit、凭据策略和签名制品链路。
- **Tor 脚本的声明与实现不符。** `T:tor.sh:97-109` 只把 TCP 和 UDP/53 重定向到 Tor，其他 UDP 仍直出；Tox 的 DHT 是 UDP-only，Tox 实例未设置 `udp_enabled=false` 或 SOCKS5 代理；脚本设置 `http_proxy/all_proxy` 环境变量（`:213-219`）对 libtoxcore 没有作用，却宣称“所有 C2 流量经 Tor”（`:209-210`）。这不是可复用的匿名组件。

### 2.4 攻击向量：哪些值得，哪些不值得

ToxNetV2 的 Linux C 模板包含 VSE、UDPTS、RakNet、OpenVPN、UDP hex/raw/plain/bypass、WRA、TCP SYN/ACK/SYN-data/socket/socket-hold/bypass/stomp、Brazilian handshake 等；实现集中在 `T:payloads/*.go`，由 `T:payloads/attacks.go:7-28` 拼入 C 模板。问题是它们都围绕“线程数 + 秒数”运行，没有 Scope、总尝试数、速率上限或可测试的 Go 接口，部分依赖 raw socket/root，跨平台能力与 Atomic 的纯 Go Agent 不匹配。

**当前工作树已经有的覆盖：**

- `A:internal/stress/vectors.go:217-235` 分派 `http/udp/tcp/slowloris/syn/dnsq`，并新增 `teamspeak/raknet/openvpn/vse` 四种固定协议形状的 UDP 向量。
- `A:internal/stress/protocol_floods.go:15-75` 保存各协议的固定包格式；`:89-191` 用普通 `net.UDPConn` 发送，带 `Scope`、`PayloadSize` 上限、`MaxRequests`、`Duration`、`RateLimit`，不伪造源地址，也不接受任意用户字节。

因此剩余向量**不要再从 ToxNetV2 搬 C 代码**。确实缺少的行为（如 ACK/SYN-data/TCP socket-hold）如需研究，应先判断是否与现有 `tcp`/`syn`/`slowloris` 本质重复；真有独立协议价值的，按 `protocol_floods.go` 的模式写成 Go 模板，有固定最大包长、测试、Scope 和速率预算；raw socket 向量单独 build tag，不进入默认 Agent。

---

## 3. 外部资料核验

### 3.1 Tox 协议与安全属性

- Tox 规范将目标定义为：身份认证、端到端加密、建连时重新协商的 forward secrecy、基础设施独立性、NAT/防火墙穿透和基础 DoS 韧性。**匿名不是协议目标**：规范明确说默认尝试直连，双方会知道对方 IP，第三方可能观察到连接关系；Tor 是外部集成选项。  
  [TokTok Tox Reference](https://raw.githubusercontent.com/TokTok/spec/master/spec.md)
- Tox FAQ 同样说明 Tox 不会隐藏你的 IP；非好友仅凭 Tox ID 不容易发现 IP，但把对方加为好友会暴露 IP。它把 NaCl 的 Curve25519/XSalsa20/Poly1305 作为密码学基础，并说明用临时 DHT key 和 onion routing 降低被追踪关联。  
  [Tox FAQ](https://tox.chat/faq.html)
- `tox.h` 明确：最大单条消息为 **1372 字节**，更大的内容必须由客户端拆分并在应用层重组；Tox 不提供面向业务的命令 ID、事务幂等或离线任务队列。公开组聊的隐私状态说明还提示 public group 的 Chat ID、IP 和 peer ID 可被 DHT 存储节点看到，因此本项目不需要组聊。  
  [toxcore v0.2.22 tox.h](https://raw.githubusercontent.com/TokTok/c-toxcore/v0.2.22/toxcore/tox.h)
- Tox 规范说 DHT 只运行在 UDP 上；TCP 连接可由 relay 承载，TCP relay 会保持多条连接并选一条发送数据，UDP 恢复后可让 TCP 连接休眠。规范也说明 TCP relay 连接需要单独握手、有序 nonce 防重放，且 TCP 地址可能和 UDP 不同。  
  [TokTok Tox Reference](https://raw.githubusercontent.com/TokTok/spec/master/spec.md)

**对本项目的影响**：不要把 Tox 包装成“完全匿名、无服务器、适合大规模 bot 队列”的传输。ToxNetV2 的 C2 仍是所有 bot 的管理中心；其 DHT 只降低 bootstrap/寻址的单点依赖。把每个 Agent 都变成 C2 的 Tox 好友还会把关系数变成 O(N)、增加 friend/status 维护，并且 1372 字节帧不适合任务结果。Sidecar 放在 C2 侧是更合适的折中。

### 3.2 c-toxcore 维护状态与安全公告

- **ToxNetV2 的 0.2.22 不是安全基线。** GitHub 安全公告 GHSA-42vg-9mg3-399f 描述 `toxcore/onion_announce.c` 中 `handle_announce_request_common` 的栈缓冲区溢出：初始化了 group-chat announce 子系统的节点，收到特制 onion announce 请求即可被未认证远端触发，最可靠结果是崩溃，也可能破坏相邻栈数据。公告列为 High、CWE-121，受影响范围 `>= 0.2.18`，在 `0.2.23` 修复。ToxNetV2 虽然主要使用好友私聊、没有 group API，但 0.2.22 落在受影响范围，不能以“没用到组聊”假定无风险。  
  [GHSA-42vg-9mg3-399f](https://github.com/TokTok/c-toxcore/security/advisories/GHSA-42vg-9mg3-399f)
- 上游 changelog 记录的版本节奏：**0.2.22 (2026-02-07)** 修复 ToxAV RTP 堆溢出等问题；**0.2.23 (2026-06-03)** 修复上述 critical bug 及 DHT/group/AV 问题；**0.2.24 (2026-11-01)** 继续修 group、网络长度检查等问题；**0.2.25 (2026-11-15)** 增加组/连接资源上限并修多个内存问题。当前检索到的最高版本是 0.2.25；实际构建前仍应再查一次上游。  
  [c-toxcore CHANGELOG](https://raw.githubusercontent.com/TokTok/c-toxcore/master/CHANGELOG.md)
- 作为背景，CVE-2021-44847 是 toxcore 0.1.9–0.1.11、0.2.0–0.2.12 的 `DHT.c handle_request` 栈溢出，0.2.13 已修复，不适用于 0.2.22；它说明这个 C 代码库的解析器历史上确有内存安全问题，不能把“能编译”当成“已安全审查”。  
  [Debian CVE-2021-44847](https://security-tracker.debian.org/tracker/CVE-2021-44847)
- **Go 绑定的版本策略要重新做。** `T:go.mod:5` 固定 `github.com/TokTok/go-toxcore-c v0.2.17`。上游 API 显示该仓库仍活跃（最近推送时间 2026-12-21；tag 列表仍只有 v0.2.17 和 v0.2.0），但 2026-11-28 的 master 提交 `dd5cf4eea6d2c7a688c0292eb684aa615b8ad69f` 写明“Replace the binding with a new hand-written API”，旧绑定直接使用 Messenger 内部结构、会随结构变化而断，新绑定只使用公开 API 并由 Tox 自行加锁。**不要直接复制 ToxNetV2 的 go.mod；应在新的 sidecar 中锁一个具体 commit/tag，并与选定的 c-toxcore 版本一起构建、跑集成测试。**  
  [go-toxcore-c](https://github.com/TokTok/go-toxcore-c) · [commits API](https://api.github.com/repos/TokTok/go-toxcore-c/commits?per_page=5) · [tags API](https://api.github.com/repos/TokTok/go-toxcore-c/tags?per_page=10)
- **cgo 交叉编译不是免费能力。** go-toxcore-c issue #48 的维护者明确说明，Linux→Windows 的 cgo 交叉编译需要已经为 Windows 编好的 c-toxcore 和依赖，以及 Windows 交叉编译器；最简单是直接在 Windows 上构建。ToxNetV2 的 README 列了多套交叉工具链（`T:README.md:330-365`），但这不能证明在当前工作树上可复现。  
  [go-toxcore-c issue #48](https://github.com/TokTok/go-toxcore-c/issues/48)

### 3.3 是否存在可维护的纯 Go Tox 实现

存在，但**不建议放进本项目的主路径**：

- `github.com/opd-ai/toxcore` 自称纯 Go Tox 实现，提供 DHT、好友、消息、文件、ToxAV、Noise、X3DH/PQXDH、离线异步消息、Tor `.onion` 等；核心在 `CGO_ENABLED=0` 下可构建，要求 Go 1.25+。仓库有 MIT、测试/CI 描述，但 GitHub API 显示创建于 2025-03、约 7 stars/2 forks、**没有 releases**，最近推送时间为 2026-07-27（本次查询时）。  
  [opd-ai/toxcore](https://github.com/opd-ai/toxcore) · [README](https://raw.githubusercontent.com/opd-ai/toxcore/main/README.md) · [repo API](https://api.github.com/repos/opd-ai/toxcore)
- 它的 README 明确包含**非官方扩展**（异步离线、X3DH、PQXDH、Sealed Sender、双棘轮等），并自己声明 `EnableLegacyFallback=true` 会允许 MITM 降级。即使它实现了 legacy Tox 兼容，这也是一个与 libtoxcore 不同的安全面，互操作和审计结论不能直接等同。
- 结论：可以作为独立实验分支评估，不应作为第一期侧车依赖。若未来选用，必须至少验证：与 c-toxcore 0.2.25 的双向好友/消息互通、重启身份恢复、DHT/TCP relay、恶意包鲁棒性、许可证与供应链、关闭所有非标准扩展后的行为。

### 3.4 NAT、TCP relay、bootstrap 与实验室部署

- `tox.h` 明确 `tox_bootstrap` 用 UDP 建立到 bootstrap 节点的 nodes request，**即使 `udp_enabled=false` 也必须调用**；`tox_add_tcp_relay` 用来添加不同端口/不同节点的 TCP relay，两者不是同一件事。ToxNetV2 把同一个 UDP port 传给两者（`T:net/init.go:96-100`）是明显缺陷。  
  [toxcore v0.2.22 tox.h](https://raw.githubusercontent.com/TokTok/c-toxcore/v0.2.22/toxcore/tox.h)
- 对隔离实验室，依赖 `nodes.tox.chat` 的公共 DHT 既不稳定又会让实验流量出网。官方 `tox-bootstrapd` 明确支持自托管，配置文件有 `port`、`enable_tcp_relay`、`tcp_relay_ports`、`enable_lan_discovery` 和 `bootstrap_nodes`；官方说明还建议更新 daemon 和 toxcore。应在实验网内至少运行两个 bootstrap/relay 节点，C2 sidecar 使用显式列表，不默认拉公共节点。  
  [tox-bootstrapd README](https://raw.githubusercontent.com/TokTok/c-toxcore/master/other/bootstrap_daemon/README.md) · [tox-bootstrapd.conf](https://raw.githubusercontent.com/TokTok/c-toxcore/master/other/bootstrap_daemon/tox-bootstrapd.conf)
- **Tor 只在“TCP-only + 正确代理 + 丢 UDP”时才有意义。** Tox 官方 wiki 给出的客户端示例是禁用 UDP、禁用 IPv6、设置 SOCKS5 代理（例如 `toxic --force-tcp --SOCKS5-proxy 127.0.0.1 9050`）。纯 Go 实现的文档也明确 Tor `.onion` 不支持 UDP，`DialPacket` 返回错误、需要 TCP-only。  
  [Tox over Tor wiki](https://wiki.tox.chat/users/tox_over_tor_tot) · [Tor transport limitations](https://raw.githubusercontent.com/opd-ai/toxcore/main/docs/TOR_TRANSPORT.md)
- 因此本项目应默认**不使用 Tor**。如确需启用：sidecar 必须设置 `udp_enabled=false`、SOCKS5 代理和 TCP relay，运行在独立的网络命名空间内；验证 UDP 出口为零、DNS 不泄漏、IPv6 不绕过；并在文档中写明“Tox 不保证匿名、Tor 不抵抗全局流量关联、实验室默认直连”。不要移植 `T:tor.sh`。

### 3.5 构建、运行时与许可证

- 典型构建需要 C 编译器、pkg-config、libsodium、c-toxcore 的开发库；ToxNetV2 的 README 还要求 autotools/cmake 等（`T:README.md:319-369`），`T:build.sh:23-55` 用各架构 gcc 静态链接 `-ltoxcore -lsodium`。具体依赖以选定 c-toxcore 版本的 INSTALL/CMake 为准，不要用 README 清单当唯一事实。
- runtime 必须同时携带 libtoxcore 与 libsodium（或静态链接进 sidecar）；发布前用 `ldd`/哈希/版本接口检查，不应依赖系统里恰好有一个兼容的 `libtoxcore.so`。ToxNetV2 直接要求系统共享库，不适合作为可复现制品交付。
- 许可证需要项目方确认：`go-toxcore-c` 仓库元数据标为 GPL-3.0；本地 `T:toxcore-0.2.22/LICENSE` 是 GPLv3；libsodium 是 ISC。ToxNetV2 根目录没有 LICENSE 文件，虽然 README 写了 MIT（`T:README.md:433-434`）。把 GPL 代码静态链进 sidecar 会引入分发义务；独立进程/独立分发不会自动消除这些义务，只是把组合边界说清楚，仍需项目方复核许可证后再决定是否发布。

### 3.6 适用于本仓库的 Go/SQLite 性能资料

- Go 的 `net/http/pprof` 可在独立 loopback 端口提供 CPU/heap/goroutine/block/trace profile；官方建议只用于诊断，需主动接入。本仓库当前没有任何 pprof（grep 无命中）。  
  [net/http/pprof](https://pkg.go.dev/net/http/pprof)
- SQLite WAL 允许多读者和一个写者并发，提交很快但 checkpoint 会同步和寻址；`synchronous=NORMAL` 只在 checkpoint 做 I/O barrier，代价是掉电可能回滚最近事务。Atomic 已经使用 WAL、单连接、`busy_timeout`、`synchronous=NORMAL`（`A:internal/store/store.go:46-64`），所以不要为了“性能”把它改成多写者；优化重点应是减少无意义的写事务和缩小事务，而不是改隔离级别。  
  [SQLite WAL](https://www.sqlite.org/wal.html)
- `net.Buffers` 可以把 header 和 payload 作为一段 `writev` 写给支持 scatter-gather 的连接，避免把 21 字节头和 payload 复制进同一块内存。它是否值得用必须由 benchmark 决定，且 payload 在写完成前不能被复用。  
  [net.Buffers](https://pkg.go.dev/net#Buffers)

---

## 4. 推荐集成架构

### 4.1 拓扑：C2 侧 sidecar，不是新的 Agent 传输

```text
Tox admin client
    │  Tox 1:1 friend message（E2E；可经 TCP relay，可选 Tor）
    ▼
toxbridge（独立进程，唯一持有 C2 Tox identity，Cgo/libtoxcore）
    │  mTLS + 严格 JSON，仅 loopback/管理网
    ▼
C2 internal tox ingress service
    │  身份映射、角色、去重、限速、策略
    ├── task service → SQLite tasks/task_assignments → Hub → Agent（TLS 1.3 + ATM2）
    ├── propagation job service → policy → SQLite → mTLS Worker
    └── audit/metrics
```

- 这是**控制入口**，不是新的 Agent 数据面。不要改动 `cmd/agent` 的 TLS pin、HMAC 注册、ATM2 或任务执行器。
- 这不能消除 C2 这个中心点。它只把运维入口换成一个能在 DHT 中找人的 Tox 身份；C2 仍然是 bot 的汇聚点。若将来要真正去掉中心，需要给 Agent 实现 Tox 好友连接、离线态和任务分片，那是另一个项目，且会改变故障语义。
- sidecar 崩溃不应杀死 C2；C2 崩溃时 sidecar 最多在内存里缓存极少事件，不应本地落任务。两者由 systemd/Windows Service 监督，sidecar 重连后重新同步身份/好友，不重放旧命令。

### 4.2 cgo 边界与可选构建

建议目录（实现阶段再创建，当前不存在）：

```text
cmd/toxbridge/          # 仅此目录 import go-toxcore-c
  main.go               # 默认构建中的 CLI/配置校验/运行入口
  cgo_tox.go            # //go:build toxbridge && cgo
  identity.go           # 原子读写 savedata，0600
  bridge.go             # 有界入/出队列、mTLS 客户端、重试
internal/toxingress/    # 纯 Go：事件协议、校验、调用应用服务
internal/control/       # 从 API handler 抽出的 Task/Job 应用服务
```

- 只有在 `-tags toxbridge` 且 `CGO_ENABLED=1` 时才编译 libtoxcore 绑定；根模块的普通 `go test ./...`、`go build ./...`、Agent 矩阵构建必须继续不需要 C 库。若要更强的隔离，把 sidecar 作为独立 Go module；但它需要引用 C2 的应用包时，独立 module 反而会复制类型，建议先用标签隔离，等接口稳定再拆。
- sidecar 只支持 `linux/amd64` 起步，Windows `amd64` 需单独准备预编译 c-toxcore/libsodium 并验证 cgo 交叉链；不要把它加入现有 MIPS/ARM 发布矩阵。纯 Go 主程序仍按现有矩阵构建。
- 一个 sidecar 进程只创建一个 `Tox*`。所有 `tox_iterate`/回调/发送都在同一个事件循环 goroutine 串行执行（即使新绑定声称内部加锁，串行化能让回调和状态机更可推理）。回调里把 C 字节复制成 Go `[]byte` 后立刻返回，绝不能保留 C 指针、不能做 HTTP/DB、不能阻塞在 stdout。
- 事件循环和 C2 HTTP 之间使用固定工作池 + 有界 channel：建议先做 1 个入站队列、2–4 个处理 worker、1 个出站队列；队列满时对管理员返回 `busy` 并审计/计数，不能无限 `go func`，也不能阻塞 libtoxcore 的 `iterate`。这直接对应 Atomic Hub 已采用的“有界 + 非阻塞 + 满则关/拒”模式（`A:internal/hub/hub.go:73-90`），不要走回 ToxNetV2 的同步回调。

### 4.3 sidecar ↔ C2 的接口与 Go 契约

不要把 Tox 事件直接写 SQLite，也不要让 sidecar 自己判管理员角色。C2 应把现有 HTTP handler 背后的任务/Job 逻辑抽成不依赖 `http.Request` 的应用服务，再让 sidecar 通过专用 mTLS 入口调用。伪代码契约如下（仅设计，不是已实现代码）：

```go
// internal/toxingress
type Event struct {
    BridgeID        string
    EventSeq        uint64
    SenderPublicKey [32]byte  // 来自 Tox 连接，不从正文解析
    ReceivedAt      time.Time
    RequestID       string    // 变更型命令必须提供
    Body            []byte
}

type Receipt struct {
    Accepted  bool
    RequestID string
    TaskIDs   []string
    JobIDs    []string
    Code      string
    Message   string
}

type Handler interface {
    HandleToxEvent(context.Context, Event) (Receipt, error)
}
```

- 传输建议：sidecar 主动 `POST /internal/tox/v1/event` 到 C2 的专用 mTLS listener，C2 同步返回 `Receipt`。不要把该 listener 与公网 API 端口复用，也不要用普通 API Bearer Token 代表管理员（否则所有 Tox 管理员共享一个 token 身份，审计和幂等命名空间都会丢失）。专用入口只接受由 `labcert`/CA 签发的 sidecar 客户端证书，CN 绑定 `bridge_id`。
- 请求体用严格 JSON，未知字段拒绝，body 上限建议 2 KiB、信封内容上限 1 KiB；响应只回 `Receipt`，不回完整任务输出。Tox 单条消息上限 1372 字节，超过上限的请求直接拒绝，不做隐式分片/重组。
- `SenderPublicKey` 由 sidecar 在 libtoxcore callback 中从 `FriendGetPublicKey` 取得并传给 C2。sidecar 是“已经认证的本地观察者”，不是最终权限主体；C2 必须按数据库中的映射、禁用状态和角色重新判定，不能相信正文里的 `actor`、`role` 或 `to` 字段。
- C2 的命令处理应返回稳定的错误码（`denied_unknown_sender`、`denied_disabled`、`invalid_body`、`unsupported_command`、`rate_limited`、`queue_busy`、`idempotency_conflict`），便于管理员从 Tox 收到短响应并写审计。

### 4.4 身份、好友、角色与审计

建议新增最小数据模型（迁移编号以仓库当前最新为准；不要在报告阶段直接改 schema）：

```sql
-- 现有 users 仍是角色/禁用状态的唯一事实来源
CREATE TABLE tox_principals (
  tox_public_key  BLOB NOT NULL PRIMARY KEY, -- 32 bytes, 不做前缀匹配
  actor_username  TEXT NOT NULL REFERENCES users(username),
  enabled         INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL,
  last_seen_at    INTEGER
);

CREATE TABLE tox_command_receipts (
  sender_key      BLOB NOT NULL,
  request_id      TEXT NOT NULL,
  body_sha256     BLOB NOT NULL,
  received_at     INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  status          TEXT NOT NULL,
  receipt_json    TEXT NOT NULL,
  PRIMARY KEY (sender_key, request_id)
);
```

- **Tox 公钥是主体，不是 friend number。** friend number 会随好友列表/保存状态变化；必须用 32 字节公钥查询 `tox_principals`，再取 `users` 的角色和 disabled。未知公钥不发管理响应、不入队、不自动加好友；最多返回固定拒绝并做限速计数。
- **好友请求**：sidecar 收到请求只发 `friend_request` 事件给 C2；C2 查到已 provision、enabled 的主体后才回 `accept`，worker 再把“添加该好友”的命令放回事件循环，由事件循环调用 `FriendAddNorequest`。未知请求不得进入 friend 列表。C2 自己也是管理员侧好友关系的一端，不能为省事把“C2 自动接受所有请求”搬过来。
- **角色**：Tox 只提供认证；授权继续由 `users.role`/scope 决定。建议 `viewer` 仅 `list/stats/help`，`operator` 可创建预先批准的任务，`admin` 才能管理身份/危险任务。不要依据 Tox 昵称或 status message 判角色、OS 或在线状态。
- **幂等/重放**：变更型命令必须带 1–128 字符的 `request_id`；C2 以 `(sender_key, request_id)` 为唯一键，先查/插入 claim，再在同一事务中创建任务/Job，重复请求只回放原 `receipt_json`。同一个 `request_id` 对应不同 `body_sha256` 返回冲突，不执行。只读命令可无 ID，但限速。TTL 建议 5 分钟（可按 lab 配置），清理走后台 janitor。
- **审计**：复用 `audit_log` 的 actor/action/target/result/detail（`A:internal/store/schema.go:126-138`），并增加 `tox_events(bridge_id,event_seq,sender_key,message_hash,received_at,receipt_id)` 或等价的审计关联字段。至少记录完整或固定前缀公钥、bridge 实例、事件序号、请求 ID、命令类型、创建的任务/Job ID、结果码；不要记录 savedata、私钥、完整敏感 payload。
- **Tox 的身份保存**：sidecar 使用单独的 savedata 文件（例如 `secrets/toxbridge.data`），启动时若存在则必须成功加载，损坏/权限不对就拒绝启动，不能像 ToxNetV2 那样静默生成新身份。保存用同目录临时文件 + `fsync` + `rename`，权限 0600，定期备份；Tox 私钥和好友列表都属于秘密。C2 侧 Tox identity 不进入 C2 数据库。
- **结果回传**：Tox 响应只确认“C2 已接受并产生任务 ID”，不能把 `FriendSendMessage` 的返回值当成执行成功。执行状态由 `task_assignments`/`propagation_jobs` 的 ACK/租约/结果驱动（`A:internal/store/task_assignments.go:14-58,338-370`）；管理员再发 `task status <id>` 或 `job status <id>` 查询。完整输出通过现有 API/管理界面读取，Tox 只回摘要，避免 1372 字节和刷屏问题。

### 4.5 命令映射

建议只支持一套有文档的命令集，解析成 JSON 后落到既有应用服务；不再复制 ToxNetV2 的 20 个文本命令分支。

| Tox 侧命令（示例） | 映射到 Atomic | 权限与限制 |
|---|---|---|
| `help`、`stats` | 静态帮助；`Store`/`Hub` 指标摘要 | 任何已认证主体；只读 |
| `list`、`agents` | `Hub` 在线会话 + `agents` 表；OS/arch 用 HELLO 存储值 | viewer 起；分页/条数上限，不使用 status message |
| `task status <id>`、`job status <id>` | `GetTask`/`GetPropagationJob` | 只读；只允许查询自己创建的或角色允许的对象 |
| `task create <agent> <type> <json-payload>` | `CreateTaskWithAssignments` + 现有 Caps 校验 | operator；类型必须在 Tox 专属白名单内；禁止 raw shell |
| `task broadcast <type> <json-payload>` | `target_selector=all`，按当前已知 Agent 生成 assignments | operator/admin；默认只允许低风险类型；批量租约需先优化 |
| `job create <json>` | `handleCreatePropagationJob` 背后的应用服务 | admin；强制 C2 `lab.policy`、目标数量、并发/时长上限 |
| `job cancel <id>` | 若现有取消能力已实现则映射；否则不要新增假命令 | 需要 job 状态机支持；一期可省略 |
| `startscan` / `stopscan` | 不映射到自复制；如需要，映射为 scope 内的 propagation job | 需要明确目标 CIDR 与授权，不得随机公网扫描 |
| `vse/raknet/...` 等攻击命令 | 不直接映射；如启用只能作为 `attack` 任务的受策略约束入口 | 需要 server-side Scope 校验；默认不开放给 Tox |
| `brick`、`startkiller/locker`、ransom 相关 | 不实现 | 没有等价能力，且与集成目标无关 |

`exec` 这个名字容易让人以为是 shell。建议改名为 `task create`，并在帮助文本中明确“参数是任务类型与 JSON，不是 shell 命令”。确实需要普通命令时，使用专门的、已审计的确定性任务类型，而不是把自由文本传进 `popen`。

### 4.6 Scope 与安全边界：Tox 不能成为旁路

Atomic 目前最有价值的安全属性是 fail-closed Scope：`NewScope` 空允许列表拒绝全部，`CheckAddr` 只接受 IP 字面量，`A:internal/propagation/scope.go:16-70`；C2 已经在启动时把 `lab.*` 编译为 Policy 并挂给 API（`A:cmd/c2/main.go:108-122`）。但 Tox 入口若只调用“创建任务”，会绕过现有只对 propagation Job 生效的约束：

- `A:internal/api/api.go:403-410` 的 `allowedTaskTypes` 包含 `attack` 以及多种 post-exploit 类型；`handleCreateTask` 只校验类型、JSON、priority/TTL，并不校验 `attack` payload 中的网络范围（`A:internal/api/api.go:423-451`）。
- `attackTask` 从任务 payload 读取 `allowed_cidrs`/`protected_ips` 并自行构造 Scope（`A:internal/agent/postexploit.go:650-681`）。这意味着有 `write`/Tox operator 权限的人可以指定“自己的 Scope”。在授权实验室里这可能是管理员能力，但它不符合“C2 Policy 是最终约束”的方向，至少不能让 Tox 入口把这个能力默认为开放。

因此，开放 Tox 任务入口前应做以下之一（推荐同时做）：

1. **把网络/类型策略下沉到任务应用服务**：对 `attack` 等带网络目标的类型，C2 用 `cfg.Lab` 的 Scope 校验 payload 的目标、端口、速率、`max_requests`、时长；payload 只能缩小范围，不能扩大。不能验证就拒绝，而不是交给 Agent 自证。
2. **Tox 默认命令白名单**：一期只开放 `help/stats/list/task status/noop/ping/telemetry` 等低风险或只读命令；`attack`、`ransom_*`、`local_privesc_run`、`update` 等需要显式配置和更高角色，默认不出现在 Tox 帮助文本里。
3. **限速与容量**：按 Tox 公钥做命令/秒和突发额度，全局并发事件上限、最大在途任务数、每命令最大目标和 payload 大小；达到上限返回忙并记账，不排队无限增长。
4. **确认机制**：高风险任务必须带 `request_id`、明确 task type，并要求回显 `confirm` 或两次确认；但确认不能替代服务端 Scope 校验。

### 4.7 主流程与异常路径

1. 管理员通过 Tox 客户端向 C2 发 1:1 消息。Tox 完成身份认证/加密；sidecar 的 `friend_message` 回调只复制 message 字节并投递到有界 `inbound` 队列。
2. worker 取得 `(SenderPublicKey, message)`，生成/读取 `request_id`，通过专用 mTLS 向 C2 `HandleToxEvent`。C2 查 `tox_principals`（禁用/角色）、校验大小/速率/命令白名单、查 receipt 幂等键。
3. 若是变更命令：C2 在事务中占位 receipt、调用任务/Job 应用服务创建记录（策略校验先于落库），返回 `accepted + IDs`。若是只读：直接查询并返回摘要。
4. sidecar 收到响应后，由出站 worker 把响应放入 `outbound` 队列，再由事件循环调用 `FriendSendMessage` 发回给原 sender。发送失败不撤销 C2 已接受的任务；管理员可按 `request_id` 或 task ID 查询，避免“网络超时但任务已执行”造成误解。
5. 执行仍由现有 Agent/Worker 租约链路完成；Gateway 收到结果写 assignments，Tox 只能看到状态摘要。全程使用现有审计、metrics；sidecar 的发送失败、C2 拒绝、队列满都要计数。

异常路径必须明确：Tox 离线时消息不会进入 C2（Tox 好友消息不保证离线存储）；sidecar 重启不重放已接受命令；C2 不可用时 sidecar 不应落盘业务任务；超时/重复的 C2 响应由 `request_id` 幂等处理；未知 sender 被拒绝且不泄露其他管理员数据。

---

## 5. Mirai（2016）对照：可借鉴的架构与必须淘汰的设计

### 5.1 本地证据与版本

本地目录 `M:mirai-source-code-master` **没有 `.git` 目录**，因此无法从工作树核验 `jgamblin/mirai-source-code` 的具体 commit SHA。可核验的出处是 `M:ForumPost.md:1-3`：原文来自 Anna-senpai，发帖时间 2016-09-30，并链接了当时的 Hack Forums 原帖和存档；README 将该树描述为原始泄露源码的 fork。下表的行号均指这个本地树。

### 5.2 仍值得保留的架构思想

| Mirai 思想 | 源码证据 | 对 Atomic 的对应结论 |
|---|---|---|
| 扫描器与 loader 解耦：bot 扫描成功后把 `ip:port user:pass` 结果发给采集端，loader 从 stdin 接收结构化记录再处置 | `M:mirai/bot/scanner.c:612` 调用 `report_working`；`M:mirai/tools/scanListen.go:27-79` 按长度字段读取并输出；`M:loader/src/main.c:61-85` 读取、解析、入队 | Atomic 已有 `propagator-worker` → mTLS RPC → Job/资产/发现的分离，且带租约与签名制品。**保留“发现—投递分离”，不要采用 Mirai 的明文长度协议和全局凭据记录** |
| CNC 维护一个集中会话表，按来源/版本做统计、按类别向 bot 分发 | `M:mirai/cnc/clientList.go:16-27,61-64,94-112`；`M:mirai/cnc/bot.go:8-13` | Atomic Hub 以 `agent_id` 为键并已有非阻塞有界队列；这个方向更好。不要移植 Mirai 的 `QueueBuf` 直接阻塞写（`M:mirai/cnc/bot.go:35-36`），否则慢 bot 会拖死分发协程 |
| 服务端有目标白名单、用户时长/冷却/并发配额和历史记录 | `M:mirai/cnc/database.go:60-97`（白名单匹配）、`:99-129`（duration/cooldown/history） | 白名单/配额的思想对应 Atomic 的 Scope/Policy 和 audit；若要做“每操作员预算”，应放在 C2 应用服务和数据库事务中，而不是塞回 Agent |
| bot 与管理员用不同的消息头，CNC 做连接分类 | `M:mirai/cnc/main.go:52-85` | 只说明“入口分流”有价值；Atomic 用独立 TLS 端口/认证和 mTLS RPC 已实现更清晰的隔离 |

### 5.3 过时或不安全、不应复刻的部分

- **硬编码控制端和 loader 地址。** Mirai 的表把 CNC 域名/端口编码进静态表（`M:mirai/bot/table.c:16-22`，`M:mirai/bot/main.c:362-377` 解析），loader 的 wget/tftp 主机直接写死为 `100.200.100.100`（`M:loader/src/main.c:53`）。这些是 2016 年的部署常量，不是可配置的 lab 设计；更换基础设施必须重编译/重新分发，且硬编码公网 IP 不可移植。
- **自定义混淆不是安全机制。** `M:mirai/bot/table.c:13` 使用固定 `table_key = 0xdeadbeef` 做字符串异或，密钥就在二进制里；它只对抗简单 `strings`，不提供认证、完整性或保密。Atomic 的 Ed25519 签名、TLS pin、SHA-256 制品校验应当保留。
- **明文管理面和嵌入式默认口令。** Mirai CNC 直接监听 `0.0.0.0:23` 和 `:101`（`M:mirai/cnc/main.go:18-29`），数据库用户名/密码写死在源码（`:10-16`），会话协议没有 TLS/mTLS/HMAC。管理员口令、bot 注册和 API 都暴露在明文协议上。Atomic 的 TLS 1.3、Bearer hash、mTLS 和审计不能为了兼容而回退。
- **默认凭据列表与随机公网扫描。** 扫描器内置大量默认用户名/口令（`M:mirai/bot/scanner.c:124-185`），`get_random_ip` 生成随机公网目标（`:213,674-705`），loader 对收到的目标直接探测/投递。对一个要求 fail-closed Scope 的实验室框架，这种“默认扫全网 + 默认口令尝试”既不可复现也不可审计，不能因为“历史著名”而纳入。Atomic 应继续使用显式 CIDR、凭据策略、尝试上限和隔离 VM。
- **已知漏洞与静态 payload。** Mirai 的 IoT 利用和 dropper 都绑定 2016 年的设备固件/默认口令，随时间迅速失效；它们没有 Check-only、指纹置信度、回滚或制品签名。将它们移植为 Atomic 插件时只能作为“明确标注、手工启用、scope 受限的漏洞研究模块”，不能接入自复制默认流程。
- **会话分发实现并非高性能范式。** `ClientList.QueueBuf` 直接对连接调用阻塞 `Write`（`M:mirai/cnc/bot.go:35-36`），`worker` 逐 bot 写（`M:mirai/cnc/clientList.go:94-112`）；一个慢/半关闭 bot 就能拖住整个分发循环。Atomic 的 Hub 用 `select` + 有界 channel + `Close/QueueFull`（`A:internal/hub/hub.go:73-90`，写出侧见 `A:internal/gateway/gateway.go:365-381`）更适合作为基线。

**结论**：Mirai 对 Atomic 的正向价值主要是“扫描/投递职责分离、集中会话账本、服务端预算”这些已被 Atomic 以更现代方式实现的概念；其硬编码、明文、默认口令、随机公网扫描和旧 CVE 依赖都应列为反例，不能作为集成目标。

---

## 6. Atomic-Lab 的具体优化清单（P0/P1/P2）

> P0 = 开放 Tox 入口前的正确性/边界前置；P1 = 对真实批量任务或诊断有显著收益；P2 = 需要基准或长期维护的优化。风险按“引入回归/迁移难度”估计，均为实现前设计判断，未运行基准。

### P0：先修边界，再谈吞吐

| 编号 | 问题与证据 | 建议 | 预期影响 / 风险 |
|---|---|---|---|
| P0-1 | Tox 入口若直接映射到任务创建，可能继承 `attack` 任务的可自定义 Scope：类型在 `A:internal/api/api.go:403-410` 被允许，payload 的 `allowed_cidrs` 在 `A:internal/agent/postexploit.go:650-681` 才被读取；任务创建阶段没有按 `cfg.Lab` 复核 | 抽出统一任务/Job 应用服务；在落库前，对带网络目标的类型用 `C2 lab.policy` 校验 payload 目标/速率/时长，payload 只能缩小范围；Tox 一期仅开放低风险白名单 | 直接消除新的旁路；风险在 `attack` 既有调用者的兼容，需为合法 payload 加回归 |
| P0-2 | ToxNetV2 自动加好友/按后缀回传/所有 friend 广播会污染主体与审计（`T:main.go:24-37,1329-1330`、`T:net/admin.go:265-328,366-391`） | 新入口只接受 `tox_principals` 中 enabled 公钥；一次消息从实际 sender 取身份，不使用正文的 key/nickname；broadcast 只对 Agent 列表生成 assignment，不向所有 Tox 好友发送 | 防止冒充、误发、身份混淆；风险低，主要是 provisioning 流程要配套 |
| P0-3 | 复制 ToxNetV2 的 Cgo 依赖会让 C2/Agent 失去纯 Go 交叉构建，并把 libtoxcore 内存风险带进 C2 进程 | 只做独立 `toxbridge` sidecar；核心默认 `CGO_ENABLED=0`；版本锁到 c-toxcore >=0.2.23（建议 0.2.25）并做 SBOM/版本自检；不把 ToxAV/group API 放进构建的必要依赖面 | 把 C 崩溃/解析风险隔离到进程外；风险是 sidecar 运维复杂度，需 supervisor 和 mTLS |
| P0-4 | `T:payloads/linux.go:1136-1151` 不保存 bot identity；`A` 的任务结果/审计如果与 Tox 事件无 request ID 关联，会出现“发了但不知道是否执行” | identity 0600 原子保存、损坏拒绝启动；变更命令必须 request_id + receipt 唯一键；Tox 只返回受理回执，执行结果由 assignment 状态驱动 | 让身份与结果语义可恢复；风险是标准 Tox 客户端发送 JSON 的操作体验，需提供小 CLI |

### P1：批量与控制面热路径

| 编号 | 问题与证据 | 建议 | 预期影响 / 风险 |
|---|---|---|---|
| P1-1 | **广播任务产生 O(N) 个事务。** `A:internal/api/api.go:503-524` 对每个在线 target 调用 `LeaseTaskAssignments`，每个调用都 `BeginTx` 并先执行 `expireAndRequeueTx`（`A:internal/store/task_assignments.go:338-370`）。默认 `MaxAgents=1000` 时，一次 `target_selector=all` 最坏约 1000 次写事务，且每次都做同一轮过期清理 | 增加批量租约/批量发送方法，在一个事务中按 agent 分组选中/更新 pending assignments，再逐个 enqueue；或者在创建时可选择不立即 lease，让 Agent 下一次 poll 领取（改变延迟语义，需显式开关）。保留每 Agent 独立 lease/attempt | 把 N 次 commit 降为 1 次，减少单连接/磁盘同步压力；风险是 SQL 复杂度和锁持有时间，需按每批大小分块并测延迟 |
| P1-2 | **读接口执行写事务。** `handleListTasks` 和 `handleGetTask` 都调用 `RequeueExpiredTaskAssignments`（`A:internal/api/api.go:545,564`），而该函数无条件 `BeginTx`/commit（`A:internal/store/task_assignments.go:318-336`）。Tox 的 `list/task status` 会放大这个读路径 | 把过期回收移到专用 reaper（固定 interval + 上限）或只在 lease/poll/register 的写路径执行；GET 接口只读并返回当前状态。reaper 记录扫到的数量/耗时 | 每次 GET 从“写事务”变“读查询”，显著降低 WAL 写入、锁和 checkpoint 压力；风险低，注意回收延迟可控（给出 TTL + interval 上界） |
| P1-3 | 新链路若在回调里同步调用 C2，Tox iterate 会被数据库/网络延迟拖住；ToxNetV2 正是直接回调处理（`T:main.go:39-1332`） | sidecar 用有界 `inbound/outbound` 队列和固定 worker 池；队列满快速返回忙；用 context 截止时间限制 C2 调用；不要把同一请求的 DB 写入分散在多个 goroutine | 保持 Tox 心跳/onion 查询不被业务阻塞；风险是队列满时命令被拒，需给管理员明确错误码和指标 |
| P1-4 | 当前没有运行时 profile，无法判断是 Tox/Cgo、SQLite 还是 Hub 在压力下成为瓶颈 | 加**默认关闭、仅 loopback** 的 pprof 监听（或受 admin 认证保护的 `/debug/pprof`），采集一次 30s CPU + heap + block profile；同时给 sidecar 队列深度/失败原因、C2 写事务耗时加计数 | 不改变默认运行路径即可定位真实热点；风险是误暴露 profile 端口，必须仅 loopback/独立管理网并禁止公网绑定 |

### P2：有基准再做的优化

| 编号 | 问题与证据 | 建议 | 预期影响 / 风险 |
|---|---|---|---|
| P2-1 | 每个成功的幂等 POST 之后都执行 `CleanupIdempotency`（`A:internal/api/api_idempotency.go:150-154`），对一个写热点额外产生一次删除事务 | 改成定时 janitor 或按低概率采样，不在请求关键路径做清理 | 减少每次创建的附带写入；风险是过期记录短期增加，需指标与上限 |
| P2-2 | `MarshalBinary` 分配 `21+len(payload)` 并复制 payload，`WriteFrame` 再循环写（`A:internal/protocol/frame.go:133-171`） | benchmark 后使用栈上 `[21]byte` header + `net.Buffers{header,payload}` 或 `writev`，仅在 TCP/Unix 连接有效；不要池化还是借用的 payload，除非有明确生命周期/引用计数 | 高频小帧减少一次分配/复制；吞吐收益未测，错误实现可能引入短写/生命周期 bug，故放 P2 |
| P2-3 | 需要在 Tox 侧回传结果时，若把完整 1 MiB 输出分片发送会超 1372 字节并刷屏 | 只回摘要、状态、任务 ID、最多 N 条错误；完整结果继续走现有 API/Admin；分页查询而非 Tox 流式回传 | 保护 Tox 事件循环和好友消息队列；实现风险低，需先明确摘要字段 |
| P2-4 | 把审计/遥测/幂等清理等多条写合并成大批事务可能减少提交次数，但现有多步任务创建已用事务（`A:internal/store/task_assignments.go:98-131`） | 不合并任务、租约、回执、分配等需要“先持久化再确认”的写；只对可丢的审计/遥测做批量或异步队列，并保持有界 | 避免为了吞吐牺牲崩溃后的任务正确性；风险主要是审计延迟/丢失语义，需明确 SLA |

### P1-1/P1-2 的验收建议

- 构造 1000 个在线 Agent、一次 `target_selector=all` 的低风险任务：统计 SQLite 事务数/耗时，期望从 O(1000) 降到 O(1) 或受控的 O(1000/batch)；每个 Agent 仍只有一个 active lease。
- 连续请求 `GET /tasks` 1000 次且无过期租约：期望不产生任何写事务（通过 SQLite trace/counter 验证）；有过期租约时由 reaper 在配置窗口内回收。
- 超过队列上限时 Tox 返回 `queue_busy`，C2 中没有未受限 goroutine 增长，sidecar 心跳仍继续。
- 失败注入：C2 在 receipt 占位后、任务创建事务提交前崩溃，重试不得产生重复任务；Tox 消息重复投递只返回同一 receipt。

---

## 7. 分阶段落地顺序

1. **基线/供应链**：在独立分支锁定 c-toxcore 安全版本和新版 Go 绑定，产出 Linux/amd64 可复现 sidecar 构建、版本自检和许可证清单；核心构建继续 `CGO_ENABLED=0`。
2. **纯 Go 内部接口**：抽出任务/Job 应用服务，定义 `ToxIngress`/receipt/identity mapping；实现默认拒绝的 Tox 事件校验和单测。此时还没有任何生产命令开放。
3. **sidecar 最小闭环**：单 Tox 实例、有界队列、mTLS event POST、savedata 原子持久化、已 provision 好友的请求确认；只开放 `help/stats/list/task status`。
4. **受控变更**：开放白名单低风险 `task create/ broadcast`，接入 request_id、幂等、角色和审计；随后按 P1 优化批量租约/读路径 sweep。
5. **高风险管理**：只在完成任务级 Scope 校验、权限分级、确认和测试后，考虑 `attack`/update 等；默认继续不开放 Tox 自复制/破坏性命令。
6. **性能验证**：先 pprof/事务计数，再决定 protocol framing 和 SQLite batching；不要在链路未通时做微优化。

**交付门禁**：Tox 入口不得改变 Agent/Worker 的认证与租约协议；未知 sender 零副作用；raw shell 零路径；任何任务/Job 的目标范围都能在 C2 服务端找到校验点；sidecar 不可用时 C2 其余服务正常；所有新增行为有审计和至少一个失败注入测试。

---

## 8. 明确不移植清单

- `T:payloads/linux.go` 的 C 侧 `popen` 命令执行、brick/killer/locker/ransom 模块。
- `T:payloads/selfrep.go` 的随机公网扫描、硬编码 dropper、IoT 漏洞批处理。
- `T:payloads/*.go` 中与 Atomic 现有 `internal/stress` 重复的原始 flood 实现；剩余协议形状如需补充，改为 Go 模板 + Scope/限速/测试，而不是 C 代码。
- `T:payloads/linux.go:606-653` 的 cron/rc.local/systemd 安装逻辑；保留并扩展 `A:internal/persist`。
- `T:tor.sh` 的全局 iptables/Tor 配置和“全流量匿名”声明；若需 Tor，按 TCP-only + 显式代理 + 泄漏测试单独设计。
- `T:net/init.go` 的失败继续/只取第一个 bootstrap/共用 TCP 端口逻辑。
- `T:net/admin.go` 的后缀公钥回传、status message 判平台、广播包含管理员。
- `T:go.mod` 的旧绑定 pin；重新评估/锁定依赖。
- Mirai 的明文 CNC 协议、硬编码地址/口令、默认凭据矩阵和随机公网扫描。

---

## 9. 研究限制与待验证项

- 本报告是源码/文档研究，没有在 Linux CGO 环境实际构建 ToxNetV2 或 `toxbridge`，因此没有给吞吐数字；P1-1/P1-2 的收益应在实现后用事务计数和 pprof 验证。
- c-toxcore 版本/绑定组合必须实际编译验证；新绑定 master 的 API 与 ToxNetV2 代码不保证源码兼容，不能只根据 tag 名判断。
- 纯 Go toxcore 的互操作性、扩展默认关闭后的行为和安全审计未验证，本报告只建议作为隔离 PoC。
- 外部链接会随上游更新变化；本报告已列出实际抓取的 URL。Mirai 本地树没有 `.git`，因此无法给出可复核的 commit SHA。

---

## Sources

**本地仓库（仓库相对路径）**

- `atomic-lab-main/go.mod:1-21`（Go 版本、纯 Go 依赖）
- `atomic-lab-main/README.md:51-79,100-146`（控制面、任务/传播能力概述；具体以代码为准）
- `atomic-lab-main/docs/PROTOCOL.md:21-55,134-163`（ATM2、租约协议）
- `atomic-lab-main/internal/hub/hub.go:37-45,73-90,220-238`
- `atomic-lab-main/internal/protocol/frame.go:12-22,133-171`
- `atomic-lab-main/internal/store/task_assignments.go:74-132,318-370`
- `atomic-lab-main/internal/api/api.go:403-451,503-524,533-565`
- `atomic-lab-main/internal/api/api_idempotency.go:150-154`
- `atomic-lab-main/internal/agent/postexploit.go:103-150,650-688`
- `atomic-lab-main/internal/persist/persist.go:62-76,240-315`
- `atomic-lab-main/internal/stress/protocol_floods.go:15-75,89-191`
- `ToxNetV2-main/README.md:17-28,190-205,319-369,433-434`
- `ToxNetV2-main/net/init.go:20-38,60-103`
- `ToxNetV2-main/main.go:24-59,39-1332,1329-1339`
- `ToxNetV2-main/net/admin.go:92-140,198-245,247-328,366-391`
- `ToxNetV2-main/payloads/linux.go:606-653,675-681,1092-1108,1123-1125,1136-1151`
- `ToxNetV2-main/payloads/selfrep.go:28,283-348`
- `ToxNetV2-main/tor.sh:97-109,209-219`
- `ToxNetV2-main/build.sh:23-55`、`ToxNetV2-main/go.mod:1-11`
- `mirai-source-code-master/ForumPost.md:1-3`
- `mirai-source-code-master/mirai/bot/scanner.c:124-185,612`
- `mirai-source-code-master/mirai/tools/scanListen.go:27-79`
- `mirai-source-code-master/loader/src/main.c:53,61-85`
- `mirai-source-code-master/mirai/cnc/clientList.go:16-27,61-64,94-112`
- `mirai-source-code-master/mirai/cnc/bot.go:8-13,35-36`
- `mirai-source-code-master/mirai/cnc/database.go:60-97,99-129`
- `mirai-source-code-master/mirai/cnc/main.go:10-29,52-85`
- `mirai-source-code-master/mirai/bot/table.c:13,16-22`
- `mirai-source-code-master/mirai/bot/main.c:362-377`

**实际抓取/检索到的上游资料**

- TokTok Tox Reference：<https://raw.githubusercontent.com/TokTok/spec/master/spec.md>
- Tox FAQ：<https://tox.chat/faq.html>
- c-toxcore v0.2.22 `tox.h`：<https://raw.githubusercontent.com/TokTok/c-toxcore/v0.2.22/toxcore/tox.h>
- c-toxcore CHANGELOG：<https://raw.githubusercontent.com/TokTok/c-toxcore/master/CHANGELOG.md>
- GHSA-42vg-9mg3-399f：<https://github.com/TokTok/c-toxcore/security/advisories/GHSA-42vg-9mg3-399f>；API JSON：<https://api.github.com/repos/TokTok/c-toxcore/security-advisories/GHSA-42vg-9mg3-399f>
- CVE-2021-44847：<https://security-tracker.debian.org/tracker/CVE-2021-44847>
- go-toxcore-c：<https://github.com/TokTok/go-toxcore-c>
- go-toxcore-c commits/tags：<https://api.github.com/repos/TokTok/go-toxcore-c/commits?per_page=5>、<https://api.github.com/repos/TokTok/go-toxcore-c/tags?per_page=10>
- go-toxcore-c issue #48（交叉编译限制）：<https://github.com/TokTok/go-toxcore-c/issues/48>
- 纯 Go toxcore：<https://github.com/opd-ai/toxcore>、<https://raw.githubusercontent.com/opd-ai/toxcore/main/README.md>、<https://api.github.com/repos/opd-ai/toxcore>
- Tox over Tor wiki：<https://wiki.tox.chat/users/tox_over_tor_tot>
- opd-ai Tor transport 限制：<https://raw.githubusercontent.com/opd-ai/toxcore/main/docs/TOR_TRANSPORT.md>
- tox-bootstrapd README/配置：<https://raw.githubusercontent.com/TokTok/c-toxcore/master/other/bootstrap_daemon/README.md>、<https://raw.githubusercontent.com/TokTok/c-toxcore/master/other/bootstrap_daemon/tox-bootstrapd.conf>
- Go pprof：<https://pkg.go.dev/net/http/pprof>
- SQLite WAL：<https://www.sqlite.org/wal.html>
- Go net.Buffers：<https://pkg.go.dev/net#Buffers>
