# Atomic-Lab 容量型与状态耗尽型 DDoS 向量调研

> **用途与边界**：本文只服务于 `atomic-lab` 在**授权、隔离的实验室**中补强压力测试与防御验证能力。调研过程只静态阅读仓库、查询公开资料，**没有运行压测程序，也没有向任何公网或局域网目标发包**。本文不提供反射器清单、伪造源地址的实现、可直接用于公网攻击的脚本或放大配置，也不记录任何实验室 token。

- 调研日期：2027-01-01（资料检索日；重点覆盖 2024–2026 年公开资料）
- 代码基线：`Y:\do\atomic-lab` 当前工作树
- 核心代码：`internal/stress/*.go` 全部 11 个文件、`cmd/stress/main.go`、`internal/agent/postexploit.go` 的 `attackTask`、`internal/propagation/scope.go`
- 文档：`README.md` / `README.zh-CN.md` 的 stress 表、`docs/TOXNET-V2-INTEGRATION.md`、`docs/TOXNET-V2-RESEARCH.md`、`docs/ATTACK-COVERAGE.md`
- 结论口径：**12 个规范向量（另接受 2 个别名）；README 只列了 9 类**。调研新增 **48 个候选能力项**：**44 项缺失、4 项部分**；P0 4 项、P1 13 项、P2 31 项。

---

## 1. 摘要

1. **仓库现有实现是“真实源地址、直发型、带失败关闭 Scope 的压测器”，不是反射放大框架。** 12 个规范向量为 `http`、`udp`、`tcp`、`slowloris`、`slowpost`、`syn`、`dnsq`、`teamspeak`、`raknet`、`raknet-handshake`、`openvpn`、`vse`；另外 `dns`、`nxdomain` 是 `dnsq` 的别名。除 Linux 下需要 `root/CAP_NET_RAW` 的 `syn` 外，其余用普通 socket 从本机真实源地址发送。
2. **当前覆盖集中在基础洪泛、两种慢请求、随机标签 DNS 查询和游戏/VPN 固定包。** 没有反射/放大、没有源地址伪造、没有 ACK/RST/FIN/IP 分片/ICMP/GRE/ESP、没有 QUIC/DTLS/WireGuard 专用包、没有 HTTP/2/HTTP/3、没有 Minecraft 应用层登录/状态协议、没有 Slow Read、Sockstress、TCP Fast Open 或 IPv6 扩展头。
3. **“限速”是可选能力，不是默认保险。** `RateLimit` 默认 0（不限速），大于 1,000,000/s 会被静默钳到 1,000,000/s；并发上限 256、单次时长上限 5 分钟、尝试上限 10,000,000。这些上限只约束“尝试次数/协程/hold 连接数”，不约束实际带宽、应答流量或每条 TCP 连接产生的服务端代价。
4. **README 过期。** 主 README 只列 9 类，遗漏 `slowloris`、`slowpost`、`raknet-handshake`；`docs/TOXNET-V2-INTEGRATION.md` 只列 4 个协议向量；`docs/research/GITHUB-DDOS-TOOLS.md` 还写着 slowpost 未实现。`docs/ATTACK-COVERAGE.md:18` 与 `cmd/stress/main.go:34` 才是 12 个规范名的完整列表。
5. **外部趋势不是“更多高倍率 UDP 反射”，而是直接型多向量、地毯式轰炸和应用层协议耗尽并存。** 2025 年 Aisuru/TurboMirai 以百万级受控设备产生 29.7 Tbps / 14.1 Bpps 级事件，Cloudflare 将其 29.7 Tbps 峰值描述为 UDP carpet-bombing，平均每秒轰炸约 1.5 万个目的端口；NETSCOUT 报告其保留了 UDP、TCP、GRE 等直接路径能力。与此同时，反射类仍以 DNS/CLDAP 等老载体为主，新披露的更多是配置/实现相关的低倍率或跨协议滥用。
6. **2024–2026 值得注意的新增项**：CUPS `CVE-2024-47850`（Akamai 估计平均约 104–600×，属于 UDP 触发后跨协议 TCP 连接放大，不是传统 IP 源伪造）、SoftEther L2TP `CVE-2024-38520`（约 2.75×）、fastd `CVE-2025-24356`（含 IP/UDP 头约 12–13×）、RustDesk hbbs `CVE-2026-30784`（未授权 UDP punch-hole 的反射/放大滥用；**未确立为高倍率**）。HTTP/2 方面有 2023 Rapid Reset、2024 CONTINUATION flood、2025 MadeYouReset `CVE-2025-8671`。
7. **建议的 P0（4 项）**：
   - **A02 DNS 水刑/随机子域增强**：在现有 `dnsq` 上增加“固定受害域名后缀 + 随机标签 + EDNS0”模式，目标指向隔离的递归/权威 mock，补齐当前“只有随机根标签、没有受害 zone”的缺口。
   - **B01 TCP ACK 标志洪泛（真实源、raw Linux）**：与现有 `syn` 共用受限 raw 引擎，补齐状态表查找型向量；RST/FIN 作为同一 raw 引擎的 P1 扩展。
   - **B04 已建立连接的持续数据/stomp 流**：现有 `tcp` 每连只写一次即关闭；新增持续写入/重复载荷的 stream 模式，成本低、纯 Go，对测试应用 worker/缓冲耗尽很有效。
   - **C09 Slow Read**：慢读响应，与 Slowloris（慢头发送）和 Slow POST（慢体发送）互补，纯 Go、无需 raw。
8. **反射/放大不建议进入默认可执行路径。** 它们需要伪造源地址和/或第三方开放服务，与仓库现有“目标必须在 Scope 内、真实源地址”模型冲突。本文只建议对其中可直发验证的协议（SSDP、CoAP、WS-Discovery、DNS 等）做**回环 mock 的解析/限速/检测回归**，不实现反射调度、放大器发现或响应回打。

---

## 2. 调研方法与证据分级

- **L1 一手规范/公告**：IETF RFC、CISA 公告、NVD/CVE 记录、厂商安全公告、USENIX 论文、维护者发布说明。用于协议机制、默认端口、补丁状态、放大倍数原始口径。
- **L2 厂商研究/测量报告**：Cloudflare、Akamai、NETSCOUT、Shadowserver、Microsoft、AWS、Imperva。用于在野观察、配置相关倍数、趋势。**厂商区间不是协议常量**，本文逐项标注条件。
- **L3 工具仓库/README**：MHDDoS、UFONet、Floodles、hping3、bedflood 等。只用于“公开工具/ PoC 名称”与协议形状线索，**不把工具 README 的自述倍数当作实测事实**。
- **源码事实**：以当前工作树为准，行号在文末“仓库证据索引”。没有运行 `go test`（测试会向 loopback 发包），也没有构建或执行 `bin/stress-*`。
- **放大倍数 BAF**：按 CISA TA14-017A 的定义，BAF = 放大器返回的 **UDP 载荷字节数 / 请求的 UDP 载荷字节数**。它不是“总带宽增益”，也不包含 IP/UDP 头、重传、多响应、丢包或链路开销；不同测量口径（载荷 / 含头 / 多响应）不可直接横比。

### 2.1 分类框架

采用业界通用的四类划分，并补充“协议特性/状态耗尽”：

| 大类 | 主要耗尽对象 | 代表 | 依据 |
|---|---|---|---|
| 容量型直接洪泛 | 链路带宽、PPS、网卡/中断 | UDP flood、ICMP flood、GRE/ESP flood、IP 分片 | [Microsoft Azure 攻击类型](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks)、[AWS DDoS 弹性白皮书](https://docs.aws.amazon.com/whitepapers/latest/aws-best-practices-ddos-resiliency/aws-best-practices-ddos-resiliency.html)、[MITRE T1498.001 Direct Network Flood](https://attack.mitre.org/versions/v18/techniques/T1498/001/) |
| 协议/状态耗尽 | TCP 状态表、backlog、socket/内存、epoll/worker | SYN/ACK flood、Sockstress、小窗口、TFO 滥用、IPv6 扩展头 | [MITRE T1499.001 OS Exhaustion Flood](https://attack.mitre.org/versions/v19/techniques/T1499/001/)、[RFC 4987](https://www.rfc-editor.org/rfc/rfc4987.html) |
| 反射/放大 | 受害者链路 + 第三方开放服务 | DNS、NTP、Memcached、CLDAP、SSDP 等 | [CISA TA14-017A](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[MITRE T1498.002 Reflection Amplification](https://attack.mitre.org/versions/v18/techniques/T1498/002/) |
| 应用层/请求耗尽 | CPU、内存、数据库/后端、连接或流配额 | HTTP flood、Slowloris、RUDY、HTTP/2 Rapid Reset / CONTINUATION / MadeYouReset、DNS water torture、游戏登录/查询 | [MITRE T1499.003 Application Exhaustion Flood](https://attack.mitre.org/versions/v19/techniques/T1499/003/)、[Cloudflare 攻击覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |

Microsoft 将 Slowloris、Slow POST、Slow Read、HTTP(S) flooding 列为资源（应用）层；AWS 白皮书强调基础设施层与应用层需要不同缓解；Imperva 与 Cloudflare 也采用 L3/L4/L7 与 reflection/amplification 的划分。分类名称不统一，但机制对照关系稳定。

---

## 3. 仓库当前实际实现

### 3.1 计数与文档口径

- **规范向量 12 个**：`http`、`udp`、`tcp`、`slowloris`、`slowpost`、`syn`、`dnsq`、`teamspeak`、`raknet`、`raknet-handshake`、`openvpn`、`vse`（`vectors.go:238-263`、`cmd/stress/main.go:34`、`docs/ATTACK-COVERAGE.md:18`）。
- **别名 2 个**：`dns`、`nxdomain` → `dnsq`（`vectors.go:249`）；它们不增加独立实现。
- **README 只列 9 类**：HTTP/UDP/TCP/DNS/SYN + teamspeak/raknet/openvpn/vse，漏掉 slowloris、slowpost、raknet-handshake（`README.md:145`、`README.zh-CN.md:145`）。
- `VectorConfig.Vector` 注释（`vectors.go:21-24`）列了全部 12 个，并明确 `raknet-handshake` 是实验性的最小固定包，缺少 request2 和 MTU padding。
- `docs/TOXNET-V2-INTEGRATION.md:195-206` 只列 4 个 ToxNetV2 协议向量，漏 `raknet-handshake`；`docs/TOXNET-V2-RESEARCH.md:82-89` 与 `docs/research/GITHUB-DDOS-TOOLS.md` 的记录早于 slowpost/raknet-handshake 落地，属于历史快照。

### 3.2 通用约束（`RunVector`）

| 约束 | 默认值 | 上限/行为 |
|---|---|---|
| `Scope` | 无默认，必须非 nil | 为空返回 `ErrScopeRequired` |
| `Concurrency` | ≤0 → 16；HTTP 直接调 `Run` 时默认 10 | >256 报错；它只是 worker 数，不等于 PPS 上限 |
| `Duration` | ≤0 → 10s | >5m 报错；同时受父 `ctx` 取消 |
| `MaxRequests` | ≤0 → 100,000（HTTP 直接 `Run` 为 10,000） | >10,000,000 报错；统计“尝试/预约”，失败也计数 |
| `Timeout` | ≤0 → 3s（HTTP 直接 `Run` 为 5s） | 没有最大值校验；主要约束写/dial |
| `RateLimit` | 0 = 不限速 | >1,000,000 被**静默钳制**到 1,000,000/s；限的是全局“尝试”入口，不限制带宽或响应 |
| `ResponseTimeout` | ≤0 → 使用 `Timeout` | 仅 `ValidateResponse` 使用 |
| 非 HTTP 目标 | `Targets` 必填 | 必须是 `IP:port` 字面量；端口 1–65535；主机名拒绝；IPv4/IPv6 均可（`syn` 仅 IPv4） |
| HTTP 目标 | `URLs`（可回退到 `Targets`） | 只接受 `http`/`https`，host 必须是 IP 字面量（`Scope.CheckAddr` 拒绝域名）；重定向逐跳校验，`len(via)>=5` 即拒绝（最多跟随 4 次重定向）、拒绝 userinfo |

`Scope.Check` 实际只使用 **IP 是否在 allowed CIDR 且不在 protected 名单**；端口只做范围合法性检查，`Protocol` 字段不参与判定（`scope.go:99-105`）。因此“Scope 按协议限制”目前并不存在；不能把 `Protocol: "http"` 误读为协议白名单。

### 3.3 HTTP / UDP / TCP / 慢请求

| 向量 | 层级与目标 | 载荷构造与实际行为 | 并发、计数与限速特殊点 |
|---|---|---|---|
| `http` | L7 HTTP/1.1 over TCP；`http` 或 `https`；URL host 必须为 IP；`ForceAttemptHTTP2=false` | 方法白名单 GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH；随机 body **每次运行生成一次并复用**，仅对非 GET/HEAD 发送，0–1MiB；`Randomize` 随机 UA/Accept/Accept-Language/Cache-Control，并设置 `X-Forwarded-For`/`X-Real-IP` 为随机 `10/8`（只是 HTTP 头，不是网络源伪造）；`NoCache` 加 `Cache-Control/Pragma: no-cache`；`KeepAlive` 显式 `Connection: keep-alive` 并把响应体排空到 1MiB 以复用；默认排空 4KiB；重定向按 `len(via)>=5` 拒绝（最多跟随 4 次）且逐跳复检 | 每个 worker 循环发请求；每次尝试先过全局 limiter；统计 `Sent=Requests=尝试数`，**失败的请求也计入 Sent**（`vectors.go:222`），因此不能把 HTTP 的 Sent 当成功响应数；错误统计受 ctx 取消影响；直接在 `Run` 调用时默认并发 10、MaxRequests 10k、timeout 5s |
| `udp` | L4 UDP；IPv4/IPv6 字面量目标 | `PayloadSize`：≤0（含负数）→ 512，>65507 报错；随机载荷用 crypto/rand **每次运行生成一次并复用**；connected UDP，每 worker 每目标一条 socket，按目标轮转时重连；不读响应、不等应答 | 写成功才 `Sent++`；`Attempts` 预约时即 +1；写失败关闭重连；可选全局 RateLimit；无源端口/目的端口随机化（目标端口固定）；无分片控制 |
| `tcp` | L4 TCP；IPv4/IPv6 字面量目标 | `PayloadSize` 0–1MiB，负数/超限报错；随机载荷同样只生成一次；每次尝试建立一条**完整 OS 三次握手**的连接，成功后可选写一次载荷，然后立即 `Close`，不读响应 | `Sent` 在 dial 成功即 +1（即使后续写 payload 失败）；并发决定同时在途的 worker；每目标每次新连接；可被正常 TCP 栈、SYN cookie、accept 队列影响 |
| `slowloris` | L7 慢头；纯 TCP（不是 TLS）；任意监听 TCP 端口，常见 80/8080 | 先发不完整请求头：`GET /<n> HTTP/1.1`、Host、UA、Accept、Accept-Language、Connection: keep-alive、X-Request-Id，**没有最终空行**；之后每 3 秒追加一行 `X-Pad-*: keep-alive`；`PayloadSize` 不参与；每 worker 建立一条连接后持有到运行结束，写失败才换连接 | 同时持有连接数 ≤ `Concurrency`（≤256）；`MaxRequests` 只计“建连尝试”；RateLimit 只限**新建连接**，后续 3s padding 不计入限速/尝试数；不读取响应；无 TLS/HTTP2 |
| `slowpost` | L7 RUDY 慢 POST；纯 TCP；任意监听 TCP 端口 | 发送完整 POST 请求头，`Content-Length: 1073741824`（1 GiB），之后每 2 秒发送一个随机 chunk：默认 1B，`PayloadSize` 可设 1–256，0 → 1，负数或 >256 报错；头后确有 `\r\n\r\n`；每 worker 持有连接至运行结束或写失败；随机 chunk 运行前生成一次并复用 | 同样 ≤256 个长持有连接；`MaxRequests` 计建连尝试；RateLimit 只限新建连接，chunk 写入不单独限速；每 2s 间隔是硬编码默认，`VectorConfig` 无法改（测试通过内部 `runSlowPost(..., interval)` 注入短间隔） |
| `syn` | L3/L4 TCP SYN；**仅 Linux**，IPv4 only | 需要 raw IPv4 socket：`AF_INET/SOCK_RAW/IPPROTO_RAW` + `IP_HDRINCL`；构 40B IPv4+TCP：随机 IP ID、DF、TTL64、随机源端口（1024–65535）、随机 seq、data offset 5、SYN=0x02、window 64240、无 TCP options、无载荷；IPv4 头校验和、TCP 伪首部校验和均计算；源 IP 为到目标的本地出口地址（UDP dial 选路取得），**不伪造**；不接收 SYN-ACK，不完成握手 | 需 root/CAP_NET_RAW；每包发送成功才 `Sent++`；非 Linux `syn_other.go` 直接 `ErrRawSocket`；若 Sent=0 且有错误，返回包装后的 `ErrRawSocket` 和最后 errno；同一源 IP + 随机源端口，真实主机的内核可能对回程 SYN-ACK 发 RST，效果不等同于伪造源 SYN flood |

### 3.4 DNS 查询与固定形状协议 UDP

| 向量 | 线格式/长度 | 构造与行为 | 校验/计数/限制 |
|---|---|---|---|
| `dnsq`（别名 `dns`、`nxdomain`） | UDP；每次查询 12B 头 + 1–3 个随机标签 + 根标签 + 4B QTYPE/QCLASS；`PayloadSize` 是标签总编码预算，≤0→24，>63→63；默认最大约 41B，预算 63 时最大约 80B | 12B 头：随机 ID、flags=0x0100（仅 RD）、QDCOUNT=1、AN/NS/AR=0；QTYPE=A（1），QCLASS=IN（1）；标签随机 `a-z0-9`；**没有固定基础域名、没有 EDNS0 OPT、没有 DO/DNSSEC、没有 ANY、没有 TCP 回退、不等待/重试/响应校验**；connected UDP、真实源 | 别名最终统计 `Vector` 仍为 `dnsq`；与普通 UDP 同构的并发/尝试/限速；`PayloadSize` >63 被静默钳制；单标签长度由代码构造保证 ≤63 |
| `teamspeak` | UDP；固定 34B | `TS3INIT1\x00` + `65 00 00 88 02 fd 66 d3` + 17B 零填充；来自 ToxNetV2 `UDPTS` 形状；典型语音端口 UDP/9987，但代码允许任意 Scope 内端口 | `runProtocolUDP` 普通 UDP、真实源、不读回复；`ValidateResponse` **跳过**（无可信回复标记）；`PayloadSize` 0 或 34–1472 通过，但实际包长仍 34 |
| `raknet` | UDP；固定 33B | `0x01` ID_UNCONNECTED_PING + 8B `UnixNano` 时间戳 + 16B offline magic `00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78` + 8B 随机 GUID；典型 Bedrock 端口 UDP/19132，代码不强制 | 可选 `ValidateResponse`：先向**第一个目标**发 1 个探针，要求回复首字节 `0x1c`（UNCONNECTED_PONG）才开洪泛；回复长度不校验；探针不计入 Sent/Attempts/Bytes；普通 UDP、真实源 |
| `raknet-handshake` | UDP；固定 18B（实验性） | `0x05` ID_OPEN_CONNECTION_REQUEST_1 + 16B offline magic + 协议版本 11；**没有 MTU padding，没有 request2，也不是完整 RakNet 握手**；典型 Bedrock 端口同上，代码不强制 | 可选校验：回复首字节 `0x06`（OPEN_CONNECTION_REPLY_1）；仅 1 次首目标探针；实际包长始终 18B |
| `openvpn` | UDP；固定 54B | `0x38` = P_CONTROL_HARD_RESET_CLIENT_V2（opcode 7、key-id 0）；字节 1–8 随机 session id；字节 9–13 固定 `00 00 00 01 63`；字节 14–53 随机填充；典型 UDP/1194，代码不强制 | 可选校验：回复首字节右移 3 位为 8（SERVER_V2，0x40）或 2（legacy SERVER_V1，0x10）；仅首目标探针；不实现 TLS/cookie，不发后续握手 |
| `vse` | UDP；固定 25B | `ff ff ff ff` + `TSource Engine Query\x00`（A2S_INFO 查询）；典型 UDP/27015，代码不强制 | 可选校验：回复至少 5B、前 4B 为 `ff`、第 5B 为 `0x49`（S2C_INFO）或 `0x41`（S2C_CHALLENGE）；仅首目标探针；普通 UDP、真实源 |

**固定协议向量的公共行为**（`protocol_floods.go:246-349`）：`packetLen` 必须 1–1472；`PayloadSize` 0–1472 且非零时不得小于固定包长；所有数据报经普通 `net.DialUDP` 从真实地址发送；包模板每包重建（RakNet 时间戳/GUID、OpenVPN session 随机），但**输出长度始终等于 `packetLen`**。`PayloadSize` 大于固定包长时只是通过校验，不会扩包，也不会用随机字节填充尾部；测试已明确断言 512 预算下实际长度仍为 34/33/18/54/25B。每包最大 1472B 的常量只是声明，固定包本身远小于它。

**预检探针**：`ValidateResponse` 只在 `vse`、`raknet`、`raknet-handshake`、`openvpn` 生效；`teamspeak` 明确跳过。它在 flood 前仅对第一个目标发一个读回探测，返回超时/不匹配就终止；探针不经过 rate limiter，也不计入统计。Agent 的 `attackTask` **没有暴露** `ValidateResponse`/`ResponseTimeout`，所以只有 CLI/直接调用 `RunVector` 能启用。

### 3.5 实现观察（与文档/统计口径有关）

1. **README 的 “Capped / 受限速上限” 容易误读。** 并发/时长/尝试数确实有上限，但 `RateLimit` 默认不限；限速还是可选。若宣传为“默认限速”就不符合代码。
2. **`slowpost` 的 CLI 默认值不可用。** `cmd/stress/main.go:42` 的 `-payload-size` 默认 512，而 `slowPostMaxChunk=256`；直接 `-vector slowpost` 且不改 payoff 参数会因 chunk 512>256 被拒。Agent payload 省略该字段时 `PayloadSize=0`，反而能按默认 1B 工作。
3. **Agent 能力比 CLI 少。** `attackTask`（`postexploit.go:650-688`）只映射 vector/targets/urls/allowed_cidrs/protected_ips/concurrency/duration_sec/max_requests/payload_size/method/randomize/rate/timeout_ms；未映射 KeepAlive、NoCache、ValidateResponse、ResponseTimeout。`duration_sec` 是整秒；`timeout_ms` 是毫秒。
4. **Scope 由任务 payload 自证。** `attackTask` 在 Agent 端用 payload 的 `allowed_cidrs`/`protected_ips` 创建 Scope（`postexploit.go:669-681`），C2 的任务创建路径并未在这条链路强制与 `cfg.Lab` 对齐；`docs/TOXNET-V2-RESEARCH.md:285-295` 已把它列为 P0 策略风险。对于隔离实验这是管理边界，对于“压测向量扩展”必须先补齐服务端策略，否则新向量会放大这个缺口。
5. **统计口径不一致。** HTTP `Sent=Requests`（尝试数，不是成功响应数）；TCP `Sent` 是 dial 成功数（不代表 payload 成功）；Slowloris/SlowPOST `Sent` 是成功建立并发出初始头的连接数；`Bytes` 只统计出站 payload/已写字节，不统计 TCP/IP 头、响应、服务端重传。新增向量应先统一 `Attempts/Sent/Completed/Bytes/Held/MaxInFlight` 语义。
6. **DNS 注释与实现有差距。** `dnsq.go:14-16` 写“NXDOMAIN pressure / resolver or authoritative”，但生成的 QNAME 只有随机标签，没有固定受害 zone；对于递归解析器更像随机根/TLD 未命中查询，不能等同于针对某个权威域的水刑。另见 §5 A02。
7. **IPv6 细节。** 普通 UDP/TCP/HTTP 可处理 IPv6 字面量；`syn` 明确拒绝 IPv6。Slowloris/SlowPOST 的 `Host` 使用未加方括号的 IP 字符串，对 IPv6 语义不友好（不属于安全边界问题，但影响可用性）。
8. **只读探针不是反射。** `ValidateResponse` 的由连接受限 UDP 套接字只读首包，读缓冲 2048B，且只对首目标运行一次；没有向第三方发送、没有伪造源、没有把响应转发给 victim 的逻辑。

---

## 4. 2024–2026 公开趋势与新增项核验

### 4.1 在野趋势

- **Cloudflare 2025 Q3 DDoS 报告**（2025-12-03 发布）：Aisuru 估计控制约 **100 万–400 万台**受感染主机；其攻击峰值包括 **29.7 Tbps** 与 **14.1 Bpps**，超过 1 Tbps / 1 Bpps 的攻击对 Aisuru 已成常态。29.7 Tbps 事件被描述为 **UDP carpet-bombing**，平均每秒打约 **15,000 个目的端口**，并随机化多种包属性。报告还指出 Mirai 及其变种仍占网络层攻击的近 2/100。[Cloudflare Q3 2025 报告](https://blog.cloudflare.com/ddos-threat-report-2025-q3/)
- **NETSCOUT ASERT 2025-10 威胁摘要**：把 Aisuru 归入 “TurboMirai” 类；保留/扩展了直接路径的 UDP、TCP、GRE 等能力，流量从中等到较大的包；报告强调这类 botnet 不依赖源地址伪造也能产生多 Tbps 直接流量。[NETSCOUT ASERT](https://www.netscout.com/blog/asert/asert-threat-summary-aisuru-and-related-turbomirai-botnet-ddos)
- **启示**：高规模攻击可以主要来自**大量真实源**，不只是反射；实验室应优先补齐直接型多协议、标志组合、端口/目标分散、应用层状态耗尽，并注意 `syn` 等真实源向量在公网会被真实主机的 RST/上游清洗削弱，但在隔离靶场可用于验证防御。地毯式多端口/多地址分发目前只能通过给 `Targets` 多个 `ip:port` 轮询部分模拟，缺少独立的 carpet 编排模式。
- **应用层协议攻击持续活跃**：HTTP/2 Rapid Reset（CVE-2023-44487）2023 年 8 月峰值超过 2.01 亿 RPS；2024 年出现 CONTINUATION flood 系列；2025 年 8 月 MadeYouReset（CVE-2025-8671）利用服务端复位流耗尽资源。[Cloudflare Rapid Reset 技术分析](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/)、[Cloudflare MadeYouReset](https://blog.cloudflare.com/madeyoureset-an-http-2-vulnerability-thwarted-by-rapid-reset-mitigations/)
- **Cloudflare 当前攻击覆盖表**（文档更新至 2026-12）已列入 ACK flood、RST flood、SYN-ACK reflection、GRE、ESP、ICMP、QUIC flood、DTLS amplification、ESP、TeamSpeak 3、MSSQL/Jenkins/Lantronix/Ubiquiti/SPSS/SIP 等观测类型，说明防御侧看到的是“多协议、直接+反射混合”的面，而不是只有经典 UDP 反射。[Cloudflare Attack coverage](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)
- **Mirai 变种常见向量**：Cloudflare 覆盖表仍列 “Mirai and Mirai-variant L3/4 attacks”；APNIC 对原始 Mirai 的十类攻击总结包括 UDP、VSE、DNS、UDP plain、SYN、ACK、STOMP、GRE-IP、GRE-ETH、HTTP；ToxNetV2 等公开 bot 框架把 VSE/TS3/RakNet/OpenVPN 等做成固定包模板。Atomic 已覆盖其中 UDP/TCP(SYN)/DNS/VSE/TS3/RakNet/OpenVPN/HTTP 的一部分，但缺少 ACK/STOMP、GRE、真正的 UDP plain 变体（现有 udp 随机载荷）以及应用层登录协议。[APNIC: Your questions answered about Mirai Botnet](https://blog.apnic.net/2017/03/21/questions-answered-mirai-botnet/)

### 4.2 新披露/新确认的反射与放大载体（2024–2026）

| 年份 | 载体 | 已核实事实 | 倍数/条件 | 来源 |
|---|---|---|---|---|
| 2024 | **CUPS/cups-browsed UDP 631 → HTTP POST** | `CVE-2024-47850`：cups-browsed < 2.5b1 收到一个 IPP UDP 包后，会向任意目标/端口发 HTTP POST（原意是探测新打印机），可被用于 DDoS 放大；Akamai 确认这是新 DDoS 媒介。**不是**经典源伪造 UDP 反射，而是 UDP 触发跨协议 TCP 连接的回连/放大。 | Akamai 对 58,000+ 响应者测试，平均约 45 个响应；30B 最小 UDP 探针估算约 600×，1028B 最大填充约 104×（总流量比，非 CISA BAF）。依赖旧版 cups-browsed 暴露 UDP/631。 | [CVE-2024-47850](https://www.cve.org/CVERecord?id=CVE-2024-47850)、[Akamai: When CUPS Runneth Over](https://www.akamai.com/blog/security-research/october-cups-ddos-threat)、[Ubuntu 公告](https://ubuntu.com/security/CVE-2024-47850) |
| 2024 | **SoftEther VPN + L2TP** | `CVE-2024-38520`：启用 L2TP 的实例对每个包回两个更大的包，可被伪造源利用；影响 ≤5.02.5183，修复 5.02.5185。 | 标题/公告为 **2.75×**；中危 CVSS 5.3。非通用协议，仅特定配置。 | [CVE-2024-38520 记录](https://vulnerability.circl.lu/vuln/cve-2024-38520)、[GitHub Security Advisory](https://github.com/SoftEtherVPN/SoftEtherVPN/security/advisories/GHSA-j35p-p8pj-vqxq) |
| 2025 | **fastd fast-reconnect** | `CVE-2025-24356`：向未知源地址/端口发数据包会让 fastd 假定 peer 漫游并发起重连握手；v22 会发两种格式两握手。v23 修复：按地址而非按端口限速、只发一种握手、要求完整方法头。 | 1B 数据包即可触发约 150B UDP 载荷握手；**含 IPv4/UDP 头约 12–13×**；仅允许任意地址连接的开放实例受影响。 | [fastd v23 release notes](https://fastd.readthedocs.io/en/latest/releases/v23.html) |
| 2026 | **RustDesk hbbs UDP punch-hole** | `CVE-2026-30784`：hbbs 对未认证 UDP PunchHoleRequest 缺少来源/授权校验，被报告用于反射/放大滥用；修复版本 1.1.16（2026-07-20），hbbs 的 UDP/21116 通常暴露。CVE 主体是缺少授权/关键功能认证，不是纯放大 CVE。 | **未确立为高倍率**；公开复现讨论约 1.17×（643/548B），主要问题是未授权转发/会话劫持面。不要把它当作 Memcached 级载体。 | [rustdesk-server issue #670](https://github.com/rustdesk/rustdesk-server/issues/670)、[Entware 1.1.16 更新说明](https://github.com/Entware/Entware/issues/1270) |
| 2025 | **OpenVPN 控制通道（研究）** | WOOT'25 FUZZVPN：旧 `P_CONTROL_HARD_RESET_CLIENT_V2` flooding 在 UDP 模式已修补但 TCP 模式仍可；另发现 `P_CONTROL_V1`/`P_ACK_V1` 重放可导致握手失败/DoS。 | 不是新放大协议；说明**现有仓库的 54B 旧硬重置包不能代表现代 OpenVPN 的真实攻击面**，且反射风险取决于实现/配置（SoftEther 兼容服务曾报告 60× 重传放大）。 | [WOOT'25 论文](https://www.usenix.org/system/files/woot25-chen.pdf)、[WOOT'25 slides](https://www.usenix.org/sites/default/files/conference/protected-files/woot25_slides_chen.pdf)、[SoftEther issue #1001](https://github.com/SoftEtherVPN/SoftEtherVPN/issues/1001) |
| 2024 | **Windows QUIC** | `CVE-2024-26190`：恶意构造 UDP 包序列可触发 Microsoft QUIC 协议栈 DoS；CVSS 7.5。说明 QUIC 实现层资源耗尽值得测试，但不是放大。 | 依赖实现；RFC 9000 本身要求地址验证前不超过收到字节的 3×。 | [MSRC CVE-2024-26190](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-26190)、[RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1) |

**对“新载体”的审慎结论**：本次检索没有找到可核实、被广泛观测、在 2026 年可与 Memcached/NTP 相比的**新通用高倍率 UDP 反射协议**。2024 年的 CUPS 是值得注意的跨协议高倍率媒体，但有严格版本/配置前提；2025 fastd 与 2024 SoftEther 属于中低倍率；2026 RustDesk 目前更像低倍率/授权缺陷，不应夸大。这并不表示不存在新问题，只表示“未检索到权威确认”。

---

## 5. 放大因子与协议参数表

> **再次强调**：下列协议、端口与公开倍数来自不同年代、不同测量口径。CISA TA14-017A 表是 2014/2019 年归档的 Rossow 研究汇总，**不是 2026 年互联网现状扫描**。任何一项都会随开放服务、响应大小、是否多响应、重传、上游过滤变化；不能当作保证值或选型依据。现代 DNS ANY 最小化、NTP monlist 默认关闭、Memcached UDP 默认关闭、RRL/BCP38 普及都会显著降低实际成功率。“触发请求大小”列只给公开测试的示例或量级；不同实现、域名、EDNS、目录条目、缓存值、XML 和填充会改变它，**不能据此直接构造攻击包**。

| 协议 | 默认/典型端口 | 触发请求大小（公开示例/量级） | 触发与测量对象 | 公开倍数（来源口径） | 关键条件/备注 | 来源 |
|---|---|---|---|---|---|---|
| DNS | UDP/TCP 53 | 数十 B 级（取决于 QNAME/EDNS） | ANY、DNSSEC/EDNS 大响应、随机标签导致未命中/重试 | **28–54×**（CISA，BAF） | 旧 CISA 数值；现代 ANY 可被最小化（RFC 8482），DNSSEC/EDNS 可改变响应；不存在通用固定倍数 | [CISA TA14-017A](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 8482](https://www.rfc-editor.org/rfc/rfc8482.html) |
| NTP | UDP 123 | 很小（公开口径约数 B–数十 B，随实现/测量口径不同） | legacy mode 7 `monlist` | **556.9×**（CISA，BAF） | ntpd <4.2.7 且未禁用；响应最多约 600 个客户端记录；现代版本默认禁用/需 `noquery` | [CISA TA14-013A](https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211) |
| SSDP | UDP 1900 | 约百 B 级（M-SEARCH 头字段可变） | `M-SEARCH` 搜索 | **30.8×**（CISA） | `ssdp:all` 等可触发多设备/多响应；实际可按包数、总响应数变化 | [CISA TA14-017A](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks) |
| CLDAP | UDP 389 | 约 52B（第三方测试）；BER 编码可变 | 匿名/畸形 SearchRequest（如 rootDSE） | **56–70×**（CISA/Akamai） | AD 的 “LDAP ping” 使用 UDP；受目录规模、过滤器、响应大小影响；TCP LDAP 不适用反射 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Akamai CLDAP](https://www.akamai.com/glossary/what-is-a-cldap-reflection-ddos-attack) |
| LDAP（泛称） | UDP 389 | 数十 B（BER SearchRequest，过滤器可变） | 未认证/畸形请求 | **46–55×**（CISA） | 与 CLDAP 同层但有不同统计；生产 LDAP 可能仅 TCP/636 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks) |
| Memcached | UDP 11211 | 约 15B（Cloudflare 实例） | UDP 文本协议（如统计/大缓存值） | **10,000–51,000×**（CISA）；Cloudflare 例 15B→750KB，最高约 51,200× | 仅旧版/显式启用 UDP；1.5.6 起默认关闭 UDP；受缓存 key/value 影响极大 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Cloudflare Memcrashed](https://blog.cloudflare.com/memcrashed-major-amplification-attacks-from-port-11211/)、[Memcached 1.5.6 notes](https://docs.memcached.org/releasenotes/releasenotes156/) |
| CharGEN | UDP 19 | 约数十 B（旧服务；请求长度可变） | 字符生成请求 | **358.8×**（CISA） | 依赖旧 inetd/设备服务，现代常见默认关闭 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 864](https://www.rfc-editor.org/rfc/rfc864.html) |
| QOTD | UDP 17 | 约数十 B（旧服务；请求长度可变） | 引用请求 | **140.3×**（CISA） | 旧服务，现代多关闭 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 865](https://www.rfc-editor.org/rfc/rfc865.html) |
| SNMPv2 | UDP 161 | 数十 B 级（community/OID 数量可变） | `GetBulk` | **6.3×**（CISA） | v2c 弱 community/可读 MIB 才有效；v3/ACL 改变条件 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 3416](https://www.rfc-editor.org/rfc/rfc3416.html) |
| NetBIOS | UDP 137 | 约 50B 级（NBSTAT 名称查询） | NBSTAT/名称解析 | **3.8×**（CISA） | 经典 NetBIOS 名称服务；受名称表条目数影响 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1001](https://www.rfc-editor.org/rfc/rfc1001.html)、[RFC 1002](https://www.rfc-editor.org/rfc/rfc1002.html) |
| Portmap/RPCbind | UDP 111 | 数十 B 级（ONC RPC 调用） | 畸形/列举请求 | **7–28×**（CISA） | RPC 映射列表大小变化；现代 rpcbind 常有过滤 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1833](https://www.rfc-editor.org/rfc/rfc1833.html) |
| mDNS | UDP 5353 | 数十 B 级（QU/单播查询） | 单播查询/QU 位 | **2–10×**（CISA） | 标准 mDNS 多为链路本地多播；跨网段可单播响应的错误实现才可被远距反射（CERT VU#550620） | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[CERT VU#550620](https://www.kb.cert.org/vuls/id/550620)、[RFC 6762](https://www.rfc-editor.org/rfc/rfc6762.html) |
| RIPv1 | UDP 520 | 约 24B（Akamai 样本） | 畸形请求/路由表响应 | **131.24×**（CISA，Archived） | 24B 请求可收到多个 504B 响应；Akamai 按聚合响应算 131.24×，随路由表大小变化；现代网络较少开放 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1058](https://www.rfc-editor.org/rfc/rfc1058.html) |
| TFTP | UDP 69 | 约 60B RRQ（NSFOCUS 样本） | RRQ 触发 DATA/重传 | **60×**（CISA 引论文） | 倍数高度依赖可读文件大小和重传；有分析测得首 DATA 558B（约 9×），之后靠重传累加，不能当作稳定值 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1350](https://www.rfc-editor.org/rfc/rfc1350.html)、[NSFOCUS TFTP 分析](https://blog.nsfocus.net/tftp-reflection-attack-analysis-report/) |
| WS-Discovery | UDP 3702（CISA 亦提及 TCP/UDP） | Akamai 测试 18/29/93B；93B→2506B 响应 | SOAP Probe → ProbeMatches | **10–500×**（CISA 区间） | 区间极大，取决于设备/描述 XML；Akamai 在野观测到 35 Gbps WSD 攻击 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Akamai WSD 35 Gbps](https://www.akamai.com/blog/security/new-ddos-vector-observed-in-the-wild-wsd-attacks-hitting-35gbps) |
| CoAP | UDP 5683（DTLS 5684） | 约 21–23B GET `.well-known/core` | GET 等资源发现 | **平均约 27× 与 34×**（IETF 草案引两项研究）；常见报告 **10–100×** | NoSec/开放 CoAP 服务；受资源数量、Block-wise、响应大小影响；不是 CISA 表项 | [I-D Attacks on CoAP](https://datatracker.ietf.org/doc/html/draft-mattsson-core-coap-attacks)、[RFC 7252](https://www.rfc-editor.org/rfc/rfc7252.html) |
| DVR DHCPDiscover (Dahua 等) | UDP 37810（部分响应来自 37810，扫描常指向 37777） | 小 JSON 请求；Shadowserver 样本响应约 704–780B | 厂商 JSON 协议（`client.notifyDevInfo` 等）；不是 RFC 2131 DHCP | 约 **25–30×**（Shadowserver 约 25×；Phenomite 约 30×） | 2020 年前后观察约 23.5 万反射器；取决于 JSON 响应字段与设备；不要把它当标准 DHCP | [Shadowserver](https://www.shadowserver.org/what-we-do/network-reporting/open-dvr-dhcpdiscover-report/)、[Phenomite AMP-Research](https://github.com/Phenomite/AMP-Research) |
| CUPS `CVE-2024-47850` | UDP 631 → cups-browsed 向指定目标发 TCP HTTP POST | 30B 最小可行探针；1028B 最大填充 | 一个 IPP UDP 包触发多次 HTTP POST | 估算 **约 104–600×**（Akamai，跨协议总流量比） | 旧 cups-browsed <2.5b1，58,000+ 响应者测试，平均约 45 响应；Akamai 称最小 30B 探针约 600×（约 18,000B 总出站）、1028B 最大填充约 104×（约 107,000B）；不是 CISA UDP BAF，也不是源伪造 UDP 响应 | [Akamai CUPS](https://www.akamai.com/blog/security-research/october-cups-ddos-threat)、[CVE-2024-47850](https://www.cve.org/CVERecord?id=CVE-2024-47850) |
| SoftEther L2TP `CVE-2024-38520` | 启用 L2TP 的 UDP 端口 | 任意小 UDP 包均可触发（公告未给固定请求字节） | 每个包回两个更大包 | **约 2.75×** | ≤5.02.5183；修复 5.02.5185；需启用 L2TP | [CVE 记录](https://vulnerability.circl.lu/vuln/cve-2024-38520) |
| fastd `CVE-2025-24356` | UDP（部署配置端口，非固定 1194/51820） | 1B | 1B 数据包触发重连握手 | 含 IP/UDP 头 **约 12–13×** | 约 150B UDP 载荷握手；v22 发两个握手；v23 修；仅允许任意源连接的实例；按地址限速 1/15s 仅对未知源 | [fastd v23 notes](https://fastd.readthedocs.io/en/latest/releases/v23.html) |
| OpenVPN 兼容实现（历史/SoftEther） | UDP 1194 或厂商端口 | 本仓库固定 54B；SoftEther 兼容实现见重传 | `P_CONTROL_HARD_RESET_CLIENT_V2` | SoftEther issue #1001 报告 **60×**（因未确认响应的重传） | **不是现代 OpenVPN 通用值**；WOOT'25 称旧 UDP hard-reset 已修补、TCP 模式仍可；仓库 `openvpn` 只是固定直发包 | [SoftEther issue #1001](https://github.com/SoftEtherVPN/SoftEtherVPN/issues/1001)、[WOOT'25 slides](https://www.usenix.org/sites/default/files/conference/protected-files/woot25_slides_chen.pdf) |
| BitTorrent DHT/搜索 | UDP（动态） | 小查询（实现相关） | 文件搜索/peer 查找 | **3.8×**（BitTorrent）、**16.3×**（Kad）（CISA） | 历史研究值；现代 DHT 实现/过滤改变结果 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks) |
| Quake Network Protocol | UDP（游戏端口） | 小型 server info 查询（实现相关） | Server info exchange | **63.9×**（CISA） | 旧 Quake 查询；游戏服务限速改变 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks) |
| Steam Protocol | UDP 27015 常见 | A2S_INFO 25B（本仓库 `vse`）；CISA 旧值口径不同 | Server info exchange | **5.5×**（CISA 原文；部分二手资料写 15.6，本文采用 CISA 原表 5.5） | CISA 的泛 Steam 协议值，不等于所有现代 A2S_INFO 响应；现代 VSE 可能返回 challenge 小包 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Valve Server queries](https://developer.valvesoftware.com/wiki/Server_queries) |

### 5.1 默认端口与协议角色

| 协议/向量 | 常用端口 | 传输/层 | 角色与备注 |
|---|---|---|---|
| HTTP(S) | TCP 80/443 | L7 over TCP | 当前 `http` 支持 http/https、强制关闭 HTTP/2；`http`/`https` 默认端口用于 Scope，实际 URL 可显式端口 |
| DNS | UDP/TCP 53 | L7/基础设施 | `dnsq` 只发 UDP 查询；不读响应、不做 TCP fallback |
| NTP | UDP 123 | L7/基础设施 | `monlist` 是旧 mode 7 管理功能，不是普通时间同步；不要为实现该功能去开放公网 ntpd |
| SSDP | UDP 1900（组播 239.255.255.250） | 发现协议 | 直接用途是设备发现；反射需伪造源；测试应使用 loopback 单播 mock，不发组播 |
| LDAP/CLDAP | TCP/UDP 389（LDAPS TCP 636） | L7 目录 | CLDAP 是 connection-less LDAP/AD LDAP ping；普通 LDAP 多为 TCP |
| Memcached | TCP/UDP 11211 | 缓存文本协议 | UDP 默认关闭（≥1.5.6）；以 TCP 为常规；不应为测试在公网启用 UDP |
| CharGEN / QOTD | UDP 19 / UDP 17 | 旧 inetd 服务 | 现代默认多不存在，研究价值主要在遗产/嵌入式 |
| SNMP | UDP 161（trap 162） | 管理协议 | v2c `GetBulk` 与默认 community 是历史风险；v3 有认证/加密 |
| NetBIOS | UDP 137（另有 138/139） | 名称/会话 | NBSTAT 是名称服务诊断；Windows 现代网络常禁用/过滤 |
| Portmap/RPCbind | UDP/TCP 111 | RPC 绑定 | `rpcinfo` 可枚举；现代常加防火墙；反射依赖 UDP 和开放实例 |
| mDNS | UDP 5353（组播 224.0.0.251） | 发现协议 | 标准为链路本地；跨链路单播响应是错误实现；不应公开打组播 |
| RIPv1 | UDP 520 | 路由协议 | 无认证、旧；现代边界一般过滤；不是通用服务器向量 |
| TFTP | UDP 69 | 文件传输 | 需 RRQ 和可读文件；反射倍数与重传相关；服务通常不应暴露公网 |
| WS-Discovery | UDP 3702 | 设备发现（SOAP-over-UDP） | WSD 设备（摄像头、DVR、打印机）常用；响应 XML 大，放大区间宽 |
| CoAP | UDP 5683；DTLS 5684 | IoT REST | NoSec/开放资源发现是风险；Block-wise/DTLS 会改变响应大小 |
| DVR DHCPDiscover | UDP 37810（扫描 37777 也可能触发） | 厂商 JSON | **不是标准 DHCP（RFC 2131）**；不应把名字混淆为 DHCP 放大 |
| CUPS/cups-browsed | UDP 631（IPP 发现）；之后 TCP HTTP POST | 打印发现/HTTP | CVE-2024-47850；旧版特定行为；现代修复版不再；不适合作为压测向量 |
| OpenVPN | UDP/TCP 1194（IANA；可配置） | VPN | 标准默认 UDP；旧 hard-reset 反射在 UDP 上游已修补；WOOT'25 指出 TCP 模式及其他控制包仍有 DoS |
| WireGuard | UDP 51820（默认；可配置） | VPN | Noise IK；有 mac1/mac2 cookie 的 under-load 机制；重点是直连握手 CPU，不是高倍率反射 |
| TeamSpeak 3 | UDP 9987 语音（另有 TCP 查询等） | 游戏语音 | 当前向量只发 34B TS3INIT1；是否有可靠大响应未被验证 |
| RakNet/Bedrock | UDP 19132（默认；可配置） | 游戏传输 | 当前有 ping/OCR1 最小包；无登录/加密/游戏层 |
| Minecraft Java | TCP 25565（默认） | 游戏应用 | 状态/登录是 VarInt 长度前缀协议；不是 RakNet |
| Valve Source/A2S | UDP 27015（常见） | 游戏查询 | A2S_INFO 触发服务器信息；现代可返回 challenge；CISA 的 Steam 5.5× 是旧泛化值 |
| QUIC | UDP 443 常见（HTTP/3；协议本身无固定端口） | 传输/加密 | 地址验证前 3× 反放大限制；Initial 通常至少 1200B padding；实现 bug/状态耗尽仍是风险 |
| DTLS | UDP，应用指定（如 CoAPs 5684，测试常 4433） | 加密传输 | 1.2 HelloVerifyRequest / 1.3 cookie；RFC 9147 建议验证前 ≤3×；无 cookie 的 0-RTT/0.5-RTT 是风险点 |

---

## 6. 向量目录与覆盖矩阵（新增候选）

### 6.1 阅读说明

- 本节只列**新增候选能力项**；仓库已有的 12 个规范向量见 §3，不重复计入 48 项。
- `状态`：**部分** = 有可复用的相近实现但不能覆盖该能力；**缺失** = 没有对应实现。已经完整覆盖的向量不列入本节。
- `P`：P0 = 下一步最值得先做（价值/成本比高、纯 Go 或可复用现有 raw 框架、可控）；P1 = 明确有价值但需新协议栈/更多测试；P2 = 小众、旧、防御研究/仅 mock、或需要完全新的 raw/状态框架。
- `难度`：低/中/高（相对 Go 实现、依赖、跨平台与测试成本）。
- `RAW/伪造`：`否` = 普通 socket 真实源；`RAW(真源)` = 需要 raw 但保持真实源；`是` = 实际反射/伪造源的防御研究项，**不进入默认执行路径**。
- `接口`：`DatagramSpec` = 固定/模板化 UDP 单包（可扩展现有 `runProtocolUDP`）；`StreamSpec` = 有连接/状态脚本的 TCP/TLS/游戏流；`RawSpec` = 独立 Linux build-tag raw 帧构建器；`App/HTTP2` = 需 HTTP/2/3 库或应用协议状态机；`StatefulFlow` = 需精细 TCP 窗口/内核选项的高实验性流控。
- `隔离验证`：只描述 **loopback / 独立 network namespace（netns）中的 mock**；mock 不得绑定 `0.0.0.0`/公网接口，不应带可被外部利用的大响应配置；测试用 assert 检查请求形状、计数、取消、Scope 与资源上限。

### 6.2 反射/放大与协议滥用（A 类，21 项）

| ID | 能力与机制（端口/线索） | 放大/效果 | 公开工具/PoC 名称 | 伪造 | 状态/差距 | P/难度 | 接口与隔离验证 | 来源 |
|---|---|---|---|---|---|---|---|---|
| A01 | DNS ANY/EDNS0/DNSSEC 大响应（UDP/TCP 53） | 旧 BAF 28–54×，DNSSEC/大 RRset 可改变；ANY 常被最小化 | MHDDoS DNS、UFONet TACHYON、r_dns-amplifier 等 | 是 | 缺失；`dnsq` 只发 A 标签，无 ANY/EDNS/DO、无反射 | P2/中 | 不加入反射调度；仅可做真实源 EDNS/DO 只读探针（`DatagramSpec`）；loopback DNS mock 设 OPT/DO 与固定小响应，断言 EDNS 版本/DO/QTYPE，不配置大响应 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 8482](https://www.rfc-editor.org/rfc/rfc8482.html)、[RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html) |
| A02 | DNS 随机子域/水刑：随机标签挂在**固定受害域后缀**下，压 authoritative/递归缓存未命中（UDP/TCP 53） | 非放大；造成权威 NXDOMAIN/递归回源、缓存和 CPU 压力 | Mirai DNS 变种、ddos 工具 DNS flood、学术 water-torture PoC | 否 | **部分**；`dnsq` 只有随机标签，没有基础域/后缀、OPT、水刑固定 zone 语义 | **P0**/低 | 扩展现有 `dnsq` 的 `DNSMode`/`DatagramSpec`：加入固定 base domain、标签长度/数量、可选 EDNS0；loopback 双 mock（递归 + 权威）统计 NXDOMAIN、zone 后缀命中与并发；现有标签预算/速率/取消测试保持通过 | [Cloudflare 覆盖表（Water Torture）](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)、[J-STAGE 检测论文](https://www.jstage.jst.go.jp/article/ipsjjip/24/5/24_793/_article)、[RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html) |
| A03 | NTP monlist（旧 mode 7，UDP 123，CVE-2013-5211） | 556.9×（旧 CISA）；最多约 600 客户端记录 | `ntpdc monlist`、Nmap `ntp-monlist` NSE、公开 NTP 放大 PoC | 是 | 缺失；无误导性“NTP 放大”实现 | P2/中 | 不实现反射；`DatagramSpec` 仅可在 loopback 发送 mode 7 只读探针并由 mock 返回固定短包，断言 mode/version/请求长度；生产 ntpd 不应开放 monlist | [CISA TA14-013A](https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211)、[RFC 5905](https://www.rfc-editor.org/rfc/rfc5905.html) |
| A04 | SSDP M-SEARCH（UDP 1900） | 30.8×（旧 CISA）；可多响应 | UFONet、公开 SSDP 放大 PoC | 是 | 缺失；无 SSDP 直发或反射 | P1/低 | `DatagramSpec` 真实源直发（不实现伪造）；loopback UDP mock（临时端口，不发组播）解析 M-SEARCH，返回固定短 HTTP 200，断言 MAN/ST/MX 与请求数；限速与取消复用现有框架 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |
| A05 | LDAP/CLDAP（UDP 389，AD LDAP ping / rootDSE） | LDAP 46–55×；CLDAP 56–70×（旧 CISA/Akamai） | MHDDoS CLDAP、UFONet、公开 CLDAP 扫描/PoC | 是 | 缺失；无 BER/目录协议支持 | P2/中 | `DatagramSpec` 需要最小 BER 构造（可复用 x/net BER 或手写测试编解码）；loopback UDP mock 解析 SearchRequest，断言 messageID/baseObject/filter，回固定短 SearchResultEntry；不做响应回打 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Akamai CLDAP](https://www.akamai.com/glossary/what-is-a-cldap-reflection-ddos-attack)、[RFC 4511](https://www.rfc-editor.org/rfc/rfc4511.html) |
| A06 | Memcached UDP（11211） | 10,000–51,000×（旧 CISA；依赖缓存项） | MHDDoS MEM、UFONet MEMCACHED、公开 memcached 放大 PoC | 是 | 缺失；无缓存协议；且 UDP 默认关闭 | P2/中 | 不建议实现放大路径；`DatagramSpec` 仅对 loopback 上显式启用 UDP 的测试 memcached 做协议解析/短响应验证，不配置大 value；将“UDP 默认关闭/禁止公网”作为 mock 启动断言 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Cloudflare Memcrashed](https://blog.cloudflare.com/memcrashed-major-amplification-attacks-from-port-11211/)、[Memcached 1.5.6](https://docs.memcached.org/releasenotes/releasenotes156/) |
| A07 | CharGEN（UDP 19） | 358.8×（旧 CISA） | UFONet CHARGEN、MHDDoS CHAR 等 | 是 | 缺失；现代服务多关闭 | P2/低 | `DatagramSpec` 仅 loopback 旧服务 mock，返回固定短字符；断言计数/端口/取消；默认不启用 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 864](https://www.rfc-editor.org/rfc/rfc864.html) |
| A08 | QOTD（UDP 17） | 140.3×（旧 CISA） | UFONet QOTD、公开旧 PoC | 是 | 缺失；历史服务 | P2/低 | 同上，loopback mock 返回固定短 quote；标注 legacy | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 865](https://www.rfc-editor.org/rfc/rfc865.html) |
| A09 | TFTP RRQ（UDP 69） | CISA 60×（论文口径）；首响应约 9×，重传可累积 | `tftp` 客户端、UFONet TFTP、公开 RRQ PoC | 是 | 缺失；需 RRQ/options 与重传状态 | P2/中 | `DatagramSpec` + mock 解析 RRQ，回固定小块（≤512B）并记录是否收到 ACK；验证仅 loopback、不放置大文件；不实现反射/重传放大调度 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1350](https://www.rfc-editor.org/rfc/rfc1350.html) |
| A10 | CoAP GET/资源发现（UDP 5683；DTLS 5684） | 平均约 27×/34×，常见 10–100×（IETF 草案） | `coap-client`/libcoap、aiocoap-client、UFONet COAP、公开 CoAP PoC | 否（直发）/是（反射） | 缺失；无 CoAP 编解码 | P1/低–中 | 只做真实源 `DatagramSpec`；loopback CoAP mock 解析 CON/GET/Uri-Path（如 `.well-known/core`），返回**有界且小**的 2.05 响应，断言 token/message-id/选项；不实现开放反射器发现 | [I-D Attacks on CoAP](https://datatracker.ietf.org/doc/html/draft-mattsson-core-coap-attacks)、[RFC 7252](https://www.rfc-editor.org/rfc/rfc7252.html) |
| A11 | WS-Discovery Probe（UDP 3702） | 10–500×（旧 CISA）；Akamai 观测 35 Gbps WSD 攻击 | 公开 WSD PoC、Scapy 脚本、专用放大工具 | 否（直发）/是（反射） | 缺失；无 SOAP/XML 发现协议 | P1/中 | 真实源 `DatagramSpec`；loopback UDP mock 解析 SOAP Probe（namespace/Action/MessageID），回固定小型 ProbeMatches，断言 XML 结构/请求数；不发组播、不绑定公网 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[Akamai WSD 35 Gbps](https://www.akamai.com/blog/security/new-ddos-vector-observed-in-the-wild-wsd-attacks-hitting-35gbps) |
| A12 | SNMPv2c GetBulk（UDP 161） | 6.3×（旧 CISA） | `snmpbulkget`/Net-SNMP、UFONet SNIPER、Floodles SNMP | 是 | 缺失；无 BER/SNMP | P2/中 | `DatagramSpec` 最小 BER；loopback SNMP mock 校验 community（仅测试）、PDU 类型和非重复 OID，回最多少量 varbind；不做公网扫描/默认口令测试 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 3416](https://www.rfc-editor.org/rfc/rfc3416.html) |
| A13 | NetBIOS NBSTAT（UDP 137） | 3.8×（旧 CISA） | `nbtstat`、Nmap NBSTAT NSE、Scapy 脚本 | 是 | 缺失；无 NBNS 名称服务 | P2/中 | loopback NBNS mock 解析 NBSTAT 名称查询，回固定小名称表，断言事务 ID/名称；不扫描局域网 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1001](https://www.rfc-editor.org/rfc/rfc1001.html)、[RFC 1002](https://www.rfc-editor.org/rfc/rfc1002.html) |
| A14 | Portmap/RPCbind（UDP 111） | 7–28×（旧 CISA） | `rpcinfo`、Nmap rpcinfo NSE、Scapy RPC 脚本 | 是 | 缺失；无 ONC RPC | P2/中 | `DatagramSpec` 最小 RPC 调用；loopback mock 解析 program/version/proc，返回空/极短 mapping list；断言 xid/program；不扫描主机 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1833](https://www.rfc-editor.org/rfc/rfc1833.html) |
| A15 | mDNS 单播/QU 查询（UDP 5353） | 2–10×（旧 CISA） | `avahi-browse`、`dns-sd`、Scapy/mDNS 工具 | 是 | 缺失；无 mDNS/组播语义 | P2/中 | 只用 loopback 单播 mock，不加入组播；解析 DNS 格式、QU 位与 QTYPE，回固定短 PTR/SRV/TXT；断言 QU 与响应上限；不向链路发组播 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[CERT VU#550620](https://www.kb.cert.org/vuls/id/550620)、[RFC 6762](https://www.rfc-editor.org/rfc/rfc6762.html) |
| A16 | DVR DHCPDiscover JSON（UDP 37810 / 37777 触发） | 约 25–30×（Shadowserver/Phenomite） | Phenomite AMP-Research、公开 DVR PoC | 是 | 缺失；厂商 JSON 非标准 | P2/中 | `DatagramSpec` 只做 loopback mock 的 JSON 编解码/字段断言；mock 回固定小 JSON（含 `method=client.notifyDevInfo` 等可测字段）；不扫描 DVR、不对外绑定 | [Shadowserver](https://www.shadowserver.org/what-we-do/network-reporting/open-dvr-dhcpdiscover-report/)、[Phenomite AMP-Research](https://github.com/Phenomite/AMP-Research) |
| A17 | RIPv1 畸形请求（UDP 520） | 131.24×（旧 CISA 归档） | Scapy、历史 RIP 放大 PoC、Akamai 2015 报告样本 | 是 | 缺失；旧路由协议 | P2/低 | loopback mock 解析 RIPv1 request/response，回固定小路由表（受测试包上限），断言 version=1/command；不向真实路由协议端口发送 | [CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 1058](https://www.rfc-editor.org/rfc/rfc1058.html) |
| A18 | CUPS/cups-browsed UDP 631 → HTTP POST（CVE-2024-47850） | Akamai 估计约 104–600×（跨协议总流量比，条件相关） | Akamai 研究复现；无成熟通用攻击工具需强调 | 否（跨协议回连，不是经典源伪造） | 缺失；依赖旧版守卫服务，风险模型超出 `stress` | P2/高 | **不适合作为默认压测向量**；仅在隔离 netns/容器内运行旧版 cups-browsed 固定版本作检测/补丁回归，禁止任何外部网络；断言旧版行为已被 WAF/出站策略阻断 | [CVE-2024-47850](https://www.cve.org/CVERecord?id=CVE-2024-47850)、[Akamai CUPS](https://www.akamai.com/blog/security-research/october-cups-ddos-threat) |
| A19 | SoftEther L2TP 反射（CVE-2024-38520） | 约 2.75×；每包两个更大响应 | 无成熟公开攻击工具；厂商公告/补丁可复现 | 是 | 缺失；专用 VPN/L2TP | P2/高 | 不加入默认；只在隔离 netns 内用带 L2TP 的旧版 SoftEther 作版本回归/检测夹具，验证补丁后不再放大；不提供反射目标/配置 | [CVE 记录](https://vulnerability.circl.lu/vuln/cve-2024-38520)、[GitHub Advisory](https://github.com/SoftEtherVPN/SoftEtherVPN/security/advisories/GHSA-j35p-p8pj-vqxq) |
| A20 | fastd fast-reconnect（CVE-2025-24356） | 含 IP/UDP 头约 12–13×；v22 双握手 | 无成熟公开攻击工具；数据包研究/公告 | 是 | 缺失；专用 mesh VPN | P2/中–高 | 只在隔离 netns 运行 v22/v23 mock，向 loopback 发 1B 数据包，比较握手数量/字节与按地址限速；验证 v23 修复；不实现对公网实例的反射 | [fastd v23 notes](https://fastd.readthedocs.io/en/latest/releases/v23.html) |
| A21 | RustDesk hbbs UDP punch-hole（CVE-2026-30784，UDP/21116） | 未确立高倍率（公开复现讨论约 1.17×）；主要是未授权反射/转发 | `malejdj/CVE-2026-30784-rustdesk-poc`（公开 PCAP/PoC，不在此给出可运行内容） | 是（反射滥用） | 缺失；2026 年新披露，价值在于防守检测 | P2/中 | 不加入默认；在隔离 netns 对比 hbbs 1.1.15 与 1.1.16，验证未授权 PunchHoleRequest 是否仍回包、是否有跨目标转发；只用作补丁回归，不提供真实地址 | [issue #670](https://github.com/rustdesk/rustdesk-server/issues/670)、[1.1.16 更新说明（Entware）](https://github.com/Entware/Entware/issues/1270) |

### 6.3 直接泛洪与协议专用（B 类，16 项）

| ID | 能力与机制（端口/线格式线索） | 放大/资源效果 | 公开工具/PoC 名称 | RAW/伪造 | 状态/差距 | P/难度 | 接口与隔离验证 | 来源 |
|---|---|---|---|---|---|---|---|---|
| B01 | TCP ACK flood：任意已开放/监听端口；纯 ACK 标志，无对应连接 | 迫使协议栈查状态表/丢包处理，耗 CPU/PPS；非放大 | hping3 `-A`/`--ack`、Mirai `ack`、UFONet UFOACK、Floodles UFOACK | RAW(真源) | 缺失；当前 `syn` 只发 SYN | **P0**/中 | `RawSpec`（Linux build tag）先做 40B IPv4+TCP ACK，真实源可选；netns veth + tcpdump/tshark 断言标志 0x10、校验和、每目标速率、Scope 拒绝先于发送；后续同引擎扩展 RST/FIN | [MITRE T1499.001](https://attack.mitre.org/versions/v19/techniques/T1499/001/)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)、[hping3](https://github.com/antirez/hping) |
| B02 | TCP RST flood：任意 TCP 端口；伪造/真实源 RST 标志 | 无状态查找/连接重置；对已建立连接需猜测 in-window seq，洪泛本身不是可靠断连 | hping3 `-R`、Mirai/UFONet/Floodles 的 RST 家族 | RAW(真源) | 缺失；当前无 RST | P1/中 | 复用 B01 的 `RawSpec` TCP flags；veth 抓包断言 RST/ACK 位、序列号策略和速率；建议仅真实源版本，避免 RST injection 语义 | [Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)、[MITRE T1498.001](https://attack.mitre.org/versions/v18/techniques/T1498/001/)、[hping3](https://github.com/antirez/hping) |
| B03 | TCP FIN flood：任意 TCP 端口；FIN（可带/不带 ACK） | 无状态处理；对不存在连接影响有限，但增加包处理/状态查找成本 | hping3 `-F`、UFONet/Floodles 的 FIN 家族 | RAW(真源) | 缺失；当前无 FIN | P1/中 | 同 B01；断言 FIN/ACK 位与应用层无关；用 mock netns 统计内核丢弃/回包，不宣称断连 | [MITRE T1498.001](https://attack.mitre.org/versions/v18/techniques/T1498/001/)、[hping3](https://github.com/antirez/hping) |
| B04 | TCP PSH/data 与已建立连接持续写入（stomp）：任意 TCP 服务 | 应用 worker/缓冲区、读写系统调用和带宽；不是反射 | Mirai `stomp`、LOIC TCP、MHDDoS、`stress tcp` 变体 | 否（已完成握手）；raw 伪造数据变体不需要 | **部分**；`tcp` 每连只写一次并关闭，不能持续占用/stomp | **P0**/低–中 | `StreamSpec`：`tcp` 增加 `Hold`/`Persistent`/`Chunks`/小间隔写；loopback TCP sink 统计 accept、每条连接读取字节、并发/持有时间；保持所有数据在 Scope；无 raw | [APNIC Mirai 总结](https://blog.apnic.net/2017/03/21/questions-answered-mirai-botnet/)、[MHDDoS](https://github.com/MatrixTM/MHDDoS)（工具对照） |
| B05 | TCP SYN-ACK reflection：伪造源 SYN 发往第三方 TCP 服务，回 SYN-ACK 打受害者 | 倍数低（约 1.5× 头部量级，视栈），更要害的是状态/回包；需要伪造源 | gosynflood、hping3、MHDDoS SYN、公开 raw SYN PoC | 是 | 缺失；仓库 `syn` 明确真实源，不做反射 | P2/中 | **不进入默认可执行路径**；仅离线 PCAP/防御分析；如未来做实验性 raw 研究，必须单独 build tag、独立开关、netns-only，且不暴露 Agent 任务 | [Cloudflare Spectrum DDoS 说明](https://developers.cloudflare.com/spectrum/about/ddos-for-spectrum/)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)、[RFC 4987](https://www.rfc-editor.org/rfc/rfc4987.html) |
| B06 | IP 分片/重叠/极小片/FragmentSmack 类（IPv4/IPv6） | 重组 CPU/内存耗尽；CVE-2018-5391 曾影响 Linux 重组性能；非放大 | hping3 `-f`/`--frag`、Scapy、Floodles DROPER/OVERLAP | RAW(真源) | 缺失；无 raw IP 包构造器（除 SYN） | P1/中–高 | `RawSpec` IPv4/IPv6 分片构建；netns veth + tcpdump 验证 offset/MF/DF、片数/总长上限、内核对重叠处理；测试目标仅本地 netns，不向真实主机发碎片 | [Microsoft 攻击类型](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks)、[CVE-2018-5391](https://nvd.nist.gov/vuln/detail/CVE-2018-5391) |
| B07 | ICMP Echo flood（协议 1） | 带宽/中断/回包；非放大（Smurf 另列） | hping3 `--icmp`、LOIC、MHDDoS ICMP、Floodles PINGER | RAW(真源) | 缺失；无 ICMP raw | P1/低–中 | `RawSpec` IPv4/IPv6 ICMP Echo，真实源；netns veth 抓包断言 type/code/checksum/echo id/seq；只对本地地址/广播域 mock；不加入 ping-of-death 畸形崩溃 | [Microsoft 攻击类型](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks)、[RFC 792](https://www.rfc-editor.org/rfc/rfc792.html)、[hping3](https://github.com/antirez/hping) |
| B08 | Smurf：伪造源 ICMP Echo 发往有向广播地址，由广播域主机回受害者 | 放大/反射；非通用公网可用，依赖 directed broadcast + 伪造源 | 历史 Smurf 工具、Scapy/raw PoC | 是 | 缺失；默认不加入 | P2/低 | 只在完全隔离的 netns/veth 广播域做 PCAP/防御教学；不允许真实路由广播地址；默认禁用 | [Microsoft 攻击类型（Smurf）](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks)、[RFC 792](https://www.rfc-editor.org/rfc/rfc792.html) |
| B09 | Fraggle：UDP 发往广播地址的 chargen/echo/discard 等服务，源伪造回受害者 | 历史广播放大；依赖开放 UDP 小服务与广播转发 | 历史 Fraggle 工具、Scapy PoC | 是 | 缺失；默认不加入 | P2/低 | 仅隔离广播域 mock；列出端口 7/19 等仅用于防御识别；不提供公网可用配置 | [Cloudflare Fraggle 说明](https://www.cloudflare.com/learning/ddos/fraggle-attack/) |
| B10 | IGMP flood（协议 2） | 加入组/查询处理、带宽；非主流 | Scapy、raw socket、历史 IGMP flood PoC | RAW(真源) | 缺失；无 IGMP | P2/中 | `RawSpec` 仅 netns veth + tcpdump；断言 type/max resp time/checksum；默认不启用，不加入路由器真实组播查询 | [RFC 1112](https://www.rfc-editor.org/rfc/rfc1112.html)、[MITRE T1498.001](https://attack.mitre.org/versions/v18/techniques/T1498/001/) |
| B11 | GRE flood（IP 协议 47；GRE-IP/GRE-ETH） | 带宽、解封装/校验和 CPU；Mirai/TurboMirai 常见 | Mirai `greip`/`greth`、Scapy/raw GRE 构造 | RAW(真源) | 缺失；无 GRE 封装 | P1/中 | `RawSpec` 封装固定小型内层 IPv4/以太网；Linux netns 建 GRE 对端/tcpdump，验证外层 proto=47、内层一致、总长/rate cap；不向真实 GRE/VPN 端点发 | [Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)、[APNIC Mirai 总结](https://blog.apnic.net/2017/03/21/questions-answered-mirai-botnet/)、[RFC 2784](https://www.rfc-editor.org/rfc/rfc2784.html) |
| B12 | IPsec/ESP flood（协议 50；或 UDP/4500 NAT-T 的混淆） | 加密/IPsec 处理能力、会话/SA 状态；非放大 | Scapy/strongSwan 原始测试包；公开 ESP flood PoC；Cloudflare 列 “ESP flood” | RAW(真源) | 缺失；无 ESP/IPsec | P2/中–高 | `RawSpec` 仅构造无载荷/固定短 ESP 形状的测试包，netns 抓包验证 proto=50/SPI 字段与丢弃行为；不做真实加密爆破/SA 建立 | [Microsoft 攻击类型](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks)、[RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |
| B13 | QUIC Initial/handshake flood（UDP 通常 443） | 握手/TLS 1.3 处理、连接状态、CPU；地址验证前反放大限制 3×；Initial 数据报通常 ≥1200B padding | quic-go 客户端、curl HTTP/3、h2load/quiche 测试工具、公开 QUIC flood PoC | 否 | 缺失；HTTP 向量关闭 HTTP/2/3，无 QUIC | P1/高 | `DatagramSpec`/`QUICSpec`（需真实 QUIC 库，不能只发随机 UDP）；loopback `quic-go` 或其他测试服务器，统计 Initial/Retry、源地址验证、丢包；断言不发送超 3× 的未验证响应，仅本地 | [RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/)、[MSRC CVE-2024-26190](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-26190) |
| B14 | DTLS handshake flood（UDP 应用端口） | 握手 CPU/内存、cookie 重试；无 cookie/0-RTT 场景可被反射放大 | OpenSSL `s_client -dtls`、DTLS 模糊测试/研究 PoC、Cloudflare 观测 | 否（直发）/是（反射） | 缺失；无 DTLS | P1/高 | `DatagramSpec`/`TLSSpec` 最小 ClientHello/HelloRetry；loopback OpenSSL `s_server -dtls` 或测试库，统计握手/cookie，断言 3× 反放大上限与取消；不实现反射 | [RFC 9147 §5.1](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.1)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |
| B15 | WireGuard handshake initiation flood（UDP 51820 默认） | 每包触发 Curve25519/Noise 处理；服务器 under-load cookie 缓解；非高倍率反射 | `wg`/wireguard-go、wireguard-tools、公开 VPN 测试工具 | 否 | 缺失；无 WireGuard/Noise | P2/高 | `DatagramSpec` 需要合法 Noise 握手构造/重放测试向量；loopback 两端 wireguard-go，统计 handshake initiation/response、cookie、限速；仅隔离，不复用真实 peer 公钥 | [WireGuard Quick Start](https://www.wireguard.com/quickstart/)、[WireGuard Protocol](https://www.wireguard.com/protocol/) |
| B16 | Minecraft Java/Bedrock 应用层状态/登录（Java TCP 25565；Bedrock UDP 19132） | 状态 JSON 生成、CPU/内存、登录加密/会话状态；Bedrock query 有可变响应但非高倍率 | MHDDoS MINECRAFT/MCBOT/MCPE、bedflood、公开 Minecraft bot/压测 PoC | 否 | **部分**；仅 RakNet Unconnected Ping/OCR1，缺 Java status/login 和 Bedrock 完整握手/登录 | P1/中 | `StreamSpec`：Java 用 VarInt 长度前缀的 Handshake/Status 或 Login Start；Bedrock 追加 RakNet 查询后的协议测试；loopback 测试服务器/协议 mock 断言包长度/JSON/状态计数；不实现账户破解/真实玩家登录 | [Microsoft Minecraft 端口说明](https://learn.microsoft.com/en-us/gaming/azure/reference-architectures/multiplayer-basic-game-server-hosting)、[bedflood](https://github.com/Audrise/bedflood)、[MHDDoS](https://github.com/MatrixTM/MHDDoS) |

### 6.4 状态耗尽与应用层协议（C 类，11 项）

| ID | 能力与机制（端口/线索） | 放大/资源效果 | 公开工具/PoC 名称 | RAW/伪造 | 状态/差距 | P/难度 | 接口与隔离验证 | 来源 |
|---|---|---|---|---|---|---|---|---|
| C01 | Sockstress/persist condition：建立 TCP 连接后保持零/极小接收窗口并让服务端持续重传（任意 TCP） | 服务端发送缓冲/连接状态/worker 被长期占用；Juniper 等设备历史受影响；非放大 | Outpost24 Sockstress、UFONet DUKENUKE/NUKE(sockstress) 类、公开 TCP 小窗口 PoC | RAW(真源)（高效实现）；否则普通 socket + 小 buffer | 缺失；无窗口/persist 控制 | P2/高 | `StatefulFlow` 独立 build tag；Linux netns 本地 TCP 服务 + `ss`/`/proc/net/sockstat`、发送队列/重传观测；明确 OS/内核默认窗口钳制，不把旧结果当现代通用结论；默认禁用 | [Outpost24 Sockstress 论文](https://insecure.org/stf/tcpdos/outpost24-sect-sockstress.pdf)、[CERT VU#723308](https://www.kb.cert.org/vuls/id/723308) |
| C02 | TCP small/zero receive window：通告小窗口/延迟 ACK/不读数据，压服务端发送队列（任意 TCP） | 与 Sockstress 相近但强调窗口大小/接收节奏；消耗发送 buffer 和连接资源 | Sockstress 变体、raw TCP 窗口实验脚本、Scapy | RAW(真源) 或普通 socket 调小 `SO_RCVBUF` | 缺失；无窗口调优/背压测量 | P2/高 | 同 C01 的 `StatefulFlow`；分别测试固定小窗口、零窗口、慢读；断言仅对 loopback，采集发送队列与重传计数，注意现代内核自动调窗/保护可能使效果有限 | [Outpost24 论文](https://insecure.org/stf/tcpdos/outpost24-sect-sockstress.pdf)、[CERT VU#723308](https://www.kb.cert.org/vuls/id/723308)、[RFC 793](https://www.rfc-editor.org/rfc/rfc793.html) |
| C03 | RST injection into existing connection：伪造/猜测 in-window RST 断既有 TCP（任意 TCP） | 连接中断，不是容量 DoS；需要四元组/序列号，盲攻击受 RFC 5961 challenge ACK 与随机 ISN 限制 | hping3/Scapy 构造 RST、tcpkill（本地嗅探）、研究 PoC | 是 | 缺失；不是批量 flood | P2/高 | 不加入默认；仅在隔离 netns 的已建立流上做 PCAP/序列号教学实验；验证 challenge ACK、序列号窗口校验；Agent 不暴露 | [RFC 5961](https://www.rfc-editor.org/rfc/rfc5961.html) |
| C04 | TCP Fast Open abuse：SYN 携带数据/请求，触发服务端提前处理或 cookie 响应；无 cookie Fast Open 可资源耗尽/反射 | 服务端应用/内存消耗；RFC 7413 指出若响应更大可被放大反射；现代默认不开 TFO、需 cookie | Linux TFO 测试程序、公开 TFO PoC/研究脚本 | RAW(真源) 或普通 TFO socket；反射需伪造 | 缺失；无 TFO 选项 | P2/高 | 仅 Linux netns 中显式开启 TFO 的测试服务；`StatefulFlow`/`RawSpec` 构造 SYN+data（不提供反射目标）；断言 cookie/回退与未开启 TFO 时拒绝；默认禁用 | [RFC 7413 §2.2/§5.2](https://www.rfc-editor.org/rfc/rfc7413.html) |
| C05 | IPv6 扩展头/分片/RH0 类（协议 0/43/44/60 等） | 扩展头链解析/分片重组耗尽；RH0 历史放大；现代内核默认丢弃 RH0 | Scapy、THC IPv6 toolkit、公开 IPv6 分片/扩展头 PoC | RAW(真源) | 缺失；无 IPv6 raw/fragment | P2/高 | `RawSpec` IPv6 build tag；独立 netns，tcpdump 验证 Next Header 链/长度上限；对 RH0 等默认禁用的头先确认内核策略；不向真实 IPv6 网络发 | [RFC 5095](https://www.rfc-editor.org/rfc/rfc5095.html)、[CVE-2018-5391](https://nvd.nist.gov/vuln/detail/CVE-2018-5391)、[RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.html) |
| C06 | HTTP/2 Rapid Reset（CVE-2023-44487）：大量开流后立即 RST/取消，绕过并发上限反复消耗服务端流处理 | 服务端 CPU/内存/后端；Cloudflare 2023-08 峰值 >2.01 亿 RPS | 公开 Rapid Reset PoC、HTTP/2 客户端框架（h2 库）、UFONet RAPIDRESET 命名 | 否 | 缺失；`http.Transport` 显式关闭 HTTP/2，且无 h2 流控制 | P1/高 | `App/HTTP2` 独立文件/依赖；loopback TLS HTTP/2 测试服务器（如 net/http + x/net/http2），统计 HEADERS/RST_STREAM、并发流、CPU；客户端保持 Scope、速率和流数上限；是明确 opt-in 的协议栈向量 | [Cloudflare Rapid Reset](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/)、[CVE-2023-44487](https://www.cve.org/CVERecord?id=CVE-2023-44487)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |
| C07 | HTTP/2 CONTINUATION flood（CVE-2024-27316 等）：不发送 END_HEADERS，持续 CONTINUATION 帧使头部缓冲/CPU 耗尽 | 服务端内存/CPU；不同实现受影响不同 | 公开 CONTINUATION flood PoC/研究工具、h2 测试框架 | 否 | 缺失；无 HTTP/2 | P2/高 | `App/HTTP2` 只对 loopback 测试服务器发送有界帧序列；断言 SETTINGS_MAX_HEADER_LIST_SIZE、流/帧上限与取消；不得产生无界本地内存；默认关闭 | [CERT VU#421644](https://www.kb.cert.org/vuls/id/421644)、[CVE-2024-27316](https://www.cve.org/CVERecord?id=CVE-2024-27316)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |
| C08 | HTTP/2 MadeYouReset（CVE-2025-8671）：故意触发服务端 RST_STREAM/流错误，使服务端绕过自己的并发流上限 | 服务端流处理/CPU；2025-08 披露；Cloudflare 称已有 Rapid Reset 缓解可覆盖 | Tel Aviv University 公开研究 PoC；Cloudflare 分析 | 否 | 缺失；无 HTTP/2 | P2/高 | `App/HTTP2` 在 loopback 的易受影响/已缓解服务器上分别测试；统计服务端主动 RST、流数、CPU；需 opt-in 并限制总流数/时长/目标 | [Cloudflare MadeYouReset](https://blog.cloudflare.com/madeyoureset-an-http-2-vulnerability-thwarted-by-rapid-reset-mitigations/)、[CERT VU#767506](https://www.kb.cert.org/vuls/id/767506)、[CVE-2025-8671](https://www.cve.org/CVERecord?id=CVE-2025-8671) |
| C09 | Slow Read：保持连接、以极小接收窗口/很慢速度读响应，使服务端发送缓冲和 worker 被占用（任意 HTTP/HTTPS 或原始 TCP 响应） | 低带宽、服务端内存/连接配额；非放大 | 公开 Slow Read/慢 HTTP DoS PoC、OWASP 慢 HTTP 测试方法 | 否 | 缺失；现有 `slowloris` 是慢头发送，`slowpost` 是慢体发送，均不是慢读 | **P0**/中 | `StreamSpec`：向本地测试 HTTP/TCP 响应服务发 GET 后不读/慢读，设置小 `SO_RCVBUF`，保持至时长上限；mock 统计 in-flight、服务端写阻塞/内存；断言超时回收、Scope、速率不误算；不针对 TLS 真实站点 | [Microsoft 攻击类型（Slow Read）](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks) |
| C10 | TLS 握手/重协商耗尽：大量完整或半开 TLS ClientHello/重新协商耗 CPU/内存（TCP 443 或其他 TLS 端口） | 握手密码学/会话缓存；非放大；HTTPS 流量可被 CDN/硬件加速缓解 | OpenSSL `s_client`、TLS 模糊测试/压测工具、通用 TLS 客户端库；Cloudflare 列 TLS/SSL exhaustion | 否 | **部分**；`http` 可走 HTTPS，但无 TLS 专用参数/握手统计，且默认 Transport 会复用连接，不能稳定单独压握手 | P1/中 | `StreamSpec`/`TLSSpec` 用 Go `crypto/tls` 建大量新握手（可选版本/套件上限）；loopback `httptest.NewTLSServer`/`tls.Listen` 统计握手耗时/失败/并发；与 `http` 普通请求分开计量，默认限并发/速率 | [Microsoft 攻击类型](https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks)、[Cloudflare 覆盖表](https://developers.cloudflare.com/ddos-protection/about/attack-coverage/) |
| C11 | OpenVPN 控制通道泛洪/重放（P_CONTROL_V1、P_ACK_V1；UDP/TCP 均研究；现代 OpenVPN） | 握手状态/内存/后续连接失败；不是高倍率放大 | WOOT'25 FUZZVPN 研究 artifact；公开实验代码（仅研究） | 否（直发）/反射需伪造 | 缺失；仓库 `openvpn` 仅旧 54B hard-reset，且 Agent 只直发一次不重放 | P2/高 | 不加入默认；仅隔离 netns 中运行受控 OpenVPN 2.6.x 测试实例，捕获**本实验自己生成**的握手包，验证重放/限速/日志；不得捕获真实用户流量或针对公网实例 | [WOOT'25 论文](https://www.usenix.org/system/files/woot25-chen.pdf)、[WOOT'25 slides](https://www.usenix.org/sites/default/files/conference/protected-files/woot25_slides_chen.pdf) |

### 6.5 覆盖小计

| 类别 | 候选数 | 部分 | 缺失 | P0 | P1 | P2 |
|---|---:|---:|---:|---:|---:|---:|
| A 反射/放大与协议滥用 | 21 | 1（A02） | 20 | 1 | 3（A04、A10、A11） | 17 |
| B 直接泛洪/协议专用 | 16 | 2（B04、B16） | 14 | 2（B01、B04） | 8（B02、B03、B06、B07、B11、B13、B14、B16） | 6 |
| C 状态耗尽/应用层 | 11 | 1（C10） | 10 | 1（C09） | 2（C06、C10） | 8 |
| **合计** | **48** | **4** | **44** | **4** | **13** | **31** |

> 计数说明：`部分` 项计入候选总数但不计入 `缺失`；已有 12 个规范向量不在 48 项内。`B16` 和 `C10` 虽已有相近能力，但其新增协议/控制目标具有独立价值，故按“部分”列示。A18/A19/A20/A21 等仅防御回归用途，不应被理解为默认可执行的压测功能。

---

## 7. 建议的扩展架构

### 7.1 设计原则

1. **保持“真实源 + Scope”作为默认不变量。** 不新增 `SpoofSource`、`ReflectorList`、`AmplifyReplyTo` 一类公共 API；不为反射向量提供 Agent/CLI 开关。任何涉及第三方回包的实验不进入 `internal/stress` 默认可执行路径，必要时留在独立 `research/` 实验包并永久禁用网络外部目标。
2. **raw 能力继续按平台隔离。** 现有 `syn_linux.go`/`syn_other.go` 的 build-tag 模式可复用：`raw_tcp_linux.go`、`raw_ip_linux.go`、`raw_ipv6_linux.go` 与对应 stub；默认 Agent 二进制不引入 raw 依赖，只有显式构建 tag/能力探测和 root/CAP_NET_RAW 才启用。
3. **策略下沉到 C2。** 在任务落库前使用 `cfg.Lab` 校验：vector 白名单/实验级别、目标 IP/端口范围、速率、并发、时长、总字节、总尝试数；payload 只能缩小，不能扩大。Agent 不应用 payload 自建 allow-list 来替代服务端策略。`docs/TOXNET-V2-RESEARCH.md:285-295` 已识别此问题，扩容前先修。
4. **把“尝试”与“实际负荷”分开。** 加入 `MaxBytes`、`MaxBytesPerSecond`、`PerTargetConcurrency`、`HoldDuration`、`MaxInFlight`、`PayloadCap`；对 stateful 向量单独计 `Held`/`Opened`/`Reset`/`Timeouts`。当前 `MaxRequests` 不能约束 Slowloris/SlowPOST 的持有时间，也不能约束 1MiB TCP payload 的总带宽。
5. **显式能力分级。** `VectorDescriptor` 带 `SafetyClass`：`default`（现有纯 Go/真实源）、`experimental`（多线程大 payload、QUIC/DTLS/TLS/h2，需 opt-in）、`raw`（Linux build tag、root、`--allow-raw`）、`research-fixture`（只在测试代码/mock 使用，不注册到 CLI/Agent）。默认只注册 `default`。
6. **输入类型化。** `PayloadSize` 在不同向量里语义混杂（UDP/TCP 字节数、HTTP body 大小、DNS 标签预算、slowpost chunk、协议包校验预算）；建议保留旧字段兼容，同时新增 `VectorOptions` 结构（按向量类型校验），CLI 默认值改为“未指定”，由向量各自给默认值，避免 `slowpost` 的 512 默认冲突。

### 7.2 Go 接口草图（仅接口，不含包构造/攻击代码）

```go
// VectorDescriptor 是注册表静态元数据；不含任何目标或响应地址。
type VectorDescriptor struct {
    Name        string
    Layer       string   // "l3", "l4", "l7", "http2", ...
    SafetyClass string   // default | experimental | raw | research-fixture
    Platforms   []string // 例如 linux 才可 raw
    NeedsRaw    bool
    Defaults    VectorOptions
    Validate    func(VectorOptions) error
}

type Vector interface {
    Descriptor() VectorDescriptor
    Run(ctx context.Context, env *RunEnv, cfg VectorConfig) (VectorStats, error)
}

// 固定/模板化 UDP 协议向量。实现只返回本端要发送的单包，不接收“受害者地址”。
type DatagramTemplate interface {
    Name() string
    MaxPacket() int
    Build(seed uint64, dst Target) ([]byte, error)
    ValidateReply([]byte) error // 仅供单次只读 preflight，不参与 flood 回写
}

// 有连接/状态的应用流（SSH 以外的游戏登录、TLS、Slow Read、持久 TCP）。
type StreamScript interface {
    Name() string
    Dial(ctx context.Context, dst Target) (net.Conn, error)
    Exchange(ctx context.Context, conn net.Conn, limits StreamLimits) error
}
```

- `runProtocolUDP` 可泛化为 `runDatagram`：统一维护 `RateLimit`、`MaxRequests`、`MaxBytes`、`Scope`、取消与统计；`DatagramTemplate` 只做包模板，不接触目标列表之外的网络。
- `runTCP`/`slowloris`/`slowpost` 可抽公共 `dial + hold + writeLoop`；`Slow Read`、`TCP data/stomp`、TLS 握手作为 `StreamScript`，但仍走同一 `checkTarget`/budget。
- raw 向量使用 `RawPacket` 构建器返回完整的受限帧；`RawSpec` 明确 `Spoof` 字段为 false 并在编译/注册阶段拒绝。B01/B02/B03/B06/B07/B10/B11/B12 可共享 IP/TCP/校验和工具；**不实现任意源地址字段**。
- QUIC/DTLS/HTTP2 建议放独立文件/子包并依赖白名单化：`quic-go`/`x/net/http2` 等只有在引入第三方依赖评审后才使用；没有依赖时，优先以标准库 + 最小协议实现/测试 mock 为限，避免为“向量数量”引入大型攻击工具代码。

### 7.3 推荐分阶段

| 阶段 | 内容 | 退出条件 |
|---|---|---|
| 阶段 0（先修基础） | 修 README/TOXNET 文档口径；CLI `slowpost` 默认值；服务端 Scope 策略；统一 stats；为所有现有向量补 `MaxBytes`/取消/边界测试 | 文档与 `RunVector` 一致；默认 Agent 无法通过 payload 扩大策略；回归测试通过 |
| 阶段 1（P0，4 项） | A02 DNS 水刑模式；B01 ACK raw 真源；B04 持续 TCP 数据/stomp；C09 Slow Read | 每项至少：纯包/流单测 + loopback/veth mock + Scope 拒绝 + 速率/时长/取消 + 资源上限；默认非 raw 不引入 root |
| 阶段 2（P1） | A04 SSDP 直发；A10 CoAP 直发；A11 WSD 直发；B02/B03 RST/FIN（复用 raw）；B06 分片；B07 ICMP；B11 GRE；B13 QUIC；B14 DTLS；B16 Minecraft；C06 Rapid Reset；C10 TLS 握手 | 每项有协议解析 mock 或 netns 夹具；仅 loopback/netns；默认不注册高危项；QUIC/DTLS/h2 依赖与内存上限评审通过 |
| 阶段 3（P2/仅防御） | 反射协议解析 mock、Sockstress、TFR 等 stateful 研究、HTTP/2 其他变体、软硬件特定 CVE | 只留在测试或独立实验构建；不暴露公网目标；无放大器发现/反射调度；由维护者按实际需求逐项批准 |

### 7.4 隔离测试方法

1. **单测/黄金包**：像现有 `TestProtocolVectorPacketsLoopback` 一样，对每个 builder 做长度、字段、校验和、时间戳/GUID 非确定性但范围正确的断言；对 `Scope` 拒绝在发送前做断言。
2. **Loopback mock**：所有普通 UDP/TCP 协议优先在 `127.0.0.1`/`::1` 随机端口起 mock，不绑定公网接口；协议解析器由测试自行启动，响应大小设硬上限（例如固定小响应），只检验请求形状/计数/限速。端口用临时端口而非真实服务端口，避免测试机被暴露。
3. **指定协议 mock**：
   - DNS：递归 mock + 权威 mock 两实例；支持 EDNS0 OPT、DO、NXDOMAIN、固定 zone 后缀；断言 QNAME 变化但 suffix 固定；不配置大响应/反射器角色。
   - NTP：UDP mock 检查 48B 头/version/mode；mode 7 只在 loopback 做短响应。
   - SSDP：UDP mock 解析 `M-SEARCH`，回固定小型单播 200；不发组播。
   - CLDAP/LDAP：UDP BER mock 解析 SearchRequest，回固定小 SearchResultEntry；断言 messageID。
   - CoAP：UDP mock 解析 CON/GET/Uri-Path，回固定小 2.05；WS-Discovery 同理用 SOAP mock。
   - DVR：JSON mock 只回短 `client.notifyDevInfo` 结构；明确不是 RFC 2131。
4. **raw/netns 夹具**：仅在 Linux 临时 network namespace + veth/loopback 中运行；用 `tcpdump`/`tshark` 或 AF_PACKET 只读捕获校验字段、包数、速率、无外部目的地址；测试结束删除 netns。Linux 专有测试用 `//go:build linux`，非 Linux 只跑解析/配置校验。
5. **应用层**：`httptest.NewServer`/`httptest.NewTLSServer` 做 HTTP/1.1、TLS、Slow Read；HTTP/2 用测试服务器 `http2.ConfigureServer` 或等价最小 mock；统计 `StreamsOpened`、`Resets`、`Headers`、握手耗时；不访问真实域名。
6. **资源与安全断言**：每项至少验证——① 缺失/非法 Scope 先拒；② 超出并发/时长/尝试/字节的输入拒绝；③ RateLimit 0/上限/非法值行为；④ ctx 取消在宽限内释放；⑤ 不向 Scope 外的任何地址发包（抓包/连接记录）；⑥ 统计不把错误计为成功；⑦ mock 不可从非 loopback 地址访问。
7. **不做的测试**：不启动开放放大器、不扫描公网反射器、不测试真实第三方服务、不验证 `X-Forwarded-For` 伪造效果对真实 WAF、不引入真实用户凭据/租户密钥。若需研究真实攻击效果，应在独立批准的实验网络和更高层级评审下进行，不属于本仓库默认测试。

---

## 8. 建议优先级与验收摘要

### P0（先做，4 项）

1. **A02 DNS 水刑/随机子域增强**：最小改动、与现有 `dnsq` 最接近；验收：固定 zone 后缀、标签预算、EDNS0 开关、loopback 递归+权威 mock 统计 NXDOMAIN 与查询速率；现有 `TestDNSQueryFloodLoopback` 继续通过；文档修正“dnsq 已等价水刑”的误读。
2. **B01 TCP ACK 标志洪泛（真实源 raw Linux）**：验收：40B IPv4+TCP ACK 带正确校验和、真实出口源 IP、IPv4 only（v1）、需 CAP_NET_RAW、Scope 先于 socket、并发/速率/时长/字节上限、netns 抓包统计；同引擎预留 RST/FIN（B02/B03）位。
3. **B04 持续 TCP 数据/stomp**：验收：`tcp` 新增持久写入模式；mock 统计每条连接读取字节/持续时长/并发；超时/取消回收；不改变现有一次性 `tcp` 默认语义；RateLimit 对每次 attempt/每连接和每 chunk 的语义文档化。
4. **C09 Slow Read**：验收：loopback HTTP/TCP 大响应 mock；小接收缓冲/不读模式；服务端写阻塞/内存上升可在受控阈值内观测；时长上限和取消回收；与 Slowloris/SlowPOST 对比矩阵。
5. **横向前置项**：统一 stats、服务端策略、文档校正、CLI 默认值修复。它们不是新向量，但不做会使上述 P0 的结果不可解释或不安全。

### P1/P2 采用顺序建议

- P1 中优先：**A04 SSDP、A10 CoAP、A11 WSD**（纯 UDP、真实源、mock 成本低）→ **B16 Minecraft Java 状态**（真实源、常见）→ **C10 TLS 握手**（标准库可做）→ **B06/B07/B11**（复用 raw 框架）→ **B13 QUIC、B14 DTLS、C06 Rapid Reset**（需新栈，最后做）。
- P2 中，协议反射类（A01、A03、A05–A09、A12–A17、A18–A21）只做**解析器/mock/补丁回归**，不进入默认 `stress` 执行路径；Sockstress/TFO/IPv6 扩展头/B05/B08/B09/C03/C11 属于高风险或小众研究，不应当作为“向量数量”粗放扩张。

---

## 9. 关键来源索引

### 9.1 分类、监管与研究

- CISA TA14-017A, *UDP-Based Amplification Attacks*: https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks
- CISA TA14-013A, *NTP Amplification Attacks Using CVE-2013-5211*: https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211
- MITRE ATT&CK T1498.002 Reflection Amplification: https://attack.mitre.org/versions/v18/techniques/T1498/002/
- MITRE ATT&CK T1499.001 OS Exhaustion Flood: https://attack.mitre.org/versions/v19/techniques/T1499/001/
- MITRE ATT&CK T1499.003 Application Exhaustion Flood: https://attack.mitre.org/versions/v19/techniques/T1499/003/
- Microsoft Learn, *Types of attacks Azure DDoS Protection mitigates*: https://learn.microsoft.com/en-us/azure/ddos-protection/types-of-attacks
- AWS, *Best Practices for DDoS Resiliency* (updated 2026-08): https://docs.aws.amazon.com/whitepapers/latest/aws-best-practices-ddos-resiliency/aws-best-practices-ddos-resiliency.html
- Imperva, *DDoS Attack Types & Mitigation Methods*: https://www.imperva.com/learn/ddos/ddos-attacks/
- Cloudflare, *Attack coverage* (updated 2026-12): https://developers.cloudflare.com/ddos-protection/about/attack-coverage/

### 9.2 协议规范/厂商研究

- RFC 8482（DNS ANY 最小响应）: https://www.rfc-editor.org/rfc/rfc8482.html
- RFC 6891（EDNS0）: https://www.rfc-editor.org/rfc/rfc6891.html
- RFC 5905（NTPv4）: https://www.rfc-editor.org/rfc/rfc5905.html
- RFC 864（CharGEN）: https://www.rfc-editor.org/rfc/rfc864.html
- RFC 865（QOTD）: https://www.rfc-editor.org/rfc/rfc865.html
- RFC 1350（TFTP）: https://www.rfc-editor.org/rfc/rfc1350.html
- RFC 7252（CoAP）: https://www.rfc-editor.org/rfc/rfc7252.html
- RFC 3416（SNMPv2 PDU）: https://www.rfc-editor.org/rfc/rfc3416.html
- RFC 1001 / RFC 1002（NetBIOS）: https://www.rfc-editor.org/rfc/rfc1001.html / https://www.rfc-editor.org/rfc/rfc1002.html
- RFC 1833（ONC RPC bindings/portmap）: https://www.rfc-editor.org/rfc/rfc1833.html
- RFC 6762（mDNS）: https://www.rfc-editor.org/rfc/rfc6762.html
- RFC 1058（RIPv1）: https://www.rfc-editor.org/rfc/rfc1058.html
- RFC 4511（LDAP）: https://www.rfc-editor.org/rfc/rfc4511.html
- RFC 4987（SYN flood 与缓解）: https://www.rfc-editor.org/rfc/rfc4987.html
- RFC 7413（TCP Fast Open）: https://www.rfc-editor.org/rfc/rfc7413.html
- RFC 9000 §8.1（QUIC 地址验证/3×反放大）: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1
- RFC 9147 §5.1（DTLS 1.3 DoS 对策）: https://www.rfc-editor.org/rfc/rfc9147.html#section-5.1
- RFC 5095（废弃 IPv6 RH0）: https://www.rfc-editor.org/rfc/rfc5095.html
- RFC 5961（TCP 挑战 ACK/盲重置缓解）: https://www.rfc-editor.org/rfc/rfc5961.html
- I-D draft-mattsson-core-coap-attacks, *Attacks on CoAP*: https://datatracker.ietf.org/doc/html/draft-mattsson-core-coap-attacks
- Akamai, *What Is a CLDAP Reflection DDoS Attack?*: https://www.akamai.com/glossary/what-is-a-cldap-reflection-ddos-attack
- Akamai, *New DDoS Vector Observed in the Wild: WSD Attacks Hitting 35/Gbps*: https://www.akamai.com/blog/security/new-ddos-vector-observed-in-the-wild-wsd-attacks-hitting-35gbps
- Cloudflare, *Memcrashed*: https://blog.cloudflare.com/memcrashed-major-amplification-attacks-from-port-11211/
- Memcached 1.5.6 Release Notes（默认关闭 UDP）: https://docs.memcached.org/releasenotes/releasenotes156/
- CERT/CC VU#550620（mDNS 跨链路单播响应）: https://www.kb.cert.org/vuls/id/550620
- Shadowserver, *Open DVR DHCPDiscover Report*: https://www.shadowserver.org/what-we-do/network-reporting/open-dvr-dhcpdiscover-report/
- Phenomite AMP-Research, DVR DHCPDiscover: https://github.com/Phenomite/AMP-Research
- NSFOCUS, *TFTP 反射攻击分析报告*: https://blog.nsfocus.net/tftp-reflection-attack-analysis-report/
- Valve Developer Community, *Server queries*: https://developer.valvesoftware.com/wiki/Server_queries
- TeamSpeak, *Which ports does the TeamSpeak 3 server use?*: https://support.teamspeak.com/hc/en-us/articles/360002712257-Which-ports-does-the-TeamSpeak-3-server-use
- Microsoft Learn, *Basic game server hosting*（Minecraft 默认端口）: https://learn.microsoft.com/en-us/gaming/azure/reference-architectures/multiplayer-basic-game-server-hosting
- Debian manpage openvpn(8)（默认 UDP/1194）: https://manpages.debian.org/trixie/openvpn/openvpn.8.en.html
- WireGuard Quick Start（默认 51820）: https://www.wireguard.com/quickstart/
- WireGuard Protocol: https://www.wireguard.com/protocol/
- Outpost24 Sockstress 论文: https://insecure.org/stf/tcpdos/outpost24-sect-sockstress.pdf
- CERT/CC VU#723308（Sockstress/持久连接）: https://www.kb.cert.org/vuls/id/723308
- CERT/CC VU#421644（HTTP/2 CONTINUATION flood）: https://www.kb.cert.org/vuls/id/421644
- CERT/CC VU#767506（MadeYouReset）: https://www.kb.cert.org/vuls/id/767506

### 9.3 2024–2026 新增/趋势

- CVE-2024-47850, CUPS: https://www.cve.org/CVERecord?id=CVE-2024-47850
- Akamai, *When CUPS Runneth Over: The Threat of DDoS*: https://www.akamai.com/blog/security-research/october-cups-ddos-threat
- Ubuntu CVE-2024-47850: https://ubuntu.com/security/CVE-2024-47850
- CVE-2024-38520, SoftEther L2TP: https://vulnerability.circl.lu/vuln/cve-2024-38520
- SoftEther GHSA: https://github.com/SoftEtherVPN/SoftEtherVPN/security/advisories/GHSA-j35p-p8pj-vqxq
- SoftEther OpenVPN-compat issue #1001: https://github.com/SoftEtherVPN/SoftEtherVPN/issues/1001
- fastd v23 release notes / CVE-2025-24356: https://fastd.readthedocs.io/en/latest/releases/v23.html
- rustdesk-server issue #670 / CVE-2026-30784: https://github.com/rustdesk/rustdesk-server/issues/670
- RustDesk 1.1.16 update note: https://github.com/Entware/Entware/issues/1270
- WOOT'25, *FUZZVPN: Finding Vulnerabilities in OpenVPN*: https://www.usenix.org/system/files/woot25-chen.pdf
- WOOT'25 slides: https://www.usenix.org/sites/default/files/conference/protected-files/woot25_slides_chen.pdf
- MSRC CVE-2024-26190 (Microsoft QUIC DoS): https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-26190
- Cloudflare, *2025 Q3 DDoS threat report*: https://blog.cloudflare.com/ddos-threat-report-2025-q3/
- NETSCOUT ASERT, *Aisuru and Related TurboMirai Botnet DDoS Attack Mitigation and Suppression*, Oct 2025: https://www.netscout.com/blog/asert/asert-threat-summary-aisuru-and-related-turbomirai-botnet-ddos
- Cloudflare, *HTTP/2 Rapid Reset*: https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/
- Cloudflare, *MadeYouReset*: https://blog.cloudflare.com/madeyoureset-an-http-2-vulnerability-thwarted-by-rapid-reset-mitigations/
- APNIC, *Your questions answered about Mirai Botnet*: https://blog.apnic.net/2017/03/21/questions-answered-mirai-botnet/

### 9.4 公开工具（只列名称/仓库，不提供使用配置）

- MHDDoS: https://github.com/MatrixTM/MHDDoS
- UFONet: https://github.com/epsylon/ufonet
- Floodles: https://github.com/franckferman/Floodles
- hping3: https://github.com/antirez/hping
- gosynflood: https://github.com/rootVIII/gosynflood
- bedflood: https://github.com/Audrise/bedflood
- LOIC: https://github.com/NewEraCracker/LOIC

---

## 10. 仓库证据索引（静态阅读）

| 文件 | 关键行 | 用途 |
|---|---|---|
| `internal/stress/stress.go` | 24-46, 95-188, 196-272 | HTTP 配置、Scope/端口校验、上限、速率、重定向、KeepAlive/NoCache、统计口径 |
| `internal/stress/vectors.go` | 20-67, 82-166, 169-263, 266-473 | VectorConfig、limiter、目标校验、12 向量分派、UDP/TCP/Slowloris |
| `internal/stress/dnsq.go` | 14-89, 102-129 | 随机标签 DNS 查询、参数限制、无 EDNS/固定域 |
| `internal/stress/slowpost.go` | 13-30, 34-139 | RUDY 默认值/上限、1GiB Content-Length、2s chunk、计数语义 |
| `internal/stress/protocol_floods.go` | 16-23, 32-112, 114-169, 181-239, 246-349 | 固定包模板、校验器、真实源发包、PayloadSize 仅校验 |
| `internal/stress/syn_linux.go` | 23-68, 70-85, 95-165 | raw SYN、真实源 IP、40B 包、校验和、权限/cap |
| `internal/stress/syn_other.go` | 1-15 | 非 Linux `ErrRawSocket` |
| `internal/stress/vectors_test.go` | 198-283 | DNS 形状、Scope/上限、别名/未知向量、非 Linux SYN |
| `internal/stress/protocol_floods_test.go` | 139-183, 281-359, 400-555 | 固定长度/loopback、限速取消、校验器成功/失败/超时/TeamSpeak 跳过 |
| `internal/stress/evolution_test.go` | 64-128, 182-326 | KeepAlive/NoCache、slowpost 形状/chunk/取消 |
| `internal/stress/stress_test.go` | 15-38 | HTTP Scope/计数基础回归 |
| `cmd/stress/main.go` | 34-50, 60-64 | 12 向量 flag 帮助、payload 默认 512、CLI 路由 |
| `internal/agent/postexploit.go` | 147-148, 650-688 | `attack` 分派、payload 字段、Agent 自建 Scope、未映射高级选项 |
| `internal/propagation/scope.go` | 16-70, 99-105 | CIDR/protected 检查、IP 字面量、端口/协议字段语义 |
| `README.md:145`, `README.zh-CN.md:145` | 单行 | README 仅列 9 类，漏 slowloris/slowpost/raknet-handshake |
| `docs/TOXNET-V2-INTEGRATION.md` | 195-206 | 只列 4 个 ToxNet 协议向量；PayloadSize 校验说明 |
| `docs/TOXNET-V2-RESEARCH.md` | 6, 82-89, 285-295 | 历史状态说明、Scope 由 payload 自建的既有风险 |
| `docs/ATTACK-COVERAGE.md` | 18 | 当前 12 向量完整映射 |
| `docs/research/GITHUB-DDOS-TOOLS.md` | 190-200, 225-262 | 早期压力工具调研，含已被 slowpost/raknet-handshake 更新的旧结论 |

---

**最终结论重申**：现有代码的真实能力是 **12 个规范向量、真实源、Scope 关闭式、无反射/无伪造**；文档只准确到 9 类。调研新增 **48 个候选能力项**（44 缺失、4 部分），最高优先级是 **A02 DNS 水刑增强、B01 ACK raw 真源、B04 持续 TCP 数据、C09 Slow Read**。真正的反射放大（DNS/NTP/SSDP/CLDAP/Memcached/CharGEN/QOTD/TFTP/CoAP/WS-Discovery 等）以及 OpenVPN/QUIC/DTLS/WireGuard 的滥用细节应继续作为**防御 mock 与检测回归**，不应以“手段更多”为由加入默认可执行攻击路径。
