# Atomic-Lab 应用层压测（L7 DDoS）能力调研与扩展建议

> 调研角色：ddos-app-research（只读调研 + 公开资料核实）  
> 范围：仅授权隔离靶场防御/压测研究；**未对任何真实目标发包、未运行任何攻击**；本文不提供可运行攻击脚本、不提供绕过防护的完整实现、不摘录任何实验室 token/口令/密钥。  
> 源码快照：`Y:\do\atomic-lab`，行号为当前快照行号；调研日期：2027-01-01。  
> 结论性质：**“已有/部分”由源码直接支撑；“缺失/新增/P0/P1/P2”为设计建议，不代表已实现。**

---

## 0. 结论摘要

1. **现有应用层能力比文档描述的略多，但仍是“HTTP/1.1 + 三种慢速 + 一种随机 DNS 查询”的窄集合。** `stress.RunVector` 注册 12 个规范向量名（`http`、`udp`、`tcp`、`syn`、`slowloris`、`slowpost`、`dnsq`、`teamspeak`、`raknet`、`raknet-handshake`、`openvpn`、`vse`；另有别名 `dns`、`nxdomain` → `dnsq`）。其中与 L7 直接相关的是 `http`、`slowloris`、`slowpost`、`dnsq` 四个；`teamspeak`/`raknet`/`raknet-handshake`/`openvpn`/`vse` 是固定报文形状的协议层 UDP 向量；`udp`/`tcp`/`syn` 属 L4 洪泛，本文仅作边界说明（`internal/stress/vectors.go:170-264`、`docs/ATTACK-COVERAGE.md:18`）。
2. **HTTP 向量是 HTTP/1.1 的固定 URL 请求洪泛，不含任何 HTTP/2 帧级能力。** 支持 7 种方法、非 GET/HEAD 可带 0–1 MiB 随机 body、随机 UA/Accept/Accept-Language/Cache-Control/X-Forwarded-For/X-Real-IP、`NoCache` 头、显式 `KeepAlive` 复用连接、最多 5 次重定向且每跳复查 Scope；固定 URL 轮询，**不随机路径/查询串、不发 Referer、不支持 pipelining/Range/分块慢发/慢读**。`ForceAttemptHTTP2:false` 且未设置 `Protocols`；按当前 Go 1.27.5 `net/http` 文档，`Transport` 默认不启用 HTTP/2，因此 HTTPS 目标也是 HTTP/1.1。TLS 使用系统根证书校验，无自签证书豁免、无 SNI/ALPN 选择（`internal/stress/stress.go:24-46,95-273`）。
3. **慢速攻击只有两个形态：`slowloris`（不完整请求头）和 `slowpost`（RUDY，Content-Length 1 GiB + 每 2 秒滴灌 1–256 字节随机体）。** 两者都是明文 TCP、每个 worker 同时只持一条连接、每连接只算一次 Attempt；没有 TLS 变体、`Transfer-Encoding: chunked` 慢发、Slow Read（小接收窗口/慢读响应）或可配置节奏（`vectors.go:400-474`、`slowpost.go:13-140`）。
4. **`dnsq` 是“随机 QNAME 的直接 UDP 查询洪泛”，不是带固定目标 zone 的 DNS water torture。** 查询名由 1–3 个随机 `[a-z0-9]` 标签组成，编码后总预算默认 24、上限 63 字节，QTYPE=A、QCLASS=IN、RD=1、随机事务 ID；不附加受害域名后缀，不读响应、不启用 EDNS/DNSSEC、不伪造源地址（`dnsq.go:14-130`）。
5. **Agent 的 `attack` 任务落后于 CLI。** `attackTask` 的 payload 只映射了 vector/targets/urls/allowed_cidrs/protected_ips/concurrency/duration_sec/max_requests/payload_size/method/randomize/rate/timeout_ms；CLI 已有的 `keep_alive`、`no_cache`、`validate_response`、`response_timeout` **没有暴露给 C2**（`internal/agent/postexploit.go:650-688` vs `cmd/stress/main.go:33-65`）。同时 `randomize` 在 CLI 默认 `true`、在 Agent payload 缺省为 `false`。
6. **调研新增 44 个候选项（去重后）：P0 11 项、P1 23 项、P2 10 项。** 分布在 HTTP/1.1（10）、HTTP/2（9）、HTTP/3/QUIC（4）、TLS/DTLS（5）、WebSocket/gRPC/GraphQL（6）、DNS/邮件/API/LLM/其他（10）六族；矩阵见 §3。
7. **Top P0（建议下一迭代直接做）：** ① HTTP/2 传输基线（TLS ALPN `h2` + h2c）+ Rapid Reset/流取消；② HTTP/2 CONTINUATION flood；③ HTTP/2 SETTINGS/PING/空 DATA 控制帧与空帧洪泛（共用帧层）；④ HTTP/1.1 随机 URL/查询串 cache-buster；⑤ Slow Read；⑥ `Transfer-Encoding: chunked` 慢速请求体；⑦ 完整 TLS 握手洪泛；⑧ DNS water torture 固定 zone 后缀升级。这 8 组对应 11 个编号项（见 §3.3）。
8. **依赖缺口很小但明确：当前 `go.mod` 只有 `BurntSushi/toml`、`golang.org/x/crypto`、`golang.org/x/sys`、`modernc.org/sqlite`（含间接依赖），没有 `golang.org/x/net`、没有 `quic-go`、没有 gRPC/WebSocket/DTLS 库。** 帧级 h2 需 `golang.org/x/net/http2`（≥ v0.23.0 以包含 GO-2024-2687 修复）；h3/QUIC 需 `quic-go`（≥ v0.55.0 以避开客户端 `CVE-2025-59530` 崩溃）；其余按 §3.2 表按需引入，并建议把测试用 mock 服务器依赖放进独立 testkit/构建标签，避免膨胀 Agent 二进制。
9. **2024–2026 最值得在本地 mock 上做回归的公开问题：** HTTP/2 CONTINUATION 系列（CVE-2024-27316 Apache、CVE-2023-45288 Go、CVE-2024-27983 Node.js、CVE-2024-30255 Envoy）；MadeYouReset（CVE-2025-8671 / VU#767506，Tomcat CVE-2025-48989，2025-08-13 披露）；HTTP/2 Bomb（CVE-2026-49975，2026-06 披露，HPACK 膨胀 + 流控窗口停滞；影响 nginx/Apache/IIS/Envoy/Pingora）；QUIC SCID 哈希碰撞 DoS（NCC Group，2025-02-18 协调披露，多实现中招）；AI 推理资源耗尽（vLLM CVE-2025-46560 / CVE-2025-62426 / CVE-2025-62372、Ollama CVE-2024-39721、OWASP LLM10:2025）。完整表见 §2.8。

---

## 1. 现有实现盘点（源码事实）

### 1.1 调用链与文件

| 文件 | 作用 | 关键位置 |
|---|---|---|
| `internal/stress/stress.go` | HTTP/1.1 向量 `Run(ctx, Config)`；Scope 校验、方法/body/头/keep-alive/重定向/限速/并发控制 | `Config` 24-46；`Run` 95-273；`scopePortForURL` 74-93 |
| `internal/stress/vectors.go` | 统一入口 `RunVector(ctx, VectorConfig)` 与 `udp`/`tcp`/`slowloris`；限速器、尝试计数、目标解析 | `VectorConfig` 20-67；`RunVector` 170-264；`runSlowloris` 400-474 |
| `internal/stress/slowpost.go` | RUDY（慢 POST）向量 | 常量 13-23；`runSlowPost` 34-140 |
| `internal/stress/dnsq.go` | UDP 随机 QNAME DNS 查询洪泛 | `runDNSQ` 17-90；`buildDNSQuery` 104-130 |
| `internal/stress/protocol_floods.go` | 固定协议形状 UDP（teamspeak/raknet/raknet-handshake/openvpn/vse）与可选单次响应校验 | 包长 32-44；构造器 49-100；校验 137-239；`runProtocolUDP` 246-350 |
| `internal/stress/syn_linux.go` / `syn_other.go` | Linux raw IPv4 SYN 洪泛；非 Linux 返回 `ErrRawSocket` | `runSYN` 95-165；stub 13-15 |
| `cmd/stress/main.go` | 独立 CLI：flag → `stress.RunVector` → JSON 统计 | 33-72 |
| `internal/agent/postexploit.go` | Agent `attack` 任务 → `stress.RunVector` | `attackTask` 650-688 |
| `internal/propagation/scope.go` | 允许 CIDR + 保护 IP；`CheckAddr` 只接受 IP 字面量 | `NewScope` 18-39；`CheckAddr` 62-71；`Check` 100-105 |
| `go.mod` | 依赖清单 | 直接依赖 4 个；无 `x/net`、无 `quic-go` |

### 1.2 `http` 向量（HTTP/1.1 请求洪泛）

入口：`RunVector` 在 `vector=="http"` 时把 `URLs`（为空时回落到 `Targets`）交给 `Run`（`vectors.go:208-223`）。

| 维度 | 实现事实（源码） |
|---|---|
| 目标范围 | 仅 `http`/`https` URL；host 必须是 IP 字面量（`Scope.Check → CheckAddr` 拒绝域名）；端口缺省 http=80、https=443，显式端口必须 1–65535；每次重定向（最多 5 跳）都重新检查协议/用户信息/端口/Scope，否则失败（`stress.go:74-117,168-188`；`scope.go:62-71`） |
| 方法 | 白名单 `GET POST HEAD PUT DELETE OPTIONS PATCH`，大小写规范化，默认 GET；其它方法拒绝（`stress.go:59,143-149`） |
| 请求体 | `BodySize` 0–1,048,576 字节；仅在方法不是 GET/HEAD 时附加；payload 为**一次性生成后复用的随机字节**，`Content-Type: application/octet-stream`（`stress.go:150-159,224-235`） |
| 头部 | 固定基础头；`RandomizeHeaders=true` 时随机：UA（8 个固定串：Chrome/Firefox/Safari/iPhone/curl/Wget/python-requests/Go）、`Accept: */*`、Accept-Language（4 选 1）、Cache-Control（3 选 1）、`X-Forwarded-For`/`X-Real-IP`（随机 `10.x.x.x` 私有地址**仅作头值，不是源地址伪造**）。**无 Referer/Cookie/自定义头注入**（`stress.go:48-57,236-243`） |
| 缓存相关 | `NoCache=true` 时每请求加 `Cache-Control: no-cache` + `Pragma: no-cache`（`stress.go:43-45,244-247`）；**不随机 URL/路径/查询串，不改 Cookie** |
| 连接 | `http.Transport`：`MaxIdleConns=conc*2`、`MaxIdleConnsPerHost=conc`、`MaxConnsPerHost=0`（不限制总连接）、`IdleConnTimeout=30s`、`DisableCompression=true`、`ForceAttemptHTTP2=false`；未设置 `Protocols`（Go 1.27.5 下 Transport 默认不启用 HTTP/2）→ **HTTP/1.1（HTTPS 亦然）**（`stress.go:160-167`） |
| KeepAlive | `true` 时显式 `Connection: keep-alive` 并把响应体最多读完 1 MiB 以复用连接；`false` 时只读最多 4096 字节后关闭，但 Go Transport 仍可能复用已读完的小响应连接（**不是每请求新建连接**）（`stress.go:39-46,248-269,275-278`） |
| 超时/取消 | `http.Client.Timeout=Timeout`（`Run` 默认 5s；经 `RunVector` 默认 3s）；请求上下文受运行 `duration` 约束；默认 `duration=10s`，上限 5 分钟；`MaxRequests` 默认 10,000（`Run`）/100,000（`RunVector`），上限 10,000,000；`Concurrency` 默认 10（`Run`）/16（`RunVector`），上限 256（`stress.go:118-142`；`vectors.go:178-198`） |
| 速率 | `RateLimit` 是**全局**尝试/秒（0=不限；内部上限 1,000,000/s）；每个请求尝试都先过限速器（`stress.go:196,208-212`；`vectors.go:88-122`） |
| 统计 | `Requests/Errors/DurationMs`；HTTP 的 `Bytes` 不统计；不区分状态码、不统计连接数/读字节/延迟；`Sent=Requests`（含失败尝试）（`stress.go:61-65,251-272`；`vectors.go:222`） |
| 认证/证书 | HTTPS 使用系统根证书校验；无 `InsecureSkipVerify`/自定义 CA/SNI，故自签 `httptest.NewTLSServer` 会在校验阶段失败，测试需 HTTP 或额外信任配置（当前代码无此选项） |

> 小结：现有 `http` 是“固定 URL 的 HTTP/1.1 方法+body+有限头随机化+可选 no-cache/keep-alive”的洪泛器；它对 CDN 缓存绕过只做到 `Cache-Control`/`Pragma` 头级别，没有 URL 维度随机化。

### 1.3 `slowloris`（不完整请求头占用）

- 目标：`ip:port` 字面量，普通 TCP；每个 worker 循环：拨号 → 写一段**不含终止空行的请求头**（请求行 + Host + UA + Accept + Accept-Language + Connection: keep-alive + `X-Request-Id`）→ 之后每 **3 秒**追加一行 `X-Pad-<n>: keep-alive\r\n`，直到运行结束/写失败 → 关闭连接 → 继续下一个连接（`vectors.go:400-474`）。
- 每个 worker 同时只持有一条连接，最大并发连接数 = `Concurrency`；`Attempts`/`MaxRequests` 计连接尝试；`PayloadSize`/`Method`/`Randomize` 等对本向量无意义；`RateLimit` 限制连接建立速率；`Timeout` 是写超时。
- 限制：明文 TCP、无 TLS、节奏固定 3s、头部形状固定、`Host` 为裸 IP（不带端口）、不读响应、不含 RSET/慢发 body 变体。

### 1.4 `slowpost`（RUDY：完整头 + 巨大 Content-Length + 滴灌）

- 每个 worker 拨号后发送**完整** POST 头：`POST /<n>`、`Host: ip:port`、普通 UA、`Content-Type: application/x-www-form-urlencoded`、`Content-Length: 1073741824`（1 GiB）、`Connection: keep-alive`，随后立即结束头部（空行）。之后每 **2 秒**写入 `PayloadSize` 字节随机块；默认 1 字节，范围 1–256（`slowpost.go:13-23,34-108`）。
- worker 在运行结束前一直持有连接；`Attempts`/`MaxRequests` 计连接数；`RateLimit` 限制连接建立速率。
- 限制：明文 TCP；固定 `Content-Length` 模式（**不是 chunked**）；滴灌间隔固定（`interval` 参数仅为测试可调，`RunVector` 固定默认 2s）；body 是随机字节而非表单键值；每 worker 一条连接；无 TLS。

### 1.5 `dnsq`（随机 QNAME 的 UDP DNS 查询洪泛）

- 目标 `ip:port` 字面量；连接型 UDP socket；每个 worker 连续发送 `buildDNSQuery(labelMax)`，不等待/不读取响应（`dnsq.go:17-90`）。
- 报文：12 字节头（随机 16-bit ID；flags `0x0100` 即 RD=1；QDCOUNT=1；其余 0）；随后 1–3 个随机标签，字符集 `[a-z0-9]`，**编码后的标签总预算** = `PayloadSize`（`RunVector` 传入；≤0 时默认 24；>63 被钳制到 63，不报错）；根标签 0；QTYPE=A（`0x0001`）、QCLASS=IN（`0x0001`）（`dnsq.go:92-130`）。
- 别名：`dns`、`nxdomain` 都分派到 `runDNSQ`（`vectors.go:249-250`）。
- 限制：**没有固定 zone/域名后缀**（每个 QNAME 都是全新的随机名，不与任何受害域关联）；QNAME 编码总长最多 63 字节（常规 DNS 名上限 253）；仅 UDP/53 类解析器目标；无 EDNS0、无 DNSSEC/DO 位、无 QTYPE 变化、无 TCP 回退、无源地址伪造、无响应匹配；`PayloadSize` 在此向量里语义是标签预算而非字节负载（易误解）。

### 1.6 固定协议 UDP 向量（协议层，不是 L7 HTTP）

`teamspeak`（34B TS3INIT1）、`raknet`（33B 未连接 ping）、`raknet-handshake`（18B 最小 OpenConnectionRequest1，无 MTU 填充、无 request2）、`openvpn`（54B P_CONTROL_HARD_RESET_CLIENT_V2）、`vse`（25B A2S_INFO）（`protocol_floods.go:32-45,49-100`）。

- 只从本机真实源地址发固定形状 UDP 报文；不伪造源、不等待回复、不反射；`PayloadSize` 只能是 0 或 ≥ 固定包长且 ≤1472；`RateLimit`/`Concurrency`/`Duration`/`MaxRequests` 同统一上限（`protocol_floods.go:246-350`）。
- `ValidateResponse=true` 时先对第一个目标发**一次**只读探测并校验回复（`vse`：`ffffffff` 后 0x49/0x41；`raknet`：0x1c；`raknet-handshake`：0x06；`openvpn`：opcode 8 或 2）；`teamspeak` 无可靠文档标记，跳过校验；探测失败则不开始洪泛（`protocol_floods.go:114-239`）。

### 1.7 L4 向量（仅作边界）

- `udp`：随机 payload 默认 512B、上限 65507B；每 worker 复用连接；不伪造（`vectors.go:266-339`）。
- `tcp`：每次尝试拨号→写 0–1 MiB 随机 payload→立即关闭；无 TLS（`vectors.go:341-398`）。
- `syn`：仅 Linux；`AF_INET/SOCK_RAW/IPPROTO_RAW` + `IP_HDRINCL`；自建 40 字节 IPv4+TCP 头与校验和；源 IP 取本机到目标的真实出口 IPv4（不伪造）；随机源端口 1024–64535、SYN、窗口 64240、DF、TTL 64；需要 root/`CAP_NET_RAW`；非 Linux 返回 `ErrRawSocket`（`syn_linux.go:39-165`；`syn_other.go`）。

### 1.8 统一护栏（所有向量共用，扩展时必须沿用）

| 护栏 | 事实 | 位置 |
|---|---|---|
| 强制 Scope | `RunVector` 与 `Run` 在 `Scope==nil` 时直接 `ErrScopeRequired` | `vectors.go:171-173`；`stress.go:96-98` |
| 只允许 IP 字面量 | 非 http 目标必须是 `ip:port`；URL host 也必须是 IP 字面量（域名被 `CheckAddr` 拒绝，避免解析漂移） | `vectors.go:147-167`；`scope.go:62-71` |
| 允许 CIDR + 保护 IP | `NewScope(allowed, protected)`；空允许列表全拒绝；保护 IP 永远不在范围内 | `scope.go:18-58` |
| 并发上限 256 | 超过直接报错（不是截断） | `vectors.go:178-184`；`stress.go:118-124` |
| 时长上限 5 分钟 | 默认 10s；>5m 直接报错 | `vectors.go:185-191`；`stress.go:125-131` |
| 尝试上限 10,000,000 | 默认：HTTP `Run` 10k、`RunVector` 其它 100k；>1e7 报错 | `vectors.go:192-198`；`stress.go:132-138` |
| 全局限速 | 每向量共享一个 `rateLimiter`（互斥锁 + next 时间片），上限 1,000,000/s；`0` 为不限 | `vectors.go:82-122` |
| 上下文取消 | `context.WithTimeout(ctx, duration)`；worker 在每次循环/限速等待/写超时都受其约束 | 各 run 函数 |
| 不伪造/不反射 | 除 Linux `syn` 自建 IP 头（源仍为真实出口 IP）外，全部使用普通 socket/真实源地址；UDP 协议向量不回显/不等待 | `vectors.go`、`protocol_floods.go`、`syn_linux.go` 注释与实现 |
| 无内置代理轮换 | 没有任何代理/SOCKS/轮换源地址逻辑 | `internal/stress` 全包源文件未见相关代码 |

### 1.9 入口差异（同一内核，三套参数面）

| 能力 | `stress.RunVector`/`VectorConfig` | `cmd/stress` CLI | Agent `attack` payload |
|---|---|---|---|
| 向量名 | 12 个规范名 + 2 别名 | `-vector` 同左 | `vector` 同左（经 `RunVector`） |
| `RateLimit` | 有 | `-rate` | `rate` |
| `KeepAlive` | 有 | `-keep-alive` | **缺失（未映射，恒 false）** |
| `NoCache` | 有 | `-no-cache` | **缺失（恒 false）** |
| `ValidateResponse`/`ResponseTimeout` | 有 | `-validate-response`/`-response-timeout` | **缺失（恒 false/0）** |
| `Randomize` | 有（零值 false） | `-randomize` **默认 true** | `randomize`（缺省 false） |
| `PayloadSize` | 有（HTTP body / slowpost chunk / DNS 标签预算 / 协议包预算） | `-payload-size` 默认 512 | `payload_size` 默认 0 |
| 时长 | `time.Duration`（可亚秒） | `-duration` | `duration_sec` 整数秒 |
| Scope | 传 `*propagation.Scope` | `-allowed-cidrs` + `-protected-ips` | `allowed_cidrs` 必填 + `protected_ips` |

结论：C2 下发 `attack` 不能使用 keep-alive/no-cache/响应校验；CLI 默认随机化、Agent 默认不随机化；扩展新向量时要同步三处（`VectorConfig`、CLI flag、`attackTask` payload + 配置结构）。

### 1.10 文档现状与偏差

- `docs/ATTACK-COVERAGE.md:18` 已把 `attack`/`stress` 映射到 T1498.001、T1498.002、T1499.002、T1499.003、T1499.004，并正确列出 12 个向量；但 **T1498.002“反射放大”仅是 ATT&CK 映射口径**，代码明确无反射/无伪造（`protocol_floods.go:241-245`；`docs/BOTNET-ATTACK-TECHNIQUES.md:199,231`）。
- `docs/TOXNET-V2-INTEGRATION.md:193-206` 只列了 4 个协议 UDP 向量（未列 `raknet-handshake`、`slowpost` 等后续增量）。
- `CHANGELOG.md:16` 记录了 KeepAlive/NoCache/slowpost/raknet-handshake/ValidateResponse 与 CLI flags，但 Agent payload 未跟进。
- `docs/TESTING.md:48,51` 有 stress 单测覆盖描述，但未覆盖 keep-alive/no-cache 之外的 L7 新形态（因为尚未实现）。

### 1.11 现有覆盖表（应用层/协议层）

| ID | 现有向量/能力 | 状态 | 实现要点 | 主要限制 |
|---|---|---|---|---|
| E01 | `http` 固定 URL GET/POST 等 7 方法 | 已有 | 方法白名单；随机 body（非 GET/HEAD，≤1 MiB）；全局限速；并发 256 | 仅 HTTP/1.1；URL 固定；无 pipelining/Range/分块/慢读；域名 URL 被拒 |
| E02 | HTTP 头随机化（UA/Accept/Accept-Language/Cache-Control/XFF/X-Real-IP） | 已有 | 8 UA、4 语言、3 Cache-Control、随机 10.x 头值 | 无 Referer/Cookie/自定义头；随机值集合固定、可指纹化 |
| E03 | `NoCache`（Cache-Control/Pragma no-cache） | 已有 | 每请求加两头 | 只是请求头；不随机 URL/查询串 |
| E04 | HTTP KeepAlive 复用 | 已有（默认关） | 显式 `Connection: keep-alive` + 1 MiB 排水复用 | 仍可能自动复用；不能强制每请求新 TLS 握手；Agent 未暴露 |
| E05 | `slowloris` 不完整请求头 | 已有 | 普通 TCP；每 3s 加一行 X-Pad；每 worker 一条连接 | 明文；节奏/头形状固定；无 TLS 变体 |
| E06 | `slowpost`（RUDY） | 已有 | Content-Length 1 GiB；每 2s 滴灌 1–256B | 明文；非 chunked；间隔固定；每 worker 一条连接 |
| E07 | `dnsq`（别名 dns/nxdomain）随机 QNAME UDP 洪泛 | 已有（water torture 只算“部分”） | 1–3 随机标签、总预算 ≤63B、QTYPE=A、RD=1、随机 ID | 无固定 zone 后缀、无 EDNS/DNSSEC/QTYPE 变化、仅 UDP、不读回复 |
| E08 | `teamspeak` 固定 UDP 形状 | 已有 | 34B TS3INIT1；可选响应校验跳过 | 固定形状、直发、不反射 |
| E09 | `raknet` | 已有 | 33B 未连接 ping + offline magic + 随机 GUID | 同上 |
| E10 | `raknet-handshake` | 已有（实验） | 18B OCR1；无 MTU 填充/无 OCR2 | 同上 |
| E11 | `openvpn` | 已有 | 54B P_CONTROL_HARD_RESET_CLIENT_V2 形状 | 同上 |
| E12 | `vse` | 已有 | 25B A2S_INFO；响应可校验 0x49/0x41 | 同上 |
| E13 | `udp`/`tcp`/`syn` | 已有（L4，非本文范围） | UDP 随机载荷；TCP 连接+载荷+关闭；Linux raw SYN | 非应用层；`syn` 需 root/CAP_NET_RAW |
| E14 | HTTPS 承载 | 部分 | URL 可用 https，默认系统根证书校验 | 仅 HTTP/1.1；无证书豁免/自定义 CA/ALPN/SNI；无 TLS 专用形状 |
| E15 | HTTP/2（h2/h2c） | 缺失 | `ForceAttemptHTTP2:false`，无 `x/net/http2` | 无任何帧级能力 |
| E16 | HTTP/3/QUIC | 缺失 | 无 `quic-go` | — |
| E17 | WebSocket/gRPC/GraphQL/REST 语义 | 缺失 | 无相关代码 | — |
| E18 | SMTP/IMAP/POP3/SIP/SNMP | 缺失 | 无相关代码 | — |
| E19 | TLS 握手/重协商/会话票据/DTLS | 缺失 | 仅 HTTPS 客户端顺带握手 | 无独立 TLS 向量 |
| E20 | 可观测统计 | 部分 | `VectorStats{Vector,Attempts,Sent,Bytes,Errors,DurationMs}` | 无状态码分布/连接数/握手数/帧计数/延迟分位；HTTP 无 Bytes |

---

## 2. 调研：L7/应用层 DDoS 向量大全

> 说明：以下为**防御/压测研究**。每条给出原理、前提、资源消耗特点、检测/防护点与公开来源；不给出可直接用于真实站点的报文构造代码或绕过实现。ATT&CK 映射参考 [T1498](https://attack.mitre.org/techniques/T1498/)、[T1499](https://attack.mitre.org/techniques/T1499/)（子技术 T1499.002/.003/.004）。HTTP 语义/缓存/HTTP1.1/HTTP2 规范分别见 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)、[RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html)、[RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html)、[RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html)。

### 2.1 HTTP/1.1

#### 2.1.1 简单 GET/POST flood（基线，已有 `http`）
- **原理**：以高并发/高 RPS 重复请求固定或少量 URL；GET 触发动态计算/缓存未命中，POST 触发解析/入库/业务逻辑；随机 body 增大解析成本。
- **前提**：任意 HTTP/1.1 服务；方法/路径可达；服务端未对单源限速或可被分布式放大。
- **资源消耗**：服务端 CPU（TLS 终止、路由、模板/数据库）、worker/连接槽、出口带宽；若响应大则吃代理缓冲；静态缓存命中时成本很低。
- **检测/防护**：RPS/并发基线、状态码/延迟异常、WAF/边缘限速、缓存、连接/请求上限（nginx `limit_req`/`limit_conn`、Apache `mod_ratelimit`/`mod_qos`）；后端超时/熔断；按 IP/ASN/会话多级限流。
- **来源**：[MITRE T1499.003](https://attack.mitre.org/techniques/T1499/003/)、[OWASP DoS Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)、[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)。

#### 2.1.2 随机 URL / 查询串 Cache-Buster（H1-01）
- **原理**：每个请求附加唯一查询参数/路径段（cache-buster），使 CDN/反向代理缓存键失配，请求穿透到源站；与简单 flood 叠加可把“缓存吸收的带宽攻击”转为“源站计算攻击”。
- **前提**：源站被 CDN 缓存；缓存键包含查询串/路径；源站未对未知参数归一化或设置严格缓存规则；路径可达（404 也消耗路由与日志，但通常比命中缓存贵）。
- **资源消耗**：源站应用 worker、数据库连接、日志 I/O、缓存回源带宽；CDN 侧 egress/回源连接。
- **检测/防护**：缓存键归一化（忽略无关参数）、默认缓存策略、对源站回源比例/缓存未命中率设阈值、未知路径快速 404/不查库、边缘限速、日志采样、Bot 管理。
- **来源**：[RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html)、[Cloudflare Cache docs](https://developers.cloudflare.com/cache/)、[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)。

#### 2.1.3 头部画像轮换（H1-02，部分已有）
- **原理**：轮换 UA/Referer/Accept-Language/Cookie/客户端提示头等，避免基于单一口径的简单规则；对服务端成本影响取决于是否触发不同处理分支（压缩、语言、移动版、Cookie 解析）。
- **前提**：应用按头分支处理或 WAF 规则只看单一头；头值可任意构造（HTTP 无强校验）。
- **资源消耗**：主要是解析/分支/压缩变体带来的 CPU 与缓存碎片；本身不放大带宽。
- **检测/防护**：不依赖单一头；使用 TLS/JA3-JA4、ASN、行为、请求速率与路径分布综合评分；对伪造 `X-Forwarded-For` 只信任受控代理写入的值；对异常头集合做规范化与上限。
- **来源**：[Cloudflare Bot Management / JA3](https://developers.cloudflare.com/bots/additional-resources/ja3-fingerprints/)、[Salesforce JA3](https://github.com/salesforce/ja3)、[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)。

#### 2.1.4 Slowloris（已有明文版；TLS 变体见 H1-05）
- **原理**：建立大量 TCP（或 TLS）连接，只发送不完整的请求头（缺少最后的空行），定期补一个小头保持连接活跃；服务端为每个连接保留读缓冲/请求槽/worker，直到 `header timeout`。
- **前提**：并发连接数/请求槽有限、单连接超时较长或按“收到数据就续期”；应用服务器线程/进程模型对连接数敏感；前置代理未提前收完请求。
- **资源消耗**：连接状态内存、文件描述符、worker/goroutine、TLS 会话状态（TLS 变体更贵）；带宽极低。
- **检测/防护**：绝对请求头超时（不要只靠 idle timeout 续期）、最小数据速率、连接数上限、`limit_conn`、反向代理缓冲完整请求；Apache `mod_reqtimeout`（`RequestReadTimeout header=...`）、nginx `client_header_timeout`/`keepalive_timeout`、Go `http.Server.ReadHeaderTimeout`；边缘 DDoS 清洗。
- **来源**：[Cloudflare Slowloris](https://www.cloudflare.com/learning/ddos/ddos-attack-tools/slowloris/)、[Apache mod_reqtimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html)、[nginx core module](https://nginx.org/en/docs/http/ngx_http_core_module.html)、[Go net/http Server](https://pkg.go.dev/net/http#Server)、[OWASP DoS Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)。

#### 2.1.5 Slow POST / RUDY（已有 `slowpost`）与 Chunked 慢速发送（H1-04）
- **原理**：RUDY 先发完整请求头并声明巨大 `Content-Length`，随后以极慢速度发送 body；chunked 变体用 `Transfer-Encoding: chunked`，声明大 chunk 后每 tick 只发少量字节/只发 chunk 头，甚至永不发送终止 `0\r\n\r\n`。服务端必须保持 body 读取状态、缓冲/解析进度与 worker。
- **前提**：服务端 body 读超时宽松或每次收到字节就续期；未在读取前限制 `Content-Length`/chunk 大小；应用同步读取 body 且占用 worker；反向代理未完整缓冲/未设上传速率。
- **资源消耗**：连接/worker/内存（解析缓冲、临时文件）、磁盘（若落盘）、连接槽；带宽低。
- **检测/防护**：`client_body_timeout`/`ReadTimeout`/`RequestReadTimeout body=...`、最小上传速率、`client_max_body_size`、chunk 扩展/数量/声明大小上限、`lingering_close`、代理层上传缓冲与速率限制；Go 侧 `ReadTimeout`/`http.MaxBytesReader`；chunked 解析的额外内存问题可参考 [CVE-2023-39326](https://nvd.nist.gov/vuln/detail/CVE-2023-39326)。
- **来源**：[Imperva RUDY](https://www.imperva.com/learn/application-security/rudy-attack/)、[RFC 9112 §7.1 Chunked](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1)、[Apache mod_reqtimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html)、[nginx core module](https://nginx.org/en/docs/http/ngx_http_core_module.html)。

#### 2.1.6 Slow Read（H1-03）
- **原理**：客户端请求一个较大/动态响应，但只以极慢速度读取，或通过小 TCP 接收窗口（`SO_RCVBUF`/零窗口）让服务端发送阻塞；服务端为该连接保留响应缓冲、发送队列、worker/内存，直到写超时或最小速率检测触发。
- **前提**：响应可较大（或动态生成慢）；服务端/代理未限制响应缓冲或写超时宽松；每连接占用独立线程/进程时更有效。
- **资源消耗**：服务端发送缓冲/应用响应缓冲、worker 时长、内存；客户端带宽极低。
- **检测/防护**：写超时/最小发送速率、代理 `proxy_buffering` 与缓冲上限、响应缓存、限制单连接响应大小、慢客户端检测；nginx `send_timeout`/`output_buffers`/`proxy_buffers` 等；Go `WriteTimeout` + 写入截止时间。
- **来源**：[Qualys: Are you ready for slow reading?](https://blog.qualys.com/vulnerabilities-threat-research/2012/01/05/slow-read)、[slowhttptest](https://github.com/shekyan/slowhttptest)、[nginx core module](https://nginx.org/en/docs/http/ngx_http_core_module.html)。

#### 2.1.7 空闲 Keep-Alive 长连接耗尽（H1-06，部分已有）
- **原理**：完成少量合法请求后保持大量空闲 keep-alive 连接（或周期性发一个极轻请求续期），占满服务端/代理的连接槽、FD、TLS 会话与每 worker 连接配额，使新用户无法接入。
- **前提**：`keepalive_timeout`/`keepalive_requests` 宽松；每 IP/全局连接数无上限；TLS 会话缓存/状态内存有限；worker 采用连接数上限模型。
- **资源消耗**：FD、内存、TLS 会话状态、代理连接表；带宽近零。
- **检测/防护**：`keepalive_timeout`/`keepalive_requests` 收紧、每 IP 连接上限、`limit_conn`、全局连接配额、TLS 会话缓存上限、对空闲连接主动关闭；边缘连接复用与连接数清洗。
- **来源**：[nginx core module（keepalive_timeout/keepalive_requests）](https://nginx.org/en/docs/http/ngx_http_core_module.html)、[RFC 9112 §6.3 Persistence](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)、[Cloudflare DDoS learning](https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/)。

#### 2.1.8 HTTP/1.1 Pipelining 滥用（H1-07）
- **原理**：在一个连接上不等响应连续写入大量请求（规范允许客户端流水线化幂等请求），若服务端按序处理/缓存每个响应，队列与内存压力上升；也可与慢读结合让响应积压。多数学现代服务端默认按序处理且客户端很少使用 pipelining，因此实际影响取决于实现。
- **前提**：服务端支持/容忍 pipelining 且未限制每连接排队请求数；连接数可放大队列；响应大小/生成成本高。
- **资源消耗**：每连接请求队列/响应缓冲、worker 处理时间；单连接即可制造队列压力。
- **检测/防护**：`keepalive_requests` 小值、限制未响应请求数、连接级读缓冲上限、对管道请求关闭连接或串行处理并限速；RFC 提醒中间件需防范请求走私（非 DoS 但同源）；[RFC 9112 §6.3.2 Pipelining](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3.2)。
- **来源**：[RFC 9112 §6.3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3.2)、[nginx keepalive_requests](https://nginx.org/en/docs/http/ngx_http_core_module.html#keepalive_requests)、[OWASP HTTP Request Smuggling Prevention](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html)。

#### 2.1.9 Range 请求滥用（H1-08）
- **原理**：`Range` 请求要求服务器按范围返回；发送大量/重叠/重复区间（如多段 `bytes=0-`）可迫使服务器排序/合并/重复读取文件、分配多段缓冲、生成 multipart 响应，造成 CPU/内存放大。历史代表为 Apache Killer（CVE-2011-3192）。
- **前提**：服务端支持 Range 且未限制区间数量/总长度；目标为较大静态文件或支持范围读取的动态资源；无前置缓存。
- **资源消耗**：磁盘/页缓存读取、排序/合并 CPU、响应缓冲与带宽放大；小请求可换大响应。
- **检测/防护**：限制 range 数量/总跨度（nginx `max_ranges`；Apache 2.2.21+ 默认限制并推荐升级/应用补丁）、拒绝重叠区间、对 Range 做归一化、缓存大对象、WAF 规则；[CVE-2011-3192](https://nvd.nist.gov/vuln/detail/CVE-2011-3192)、[CERT VU#405811](https://kb.cert.org/vuls/id/405811)、[nginx max_ranges](https://nginx.org/en/docs/http/ngx_http_core_module.html#max_ranges)。
- **来源**：[RFC 9110 §14 Range Requests](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)、[CERT VU#405811](https://kb.cert.org/vuls/id/405811)、[nginx core module](https://nginx.org/en/docs/http/ngx_http_core_module.html)。

#### 2.1.10 HEAD 大响应 / 重元数据端点（H1-09，部分已有）
- **原理**：对返回大响应或动态计算 `Content-Length`/ETag 的端点发 `HEAD`，服务器执行与 GET 等价的元数据计算、鉴权、模板/查询却不发送 body；请求成本低但服务端成本未必低。
- **前提**：存在昂贵 HEAD 处理（动态元数据、对象存储 stat、大文件/压缩信息）；HEAD 未与 GET 类似限流。
- **资源消耗**：CPU/数据库/对象存储元数据调用；网络带宽小。
- **检测/防护**：缓存元数据、HEAD 与 GET 统一限流、对重端点单独配额、内容长度预计算、CDN 边缘缓存；参考 [RFC 9110 §9.3.2 HEAD](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2)。
- **来源**：[RFC 9110 §9.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2)、[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)。

#### 2.1.11 超大/超多头部与 Cookie 膨胀（H1-10）
- **原理**：发送大量头部字段或超大字段/Cookie（HTTP/1.1 或 h2 均适用），迫使服务器在拒绝前仍读取/解析/拷贝/合并头；若某类头（如重复 Cookie）不计入字段数限制，可绕过“max fields”保护并造成内存放大；与慢速写结合可延长占用。
- **前提**：头部大小/数量上限宽松；代理与后端限制不一致；Cookie 合并逻辑或无上限。
- **资源消耗**：内存/CPU（解析、合并、缓冲、日志）、每连接读缓冲；请求可能最终 431/413 但仍已消耗资源。
- **检测/防护**：`LimitRequestFields`/`LimitRequestFieldSize`（Apache）、`large_client_header_buffers`（nginx）、`MaxHeaderBytes`（Go）、`max_headers`（nginx ≥1.29.8）、对重复 Cookie 计入字段数（Apache mod_http2 2.0.41 的 CVE-2026-49975 修复）、边缘头大小/数量上限、早期拒绝。
- **来源**：[Apache core LimitRequestFields](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfields)、[nginx large_client_header_buffers](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers)、[Go net/http Server](https://pkg.go.dev/net/http#Server)、[CVE-2026-49975 oss-security](https://openwall.com/lists/oss-security/2026/06/03/3)、[CVE-2016-6581 HPACK Bomb](https://nvd.nist.gov/vuln/detail/CVE-2016-6581)。

### 2.2 HTTP/2

**通用前提**：服务端/中间代理支持 HTTP/2。HTTPS 下通过 TLS ALPN 协商 `h2`；明文可用 h2c prior knowledge（客户端先发连接前言 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`）或 `Upgrade: h2c`（RFC 9113；Go `http2.Transport.AllowHTTP`/`h2c` 包）。若前置 LB 把 h2 降级为 h1、或后端只读 h1，则帧级攻击面在终止 h2 的一层（可能是 LB/代理）。参考 [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html)（§5.1.2 流并发、§6.4 RST_STREAM、§6.5 SETTINGS、§6.7 PING、§6.9 WINDOW_UPDATE、§6.10 CONTINUATION、§10.5 安全考虑）与 [RFC 7541 HPACK](https://www.rfc-editor.org/rfc/rfc7541.html)。

#### 2.2.1 h2/h2c 传输基线（H2-01）
- **原理**：先用 `golang.org/x/net/http2` 建标准 h2 客户端（TLS `NextProtos:["h2"]` 或 h2c），后续帧级向量共用同一连接/流模型；不做 abuse 时也是最接近真实的 h2 压测。
- **前提**：mock/靶场服务支持 h2（`httptest.Server.EnableHTTP2` + TLS；`h2c.NewHandler`；nginx `http2 on`；Caddy `protocols h2 h2c`）。
- **资源消耗**：基线（每流约 1 个请求）；主要价值是让后续帧向量可验证与可观测。
- **检测/防护**：ALPN 日志、h2 连接/流指标（`http2_server_requests_total`、流并发、RST 计数）、代理协议一致性。
- **来源**：[RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html)、[x/net/http2](https://pkg.go.dev/golang.org/x/net/http2)、[x/net/http2/h2c](https://pkg.go.dev/golang.org/x/net/http2/h2c)、[Go net/http HTTP/2 docs](https://pkg.go.dev/net/http#hdr-HTTP_2)。

#### 2.2.2 Rapid Reset / 流取消洪泛（H2-02）
- **原理**：客户端打开流并立即 `RST_STREAM(CANCEL)`（或利用取消/错误让服务器重置流）；协议层看到流已关闭，不再计入 `SETTINGS_MAX_CONCURRENT_STREAMS`，但服务器/后端可能已开始处理请求，造成 CPU/内存/下游放大。2023 年披露为 CVE-2023-44487，被在野利用（2023-08 至 10）。MadeYouReset（CVE-2025-8671 / VU#767506）是变体：攻击者用畸形帧或流控错误触发**服务器主动**发 RST，而实现仍继续处理后端请求，流计数与真实处理不一致。
- **前提**：h2 端点；服务器接受新流并转发/执行业务； reset 频率/并发处理无独立上限；后端处理成本高。多数厂商在 2023-10 已修复 Rapid Reset，2025-08 又修 MadeYouReset。
- **资源消耗**：服务器 CPU/内存、每流上下文、后端请求（若已转发）、TLS 解密；带宽低（HEADERS+RST 很小）。
- **检测/防护**：限制每连接 RST 速率与“已处理但已取消”的并发请求；把重置流计入配额/退避；GOAWAY/关闭滥用连接；对后端增加并发上限与取消传播；CERT 建议限制服务器发出的 RST_STREAM 数量/速率；实现回归测试。参考 [CVE-2023-44487 NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)、[Cloudflare 技术拆解](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack)、[CERT VU#767506](https://kb.cert.org/vuls/id/767506)、[Tomcat CVE-2025-48989](https://tomcat.apache.org/security-11.html)。
- **规模参考（公开）**：Google 2023-10 称拦截峰值 398M rps；AWS 称 CloudFront 2023-08-28/29 峰值超 155M rps；Cloudflare 称缓解 201M rps 级别记录攻击（[Cloudflare famous attacks](https://www.cloudflare.com/learning/ddos/famous-ddos-attacks/)、[AWS 博客](https://aws.amazon.com/blogs/security/how-aws-protects-customers-from-ddos-events/)）。

#### 2.2.3 CONTINUATION flood（H2-03）
- **原理**：发 `HEADERS` 不带 `END_HEADERS`，随后无限发 `CONTINUATION` 帧；实现为维护 HPACK 状态会持续解析即使头已超限；可配合 Huffman 编码使“解码成本远高于发送成本”，造成 CPU/内存耗尽或崩溃。2024-04 集中披露：Apache CVE-2024-27316、Go CVE-2023-45288、Node.js CVE-2024-27983、Envoy CVE-2024-30255 等。
- **前提**：h2 端点；实现未对 CONTINUATION 总帧数/总头块大小设硬上限；或超限后仍继续解析。
- **资源消耗**：CPU（HPACK/Huffman 解码）、内存（缓冲待生成 413/431 的头部）、连接状态；带宽可有较高放大。
- **检测/防护**：限制单个头块的总字节/帧数/超限后继续解析的帧数并关闭连接（Go 修复思路）；Apache 2.4.59+、Node 18.20.1/20.12.1+、Envoy 1.29.3/1.28.2/1.27.4/1.26.8+；不能升级时禁用 h2 或边缘强制上限；监控 CONTINUATION 帧计数/异常连接。
- **来源**：[CVE-2024-27316](https://nvd.nist.gov/vuln/detail/CVE-2024-27316)、[CVE-2023-45288 / GO-2024-2687](https://pkg.go.dev/vuln/GO-2024-2687)、[CVE-2024-27983](https://nvd.nist.gov/vuln/detail/CVE-2024-27983)、[CVE-2024-30255 / GHSA-j654-3ccm-vfmm](https://api.osv.dev/v1/vulns/CVE-2024-30255)、[CERT VU#421644](https://kb.cert.org/vuls/id/421644)、[Netflix 2019 顾问（背景）](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)。

#### 2.2.4 SETTINGS flood（H2-04）
- **原理**：持续发送 `SETTINGS` 帧；RFC 要求对每个 SETTINGS 回 `SETTINGS ACK`，空 SETTINGS 近似于 PING，造成每帧一次应答与队列压力（CVE-2019-9515 “Settings Flood”）。
- **前提**：h2；实现未限制控制帧速率/未合并 ACK；队列/内存有限。
- **资源消耗**：CPU/队列内存/出口小包；带宽中等放大（每 SETTINGS 至少回 ACK）。
- **检测/防护**：控制帧速率限制、ACK 合并/延迟、异常 SETTINGS 计数、连接级配额；Netflix 2019 顾问与 CERT VU#605641。
- **来源**：[Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[CERT VU#605641](https://kb.cert.org/vuls/id/605641)、[RFC 9113 §6.5](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.5)。

#### 2.2.5 PING flood（H2-05）
- **原理**：持续发 `PING` 帧；对端必须回相同 payload 的 `PING ACK`，每次触发一次处理/发送，形成队列与 CPU 压力（CVE-2019-9512）。
- **前提**：h2；未限制 PING 速率；响应队列无界或 ACK 优先队列被占满。
- **资源消耗**：CPU、响应队列内存、出口小包。
- **检测/防护**：PING 速率上限/节流 ACK、连接级控制帧预算、异常帧计数与闭环。
- **来源**：[Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[RFC 9113 §6.7](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.7)。

#### 2.2.6 空 DATA 帧 / 空帧洪泛（H2-06）
- **原理**：发送大量负载为空且不带 `END_STREAM` 的 `DATA`（或 HEADERS/CONTINUATION/PUSH_PROMISE）帧；对端对每帧的处理开销相对攻击带宽不成比例，造成 CPU 消耗（CVE-2019-9518，Piotr Sikora/Google）。
- **前提**：h2；实现未对每连接空帧/帧总数限速；帧解析路径较重。
- **资源消耗**：CPU 为主、少量内存；带宽效率高。
- **检测/防护**：帧速率/空帧计数上限、按连接关闭滥用、CPU 配额、实现升级。
- **来源**：[Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[RFC 9113 §6.1 DATA](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.1)。

#### 2.2.7 HPACK / 头部压缩炸弹与头部计数炸弹（H2-07）
- **原理**：
  1. **HPACK Bomb**：向动态表插入“刚好占满表大小”的头字段，再用极少字节反复引用它，使解压端按巨大比例展开。CVE-2016-6581（Python HPACK 1.0.0–2.2.0）描述 4,096 倍或更高，16 KiB 可展开到 64 MiB。
  2. **0-Length Headers Leak**：大量 0 长度头名/值（可选 Huffman），部分实现为每个头分配并保留到会话结束（CVE-2019-9516）。
  3. **头部计数炸弹（HTTP/2 Bomb，2026）**：把 HPACK 放大与“流控窗口停滞”组合，用单连接让大量流同时持有已分配内存；重复 Cookie 碎屑不计入部分服务器的 `LimitRequestFields`，使“解码后头大小”与“头数量”两类限制都被绕过。Apache 先以 CVE-2025-53020（2.4.17–2.4.63，2.4.64 修复）处理内存增长，随后 CVE-2026-49975 由 mod_http2 2.0.41 修复（Cookie 计入字段限制）；nginx 1.29.8 引入 `max_headers`（默认 1000）；IIS/Envoy/Pingora 在披露时无补丁。
- **前提**：h2/h2c；实现未同时限制解码头大小、头数量（含重复 Cookie）与流生命周期；流控窗口可被客户端诱导停滞。
- **资源消耗**：内存为主（可 GB 级/worker）、CPU（HPACK/Huffman 解码）；单个低速连接即可放大。
- **检测/防护**：`SETTINGS_HEADER_TABLE_SIZE`/`SETTINGS_MAX_HEADER_LIST_SIZE`、解码头大小与头计数双上限、对重复 Cookie 计数、无论 `WINDOW_UPDATE` 活动如何都限制卡住流的生命周期、每 worker 内存 cgroup/`ulimit -v` 使被炸 worker 早 OOM 重启；nginx ≥1.29.8、Apache mod_http2 ≥2.0.41、Perl Protocol::HTTP2 ≥1.13（CVE-2026-10725）；无法升级时禁用 h2。
- **来源**：[CVE-2016-6581](https://nvd.nist.gov/vuln/detail/CVE-2016-6581)、[Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[RFC 7541 §7.3 Memory Consumption](https://www.rfc-editor.org/rfc/rfc7541.html#section-7.3)、[CVE-2025-53020](https://nvd.nist.gov/vuln/detail/CVE-2025-53020)、[CVE-2026-49975 / HTTP/2 Bomb oss-security 帖](https://openwall.com/lists/oss-security/2026/06/03/3)、[nginx 修复 commit](https://github.com/nginx/nginx/commit/365694160a85229a7cb006738de9260d49ff5fa2)、[Apache 修复 commit](https://github.com/apache/httpd/commit/47d3100b252dc6668a9e46ae885242be9eeca9cd)。

#### 2.2.8 窗口大小滥用（H2-08）
- **原理**：
  1. **Data Dribble（CVE-2019-9511）**：跨多个流请求大量数据，操纵流控窗口与优先级，使服务器以极小（如 1 字节）块排队发送，放大 CPU/内存。
  2. **Internal Data Buffering（CVE-2019-9517）**：打开 h2 窗口却关闭 TCP 接收窗口，再请求大响应；服务器把响应缓存/排队在内部，客户端几乎不读。
  3. 变体：大量 `WINDOW_UPDATE` 促使发送端不停发送，或保持窗口接近零让写路径反复阻塞。
- **前提**：h2；响应体较大/动态；实现按流/连接缓冲全量响应；缺少写超时/最小吞吐检测。
- **资源消耗**：服务器内存（响应缓冲）、CPU（小块调度）、出口带宽（Data Dribble 可放大）。
- **检测/防护**：限制每流/每连接响应缓冲、按实际写出推进而不是应用写完成即释放、写超时/最小速率、禁止 0/极小 `WINDOW_UPDATE` 滥用、代理层缓冲与响应大小限制；Netflix 2019 修复。
- **来源**：[Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[RFC 9113 §6.9 WINDOW_UPDATE](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9)、[CERT VU#605641](https://kb.cert.org/vuls/id/605641)。

#### 2.2.9 优先级树滥用（H2-09）
- **原理**：RFC 7540 的依赖/权重优先级树在大量流上反复重排，可导致实现 CPU 抖动/饥饿（CVE-2019-9513 “Resource Loop”）。注意 [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) 已弃用 RFC 7540 的优先级方案，现代实现多忽略或限制 PRIORITY 帧，因此**现实影响大幅下降**，仅对仍按旧方案调度的实现/旧版本有意义。
- **前提**：旧式 h2 实现且启用优先级树；攻击者可发 `PRIORITY` 帧。
- **资源消耗**：CPU（树重排）为主。
- **检测/防护**：升级到忽略/限制优先级的实现、限制 PRIORITY 帧频率/树深度/依赖环；监控 CPU 异常与优先级帧计数。
- **来源**：[Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[CVE-2019-9513](https://nvd.nist.gov/vuln/detail/CVE-2019-9513)、[RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html)。

---

### 2.3 HTTP/3 / QUIC

**通用前提**：服务端启用 HTTP/3（`Alt-Svc: h3` 或直接 UDP/443 QUIC）；QUIC 用 TLS 1.3 握手，UDP 承载，无 TCP 握手但需地址验证。参考 [RFC 9114 HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)、[RFC 9000 QUIC](https://www.rfc-editor.org/rfc/rfc9000.html)、[RFC 9001 TLS for QUIC](https://www.rfc-editor.org/rfc/rfc9001.html)。`quic-go` 是 Go 侧主要实现（客户端/服务端 + `http3` 包）。

#### 2.3.1 QUIC Initial flood（H3-01）
- **原理**：向 UDP/443 发送大量 QUIC Initial 包（携带含 ClientHello 的 CRYPTO 帧）；服务器须做 Initial 密钥派生、解密、TLS ClientHello 解析、连接状态分配。Initial 中的 DCID 由客户端任选，服务器为其建状态；未验证地址前不能发超过收到字节 3 倍的响应，所以**反射放大被协议限制在 ≤3×**，但 CPU/内存/连接表仍可被打。
- **前提**：服务端启用 QUIC/HTTP/3；未启用 Retry 地址验证或允许大量半开状态；每 IP/全局连接表与握手 CPU 预算有限。
- **资源消耗**：服务器 CPU（AEAD 解密、TLS 握手）、连接表/内存、加密随机数；上行小包、下行受限。真实源地址下是“状态/CPU 型”而非带宽型。
- **检测/防护**：启用 Retry/地址验证（[RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)）、Initial 速率限制、每 IP 半开连接上限、握手超时、CPU/内存配额、anycast 边缘清洗；监控 QUIC 握手失败率/半开连接。
- **来源**：[RFC 9000 §8.1 Address Validation](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)、[RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html)、[quic-go](https://github.com/quic-go/quic-go)。

#### 2.3.2 QUIC 握手耗尽 / 半开状态（H3-02）
- **原理**：完成 Initial 交换后故意不完成握手（丢弃服务器响应/不发后续 Handshake 帧），服务器保留半开状态直到握手超时；大量连接耗尽连接表/内存。实现缺陷会让情况更糟：例如 nginx 的 CVE-2024-31079（HTTP/3 worker 在连接 drain 期间被特定时序请求触发终止/UAF），以及 quic-go **客户端** CVE-2025-59530（服务端过早发 `HANDSHAKE_DONE` 导致客户端断言崩溃——对用 quic-go 做压测客户端的我们同样要回归）。
- **前提**：QUIC 服务；握手超时较长、无半开连接配额；实现版本存在已知缺陷。
- **资源消耗**：服务器连接状态内存、定时器、握手 CPU；带宽低。
- **检测/防护**：短握手超时、半开连接上限/每 IP 配额、Retry、连接表清理、升级（nginx 修复、quic-go ≥0.49.1/0.54.1/0.55.0）；监控半开连接数与握手耗时。
- **来源**：[CVE-2025-59530 / GHSA-47m2-4cr7-mhcw](https://api.osv.dev/v1/vulns/CVE-2025-59530)、[CVE-2024-31079 (nginx advisories)](https://nginx.org/en/security_advisories.html)、[RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)。

#### 2.3.3 Retry token 压力（H3-03）
- **原理**：服务器在地址验证时回 `Retry`（含 token）；攻击者（尤其伪造源地址时）可诱发大量 Retry 生成/校验，消耗加密/令牌签发资源；也可能重放/重用 token 试探。QUIC 要求重试 token 绑定地址/时间（[RFC 9000 §8.1.2 Future Connections](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2)）。在本实验室“不伪造源地址”约束下，只能从真实源做大量半握手续发，效果弱于伪造场景。
- **前提**：服务端开启 Retry；令牌签发/校验无速率限制；UDP 反射源可伪造（本实验室不做）。
- **资源消耗**：服务器 CPU（AEAD/AEAD token、HMAC）、小包出口；客户端成本低。
- **检测/防护**：Retry 仅在负载高/可疑时启用、速率限制、令牌密钥轮换、无状态令牌、每 IP 配额。
- **来源**：[RFC 9000 §8.1 Address Validation](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)、[RFC 9000 §8.1.2 Future Connections](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2)、[quic-go](https://github.com/quic-go/quic-go)。

#### 2.3.4 0-RTT 重放（H3-04）
- **原理**：TLS 1.3 早数据（0-RTT）由客户端用之前会话票据加密发送，**不提供重放保护**；QUIC 0-RTT 同样可被重放。攻击者/中间人重放 early data 可让非幂等接口重复执行、放大后端成本或绕过一次性限制。
- **前提**：服务端接受 0-RTT；应用在 0-RTT 中允许非幂等请求；会话票据可复用/被获取；无重放缓存。
- **资源消耗**：服务器 CPU（解密/处理）与后端重复副作用；单次捕获可无限重放。
- **检测/防护**：0-RTT 仅允许幂等/可安全重放的请求（如 GET）；单次使用票据 + 反重放窗口；`max_early_data_size` 限制；要求重试/拒绝非幂等 early data；RFC 8446 Appendix E.5 建议；[RFC 9001 §4.6](https://www.rfc-editor.org/rfc/rfc9001.html)。
- **来源**：[RFC 8446 Appendix E.5](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-E.5)、[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)、[OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)。

#### 2.3.5 2025 新发现：QUIC 连接 ID 哈希碰撞 DoS（说明项，不计入 44 候选）
- **原理**：许多 QUIC 实现用对端 Source Connection ID（SCID，客户端可选 8–20 字节）作哈希表键管理连接；弱哈希（乘法/FNV/xxHash 等）可被构造碰撞，使插入/查找退化为 O(n²)。NCC Group 2025-02-18 协调披露：kwik ≤0.10.0（CVE-2025-23020，0.10.1 修复）、lsquic ≤4.0.12（CVE-2025-24947，4.2.0 修复）、picoquic（CVE-2025-24946）、xquic ≤1.8.1（CVE-2025-47200，1.8.2 修复）、Apache Traffic Server ≤10.0.3/9.2.x ≤9.2.8（实验 QUIC）、ngtcp2 ≤1.10.0（示例服务器）、Ericsson Rask（实验）。实验中 1 万并发连接可让某实现慢约 300 倍。
- **防护**：使用 SipHash/随机化哈希、连接表分片/限流、升级；这不是通用“流量形状”，不适合作为通用压测向量，但值得作为指定版本的回归用例。
- **来源**：[NCC Group 技术顾问（GitHub 镜像）](https://github.com/ncc-pbottine/QUIC-Hash-Dos-Advisory)、[NCC Group 原文](https://www.nccgroup.com/research/technical-advisory-hash-denial-of-service-attack-in-multiple-quic-implementations/)、[USENIX 2003 原始 Hash DoS 论文](https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks)。

### 2.4 TLS / SSL / DTLS

参考 [RFC 8446 TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)、[RFC 5746 安全重协商](https://www.rfc-editor.org/rfc/rfc5746.html)、[RFC 6347 DTLS 1.2](https://www.rfc-editor.org/rfc/rfc6347.html)、[RFC 9147 DTLS 1.3](https://www.rfc-editor.org/rfc/rfc9147.html)。

#### 2.4.1 完整 TLS 握手洪泛（TLS-01）
- **原理**：每个新连接都做完整握手（TLS 1.3 约 1-RTT，含 ECDHE 密钥交换、证书签名/校验、AEAD 初始化）；相比“复用连接发一个 GET”，握手 CPU 成本高数倍到数十倍；若客户端不复用会话票据，服务端每次都要做私钥运算/证书链处理（TLS 1.3 服务器签名仍发生）。
- **前提**：HTTPS/TLS 端点；客户端可频繁新建连接且不复用会话；边缘未做握手速率限制/会话复用；证书链/密钥算法较重（RSA 2048/4096、ECDSA P-256）。
- **资源消耗**：服务器 CPU（非对称密码为主）、每连接内存/状态、TLS 记录缓冲；小流量即可打高 CPU。
- **检测/防护**：会话票据复用（TLS 1.3 PSK）、`ssl_session_cache`、握手速率限制、连接数上限、边缘 TLS 终止与集中清洗、CPU 扩容/算法选择（ECDSA/ X25519）、对新建连接率做基线告警；Go `crypto/tls` 默认不复用客户端会话，除非配置 `ClientSessionCache`。
- **来源**：[RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)、[OpenSSL SSL_CTX_set_session_cache_mode](https://docs.openssl.org/master/man3/SSL_CTX_set_session_cache_mode/)、[Cloudflare DDoS learning](https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/)。

#### 2.4.2 TLS 重协商滥用（TLS-02）
- **原理**：TLS 1.2 及更早允许客户端发起重新协商（新的 ClientHello/密钥交换），每次消耗非对称运算；攻击者完成握手后反复请求重协商，造成 CPU 放大。TLS 1.3 已移除重协商。RFC 5746 的“安全重协商”解决的是 MITM 前缀注入，不是 DoS。
- **前提**：TLS ≤1.2 且服务端允许客户端发起的重协商；Go `crypto/tls` 客户端不支持重协商（实现需 OpenSSL/自组记录）；现代默认多禁用/限制。
- **资源消耗**：服务器 CPU（多次密钥交换/签名校验）、连接状态。
- **检测/防护**：禁用客户端重协商（OpenSSL `SSL_OP_NO_RENEGOTIATION`；服务端升级 TLS 1.3）；限制每连接重协商次数；监控异常重协商。
- **来源**：[RFC 5746](https://www.rfc-editor.org/rfc/rfc5746.html)、[OpenSSL SSL_CTX_set_options](https://docs.openssl.org/master/man3/SSL_CTX_set_options/)、[RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)。

#### 2.4.3 会话票据滥用（TLS-03）
- **原理**：TLS 1.3 用 NewSessionTicket（[RFC 8446 §4.6.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.1)）做无状态恢复；服务端要解密票据、维护防重放/票据密钥轮换状态。大量恢复尝试/票据重放/强制签发票据可增加 CPU/状态；若启用 0-RTT，单次票据防重放状态被大量占用。票据本身可被窃取后在有效期内重放（应用层需幂等）。
- **前提**：服务端启用票据恢复；票据密钥轮换/缓存策略弱；0-RTT 开启且防重放表无上限。
- **资源消耗**：CPU（票据 AEAD/密钥查找）、内存（反重放缓存/会话缓存）、可能的后端会话查询。
- **检测/防护**：`SSL_CTX_set_num_tickets` 控制签发票据数、`SSL_OP_NO_TICKET` 关闭票据、定期轮换 ticket key、限制单票据/单 IP 恢复频率、0-RTT 仅幂等且限制早数据大小、监控恢复失败率与票据重放。
- **来源**：[RFC 8446 §4.6.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.1)、[OpenSSL SSL_CTX_set_num_tickets](https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/)、[OpenSSL SSL_CTX_set_options](https://docs.openssl.org/master/man3/SSL_CTX_set_options/)。

#### 2.4.4 超大 ClientHello / ALPN 列表压力（TLS-04）
- **原理**：ClientHello 可携带超长 SNI、大量 ALPN 协议、超多扩展/长 session ticket/大 key share 列表；服务器在选定参数前必须解析/拷贝/匹配全部候选，造成 CPU/内存放大；若与握手洪泛结合，每连接成本更高。规范对单个记录 16 KiB，但握手消息可跨记录/扩展可重复，实际上限由实现决定。
- **前提**：TLS 端点；实现未对 ClientHello 总大小、ALPN 数量/总长度、扩展数量设上限；边缘终止后仍透传大 hello。
- **资源消耗**：CPU（解析/字符串匹配）、内存（每连接 hello 缓冲）、可能的日志膨胀。
- **检测/防护**：ClientHello 大小上限、ALPN 协议数量/总字节上限、限制未知扩展/重复扩展、早拒绝、握手速率限制；Go `tls.Config.NextProtos` 可设置长列表做本地鲁棒性测试；超出标准库表达能力时可用 uTLS/自组 ClientHello（仅限本地解析器测试）。
- **来源**：[RFC 8446 §4.1.2 Client Hello](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2)、[RFC 7301 ALPN](https://www.rfc-editor.org/rfc/rfc7301.html)、[Go crypto/tls Config](https://pkg.go.dev/crypto/tls#Config)。

#### 2.4.5 DTLS 握手洪泛（TLS-05）
- **原理**：DTLS 运行在 UDP 上，无连接握手；攻击者从伪造源发 ClientHello 可让服务器向受害者回大握手消息（反射/放大），或无状态地耗尽握手状态/CPU。DTLS 1.2 用 HelloVerifyRequest cookie；DTLS 1.3 用无状态 cookie/Retry 做地址验证（[RFC 6347 §4.2.1](https://www.rfc-editor.org/rfc/rfc6347.html#section-4.2.1)、[RFC 9147](https://www.rfc-editor.org/rfc/rfc9147.html)）。本实验室不伪造源，仅从真实源做半开握手/重传压力。
- **前提**：UDP DTLS 服务（VPN/WebRTC/媒体网关/IoT）；未启用或弱 cookie；无每 IP 半开状态上限。
- **资源消耗**：服务器 CPU、握手状态内存；伪造源时出口带宽放大（本实验室不做）。
- **检测/防护**：强制 cookie/地址验证、每 IP 握手速率限制/半开上限、短握手超时、DTLS 1.3、边缘清洗。
- **来源**：[RFC 6347 §4.2.1](https://www.rfc-editor.org/rfc/rfc6347.html#section-4.2.1)、[RFC 9147](https://www.rfc-editor.org/rfc/rfc9147.html)、[pion/dtls](https://github.com/pion/dtls)。

### 2.5 WebSocket / gRPC / GraphQL

#### 2.5.1 WebSocket 连接耗尽（APP-01）
- **原理**：完成 HTTP `Upgrade: websocket` 握手（101）后保持大量空闲/低频连接；服务端通常为每连接分配 goroutine/线程、读写缓冲、订阅状态；比普通 HTTP keep-alive 更贵（全双工、无请求边界）。也可在握手阶段大量半开（已由 Slowloris 覆盖）。
- **前提**：WS 端点接受任意/匿名连接；无每 IP/用户连接上限、空闲超时宽松；服务端按连接分配昂贵资源（订阅/查询）。
- **资源消耗**：连接状态内存、FD、goroutine/线程、TLS 状态；带宽近零。
- **检测/防护**：连接数上限、空闲/ping-pong 超时、每用户/令牌并发订阅上限、反向代理连接限制、鉴权前置、关闭慢/空连接。
- **来源**：[RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)、[OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)。

#### 2.5.2 WebSocket 慢/部分帧占用（APP-02）
- **原理**：发送不完整帧头/负载，或开始分片消息（`FIN=0`，后续 `Continuation`）后长时间不完成；服务端缓冲分片/等待重组，占用内存/连接直到读超时；与压缩扩展叠加更贵。
- **前提**：WS 服务未设每消息/每帧大小上限与读超时；允许长分片/大消息；每连接缓冲无界。
- **资源消耗**：内存（分片缓冲）、连接/worker 时长；带宽低。
- **检测/防护**：帧/消息大小上限、分片数量上限、读/空闲超时、逐帧解压上限、每连接缓冲配额。
- **来源**：[RFC 6455 §5.4 Fragmentation](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.4)、[RFC 7692](https://www.rfc-editor.org/rfc/rfc7692.html)、[OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)。

#### 2.5.3 WebSocket permessage-deflate 压缩炸弹（APP-03）
- **原理**：协商 `permessage-deflate`（[RFC 7692](https://www.rfc-editor.org/rfc/rfc7692.html)）后，用高压缩比 payload 让服务端解压出巨大消息（zip bomb）；context takeover 还会让压缩上下文占用持续增长。
- **前提**：服务端启用压缩扩展；未限制解压后大小/上下文窗口；应用直接信任解压结果。
- **资源消耗**：CPU（inflate）、内存（解压缓冲）；上行带宽极小。
- **检测/防护**：限制解压后大小（先量后分配）、限制 `server_max_window_bits`、关闭 context takeover、消息大小上限、超时；对压缩扩展做每连接配额。
- **来源**：[RFC 7692](https://www.rfc-editor.org/rfc/rfc7692.html)、[OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)。

#### 2.5.4 gRPC stream flood（APP-04）
- **原理**：gRPC over HTTP/2，多路复用允许单连接开大量并发流/长连接流式 RPC；每个活跃流对应服务端 handler/goroutine、缓冲与数据库/下游连接；恶意客户端可开满流、发慢消息/不发消息、或利用取消语义使处理超出配置上限。历史：GO-2023-2153（gRPC-Go：HTTP/2 请求被取消后继续新请求，导致并发 handler 数超过 `grpc.MaxConcurrentStreams`）。
- **前提**：gRPC 服务暴露；无 `MaxConcurrentStreams`/每用户流上限/超时；流式方法无消息大小/速率限制；反射/健康检查等也消耗流。
- **资源消耗**：每流 goroutine/内存、下游连接、CPU；单 TCP/TLS 连接即可放大。
- **检测/防护**：`grpc.MaxConcurrentStreams`、每方法并发/速率限制、deadline/超时、`MaxRecvMsgSize`/`MaxSendMsgSize`、keepalive 策略、连接数上限、升级 grpc-go（GO-2023-2153 修复版本）、HTTP/2 RST 防护同样适用。
- **来源**：[gRPC over HTTP/2 概念](https://grpc.io/docs/guides/protocol/)、[grpc-go MaxConcurrentStreams](https://pkg.go.dev/google.golang.org/grpc#MaxConcurrentStreams)、[GO-2023-2153](https://pkg.go.dev/vuln/GO-2023-2153)、[RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html)。

#### 2.5.5 GraphQL 深层嵌套/递归查询（APP-05）
- **原理**：GraphQL schema 中循环关系（album→songs→album…）可由单条深层查询触发指数级 resolver/数据加载；GraphQL 默认不限制深度/复杂度；单个 HTTP 请求即可占用大量 CPU/DB。
- **前提**：存在可递归关系且未设深度/复杂度限制；resolver 同步/无超时；未禁用或限制内省（内省本身可较贵）。
- **资源消耗**：CPU/内存（resolver 树、结果对象）、数据库/下游调用；请求体很小。
- **检测/防护**：查询深度/字段数/复杂度上限与成本分析（[OWASP GraphQL Cheat Sheet DoS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#dos-prevention)）、超时、持久化查询/白名单、禁用生产内省、限流；[graphql.org Security](https://graphql.org/learn/security/)。
- **来源**：[OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)、[GraphQL.org Security](https://graphql.org/learn/security/)、[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)。

#### 2.5.6 GraphQL 别名/批量放大（APP-06）

- **原理**：同名字段用大量 alias 重复请求（一份 HTTP 请求内多次解析/取数）；或发送 JSON 数组批量操作，一条 HTTP 请求承载成百上千个 GraphQL 操作，绕过按“请求数”计的限流（OWASP API4 的 Scenario #2 即 GraphQL 批处理上传放大）。
- **前提**：未限制 alias/顶层字段数/批量操作数；按 HTTP 请求计数限流；单操作无成本上限。
- **资源消耗**：CPU/DB/下游调用、内存（响应对象）；带宽放大取决于响应。
- **检测/防护**：最大 alias/顶层字段数、批量大小上限、按操作/成本限流而非仅按 HTTP 请求、查询成本分析、超时、持久化查询、服务端 batching/caching（DataLoader）；[OWASP GraphQL Batching Attacks](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#mitigating-batching-attacks)。
- **来源**：[OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)、[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)、[GraphQL.org Security](https://graphql.org/learn/security/)。

#### 2.5.7 订阅滥用（WebSocket 长连 / GraphQL Subscription；归入 APP-01/APP-05/APP-06 变体）
- **原理**：在被允许的长连接上订阅大量主题/事件（或对同一高频事件建立大量 subscription），服务端为每个订阅保存状态并在事件触发时扇出（fan-out）给所有订阅者；连接数不必多，单连接即可让每条事件被重复计算/推送，形成 CPU/内存/出口放大。慢消费者（不读推送）还会让服务端消息队列积压。
- **前提**：WS/GraphQL subscription 端点可匿名或低成本订阅；无每连接/每用户订阅数上限；topic 无 allowlist；扇出无背压/合并；订阅事件可由攻击者触发（如自订阅自己的写操作形成放大回路）。
- **资源消耗**：每订阅状态内存、事件扇出 CPU、每连接发送队列/缓冲、出口带宽；慢消费者可让队列持续增长。
- **检测/防护**：每连接/每用户最大订阅数、topic allowlist 与权限校验、扇出预算/背压/事件合并、慢消费者断开与队列上限、每连接消息速率限制、GraphQL 订阅成本纳入查询成本、连接/空闲超时；与 APP-01 的连接耗尽防护叠加。
- **来源**：[OWASP GraphQL Cheat Sheet（DoS Prevention / 速率限制）](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#dos-prevention)、[OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)、[RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)、[GraphQL.org Security](https://graphql.org/learn/security/)。

### 2.6 DNS / 邮件 / 其他应用协议

#### 2.6.1 DNS water torture（OTH-01，现有 `dnsq` 只覆盖“随机 QNAME 直查”）
- **原理**：对同一个受害者域名/zone 生成大量随机子域名查询（`<rand>.<rand>.victim.example`），向递归解析器或权威服务器发；递归器无法命中缓存、向上游/权威发起查询，权威对每个不存在名字生成 NXDOMAIN（签名/日志/响应），造成递归/权威资源耗尽。与“纯随机 QNAME 洪泛”的区别是**固定受害 zone 后缀**，让请求落到同一权威链路。
- **前提**：目标是递归解析器（会向上游转发随机子域）或权威服务器（被直接压）；攻击者无需伪造源；随机子域未被通配符/快速 NXDOMAIN 策略吸收；未启用 RRL/最小响应。
- **资源消耗**：递归器上游查询/缓存槽、权威查询处理 CPU/带宽、DNSSEC 签名（若在线签名）；每查询小，放大靠解析链。
- **检测/防护**：响应速率限制（RRL，per-zone/per-source）、`minimal-responses`、对不存在名字的快速 NXDOMAIN/通配符策略、DNSSEC 激进负缓存（[RFC 8198](https://www.rfc-editor.org/rfc/rfc8198.html)）、RPZ/威胁情报、anycast、递归器 ACL/限速；监控同一 zone 的 NXDOMAIN 熵与 QPS。
- **来源**：[Akamai: What Is NXDOMAIN DDoS? DNS Water Torture](https://www.akamai.com/glossary/what-is-nxdomain-ddos)、[Akamai: Pseudo-Random Subdomain Attacks](https://www.akamai.com/glossary/what-are-pseudo-random-subdomain-attacks)、[RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html)、[RFC 8198](https://www.rfc-editor.org/rfc/rfc8198.html)、[DNS RRL draft](https://datatracker.ietf.org/doc/html/draft-vixie-dns-rrl-00)。

#### 2.6.2 DNS query flood / QTYPE 与 EDNS 成本混合（OTH-02）
- **原理**：直接向解析器/权威发高 QPS 查询；在随机 QNAME 之外变化 QTYPE（ANY/TXT/DNSKEY/RRSIG/DS）、EDNS0 大 UDP payload、DNSSEC DO 位、多问题/附加快照，使响应生成/签名/截断/TC 回退更贵。`ANY` 已被 [RFC 8482](https://www.rfc-editor.org/rfc/rfc8482.html) 建议最小化响应。
- **前提**：解析器/权威无 QPS 上限或 RRL；DNSSEC 在线签名/大 zone；允许大 EDNS 响应/ANY。
- **资源消耗**：CPU（签名/查找/压缩）、内存（响应缓冲）、带宽（大响应/TC 回退 TCP）、上游查询。
- **检测/防护**：RRL、按 QTYPE/QNAME 熵限速、最小 ANY 响应（RFC 8482）、`max-udp-size`、限制 EDNS 缓冲、禁用递归对公网开放、anycast、DNSSEC 离线签名/NSEC3 参数调优。
- **来源**：[RFC 8482](https://www.rfc-editor.org/rfc/rfc8482.html)、[RFC 8914 Extended DNS Errors（背景）](https://www.rfc-editor.org/rfc/rfc8914.html)、[Akamai NXDOMAIN DDoS](https://www.akamai.com/glossary/what-is-nxdomain-ddos)、[CISA TA14-017A（DNS 反射放大参考）](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)。

#### 2.6.3 SMTP 连接耗尽 / 慢 EHLO（OTH-03）
- **原理**：SMTP 服务在会话建立后分配进程/连接状态；攻击者建大量连接不完成 `EHLO/HELO`、或极慢完成 `MAIL FROM/RCPT TO/DATA`、在 `STARTTLS` 前拖延，耗尽 `smtpd` 连接/进程上限，使正常邮件投递被拒/延迟。属于“邮件协议版 Slowloris”。
- **前提**：MTA 未启用 pre-queue 防护（postscreen）/per-client 连接限制；超时较长；连接数上限成为瓶颈；可匿名连接 25/587。
- **资源消耗**：每连接进程/内存、FD、队列槽；带宽低。
- **检测/防护**：Postfix `postscreen`（预队列、延迟 greeting、DNSBL、pregreet 检测）、`smtpd_client_connection_count_limit`、`smtpd_client_connection_rate_limit`、`smtpd_client_auth_rate_limit`、较短 `smtpd_timeout`（避免用极短 greeting 误伤正常客户端）、fail2ban/边缘清洗；RFC 5321 5 分钟服务端超时是历史默认值，需结合业务调优。
- **来源**：[Postfix POSTSCREEN_README](https://www.postfix.org/POSTSCREEN_README.html)、[Postfix postconf smtpd_client_connection_rate_limit](https://www.postfix.org/postconf.5.html#smtpd_client_connection_rate_limit)、[RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html)、[Postfix Anvil](https://www.postfix.org/ANVIL_README.html)。

#### 2.6.4 IMAP / POP3 连接耗尽 / 慢认证（OTH-04）
- **原理**：IMAP/POP3 登录前/后每连接占一个进程/会话与邮箱状态；攻击者大量建连不登录、慢 `LOGIN`/`AUTH`、或登录后不发命令占位，耗尽 `imap-login`/`pop3-login` 进程或每用户连接配额，影响正常邮件客户端。
- **前提**：无每 IP 连接/认证速率限制；登录进程上限高；超时宽松；可匿名到达 143/110/993/995。
- **资源消耗**：进程/FD/内存、认证后端（PAM/LDAP）调用；带宽低。
- **检测/防护**：每 IP/用户连接上限（Dovecot `mail_max_userip_connections`、login 进程上限）、认证速率限制/延迟/失败封禁、较短空闲超时、TLS 终止前置、连接速率告警；RFC 3501/1939。
- **来源**：[Dovecot 文档](https://doc.dovecot.org/)、[RFC 3501 IMAP](https://www.rfc-editor.org/rfc/rfc3501.html)、[RFC 1939 POP3](https://www.rfc-editor.org/rfc/rfc1939.html)。

#### 2.6.5 SIP INVITE flood（OTH-05）
- **原理**：SIP 是文本/UDP或TCP 应用协议；每个 `INVITE` 建立事务/对话状态，触发鉴权挑战、DNS/ENUM 查询、媒体资源预留/计费；大量 INVITE（含伪造 From/To/Call-ID、Unsupported 头）可耗尽代理的 transaction/dialog 状态与 CPU。与 UAS 注册/呼叫可达性相关。
- **前提**：SIP 代理/VoIP 网关暴露（5060/5061 UDP/TCP）；未做源认证/速率限制；事务状态表有限；INVITE 触发的下游成本高。
- **资源消耗**：事务/对话内存、CPU（解析/鉴权/DNS）、下游呼叫资源；带宽小（UDP 文本）。
- **检测/防护**：边缘 SBC/防火墙、按源速率限制（Kamailio `pike` 模块）、摘要认证挑战、限制每源并发事务/对话、异常头/Call-ID 检测、黑名单/APIBAN、DNSSEC/ENUM 防护；[RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)。
- **来源**：[RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)、[Kamailio pike 模块](https://www.kamailio.org/docs/modules/stable/modules/pike.html)、[Kamailio SR-Users SIP flood 讨论](https://kamailio.org/mailman3/hyperkitty/list/sr-users@lists.kamailio.org/message/25RS4PTFMQAKKO6SBRXFNQCGZN3HEX7G/)。

#### 2.6.6 SNMPwalk / GetBulk 滥用（OTH-06）
- **原理**：SNMPv2c `GetBulk`/`walk` 按 MIB 树迭代返回大量 OID/值，请求小、响应大（CISA TA14-017A 列 SNMPv2 GetBulk BAF 6.3）；直接对暴露设备刷 walk 会消耗设备 CPU/管理面带宽并泄露配置。若配合伪造源则为反射放大（本实验室不做伪造，只做直连枚举/资源消耗测试）。
- **前提**：设备开放 UDP/161 且 community 可猜/默认；未 ACL 限制管理源；MIB 大；设备管理 CPU 弱。
- **资源消耗**：设备 CPU/内存/管理面带宽；响应带宽明显大于请求（直连时由攻击者收响应，不构成对第三方的反射）。
- **检测/防护**：禁用/限制 SNMP（ACL 仅管理网）、改默认 community/用 SNMPv3、限速、关闭不必要 MIB/视图、监控异常 walk；[RFC 3416 GetBulk](https://www.rfc-editor.org/rfc/rfc3416.html)。
- **来源**：[CISA TA14-017A](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[RFC 3416](https://www.rfc-editor.org/rfc/rfc3416.html)、[net-snmp snmpd.conf](https://www.net-snmp.org/docs/man/snmpd.conf.html)。

#### 2.6.7 REST 重量查询（OTH-07）
- **原理**：分页大小（`limit`/`page_size`）、嵌套展开（`expand`/`include`）、字段选择（`fields`/`with`）、排序/过滤/聚合、`search` 查询等参数若由客户端任意控制且无上限，单个请求可触发全表扫描、N+1 查询、巨大响应序列化。OWASP API4:2023 明确列出“每页记录数/单请求操作数缺失上限”。
- **前提**：API 未限制分页/展开深度/字段数/查询成本；数据库索引缺失；同步处理；响应无上限。
- **资源消耗**：DB CPU/IO、应用内存（序列化大对象图）、下游调用、出口带宽。
- **检测/防护**：最大分页/展开深度/字段数、白名单排序/过滤字段、查询成本预算/超时、异步导出、缓存、按用户配额、对重型端点单独限流；OWASP API4:2023。
- **来源**：[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)、[OWASP Web Service Security Cheat Sheet Availability](https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html#availability)。

#### 2.6.8 JSON 深层嵌套 / 超大数组解析（OTH-08）
- **原理**：极深嵌套数组/对象或超大数组使 JSON 解析器递归/分配爆炸（栈/堆/CPU）；Jackson 历史 CVE-2022-42003（primitive value deserializer 深层包装数组）与 CVE-2022-42004（`BeanDeserializer._deserializeFromArray` 深层数组）均为资源耗尽；Go `encoding/json` 有深度限制（10000）但应用层反序列化仍可能分配巨大切片/map。
- **前提**：服务在鉴权/限额前解析完整 body；解析库未设深度/节点数/字符串长度上限；应用把数组转换为对象/缓存。
- **资源消耗**：CPU/内存（解析树/对象图）；小请求体可换大内存。
- **检测/防护**：解析前限制 body 大小、设置最大深度/节点数/字符串长度（Jackson `StreamReadConstraints`、Go 自定义深度检查/`MaxBytesReader`）、流式解析、在网关层拒绝异常 JSON、超时隔离。
- **来源**：[CVE-2022-42003](https://nvd.nist.gov/vuln/detail/CVE-2022-42003)、[CVE-2022-42004](https://nvd.nist.gov/vuln/detail/CVE-2022-42004)、[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)、[OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)。

#### 2.6.9 gzip/deflate 请求体解压炸弹（OTH-09）
- **原理**：`Content-Encoding: gzip` 的极小压缩体可解压为巨大数据；若服务器在检查 `Content-Length`/大小上限前自动解压（或上限针对压缩体而非解压后），会耗尽内存/CPU。
- **前提**：服务自动解压请求体；只限制压缩后大小或未限解压后大小；同步读取全量。
- **资源消耗**：CPU（inflate）、内存（解压缓冲）；上行带宽极小。
- **检测/防护**：限制解压后字节数与压缩比、流式解压并在超限即拒、先鉴权/限流再解压、关闭不必要请求压缩、代理层最大 body；OWASP API4（最大上传/负载大小）。
- **来源**：[OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)、[RFC 1952 GZIP](https://www.rfc-editor.org/rfc/rfc1952.html)、[OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)。

#### 2.6.10 LLM token/推理成本耗尽（OTH-10，2024–2026 新增面）
- **原理**：LLM 推理成本随输入/输出 token 增长（注意力计算可近似二次/线性以上，生成为自回归逐 token）；攻击者用超长 prompt、`max_tokens` 巨大、超长输出、流式读取不消费、重复请求、工具调用链/Agent 循环放大每次请求成本，形成“denial of wallet / unbounded consumption”。实现缺陷：vLLM Phi-4-MM 多模态 tokenizer 输入预处理 O(n²)（CVE-2025-46560，0.8.0–0.8.4，0.8.5 修复，1 万占位符≈1 亿次操作）；vLLM `chat_template_kwargs` 未校验即可长时间阻塞 API 服务（CVE-2025-62426，0.5.5–<0.11.1，0.11.1 修复）；vLLM 多模态 embedding 形状错误崩溃引擎（CVE-2025-62372，0.11.1 修复）；Ollama `/api/create` 传入阻塞文件（如 `/dev/random`）导致 goroutine 永不结束（CVE-2024-39721，<0.1.34，0.1.34 修复）。2026 研究还给出“工具调用链 stealthy resource amplification”方向（arXiv 2601.10955）。
- **前提**：LLM API/推理服务暴露；无每用户输入/输出 token 上限、并发/队列上限、超时/取消；按请求数而非 token/成本限流；Agent 工具循环无预算。
- **资源消耗**：GPU/CPU（prefill/decode）、显存/KV cache、API 队列、调用费；单请求即可显著放大。
- **检测/防护**：按用户/API key 的输入/输出 token 配额与速率、`max_tokens` 上限、请求超时/取消与流式背压、并发/队列上限、成本熔断与预算告警、工具调用循环预算/最大步数、输入预处理复杂度审计、升级 vLLM/Ollama；OWASP [LLM10:2025 Unbounded Consumption](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/)、MITRE ATLAS `AML.T0029`（Denial of AI Service）。
- **来源**：[OWASP LLM10:2025](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/)、[CVE-2025-46560 / GHSA-vc6m-hm49-g9qg](https://api.osv.dev/v1/vulns/GHSA-vc6m-hm49-g9qg)、[CVE-2025-62426](https://api.osv.dev/v1/vulns/CVE-2025-62426)、[CVE-2025-62372](https://vuldb.com/cve/CVE-2025-62372)、[CVE-2024-39721](https://nvd.nist.gov/vuln/detail/CVE-2024-39721)、[arXiv 2601.10955](https://arxiv.org/abs/2601.10955)、[MITRE ATLAS AML.T0029](https://atlas.mitre.org/techniques/AML.T0029)。

### 2.7 面向应用的“绕过缓解”概念（只做检测/防护讨论，不提供规避实现）

> 实验室压测的目的是验证检测/缓解是否生效；以下仅说明真实攻击者会如何变化，以及防守方应如何不被单一信号欺骗。**不建议在 `internal/stress` 里实现代理轮换、TLS 指纹伪装或验证码/指纹绕过**；这些超出“隔离靶场防御测试”的必要范围，也容易把项目变成规避工具。

| 概念 | 攻击者做法（概念） | 防守方应看的信号 | 来源 |
|---|---|---|---|
| UA/Referer 轮换 | 每次请求换头值，避免固定 UA 黑名单 | 行为/路径分布、请求速率、ASN/声誉、TLS 指纹、Cookie/会话一致性；不要只信 UA/Referer/XFF | [Cloudflare Bot Management JA3](https://developers.cloudflare.com/bots/additional-resources/ja3-fingerprints/)、[Salesforce JA3](https://github.com/salesforce/ja3) |
| 代理轮换/分布式源 | 大量住宅代理/代理池分摊源 IP，每源低于阈值 | 全局/跨源聚合速率、账号/设备指纹、ASN/地理突变、anycast 边缘统一计数；单 IP 限流不足 | [Cloudflare DDoS reports](https://www.cloudflare.com/learning/ddos/ddos-threat-report/) |
| TLS 指纹（JA3/JA4） | 客户端 TLS ClientHello 扩展/顺序/ALPN 指纹与声明 UA 不一致时可能被识别；攻击者可能尝试模仿浏览器 | JA3/JA4 仅作**风险信号**而非唯一阻断条件：合法 API 客户端/旧客户端/企业代理会被误伤；需与行为/ASN/路径结合 | [Salesforce JA3](https://github.com/salesforce/ja3)、[FoxIO JA4](https://github.com/FoxIO-LLC/ja4)、[Cloudflare JA3 docs](https://developers.cloudflare.com/bots/additional-resources/ja3-fingerprints/) |
| 低频慢速 | 每源低于短窗口阈值、拉长周期；依赖连接/worker 超时而非带宽 | 长窗口（分钟–小时）聚合、并发连接数、连接寿命、最小数据速率、每账号/会话总额；慢攻击不会触发高 RPS 规则 | [Qualys Slow Read](https://blog.qualys.com/vulnerabilities-threat-research/2012/01/05/slow-read)、[Cloudflare Slowloris](https://www.cloudflare.com/learning/ddos/ddos-attack-tools/slowloris/) |
| 分布式协同 | 大量节点同时小流量，制造“面”而非“点” | 边缘 anycast 全局聚合、账号/设备/凭证维度限流、请求路径/参数熵、缓存回源比例 | [Cloudflare DDoS learning](https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/)、[MITRE T1499](https://attack.mitre.org/techniques/T1499/) |

补充：`X-Forwarded-For` 等头只有在受控代理明确覆盖/追加时才可信；源站直接信任客户端 XFF 会导致限流绕过/日志污染（现有 `stress` 的随机 XFF 头不会改变 TCP 源地址，正好可用于验证目标是否错误信任 XFF）。

### 2.8 2024–2026 高影响应用层 DoS CVE / 事件（核实后）

> 核实方式：NVD/OSV/pkg.go.dev/CERT/厂商公告/oss-security。下表中“修复版本”以公开公告为准；“影响”列只写公告可确认的点。2023 基准项（CVE-2023-44487、2019 HTTP/2 八连）单列在表下，便于对照。

| 时间 | 编号/事件 | 组件/影响版本 | 要点（DoS 机制） | 修复/缓解 | 来源 |
|---|---|---|---|---|---|
| 2024-04 | CVE-2024-27316 | Apache HTTP Server 2.4.17–2.4.58 | HTTP/2 超限头在 nghttp2 暂存以生成 413，客户端不停发 CONTINUATION → 内存耗尽（CVSS 7.5） | 2.4.59 | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-27316)、[Apache 公告](https://httpd.apache.org/security/vulnerabilities_24.html) |
| 2024-04 | CVE-2023-45288（GO-2024-2687） | Go `net/http` stdlib；`golang.org/x/net/http2` | CONTINUATION flood：超 `MaxHeaderBytes` 后仍解析头（含 Huffman），任意量头数据读取；CPU/带宽放大 | stdlib 1.21.9 / 1.22.2；x/net 0.23.0 | [pkg.go.dev GO-2024-2687](https://pkg.go.dev/vuln/GO-2024-2687) |
| 2024-04 | CVE-2024-27983 | Node.js（18.20.1 / 20.12.1 之前） | 发少量 HTTP/2 帧后立即断 TCP，CONTINUATION 处理与 Http2Session 析构竞态使内存破坏/进程不可用 | 18.20.1、20.12.1+ | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-27983)、[CERT VU#421644](https://kb.cert.org/vuls/id/421644) |
| 2024-04 | CVE-2024-30255 | Envoy <1.29.3 / <1.28.2 / <1.27.4 / <1.26.8 | HTTP/2 codec 在超 header map 限制后仍接受无限 CONTINUATION；约每 300 Mbit/s 吃 1 核 CPU（CVSS 5.3） | 1.29.3 / 1.28.2 / 1.27.4 / 1.26.8，或禁用下游 h2 | [OSV](https://api.osv.dev/v1/vulns/CVE-2024-30255)、[GHSA-j654-3ccm-vfmm](https://github.com/envoyproxy/envoy/security/advisories/GHSA-j654-3ccm-vfmm) |
| 2024-05 | CVE-2024-30251 | aiohttp <3.9.4 | 特制 `multipart/form-data` POST 使服务器解析进入无限循环，单请求即可拒绝服务（CWE-835，CVSS 7.5） | 3.9.4 | [OSV](https://api.osv.dev/v1/vulns/CVE-2024-30251) |
| 2024-06 | CVE-2024-37890 | Node.js `ws` <8.17.1（回移 7.5.10/6.2.3/5.2.4） | 大量 HTTP 头超过 `server.maxHeadersCount` 时崩溃（CWE-476，CVSS 7.5）；WebSocket 服务同样受影响 | 8.17.1+ / 回移版本；或按公告调整 `maxHeaderSize`/`maxHeadersCount` | [OSV](https://api.osv.dev/v1/vulns/CVE-2024-37890)、[GHSA-3h5v-q93c-6h6q](https://github.com/websockets/ws/security/advisories/GHSA-3h5v-q93c-6h6q) |
| 2024-10 | CVE-2024-39721 | Ollama <0.1.34 | `/api/create` 的 `req.Path` 可控并 `os.Open` 阻塞文件（如 `/dev/random`），goroutine 无限运行、客户端断开也不停（CVSS 7.5） | 0.1.34 | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-39721)、[OSV](https://api.osv.dev/v1/vulns/CVE-2024-39721) |
| 2024 | CVE-2024-31079（说明项） | nginx HTTP/3 QUIC | 连接 drain 期间特定时序的 HTTP/3 请求可致 worker 终止/其他影响（利用条件苛刻） | 升级 nginx（见 F5/nginx 公告） | [nginx security advisories](https://nginx.org/en/security_advisories.html)、[VulDB 摘要](https://vuldb.com/vuln/266534) |
| 2024-07 | CVE-2024-36387（低危说明项） | Apache HTTP Server 2.4.59 之前 | HTTP/2 上 WebSocket 升级可触发空指针解引用，进程崩溃（CVSS low） | 2.4.59 | [Apache 公告](https://httpd.apache.org/security/vulnerabilities_24.html) |
| 2025-02 | QUIC 哈希碰撞 DoS（NCC Group 协调披露） | kwik ≤0.10.0（CVE-2025-23020）、lsquic ≤4.0.12（CVE-2025-24947）、picoquic（CVE-2025-24946）、xquic ≤1.8.1（CVE-2025-47200）、ATS ≤10.0.3/9.2.8（实验 QUIC）、ngtcp2 ≤1.10.0 示例服务器、Ericsson Rask | 对端可选 SCID 经弱哈希入连接表；构造碰撞使插入/查找最坏 O(n²)，实验 1 万连接慢约 300× | 各库修复版本（kwik 0.10.1、lsquic 4.2.0、xquic 1.8.2、picoquic commit b80fd3f、ATS 后续、ngtcp2 示例更新）；使用 SipHash/随机化哈希 | [NCC 顾问（GitHub）](https://github.com/ncc-pbottine/QUIC-Hash-Dos-Advisory)、[USENIX 2003](https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks) |
| 2025-04 | CVE-2025-46560（GHSA-vc6m-hm49-g9qg） | vLLM 0.8.0–0.8.4 | Phi-4-MM 多模态 tokenizer 的 `input_processor_for_phi4mm` 列表拼接 O(n²)；大量占位符（如 1 万个 audio 占位符 token）→ 约 1 亿次操作、CPU/内存耗尽 | 0.8.5 | [OSV](https://api.osv.dev/v1/vulns/GHSA-vc6m-hm49-g9qg)、[NVD CVE-2025-46560](https://nvd.nist.gov/vuln/detail/CVE-2025-46560) |
| 2025-07 | CVE-2025-53020 | Apache HTTP Server 2.4.17–2.4.63 | HTTP/2 内存增长（CWE-401，晚释放/保持）；公开分析将其与 HPACK Bomb 路线关联（CVSS 7.5） | 2.4.64 | [OSV](https://api.osv.dev/v1/vulns/CVE-2025-53020)、[Apache 公告](https://httpd.apache.org/security/vulnerabilities_24.html) |
| 2025-08-13 | CVE-2025-8671 / VU#767506 “MadeYouReset” | 多实现 HTTP/2；Tomcat 专用 CVE-2025-48989：11.0.0-M1–11.0.9、10.1.0-M1–10.1.43、9.0.0.M1–9.0.107（8.5.0–8.5.100 旧版亦可能）；其他厂商专用编号 CVE-2025-36047/5115/54500/55163/9784 | 用畸形帧/流控错误让服务器主动重置流；协议层流已关闭但后端仍处理请求 → 单连接上并发处理无界、CPU/内存耗尽（Tomcat 典型 OOM）。CERT 列受影响含 Tomcat、Eclipse、Fastly、gRPC、Mozilla、Netty、Red Hat、SUSE、Varnish、Wind River、Zephyr；**Go net/http、Envoy、HAProxy 等声明不受影响**（Go 以“并发 handler 数+队列上限”缓解，不依赖重置机制） | Tomcat 11.0.10 / 10.1.44 / 9.0.108；其他见 CERT 厂商表 | [CERT VU#767506](https://kb.cert.org/vuls/id/767506)、[Tomcat 安全页](https://tomcat.apache.org/security-11.html)、[研究者页面](https://galbarnahum.com/made-you-reset) |
| 2025-10 | CVE-2025-59530（GHSA-47m2-4cr7-mhcw） | quic-go 客户端：<0.49.0 旧版及 0.49.0、0.54.0 受影响；修复在 0.49.1 / 0.54.1 / 0.55.0 | 恶意/异常服务端在握手中过早发送 `HANDSHAKE_DONE`，quic-go 客户端断言失败进程崩溃（CVSS 7.5）；对使用 quic-go 的压测客户端是“被测 mock 反过来打挂客户端”的风险 | 0.49.1 / 0.54.1 / 0.55.0 | [OSV](https://api.osv.dev/v1/vulns/CVE-2025-59530)、[GHSA-47m2-4cr7-mhcw](https://github.com/quic-go/quic-go/security/advisories/GHSA-47m2-4cr7-mhcw) |
| 2025-11 | CVE-2025-62426（GHSA-69j4-grxj-j64p） | vLLM 0.5.5–<0.11.1 | `/v1/chat/completions`、`/tokenize` 的 `chat_template_kwargs` 未校验即可让 API 服务长时间阻塞，延迟所有其他请求（CWE-770） | 0.11.1 | [OSV](https://api.osv.dev/v1/vulns/CVE-2025-62426) |
| 2025-11/12 | CVE-2025-62372（GHSA-pmqf-x6x8-p7qw） | vLLM 0.5.5–<0.11.1（0.11.1 修复） | 多模态 embedding 输入 ndim 正确但 shape 错误使引擎崩溃（引擎崩溃型 DoS） | 0.11.1 | [VulDB CVE-2025-62372](https://vuldb.com/cve/CVE-2025-62372)、[GHSA-pmqf-x6x8-p7qw](https://github.com/advisories/GHSA-pmqf-x6x8-p7qw) |
| 2026-06-02/03 | CVE-2026-49975 “HTTP/2 Bomb” | Apache httpd mod_http2（修复 2.0.41，进 trunk，尚未进 2.4.x 发布线）；nginx 1.29.8 加 `max_headers`；Microsoft IIS、Envoy、Cloudflare Pingora 在披露时无补丁；Perl Protocol::HTTP2 为 CVE-2026-10725（1.13 修复） | 单连接组合“HPACK 头压缩放大 + 流控窗口停滞 + 重复 Cookie 碎屑绕过头数量限制”，让大量流同时持有内存 → 默认配置下秒级内存耗尽；Apache 先前 HPACK 放大问题为 CVE-2025-53020（2.4.64） | nginx ≥1.29.8（`max_headers` 默认 1000）或 `http2 off`；Apache mod_http2 ≥2.0.41（Cookie 计入 `LimitRequestFields`）或 `Protocols http/1.1`；IIS/Envoy/Pingora 禁用 h2 或前置强制头数上限；同时限制流生命周期（无论 WINDOW_UPDATE）与每 worker 内存 | [oss-security 2026-06-03](https://openwall.com/lists/oss-security/2026/06/03/3)、[GovCERT.HK 公告 1898](https://www.govcert.gov.hk/en/alerts_detail.php?id=1898)、[nginx commit](https://github.com/nginx/nginx/commit/365694160a85229a7cb006738de9260d49ff5fa2)、[Apache commit](https://github.com/apache/httpd/commit/47d3100b252dc6668a9e46ae885242be9eeca9cd)、[CVE-2026-10725](https://vuldb.com/cve/CVE-2026-10725) |
| 2026 | “工具调用链资源放大”研究（arXiv 2601.10955） | LLM Agent/工具调用系统 | 通过工具调用链在单次用户任务内放大 token/工具调用成本（非传统单轮 prompt DoS） | 每任务/每工具调用预算、最大步数、成本熔断 | [arXiv 2601.10955](https://arxiv.org/abs/2601.10955) |

**基准/事件补充（用于对照与规模感）**

- **2019 HTTP/2 结构性缺陷（Netflix/Google 协调披露，8 个 CVE）**：CVE-2019-9511 Data Dribble、9512 Ping Flood、9513 Resource Loop（优先级）、9514 Reset Flood、9515 Settings Flood、9516 0-Length Headers Leak、9517 Internal Data Buffering、9518 Empty Frames Flood；来源 [Netflix NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)、[CERT VU#605641](https://kb.cert.org/vuls/id/605641)。
- **2023-10 HTTP/2 Rapid Reset（CVE-2023-44487）**：2023-08 至 10 在野利用；Google 称 398M rps、AWS 称 CloudFront 峰值 >155M rps、Cloudflare 称 201M rps 记录（[CVE](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)、[Cloudflare 技术拆解](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack)、[Cloudflare famous attacks](https://www.cloudflare.com/learning/ddos/famous-ddos-attacks/)、[AWS](https://aws.amazon.com/blogs/security/how-aws-protects-customers-from-ddos-events/)）。
- **2024-10-29 Cloudflare 记录 5.6 Tbps UDP 攻击**（L3/4，Mirai 变种，80 秒，13,000+ IoT）——不是 L7，但说明超流量层与 L7 混合趋势（[Cloudflare 2024 Q4 报告](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)）。
- **2025 Q4 Cloudflare 记录 Aisuru-Kimwolf “The Night Before Christmas” 战役：超 200M rps 的 HTTP DDoS，并伴随 31.4 Tbps 量级攻击**（L7 刷新记录；详见 Cloudflare 2025 Q4 DDoS 报告：<https://blog.cloudflare.com/ddos-threat-report-2025-q4/>、<https://radar.cloudflare.com/zh-tw/reports/ddos-2025-q4>）。
- **2025-08-13 MadeYouReset 协调披露**：除 CERT VU#767506 外，Varnish 有 VSV00017（7.6.4/7.7.2/6.0 LTS 6.0.15 修复）；Fastly 于 2025-06-02 在其 H2O fork 25.17 修复；细节见 CERT 厂商表与 [Varnish 公告](https://varnish-cache.org/security/VSV00017.html)。

---

## 3. 能力矩阵、缺口优先级与依赖

### 3.1 缺口矩阵（44 项候选；状态为相对现有 `internal/stress` 的差距）

> 优先级定义：**P0** = 下一迭代优先（防护价值/公开事件相关度高、依赖少或可复用同一框架）；**P1** = 后续迭代（需新依赖或目标特定配置）；**P2** = 观察/低成本尝试/历史或高复杂度项。难度为相对估计（低/中/高），非工期承诺。所有 mock 均在隔离 lab 内、loopback 或私有网段。

| ID | 候选向量/能力 | 现状 | 优先级 | 难度 | 新增依赖（除 stdlib 外） | 本地 mock 验证要点 |
|---|---|---|---|---|---|---|
| H1-01 | 随机 URL/路径/查询串 cache-buster | 缺失 | P0 | 低 | 无 | `httptest` handler 统计唯一 path/query；断言唯一率、`MaxRequests`、Scope 先于拨号 |
| H1-02 | 扩展头部画像轮换（Referer/Cookie/Accept-Encoding 等） | 部分（仅 UA/Accept/Language/Cache-Control/XFF/X-Real-IP） | P1 | 低 | 无 | `httptest` 断言头集合与轮换分布；同请求数下头部组合熵 |
| H1-03 | Slow Read（慢读响应/小接收窗口） | 缺失 | P0 | 中 | 无（可选 `x/sys` 设 `SO_RCVBUF`） | 原始 TCP listener 持续写大响应并观察写阻塞；连接寿命=Duration；服务端缓冲/worker 占用可测 |
| H1-04 | `Transfer-Encoding: chunked` 慢速请求体 | 缺失 | P0 | 低中 | 无 | 原始 TCP listener 逐字节读 chunked body，记录 chunk 头/间隔/终止块缺失 |
| H1-05 | Slowloris over TLS | 缺失 | P1 | 中 | 无（`crypto/tls`） | `httptest.NewTLSServer` + 自签信任；handler 未完成头即占连接；对比明文成本 |
| H1-06 | 空闲 Keep-Alive 连接占用（长连接耗尽） | 部分（复用已有，无“占用”语义） | P1 | 低中 | 无 | `httptest` `ConnState` 计数；或原始 listener 保持 idle；断言并发占满但 RPS 近零 |
| H1-07 | HTTP/1.1 Pipelining 突发 | 缺失 | P1 | 中 | 无 | 原始 listener 读多请求写少量响应；或 nginx `keepalive_requests` 小值观察连接关闭 |
| H1-08 | Range 请求滥用（多段/重叠） | 缺失 | P1 | 低 | 无（需要自定义头注入） | `httptest` handler 记录 Range；nginx `max_ranges`/Apache 2.4.x 本地容器对比 206/416/200 |
| H1-09 | HEAD 重响应端点 targeting | 部分（HEAD 方法已有，但无目标选择/成本探测） | P1 | 低 | 无 | `httptest` 大动态 handler：测 HEAD 与 GET 服务端耗时/分配差异 |
| H1-10 | 超大/超多头部与 Cookie 膨胀（H1） | 缺失 | P1 | 低 | 无 | 原始 TCP 写超大/多 Cookie；Apache/nginx 容器观察 400/431/413 与解析成本 |
| H2-01 | h2/h2c 传输基线（ALPN `h2`、h2c prior knowledge/upgrade） | 缺失 | P0 | 中 | `golang.org/x/net/http2`（+`/h2c` 测试用） | `httptest` `EnableHTTP2=true`+TLS；`h2c.NewHandler`；断言 `r.ProtoMajor==2` |
| H2-02 | Rapid Reset / 流取消洪泛 | 缺失 | P0 | 中高 | `x/net/http2`（Framer 或 Transport+取消） | h2 mock 统计并发 handler/流/RST；补丁后的 Go 服务端应限流/断连；记录 CPU/RSS |
| H2-03 | CONTINUATION flood | 缺失 | P0 | 中 | `x/net/http2`（Framer + `hpack`） | h2 mock 统计 CONTINUATION；补丁版应关闭连接；可选用 Apache 2.4.58 vs 2.4.59 本地镜像回归 |
| H2-04 | SETTINGS flood | 缺失 | P0 | 低中 | `x/net/http2` | h2 mock 统计收到的 SETTINGS 与发出的 ACK；观测队列/CPU |
| H2-05 | PING flood | 缺失 | P0 | 低中 | `x/net/http2` | h2 mock 统计 PING/ACK；观测 CPU/队列 |
| H2-06 | 空 DATA / 空帧洪泛 | 缺失 | P0 | 低中 | `x/net/http2` | h2 mock 统计空 DATA/HEADERS 帧；观测 CPU |
| H2-07 | HPACK 压缩炸弹 + 头部计数/Cookie 炸弹 | 缺失 | P1 | 中高 | `x/net/http2` + `x/net/http2/hpack` | h2 mock 设 `MaxHeaderListSize`/`MaxHeaderBytes`；断言 431/GOAWAY；量化解码内存（限上限） |
| H2-08 | 窗口大小滥用（Data Dribble / Internal Buffering） | 缺失 | P1 | 中高 | `x/net/http2` Framer | h2 mock 返回大响应并控流控窗口；观测服务端缓冲/RSS 与超时/断连 |
| H2-09 | 优先级树滥用（Resource Loop） | 缺失 | P2 | 中 | `x/net/http2`（PRIORITY 帧） | 仅旧式实现有意义；mock 记录 PRIORITY 帧；现代实现应忽略/限速 |
| H3-01 | QUIC Initial flood（真实源，不做伪造） | 缺失 | P1 | 高 | `github.com/quic-go/quic-go` | `quic-go/http3.Server` 或 Caddy h3；统计握手/半开连接、CPU；验证 3× 反放大限制 |
| H3-02 | QUIC 握手耗尽/半开状态 | 缺失 | P1 | 高 | `quic-go`（≥0.55.0） | 本地 h3 服务设置短握手超时；统计半开状态；回归 premature `HANDSHAKE_DONE`（CVE-2025-59530） |
| H3-03 | Retry token 压力 | 缺失 | P2 | 高 | `quic-go` | 服务端启用 Retry；控速下观察 Retry 生成/校验 CPU；真实源限制下效果说明 |
| H3-04 | 0-RTT 重放 | 缺失 | P2 | 高 | `quic-go`（0-RTT 支持）或 OpenSSL `s_client` | 本地 h3 服务接受 early data；记录票据复用/重复请求；断言服务端只允许幂等操作 |
| TLS-01 | 完整 TLS 握手洪泛（ALPN 可选） | 缺失 | P0 | 中 | 无（`crypto/tls`） | `httptest.NewTLSServer`；`tls.Config.GetConfigForClient` 统计握手；断言不复用会话时握手数≈尝试数 |
| TLS-02 | TLS 重协商滥用 | 缺失 | P2 | 中高 | 无（Go 客户端不支持重协商）；需 OpenSSL/自组记录 | 本地 OpenSSL `s_server`（`SSL_OP_NO_RENEGOTIATION` 开/关对比）；仅 TLS≤1.2 |
| TLS-03 | 会话票据滥用 | 缺失 | P2 | 中 | 无（`ClientSessionCache`）/OpenSSL | mock 统计 ticket 签发/恢复；0-RTT 反重放表；控制 `num_tickets` |
| TLS-04 | 超大 ClientHello / ALPN 列表压力 | 缺失 | P2 | 中 | 无（`NextProtos` 近似）；超限需 `utls` 或自组 ClientHello | 本地 TLS listener 记录 ClientHello 大小/ALPN 数；服务端上限对比（仅本地解析器鲁棒性测试） |
| TLS-05 | DTLS 握手洪泛 | 缺失 | P2 | 中高 | `github.com/pion/dtls/v3`（或 OpenSSL `s_server -dtls`） | 本地 DTLS 服务强制 cookie；观测半开状态/重传/CPU；不做源伪造 |
| APP-01 | WebSocket 连接耗尽 | 缺失 | P1 | 中 | `github.com/coder/websocket`（测试用；客户端也可原始握手） | `httptest` + WS server 统计活跃连接；空闲保持至 Duration；观测内存/FD |
| APP-02 | WebSocket 慢/部分帧占用 | 缺失 | P1 | 中 | 原始帧（可自实现）或 `coder/websocket` 测试端 | WS server 记录分片/部分帧；读超时触发；缓冲不增长超过上限 |
| APP-03 | WebSocket permessage-deflate 压缩炸弹 | 缺失 | P2 | 中高 | 原始 WS 帧 + deflate；服务端启用 RFC 7692 | 本地 WS server（压缩开/关）；解压后大小上限触发 1009/关闭；观测 RSS |
| APP-04 | gRPC stream flood / 并发绕过回归 | 缺失 | P1 | 中高 | `google.golang.org/grpc`（+`x/net`） | `grpc.NewServer(grpc.MaxConcurrentStreams(n))` 本地；统计 handler 并发；回归 GO-2023-2153 修复版 |
| APP-05 | GraphQL 深层嵌套/递归查询 | 缺失 | P1 | 中 | 无（客户端 POST）；测试用 `graphql-go/graphql` 或 gqlgen | 本地 schema 带递归关系；对比无深度限制/有深度限制（reject）时的 resolver 次数 |
| APP-06 | GraphQL 别名/批处理放大 | 缺失 | P1 | 中 | 无（客户端 POST）；测试同上 | 统计单 HTTP 请求内 alias/批量操作数与 resolver 次数；限流按操作/成本验证 |
| OTH-01 | DNS water torture（固定 zone 后缀 + 随机标签） | 部分（`dnsq` 无后缀） | P0 | 低 | 无（复用 `encoding/binary` 构包）；mock 可用 `miekg/dns` | `miekg/dns`/CoreDNS 本地权威/递归；断言 QNAME 均以 `.lab.example.` 结尾、NXDOMAIN 计数 |
| OTH-02 | DNS QTYPE/EDNS/DNSSEC 成本混合 | 缺失 | P1 | 中 | `github.com/miekg/dns`（可选，构包也可手写） | 本地 DNS server 统计 QTYPE/EDNS/DO；对比 ANY→最小响应（RFC 8482）、DNSSEC 签名成本 |
| OTH-03 | SMTP 连接耗尽/慢 EHLO | 缺失 | P1 | 低中 | 无（原始 TCP）；mock 可用 `emersion/go-smtp` 或 Postfix 容器 | 原始 listener 记录部分 EHLO/空闲；Postfix postscreen 开启前后连接限制对比 |
| OTH-04 | IMAP/POP3 连接耗尽/慢认证 | 缺失 | P1 | 低中 | 无（原始 TCP）；mock 用 Dovecot 容器或 `emersion/go-imap/v2` | 记录登录前占位连接；Dovecot `mail_max_userip_connections`/login 进程上限对比 |
| OTH-07 | REST 重量查询（分页/展开/字段/过滤） | 缺失 | P1 | 低 | 无 | `httptest` handler 按 `limit`/`expand` 睡眠/分配；观测单请求成本与上限 |
| OTH-08 | JSON 深层嵌套/超大数组 | 缺失 | P1 | 低中 | 无（发送 bytes）；测试用 Go `encoding/json`/可选 Jackson 容器 | handler `json.Decoder` 统计深度/节点；Go 深度上限/自定义深度检查对比 |
| OTH-09 | gzip/deflate 请求体解压炸弹 | 缺失 | P1 | 低 | 无（`compress/gzip` 构包） | handler 解压并计量解压字节；`MaxBytesReader`/解压上限触发 413；观测内存 |
| OTH-10 | LLM token/成本耗尽（prompt、max_tokens、工具链） | 缺失 | P1 | 中 | 无（客户端 POST）；mock 为本地 token 计数/延迟 HTTP 服务 | mock 统计 prompt/output token、并发、预算；断言超预算 429/熔断；不接真实模型 |
| OTH-05 | SIP INVITE flood | 缺失 | P2 | 中 | 无（可手写 SIP 文本/UDP）；mock 用 `sipgo` 或 Kamailio 容器 | Kamailio `pike` 限速前后对比；统计事务/对话数与响应 503/401 |
| OTH-06 | SNMPwalk / GetBulk 滥用 | 缺失 | P2 | 中 | `github.com/gosnmp/gosnmp`（或原始 BER）；mock 用 net-snmp `snmpd` 容器 | 本地 `snmpd` 仅 loopback；统计 GetBulk 轮次/响应字节/CPU；说明直连非反射 |

**计数核对**：P0 = H1-01、H1-03、H1-04、H2-01、H2-02、H2-03、H2-04、H2-05、H2-06、TLS-01、OTH-01 = **11**；P1 = H1-02、H1-05、H1-06、H1-07、H1-08、H1-09、H1-10、H2-07、H2-08、H3-01、H3-02、APP-01、APP-02、APP-04、APP-05、APP-06、OTH-02、OTH-03、OTH-04、OTH-07、OTH-08、OTH-09、OTH-10 = **23**；P2 = H2-09、H3-03、H3-04、TLS-02、TLS-03、TLS-04、TLS-05、APP-03、OTH-05、OTH-06 = **10**；合计 **44**。

### 3.2 依赖评估（当前仓库 vs 新增）

**当前 `go.mod`（源码事实）**：`module atomic-lab`，`go 1.27.5`。直接依赖：`github.com/BurntSushi/toml v1.6.0`、`golang.org/x/crypto v0.62.0`、`golang.org/x/sys v0.51.0`、`modernc.org/sqlite v1.64.0`；间接：`github.com/dustin/go-humanize`、`github.com/google/uuid`、`github.com/mattn/go-isatty`、`github.com/ncruces/go-strftime`、`github.com/remyoudompheng/bigfft`、`modernc.org/libc`、`modernc.org/mathutil`、`modernc.org/memory`。**没有 `golang.org/x/net`、`quic-go`、`grpc-go`、WebSocket、DTLS、DNS、SMTP 等库。** `go.sum` 58 行。当前环境 `go` 不在 PATH，本调研未编译/未跑测试（仅静态读源码）。

| 新增依赖 | 用途 | 版本/安全注意 | 是否进入 Agent 主二进制 | 备注 |
|---|---|---|---|---|
| `golang.org/x/net`（`http2`、`http2/h2c`、`http2/hpack`） | 帧级 h2 客户端/服务端与 h2c mock | **≥ v0.23.0**（GO-2024-2687 CONTINUATION 修复）；同时建议用当前最新 | 是（若代码直接 import）；建议把帧级实验放 `//go:build stresslab` 或独立 testkit | Go 标准库 `http.Protocols`/`Transport.HTTP2` 可做常规 h2/h2c 请求，但**不够做帧级操控**；`http2.Framer`/`hpack` 是必需 |
| `github.com/quic-go/quic-go`（+`http3`） | HTTP/3/QUIC 客户端与 mock | **≥ v0.55.0**（CVE-2025-59530 客户端崩溃修复；0.49.1/0.54.1 亦有修复）；当前最新版为准 | 是/可选 | 引入体积较大；可放构建标签 |
| `github.com/pion/dtls/v3` | DTLS 握手 mock/客户端 | 仅 DTLS 实验用 | 可选 | 也可用 OpenSSL `s_server -dtls` 做外部 mock |
| `github.com/coder/websocket`（原 nhooyr.io/websocket）或 `github.com/gorilla/websocket` | WS mock/客户端（复杂帧仍建议自写 framing） | 测试用；注意 `ws` 的 CVE-2024-37890 是 Node 库，不是 Go 库 | 测试用 | 服务端 mock 可放 `internal/stress/testkit` |
| `google.golang.org/grpc` | gRPC stream flood 与本地 mock | 用包含 GO-2023-2153 修复的版本；依赖 `x/net` | 可选 | 可只放 `_test.go`/testkit |
| `github.com/miekg/dns` | DNS 构包解析/本地 mock（可选） | 测试用；也可纯手写（现有 dnsq 已手写） | 测试用 | 权威+递归 mock 也可用 CoreDNS 容器 |
| `github.com/emersion/go-smtp`、`github.com/emersion/go-imap/v2` | SMTP/IMAP/POP3 mock（可选） | 测试用；生产级行为用 Postfix/Dovecot 容器更真 | 测试用 | POP3 可用极简 listener 或 Dovecot |
| `github.com/emiago/sipgo` | SIP UAS mock | 测试用；或 Kamailio 容器 | 测试用 | SIP 文本可手写 |
| `github.com/gosnmp/gosnmp` | SNMP GetBulk/walk 测试 | 测试用；配 net-snmp `snmpd` | 测试用 | 仅本地 ACL |
| `github.com/graphql-go/graphql` 或 `99designs/gqlgen` | GraphQL mock schema/深度限制对比 | 测试用 | 测试用 | 客户端只需 HTTP POST JSON |
| `github.com/refraction-networking/utls`（仅当 TLS-04 超限） | 自定义 ClientHello/ALPN 列表（超出 stdlib 表达） | **仅本地解析器鲁棒性测试**；不要用于规避指纹/真实目标 | 否（testkit） | 建议不进入主模块或加 `labtest` 标签 |

**设计建议**：新增依赖尽量放到 `internal/stress/testkit`（仅 `_test.go` 或 `//go:build integration`）与主模块分离；若必须进主模块，把 QUIC/gRPC 等重依赖放在 `//go:build stresslab` 下，默认构建保持现有 4 个直接依赖；`atomiccore` 已不含 `stress`（CHANGELOG 说明），但默认 Agent 仍会变胖，需要权衡。

### 3.3 建议路线（按迭代）

- **迭代 1（P0-HTTP/1+DNS，零新依赖）**：H1-01 随机 URL、H1-03 Slow Read、H1-04 chunked 慢发、OTH-01 DNS water torture 后缀；同时把 `KeepAlive/NoCache` 等 Agent payload 缺口补齐（见 §1.9）。验证用 `httptest`、原始 `net.Listener`、`miekg/dns`/CoreDNS mock。
- **迭代 2（P0-HTTP/2 + TLS，引入 `x/net`）**：H2-01 基线 → H2-02/03/04/05/06（共用 `Framer` + 帧计数/Stats）；TLS-01 完整握手。验收：`go test ./internal/stress -race`，mock 服务端在补丁版本上对 CONTINUATION 断连、对 Rapid Reset 限流；不针对任何公网地址。
- **迭代 3（P1，按目标场景选）**：H2-07/08 头部与窗口滥用（与 HTTP/2 Bomb 回归相关）；H3-01/02（QUIC）；APP-01/02/04/05/06（WS/gRPC/GraphQL）；OTH-02/03/04/07/08/09/10（DNS 类型、邮件、REST/JSON/gzip/LLM）。
- **P2/观察**：H2-09（优先级已弃用）、TLS-02/03/04/05、APP-03、H3-03/04、OTH-05/06；仅在目标明确或做实现回归时引入。

---

## 4. 建议的 `internal/stress` 扩展接口 / 配置 schema（设计草案，非实现）

### 4.1 设计原则

1. **保持 fail-closed**：所有新向量必须继续要求 `Scope`、IP 字面量目标、并发/时长/尝试上限；任何 mock/test 入口也不得绕过。新增 URL 语义时，host 仍只接受 IP 字面量（域名需另行解析并校验解析结果，当前不做）。
2. **不引入源伪造/反射/代理轮换**：QUIC/DTLS/TLS 新向量均从真实源地址发起；SNMP/DNS 反射放大不在范围；不做代理轮换、TLS 指纹伪装、验证码绕过。
3. **按向量分域的子配置**：顶层 `VectorConfig` 保持向后兼容；各协议子结构用 `omitempty`，`Validate` 拒绝“不适用于该向量的字段”或越界值，避免一个巨大的扁平结构。
4. **实验室专用开关显式命名**：如 `TLS.InsecureSkipVerify` 仅在 `LabOnly=true` 且目标为 loopback/私有地址且在 Scope 内时允许；默认 false；公共地址一律拒绝。
5. **可观测优先于暴力**：每个向量返回 `VectorStats` 扩展（连接数、握手数、帧计数、响应状态分布、超时/限流计数），便于验证服务端缓解是否生效，而不是只报“发了多少”。
6. **注册表 + 能力声明**：`Vector` 接口声明所需协议/是否 raw/是否需 TLS/默认上限；`cmd/stress -list-vectors` 可枚举；Agent `attack` 用同一注册表做校验，避免三处漂移。

### 4.2 Go 类型草案（仅结构/校验契约）

```go
package stress

// VectorConfig 保留现有字段不变；以下为新增的可选子配置。
type VectorConfig struct {
    // --- 现有字段（不变）---
    Vector      string
    Targets     []string
    URLs        []string
    Scope       *propagation.Scope
    Concurrency int
    Duration    time.Duration
    MaxRequests int64
    Timeout     time.Duration
    PayloadSize int
    Method      string
    Randomize   bool
    RateLimit   int
    KeepAlive   bool
    NoCache     bool
    ValidateResponse bool
    ResponseTimeout time.Duration

    // --- 新增 ---
    LabOnly bool          `json:"lab_only,omitempty"` // 必须显式为 true 才允许 InsecureSkipVerify 等实验选项
    H1      H1Options     `json:"h1,omitempty"`
    Slow    SlowOptions   `json:"slow,omitempty"`
    H2      H2Options     `json:"h2,omitempty"`
    QUIC    QUICOptions   `json:"quic,omitempty"`
    TLS     TLSOptions    `json:"tls,omitempty"`
    App     AppOptions    `json:"app,omitempty"`
    Mail    MailOptions   `json:"mail,omitempty"`
    Limits  LabLimits     `json:"limits,omitempty"`
}

type H1Options struct {
    PathPrefix        string   // 仅允许配置的固定前缀/文件路径
    RandomPath        bool     // 是否随机路径段（受 PathPrefix 约束）
    RandomQueryBytes  int      // 0=不加；>0 生成该长度随机查询值（cache-buster）
    ExtraHeaders      map[string]string // 仅允许 allowlist 头名（见 4.5）
    HeaderValueSets   map[string][]string // 轮换集合（Referer/Cookie/Accept-Encoding 等）
    RangeMode         string   // "" | "multi" | "overlap"
    RangeCount        int
    HeadOnlyHeavy     bool     // 仅对 mock 的重元数据端点发 HEAD（不改变方法白名单）
    Pipelining        int      // 0=关；>0 每次写 N 个流水线请求
    IdleHold          time.Duration // 仅 Slow.Kind=idle-keepalive 时使用
}

type SlowOptions struct {
    Kind           string        // "headers" | "tls-headers" | "chunked" | "read" | "idle-keepalive"
    PadInterval    time.Duration // headers: 补头间隔；默认 3s；最小由 Limits 约束
    PadBytes       int           // headers: 每次补头字节上限
    ChunkSize      int           // chunked: 每次写 body 字节（1..Limits.MaxChunkBytes）
    ChunkInterval  time.Duration // chunked: 滴灌间隔
    DeclaredLength int64         // chunked: 声明的大 chunk/长度（仅用于服务端状态测试）
    ReadRateBPS    int           // read: 客户端目标读取速率（字节/秒，0=按窗口自然慢读）
    RecvBufBytes   int           // read: SO_RCVBUF（0=不改）
}

type H2Options struct {
    Mode              string // "https-alpn" | "h2c-prior" | "h2c-upgrade"
    Frame             string // "rapid-reset" | "continuation" | "settings" | "ping" | "empty-data" | "hpack" | "window" | "priority"
    StreamsPerConn    int    // 每连接并发流（≤Limits.MaxStreamsPerConn）
    StreamsTotal      int    // 总流数，计入 MaxRequests
    HeaderCount       int    // 头字段数（≤Limits.MaxHeaderCount）
    HeaderValueBytes  int    // 单头值大小
    CookieCrumbs      int    // 重复 Cookie 片段数（H2-07 回归）
    ContinuationFrames int   // CONTINUATION 帧数（每流）
    SettingsFrames    int
    PingFrames        int
    EmptyDataFrames   int
    WindowBytes       int    // 流控窗口操作量
    ResetAfterHeaders bool   // Rapid Reset 语义
    PriorityDepth     int    // 仅旧实现回归
}

type QUICOptions struct {
    Mode             string        // "initial" | "handshake-hold" | "retry" | "0rtt-replay"
    ALPN             []string      // 默认 ["h3"]
    HandshakeTimeout time.Duration
    InitialAttempts  int           // 计入 MaxRequests
    Enable0RTT       bool          // 仅 lab mock；默认 false
    ReplayEarlyData  bool          // 仅针对本地 mock 的重放检测
}

type TLSOptions struct {
    ServerName         string   // SNI（可选；默认为目标 IP）
    ALPN               []string // 例如 ["h2","http/1.1"]；空=默认
    RootCAFile         string   // 自签 mock 的 CA（lab 证书）
    InsecureSkipVerify bool     // 仅 LabOnly && 目标为 loopback/私网 && 在 Scope 内
    SessionCache       string   // "off" | "memory"（默认 off=完整握手）
    MinVersion         uint16
    MaxVersion         uint16
    HandshakeOnly      bool     // 仅 TLS-01/握手洪泛；不发送应用数据
}

type AppOptions struct {
    Kind string // "websocket" | "grpc" | "graphql" | "rest" | "json" | "gzip" | "llm"
    // WebSocket
    WSSubprotocol  string
    WSHold         time.Duration
    WSFragmentHold bool
    WSCompression  bool
    // gRPC
    GRPCMethod      string
    GRPCStreams     int
    GRPCMessageSize int
    // GraphQL
    GraphQLDepth     int
    GraphQLAliases   int
    GraphQLBatch     int
    GraphQLQueryFile string // 只能指向本仓库 testdata 的查询夹具，避免任意 payload 注入
    // REST
    PageSize    int
    ExpandDepth int
    FieldCount  int
    // JSON
    JSONDepth   int
    JSONArrayN  int
    // gzip
    GzipDecodedBytes int
    // LLM（仅本地 mock）
    PromptBytes int
    MaxTokens   int
    ToolRounds  int
}

type MailOptions struct {
    Protocol     string        // "smtp" | "imap" | "pop3"
    CommandDelay time.Duration // 命令间延迟
    Partial      bool          // 只发部分命令/不完成认证
    Hold         time.Duration
}

type LabLimits struct {
    MaxConns           int           // 默认 256；与现有 Concurrency 上限一致
    MaxStreamsPerConn  int           // 默认 128
    MaxHeaderCount     int           // 默认 256
    MaxHeaderBlockBytes int          // 默认 64 KiB
    MaxChunkBytes      int           // 默认 4 KiB
    MaxDecodedBytes    int64         // 默认 16 MiB（用于 JSON/gzip/WS 解压等 mock 上限校验）
    MaxBodyBytes       int64         // 默认 16 MiB
    MinPadInterval     time.Duration // 默认 250ms；测试可显式降低但需 test-only 入口
    MaxFramesPerSecond int64         // 可选；0=按 MaxRequests/RateLimit
}

// 每个注册向量声明能力与校验；Run 只做调度，不在调度层写协议逻辑。
type Vector interface {
    Name() string
    Validate(cfg VectorConfig) error
    Run(ctx context.Context, cfg VectorConfig, obs Observer) (VectorStats, error)
}

type Observer interface {
    OnAttempt(kind string)
    OnFrame(kind string, n int)
    OnResponse(status int)
    OnError(class string)
}

// 对现有 VectorStats 的向后兼容扩展（JSON 追加字段，不删旧字段）。
type VectorStats struct {
    Vector     string `json:"vector"`
    Attempts   int64  `json:"attempts"`
    Sent       int64  `json:"sent"`
    Bytes      int64  `json:"bytes"`
    Errors     int64  `json:"errors"`
    DurationMs int64  `json:"duration_ms"`
    // 新增（omitempty，避免改变旧输出）
    ConnectionsOpened int64            `json:"connections_opened,omitempty"`
    HandshakesOK      int64            `json:"handshakes_ok,omitempty"`
    HandshakesFailed  int64            `json:"handshakes_failed,omitempty"`
    FramesSent        map[string]int64 `json:"frames_sent,omitempty"`
    StatusClass       map[string]int64 `json:"status_class,omitempty"` // "2xx"/"4xx"/"5xx"/"err"
    Timeouts          int64            `json:"timeouts,omitempty"`
    RateLimited       int64            `json:"rate_limited,omitempty"`
    FirstError        string           `json:"first_error,omitempty"`
}
```

> 说明：以上为接口/配置建议，**不包含任何报文构造/攻击实现**；`AppOptions.GraphQLQueryFile` 等只允许仓库内 testdata 夹具，避免把任意查询/脚本通过 C2 透传。

### 4.3 向量命名与注册（建议）

- 保留旧名不变：`http`、`udp`、`tcp`、`syn`、`slowloris`、`slowpost`、`dnsq`（+别名）。
- 新增（与矩阵 ID 对应，均为 lab-only）：
  - HTTP/1：`http-random`（H1-01）、`slowread`（H1-03）、`slowpost-chunked`（H1-04）、`slowloris-tls`（H1-05）、`keepalive-hold`（H1-06）、`http-pipeline`（H1-07）、`http-range`（H1-08）、`http-head-heavy`（H1-09）、`http-header-bloat`（H1-10）。
  - HTTP/2：`http2`（H2-01 基线，`h2.mode` 选 TLS/h2c）、`h2-rapid-reset`、`h2-continuation`、`h2-settings`、`h2-ping`、`h2-empty-data`、`h2-hpack`、`h2-window`、`h2-priority`（统一前缀 `h2-*`，`Frame` 字段选择；也可合并为 `http2` + `h2.frame`）。
  - HTTP/3/QUIC：`quic-initial`、`quic-handshake`、`quic-retry`、`quic-0rtt-replay`。
  - TLS/DTLS：`tls-handshake`、`tls-renegotiate`、`tls-ticket`、`tls-clienthello-big`、`dtls-handshake`。
  - 应用：`ws-hold`、`ws-slow-frame`、`ws-deflate-bomb`、`grpc-stream`、`graphql-depth`、`graphql-alias`。
  - 其它：`dnsq-zone`（或 `dnsq` 增加 `ZoneSuffix` 参数，向后兼容）、`dns-typed`、`smtp-hold`、`imap-hold`、`pop3-hold`、`sip-invite`、`snmp-walk`、`rest-heavy`、`json-deep`、`gzip-bomb`、`llm-token`。
- **向后兼容**：`http` 的默认行为完全不变（不随机 URL、不加 Referer、不改变随机化默认值）；新能力通过新向量名或显式字段开启。

### 4.4 Agent `attack` payload 扩展（示例，配置不是攻击脚本）

现有字段保持；建议补齐已有缺口并支持子结构（`DisallowUnknownFields` 拒绝未知字段）：

```json
{
  "vector": "http2",
  "targets": ["https://127.0.0.1:8443/"],
  "allowed_cidrs": ["127.0.0.0/8"],
  "concurrency": 4,
  "duration_sec": 10,
  "max_requests": 2000,
  "rate": 200,
  "timeout_ms": 2000,
  "h2": {
    "mode": "https-alpn",
    "frame": "rapid-reset",
    "streams_per_conn": 32,
    "streams_total": 512,
    "reset_after_headers": true
  },
  "tls": {
    "server_name": "lab.local",
    "alpn": ["h2"],
    "root_ca_file": "LAB_CA_PEM_PATH"
  },
  "limits": {
    "max_streams_per_conn": 128,
    "max_header_count": 256,
    "max_header_block_bytes": 65536
  }
}
```

约束：
- `tls.insecure_skip_verify` 仅当 `lab_only=true` 且目标 IP 属于 loopback/RFC1918 且在 `Scope` 内；Agent 端二次校验，C2 侧不替代 Agent 的本机 Scope。
- `duration_sec` 建议增加 `duration_ms`；保留 `duration_sec` 兼容。
- `payload_size` 语义按向量区分（沿用现状，但文档/校验必须明确：http body、slowpost chunk、dnsq label budget、协议包预算）。
- 未知向量/未知字段/越界值一律 `ERR_INVALID_PAYLOAD`，不得静默截断（现有 dnsq 对 `labelMax>63` 是钳制而非拒绝，建议新向量改为拒绝，旧别名保持兼容）。

### 4.5 校验/上限清单（建议默认值，全部可被 `Limits` 收紧）

| 项 | 默认/上限 | 说明 |
|---|---|---|
| 并发/连接 | 256（现有） | 新向量不得突破；Slow Read 每 worker 1 连接 |
| 时长 | 5 分钟（现有） | 慢向量按 Duration 截止并主动关闭 |
| 尝试数 | 10,000,000（现有） | 帧/流/握手/查询均计入 `MaxRequests`；子计数用于 Stats |
| 全局速率 | 1,000,000/s（现有内部钳制） | 建议显式拒绝 >1M 而非钳制 |
| h2 每连接流 | 128（建议默认，≤256） | H2-02 的 Rapid Reset 不能靠无限流绕开计数 |
| h2 头字段数/头块 | 256 / 64 KiB | 覆盖 H2-07 的 Cookie/HPACK 回归；服务端 mock 另设更小上限验证拒绝 |
| h2 帧速率 | 由 RateLimit/MaxRequests 约束；可加 `MaxFramesPerSecond` | 防止控制帧无界 |
| slow 滴灌 | chunk ≤4 KiB；间隔 ≥250ms（测试可 test-only 降低） | 保持“慢”的语义；`PadBytes` 有上限 |
| body/解压后大小 | 16 MiB（可配置上限） | 仅用于 mock 上限测试；不做无限内存分配 |
| JSON 深度 / GraphQL 深度 / alias / batch | 10000 / 64 / 256 / 100（建议） | 上限用于 labs；mock 可设更小验证拒绝 |
| LLM prompt/max_tokens | prompt ≤1 MiB；max_tokens ≤4096（建议） | 仅 mock token 计数；不接真实模型 |
| 证书选项 | `InsecureSkipVerify` 默认 false；仅 LabOnly+私网+Scope | 自签 mock 优先用 `RootCAFile` |
| 目标 | 仅 IP 字面量（URL host 同） | 不引入域名解析；保留重定向逐跳 Scope 检查 |
| 代理/伪造 | 无 | 不实现代理轮换、源 IP 伪造、反射、TLS 指纹伪装 |
| H1 自定义头 allowlist | `Referer`、`Cookie`、`Accept-Encoding`、`Origin`、`Range`、`X-Forwarded-For`、`X-Real-IP`、`User-Agent`、`Accept-Language` 等 | 拒绝覆盖 `Host`/`Content-Length`/`Transfer-Encoding`/`Connection`；`Cookie`/`Range` 值长度计入 `MaxHeaderBlockBytes`；不允许 CRLF/控制字符 |

---

## 5. 测试计划（隔离靶场，全部本地 mock）

> 当前环境无 `go` 可执行文件（`go version` 报 command not found），本调研**未编译、未运行测试**；以下是实现后的验收计划。所有测试只监听 `127.0.0.1`/`::1` 或隔离容器网络，`allowed_cidrs` 仅 `127.0.0.0/8`/`::1/128` 或专用私网段；不向公网发包。

### 5.1 单元测试（每个 P0 向量）

| 向量 | mock/断言 | 负向/上限测试 |
|---|---|---|
| H1-01 随机 URL | `httptest.NewServer` handler 记录 `r.URL.Path/Query`；`MaxRequests=200` 后断言唯一值数≈200、全在允许前缀；`Scope` 越界 URL 在拨号前报 `ErrOutOfScope` | `RandomQueryBytes` 超 Limits 拒绝；`Method` 非法拒绝；duration 截止后无新请求 |
| H1-03 Slow Read | 原始 TCP listener：接受后写大响应（>1 MiB），记录写阻塞时长/连接存活时间；客户端 `Slow.Read` 开启小 `SO_RCVBUF` 或限速读；断言连接保持到运行结束、服务端写调用被阻塞、结束后连接关闭 | `ReadRateBPS=0` 自然读/极小值；`Duration`≤5m；不设窗口时行为；goroutine 无泄漏（重复 20 次） |
| H1-04 chunked 慢发 | 原始 TCP listener 解析 `Transfer-Encoding: chunked`，断言出现 chunk 大小行、每次仅收到小字节、间隔≈配置、运行结束前无终止 `0\r\n\r\n`；与服务端 read timeout 的交互 | chunkSize>Limits 拒绝；interval 低于下限拒绝；取消后 1s 内退出 |
| H2-01/02/03/04/05/06 | `httptest.NewUnstartedServer` + `EnableHTTP2=true` + `StartTLS`；客户端把 `srv.Certificate()` 加入 `x509.NewCertPool()` 作为 `RootCAs`，并设 `NextProtos: []string{"h2"}`；`http2.Framer` 读写，mock handler 统计并发/帧数；h2c 用 `h2c.NewHandler` | 未启用 h2 的服务器上应回退失败/不崩溃；超过 `Limits` 拒绝；CONTINUATION 超限时 Go 1.27.5 服务端应关闭连接（GO-2024-2687 已修）；Rapid Reset 下服务端并发 handler 有上限（Go 以并发 handler+队列上限缓解） |
| TLS-01 握手洪泛 | `httptest.NewTLSServer`；`tls.Config.GetConfigForClient` 计数；`SessionCache="off"` 时断言完成握手数≈尝试数；对比 `SessionCache="memory"` 时握手数下降（验证会话复用生效） | 自签证书无 RootCA 时应失败；`InsecureSkipVerify` 仅在 LabOnly+私网允许；非 Scope 拒绝 |
| OTH-01 DNS water torture | `miekg/dns` UDP server（或 CoreDNS）返回 NXDOMAIN/NOERROR，记录 QNAME/QTYPE；断言每个 QNAME 以 `.lab.example.` 结尾、随机标签长度≤预算、ID 随机；对比旧 `dnsq` 无后缀 | 无后缀/后缀不在配置的 test zone 拒绝；`PayloadSize>63` 新向量应拒绝；每包计数=MaxRequests |

> 现有测试可继续作为回归：`TestStressScopeAndCaps`、`TestHTTPVectorRateLimitEnforced`、`TestSlowlorisSendsUnfinishedHeaders`、`TestDNSQueryFloodLoopback`、`TestHTTPKeepAliveNoCache`、`TestSlowPostRunVectorRequestShapeAndCancellation`、`TestProtocolVector*` 等（`internal/stress/*_test.go`）。

### 5.2 P1 向量的 mock 验证（按需）

- **H2-07 HPACK/头部计数**：本地 h2 server 设 `MaxHeaderBytes=8KiB`/`MaxHeaderListSize`；发送 0 长度头/重复 Cookie 碎屑；断言 431/GOAWAY 或连接关闭，且服务端 RSS 在限定时间内回落；用 nginx 1.29.8 的 `max_headers` 默认 1000 对比 1.29.7 行为（本地镜像）。
- **H2-08 窗口滥用**：mock handler 返回 4 MiB 响应；客户端把流控窗口设 0/极小并暂停读取；观测服务端响应缓冲/RSS/写超时；带 `WriteTimeout` 的服务应超时断连。
- **H3-01/02 QUIC**：`quic-go/http3.Server` + 自签证书（`tls.Config{Certificates:..., NextProtos:["h3"]}`）；客户端 `quic.DialAddr` 后不完成握手/取消；统计半开连接/CPU；用 0.55.0+；验证 RFC 9000 §8.1 的 3× 限制（mock 侧记录发送/接收字节）。
- **H3-04 0-RTT replay**：本地 h3 server 仅对幂等 GET 启用 early data；记录票据/重放；重放同一 early data 应被反重放机制拒绝或只产生幂等效果。
- **TLS-02/03/04/05**：OpenSSL `s_server`/`pion/dtls` 本地对比 `SSL_OP_NO_RENEGOTIATION`、`num_tickets`、长 ALPN 列表；断言禁用后拒绝/降级；仅本地。
- **APP-01/02/03**：`httptest` + `coder/websocket`（或 gorilla）server 统计连接/消息；压缩开/关对比解压上限（1009 关闭）；空闲超时生效。
- **APP-04 gRPC**：`grpc.NewServer(grpc.MaxConcurrentStreams(8))` + 本地 stream handler；统计并发 handler；确认不会超过上限（GO-2023-2153 修复版）。
- **APP-05/06 GraphQL**：`graphql-go/graphql` 本地 schema（含自引用字段）；对比无深度限制 vs `graphql-depth-limit` 拒绝；统计 resolver 调用数。
- **OTH-02/03/04/07/08/09/10**：`miekg/dns` 统计 QTYPE/EDNS；Postfix postscreen/`smtpd_client_connection_rate_limit` 本地容器；Dovecot 本地容器；`httptest` REST/JSON/gzip handler；本地 LLM mock（计数 prompt/output token、模拟延迟、预算 429）。

### 5.3 集成/回归矩阵（隔离容器/VM，可选）

| 服务端 | 用途 | 验证点 |
|---|---|---|
| Go `httptest`（HTTP/1.1、TLS、h2、h2c） | 主要单测 mock | 所有 P0；Go 1.27.5 的 CONTINUATION/Rapid Reset 修复行为 |
| nginx ≥1.29.8 | h2/h2c/h3、`max_headers`、`max_ranges`、`client_body_timeout`、`limit_conn` | HTTP/2 Bomb 修复、Range、慢速超时、h3 QUIC |
| Apache httpd ≥2.4.64 + mod_http2 ≥2.0.41 | CONTINUATION/Cookie 头计数/WebSocket over h2/Range | CVE-2024-27316、CVE-2025-53020、CVE-2026-49975、CVE-2011-3192 类 |
| Caddy（h2c/h3） | 现代 HTTP/2/3 mock | h2c 与 h3 握手/初始洪泛行为 |
| Envoy（可选） | CONTINUATION/MadeYouReset 回归 | 旧版 1.29.2 vs 1.29.3；MadeYouReset 声明不受影响 |
| Node.js（ws 8.17.1+ / http2） | WebSocket 头数崩溃回归 | CVE-2024-37890；旧版仅本地镜像 |
| Tomcat ≥11.0.10/10.1.44/9.0.108 | MadeYouReset 回归 | 旧版 11.0.9 内存增长 vs 修复版 |
| CoreDNS / `miekg/dns` | DNS water torture/typed | QNAME 后缀、NXDOMAIN、RRL（若配置） |
| Postfix / Dovecot | SMTP/IMAP/POP3 连接耗尽 | postscreen、连接速率限制、Dovecot 每用户连接上限 |
| Kamailio（pike） | SIP INVITE flood | 速率限制前后 503/丢弃对比 |
| net-snmp `snmpd`（仅 loopback） | SNMP GetBulk/walk | 响应字节/CPU；ACL 拒绝 |
| 本地 LLM mock（非真实模型） | token 成本耗尽 | 预算/并发/超时/429；不接真实厂商 API |

### 5.4 非功能/安全验收

- `go test ./internal/stress/... -race -count=1` 通过；`go vet ./...` 通过；Windows 构建通过（`syn` 仍只在 Linux 可用）；Linux 构建通过。
- 任何新向量：Scope 外目标在**拨号前**失败；`protected_ips` 永不触达；`Scope=nil` 报 `ErrScopeRequired`；`Concurrency>256`/`Duration>5m`/`MaxRequests>1e7` 报错。
- 取消/到期后 1 秒内所有 worker 退出、连接关闭、无 goroutine 泄漏（重复运行 20 次观察）。
- 统计诚实：`Attempts` 含失败尝试；`Sent` 只计已发出；HTTP `Bytes` 明确是否统计；帧/握手/状态码计数与 mock 侧观测一致（误差在测试容差内）。
- 安全：`InsecureSkipVerify` 默认 false；`lab_only` 未设置时拒绝；不包含代理、源伪造、反射、指纹伪装、验证码绕过；`AppOptions` 不接收任意脚本/查询文件路径（仅 testdata 白名单）。
- 文档同步：`docs/ATTACK-COVERAGE.md`、`docs/TESTING.md`、`docs/PROTOCOL.md`/`TOXNET-V2-INTEGRATION.md`（attack payload 字段）、`cmd/stress -help`、`VectorConfig` 注释四处同步；README 的 `stress` 描述更新。

### 5.5 检测/缓解回归观测项（服务端视角）

- CPU/RSS/goroutine/线程/FD、活跃连接数、半开连接数、accept 队列、TLS 握手速率、SETTINGS/PING/RST/GOAWAY/CONTINUATION 帧计数、每流寿命、响应写阻塞时长、上游/后端请求数、状态码分布（413/431/429/499/503）、缓存命中率/回源率、DB 连接/查询耗时、LLM token 计数与队列延迟。
- 每个 P0 向量都应有“缓解前 vs 缓解后”对照：例如 `mod_reqtimeout`/`client_body_timeout` 开启前后 Slowloris/RUDY 占用 worker 时长下降；nginx `max_ranges`/Apache 修复后 Range 请求被拒；Go 1.27.5 对 CONTINUATION 断连；h2 mock 对 Rapid Reset 的并发 handler 上限；`dnsq-zone` 下 RRL/快速 NXDOMAIN 生效。

---

## 6. 结论与下一步建议

- **现有能力定位**：`internal/stress` 是一个“有严格 Scope 护栏、无伪造/无反射、带全局限速和多入口（CLI/Agent）”的 L4+L7 混合压测器；L7 侧只有 HTTP/1.1 等 7 种方法 + 慢头/慢体 + 随机 QNAME DNS，**对 2023–2026 的 HTTP/2 帧级、TLS/QUIC、WebSocket/gRPC/GraphQL、SMTP/SIP 等应用层手法基本空白**。
- **最划算的第一批增量**（无需新依赖）：H1-01 随机 URL/查询串、H1-03 Slow Read、H1-04 chunked 慢发、OTH-01 DNS water torture 后缀；同时补齐 Agent payload 的 `keep_alive`/`no_cache`/`randomize` 默认值一致性。
- **第二批量点最大**：引入 `golang.org/x/net/http2` 做 H2 帧级套件（Rapid Reset/CONTINUATION/SETTINGS/PING/空 DATA/HPACK+头计数/窗口），并用 `crypto/tls` 做完整握手洪泛；这两项直接覆盖 2024–2026 最受关注的公开 DoS 问题，且可以在 Go `httptest`/`h2c` 本地 mock 上高保真验证。
- **按需再上**：QUIC/HTTP/3（`quic-go`）、gRPC/WebSocket/GraphQL、SMTP/IMAP/POP3、REST/JSON/gzip/LLM；P2 的 DTLS、重协商/票据、优先级、SIP、SNMP 只在目标场景明确时做。
- **不要做**：代理轮换、源地址伪造、反射放大、TLS 指纹伪装、验证码/风控绕过、真实公网目标压测；这些既超出防御/压测研究目的，也会破坏现有“Scope 强制、无伪造、无反射”的安全边界。
- **报告与落地**：本报告只做调研与设计；实现时建议先按 §4.2 落地类型与校验（旧字段/旧向量行为完全不变），再按 §5 逐个 P0 向量补单测与 mock，最后同步文档与 `-list-vectors` 输出。

---

## 7. 参考来源（公开 URL 汇总）

**规范/协议**
- RFC 9110 HTTP Semantics: <https://www.rfc-editor.org/rfc/rfc9110.html>
- RFC 9111 HTTP Caching: <https://www.rfc-editor.org/rfc/rfc9111.html>
- RFC 9112 HTTP/1.1: <https://www.rfc-editor.org/rfc/rfc9112.html>（§6.3.2 Pipelining、§7.1 Chunked）
- RFC 9113 HTTP/2: <https://www.rfc-editor.org/rfc/rfc9113.html>（§5.1.2、§6.4、§6.5、§6.7、§6.9、§6.10、§10.5）
- RFC 9114 HTTP/3: <https://www.rfc-editor.org/rfc/rfc9114.html>
- RFC 7541 HPACK: <https://www.rfc-editor.org/rfc/rfc7541.html>（§7.3）
- RFC 8446 TLS 1.3: <https://www.rfc-editor.org/rfc/rfc8446.html>（§4.6.1、Appendix E.5）
- RFC 5746 TLS Renegotiation: <https://www.rfc-editor.org/rfc/rfc5746.html>
- RFC 7301 ALPN: <https://www.rfc-editor.org/rfc/rfc7301.html>
- RFC 9000 QUIC: <https://www.rfc-editor.org/rfc/rfc9000.html>（§8.1）
- RFC 9001 TLS for QUIC: <https://www.rfc-editor.org/rfc/rfc9001.html>（§4.6）
- RFC 9002 QUIC Loss Detection: <https://www.rfc-editor.org/rfc/rfc9002.html>
- RFC 6347 DTLS 1.2: <https://www.rfc-editor.org/rfc/rfc6347.html>（§4.2.1）
- RFC 9147 DTLS 1.3: <https://www.rfc-editor.org/rfc/rfc9147.html>
- RFC 6455 WebSocket: <https://www.rfc-editor.org/rfc/rfc6455.html>
- RFC 7692 permessage-deflate: <https://www.rfc-editor.org/rfc/rfc7692.html>
- RFC 1035 DNS: <https://www.rfc-editor.org/rfc/rfc1035.html>
- RFC 8198 Aggressive Use of DNSSEC-Validated Cache: <https://www.rfc-editor.org/rfc/rfc8198.html>
- RFC 8482 Providing Minimal-Sized Responses (ANY): <https://www.rfc-editor.org/rfc/rfc8482.html>
- RFC 3261 SIP: <https://www.rfc-editor.org/rfc/rfc3261.html>
- RFC 5321 SMTP: <https://www.rfc-editor.org/rfc/rfc5321.html>
- RFC 3501 IMAP: <https://www.rfc-editor.org/rfc/rfc3501.html>
- RFC 1939 POP3: <https://www.rfc-editor.org/rfc/rfc1939.html>
- RFC 3416 SNMPv2 PDU/GetBulk: <https://www.rfc-editor.org/rfc/rfc3416.html>
- RFC 1952 GZIP: <https://www.rfc-editor.org/rfc/rfc1952.html>
- DNS RRL draft: <https://datatracker.ietf.org/doc/html/draft-vixie-dns-rrl-00>

**HTTP/2 / DoS 研究与公告**
- Netflix NFLX-2019-002（8 个 HTTP/2 CVE）: <https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md>
- CERT VU#605641: <https://kb.cert.org/vuls/id/605641>
- CVE-2023-44487: <https://nvd.nist.gov/vuln/detail/CVE-2023-44487>
- Cloudflare Rapid Reset 技术拆解: <https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack>
- Cloudflare famous attacks（Google 398M rps 等）: <https://www.cloudflare.com/learning/ddos/famous-ddos-attacks/>
- AWS: How AWS protects customers from DDoS events（155M rps）: <https://aws.amazon.com/blogs/security/how-aws-protects-customers-from-ddos-events/>
- CVE-2024-27316 / Apache 2.4 安全页: <https://nvd.nist.gov/vuln/detail/CVE-2024-27316>、<https://httpd.apache.org/security/vulnerabilities_24.html>
- GO-2024-2687 / CVE-2023-45288: <https://pkg.go.dev/vuln/GO-2024-2687>
- CVE-2024-27983: <https://nvd.nist.gov/vuln/detail/CVE-2024-27983>
- CVE-2024-30255 / GHSA-j654-3ccm-vfmm: <https://api.osv.dev/v1/vulns/CVE-2024-30255>、<https://github.com/envoyproxy/envoy/security/advisories/GHSA-j654-3ccm-vfmm>
- CERT VU#421644: <https://kb.cert.org/vuls/id/421644>
- CERT VU#767506（MadeYouReset / CVE-2025-8671）: <https://kb.cert.org/vuls/id/767506>
- MadeYouReset 研究者页: <https://galbarnahum.com/made-you-reset>
- Tomcat CVE-2025-48989: <https://tomcat.apache.org/security-11.html>
- Varnish VSV00017: <https://varnish-cache.org/security/VSV00017.html>
- CVE-2025-53020: <https://nvd.nist.gov/vuln/detail/CVE-2025-53020>、<https://api.osv.dev/v1/vulns/CVE-2025-53020>
- CVE-2026-49975 / HTTP/2 Bomb（oss-security 2026-06-03）: <https://openwall.com/lists/oss-security/2026/06/03/3>
- GovCERT.HK 公告 1898: <https://www.govcert.gov.hk/en/alerts_detail.php?id=1898>
- nginx HTTP/2 Bomb 修复 commit: <https://github.com/nginx/nginx/commit/365694160a85229a7cb006738de9260d49ff5fa2>
- Apache mod_http2 修复 commit: <https://github.com/apache/httpd/commit/47d3100b252dc6668a9e46ae885242be9eeca9cd>
- CVE-2026-10725（Perl Protocol::HTTP2）: <https://vuldb.com/cve/CVE-2026-10725>
- CVE-2016-6581（HPACK Bomb）: <https://nvd.nist.gov/vuln/detail/CVE-2016-6581>
- CVE-2019-9513: <https://nvd.nist.gov/vuln/detail/CVE-2019-9513>

**TLS/QUIC**
- quic-go: <https://github.com/quic-go/quic-go>
- CVE-2025-59530 / GHSA-47m2-4cr7-mhcw: <https://api.osv.dev/v1/vulns/CVE-2025-59530>、<https://github.com/quic-go/quic-go/security/advisories/GHSA-47m2-4cr7-mhcw>
- NCC Group QUIC Hash DoS（镜像）: <https://github.com/ncc-pbottine/QUIC-Hash-Dos-Advisory>
- NCC Group 原文: <https://www.nccgroup.com/research/technical-advisory-hash-denial-of-service-attack-in-multiple-quic-implementations/>
- USENIX 2003 Algorithmic Complexity Attacks: <https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks>
- nginx security advisories: <https://nginx.org/en/security_advisories.html>
- OpenSSL session options: <https://docs.openssl.org/master/man3/SSL_CTX_set_options/>
- OpenSSL session cache: <https://docs.openssl.org/master/man3/SSL_CTX_set_session_cache_mode/>
- OpenSSL num tickets: <https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/>
- pion/dtls: <https://github.com/pion/dtls>

**HTTP/1.1 慢速/范围/缓存/头**
- Cloudflare Slowloris: <https://www.cloudflare.com/learning/ddos/ddos-attack-tools/slowloris/>
- Imperva RUDY: <https://www.imperva.com/learn/application-security/rudy-attack/>
- Qualys Slow Read: <https://blog.qualys.com/vulnerabilities-threat-research/2012/01/05/slow-read>
- slowhttptest: <https://github.com/shekyan/slowhttptest>
- CERT VU#405811（Apache Range DoS）: <https://kb.cert.org/vuls/id/405811>
- CVE-2011-3192: <https://nvd.nist.gov/vuln/detail/CVE-2011-3192>
- CVE-2023-39326: <https://nvd.nist.gov/vuln/detail/CVE-2023-39326>
- Apache mod_reqtimeout: <https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html>
- Apache core LimitRequestFields: <https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfields>
- nginx ngx_http_core_module: <https://nginx.org/en/docs/http/ngx_http_core_module.html>
- Go net/http Server: <https://pkg.go.dev/net/http#Server>
- Go net/http HTTP/2 docs: <https://pkg.go.dev/net/http#hdr-HTTP_2>
- Go crypto/tls Config: <https://pkg.go.dev/crypto/tls#Config>
- x/net/http2: <https://pkg.go.dev/golang.org/x/net/http2>
- x/net/http2/h2c: <https://pkg.go.dev/golang.org/x/net/http2/h2c>
- OWASP DoS Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html>
- OWASP HTTP Request Smuggling Prevention: <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html>
- Cloudflare Cache docs: <https://developers.cloudflare.com/cache/>

**应用层/API/邮件/DNS/SNMP/LLM**
- OWASP API4:2023: <https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/>
- OWASP GraphQL Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
- GraphQL.org Security: <https://graphql.org/learn/security/>
- gRPC protocol guide: <https://grpc.io/docs/guides/protocol/>
- grpc-go MaxConcurrentStreams: <https://pkg.go.dev/google.golang.org/grpc#MaxConcurrentStreams>
- GO-2023-2153: <https://pkg.go.dev/vuln/GO-2023-2153>
- OWASP WebSocket Security Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html>
- CVE-2024-37890 / GHSA-3h5v-q93c-6h6q: <https://api.osv.dev/v1/vulns/CVE-2024-37890>、<https://github.com/websockets/ws/security/advisories/GHSA-3h5v-q93c-6h6q>
- CVE-2022-42003: <https://nvd.nist.gov/vuln/detail/CVE-2022-42003>
- CVE-2022-42004: <https://nvd.nist.gov/vuln/detail/CVE-2022-42004>
- OWASP Deserialization Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html>
- Akamai NXDOMAIN DDoS / DNS Water Torture: <https://www.akamai.com/glossary/what-is-nxdomain-ddos>
- Akamai Pseudo-Random Subdomain Attacks: <https://www.akamai.com/glossary/what-are-pseudo-random-subdomain-attacks>
- CISA TA14-017A UDP-Based Amplification Attacks: <https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks>
- Postfix POSTSCREEN: <https://www.postfix.org/POSTSCREEN_README.html>
- Postfix postconf smtpd_client_connection_rate_limit: <https://www.postfix.org/postconf.5.html#smtpd_client_connection_rate_limit>
- Postfix Anvil: <https://www.postfix.org/ANVIL_README.html>
- Dovecot docs: <https://doc.dovecot.org/>
- Kamailio pike: <https://www.kamailio.org/docs/modules/stable/modules/pike.html>
- net-snmp snmpd.conf: <https://www.net-snmp.org/docs/man/snmpd.conf.html>
- OWASP LLM10:2025: <https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/>
- MITRE ATLAS AML.T0029: <https://atlas.mitre.org/techniques/AML.T0029>
- CVE-2024-39721: <https://nvd.nist.gov/vuln/detail/CVE-2024-39721>
- CVE-2025-46560 / GHSA-vc6m-hm49-g9qg: <https://api.osv.dev/v1/vulns/GHSA-vc6m-hm49-g9qg>、<https://nvd.nist.gov/vuln/detail/CVE-2025-46560>
- CVE-2025-62426: <https://api.osv.dev/v1/vulns/CVE-2025-62426>
- CVE-2025-62372: <https://vuldb.com/cve/CVE-2025-62372>
- arXiv 2601.10955: <https://arxiv.org/abs/2601.10955>

**事件/报告**
- Cloudflare 2024 Q4 DDoS 报告（5.6 Tbps UDP）: <https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/>
- Cloudflare 2025 Q4 DDoS 报告（Aisuru-Kimwolf，>200M rps HTTP）: <https://blog.cloudflare.com/ddos-threat-report-2025-q4/>、<https://radar.cloudflare.com/zh-tw/reports/ddos-2025-q4>
- Cloudflare DDoS learning: <https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/>
- Salesforce JA3: <https://github.com/salesforce/ja3>
- FoxIO JA4: <https://github.com/FoxIO-LLC/ja4>
- Cloudflare JA3 docs: <https://developers.cloudflare.com/bots/additional-resources/ja3-fingerprints/>

**本仓库（相对路径）**
- `internal/stress/stress.go`、`internal/stress/vectors.go`、`internal/stress/slowpost.go`、`internal/stress/dnsq.go`、`internal/stress/protocol_floods.go`、`internal/stress/syn_linux.go`、`internal/stress/syn_other.go`、`internal/stress/*_test.go`
- `cmd/stress/main.go`、`internal/agent/postexploit.go`、`internal/propagation/scope.go`、`internal/propagation/types.go`、`go.mod`
- `docs/ATTACK-COVERAGE.md`、`docs/TOXNET-V2-INTEGRATION.md`、`docs/TESTING.md`、`docs/BOTNET-ATTACK-TECHNIQUES.md`、`CHANGELOG.md`、`research/RESEARCH-EVOLUTION.md`

---

## 附录 A：本次调研的边界与未做事项

- 只做静态源码阅读 + 公开网页检索/抓取；**没有运行任何 `stress` 二进制、没有对任何 IP/域名发起连接或发包、没有启动/停止任何服务**。
- 当前环境无 `go` 工具链（`go version` 不存在），因此未编译、未跑 `go test`、未验证运行时行为；所有“运行结果”均为源码静态结论或公开资料。
- 未读取/未摘录任何实验室凭据文件、`secrets/`、`certs/` 或任何 token/口令；报告中的 `lab.example`/`127.0.0.1`/`/etc` 等仅为示例占位。
- 2024–2026 CVE/事件以调研日（2027-01-01）可检索到的公开公告为准；云厂商报告中的 rps/Tbps 数字为公开自述，不等同于独立测量；部分页面（Akamai 术语页、vLLM 研究页、Cloudflare Radar）对自动抓取返回 403，但其内容已由搜索摘要/其他公告交叉核对，引用处保留原始 URL。
- 2026 年的 HTTP/2 Bomb/CVE-2026-49975 属“披露时部分厂商尚无补丁”的事件；本文只记录公开事实与防护建议，**不提供任何利用载荷或复现步骤**。

## 附录 B：计数核对

- 现有规范向量名：12（`http`、`udp`、`tcp`、`slowloris`、`slowpost`、`syn`、`dnsq`、`teamspeak`、`raknet`、`raknet-handshake`、`openvpn`、`vse`；别名 `dns`/`nxdomain` 另计 2）。
- 现有 L7 直接相关：4（`http`、`slowloris`、`slowpost`、`dnsq`）。
- 新增候选：44 = HTTP/1.1 10（H1-01..10）+ HTTP/2 9（H2-01..09）+ HTTP/3/QUIC 4（H3-01..04）+ TLS/DTLS 5（TLS-01..05）+ WebSocket/gRPC/GraphQL 6（APP-01..06）+ DNS/邮件/API/LLM/其他 10（OTH-01..10）。
- 优先级：P0 11 / P1 23 / P2 10。
- Top P0 组（8 组，覆盖 11 项）：H2-01..06（6）、TLS-01（1）、H1-01（1）、H1-03（1）、H1-04（1）、OTH-01（1）→ 11。
- 现有单测文件：`stress_test.go`、`vectors_test.go`、`protocol_floods_test.go`、`evolution_test.go`（共 23 个 `Test*` 函数，见 §1；本报告未新增/修改任何 Go 代码）。
