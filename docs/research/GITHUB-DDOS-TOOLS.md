# GitHub DDoS / Flood / 反射放大工具调研

> 调研日期：2026-12-31（Asia/Shanghai）
> 范围：GitHub 上公开的网络压力 / DoS / DDoS / 反射放大工具与库，以及少量必须作为上下文提及的非 GitHub 工具（HOIC）。
> 方法：`web_search`（`site:github.com` 及仓库名定向查询）+ `web_fetch` 读取仓库 README / 元数据；星标、创建时间、最近推送时间取自 `api.github.com` 与 `ungh.cc`（GitHub 元数据只读代理）在调研日的返回值。**未克隆、未编译、未运行任何被测工具**；除特别注明外，代码质量判断仅基于 README、目录结构与元数据。
>
> 可信度标记：`✔` = 由 GitHub API 或仓库 README 原文直接核验；`◐` = 仅仓库 README / 搜索摘要自述，未独立核验；`✗` = 未能核验或存在明显矛盾。

## 0. 结论摘要

- 生态仍以 **Python 多向量工具** 为主：`MatrixTM/MHDDoS`（17k+ stars）与 `epsylon/ufonet`（2.5k+ stars）是覆盖面最广的两个；Go 实现多为低星新仓库（0–105 stars），缺少经过社区长期检验的"权威"实现。
- **反射放大** 类 PoC 数量多但门槛一致：需要 raw socket + 源地址伪造 + 可用的开放反射器。在 BCP38 普遍部署的网络、已升级的 NTP（≥4.2.7）、最小化 ANY 响应的 DNS（RFC 8482）与已禁用 UDP 的 Memcached 部署上，实际收益远低于仓库 README 的数字。
- 对 Atomic-Lab `internal/stress` 最有借鉴价值的是 **纯 Go、真实源地址、无需 raw socket 的 L7 慢速/连接耗尽与协议交互校验**，而不是源地址伪造、反射放大或原始包洪泛。
- 大量"现代 Go 重写"仓库（0 star、单日提交、复制 MHDDoS 方法表、仓库名仿冒）不可作为质量或能力依据；本报告在目录中逐项标注。

---

## 1. 方法与说明

### 1.1 检索与核验方式

- 检索词包括：`site:github.com DDoS tool UDP flood`、`github MHDDoS`、`github memcached amplification attack`、`github dns amplification attack`、`github slowloris`、`github Go packet flood raw socket`、`github VSE flood`、`github RakNet flood`、`github NTP monlist`、`github OpenVPN flood`、`github TeamSpeak flood`、`github SSDP/CLDAP amplification` 等。
- 对每个主表仓库，读取 README（经 `cdn.jsdelivr.net/gh/<owner>/<repo>@<branch>/README.md` 或 `raw.githubusercontent.com`）并用 GitHub 元数据核验存在性、星标、最近推送时间；`api.github.com/repos/...` 用于 MHDDoS、slowloris、hping 的字段级核验。
- 攻击放大倍数等关键数值**不采信 README**，改以 CISA、MITRE ATT&CK、IETF RFC 与 CERT 公告交叉核对（见 §3.2 与 §6）。

### 1.2 重要 caveat

1. **教育/研究声明不等于合法**：几乎每个仓库 README 都有 "for educational / authorized testing only" 声明，但这不改变实际使用时的法律与授权要求。本调研仅用于理解攻击面与防御设计；任何验证只应在自有或书面授权、隔离的实验环境（本机 loopback / Host-only VM）内进行。
2. **README 声明 ≠ 实现**：大量仓库宣称"100% implemented"、"60 methods"、"X 万 PPS"、"N 倍放大"；本报告将其标为 `◐`，不当作事实。方法表尤其容易照搬（见 `Doseuser/DDOSER` 与 `mhdthariq/go-ddos-tools`）。
3. **star 高 ≠ 代码质量高**：经典工具（LOIC、GoldenEye、hping3、slowloris）星标高但停更久、能力有限；新仓库星标低但可能结构更完整（如 Floodles），也可能只是 AI 生成的骨架（如多数 0-star "Go 重写"）。
4. **数字会漂移**：星标、最近推送时间、归档状态随时变化；本文所有元数据以 2026-12-31 的核验为准。
5. **排除范围**：完整 botnet C2 / 控制器-工作节点框架（Mirai 系、`2476818641/Blackout`、DDoSia 等）由其他笔记覆盖，本文仅在对照时提及。

---

## 2. 仓库目录（18 个主条目 + 补充观察）

### 2.1 通用多向量工具（6）

| 仓库 | 语言 | 星标 / 最近推送（2026-12-31 核验） | 攻击类别与协议/向量覆盖 | raw socket / 源地址伪造 | 接口与维护备注 |
|---|---|---|---|---|---|
| [MatrixTM/MHDDoS](https://github.com/MatrixTM/MHDDoS) | Python 3.11+ | **17,224★** / 2026-12-30 ✔（api.github.com，MIT） | L7 HTTP(S) 洪泛约 25 项：GET、POST、HEAD、SLOW、NULL、COOKIE、STRESS、DOWNLOADER、PPS、EVEN、DYN 及 CFB/OVH/GSB/DGB/AVB/CFBUAM/BYPASS/APACHE/XMLRPC/BOT/KILLER/TOR 等绕过命名；L4/L3 与协议/放大命名约 21 项：TCP、UDP、SYN、ICMP、CPS、CONNECTION、OVH-UDP、VSE、TS3、FIVEM、FIVEM-TOKEN、MINECRAFT、MCBOT、MCPE、MEM、NTP、DNS、CHAR、CLDAP、ARD、RDP | SYN 与放大类按实现需要 raw/root（README 未逐项标注，**未逐行核验** `◐`）；其余为普通 socket / 代理 | CLI：`python start.py <method> <target> ...`；工具控制台；内置 Web 面板（JWT，`web/`）；Docker；代理轮换依赖 PyRoxy。仓库活跃、社区大；README 标题称 "60 Methods"，表内可数出 25 个 L7 + 21 个 L4/L3/放大方法（合计 46），其余为工具与控制台命令；**无作用域校验、无全局速率上限的说明** |
| [epsylon/ufonet](https://github.com/epsylon/ufonet) | Python（Scapy） | **2,567★** / 2026-12-11 ✔（GPLv3） | L7：滥用第三方**开放重定向**作为 "zombies" 发 HTTP 请求；L3/L4 协议滥用（README 引用列表）：UFOSYN、UFOACK、UFORST、SPRAY、SMURF、XMAS、DROPER、SNIPER(SNMP)、TACHYON(DNS)、PINGER、MONLIST(NTP)、OVERLAP、UFOUDP、SACKPANIC、GETBULK、RUDY、PIPELINE、TELNETIAC、ULTRAUDP、DUKENUKE/NUKE(sockstress)、MEMCACHED、CHARGEN、CLDAP、SSDP、QOTD、TFTP、WSDISCO、COAP、MSSQL、ARMS、PLEX、NETBIOS、RIPV1、MIDDLEBOX、RAPIDRESET、SLOWREAD、GOLDENEYE、FINFLOOD 等 | 依赖 Scapy/raw；多数 L3 模块与放大模块需伪造源地址；root | CLI + Web GUI（War Room）；"community" 功能可 P2P 共享经 HMAC 签名的已验证 "zombies"（README 原文）；`--test-ufonet` 自测入口；GPLv3。活跃；模块覆盖面最广；**未逐模块核验实现**；P2P 共享与开放重定向滥用使其接近分布式攻击管理，研究价值高、复用风险高 |
| [franckferman/Floodles](https://github.com/franckferman/Floodles) | Python（CLI/Scapy 回退）+ C + Rust + Go | 12★ / 2026-03-26 ✔（AGPL-3.0；创建于 2023-10-09） | README：19 个向量。L3/L4（9）：SYN(UFOSYN)、ACK(UFOACK)、RST/FIN(UFORST)、XMAS、UDP(UFOUDP)、ICMP(PINGER)、SYN-ACK(TACHYON)、IP 分片(DROPER)、分片重叠(OVERLAP)；放大（6）：SNMP(SNIPER)、NTP(MONLIST)、DNS、Smurf、Fraggle、多向量 SPRAY；L7（4）：HTTP、Slowloris(LORIS)、Slow POST(RUDY)、TCP starvation(NUKE) | L3/L4 与放大需 root + raw（C `sendmmsg`/Rust 构建器），默认伪随机源 IP，`--no-spoof` 可用真实源；L7 无需 root | Click CLI、YAML profile、TUI、JSONL 日志、`--pps` 限速、`--threads/-c/-s`；GitHub Actions CI badge。低星但文档/结构完整；**性能与放大倍数均为自述/估算**（README 明说 benchmarks 由架构推导而非实测），未独立复现；README 含 "Bypassing BCP38" 一类越界表述，不应作为能力依据 |
| [mhdthariq/go-ddos-tools](https://github.com/mhdthariq/go-ddos-tools) | Go 1.22+ | 0★ / 2026-01-24 ✔（创建于 2025-11-12；README 称 MIT） | README 自称 26 个 L7 + 14 个 L4 + 7 个放大（MEM、NTP、DNS、ARD、CLDAP、CHAR、RDP）；方法名基本照搬 MHDDoS（GET/POST/…/CFB/OVH/…；TCP/UDP/SYN/VSE/TS3/FIVEM/MCBOT/MCPE/…） | README：SYN 等 raw 操作需 root；放大方法需伪造（**未核验**） | CLI 参数风格同 MHDDoS；`go build -o ddos-tools main.go`；README 列出 `pkg/` 分层与 `*_test.go`、docs/；自称 "47/47 100% complete"。0 star、新建、疑似 AI 生成的重写，**仅作参考，不建议采用** |
| [gatiella/orchardnet-api](https://github.com/gatiella/orchardnet-api) | Go 1.24 | 0★ / 2025-10-15 ✔（创建与推送同日） | HTTP flood、SYN flood、名为 "UDP amplification" 的 UDP 洪泛 | README：raw socket + root；声称 IP spoofing 与 geo-targeting | Web 仪表盘 + REST `/api/v1/attack`（`target/type/workers/duration/api_key`）；README 示例中 API key 为硬编码字符串；无测试信息。**低可信**，仅作为"Web 面板型 Go 工具"样本 |
| [Doseuser/DDOSER](https://github.com/Doseuser/DDOSER) | Python 3.8+ | 2★ / 2026-06-09 ✔（创建同日推送） | README 照搬 MHDDoS 方法表并追加 SSDP、QUIC、SLOWLORIS：L7 约 28 项；L4：TCP、UDP、SYN、ICMP、OVH-UDP、VSE、TS3、MINECRAFT、MCBOT、CPS、CONNECTION、FIVEM、FIVEM-TOKEN、MCPE、QUIC-FLOOD；放大：MEM、NTP、DNS、ARD、CLDAP、CHAR、RDP、SSDP | README：raw 方法需 root；声称支持反射器列表 | CLI `dose.py`；README 自述为 `asyncio + aiohttp`、代理轮换。**低可信克隆**：README 明说"Replace `stressnet.py` with `dose.py`"；方法表不可当作实现证据 |

### 2.2 经典 / 上下文工具（5）

| 仓库 | 语言 | 星标 / 最近推送（2026-12-31 核验） | 攻击类别与向量 | raw / 伪造 | 接口与维护备注 |
|---|---|---|---|---|---|
| [antirez/hping](https://github.com/antirez/hping)（hping3 源码） | C | **1,736★** / 2024-07-10 ✔（api.github.com；license 字段 NOASSERTION，README 称 GPL） | 任意 TCP/IP 包构造：SYN/ACK/FIN/RST/ICMP/UDP、`--flood`、`--spoof`、分片、TOS/ID 等 | raw socket + root；支持源地址伪造 | CLI。经典参考/教学工具；Debian manpage：`--flood` "sent packets as fast as possible, without taking care to show incoming replies"。单线程、逐包 `sendto`，洪泛吞吐有限（Floodles README 估计 ~80–100k PPS `◐`）。**上下文对照，不是自动化向量** |
| [NewEraCracker/LOIC](https://github.com/NewEraCracker/LOIC) + HOIC（SourceForge） | LOIC：C#；HOIC：Windows GUI（非 GitHub） | **2,968★** / 2024-01-09 ✔；仓库描述 "Deprecated"，搜索结果显示 2025-11-16 归档 `◐` | LOIC：HTTP、TCP、UDP 洪泛（无源伪造；据 Floodles 对比表 `◐`）；HOIC：HTTP "boosters" 绕过简单防护（SourceForge 项目，**未直接核验**） | 无 raw、无伪造 | LOIC GUI/CLI；HOIC 为 SourceForge 发布。历史/教学价值，已弃用；不纳入自动化 |
| [jseidl/GoldenEye](https://github.com/jseidl/GoldenEye) | Python | **1,473★** / 2023-11-16 ✔ | L7 HTTP DoS：**Keep-Alive + NoCache**，随机 UA/Referer，大量并行 socket | 否 | CLI `./goldeneye.py <url> [options]`；Python 3。停更；经典 HTTP 连接/缓存耗尽样本，现代 CDN/WAF 下效果有限 |
| [gkbrk/slowloris](https://github.com/gkbrk/slowloris) | Python | **2,862★** / 2024-06-01 ✔（api.github.com；MIT） | L7 Slowloris：保持大量半开 HTTP 连接，缓慢/不完整发送头部 | 否 | CLI。停更约两年；实现简短，适合作为 Slowloris 语义参考 |
| [itsankoff/slowloris](https://github.com/itsankoff/slowloris) | Go | 7★ / 2022-04-25 ✔（MIT） | Go Slowloris（描述称 distributed） | 否 | `slowloris -url="http[s]://..."`；README 提供 `make server` / `make stats` 本地测试服务器。低星、停更；实现正确性未审计 |

### 2.3 原始套接字 / 反射放大 PoC（4）

| 仓库 | 语言 | 星标 / 最近推送（2026-12-31 核验） | 攻击类别与向量 | raw / 伪造 | 接口与维护备注 |
|---|---|---|---|---|---|
| [rootVIII/gosynflood](https://github.com/rootVIII/gosynflood) | Go | **105★** / 2022-08-21 ✔ | TCP SYN flood：每包构造 40B IPv4+TCP，**每个包伪造 IP 源地址**（MAC 不伪造） | raw socket + root；需指定网络接口；仅 IPv4 | `sudo ./gosynflood -t <IP> -p <PORT> -i <IFACE>`；Ubuntu/Debian。README 演示时把目标 `tcp_syncookies` 设为 0；教学性质、停更 |
| [cavoq/r_dns-amplifier](https://github.com/cavoq/r_dns-amplifier) | Rust | 7★ / 2026-05-12 ✔（MIT） | DNS 反射放大：伪造源地址向 DNS 服务器发 A/MX/NS/ANY 查询，响应打向目标 | raw + root；Docker 需 `--privileged` | CLI：`r_dns-amplifier <TARGET> --port 53 -r ANY -d domain`；`-s` 服务器列表、`-t` 时长、`-m` 线程。仍在更新；纯 PoC，无作用域/速率护栏 |
| [vicosurge/NTP-Monlist-Amplification-Attack](https://github.com/vicosurge/NTP-Monlist-Amplification-Attack) | Python 3.7+（Scapy） | 1★ / 2025-07-23 ✔（创建于 2019-09-28） | NTP monlist 反射放大（CVE-2013-5211）：伪造受害者源地址向 NTP 服务器发 monlist 查询 | Scapy raw + 伪造；root | `ntp.py -t <victim> -f <servers>`；`ntp_enhanced.py` 支持 IPv6 目标、`--threads/--packets`、JSON/CSV 输出。极低星；仅对未修补/开启 monlist 的 ntpd 有效；无速率/授权护栏 |
| [Modegrati/DDOS](https://github.com/Modegrati/DDOS) | Python（Scapy、Faker） | 0★ / 2025-06-03 ✔ | 多模式：DNS / NTP / SSDP / Memcached 反射放大 + TCP / UDP / HTTP / ICMP 直接洪泛 | root + Scapy raw/伪造 | `ddos_amplification_attack.py --target <IP> --threads --rate --duration --modes --servers servers.txt`。0 star、无测试；README 宣称 "gigabits / 10 分钟" 无依据；仅作为脚本样本 |

> 未单列但已核验的同类：`giriaryan694-a11y/udp_thunder`（Python，0★，2025-12-01）支持 DNS/NTP/SNMP/Memcached 放大，`-s` 伪造源；`bad-antics/memcached`（Python/shell，1★，2026-02-10）README 只让用户 `openssl enc -d` 解密 `memcached.sh.enc` 再执行，脚本内容未核验、加密分发，高可疑。详见 §2.5。

### 2.4 协议专用（3）

| 仓库 | 语言 | 星标 / 最近推送（2026-12-31 核验） | 协议 / 向量 | raw / 伪造 | 接口与维护备注 |
|---|---|---|---|---|---|
| [Audrise/bedflood](https://github.com/Audrise/bedflood) | Python | 5★ / 2025-08-12 ✔（创建于 2025-07-05） | Minecraft Bedrock（RakNet/UDP）：Magic 包、登录/皮肤（AES-ECB）洪泛、聊天洪泛、变体载荷、UDP 分片、**RakNet Unconnected Ping**、**OpenConnectionRequest1/2 握手洪泛**、畸形包 | 普通 UDP；README 未提源地址伪造 | CLI：`-ip -port -b <bots> -s <skins dir> -c <chat.txt> -i <1-10> -d <sec> [-delay]`；多线程 + 锁计数；依赖 skin/chat 资源文件。低星、无测试信息；协议模拟/实验用途 |
| [pingasbluds/rakfail](https://github.com/pingasbluds/rakfail) | Markdown 文档 + PoC/补丁（语言未核验） | 6★ / 2026-09-23 ✔（创建于 2026-07-25） | Roblox 旧客户端 RakNet DoS（RakFail / RakWrite）漏洞记录、PoC 与缓解 | 取决于文内 PoC（未核验） | 文档为主（`doc/STARFALL_ANNOUNCEMENT.md` 等）；文档 AGPL-3.0、PoC/补丁 MIT。**不是通用工具**，是协议漏洞研究材料；未读正文，不评估可利用性 |
| [minatsukix86/vse](https://github.com/minatsukix86/vse) | C | 3★ / 2024-09-30 ✔（创建与推送同日） | Valve Source Query（A2S）洪泛；多线程 | 普通 UDP（README 未提伪造） | 法文 README；只有概览，无构建/用法细节；低可信 |

### 2.5 补充观察（已核验元数据但未列入主表 / 明确排除）

- [MatrixTM26/VSAT](https://github.com/MatrixTM26/VSAT) — Go，15★，创建 2025-11-28，最近推送 **2026-12-31** ✔。README 自称 L7（GET…CONNECT/RANDOM、HTTP/1.1 keep-alive、HTTP/2 多路复用/优先级/PING、实验性 HTTP/3、TLS JA3 模拟）、L4（TCP/SYN/ACK/RST/FIN/XMAS/UDP/UDP-FRAG/DNS-AMP/NTP-AMP）、L3 ICMP，raw socket、源 IP 随机化；构建命令 `go build -o vsat ./cmd/vsat`。**警示**：仓库名与 `MatrixTM` 高度相似；README 用 "multiprocessing / shared memory" 描述一套 Go 程序，与 Go 构建说明不协调；全部能力/性能均未核验，按低可信处理。
- [giriaryan694-a11y/udp_thunder](https://github.com/giriaryan694-a11y/udp_thunder) — Python，0★，2025-12-01 ✔。DNS/NTP/SNMP/Memcached 放大，`-s` 伪造源、`-c` 包数、`-T` 间隔。README 称 Memcached 15B→750KB（≈50,000×），与 CISA 上界同量级，但 "DNS ~50× / NTP ~500×" 属泛化宣传，非实测。
- [bad-antics/memcached](https://github.com/bad-antics/memcached) — Python/shell，1★，2026-02-10 ✔。README 要求用 `openssl enc -aes-256-cbc -d -pbkdf2` 解密 `memcached.sh.enc` 后执行；内容未核验，加密分发 + 0 测试，**不采用**。
- [S4tyendra/stress-test](https://github.com/S4tyendra/stress-test) — Go，2★，2025-03-13 ✔。HTTP、UDP、SYN 的小型教学工具。
- [semzmaker-star/flood-tool](https://github.com/semzmaker-star/flood-tool) — Go，0★，2026-09-19 ✔。自称 Linux raw socket、SYN/UDP spoof、408k pps "已核验"；新仓库 0 star，数字不可信。
- [2476818641/Blackout](https://github.com/2476818641/Blackout) — Go，0★，2026-12-05 ✔。controller（gRPC + REST + WebSocket + 仪表盘）+ worker + 反射器池 + `lw-worker`（Rust，DNS 反射 / SYN spoof）；含 VSE/DNS/CLDAP 反射、SYN spoof、HTTP/2 Rapid Reset / CONTINUATION / HPACK 等。**属完整分布式攻击管理框架，排除出本目录**，仅作"现代实现会走到哪一步"的边界样本。
- **HOIC**：SourceForge 项目（`high-orbit-ion-cannon`），不在 GitHub；未直接核验，仅按公开资料作为上下文提及。

---

## 3. 技术矩阵

### 3.1 L3 / L4 / L7 向量矩阵

| 类别 | 机制 / 状态性 | 源地址伪造 | 前置条件 | 局限 / 缓解 | 代表仓库或本地实现 |
|---|---|---|---|---|---|
| L3/L4 直接 UDP 洪泛 | 无连接、无状态；消耗目标链路与中断处理 | 不需要（伪造只增加匿名性） | 目标端口可达；本机上行带宽 / 网卡 PPS | 目标链路拥塞、上游清洗、ICMP 端口不可达限速 | MHDDoS UDP、Floodles udp、`stress udp`、Mirai `udp`/`udpplain` |
| ICMP Echo 洪泛 | 无状态 | 可选 | 允许 ICMP；伪造需 raw | 内核 ICMP 限速（`icmp_ratelimit`）、上游过滤 | MHDDoS ICMP、Floodles icmp、UFONet PINGER |
| TCP SYN 洪泛 | 有状态；占 SYN backlog / TCB | 常配伪造（每包换源 IP） | 目标端口 LISTEN；伪造需 raw + CAP_NET_RAW | SYN cookies、backlog 调大、SYN 代理（RFC 4987） | gosynflood、MHDDoS SYN、Floodles UFOSYN、`stress syn`（真实源）、Mirai `syn` |
| TCP ACK / RST / FIN / XMAS | 无状态标志包；触发连接表查找 / 协议栈处理 | 常伪造 | raw + CAP_NET_RAW | 状态防火墙丢弃无状态 ACK；上游过滤；现代内核处理优化 | Floodles UFOACK/UFORST/XMAS、Mirai `ack`、UFONet UFOACK/XMAS/FINFLOOD |
| TCP 连接耗尽（connect + close / CPS / 长连接） | 有状态；占 accept 队列 / FD / 后端 worker | 不可（需完成握手） | 高并发 socket；本机 FD 与临时端口范围 | 目标 accept 队列、空闲超时、CDN/负载均衡 | MHDDoS CPS/CONNECTION、`stress tcp`、LOIC TCP、Floodles NUKE |
| Slowloris（慢头） | 有状态；连接与请求槽长期占用 | 不可 | 低带宽、大量并发连接；HTTP/1.1（明文或 TLS 均可） | 事件驱动服务器、header 读取超时、连接上限、CDN | gkbrk/slowloris、itsankoff/slowloris、Floodles slow、MHDDoS SLOW、`stress slowloris` |
| Slow POST / RUDY | 有状态；请求体慢速滴流 | 不可 | 完整请求头 + 大 `Content-Length`，持续发小字节 | 请求体读取超时 / 最小速率限制、WAF | Floodles slowpost、UFONet RUDY |
| L7 HTTP 洪泛（GET/POST/HEAD/随机路径/大 body） | 有状态；应用 RPS、DB、CPU | 不可（真实 TCP 握手） | 真实连接；UA/代理轮换用于绕过，非必须 | RPS 限速、WAF、CDN 缓存、Bot 管理、CAPTCHA、TLS 指纹 | MHDDoS L7、GoldenEye、LOIC、Floodles http、`stress http`、Mirai `http` |
| HTTP Keep-Alive + no-cache 变体 | 有状态；复用连接制造 cache miss / 回源压力 | 不可 | 目标支持 keep-alive | 缓存/回源优化、连接上限、请求速率限制 | GoldenEye；MHDDoS 的 NULL/EVEN/COOKIE 等命名暗示类似思路（未核验） |
| HTTP/2 Rapid Reset（CVE-2023-44487） | 有状态；HEADERS + RST_STREAM 反复创建/销毁流 | 不可 | 支持 HTTP/2（h2 或 h2c） | 服务器端流并发上限、CDN 对 RST 的速率限制；CERT-EU 2023-074 | UFONet RAPIDRESET；Blackout（排除）；VSAT 声称 HTTP/2（未核验） |
| HTTP/2 CONTINUATION flood（CVE-2024-27316 等） | 有状态；无 END_HEADERS 的连续 CONTINUATION 导致内存耗尽 | 不可 | HTTP/2 端点 | header 列表大小 / 帧数限制；CERT/CC VU#421644 | 同上 |
| TLS 握手 / 连接耗尽 | 有状态；TLS 握手 CPU/内存 | 不可 | 目标支持 TLS；完整握手 | 会话复用、硬件加速、CDN；JA3/JA4 指纹用于识别 | VSAT 声称 JA3 模拟；MHDDoS 的 HTTPS 方法（未核验） |
| 反射放大（DNS/NTP/Memcached/SSDP/CLDAP/CharGEN/QOTD/SNMP/LDAP/TFTP/WS-Discovery 等） | 无状态请求触发；响应流量被放大 | **必需**（源 = 受害者） | 开放或未限速的反射器；允许伪造的网络（非 BCP38）；raw | BCP38、关闭/升级反射器、RRL、ANY 最小化（RFC 8482）、上游清洗；CISA TA14-017A | r_dns-amplifier、NTP monlist、Modegrati/DDOS、udp_thunder、UFONet、MHDDoS 放大命名 |
| 协议专用洪泛（VSE/RakNet/TS3/OpenVPN/Minecraft/FiveM） | 直接发送：无状态 UDP 查询；反射变体需伪造 + 反射器 | 直接版不需要；反射版需要 | 目标服务端口开放；固定的协议包 | 游戏/服务端查询限速；协议补丁（OpenVPN 旧 UDP hard-reset 已修补，据 WOOT'25 幻灯片摘要 `◐`） | minatsukix86/vse、bedflood、rakfail、MHDDoS VSE/TS3/FIVEM/MCBOT/MCPE、`stress teamspeak/raknet/openvpn/vse` |
| IP 分片/重叠、GRE/IP-in-IP | 无状态 / 触发分片重组 | 常伪造 | raw；分片重组资源 | 内核分片限制（`ipfrag_high_thresh`）、中间设备丢弃 | Floodles DROPER/OVERLAP、UFONet DROPER/OVERLAP；本地 Mirai `greip`/`greeth`；`stress` 无 |

### 3.2 反射放大：权威 BAF 与仓库自述对照

下表 "权威 BAF" 取自 **CISA TA14-017A**（其数值来自 Christian Rossow 的 NDSS 2014 研究），定义为 *UDP 响应载荷字节数 / 请求载荷字节数*。仓库自述列标 `◐`，未独立复现，**不可与权威值直接对比或宣传**。

| 协议 / 向量 | 权威 BAF（CISA TA14-017A） | 仓库自述（◐） | 备注 |
|---|---|---|---|
| DNS | **28–54** | Floodles 73×（BIND 9.11 + DNSSEC 的 ANY，实验条件）；udp_thunder ~50× | RFC 8482（2019）允许权威服务器对 ANY 返回最小响应，ANY 放大收益显著下降 |
| NTP（monlist） | **556.9** | Floodles 5,360×（服务器缓存 600 客户端时的实验值）；udp_thunder ~500× | CVE-2013-5211；CISA：ntpd < 4.2.7 默认启用 monlist，响应最多列出最近 600 个客户端；升级到 4.2.7 或 `noquery` 可消除 |
| Memcached（UDP） | **10,000–51,000** | udp_thunder ~50,000×（15B→750KB） | MITRE T1498.002 写"最高可达 51,200 倍"；收益取决于缓存的 key 体积与 UDP 是否开启 |
| SSDP | **30.8** | 仓库代码注释约 30×（搜索摘要） | M-SEARCH；设备描述体积差异大 |
| CLDAP | **56–70** | 仓库代码注释约 56×（搜索摘要） | rootDSE 查询；AD 域控常见 |
| CharGEN | **358.8** | — | 传统服务，现代系统多关闭 |
| QOTD | **140.3** | — | 同上 |
| SNMPv2 | **6.3** | Floodles 640–702×（GetBulk，特定打印机/交换机，实验） | 平均值与特定设备差异极大，说明"设备相关"而非协议常数 |
| LDAP | **46–55** | — | 与 CLDAP 不同 |
| TFTP | **60** | — | 需开放 TFTP |
| WS-Discovery | **10–500** | — | 设备/响应差异极大 |
| RIPv1 | **131.24** | — | 传统路由协议 |
| Quake / Steam 协议 | **63.9 / 5.5** | — | 游戏协议，与 VSE 同族 |
| mDNS / NetBIOS / BitTorrent / Kad / Portmap | 2–10 / 3.8 / 3.8 / 16.3 / 7–28 | — | 见 CISA 原表 |

要点：

- BAF 是"单次响应的字节放大"，不是净增益；实际流量还要乘以"可用反射器数量 × 每秒请求数"，并受反射器限速、丢包、上游过滤影响。
- **前提是伪造源地址**。CISA 同时建议 ISP 做 ingress filtering（BCP 38 / RFC 2827）并在反射器侧限速/关闭服务；在云主机与多数运营商网络上，伪造包在出口即被丢弃。
- 现代环境已明显收敛：NTP monlist 默认移除、DNS ANY 最小化、Memcached 常见部署关闭 UDP（未单独核验版本默认值）、开放解析器普遍启用 RRL；这些 PoC 的公网可用性远低于 README 暗示。

### 3.3 协议专用向量

| 协议 / 触发 | 直接发送（无伪造） | 反射放大（需伪造 + 反射器） | 依赖 / 局限 | 代表仓库与本地实现 |
|---|---|---|---|---|
| VSE：A2S_INFO（25B，`\xff\xff\xff\xffTSource Engine Query\x00`） | 是；触发 A2S_INFO 响应（Blackout README 称 200–4000B，未核验） | 是：伪造源 = 目标，让 VSE 服务器把响应打向目标（仅见 Blackout `vse_reflector` 一类实现；本地 Mirai `attack_udp_vse` 用 `LOCAL_ADDR` 直接打目标，非反射） | 目标或反射器需开放 A2S 查询且不限速 | minatsukix86/vse、MHDDoS VSE、`stress vse`、Mirai `attack_udp_vse` |
| RakNet Unconnected Ping（0x01 + 16B magic + 8B GUID，33B） | 是；触发 Unconnected Pong，增加服务器出口/CPU 负载 | 理论可行；未见成熟反射器池实现 | Bedrock / 旧 Roblox 等 RakNet 服务；服务端可限速 | bedflood、rakfail（文档）、`stress raknet`（仅 unconnected ping） |
| RakNet OpenConnectionRequest1/2 | 是；会话状态分配 / 握手洪泛 | 一般不适用 | 需完整 RakNet 实现；更容易被限速/校验 | bedflood 的 handshake spam |
| TeamSpeak 3：`TS3INIT1` 状态/初始化包（34B） | 是 | 未证实为有效放大向量 | 需 TS3 语音端口开放；服务端可限速 | MHDDoS TS3、Doseuser TS3、`stress teamspeak` |
| OpenVPN：`P_CONTROL_HARD_RESET_CLIENT_V2`（54B） | 是（历史向量） | 否 | WOOT'25 FUZZVPN 幻灯片称旧 hard-reset 洪泛在 UDP 模式已修补；TCP 模式仍有其他洪泛（CVE 不在本报告范围） | `stress openvpn`（固定 54B）；本地 Mirai 无 OpenVPN 向量 |
| Minecraft Java/Bedrock 状态与登录 | 是：status ping（MCBOT/MINECRAFT/MCPE）、登录/皮肤/聊天洪泛 | 否 | 需协议细节与资源文件；服务端有速率限制 | bedflood、MHDDoS MINECRAFT/MCPE/MCBOT |
| FiveM `getinfo` / token | 是 | 否 | 需 FiveM 服务端口 | MHDDoS FIVEM/FIVEM-TOKEN、Doseuser |

> **空白点**：本次检索未找到"经核验、仍在维护"的独立 TeamSpeak / OpenVPN flood 仓库；TS3 由 MHDDoS / Doseuser 的 TS3 方法覆盖，OpenVPN 的 hard-reset 变体主要见于 Mirai 变种与本地 ToxNetV2 载荷（本 checkout 的 Mirai 源码没有独立 OpenVPN 向量）。二者更适合作为 `internal/stress` 的既有协议向量，而非引入第三方实现。

### 3.4 TLS / HTTP 特性（与压力测试相关）

- **Keep-Alive + NoCache（GoldenEye）**：复用连接并避免被简单缓存吸收，针对早期 Apache/PHP 类后端有效；对面向前端的 CDN/WAF 效果有限（推断）。
- **HTTP/2 Rapid Reset（CVE-2023-44487）**：HEADERS + RST_STREAM 反复创建/销毁流；IETF 118 UFM RG 幻灯片称 Cloudflare 观测到 **>2 亿 RPS**（此前纪录的 3 倍），CERT-EU 安全公告 2023-074 给出处置建议。该攻击依赖应用/边缘对并发流的限额配置，不是"单机必然打穿"。
- **HTTP/2 CONTINUATION Flood（CVE-2024-27316 等）**：不发 END_HEADERS 的连续 CONTINUATION 帧可致内存耗尽；CERT/CC VU#421644 列出了多个实现的具体 CVE。
- **TLS 握手成本与指纹**：TLS 握手（尤其完整握手 + 证书校验）消耗服务端 CPU；JA3/JA4 指纹常被用于识别工具流量（VSAT 声称可模拟 JA3 `◐`，未核验）。Go `net/http` 默认 ClientHello 指纹固定，容易被识别。
- **本仓现状**：`internal/stress` 的 HTTP 向量通过 `http.Transport` 走 HTTP/1.1（`ForceAttemptHTTP2: false`），支持随机 UA / `X-Forwarded-For` / `X-Real-IP`（私有地址，仅头部伪造）与 1 MiB 以内的随机 body；无 HTTP/2、HTTP/3、TLS 指纹模拟。

### 3.5 规模与物理上限

- 按 IP 包 40B（20B IPv4 + 20B TCP，不含以太网帧开销）计算：1,000,000 PPS ≈ 320 Mbps；1 Gbps 链路上 1400B UDP ≈ 89k PPS（理论上限）。因此 **PPS 型攻击受发包效率/内核制约，带宽型受上行制约**，二者瓶颈不同。（算术为本文推导；Floodles README 有同类表格 `◐`）
- 单台主机受网卡上行限制；README 中的 "2M PPS"、"数百 Gbps 放大" 均未在本文条件复现，且后者依赖大量第三方反射器，不属于单机能力。
- Linux 侧缓解：SYN cookies（RFC 4987 讨论其代价）、ICMP 限速、分片重组上限、conntrack 容量、RP filter；这些提高攻击成本但不使服务"免疫"。
- 云厂商/运营商侧：BCP38 通常在 hypervisor 或边缘丢弃伪造包；`Floodles` README 也承认在 AWS/GCP/DO/Hetzner 上伪造不可用（该清单未独立核验）。

---

## 4. 代码质量与架构观察

> 说明：除 `internal/stress` 外，本节均基于 README/目录结构与元数据，**未做克隆后的源码审计**；判断以"可见信号 + 明确标注"为限。

### 4.1 维度对照

| 仓库 | 速率/数量上限 | Worker / 并发模型 | 目标校验 | 测试 / CI（可见） | 备注 |
|---|---|---|---|---|---|
| MHDDoS | README 未见全局速率上限 | Python 线程 + 代理池；L7 侧依赖 aiohttp/cloudscraper（README 依赖表） | 无作用域/允许列表校验 | 未见测试说明 | 方法多、质量按方法而异；Web 面板有 JWT，但非 loopback 绑定需手设 secret |
| UFONet | 模块参数；未见统一速率护栏 | Scapy 模块化；P2P community | 无作用域校验 | `--test-ufonet` 自测入口 | GPLv3；模块极多 |
| Floodles | `--pps` 上限、`-d` 时长、`-t` 线程 / `-c` / `-s` | C `sendmmsg`（batch 256）+ Rust 包构建 + Go HTTP/Slow 引擎 + Python/Scapy 回退 | 无作用域校验；`--no-spoof` 可选真实源 | CI badge；README 说明 benchmarks 为估算 | 架构最完整；自述性能未复现 |
| go-ddos-tools | 未见速率上限说明 | Go goroutine + 线程参数 | 无 | README 列 `*_test.go`、`go test ./...` | 0 star，新建 |
| orchardnet-api | workers 10–1000、duration 5–120s（表单） | Go；raw socket | 无作用域；API key 硬编码 | 未见 | 单日仓库 |
| VSAT | 声称 threads/pps/process | README 称 multiprocessing + 共享内存（与 Go 不协调） | 未说明 | 未见 | 低可信 |
| gosynflood | 无速率上限；单目标 | Go + raw socket，逐包伪造源 IP | 仅目标/接口参数 | 未见 | 停更教学仓库 |
| r_dns-amplifier | 线程/时长参数 | Rust + raw socket | 无（目标 + 服务器列表） | 未见 | 纯 PoC |
| NTP monlist | threads / packets 参数 | Python + Scapy 多线程 | 无 | 未见 | 纯 PoC |
| Modegrati/DDOS | `--threads/--rate/--duration` | Python 线程 + Scapy | 无 | 未见 | 0 star |
| udp_thunder | `-c` 包数、`-T` 间隔 | Python | 无 | 未见 | 0 star |
| bedflood | `-i` 强度、`-d` 时长、`-b` bots | Python 线程 + 锁计数 | 无 | 未见 | 依赖资源文件 |
| `internal/stress`（本仓） | 并发 1–256；时长 ≤5m；max_requests ≤1e7；rate ≤1e6/s；UDP ≤65507B；协议包 ≤1472B；HTTP body ≤1MiB | 每 worker 一个 goroutine；UDP 连接按目标缓存；TCP 每次新建连接；HTTP 复用 Transport | **强制 `propagation.Scope`**；非 HTTP 目标必须是 IP 字面量；HTTP 重定向逐跳复检（≤5 跳） | `stress_test.go` / `vectors_test.go` / `protocol_floods_test.go`；报告称 stress 覆盖率 77.9% | 默认无 raw；仅 `syn` 在 Linux 用 raw 且真实源 |

### 4.2 具体观察

1. **速率限制**：MHDDoS/UFONet/大多数 PoC 没有"全局令牌桶/每秒上限"概念，只有线程数；Floodles 提供 `--pps`；本仓 `rateLimiter`（`internal/stress/vectors.go`）用互斥锁维护下一次可发送时间，所有 worker 共享，先预约再发送——失败尝试也计入 `MaxRequests`，语义清晰、实现简单（注意：高并发下每次等待都持锁预约，锁竞争随 worker 数上升，但 256 上限内可接受）。
2. **Worker 模型**：Python 工具靠线程/协程，GIL 与解释器开销决定上限；Floodles 用 C `sendmmsg` 批处理（README 称 256/批最优）、Rust 栈上包缓冲、Go 处理 HTTP/Slow；本仓是经典 goroutine-per-worker + atomic 计数，无连接池（UDP 每 worker 每目标一条连接；TCP 每次 dial 后即关）。
3. **原始套接字与校验和**：`internal/stress/syn_linux.go` 用 `AF_INET/SOCK_RAW/IPPROTO_RAW` + `IP_HDRINCL`，构造 40B IPv4+TCP SYN，**分别计算 IPv4 头校验和与 TCP 伪首部校验和**，源地址由一次 UDP dial 得到本机出口 IP（不伪造）。代码逻辑自洽；建议用已知向量单测 + 抓包验证（当前测试未覆盖校验和字节级断言）。`syn_other.go` 在非 Linux 直接返回 `ErrRawSocket`。gosynflood 则每包随机源 IP，属另一路径。
4. **目标校验**：本仓在 `RunVector` 入口即要求 Scope；非 HTTP 向量强制 IP 字面量 + 端口范围；协议向量校验包长（34/33/54/25B 固定，PayloadSize 仅接受 0 或 `[packetLen, 1472]`）；HTTP 重定向逐跳 `Scope.Check`。**一处可复核点**：`stress.go` 中对 `http://` 与 `https://` 都使用 `Port: 80` 调 `Scope.Check`，若 Scope 策略按端口区分，HTTPS(443) 实际按 80 放行，值得确认是否符合策略本意。
5. **计数语义**：`runSlowloris` 中每个 worker 建连后一直保持到 runCtx 结束，因此同时持有的连接数 ≈ `Concurrency`，`MaxRequests` 只限制建连尝试次数；若要"连接轮换/补位"语义，需要另加逻辑。`runTCP` 的 `Sent` 在 dial 成功即 +1（无论是否写 payload）；`runUDP` 在写成功后 +1。
6. **CLI / 配置 / 可观测性**：本仓 `cmd/stress` 是 flag 风格，输出 JSON 统计（Attempts/Sent/Bytes/Errors/DurationMs），无结构化日志；MHDDoS 有 Web 面板与控制台；Floodles 有 JSONL 日志和 profile；orchardnet-api 有仪表盘但硬编码 key；PoC 多为单一脚本。
7. **跨平台**：本仓仅 `syn` 需 Linux（其余纯 Go 跨平台）；MHDDoS 的 raw 类方法依赖 Linux/root；gosynflood 面向 Ubuntu/Debian；LOIC 是 C#/Windows；bedflood 纯 Python；NTP/DNS PoC 需 root + Scapy。
8. **测试与 CI**：本仓有单测（协议包构建、Scope、上限）；Floodles 有 CI badge；go-ddos-tools 声称有测试；其余多数未列测试。UFONet 提供 `--test-ufonet`。
9. **信任信号**：`MatrixTM26/VSAT` 名称仿冒 + 技术描述自相矛盾；`Doseuser/DDOSER` 直接复制 MHDDoS 方法表并留下 `stressnet.py` 改名痕迹；`mhdthariq/go-ddos-tools`、`gatiella/orchardnet-api`、`semzmaker-star/flood-tool` 均为 0-star 新建仓库；`bad-antics/memcached` 以加密脚本分发。以上只宜作为反例，不宜作为依赖来源。

---

## 5. 与 Atomic-Lab `internal/stress` 及本地 Mirai 向量的关系

### 5.1 现状盘点（基于源码阅读）

**`internal/stress` 现有向量**（`internal/stress/vectors.go` dispatch）：

- `http`：标准库 `net/http`，方法白名单 GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH，可选随机 body（≤1 MiB）、随机 UA/Accept-Language/Cache-Control 与私有 `X-Forwarded-For`/`X-Real-IP`，禁用 HTTP/2 与压缩，`CheckRedirect` 逐跳复检 Scope。
- `udp`：每 worker 一条 UDP 连接（按目标缓存/切换），随机载荷（默认 512B，≤65507B），真实源地址。
- `tcp`：每次尝试 dial，写可选随机载荷（≤1 MiB），立即关闭。
- `slowloris`：发部分请求头（不结束 header block），每 3s 追加一个 `X-Pad-*: keep-alive` 头；每个 worker 持有一条连接直到 duration 结束。
- `syn`：仅 Linux；raw IPv4 + `IP_HDRINCL`；真实源 IP；40B SYN；IPv4 目标；需要 root/CAP_NET_RAW。
- `dnsq`（别名 `dns`/`nxdomain`）：向目标解析器/权威服务器发随机标签 A 查询（1–3 个标签，编码长度预算 ≤ `PayloadSize`，默认 24、上限 63；QTYPE=A、QCLASS=IN、RD=1），真实源，无伪造/无放大。
- `teamspeak`（34B `TS3INIT1`）、`raknet`（33B Unconnected Ping）、`openvpn`（54B `P_CONTROL_HARD_RESET_CLIENT_V2`）、`vse`（25B A2S_INFO）：固定形状 UDP 包，普通 socket，真实源，不等响应、不反射。
- 通用上限：并发 1–256、时长 ≤5m、max_requests ≤10,000,000、可选全局限速、Scope 必填、非 HTTP 仅接受 IP 字面量。

**本地 Mirai 攻击原语**（`mirai/mirai/bot/attack.c` 注册表 + `cnc/attack.go` 名称表）：`udp`（`attack_udp_generic`）、`vse`（`attack_udp_vse`）、`dns`（`attack_udp_dns`）、`udpplain`（`attack_udp_plain`）、`syn`、`ack`、`stomp`、`greip`、`greeth`、`http`（`attack_app_http`；`proxy` 已注释掉）。源码核对结果：`attack_tcp.c`（syn/ack/stomp）、`attack_udp.c` 的 `udp` 通用向量与 `attack_gre.c` 使用 `IP_HDRINCL` 原始套接字并读取 `ATK_OPT_SOURCE`（`0xffffffff` 时随机源），即**具备源地址伪造**；而本 checkout 的 `vse`、`dns`、`udpplain` 都写死 `iph->saddr = LOCAL_ADDR`（真实源），`http` 用普通 `SOCK_STREAM` 非阻塞 `connect()`（真实源）。`stress` 全部向量不伪造、不做反射。

### 5.2 映射表

| 能力 / 向量 | Atomic `internal/stress` | 本地 Mirai（`attack_*.c`） | 本次调研中的 GitHub 对照 | 判定 |
|---|---|---|---|---|
| HTTP L7 洪泛（GET/POST/HEAD/body/随机头） | `http` ✔ | `http`（`attack_app_http`，普通非阻塞 TCP socket，真实源） | MHDDoS L7、GoldenEye、LOIC、Floodles http、Doseuser | **已有**；可加 keep-alive/no-cache 模式（纯 Go） |
| Slowloris（慢头、连接占用） | `slowloris` ✔ | 无 | gkbrk/slowloris、itsankoff/slowloris、Floodles slow、MHDDoS SLOW、UFONet SLOWREAD | **已有**；可加 Slow POST/RUDY |
| Slow POST / RUDY | 无 | 无 | Floodles slowpost、UFONet RUDY | **建议新增**（纯 Go、真实源） |
| TCP 连接洪泛（connect + close / 载荷） | `tcp` ✔ | 无直接对应（`stomp` 是已建立连接上重复发载荷） | MHDDoS TCP/CPS/CONNECTION、LOIC TCP、Floodles NUKE | **已有** |
| UDP 洪泛（随机载荷） | `udp` ✔ | `udp`（raw，可伪造）、`udpplain`（raw，`LOCAL_ADDR` 真实源） | MHDDoS UDP、Floodles udp、udp_thunder | **已有**（真实源） |
| TCP SYN 洪泛 | `syn` ✔（Linux raw，真实源） | `syn`（可伪造） | gosynflood（伪造）、MHDDoS SYN、Floodles UFOSYN | **已有（无伪造）**；伪造版本不加入 |
| TCP ACK / RST / FIN / XMAS / STOMP | 无 | `ack`、`stomp` | Floodles UFOACK/UFORST/XMAS、UFONet UFOACK/XMAS/FINFLOOD | **未实现；高风险**（raw），默认不加入 |
| DNS 查询洪泛（随机子域，目标解析器） | `dnsq` ✔ | `dns`（raw socket，`LOCAL_ADDR`；随机子域 + 配置域名，发往 `get_dns_resolver()` 选出的解析器） | MHDDoS DNS（放大命名）、Floodles DNS、Modegrati、r_dns-amplifier | **已有 direct**；反射放大不加入 |
| 反射放大（DNS/NTP/Memcached/SSDP/CLDAP/CharGEN/QOTD/SNMP/LDAP/TFTP/WS-Discovery…） | 无（设计禁止） | 无专门反射模块；`vse`/`dns` 为 `LOCAL_ADDR` 直接发包，`udp`/`syn`/`gre*` 虽可伪造但代码是直接洪泛而非反射器查询 | r_dns-amplifier、NTP monlist、Modegrati/DDOS、udp_thunder、UFONet、MHDDoS 放大命名 | **出范围，不加入**（需伪造 + 第三方反射器） |
| VSE（A2S_INFO） | `vse` ✔ | `vse`（raw UDP，`LOCAL_ADDR` 真实源，默认 dport 27015） | minatsukix86/vse、MHDDoS VSE、Blackout（排除） | **已有 direct**；反射变体不加入 |
| RakNet Unconnected Ping | `raknet` ✔ | 无 | bedflood、rakfail（文档） | **已有 direct**；可加只读响应校验 + 握手变体实验 |
| TeamSpeak 3 `TS3INIT1` | `teamspeak` ✔ | 无 | MHDDoS TS3、Doseuser TS3 | **已有** |
| OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2` | `openvpn` ✔ | 无 | 未找到经核验的独立活跃仓库 | **已有**；现代 OpenVPN UDP 可能已修补（WOOT'25 `◐`），保持低优先级 |
| GRE/IP-in-IP | 无 | `greip`、`greeth` | 通用目录未见 | **高风险 / 出范围** |
| IP 分片 / 重叠 | 无 | 无 | Floodles DROPER/OVERLAP、UFONet DROPER/OVERLAP | **高风险 / 出范围** |
| HTTP/2 Rapid Reset、CONTINUATION、HPACK | 无（HTTP/2 已禁用） | 无 | UFONet RAPIDRESET、Blackout（排除）、VSAT 声称 | **出范围**（复杂度与影响都高，仅观察） |
| 代理轮换 / WAF 绕过 / Tor | 无 | 无 | MHDDoS、Doseuser、VSAT | **出范围**（匿名化与绕过不属于 lab 向量） |
| 分布式控制器 / worker 池 | 无（单进程 CLI/任务） | Mirai CNC（本地） | Blackout、UFONet community | **排除**（另一笔记覆盖） |

### 5.3 可安全加入 vs 高风险 / 出范围

**可安全加入（纯 Go、真实源地址、无 raw、无伪造、无反射）**

- Slow POST / RUDY（慢速请求体）。
- HTTP keep-alive + no-cache 模式（GoldenEye 思路，作为 `http` 的可选模式）。
- 协议向量"只读响应校验"模式（发送 1 个固定查询并解析最小响应；用于隔离 lab 内确认服务类型与向量匹配）。
- RakNet OpenConnectionRequest1/2 握手变体（固定小包、纯 Go UDP，需显式实验开关）。
- Slow Read（Linux `SO_RCVBUF` + 慢读；无 raw；跨平台需 stub）——可选实验。

**高风险 / 出范围（不建议加入 `internal/stress` 默认路径）**

- 任何源地址伪造：gosynflood、Floodles 默认 spoof、r_dns-amplifier、NTP monlist、Modegrati/DDOS、udp_thunder；以及 Mirai `ATK_OPT_SOURCE`。
- 反射放大：DNS/NTP/Memcached/SSDP/CLDAP/CharGEN/QOTD/SNMP/LDAP/TFTP/WS-Discovery/RIPv1 等；需要第三方反射器，且与"lab-only、单目标"的 scope 模型冲突。
- GRE/IP-in-IP（`greip`/`greeth`）与 IP 分片/重叠（DROPER/OVERLAP）：raw + 复杂的中间设备影响面。
- raw 标志位洪泛（ACK/RST/FIN/XMAS/STOMP）：即使不伪造也需 CAP_NET_RAW，且容易越过目标端口/协议语义，建议不默认加入。
- HTTP/2 Rapid Reset、CONTINUATION、HPACK 轰炸：实现复杂、影响面大，且需要完整的 HTTP/2 协议栈；`stress` 目前显式禁用 HTTP/2，维持现状。
- 代理/Tor 轮换、WAF/CDN 绕过命名法、分布式 C2 化：不属于 lab 压力向量范围。

### 5.4 建议的 4 个新增/实验与验收标准

**R-1 `slowpost`（RUDY）向量**

- 设计：纯 Go；`DialContext` 后发送完整请求行 + Host + `Connection: keep-alive` + `Content-Length: <大值>` + 结尾 CRLF，之后每 2–3s 发送 1 字节（或一个很小的字节块），保持连接至 duration 结束；每 worker 一条连接，`Concurrency` 即并发连接数；真实源地址，无 raw。
- 复用现有：`ParseScopedTarget`、`rateLimiter`、`reserve`、`runCtx` 超时、统计结构。
- 验收标准：
  1. `httptest` 慢读 handler 集成测试：断言请求行/`Content-Length` 正确、(b) 每 ≤3s 收到至少 1 字节、(c) duration/ctx 结束后连接关闭且 goroutine 数回落、(d) Scope 外目标在 dial 前被拒。
  2. 计数一致：`Attempts` = 建连尝试，`Sent` = 成功请求，`Bytes` = 实际写出字节，`Errors` = 失败；`MaxRequests` 语义与 `slowloris` 保持同构并在注释中写明"连接尝试数"。
  3. `go test -race ./internal/stress/...`、`go vet ./...`、Linux/Windows 交叉编译通过；不新增第三方依赖。

**R-2 `http` 的 keep-alive/no-cache 模式（GoldenEye 思路）**

- 设计：为 `http` 增加可选 `Mode`（如 `default` / `keepalive`）：`keepalive` 模式下强制 `Connection: keep-alive`、`Cache-Control: no-cache`、随机 `User-Agent`/`Referer`，复用 `http.Transport` 连接；保持 `ForceAttemptHTTP2=false`、`DisableCompression=true`、重定向逐跳 Scope 复检。
- 验收标准：
  1. `httptest.Server`（记录 `ConnState`）测试：keepalive 模式下"请求数 / 新建连接数"显著 > 默认模式（例如同一 1s、64 并发下连接数 ≤ 请求数的 1/10，阈值在测试中固定）。
  2. 头断言：每个请求带 `Connection: keep-alive`、`Cache-Control: no-cache`，UA/Referer 来自随机池；HTTP/2 未启用；跨 Scope 重定向仍被拒绝。
  3. 现有 `http` 默认模式行为、速率上限、`MaxRequests` 语义不回归（原有测试全绿）。

**R-3 协议向量"只读响应校验"模式**

- 设计：对 `vse`/`teamspeak`/`raknet`/`openvpn` 增加 `VectorConfig.VerifyReply bool`（或 `-verify`）：只发送 1 个固定查询，在超时内读取最小响应并校验首字节/结构（如 VSE 0x49 `'I'`、RakNet 0x1c Unconnected Pong、TS3 响应头、OpenVPN 响应首字节），仅用于隔离 lab 内确认"端口上确实是对应服务"；不改变 flood 路径，不重试。
- 验收标准：
  1. 用 mock UDP 服务器对四种协议的响应解析分支做表驱动单测（含超时、短包、错误首字节）；默认 `VerifyReply=false` 时行为与现有完全一致。
  2. 证明无 goroutine 泄漏、无后台读循环残留；`-race` 通过。

**R-4 RakNet 握手变体（experimental，默认关闭）**

- 设计：新增 `raknet-handshake`（或 `raknet` 的 `Mode: handshake`），发送 OpenConnectionRequest1/2 固定小包（参照 bedflood 的握手 spam 思路，但只保留固定形状、纯 Go UDP、真实源、≤1472B）；需显式选择该向量才启用，文档标 experimental；沿用同一套 Scope/并发/时长/请求数/限速上限。
- 验收标准：
  1. 包构建单测断言字节结构与长度；loopback mock 服务器验证握手序列；包长上限断言 ≤1472。
  2. Scope 外目标拒绝、并发/时长/`max_requests` 上限与现有向量一致；`go test -race`、`go vet`、跨平台编译通过。
  3. 若启用，同步更新 `docs/ATTACK-COVERAGE.md`（该文件已有该向量的 ATT&CK 行）与命令帮助文本。

**跨切面验收（对所有新增）**

- 默认不启用任何需要 raw socket / 源地址伪造 / 第三方反射器的路径；`syn` 维持现状。
- 新增向量必须通过 `RunVector` 的 Scope 入口校验，HTTP 类必须保留重定向逐跳复检；建议同时复核 §4.2 第 4 点中 HTTPS 端口按 80 校验的策略问题。
- 上限保持：并发 ≤256、时长 ≤5m、max_requests ≤1e7、协议包 ≤1472B；新增测试必须能在无 root、无外网的 CI 上运行（raw 相关跳过）。
- 不新增第三方依赖；仅使用标准库与已有的 `golang.org/x/sys/unix`。

---

## 6. 来源

### 6.1 仓库与元数据（GitHub API / ungh.cc / README）

1. https://github.com/MatrixTM/MHDDoS — 仓库页
2. https://api.github.com/repos/MatrixTM/MHDDoS — 元数据（17,224★、Python、pushed 2026-12-30）
3. https://cdn.jsdelivr.net/gh/MatrixTM/MHDDoS@main/README.md — README（方法表、CLI、Web 面板）
4. https://github.com/epsylon/ufonet — 仓库页
5. https://ungh.cc/repos/epsylon/ufonet — 元数据（2,567★、pushed 2026-12-11）
6. https://raw.githubusercontent.com/epsylon/ufonet/master/README.md — README（模块列表、community、GPLv3）
7. https://github.com/franckferman/Floodles — 仓库页
8. https://ungh.cc/repos/franckferman/Floodles — 元数据（12★、pushed 2026-03-26）
9. https://cdn.jsdelivr.net/gh/franckferman/Floodles@stable/README.md — README（19 向量、架构、限制）
10. https://github.com/mhdthariq/go-ddos-tools — 仓库页
11. https://ungh.cc/repos/mhdthariq/go-ddos-tools — 元数据（0★、pushed 2026-01-24）
12. https://cdn.jsdelivr.net/gh/mhdthariq/go-ddos-tools@main/README.md — README（47 方法声明）
13. https://github.com/gatiella/orchardnet-api — 仓库页
14. https://ungh.cc/repos/gatiella/orchardnet-api — 元数据（0★、pushed 2025-10-15）
15. https://cdn.jsdelivr.net/gh/gatiella/orchardnet-api@main/README.md — README（Web 面板、API、硬编码 key）
16. https://github.com/Doseuser/DDOSER — 仓库页
17. https://ungh.cc/repos/Doseuser/DDOSER — 元数据（2★、pushed 2026-06-09）
18. https://cdn.jsdelivr.net/gh/Doseuser/DDOSER@main/README.md — README（方法表、`stressnet.py` 改名痕迹）
19. https://github.com/antirez/hping — 仓库页
20. https://api.github.com/repos/antirez/hping — 元数据（1,736★、C、pushed 2024-07-10）
21. https://github.com/NewEraCracker/LOIC — 仓库页
22. https://ungh.cc/repos/NewEraCracker/LOIC — 元数据（2,968★、Deprecated、pushed 2024-01-09）
23. https://sourceforge.net/projects/high-orbit-ion-cannon/ — HOIC（SourceForge，非 GitHub；未直接核验）
24. https://github.com/jseidl/GoldenEye — 仓库页
25. https://ungh.cc/repos/jseidl/GoldenEye — 元数据（1,473★、KeepAlive+NoCache、pushed 2023-11-16）
26. https://github.com/gkbrk/slowloris — 仓库页
27. https://api.github.com/repos/gkbrk/slowloris — 元数据（2,862★、Python、pushed 2024-06-01）
28. https://github.com/itsankoff/slowloris — 仓库页
29. https://ungh.cc/repos/itsankoff/slowloris — 元数据（7★、pushed 2022-04-25）
30. https://cdn.jsdelivr.net/gh/itsankoff/slowloris@master/README.md — README（CLI、Makefile 测试服务器）
31. https://github.com/rootVIII/gosynflood — 仓库页
32. https://ungh.cc/repos/rootVIII/gosynflood — 元数据（105★、pushed 2022-08-21）
33. https://cdn.jsdelivr.net/gh/rootVIII/gosynflood@master/README.md — README（伪造源 IP、接口、root）
34. https://github.com/cavoq/r_dns-amplifier — 仓库页
35. https://ungh.cc/repos/cavoq/r_dns-amplifier — 元数据（7★、pushed 2026-05-12）
36. https://cdn.jsdelivr.net/gh/cavoq/r_dns-amplifier@master/README.md — README（raw、CLI、record types）
37. https://github.com/vicosurge/NTP-Monlist-Amplification-Attack — 仓库页
38. https://ungh.cc/repos/vicosurge/NTP-Monlist-Amplification-Attack — 元数据（1★、pushed 2025-07-23）
39. https://cdn.jsdelivr.net/gh/vicosurge/NTP-Monlist-Amplification-Attack@master/README.md — README（monlist、enhanced 参数）
40. https://github.com/Modegrati/DDOS — 仓库页
41. https://ungh.cc/repos/Modegrati/DDOS — 元数据（0★、pushed 2025-06-03）
42. https://cdn.jsdelivr.net/gh/Modegrati/DDOS@main/README.md — README（多模式、服务器列表）
43. https://github.com/Audrise/bedflood — 仓库页
44. https://ungh.cc/repos/Audrise/bedflood — 元数据（5★、pushed 2025-08-12）
45. https://cdn.jsdelivr.net/gh/Audrise/bedflood@main/README.md — README（RakNet ping / handshake、CLI）
46. https://github.com/pingasbluds/rakfail — 仓库页
47. https://ungh.cc/repos/pingasbluds/rakfail — 元数据（6★、pushed 2026-09-23）
48. https://cdn.jsdelivr.net/gh/pingasbluds/rakfail@main/README.md — README（文档/PoC 许可说明）
49. https://github.com/minatsukix86/vse — 仓库页
50. https://ungh.cc/repos/minatsukix86/vse — 元数据（3★、pushed 2024-09-30）
51. https://cdn.jsdelivr.net/gh/minatsukix86/vse@main/README.md — README（C、多线程、Source Query）
52. https://github.com/MatrixTM26/VSAT — 仓库页
53. https://ungh.cc/repos/MatrixTM26/VSAT — 元数据（15★、pushed 2026-12-31）
54. https://cdn.jsdelivr.net/gh/MatrixTM26/VSAT@main/README.md — README（方法表、构建命令）
55. https://github.com/giriaryan694-a11y/udp_thunder — 仓库页
56. https://ungh.cc/repos/giriaryan694-a11y/udp_thunder — 元数据（0★、pushed 2025-12-01）
57. https://cdn.jsdelivr.net/gh/giriaryan694-a11y/udp_thunder@main/README.md — README（协议、放大宣称）
58. https://github.com/bad-antics/memcached — 仓库页
59. https://ungh.cc/repos/bad-antics/memcached — 元数据（1★、pushed 2026-02-10）
60. https://github.com/S4tyendra/stress-test — 仓库页
61. https://ungh.cc/repos/S4tyendra/stress-test — 元数据（2★、pushed 2025-03-13）
62. https://github.com/semzmaker-star/flood-tool — 仓库页
63. https://ungh.cc/repos/semzmaker-star/flood-tool — 元数据（0★、pushed 2026-09-19）
64. https://github.com/2476818641/Blackout — 仓库页
65. https://ungh.cc/repos/2476818641/Blackout — 元数据（0★、pushed 2026-12-05）
66. https://cdn.jsdelivr.net/gh/2476818641/Blackout@main/README.md — README（controller/worker、反射器池、方法表）

### 6.2 权威与第三方资料

67. https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks — CISA TA14-017A（BAF 表：DNS 28–54、NTP 556.9、Memcached 10,000–51,000、SSDP 30.8、CLDAP 56–70、CharGEN 358.8 等；BCP38 建议）
68. https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211 — CISA TA14-013A（monlist、CVE-2013-5211、ntpd < 4.2.7、600 客户端）
69. https://attack.mitre.org/techniques/T1498/002/ — MITRE ATT&CK T1498.002 Reflection Amplification（Memcached 最高 51,200×）
70. https://attack.mitre.org/techniques/T1498/001/ — T1498.001 Direct Network Flood（对照，未单独抓取）
71. https://www.rfc-editor.org/info/rfc8482/ — RFC 8482：ANY 查询的最小化响应（2019-01）
72. https://www.rfc-editor.org/info/bcp38/ — BCP 38 / RFC 2827：Network Ingress Filtering（源地址伪造防护）
73. https://datatracker.ietf.org/doc/rfc4987/ — RFC 4987：TCP SYN Flooding Attacks and Common Mitigations（搜索摘要核验）
74. https://datatracker.ietf.org/meeting/118/materials/slides-118-ufmrg-http2-rapid-reset — IETF 118 UFM RG：CVE-2023-44487 / HTTP/2 Rapid Reset（Cloudflare 观测 >2 亿 RPS）
75. https://www.cert.europa.eu/static/SecurityAdvisories/2023/CERT-EU-SA2023-074.pdf — CERT-EU SA2023-074：HTTP/2 Rapid Reset
76. https://kb.cert.org/vuls/id/421644 — CERT/CC VU#421644：HTTP/2 CONTINUATION 帧 DoS（含 CVE-2024-27316）
77. https://www.usenix.org/sites/default/files/conference/protected-files/woot25_slides_chen.pdf — WOOT'25 FUZZVPN slides：旧 OpenVPN hard-reset 洪泛在 UDP 模式已修补（搜索摘要，未读全文）
78. https://blog.cloudflare.com/memcrashed-major-amplification-attacks-from-port-11211/ — Cloudflare "Memcrashed"（Memcached 放大，2018；页面抓取被导航截断，数值以 CISA/MITRE 为准）
79. https://repos.ecosyste.ms/hosts/GitHub/topics/dos?order=desc&sort=stargazers_count — 生态元数据（搜索摘要，用于发现候选仓库）

### 6.3 本仓代码（对照）

80. [README.md](../../README.md) — stress 工具与向量说明（L144）
81. [cmd/stress/main.go](../../cmd/stress/main.go) — CLI flag 与 JSON 输出
82. [internal/stress/vectors.go](../../internal/stress/vectors.go) — 向量 dispatch、上限、HTTP/UDP/TCP/Slowloris、速率限制、Scope 目标解析
83. [internal/stress/stress.go](../../internal/stress/stress.go) — HTTP 引擎、重定向 Scope 复检、随机头
84. [internal/stress/protocol_floods.go](../../internal/stress/protocol_floods.go) — teamspeak/raknet/openvpn/vse 固定包与 1472B 上限
85. [internal/stress/dnsq.go](../../internal/stress/dnsq.go) — 随机子域 DNS 查询洪泛
86. [internal/stress/syn_linux.go](../../internal/stress/syn_linux.go)、[syn_other.go](../../internal/stress/syn_other.go) — Linux raw SYN 与校验和；非 Linux stub
87. [mirai/mirai/bot/attack.c](../../mirai/mirai/bot/attack.c)、[attack.h](../../mirai/mirai/bot/attack.h)、[attack_udp.c](../../mirai/mirai/bot/attack_udp.c)、[attack_tcp.c](../../mirai/mirai/bot/attack_tcp.c)、[attack_app.c](../../mirai/mirai/bot/attack_app.c)、[attack_gre.c](../../mirai/mirai/bot/attack_gre.c) — 本地 Mirai 攻击原语与伪造源选项
88. [mirai/mirai/cnc/attack.go](../../mirai/mirai/cnc/attack.go) — 向量名表（udp/vse/dns/syn/ack/stomp/greip/greeth/udpplain/http）
89. [docs/ATTACK-COVERAGE.md](../ATTACK-COVERAGE.md) — 现有 ATT&CK 映射

---

*本报告为离线调研文档，不含可执行的攻击脚本或载荷；所有元数据以 2026-12-31 的公开页面为准，后续变动请重新核验。*
