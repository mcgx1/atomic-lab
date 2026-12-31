# GitHub C2 / Botnet 框架与 P2P 传输调研

> 日期：2026-12-31  
> 对象：GitHub 上公开托管的 C2 / botnet 框架与传输实验；同时对照 `atomic-lab-main` 现有 TLS/ATM2 与 ToxNetV2 sidecar 集成。  
> 只读范围：本报告只做公开资料、GitHub 元数据、README/设计文档与少量源码片段的静态核验；**未编译、未运行、未做动态分析、未复现攻击流量**。  
> 证据口径：`核验` 指直接读到 README、源码片段或 GitHub/镜像元数据；`文档称` 指仓库自己的声明但本报告未独立验证；`未验证/推断` 会在文中标明。

## 0. 结论摘要

1. **ToxNetV2 谱系：直接可核验的上游是 `Sewer2K/ToxNetV2`。** 本地 `third_party/README.md` 记录的正是该仓库的 `eae1e732...`（2026-04-09）。`0x4meliorate/toxnet` 是 2022 年就存在的同名早期项目，但当前 GitHub 返回 404；OSSF/deps.dev 最后索引到 `87698e8`（2026-08-24）。两者主题和 README 叙事相近，但没有可核验的 git 父关系，不能把后者写成前者的直接代码祖先。
2. **“去中心化”标签普遍被过度使用。** ToxNetV2 的 C2 是所有 bot 的中央中继，DHT 只负责 Tox 寻址；Hydra 有中央 CNC master；AXIS 有可选中央 C&C 和 `seeder`。真正把 operator 与 implant 做成对等节点的是 ArachneC2、SkoveNet、Novix 这类 libp2p 项目。
3. **本报告目录中，ArachneC2 是相对最完整、最值得研究的开放式 P2P C2**（486★，GPLv3，libp2p DHT/GossipSub、protobuf、Ed25519 签名、直连多路复用流）。SkoveNet 代码/测试活跃但设计文档与 README 已出现漂移；Novix 是很小的 libp2p + DHT 原型；Hydra 和 AXIS 是 2026 年功能堆得很满、但安全实践很差的 botnet 项目。
4. **中央式 botnet 仍然最成熟。** BYOB 约 9.5k★、2026-12-10 仍在推送，SQLite 持久化会话、Web/Console 双控制台、模块化远程导入；VisionC2 有 TUI/Web/Tor/Telnet、RBAC、caps 过滤和较完整更新日志，但其认证算法在 README 与设计文档中互相矛盾。
5. **Tox 适合做 C2 侧可选管理入口，不适合作为 Agent 主数据面。** Atomic 现有“TLS 1.3 + SPKI pin + ATM2 + 租约任务 + SQLite 账本，Tox 仅承载管理员短命令”的组合，在可核验仓库中明显强于 ToxNetV2、Novix、Hydra 等直接暴露命令通道的实现。
6. **Atomic 当前最值得补的不是新传输，而是边界与运维语义**：Tox 管理员 RBAC、每管理员限流、变更命令强制信封 ID、服务端任务级 Scope/策略校验、Tox 引导节点实验室化。这些是 P0/P1，不需要引入 libtoxcore 到 Agent，也不建议换掉 ATM2。
7. **P2P/DHT/Tox/DNS/区块链都没有“免费”的离线队列。** 它们能改变故障域或规避入口封禁，但普遍没有持久任务账本；中央 SQLite 仍是 Atomic 最强的基础。真正要借鉴的是“签名 + 幂等 + 可验证生成器”的工程方法，而非把消息网当成任务数据库。

---

## 1. 范围、方法与局限

### 1.1 范围

- 对象限定为 GitHub 上公开的 C2/botnet 框架、P2P C2、对等网络传输实验与和本题直接相关的真实样本/研究仓库。
- 重点：botnet 与 P2P C2；中央 TCP/HTTP(S)/IRC、Tox、DHT/Kademlia、BitTorrent Mainline DHT、Tor、DNS 隧道、区块链 dead-drop、操作台与任务架构。
- 不把 Cobalt Strike、Sliver、Havoc 等商业/通用红队 C2 当作目录主体；仅在概念对照时提及（Arachne 的 README 自称受 Sliver 启发；BYOB 作为开源 botnet/post-exploit 框架保留在目录中）。

### 1.2 方法

- `web_search` 检索：`site:github.com P2P botnet C2`、`github toxcore botnet C2`、`github DHT botnet`、`github IRC botnet C2`、`github botnet panel Go`、`github decentralized C2`、`site:github.com "Kademlia" "C2" botnet`、`site:github.com "DNS tunnel" "C2"`、`site:github.com "blockchain" "C2"` 等。
- `web_fetch` 抓取 GitHub 仓库页/API、jsDelivr 镜像的 README、ungh.cc 的仓库元数据、deps.dev 的历史项目快照；对关键项目读取了源码/设计文档片段（Novix、SkoveNet、ArachneC2、VisionC2、ToxNetV2 及其前身分叉）。
- 星标/ Fork / 最后推送时间主要来自 ungh.cc 镜像；ToxNetV2 与 0x4meliorate 另由 GitHub API、deps.dev 交叉核对。GitHub API 在调研中触发未认证限流，之后以镜像为主；表格均标明“核验”。
- 本地对照文件：`docs/TOXNET-V2-INTEGRATION.md`、`internal/toxnet/README.md`、`docs/ARCHITECTURE.md`、`docs/PROTOCOL.md`、`integrations/toxnetv2/README.md`、`docs/TOXNET-V2-RESEARCH.md`。

### 1.3 局限与注意事项

- 这类仓库普遍是 PoC、恶意软件镜像、课程项目或快速堆功能的实验，**星标高不等于质量或安全**。
- 很多 README 存在过度营销、版本漂移或自相矛盾；本报告只把“读到的文档/代码”作为证据，不把它们当成已被独立验证的事实。
- 本报告没有检查所有分支、所有历史提交和第三方依赖漏洞；表中“成熟度”是工程判断，不是审计结论。
- `0x4meliorate/toxnet` 当前不可访问；其后续 README 的新功能（SQLite 控制台、纯 Go 重写等）只来自搜索引擎索引片段，标记为未核验。
- 星标/推送日期会变；本报告是 2026-12-31 的截面。

---

## 2. 分类与读表说明

- **中央 TCP/HTTP(S)**：bot 反向连接中心，中心掌握会话；可叠加 TLS、Token、SQLite。
- **IRC**：用现成 IRC 服务器/频道作为消息总线；协议简单但通常缺应用层认证与加密。
- **Tox**：DHT 寻址 + 好友 1:1 消息；天然 E2EE，但单条消息仅 1372 字节，且好友消息不是离线任务队列。
- **P2P mesh / libp2p**：节点间直接流、DHT/GossipSub 发现；无中心服务器，但存在 bootstrap/relay、Sybil/eclipse、元数据与可达性问题。
- **BitTorrent Mainline DHT / gossip**：把命令或文件混入 DHT/tracker 或 UDP gossip；高可用但高可见、低可靠。
- **Tor**：隐藏服务保护 C2 入口位置；不解决应用层认证、审计与幂等。
- **DNS 隧道**：利用 DNS 查询/TXT 响应；适合严格出站环境，但吞吐低、元数据暴露强。
- **区块链/dead-drop**：合约/交易作为不可变存储或指针；公开、不可撤回、延迟高、成本高，通常不是交互式任务信道。

表中 `★/Fork` 为 2026-12-31 左右抓取值；`最后活动` 使用仓库 `pushed_at`，不是 `updated_at`（后者可能只是 star 等元数据变化）[^16]。`docs` 中的行号指本仓库工作树。

---

## 3. 仓库目录（15 项）

### 3.1 基础信息、架构与操作者模型

| # | 仓库（GitHub） | 语言 | 最后活动（核验） | ★ / Fork | 架构 | 操作者模型 |
|---:|---|---|---|---:|---|---|
| 1 | [0x4meliorate/toxnet](https://github.com/0x4meliorate/toxnet) | Go（C2）+ C（payload，旧版） | 当前 404；OSSF/deps 快照 2026-08-24（commit `87698e8`） | 191 / 30（快照） | Tox DHT/好友消息；旧版 Go C2 中继到 C payload | 管理员用 qTox 标准客户端；C2 校验管理员公钥后转发；新版索引称有 SQLite 控制台（未核验） |
| 2 | [Sewer2K/ToxNetV2](https://github.com/Sewer2K/ToxNetV2) | C（GitHub 统计）；Go C2 + C payload | 2026-04-09 | 36 / 10 | Tox DHT + 好友消息；C2 作为中央中继 | Tox 客户端管理员 → C2 公钥前缀匹配 → bot；自动接受好友请求 |
| 3 | ToxNetV2 分叉群（12 个；代表 [Meresye](https://github.com/Meresye/ToxNetV2)、[testitok](https://github.com/testitok/ToxNetV2)；[全部 forks](https://github.com/Sewer2K/ToxNetV2/forks)） | 继承上游 C/Go | 全部 `pushed_at` 为 2026-04-09（与上游同一提交日） | 每个 0–1 / 0 | 同上游 | 同上游；未见新增安全模型 |
| 4 | [Isske/Novix](https://github.com/Isske/Novix) | Go | 2025-06-02 | 0 / 1 | libp2p Kademlia DHT + GossipSub 主题 `n0vix` | controller 生成 RSA-2048 密钥并签名广播；bot 内嵌 controller 公钥 + 硬编码 `MASTERPEER`；SQLite 命令表 |
| 5 | [skoveit/skovenet](https://github.com/skoveit/skovenet) | Go | 2026-12-18 | 37 / 6 | libp2p P2P mesh；mDNS/引导、flood 路由，TTL=10、每节点最多 5 peers | 本地 `controller` → IPC → `agent`；任一持有私钥的节点可 `sign` 后发命令 |
| 6 | [portbuster1337/ArachneC2](https://github.com/portbuster1337/ArachneC2) | Go | 2026-06-16 | 486 / 70 | libp2p DHT 发现 + GossipSub 回退 + 直连多路复用流；operator 与 implant 对等 | operator 私钥为根；implant 构建时嵌入 operator 公钥；本地 operator CLI |
| 7 | [hoangtuvungcao/hydra_botnet_p2p](https://github.com/hoangtuvungcao/hydra_botnet_p2p) | Go（CNC/tracker）+ C（bot）+ Python（测试） | 2026-11-16 | 0 / 0 | CNC master + UDP P2P gossip mesh + BitTorrent Mainline DHT / BEP15 tracker + Rendezvous(STUN 风格) | CNC Web HUD/Telnet/REST；Swarm InfoHash/密钥；bot 用 Ed25519 命令签名 |
| 8 | [nyzxor/AXIS-Mirai](https://github.com/nyzxor/AXIS-Mirai)（分叉变体：[testitok/AXIS-C2](https://github.com/testitok/AXIS-C2)） | C（bot）+ Go（C2/seeder/relay） | 2026-04-01 | 0 / 3 | 自定义 UDP 49152 命令 + 49153 文件分块 P2P；可选中央 TLS C&C / Tor；seed peers | relay/CNC/TUI + Telnet；P2P 命令走 UDP；默认口令风险 |
| 9 | [zer0crypt02/Net-C2](https://github.com/zer0crypt02/Net-C2) | Python | 2026-03-01 | 25 / 5 | 中央 TCP 8080 + LAN/UDP P2P 兜底 + Tor + DNS TXT 隧道；Flask/SocketIO 面板 | 中央 `Server.py` + Web 面板 + MCP；bot 通过环境变量指定 C2 |
| 10 | [0xNakah/DNSlipstream](https://github.com/0xNakah/DNSlipstream) | Python | 2026-05-09 | 0 / 0 | DNS TXT 查询/响应承载反向 shell；中心权威 DNS 服务器 | 服务端多会话 CLI；客户端 shell；双方预共享 32-byte key |
| 11 | [SAAITAAMAA/EtherHiding](https://github.com/SAAITAAMAA/EtherHiding) | Rust（client）+ Solidity（contract） | 2025-05-24 | 11 / 1 | 以太坊智能合约存储 + JSON-RPC 读取；非交互式 payload 通道 | 合约部署者写入；Rust 客户端读合约并执行 shellcode；无操作员会话 |
| 12 | [jpdias/botnet-lab](https://github.com/jpdias/botnet-lab) | Python 2.7 | 2020-06-30（README 明确不再维护） | 145 / 39 | IRC（IRCD-Hybrid）+ 专用 IRC 客户端；中心 IRC server/频道 | bot herder 用 IRC 客户端发消息；bots 连接同频道并执行 |
| 13 | [vmeono/botnet-IRC](https://github.com/vmeono/botnet-IRC) | Go | 2026-01-24 | 0 / 0 | IRC（端口 6667）中心 C2；Windows 服务 | 操作员在频道发送 `:jp` 命令；客户端按国家码/哈希过滤；无签名认证 |
| 14 | [Syn2Much/VisionC2](https://github.com/Syn2Much/VisionC2) | Go | 2026-04-21 | 50 / 16 | 中央 TLS 443 + Tor hidden service 管理面 + SOCKS relay；TUI/Telnet/Web 三界面 | owner/admin/operator/viewer RBAC；bot 在 REGISTER 上报 caps；不同界面共享 `users.json` |
| 15 | [malwaredllc/byob](https://github.com/malwaredllc/byob) | Python | 2026-12-10 | 9,522 / 2,132 | 中央反向 TCP C2 + Web GUI/Console；SQLite 持久化；模块远程导入 | 操作员用 Web/Console；每客户端反向 shell；payload generator 多平台 |

### 3.2 协议、安全、能力与成熟度

| # | 协议 / 加密 / 认证（文档与代码观察） | 能力（任务 / 文件 / 代理 / 持久化等） | 限制、离线与重放 | 成熟度与主要风险 |
|---:|---|---|---|---|
| 1 | Tox E2EE；旧版分叉 README 明确 `go-toxcore-c` C2 + `c-toxcore` C payload；旧版管理员为公钥匹配；新版索引称 SQLite 活动日志（未核验） | 旧版：C2 中继、命令、文件传输；新版索引称 operator console、Shells/People 分组、搜索排序、活动日志 | Tox 好友消息 1372B；无任务 ID/幂等/离线队列证据；重放保护未见；当前源码不可得 | 历史项目/已下线，不能再复现；与 Sewer2K 的直接代码关系未证实 |
| 2 | Tox 好友消息 E2EE；管理员 64 hex **前缀匹配**；普通好友请求无条件接受；空白分隔纯文本命令；C2 中央转发 | `list/stats/exec/mass/masslinux/masswin`、20+ flood 命令、C 持久化、自复制、预编译 payload；未见文件/代理/通用任务 ID | 单条 1372B；无回执/幂等/租约/重放；Tox 无离线队列；C2 离线则管理失联；捆绑 `toxcore 0.2.22`（本地审计标记受 GHSA-42vg-9mg3-399f 影响） | 研究 PoC/中低；2026-04 后无推送；README 的“真正去中心化/完全匿名”与代码架构不符；根目录无 LICENSE 文件 |
| 3 | 同上游；README/代码未显示新增协议或认证 | 同上游 | 同上游 | 静态镜像/克隆；不是独立维护分支，不应作为独立安全评估对象 |
| 4 | libp2p Kademlia DHT + GossipSub；RSA-2048 PKCS#1v1.5/SHA-256 对命令 JSON 签名；bot 内嵌 controller 公钥；libp2p 默认传输安全（未逐项核验） | controller 发布 `ddos`、`stop`、`kill`、`brute` 等命令；bot SQLite 记录 `commandID`；**无文件/代理/持久化证据** | 命令去重靠 SQLite `commandID`；未见时间戳/过期窗口校验；GossipSub 在线传播；无消息大小/离线队列说明 | 早期 boilerplate（2025-06）；0★；无测试；信任锚硬编码在 bot 源码，换钥需重编译 |
| 5 | libp2p Ed25519 PeerID；Noise/TLS 传输；自定义 `/mesh-c2/1.0.0` JSON；`Message` 有 `SignWithKey`/`VerifySignature`；README 称命令签名，但 `DESIGN.md` 仍称“当前未签名/无操作员认证”（漂移） | shell exec、ls/cd/pwd/ps、download/upload、`radar`、拓扑图、MCP；`sgen` 生成器 | TTL=10、最多 5 peers、flood 路由（文档自述 1000+ 节点延迟 5–10s）；无离线队列；签名是否在所有路径强制校验未逐一审计 | 活跃（2026-12）、有 CI/集成测试/验证脚本；中等成熟度；文档漂移、NAT/Tor 引导仍是已知难题 |
| 6 | libp2p DHT + GossipSub（回退）+ 直连多路复用流；Ed25519 签名 + NaCl box；operator 公钥嵌入 implant；Protobuf 信封；传输层 Noise/TLS（README/安全文档称） | `exec/ls/ps/cd/pwd`、交互 shell、`portfwd`、`upload/download`、Socks 流、cover traffic、DHT 发现；**无持久化/自复制** | 文档未给统一消息大小限制；DHT 在线发现、无离线队列；信封 ID/签名存在，重放窗口与过期校验未核验 | 较成熟 P2P C2（486★，GPLv3）；文档齐全；身份描述 README 与 protocol-spec 有出入（embedded keypair vs 首次运行 ephemeral）；不是传统 botnet |
| 7 | BitTorrent Mainline DHT KRPC + BEP15 trackers + 自建 Rendezvous；Ed25519 签名 + ChaCha20 + CRC32；Swarm InfoHash/Magic Header；CNC Web/Telnet key | Web HUD/Telnet/REST/SSE、攻击编排、shell、P2P gossip、双进程 watchdog、攻击向量（文档列 21 个方法文件，另称 17 个向量，口径不一致）；多架构 C bot | gossip seen-ID 环形数组 256 + TTL；无持久离线队列；密钥静态嵌入；README 称 13/13 测试与 100% NAT 成功（未复核）；Telnet 文档默认 `admin/admin` | 2026 新项目；文档非常详尽但风险高：仓库提交 `keys/master.sec`、`secret.key`、`swarm.key`，公网 DHT/trackers，默认凭据；成熟度低 |
| 8 | UDP 49152 自定义命令（PING/PONG/PEERS/ATTACK/KILL）+ 49153 文件块；**明文无签名**；可选中央 TLS 443/管理 6969/API 3779；Tor C&C 可选 | 攻击（原仓库 v2.0 文档列 13 种；分叉 v3.0 列 24 种）、20+ 自复制扫描器、Telnet/SSH 凭据扫描、P2P 二进制种子分发、relay/seeder、killer | 4KB 分块、最多 256 块；无离线队列；无认证/重放保护；默认 `admin123` 等口令需手工改 | 2026 新 botnet；README 写 Production Ready，但仓库描述称 WIP，v2/v3 文档/分叉版本不一致；无 LICENSE 文件 |
| 9 | 中央 TCP 8080；README 称 AES-256-CBC、自动密钥生成、4 层加密；身份认证/密钥交换/重放细节未说明（未验证）；P2P LAN UDP 55555；Tor；DNS TXT 200 字符分块 | 命令/广播、上传下载、keylogger、剪贴板、Cookie、截图、DDoS、网络扫描、MCP、Flask 面板 | DNS 30s 轮询；P2P 在 C2 断开 5s 后启用；消息大小/离线队列未说明；AES-CBC 未见 MAC/重放说明（风险推断） | 活跃 PoC（25★）；RAT+botnet 混合；加密/认证说明不足；README 同时写“MIT”与“禁止复制”，许可证自相矛盾 |
| 10 | DNS TXT 查询/响应；XSalsa20-Poly1305（共享 32-byte key）；Protobuf；分片；AEAD tag 认证；无前向保密/密钥轮换说明 | 交互式反向 shell、多会话、每 30s 会话落盘、独立二进制；无文件传输/代理 | DNS 查询名/TXT 分片；30s 会话超时；无每命令 ID/时间窗/重放说明（未核验）；静态 PSK；需受控 NS 域 | 研究型实现（0★）；结构清晰，适合做 DNS 传输对照；不适合作为默认 C2 |
| 11 | 以太坊合约存储 shellcode，Rust 通过 JSON-RPC 读取并执行；公链公开，无加密/认证/会话/任务回传 | 仅 payload 获取/执行（Windows）；无任务队列、文件/代理/持久化 | 合约/tx 大小受 gas/区块限制；需 RPC；无命令序列/回执；payload 公开不可撤回 | 概念 PoC（11★）；证明链上 dead-drop/存储可行；不是交互 C2 |
| 12 | IRC（IRCD-Hybrid）频道广播；bot 回传用 RSA 公钥加密；命令通道认证/签名/重放未在 README 说明；Python 2.7 | README 列 DDoS、spam（Mandrill API）、截图/摄像头（Imgur API）、命令/文件模块等 | IRC 频道在线才收到命令；无离线队列；RSA 仅保护回传；Python 2.7 依赖大多已不可安装 | 学术实验/教程（145★，MIT，2017 DOI）；2020 后明确不维护；仅作架构对照 |
| 13 | IRC 端口 6667（明文，未见 TLS）；硬编码 `192.168.1.5/6`、频道 `#chanel_love`；命令前缀 `:jp`；昵称 `CL-CC-HASH`；无签名/加密/重放说明 | Windows 服务安装/自删、`cmd` 白名单（ipconfig/netstat/printui/netsh/msiexec）、`installapp`（exe/msi）、`setdns`、`whosts`、`renewapp` | IRC 在线；无离线队列；无认证/重放（推断）；固定 IP/频道需改代码；无代理 | 小型 PoC（0★，2026）；Windows 持久化和远程命令齐全；明文 IRC/固定地址是典型反模式 |
| 14 | 中央 TLS 443（README 称 TLS 1.3；ARCHITECTURE 写 min 1.2/max 1.3）；认证 README 称 HMAC，ARCHITECTURE 写 `MD5(challenge+syncToken+challenge)`；每 campaign syncToken/buildTag；Tor hidden service 管理面；RBAC | shell/文件（10MB 限制）/persist/自毁、DDoS、SOCKS5 backconnect、relay、攻击编排、任务队列、`caps`（ATK/SOCKS）过滤 | 在线 TLS 长连；REGISTER 带 caps；无离线任务队列证据；challenge 唯一但 replay 细节未核验；文件 10MB 限制 | 较完整、2026 活跃（50★）；操作界面/RBAC/caps 值得借鉴；认证文档不一致，混淆配置不等于协议安全 |
| 15 | 中央反向 TCP；README/core 称 Diffie-Hellman IKE + AES-256；core 提供 AES-256-OCB/CBC/XOR-128 三种模式（默认/协商未核验）；payload stager 256-bit key（README 称） | Web GUI/Console、SQLite 持久客户端、反向 shell、远程 import 模块、持久化/键盘记录/截屏/文件/进程等多模块、payload generator | 断线后 SQLite 可恢复会话；未见离线任务队列/重放保护核验；XOR-128 fallback 若被选用则弱；README 将 Remote Import Encryption 列为 TODO（实现程度未核验） | 高星（9.5k★）、活跃（2026-12）；成熟 Python C2/post-exploit 框架；GPL；非 P2P；README 的“零落盘/免杀”等措辞需以源码为准 |

### 3.3 关键分组解读

#### 3.3.1 Tox 系：ToxNet（0x4meliorate）、ToxNetV2 与分叉

- **`0x4meliorate/toxnet`（2022 起）**：2026-12-31 访问返回 404；OSSF/deps.dev 快照显示 191★/30 Fork、无 LICENSE 文件、最后索引 commit `87698e8`（2026-08-24，近 90 天无活动）；Go 模块代理可见 `v0.0.0-20220822102755-517cb74dc441` 伪版本[^1][^2]。存活的同源 README 副本 `testitok/toxnet`、`doop23/toxnet` 显示旧版结构：`Go C2（go-toxcore-c） + C payload（c-toxcore）`，操作员用 qTox，C2 是中继，支持 Linux/Windows payload。`testitok/toxnet` 的文件树包含 `external_libraries/` 里的预编译 libtox/ libsodium、`net/admin.go`、`net/init.go`、`payloads/linux.go` 等，无测试目录。新版 README 索引片段还提到 SQLite 活动日志、Shells/People 分组和“纯 Go 重写 Tox 子集”，但源码已不可得，**这些只能标记为未核验**[^5]。
- **`Sewer2K/ToxNetV2`（2026-04-08 创建）**：GitHub 元数据 `fork=false`，本地快照记录上游为 `eae1e732...`（2026-04-09）。其交付物是 C2（Go）+ C payload 生成器 + 预编译 bot；README 明确写“C2 作为 operator 与 botnet 之间的 relay”，因此 **它不是无中心 C2**。本地审计已指出：管理员公钥前缀匹配、自动接受好友请求、普通好友可伪造回包、纯文本命令、无任务 ID/回执、C 侧持久化/自复制、`toxcore 0.2.22` 安全基线过旧[^3][^6]。
- **分叉群**：GitHub forks API 返回 12 个分叉（仓库 `forks_count` 字段为 10，存在计数/缓存差异），包括 `Meresye`、`Fly3417`、`tylerdden`、`vamyroge`、`giovannyajj-jpg`、`wackymaker`、`syh5127807`、`ToDyNh0`、`cortexc0de`、`mohrezdvlpr`、`2nq`、`testitok`；全部 `pushed_at` 与上游 `eae1e732...` 的 2026-04-09 相同，星标 0 或 1，未见独立提交[^4]。它们应视为静态镜像，不应把其中某个分叉当成“更新的安全版本”。

**关系判断**：可核验的直接谱系只有“本地快照 ← Sewer2K/ToxNetV2”。`0x4meliorate/toxnet` 与 ToxNetV2 存在同名、同主题和高度相似的 README 叙事，但当前没有 fork/parent 证据；更稳妥的写法是“早期同名项目/可能的思路前身”，而不是“直接上游”。

#### 3.3.2 P2P / DHT / libp2p

- **Novix**：代码显示 DHT + GossipSub，不是抽象“DHT 广告”概念；controller 用 RSA-2048 对 JSON 命令签名，client 内嵌公钥验证，SQLite 以 `commandID` 去重[^7]。优点是已覆盖签名与去重；缺点是硬编码 `MASTERPEER`/公钥、无时间窗/过期语义、无文件/代理、无测试，属于 2025 年早期原型。
- **SkoveNet**：`pkg/signing`、`pkg/protocol/message.go` 已实现 Ed25519 签名与 `VerifySignature`，但 `DESIGN.md` 还停留在“messages are currently not cryptographically signed / no operator authentication”的旧设计状态；README 则宣称 operator 凭密钥、签名命令。这是典型的**文档漂移**，不能只凭 README 宣称就认定所有路径都强制校验[^8]。工程上值得学习的是包划分、生成器 `sgen`、CI 工作流、loopback mesh 测试和 `make verify`；不应照搬其 5-peer flood 拓扑到大规模 bot 管理。
- **ArachneC2**：唯一在本目录中把 DHT 发现、GossipSub 回退、直连流、交互 shell、端口转发、SOCKS 流、cover traffic 组合得较完整的 libp2p C2。协议文档给出 protobuf `Envelope`（ID/Type/Data/Signature/SenderKey）和直连协议 ID（`/bc/1.0.0`、`/x/sh/1.0.0` 等），安全模型明确 operator 私钥为根、implant 嵌入 operator 公钥；同时 README 与 protocol-spec 对 implant 身份是“每 build 嵌入 keypair”还是“首运行 ephemeral”表述不一致，需以代码复核[^9]。
- **Hydra**：架构覆盖最“全”（DHT + BEP15 tracker + Rendezvous + gossip + UPnP/NAT-PMP），文件树中确实存在 `bot/`、`cnc/`、`tracker/`、`test/`、`Docker/`；但 README 自己展示并提交了 `keys/master.sec`、`keys/secret.key`、`keys/swarm.key` 及对应密钥值，Telnet 文档写 `admin/admin`，且“13/13 PASS / 100% NAT”无独立复现。它适合作为“级联引导/seen-ID gossip”的设计素材，不适合作为安全实现参考[^10]。
- **AXIS-Mirai / AXIS-C2**：真正有“P2P 文件种子分发”的 botnet 实现；UDP 49153 按 4KB 块提供所有架构二进制，bot 同时是 seeder；但 P2P 命令与文件协议没有认证/签名，README 直接要求修改默认口令；仓库描述称 WIP，而 README 写 Production Ready。仅可作为“自举/文件分发”研究样本，绝不是可复用安全代码[^11]。

#### 3.3.3 中央 C2 / 多协议 / IRC

- **VisionC2**：工程化程度较高。README/CHANGELOG 显示有模块化构建标签（`withattacks`/`withsocks`）、REGISTER `caps`、按 caps 过滤广播、RBAC、任务队列、TUI/Web/Tor/Telnet 三界面、SOCKS backconnect；这些产品化细节值得借鉴。但认证说明冲突严重：README 写“HMAC challenge-response”，`Docs/ARCHITECTURE.md` 写 `Base64(MD5(challenge + syncToken + challenge))`，且用“6 层 C2 地址编码 + 函数名混淆”当作安全增强。应把它当“操作台与能力协商的设计参考”，而不是密码学实现参考[^12]。
- **BYOB**：目录中星标最高、维护最活跃的完整开源 botnet/post-exploit 框架。README/文件结构显示 server/client/core/modules/web-gui 分层，SQLite 持久化，远程 import 模块；但 README 仍将“Remote Import Encryption”列为 TODO（是否已部分实现未核验）。非 P2P，适合作为“模块化/会话持久化/操作台”的成熟对照[^13]。
- **Net-C2**：把 TCP、LAN P2P、Tor、DNS TXT 全部塞进一个 Python 仓库；README 自述 P2P 曾经很弱、后来加强，但无认证/重放的具体设计；AES-256-CBC 需要额外 MAC/密钥交换才能称为安全通道。适合作为“多通道 fallback 的负面清单”，不建议直接参考其加密代码[^14]。
- **IRC**：`jpdias/botnet-lab` 是 2015–2020 年的教学实验（MIT、DOI、明确不再维护），架构是经典“IRC 服务器 + bot herder 专用客户端 + bots 同频道”，README 仅说明 bot→herder 回传用 RSA 公钥加密，没有命令签名/频道认证/重放保护。`vmeono/botnet-IRC` 是 2026 年的 Windows IRC 远程管理实现，带服务安装、命令白名单、自更新和 `installapp`，但硬编码本地 IP/频道且明文 IRC，无认证。两者说明 IRC C2 的核心问题不是“能不能发命令”，而是“谁能在频道里发命令、如何防重放、如何隐藏元数据”。

#### 3.3.4 DNS 与区块链实验

- **DNSlipstream**：名称与实现一致，使用 DNS TXT 查询/响应 + XSalsa20-Poly1305 预共享密钥 + Protobuf 分片；有会话持久化（30s 落盘）和多会话 CLI。它没有说明密钥轮换/前向保密，也没有每命令 ID/时间窗；“AEAD 认证”只能证明报文未被篡改，不能自动提供抗重放和操作者授权[^15]。
- **EtherHiding**：把 shellcode 存进以太坊合约，Rust 客户端从 JSON-RPC 读出并执行；它只演示“不可变 payload 获取”，没有任务下发、回执、会话或操作员模型。把它称为 C2 会夸大其能力。
- **补充核验（不入主表）**：
  - `MoMhaidat05/EdgeStealth-C2`：2026-10-17 推送，1★；学术 PoC，C++ agent + Python controller，DNS 风格 UDP、ECC 握手、AES-GCM、带认证分片/重传（README 称；未运行）。
  - `Haitham8888/ashlNc-backdoor`：2026-06 的样本分析仓库，记录 Node.js 后门用 **Solana 区块链 memo + Kademlia DHT + Socket.IO** 做去中心化 C2（安全公告/GHSA 称；未独立复核）。
  - `rr-research/polinrider-analysis`：2026-05 的样本分析，记录 **TRON → Aptos → BSC** 三层指针/数据链（分析报告称；非框架仓库）。
  - `zarkones/XENA`：Go 中央 C2、Web/TUI/Desktop UI、HTTP 客户端库；405★，最后推送 2025-04-26；属于通用红队 C2，仅作中央式 Go C2 的规模/成熟度参照。
  - `envyiu/botnet`：Python 小型 P2P 模拟，UDP 9999 + Ed25519 签名 + version check + HTTP flood，0★；说明了“签名 + 版本去重”的最小组合，但没有时间窗/持久账本。
  - `ALLann123/BotNet`：2025-01、0★、仓库仅极小 IRC demo；README 声称 IRC/Slack/GitHub/Discord 多通道，实际可见内容主要展示 IRC 植入与多僵尸，不能当作多通道实现已完成的证据。
  - `adampshaw/Command-and-Control-C2-Infrastructure-Simulation`：2026-04、0★；Python 双协议（TCP/IRC）+ SHA-256 MAC + unique nonce，理念上比多数 IRC demo 更重视认证/重放，但仅 PoC。
  - `aaron-hobdy/kaiten`：2024-03、1★；经典 KAITEN/TSUNAMI IRC bot 的 Docker 实验镜像（C 源码 + Alpine 容器），适合研究 IRC bot 的命令语法与持久化，不适合作为现代安全设计。
  - `dntaskmehow/MARABUSE`：2026-11、0★；README 自述为 Marimo RCE + NKAbuse 区块链 botnet 的复现/利用框架；涉及漏洞利用与恶意代码，本报告只记录其存在与主题，不将其作为架构参考。

---

## 4. 传输与安全对比

### 4.1 韧性、引导、NAT、身份、前向保密、元数据

| 传输模型 | 韧性与故障域 | 引导与 NAT | 身份 / 认证 | 前向保密 | 元数据泄漏 |
|---|---|---|---|---|---|
| 中央 TLS/HTTP(S) | 单 C2 是单点；多 endpoint/DNS 只能缓解；C2 被控即全局失守 | 配置 IP/域名；bot 反向出站，NAT 友好；C2 需公网入口 | TLS 服务端证书/SPKI pin；API token/HMAC；应用层必须拒绝未授权任务 | TLS 1.3 通常有；应用层另算 | C2 IP/域名、SNI、连接时序/流量；中心可见全部会话 |
| 中央自定义 TCP | 单点；端口/协议特征明显；封 IP/端口即断 | 硬编码 `host:port`；反向连接；NAT 友好 | 常见共享 token/挑战；弱实现会用 MD5/明文（VisionC2 文档、vmeono） | 取决于是否 TLS/临时 DH；不是默认 | 端点、端口、长度/时序；无 TLS 时内容可见 |
| IRC | 中心 IRC server/频道；服务器或频道被封即失联 | 自建或公共 IRC；bot 出站；NAT 友好 | 频道/昵称/口令；应用层通常弱；多数无签名 | 通常否（除非 IRC TLS；上述两个仓库均未说明） | IRC 服务器/频道/昵称全可见；潜伏者可直接采集命令与回传 |
| Tox | Tox DHT 本身无中心；但 ToxNetV2 的 C2 是中继单点；C2 离线即失联 | 公共 bootstrap 或自建；UDP 打洞/TCP relay；需先交换 Tox ID 并加好友 | Curve25519 公钥/Tox ID + 好友关系；应用层鉴权需另做（前缀/自动接受是反例） | 是（Tox 建连时重新协商） | 好友可见对方 IP；DHT/TCP relay 关系可见；不保证匿名，Tor 只是外部选项 |
| libp2p P2P mesh（Arachne/Skove/Novix） | 无中心，但 bootstrap/relay/DHT 可成瓶颈；Sybil/eclipse；SkoveNet 5-peer 上限会分割网络 | bootstrap peers/relay/mDNS；hole punching/WebRTC；对称 NAT 常需 relay | Ed25519 PeerID；operator 公钥/签名；DHT 记录需验证；Novix 用 RSA 签名 | 是（libp2p Noise/TLS 1.3 流） | PeerID/IP、DHT provider/topic、连接图；公网 DHT 可枚举；cover traffic 只缓解时序 |
| BitTorrent Mainline DHT / gossip（Hydra） | 公共 DHT 高可用；命令仍依赖在线 peer/中央 CNC；Sybil/污染/冷启动 | DHT bootstrap/tracker + InfoHash；UDP hole punch/STUN；对称 NAT 需 relay | InfoHash 作为共享秘密；Ed25519 命令签名（若实现）；CNC 管理口另认证 | 通常否（静态 swarm/命令密钥）；DHT KRPC 明文 | InfoHash、peer IP、tracker/DHT 查询、时间/流量高度可见 |
| Tor | Tor 网络成熟但可被封锁/慢；隐藏服务/C2 仍需在线 | Tor 守护进程 + `.onion`；无需入站端口；受控网络需桥接 | onion 地址=服务公钥；应用层口令/RBAC 仍需 | Tor 电路有；应用层另算 | Guard/HS 可见、时序关联；Tor 使用痕迹可被 DPI 识别 |
| DNS 隧道（DNSlipstream/EdgeStealth） | 权威 DNS 是中心；域名/NS 被封即断；resolver 限速 | NS 委派 + 硬编码域；出站 53；NAT 友好 | 静态 PSK（DNSlipstream）或 ECDH+AES-GCM（EdgeStealth）；需防伪造 | 静态 PSK 否；ECDH 是否临时未核验 | 解析器/权威日志、查询名、TXT、时序；高熵子域可被检测/限速 |
| 区块链/dead-drop（EtherHiding/NKAbuse/PolinRider） | 公链可用性高；RPC 可封；不可撤回；延迟/费用高 | 合约/钱包地址 + RPC；出站 HTTPS；不需入站 | 交易签名/合约权限；payload 认证需应用层；账本公开可读 | 否（除应用层加密） | 全网公开账本、地址、调用、时间；RPC 见 IP；极高 |

### 4.2 序列化、消息上限、重放、离线队列与审计

| 传输模型 | 序列化 / 消息上限 | 重放 / 幂等 | 离线队列 | 可审计性 |
|---|---|---|---|---|
| 中央 TLS/HTTP(S) | HTTP/JSON/Protobuf/自定义；可到 MB 级；Atomic ATM2 默认 1MiB、硬上限 16MiB | TLS 防外部注入；应用层需 nonce/任务 ID；Atomic 用租约 + 任务 ID + 幂等 | C2 数据库可存（BYOB SQLite、Atomic pending assignments） | 中心日志/DB 最完整；单点可见全部；需防日志泄密 |
| 中央自定义 TCP | 长度前缀/文本/JSON；上限看实现；常无 TLV/版本协商 | 常缺失；共享挑战只认证，不是每命令幂等 | 看 server 内存/DB；多数只在线 | 中心日志；无 TLS 时内容与认证都弱 |
| IRC | 传统 IRC line 约 512B；文本/Base64；不适合大文件 | 频道消息无应用幂等；需另建命令 ID/时间窗 | IRC 在线才收到；无历史补发 | IRC server 日志 + bot 回传；中心可看全部频道 |
| Tox | 好友消息上限 1372B；文本/JSON；需应用层分片/重组 | Tox 加密但应用层仍需重放抑制；Atomic 10min/2s + 确定性任务 ID | Tox 好友消息不保证离线存储；Atomic 只在 C2 收到后写 SQLite | sidecar/router slog + `audit_log`；不记正文；本地管道是信任边界 |
| libp2p P2P（Arachne/Skove/Novix） | Protobuf/JSON；流可大但需长度前缀/分片；Skove 自定义 JSON | 签名 + 信封/命令 ID；需验证防重放；Novix SQLite commandID；Arachne 签名/ID | 无持久 store-and-forward；离线节点不可达 | operator 本地日志；分布式日志不完整；PeerID 可关联 |
| DHT/gossip（Hydra） | 自定义二进制/KRPC/JSON；UDP 分片；大小有限 | seen-ID/TTL/签名；需时间窗+持久去重；环形 256 会绕回 | 无；在线传播；DHT 记录可暂存但不保证 | 分布式；日志少；DHT/tracker 查询可被监控 |
| Tor | HTTP/WebSocket 等封装；应用协议决定；无额外小上限 | 应用层决定；Tor 不替你做幂等 | 服务端在线；可应用存队列 | 中心日志；隐藏服务降低暴露但不改变中心审计 |
| DNS 隧道 | DNS 名称约 253/255 octet、label 最多 63；TXT 分片；Base64/hex；吞吐低 | AEAD nonce/session；仍需防重放；DNSlipstream 未说明 | TXT 响应可做命令队列；30s 轮询；会话超时 | 权威 DNS 日志；第三方 resolver 可见；审计面分散 |
| 区块链 | tx calldata/合约存储；受 gas/区块限制；可大但贵；可多链指针 | 不可变但需 nonce/sequence 防重复执行；EtherHiding 无任务循环 | 可作 dead-drop 轮询；无实时性；需等待确认 | 公开可验证；无隐私；payload 永久留存 |

### 4.3 Atomic-Lab 现有实现映射

| 设计选择 | Atomic 状态 | 证据与说明 |
|---|---|---|
| 中央 TLS 1.3 Agent 网关 + SPKI pin | **已实现** | `docs/PROTOCOL.md` §2：TLS 1.3、SPKI SHA-256 pin；`docs/ARCHITECTURE.md`：TLS 1.3 + pin。 |
| ATM2 21 字节二进制帧 + 严格 JSON | **已实现** | `docs/PROTOCOL.md` §1：Magic/Version/Type/Flags/Seq/PayloadLen；严格 JSON 拒绝未知字段；默认 1MiB、硬上限 16MiB（`internal/protocol/frame.go:12-23`）。 |
| Agent 身份认证 | **已实现** | HELLO → CHALLENGE → AUTH：HMAC-SHA256 绑定 `nonce_a`、`nonce_s`、`session_id`、`agent_id`；enrollment 一次性消费；SPKI pin；**未使用客户端证书**。 |
| 能力协商 | **已实现** | `HELLO.caps` + `task_lease_v1`；Tox 路由在落库前复查 store 中的 caps；`mass` 仅派发给支持该类型的在线 Agent。 |
| 租约、TTL、取消、幂等账本 | **已实现** | `task_assignments` 状态机；过期重排；副作用任务（attack/ransom 等）不自动重试而转 `needs_reconcile`；`Idempotency-Key`/确定性任务 ID；`docs/PROTOCOL.md` Task lease 段。 |
| 离线任务队列 | **Agent 任务已实现** | C2 SQLite 保存 pending assignment，Agent 下次 `TASK_POLL`/重注册领取；但 **Tox 管理员离线时消息不会进入 C2**。 |
| Tox 仅作为 C2 侧管理入口 | **已实现，默认关闭** | `docs/TOXNET-V2-INTEGRATION.md` §1/§2：sidecar 只做 Tox DHT/好友/白名单/JSONL；`internal/toxnet` 只建任务；Agent 仍走 TLS/ATM2。 |
| Tox 好友白名单 / savedata | **已实现** | 两侧完整 64-hex 公钥 allowlist；默认拒绝；自动接受仅对白名单；savedata 0600、损坏拒绝启动；不记正文。 |
| Tox 变更命令重放/幂等 | **已实现（但见缺口）** | JSON 信封 `id` 10 分钟按 `(sender,id)` 抑制；纯文本 `(sender,text)` 2 秒抑制；确定性任务 ID 持久防重；内存缓存是每进程。 |
| ATM2 `Seq` 的重放语义 | **未明确/推断未强制** | 代码检查未发现网关按会话严格校验发送方 `Seq` 单调窗口；实际抗网络重放主要由 TLS 1.3 记录层 + 任务 ID/租约承担。建议补测试或文档说明边界。 |
| `attack` 等任务的服务端 Scope | **部分/缺口** | 现有研究已指出：`attack` 的 `allowed_cidrs` 等仍由 Agent 侧 payload 读取并构造 Scope；Tox 入口不能绕过该风险；应在 C2 建任务前按 `cfg.Lab` 复核，payload 只能缩小范围。 |
| Tox 管理员 RBAC | **未实现** | 当前 `admins` 是单一公钥白名单；任一管理员都能执行白名单内 `attack`/`ransom_*` 等任务。需要只读/操作员/管理员分级。 |
| Tox 每管理员限流/全局在途上限 | **未实现/文档未提及** | router 有 `workers`（默认 8、最大 64）、回复上限和 payload 上限，但未见按管理员 token bucket 或在途任务上限；API 侧有每 IP 20/s token bucket，不可直接复用到 Tox。 |
| 前向保密 | **TLS 已实现；Tox 由协议提供；本地管道否** | HTTP/Agent 为 TLS 1.3；Tox 按规范有前向保密；sidecar stdin/stdout JSONL 是本机受信控制面，不额外加密/认证。 |
| 元数据隐私 | **未隐藏** | Agent 连接暴露 C2 端点；Tox 管理员与 C2 互为好友可得 IP；Tox bootstrap/DHT 可见；默认不走 Tor，不宣称匿名。 |
| DHT/P2P Agent 传输、DNS、区块链、IRC | **未实现（本报告不建议默认引入）** | Atomic 的 Tox DHT 仅用于 C2 侧管理员通道，不是 bot 覆盖网；DNS/区块链/IRC 没有默认角色。 |
| 可观测性 | **部分** | 结构化 slog、`audit_log`、API `/metrics`、队列满/关闭计数；未见 pprof、Tox 按原因拒绝计数/队列深度等细粒度指标；pprof 需仅 loopback。 |
| Tor | **未默认支持** | 现有 Tox sidecar 没有 Tor 模式；ToxNetV2 的 `tor.sh` 已被本地审计指出不能覆盖 Tox UDP，不能照搬。 |

### 4.4 对比结论（本报告判断）

1. **Atomic 的 Agent 主通道在机密性/身份/任务语义上强于本目录绝大多数项目。** TLS 1.3 + pin + HMAC + 租约账本这套组合不是那些“AES-CBC + 共享 token”“IRC 频道”“明文 UDP P2P”能比的。没有理由为了“P2P”而替换它。
2. **Tox sidecar 的工程设计明显优于其上游 ToxNetV2。** 白名单、常量时间比较、无自动接受、纯 Go 控制面、无 `popen`、重放/幂等、有界队列，这些都已在仓库实现；千万别为了“兼容上游”退回去。
3. **真正薄弱的是管理员入口的授权与运维边界。** 目前 Tox 管理员是“全有或全无”，没有每管理员限流，`attack` 的任务级策略仍在 Agent 侧自证；这些比“是否再加一种传输”更值得先修。
4. **P2P/DHT 的“抗关停”优势有代价：** 引导/中继、Sybil/eclipse、NAT、DHT 元数据、没有离线账本、调试困难。Arachne/SkoveNet 证明可以做出可用的 PoC，但都不适合直接替换 Atomic 的中心任务账本。
5. **DNS/区块链目前更适合作为隔离研究，不是生产控制面。** DNS 的可用性依赖解析器且元数据极强；公链完全公开、延迟/成本高、不可撤回，EtherHiding 甚至不是交互 C2。真实样本（ashlNc、PolinRider）说明这条路线已被滥用，但不构成 Atomic 采用它的理由。
6. **文档与实现的一致性是最常见的隐性风险。** SkoveNet（签名状态）、VisionC2（HMAC vs MD5）、Arachne（implant 身份）、ToxNetV2（去中心化/匿名）都存在漂移；对外部仓库的任何“安全属性”必须回到代码与可复现测试。

---

## 5. 工程经验与反模式

### 5.1 模块布局与可维护性

| 项目 | 观察到的布局 | 可借鉴点 / 问题 |
|---|---|---|
| ArachneC2 | `cmd/arachne`、`implant/core`、`pkg/{config,cryptography,transport}`、`protobuf/{apb,cpb,rpb}`、`server/core`、`docs/{architecture,p2p-model,protocol-spec,security-model,implant-design}.md` | **好**：协议、密钥、传输、agent、operator 分层；protocol-spec/security-model 独立成文；构建时嵌入 implant 源码便于生成。**注意**：README 与 protocol-spec 的身份描述不一致。 |
| SkoveNet | `pkg/{signing,pubsub,protocol,node,discovery,command,ipc,mcp,logger}`、`agent`、`controller`、`sgen`、`integration/mesh`、`.github/workflows`、`scripts/verify*.sh` | **好**：测试/CI/生成器/验证脚本完整；`sgen` 让生成与验证可重复。**问题**：`DESIGN.md` 落后；5-peer flood 不适合大规模。 |
| Novix | `client/`、`controller/`、独立 `go.mod`、SQLite `client.db`/`control.db` | **好**：最小可运行；签名与 commandID 去重意图清楚。**问题**：硬编码信任锚、无测试、无文件/代理、命令模型简单。 |
| VisionC2 | `bot/`（connection/attacks/socks/persist/opsec 分文件 + build tags）、`cnc/`（TUI/web/relay）、`Docs/`、`setup.py` | **好**：build tags 把可选能力从二进制里真正裁掉；REGISTER caps；RBAC/任务队列。**问题**：认证文档漂移；混淆/加密字符串被当成安全边界。 |
| BYOB | `byob/core/{security,payloads,generators,dao,handler,loaders}`、`byob/modules`、`byob/server.py`、`web-gui` | **好**：模块化 post-exploit 模块、SQLite DAO、远程 import 与生成器。**问题**：README TODO 自述远程 import 流尚未加密；XOR-128 fallback 风险。 |
| ToxNetV2 | `net/`（init/config/admin/generate）、`payloads/`（linux/selfrep/attacks）、内嵌 `toxcore-0.2.22`、`libsodium-stable`、`cross_libs`、`bots` | **差**：monolithic、回调内做业务、无测试/无任务账本；内嵌旧库与预编译二进制，供应链与审计差。 |

### 5.2 配置、测试、操作台、账本、能力协商、复用、限流、可观测性

- **配置**：好做法是“身份/信任锚由配置或安全存储产生，并能轮换”（Arachne 的 `~/.arachne/operator.key`、BYOB 的 server 配置、VisionC2 每 campaign 生成 syncToken）；坏做法是“信任锚写死进 bot 源码”（Novix 的 `masterkey` + `MASTERPEER`、ToxNetV2 的 `Admins`、AXIS 的默认口令、Hydra 直接把密钥提交进仓库）。Atomic 的 `savedata` 0600、损坏拒绝启动、TOML 严格解码应保持。
- **测试**：SkoveNet 的 `make verify`/CI/loopback mesh、BYOB 的 coverage 徽章/生成器测试说明“可验证”要成为一等公民；Arachne 的 protocol-spec + 生成器测试也值得学。反例是 ToxNetV2/Novix 缺少可复现测试；Hydra 虽有 `test_all.py` 并声称 13/13 PASS，但本报告未运行，不能把 README 当独立证据。
- **操作台**：SkoveNet 的 `peers`/`use`/`radar`/`graph`、Arachne 的 `list/select/exec/ls/ps/shell/portfwd`、VisionC2 的 TUI/Web/Tor 三界面、BYOB 的 Web GUI 都说明：操作员需要“选择目标、看状态、读输出、取消任务”，而不仅是广播 shell。Atomic 的 Tox 命令集目前有 `help/stats/list/tasks/exec/mass/masslinux/masswin/cancel`，但缺 `task status <id>` 这类只读回执查询，值得补。
- **任务账本与幂等**：BYOB 用 SQLite 持久化客户端会话，Novix 用 SQLite `commandID` 去重；这些都比纯内存 seen-list 强。Atomic 已有 `task_assignments` 租约/TTL/取消/`needs_reconcile` 与确定性任务 ID，属于本目录最强；应继续坚持“先持久化再确认”，不要为吞吐牺牲任务语义。
- **能力协商**：VisionC2 的 `REGISTER ... :caps` 和 `sendToAttackBots()/sendToSocksBots()`、`caps` 页面提示，是把“节点实际支持什么”放到调度层的好例子；Atomic 已有 `HELLO.caps`，可把实时 caps 快照放进 Hub session，避免 `mass` 时逐条查 store，也让 `list` 能显示能力。
- **连接复用**：Arachne 用 libp2p 多流复用（shell/portfwd/SOCKS/命令各自协议 ID），适合交互式/大流量场景；Atomic 的 ATM2 单连接 + 类型帧 + 每会话写泵已经够用，关键不是“上多路复用”，而是避免在 Tox 回调里做同步 I/O。Tox sidecar 的单 `engine.run` + JSONL 读取/有界队列是正确的复用方式。
- **限流与背压**：Atomic 的 Hub 有界队列（默认 256）与非阻塞发送、API 每 IP 20/s burst 40、Tox sidecar 8 workers 是好的骨架；但 Tox 管理面没有每管理员桶/在途上限。Hydra/AXIS 这类“UDP 泛洪 + 全网 gossip”在大量 bot 下会放大控制面流量；SkoveNet 文档也承认 flood 在 1000+ 节点延迟 5–10s。
- **日志与指标**：Tox router 的“不记录 payload 正文、只记 sender/command/task_id/结果”是正确做法；应补：每管理员命令速率/拒绝原因、队列深度、任务创建延迟、sidecar 重连/ready 状态、DHT 引导成功/失败、回复截断次数。Tox sidecar 的 `ready`/`status` 事件已能给出 Tox ID/在线状态，可作为指标来源。pprof 只应绑 loopback 或在独立管理网。
- **许可证与供应链**：Arachne/SkoveNet/Novix/BYOB 为 GPL 系，直接复制代码到 Atomic 前必须确认项目整体许可证与分发义务；ToxNetV2 根目录无 LICENSE 文件（README 写 MIT），ToxNet/0x4meliorate 亦无明确许可证；Hydra/AXIS 未见 LICENSE。Tox 侧应继续锁 `libtoxcore >= 0.2.23`（基线 0.2.25）并生成 SBOM/版本自检，不要使用 ToxNetV2 自带的 0.2.22。

### 5.3 反模式清单（按风险排序）

| 反模式 | 仓库证据 | 对 Atomic 的约束 |
|---|---|---|
| 纯文本/无签名的命令通道 | ToxNetV2 空白分隔文本命令；AXIS UDP 49152 明文命令；vmeono 明文 IRC；Hydra Telnet 默认 `admin/admin` | 保留 TLS/ATM2；Tox 只走白名单+JSON 信封；任何新增传输都必须先过认证/重放测试 |
| 信任锚/密钥硬编码或提交进仓库 | Hydra `keys/master.sec`、`secret.key`、`swarm.key`；Novix client `masterkey`/`MASTERPEER`；ToxNetV2 硬编码 Admins/dropper；AXIS 默认口令 | 身份由配置/安全存储生成，savedata 0600 原子写；禁止把私钥/PSK 放进仓库或文档 |
| 自动接受好友/未知对端 | ToxNetV2 对所有 friend request `FriendAddNorequest`；Atomic sidecar 只对白名单接受（已修复） | 保持“默认拒绝”；未知 sender 不产生任务/回复；不要把“方便调试”的自动接受带回 |
| 缺少应用层重放/幂等 | ToxNetV2 无任务 ID；Novix 只有 commandID 去重；DNSlipstream 无每命令 nonce 说明；EtherHiding 无任务循环 | 变更命令必须有 `request_id`，以 `(sender,id)` 持久化 receipt；纯文本仅只读 |
| 回调/事件循环里做网络/DB/命令执行 | ToxNetV2 `friend_message_cb` 直接解析/发送/`popen`；Tox C2 主循环同步处理 | Tox sidecar 回调只拷贝字节入有界队列；worker 处理；C2 调用设 deadline；禁止在回调里执行 shell |
| 用 status message/昵称推断 OS/角色 | ToxNetV2 通过好友 status message 区分平台；ToxNetV2 管理员靠公钥前缀 | 只用 HELLO/handshake/DB 中的事实；角色来自 DB，不来自消息文本 |
| 全局 flood/gossip 当任务总线 | SkoveNet flood 路由、Hydra gossip 广播；AXIS P2P 命令广播 | 任务走租约账本 + 精确 assignment；不要让每条命令在 mesh 里无限扩散 |
| 以混淆/编码代替安全 | VisionC2 “6 层 C2 地址编码 + 函数名混淆”；Net-C2 “4 层加密”；ToxNetV2 字符串表 XOR | 混淆不能替代认证/前向保密/完整性；密钥不能只存在于二进制 |
| 文档/README 与实现不一致 | SkoveNet README vs DESIGN；VisionC2 README HMAC vs ARCHITECTURE MD5；Arachne README vs protocol-spec；ToxNetV2 “去中心化/匿名” vs 中央中继 | 每个安全声明都要能指向代码/测试；本报告不把 README 当独立证明 |
| 公共 DHT/topic/链上数据当隐蔽信道 | Hydra 公网 DHT/trackers；Arachne 公网 DHT 发现；EtherHiding 公链 payload；ashlNc 的 Solana memo+DHT | 不在公开 DHT/链上放任务或回执；如要实验，限定隔离网络/私有链并做元数据评估 |
| 把“网络存在”误当“匿名/去中心化” | Tox 好友可见 IP；ToxNetV2 C2 中央中继；AXIS “Tor-hidden C&C”只是管理入口；Tor 不隐藏应用身份 | 不对外宣称匿名；默认不启用 Tor；任何隐私声明需配合流量/元数据测试 |
| 远程模块导入未加密认证 | BYOB README TODO 明说 Remote Import Encryption 未完成 | 不引入可远程导入的无签名模块；制品必须签名 + SHA-256 + 短时下载 token（Atomic 已有） |

---

## 6. 对 Atomic-Lab 的具体建议

> 优先级口径：**P0 = 开放/扩展 Tox 管理入口前的正确性与权限边界；P1 = 对真实批量任务、诊断和运维有显著收益；P2 = 需要实验/基准/长期维护。** 类型列区分：`复用现有`、`需实现`、`借鉴思路`、`避免`。

### 6.1 P0

| 编号 | 建议 | 类型 | 依据 / 理由 | 验收 |
|---|---|---|---|---|
| P0-1 | 在 C2 任务应用服务落库前，对 `attack` 等带网络目标的类型用 `cfg.Lab` 的 Scope/速率/时长/尝试上限做服务端复核；payload 只能缩小范围，不能扩大；Tox 一期默认不开放高风险类型 | 需实现（本地既有研究 P0-1 的延续） | `docs/TOXNET-V2-RESEARCH.md` 已指出 `attack` 的 `allowed_cidrs` 由 Agent 侧 payload 读取；外部仓库的“C2 管理员即全权”模式（ToxNetV2/BYOB）会放大该问题 | 伪造超范围 payload 在 C2 侧被拒绝且不落任务；低风险白名单通过；新增回归测试 |
| P0-2 | 把 Tox 管理员拆成只读/操作员/管理员（或映射到现有 users 角色）；只读不能 `exec/mass/cancel`，高风险任务类型仅管理员且显式启用；审计 actor 精确到 Tox 公钥 | 需实现；借鉴 VisionC2 RBAC 思路，不复制其认证代码 | 目前 `internal/toxnet` 只有单一 `admins` 白名单；任一管理员可创建 `attack`/`ransom_*` 等允许类型；最小权限缺失 | 只读管理员调用 `exec` 被拒；`mass` 仅选择支持 caps 的 Agent；审计记录含公钥/角色/命令名 |
| P0-3 | 所有会创建/取消任务的 Tox 命令强制 `{"id":"<1..128>","cmd":"..."}` 信封；纯文本只允许只读命令；把 `(sender,id,body_sha256,result)` 持久化为 receipt（或直接依赖现有确定性任务 ID），重复请求回放原回执，不同 body 同 id 返回冲突 | 需实现；复用现有 replay cache 与确定性任务 ID；借鉴 Novix `commandID` 思路 | 当前纯文本命令只有 2 秒去重和随机任务 ID，跨进程/重启的变更命令保障弱于信封；在 `internal/toxnet/README.md` 已写清边界，但入口未强制 | 重启后重复同一信封不产生第二个任务；同 id 不同命令冲突；纯文本 `exec/mass/cancel` 被拒；测试覆盖 |
| P0-4 | 实验室默认关闭远程 Tox 节点发现：`-remote-bootstrap=false` 作为 lab 默认；增加静态 bootstrap/TCP relay 配置（可来自受信配置/文件）；使用自托管 `tox-bootstrapd` 或至少两个实验网节点；记录并检查出站 DHT 目标 | 需实现/配置；避免 ToxNetV2 的硬编码公网引导与错误端口用法 | `integrations/toxnetv2/README.md`：`-remote-bootstrap` 默认 true，会请求 `nodes.tox.chat`；静态节点写死在 `bootstrap.go`。隔离实验室不应默认出公网 | 断网/仅实验网抓包：无公网 DHT/远程节点请求；`status.online` 与自托管节点联通；引导失败不静默换身份 |
| P0-5 | 保持“Tox 只进 C2 管理层、Agent 永远 TLS/ATM2”；不把 libtoxcore 引入 Agent/根模块；侧车继续独立构建；启用前在 Linux 完成真实 cgo 构建与一次真实 DHT 好友消息回归 | 复用现有；避免照搬 Arachne/Novix 的全 Agent P2P 模式 | `docs/TOXNET-V2-INTEGRATION.md` §1/§8 已记录未验证的 Linux cgo 构建/真实 DHT 往返；根模块必须保持 `CGO_ENABLED=0` 可交叉编译 | 根 `go build ./...`/测试不依赖 C；Linux sidecar 与 0.2.25 链接成功；真实 Tox 好友白名单/消息往返通过；失败回滚到旧版 |
| P0-6 | 为 Tox 管理面增加简单的每管理员 token bucket（命令/秒、突发）与全局在途任务上限；队列满时快速返回 `busy` 并审计，不无限排队 | 需实现；可参考 Atomic API/Hub 的限流和有界队列，不照搬外部仓库 | router 目前只有 worker 池和消息/回复上限；没有针对管理员或任务创建速率的背压；管理员公钥泄露时影响大 | 超限请求得到稳定错误码；无任务/无 goroutine 线性增长；队列/拒绝计数器可观测 |

### 6.2 P1

| 编号 | 建议 | 类型 | 依据 / 理由 | 验收 |
|---|---|---|---|---|
| P1-1 | 在 Hub session 缓存 `HELLO.caps`（并随重注册更新），`mass` 选目标时直接用快照 + DB 兜底；`list` 输出 caps 摘要 | 需实现；借鉴 VisionC2 caps 过滤 | 目前 router 为 `mass` 逐条查 store 的 caps；与 `caps` 实时状态可能滞后，且增加 DB 读；VisionC2 展示了简单可用的 caps 调度 | 1000 Agent `mass` 不逐条打开租约/查 caps 事务；无 caps 旧 Agent 兼容；测试 |
| P1-2 | 把现有批量租约优化落地：`target_selector=all` 的 O(N) 单条 lease 事务合并/分块；`GET /tasks` 不再顺手写事务，改为专用 reaper | 需实现（本地既有研究 P1-1/P1-2） | 与本目录外部仓库无关，但直接决定 `mass`/Tox 批量任务在真实规模下是否可用；外部跨组织对比显示 P2P 广播也解决不了大规模延迟 | 事务计数从 O(N) 降到 O(1)/受控分块；读 1000 次 GET 无写事务；租约/过期语义不变 |
| P1-3 | Tox 命令集增加只读 `task status <id>`、`job status <id>`，并考虑 `caps`/`agents` 摘要；回复只给状态/ID/错误摘要，完整输出继续走 API/Admin | 借鉴 Arachne/SkoveNet 操作台 + VisionC2 任务队列 | 现有 Tox 只有 `tasks [limit]` 列表；管理员拿到任务 ID 后缺少按 ID 查询的短回执；Tox 1372B 不适合大输出 | 可按任务 ID 查状态/最后错误；不泄露其他管理员任务；回复 ≤ 限制；审计只读命令 |
| P1-4 | 建立“loopback sidecar + 真 SQLite + 假 Tox 传输/真 Tox 客户端”的端到端验证矩阵：白名单、重放、队列满、取消、sidecar 崩溃/重启、savedata 损坏、旧 caps、回复截断、UTF-8 分片 | 借鉴 SkoveNet `make verify`/CI + 现有 Go 测试 | 本地已有很多单测，但真实 cgo/DHT 与进程监督仍缺；外部项目最值得学的是可重复验证脚本 | `make verify-tox` 一条命令跑完；失败有日志/退出码；CI 可在 Linux 运行（或明确标记人工步骤） |
| P1-5 | 增加 Tox/控制面指标：每管理员命令数、拒绝原因（auth/replay/payload/caps/queue）、队列深度、任务创建延迟、sidecar ready/重连数、DHT bootstrap 成功/失败；日志仍不记录 payload/密钥 | 需实现；借鉴 BYOB/VisionC2 的状态面板，但保持结构化日志 | 当前审计/日志有，但缺细粒度拒绝原因和队列指标；Tox 故障时难以区分“没连上/被拒/任务创建失败” | Prometheus/JSON 指标可选暴露；不新增敏感字段；压测时可定位瓶颈 |
| P1-6 | 对 ATM2 的 `Seq` 字段做明确决策：要么在网关上增加按会话的滑动窗口/单调校验并测试，要么在协议文档中明确“不用于重放防护，重放边界为 TLS 1.3 + 租约/任务 ID” | 需实现或文档化 | 目前字段存在但代码检查未见严格校验；不明确会在安全评审中反复被问；加校验需兼容现有客户端 | 文档与实现一致；若加校验，重放旧帧被拒且正常重连/心跳不受影响；测试覆盖 |

### 6.3 P2

| 编号 | 建议 | 类型 | 依据 / 理由 | 验收 |
|---|---|---|---|---|
| P2-1 | 另开实验分支评估“Agent 侧 libp2p 回退传输”（DHT/GossipSub + 签名 protobuf + 直连流），默认关闭、独立构建标签；只研究 NAT/引导/Sybil/离线语义，不替换 TLS 主通道 | 借鉴 Arachne/Novix/SkoveNet 思路；避免直接把 GPL 代码并入 | Arachne 是当前最完整的开放式 P2P C2 样本；SkoveNet 显示 5-peer flood 在 1000+ 节点的延迟问题；Agent 侧 P2P 会改变故障/审计模型 | 实验分支有独立威胁模型与 loopback 测试；默认构建不包含；不改变现有 Agent 身份/任务语义 |
| P2-2 | 如确需 Tor，仅对 Tox 管理 sidecar 设计“TCP-only + SOCKS5 + TCP relay + 无 UDP 泄漏”的模式，并做网络抓包/泄漏验证；默认不启用；不移植 ToxNetV2 `tor.sh` | 需实现/研究；避免上游错误 | Tox DHT 是 UDP-based；仅设 `http_proxy` 无效；本地研究已指出 `tor.sh` 未禁用 UDP/未覆盖全部流量；Tor 不替代应用层认证，也不保证匿名/对抗全局关联 | 抓包验证仅 TCP、无 DNS/UDP 泄漏；文档明确“不保证匿名/对抗全局关联”；与主路径隔离 |
| P2-3 | DNS 隧道仅作为独立研究模块：AEAD + 非对称会话密钥 + 显式过期/序号 + 严格速率上限；不接入默认 C2；区块链方案不作为任务信道，若要研究只做“签名+加密+过期”的指针/引导，不放 shellcode 到公链 | 借鉴 DNSlipstream/EdgeStealth 的会话/分片思路；避免 EtherHiding 公开 payload 模式 | DNSlipstream 是静态 PSK；EdgeStealth 是学术 PoC；公链完全公开、延迟/成本高；真实样本已证明会被滥用，不适合生产控制面 | 独立目录/构建标签；无默认网络出站；威胁模型与滥用边界说明；不存敏感/可执行数据上链 |
| P2-4 | 添加默认关闭的 loopback pprof 与基准：`Broadcast`/`WritePump`/批量租约/`/tasks` 清理/加密分片；按结果决定是否优化 ATM2 帧头或 SQLite 批处理 | 需实现（本地既有研究 P1/P2） | 外部仓库没有足够可比的性能数据；Atomic 已有基准线索，但缺运行 profile；先测量再优化 | pprof 仅绑 loopback；基准与事务计数纳入 CI/报告；不改变默认运行路径 |
| P2-5 | 每个外部传输/协议适配都配一份 `protocol-spec.md` + `security-model.md`（参考 Arachne 文档结构），并做许可证/SBOM 审查；GPL 代码只做独立进程/独立分发评估，不与核心静态链接混用 | 借鉴文档方法；避免许可证/供应链风险 | Arachne 文档结构清晰；本目录中多个项目无 LICENSE 或 GPL，直接复制代码会引入分发义务；ToxNetV2 无 LICENSE 文件 | 新传输有规范/威胁模型/测试三件套；依赖有 SBOM/版本锁；许可证清单经项目方确认 |

### 6.4 可以直接借鉴 / 只借思路 / 明确避免

**可以借鉴做法或小范围复用（先查许可证）**

- **SkoveNet 的验证工程**：`Makefile` 的 `verify-fast`/`verify`、`integration/mesh` loopback 测试、`sgen` 生成器测试；适合改造成 Atomic 的 `make verify-tox` 结构（GPL-3.0，代码不要直接拷）。
- **Novix 的 `commandID` SQLite 去重**：用持久 `(sender,id)` 表替代纯内存 seen-list；Atomic 已有更完整的任务 ID/幂等键，可借其测试用例形态，不复制实现。
- **EdgeStealth 的“认证分片 + 重传”**（MIT）：如果未来做 DNS/低 MTU 传输研究，其分片/重传/会话模型值得参考；不进入默认 C2。
- **DNSlipstream 的会话持久化/多会话 CLI**：作为研究型 DNS 工具的 UX 参考；注意其静态 PSK 缺陷。

**只借思路**

- **Arachne**：per-implant 命令主题、cover traffic、直连多路复用流、operator 公钥嵌入 implant；用于未来 P2P 回退实验，不要替换 TLS 主路径。
- **VisionC2**：REGISTER caps 过滤、按能力调度、TUI/Web/Tor 多入口与 RBAC；借“能力协商”和“任务视图”，认证必须重写为 HMAC/TLS 1.3 而不是 MD5/shared token。
- **SkoveNet**：`peers/use/radar/graph` 的运维动词、`sgen` 生成器、CI 验证；注意其 DESIGN/README 漂移与 flood 扩展性。
- **Hydra**：级联引导（直连→UPnP/NAT-PMP→STUN→DHT/tracker）和 seen-ID gossip 的故障树；仅作概念图，绝不复制其密钥管理/默认口令/公网 DHT 配置。
- **BYOB**：模块化 post-exploit 模块、SQLite 持久化、Web/Console 两种操作台；不引入远程 import 无签名模块。

**明确避免**

- ToxNetV2 的**自动接受好友、公钥前缀匹配、纯文本 `popen` 命令、回调内执行、自复制/攻击模块、内嵌 `toxcore 0.2.22`、`tor.sh` 的伪匿名**。
- AXIS 的**明文 P2P 命令、默认口令、无认证文件种子分发**。
- Hydra 的**提交密钥、Telnet 默认管理员、公网 DHT/tracker 暴露、以 `test_all.py` 声称替代独立验证**。
- VisionC2/Net-C2 的**以混淆/多层编码代替协议认证**、MD5/shared token 挑战、无 MAC 的 AES-CBC。
- vmeono/`jpdias` 的**硬编码地址/明文 IRC/无签名频道**。
- EtherHiding 的**把可执行 shellcode 直接放公链**；公链可作为公开审计的存储实验，不适合作任务命令面。
- Novix 的**硬编码信任锚且无轮换**；BYOB 的**未认证远程模块导入**。
- 把 P2P/DHT/Tox 的“在线可达”当成“有离线任务队列”；不要把大文件/任务结果塞进 Tox 1372B 或 IRC 512B 消息。

---

## 7. 未验证项与后续核验

1. **0x4meliorate/toxnet**：当前 404，新版 README 的功能仅来自搜索索引；无法确认其“纯 Go Tox 子集”、SQLite 控制台与当前分叉的关系；也无法确认与 Sewer2K 的直接谱系。
2. **ArachneC2**：未逐个审计签名校验路径、重放窗口、implant 密钥生命周期；README 与 protocol-spec 的身份描述冲突需以源码为准。
3. **SkoveNet**：未确认所有 agent/controller 路径是否强制 `VerifySignature`；未运行 loopback/CI；DESIGN.md 明显滞后。
4. **VisionC2**：README 的 HMAC 与 ARCHITECTURE 的 MD5 认证冲突；未确认当前默认 TLS 版本/同步 token 的具体校验实现；未验证 Tor 面板认证。
5. **Hydra**：所有“13/13 PASS、100% NAT 穿透”均为仓库文档声称；未运行 `test_all.py`；未确认仓库提交的密钥是否仍在 `keys/` 生效。
6. **BYOB**：未确认默认加密模式是否为 AES-256-OCB/CBC 或 XOR-128；未验证远程 import 与 SQLite 会话恢复的具体实现。
7. **Android/Windows 样本、真实世界 botnet 的报告**（ashlNc、PolinRider、MARABUSE）只作为趋势证据；未独立做逆向/复现。
8. **全部仓库**：未做依赖漏洞扫描（OSV/GHSA）、许可证法律审查、编译与运行测试；星标/推送日期只代表 2026-12-31 的抓取截面。

---

## 8. 来源

> 下列均为本次实际检索/抓取或本地读取的入口；星标/推送时间使用镜像或 API 快照。README 全文通过 GitHub API/raw 或 jsDelivr 镜像读取，链接给出仓库主页，便于复核。

**核心仓库**

1. https://github.com/0x4meliorate/toxnet （当前 404；历史链接）
2. https://deps.dev/project/github/0x4meliorate%2ftoxnet
3. https://api.deps.dev/v3alpha/projects/github.com%2F0x4meliorate%2Ftoxnet
4. https://github.com/testitok/toxnet
5. https://github.com/doop23/toxnet
6. https://github.com/Sewer2K/ToxNetV2
7. https://api.github.com/repos/Sewer2K/ToxNetV2
8. https://api.github.com/repos/Sewer2K/ToxNetV2/forks?per_page=100&sort=newest
9. https://github.com/Meresye/ToxNetV2
10. https://github.com/Isske/Novix
11. https://github.com/Isske/Novix/blob/main/controller/libp2p.go
12. https://github.com/Isske/Novix/blob/main/client/main.go
13. https://github.com/Isske/Novix/blob/main/client/commands.go
14. https://github.com/skoveit/skovenet
15. https://github.com/skoveit/skovenet/blob/main/DESIGN.md
16. https://github.com/skoveit/skovenet/blob/main/pkg/protocol/message.go
17. https://github.com/skoveit/skovenet/blob/main/agent/main.go
18. https://github.com/portbuster1337/ArachneC2
19. https://github.com/portbuster1337/ArachneC2/blob/master/docs/security-model.md
20. https://github.com/portbuster1337/ArachneC2/blob/master/docs/protocol-spec.md
21. https://github.com/hoangtuvungcao/hydra_botnet_p2p
22. https://github.com/hoangtuvungcao/hydra_botnet_p2p/blob/main/docs/README.md
23. https://github.com/nyzxor/AXIS-Mirai
24. https://github.com/testitok/AXIS-C2
25. https://github.com/zer0crypt02/Net-C2
26. https://github.com/0xNakah/DNSlipstream
27. https://github.com/SAAITAAMAA/EtherHiding
28. https://github.com/jpdias/botnet-lab
29. https://github.com/vmeono/botnet-IRC
30. https://github.com/Syn2Much/VisionC2
31. https://github.com/Syn2Much/VisionC2/blob/main/Docs/ARCHITECTURE.md
32. https://github.com/Syn2Much/VisionC2/blob/main/Docs/CHANGELOG.md
33. https://github.com/malwaredllc/byob

**补充核验仓库**

34. https://github.com/MoMhaidat05/EdgeStealth-C2
35. https://github.com/zarkones/XENA
36. https://github.com/envyiu/botnet
37. https://github.com/ALLann123/BotNet
38. https://github.com/adampshaw/Command-and-Control-C2-Infrastructure-Simulation
39. https://github.com/aaron-hobdy/kaiten
40. https://github.com/Haitham8888/ashlNc-backdoor
41. https://github.com/rr-research/polinrider-analysis
42. https://github.com/dntaskmehow/MARABUSE

**元数据/README 镜像（示例；本次实际抓取）**

43. https://ungh.cc/repos/portbuster1337/ArachneC2
44. https://ungh.cc/repos/skoveit/skovenet
45. https://ungh.cc/repos/Isske/Novix
46. https://ungh.cc/repos/hoangtuvungcao/hydra_botnet_p2p
47. https://ungh.cc/repos/nyzxor/AXIS-Mirai
48. https://ungh.cc/repos/zer0crypt02/Net-C2
49. https://ungh.cc/repos/0xNakah/DNSlipstream
50. https://ungh.cc/repos/SAAITAAMAA/EtherHiding
51. https://ungh.cc/repos/jpdias/botnet-lab
52. https://ungh.cc/repos/vmeono/botnet-IRC
53. https://ungh.cc/repos/Syn2Much/VisionC2
54. https://ungh.cc/repos/malwaredllc/byob
55. https://cdn.jsdelivr.net/gh/skoveit/skovenet@main/README.md
56. https://cdn.jsdelivr.net/gh/portbuster1337/ArachneC2@master/README.md
57. https://cdn.jsdelivr.net/gh/Syn2Much/VisionC2@main/README.md
58. https://cdn.jsdelivr.net/gh/malwaredllc/byob@master/README.md

**本地对照（仓库相对路径）**

- `docs/TOXNET-V2-INTEGRATION.md`（集成结论、数据流、安全边界、验证状态）
- `internal/toxnet/README.md`（命令、重放、回复、测试）
- `docs/ARCHITECTURE.md`（TLS/ATM2、安全属性、已知限制）
- `docs/PROTOCOL.md`（ATM2 帧、注册认证、租约协议）
- `integrations/toxnetv2/README.md`（cgo sidecar、JSONL、savedata、allowlist、限制）
- `docs/TOXNET-V2-RESEARCH.md`（Tox 上游安全基线、ToxNetV2 审计、TLS/SQLite 性能背景）
- `third_party/README.md`（Sewer2K/ToxNetV2 上游 commit 与快照哈希）

[^1]: 0x4meliorate/toxnet 当前返回 404；OSSF/deps.dev 项目快照见来源 2/3，记录 191★、30 Fork、无许可证、commit `87698e866bfa666081e1508f092df08fc7046605`（2026-08-24）。Go 模块代理的 `v0.0.0-20220822102755-517cb74dc441` 伪版本见搜索结果；说明该仓库至少 2022 年已存在。
[^2]: 0x4meliorate/toxnet 的 `pushed_at`/创建时间无法从当前 404 仓库直接取得；“最后索引 2026-08-24”是 deps.dev/OSSF 快照日期，不等同于 GitHub 最后 push 日期。
[^3]: ToxNetV2 本地快照上游 commit `eae1e732c97da7ccf28f3531fcf73e856fdb12ba`（2026-04-09）见 `third_party/README.md`；GitHub API 返回 36★/10 Fork、语言 C、无 license、创建 2026-04-08、push 2026-04-09。
[^4]: 分叉列表由 GitHub forks API 抓取，返回 12 个 full_name；仓库元数据字段为 10，可能是缓存/计数差异；全部 `pushed_at` 为 2026-04-09，星标 0–1。
[^5]: `0x4meliorate/toxnet` 新版 README 的 SQLite/Shells/People 等描述仅来自 `web_search` 索引片段；当前源码不可得，标记为未核验。
[^6]: ToxNetV2 的安全问题（自动接受好友、前缀匹配、回包伪造、`popen`、回调阻塞、0.2.22 漏洞）见本地 `docs/TOXNET-V2-RESEARCH.md` §2、§3；本报告未重新运行其代码。
[^7]: Novix 的 RSA 签名与 libp2p 代码见 `controller/libp2p.go`、`client/main.go`、`client/commands.go`；`client/main.go` 中 `masterkey` 与 `MASTERPEER` 为源码内硬编码。
[^8]: SkoveNet 的 `Message.SignWithKey`/`VerifySignature` 见 `pkg/protocol/message.go`；`DESIGN.md` 的“Messages are currently not cryptographically signed / No operator authentication”与之矛盾；本报告没有逐个调用路径审计。
[^9]: ArachneC2 的协议/安全模型见 `docs/protocol-spec.md`、`docs/security-model.md`；README 称 implant 有每 build 嵌入的持久 keypair，protocol-spec 写首运行 ephemeral，存在文档不一致。
[^10]: Hydra 的密钥/默认口令见仓库 `docs/README.md` 与文件树 `keys/master.sec`、`keys/secret.key`、`keys/swarm.key`；`test_all.py` 的“13/13 PASS”未由本报告运行。
[^11]: AXIS-Mirai 的 README 写 v2.0；`testitok/AXIS-C2` 分叉 README 写 AXIS 3.0，二者部分内容不同；本报告以原仓库为主，分叉仅作为核验补充。
[^12]: VisionC2 的认证冲突：README 写“HMAC challenge-response auth”；`Docs/ARCHITECTURE.md` 写 `Base64(MD5(challenge + syncToken + challenge))`；`Docs/CHANGELOG.md` 记录 TLS min/max 与 caps 等演进。
[^13]: BYOB README 的 Remote Import Encryption 仍在 TODO；core 支持 AES-256-OCB/CBC/XOR-128，默认模式本报告未验证。
[^14]: Net-C2 的 P2P/DNS/Tor/AES 描述来自 README；加密/认证细节未在本次静态阅读中逐行验证。
[^15]: DNSlipstream 的预共享 key/AEAD 描述来自 README；EdgeStealth 的 ECC/AES-GCM/分片重传来自 README，均未运行。
[^16]: 星标/推送日期：检索时 ungh.cc 镜像返回的截面；不同镜像可能略有延迟。`pushed_at` 不代表发布版本或质量。
