# 僵尸网络与 GitHub 生态专题研究索引

> 调研日期：2026-12-31（Asia/Shanghai）  
> 方法：多个独立研究子代理并行检索 GitHub、NVD、CISA KEV、MITRE ATT&CK、厂商威胁报告与学术资料；仅做公开资料、仓库页面/README、API 元数据与本地源码静态分析，**未编译/运行第三方恶意样本，未验证任何感染规模**。  
> 说明：GitHub 的 stars/fork/最后推送时间均为调研日快照，部分因匿名 API 限流使用 `ungh.cc`/徽章/页面快照，各报告中对未核实字段均显式标注。

## 报告索引

| 报告 | 范围 | 规模与亮点 |
|---|---|---|
| [GITHUB-IOT-BOTNETS.md](GITHUB-IOT-BOTNETS.md) | Mirai/Gafgyt/Mozi 等 IoT 僵尸网络源码、镜像、扫描器、loader、研究合集 | 16 个主表项；区分原始镜像、2025–2026 新仓库、分析工具；含文件哈希对比 |
| [GITHUB-C2-FRAMEWORKS.md](GITHUB-C2-FRAMEWORKS.md) | C2/botnet 框架与 P2P/DHT/Tox/Tor/区块链传输 | 15 个主目录 + 9 个补充；发现 ToxNetV2 上游关系、ArachneC2、BYOB 等 |
| [GITHUB-DDOS-TOOLS.md](GITHUB-DDOS-TOOLS.md) | DDoS/洪泛/慢速/反射放大工具与库 | 18 个主条目；89 条来源；权威 BAF 对照与 `internal/stress` 向量映射 |
| [GITHUB-LOADER-EVASION.md](GITHUB-LOADER-EVASION.md) | ELF loader、dropper、packer、持久化、反调试/反 VM、rootkit | 16 个目录仓库 + 6 个补充；发现 Atomic-Lab 多个可验证缺陷 |
| [GITHUB-ECOSYSTEM-MAP.md](GITHUB-ECOSYSTEM-MAP.md) | Atomic-Lab、ToxNetV2、Mirai 及相邻 Go C2 的 GitHub 生态 | 46 个来源；上游/本地差异、fork 活跃度、P0/P1/P2 路线图 |
| [RECENT-CAMPAIGNS-2025-2026.md](RECENT-CAMPAIGNS-2025-2026.md) | 2025–2026 僵尸网络活动、CVE、PoC 与趋势 | 14 个 CVE 对照、11 个活动、13 个 GitHub PoC/研究仓库、36 条来源 |

已有基础报告（不在 `research/` 目录）：

- [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md)：通用生命周期、攻击手法、C2 架构、检测与本地代码映射。
- [BOTNET-VULNERABILITY-MATRIX.md](../BOTNET-VULNERABILITY-MATRIX.md)：21 行漏洞矩阵、审计清单与检测信号。
- [TOXNET-V2-RESEARCH.md](../TOXNET-V2-RESEARCH.md)、[TOXNET-V2-INTEGRATION.md](../TOXNET-V2-INTEGRATION.md)。
- [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md)。

## 跨报告结论

### 1. GitHub 上的 IoT 僵尸网络源码：主体仍是旧镜像，新仓库多为再包装

- `jgamblin/Mirai-Source-Code` 仍是主要可核验镜像（约 9.6k stars，已归档）；2025–2026 年的 `Linkatplug`、`Cyb3rHash` 多为 README/文档再发布。
- 2026 年的 `AtomTM/Atomic-Mirai`、`mahdixser/SX-C2` 提供了 Condi-Mirai 风格全栈，但内容哈希显示大量文件直接相同，`SX-C2` 属再包装 + 扫描器扩展，不代表独立实现。
- Gafgyt/Bashlite/QBot 主要存在于合集仓库；Mozi 只有分析/解包工具（如 `mozitools`），未发现完整源码；RondoDox、Gayfemboy、Hajime、Nexcorium、Aisuru/KimWolf 在本轮检索中主要只有厂商分析、IOC 或部分研究仓库。
- 本地 `mirai/` 实验室版已经把原始栈中的危险默认值收紧（回环默认、扫描 CIDR 白名单 fail-closed、CNC 参数校验），适合作为隔离实验与检测夹具，而不是直接上公网。

### 2. C2 设计：Tox/DHT 不是“免费的去中心化”

- ToxNetV2 的 C2 本质仍是中央中继，DHT 只负责 Tox 寻址；上游 `Sewer2K/ToxNetV2` 的分叉几乎没有独立改进。早期 `0x4meliorate/toxnet` 当前 404，无法核实直接父关系。
- 真正把控制端与节点都做成 P2P 的公开项目较少，`ArachneC2`（libp2p DHT/GossipSub、Protobuf、Ed25519）相对完整；若干标榜 P2P 的项目仍依赖中央 master、明文 UDP 或把密钥提交进仓库。
- P2P/DHT/Tox/DNS/区块链都不提供持久离线任务队列。Atomic-Lab 的 **SQLite 任务账本 + 租约 + IdempotencyKey + 能力契约 + TLS/ATM2** 仍是主线优势；Tox 作为 C2 侧可选管理入口是合理边界。
- 需要补的是控制面语义：Tox 管理员 RBAC/限流、变更命令强制信封 ID、**C2 落库前的任务级 Scope/策略校验**、实验室默认关闭远程 Tox bootstrap。

### 3. DDoS 工具：直接洪泛多，反射放大门槛被低估

- GitHub 上覆盖最广的仍是 Python 多向量工具（`MHDDoS`、`UFONet` 等），Go 仓库多为低星新项目或方法表复制。
- 反射放大必须同时满足源地址伪造、开放反射器与足够大的 BAF；BCP38、NTP 升级、DNS ANY 最小化、Memcached UDP 关闭后，实际效果远低于仓库自述。权威 BAF：DNS 28–54×、NTP 556.9×、Memcached 10,000–51,000×。
- Mirai 本地源码以直接洪泛/协议洪泛为主，**没有** DNS/NTP/Memcached 反射放大向量；其 DNS 向量是 DNS water torture。不要把它误写成反射平台。
- 对 Atomic-Lab `internal/stress` 最值得借鉴的是纯 Go、真实源、无 raw socket 的慢速/连接耗尽与协议响应校验（slowpost、HTTP keep-alive/no-cache、VSE/RakNet/TS3 响应校验）；源地址伪造与反射放大不应进入默认路径。
- 现有 `stress` 有一个待复核点：HTTP/HTTPS 目标在 `Scope.Check` 时都传入端口 80（HTTPS 实际可能是 443），应在后续任务策略中统一修正语义。

### 4. Loader / 持久化 / 规避：Atomic-Lab 有几个真实缺陷需要修

- 2025–2026 的 ELF 加载器已更工程化（`hARMless` 的 AES-GCM + 多态 stub、`rPack`、`bincrypter` 等），但作者也承认密钥内嵌产物、静态结构仍可识别；“加密”不等于不可检测。
- `PANIX` 收录 87 种 Linux 持久化手法并有配对 revert，可作为 `internal/persist` 的测试用例库和检测基线。
- 本轮代码级发现（需优先处理，详见报告）：
  - `internal/pack` 末尾明文 `ALPKEND1` + 长度会泄漏容器边界，使 `-pad` 的隐藏偏移目的失效；AAD 未绑定 stub。
  - `cmd/loader/run_linux.go` 的 memfd 未 seal/未设置 CLOEXEC，且 `ALPK_KEY` 可能通过环境继承给 payload；`argv[0]` 未伪装。
  - `internal/evasion/masquerade_linux.go` 只改 Go 的 `os.Args`，很可能没有改写 `/proc/self/cmdline` 对应的 argv 内存；现有测试只断言 `os.Args[0]` 与 `comm`。
  - `internal/persist` 的 `stripBlock` 在缺少结束标记时会删到 EOF，`uninstallProfile` 硬编码恢复 0644，部分 `systemctl` 错误被吞。
- Mirai 原版的规避基线（自删除、禁 watchdog、`SIGTRAP` 反调试、argv/comm 随机化、killer、XOR 表）在本仓已保留并加固；不建议继续复制更多反分析或 rootkit 能力。

### 5. 2025–2026 活动趋势

- **N-day 长尾**：2026 年仍在使用 2017 年的 CVE-2017-17215；RondoDox 2025-10 已覆盖 56 个漏洞/30+ 厂商；React2Shell（CVE-2025-55182，CVSS 10.0）披露数小时内即被利用并纳入 RondoDox。
- **持久化已普及**：Nexcorium 用 inittab/rc.local/systemd/cron，RondoDox 用 init/rcS/inittab/crontab，C0XMO 用隐藏副本 + cron + shell profile，Kimwolf 用 Android 前台服务/BootReceiver；“Mirai 不持久化”的旧说法不再成立。
- **住宅代理改变传播模型**：Kimwolf 通过住宅代理访问解析到 `0.0.0.0` 的站点，从设备自身 loopback 命中未认证 ADB 5555；规模估计从 180 万+ 到 300 万+；2026-03 DOJ 查封四个僵尸网络 C2。
- **C2 形态分化**：中心 TCP（Mirai）、IRC 风格文本（Gafgyt）、HTTP(S)、DHT（Mozi/Hajime）、Tox（ToxNetV2）、Tor 隐藏服务、ENS 区块链 dead-drop（Kimwolf）并存；去中心化主要提高接管成本，不等于认证/加密更好。
- 对 Atomic-Lab 的插件建议：优先做 Check-only 的 TBK DVR、D-Link DIR-823X、React2Shell、XWiki、Langflow、Wazuh、Cisco ISE、DD-WRT 候选，并补合成检测夹具；不加入 ENS/Tor/住宅代理/ADB 隧道、HTTP/2 浏览器指纹洪泛、反射放大或 APK dropper。

## 对 Atomic-Lab 的优先行动清单

### P0

1. **C2 侧任务策略**：在 API/Admin/Tox 创建任务前统一校验目标 Scope、任务类型与参数（不再只依赖 Agent/payload 自带 `allowed_cidrs`）。
2. **控制面写放大**：把过期租约清理改为后台 reaper，去掉 GET 读接口中的写事务；广播任务改为批量租约，验收看 SQLite 事务数/`-race`（需 cgo/gcc 环境）。
3. **Loader/pack/evasion 正确性**：处理容器长度泄漏、AAD 绑定、memfd seal/CLOEXEC、密钥环境泄漏、`/proc/self/cmdline` 真实 argv 伪装、`stripBlock` 截断风险与权限恢复。
4. **发布门禁**：补根 LICENSE、第三方 provenance/SBOM、CI、干净 Linux 环境的 cgo Tox 构建与 Mirai/MySQL 最小 E2E。
5. **Tox 管理面**：管理员角色/限流、强制信封 `id`、实验室关闭远程 bootstrap 或使用自托管节点。

### P1

- 批量租约、Caps 缓存、`task status`/进度查询、Tox sidecar 与 C2 的端到端测试矩阵；
- `internal/persist` 补 `ld.so.preload`/systemd timer/更多持久化检测夹具；
- `internal/stress` 新增 slowpost、keep-alive/no-cache、协议响应校验、RakNet 握手变体（实验、默认关闭）；
- 为 Mirai 实验室版补隔离 VM 的 `scanListen → loader → DLR → bot → CNC` E2E 与 PCAP/YARA/Zeek 检测包；
- 增加 Check-only 的 2025–2026 IoT/服务器漏洞插件与认证边界测试。

### P2

- 只在有需求且复用 ATM2/HMAC/SPKI 的前提下评估 HTTPS fallback、SOCKS5 pivot 等默认关闭的传输扩展；
- 继续扩展多架构构建矩阵（当前只验证了 x86_64-linux-musl 的 C 产物与 Windows/Linux amd64 的 Go CNC）；
- 建立变种行为差分基线（如 Atomic-Mirai ↔ SX-C2），用于识别“复制+小改”的 GitHub 再包装。

## 使用说明

- 需要技术分类、攻击面与防御视角：先读 [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md)。
- 需要逐 CVE 的前提、CWE、审计清单：读 [BOTNET-VULNERABILITY-MATRIX.md](../BOTNET-VULNERABILITY-MATRIX.md)。
- 需要最新活动和 GitHub PoC：读 [RECENT-CAMPAIGNS-2025-2026.md](RECENT-CAMPAIGNS-2025-2026.md)。
- 需要挑 GitHub 仓库/避免低质量仿冒：先看四份 `GITHUB-*.md` 的目录表与质量标记。
- 各报告的引用来源与“未核实”标注请以各自正文为准，本索引不新增未经核实的数字。
