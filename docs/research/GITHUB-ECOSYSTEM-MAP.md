# GitHub 生态地图：Atomic-Lab、ToxNetV2、Mirai 与相邻 Go C2

> 调研日期：2026-12-31（Asia/Shanghai）  
> 对象：公开 GitHub 仓库，以及本地下游工作树 `Y:\源码\源码\atomic-lab-main`。  
> 方法：仓库页/README、GitHub REST API 的 repo/search/commits/forks/issues/languages、GitHub compare diff、`ungh.cc` 只读元数据镜像、本地源码与既有研究文档。本次只做静态检索和阅读，没有构建、运行或攻击任何样本。

## 0. 结论摘要

1. **Atomic-Lab 的公开 GitHub 上游还不是一个生态。** `mcgx1/atomic-lab` 在查询时为 0★、0 fork、2 个提交、无 LICENSE；公开树只有一次导入，且没有本地工作树里的 Tox 运维通道、Tox sidecar、Mirai 实验室栈、四种协议 UDP 向量等 2026-12-31 改动。[1][2][3][4][5]
2. **本地工作树是“下游再开发”，不是 GitHub 意义上的 fork。** 本地没有 `.git`，上游 fork 列表为空；本地比上游多了 `internal/toxnet/`、`cmd/toxrelayd/`、`integrations/toxnetv2/`、`third_party/`、`mirai/` 和 `internal/stress/protocol_floods.go`。这是基于文件树与 CHANGELOG 的结构性差异，不是从提交历史算出的 diff。
3. **ToxNetV2 是“可借鉴、不可照搬”的典型。** 它的核心是 Go 控制端加大量 C payload 和随仓库分发的 C 库，不是 README 暗示的纯 Go 现代实现；公开 fork 基本是静止副本，没有看到活跃改进分支。本地已经吸收它最有价值的部分（Tox 身份/消息作为 C2 侧可选运维入口，Tox 0.2.25、默认拒绝、完整公钥、租约任务），同时避免了把 DHT 塞进每个 Agent 的设计。[11][12][13][16]
4. **Mirai 谱系的价值主要是研究、检测和架构反例。** `jgamblin/Mirai-Source-Code` 是归档镜像；新分叉 `eksses/mirai` 确有 Go Web UI 增量，但本次只核对了 diff，没有复跑其测试；“AXIS 2.0 P2P”更像低成熟度 PoC，`VisionC2` 有实际工程实现但同样缺乏独立审计，不能因为 README 自称 production-ready 就当作可靠代码。
5. **Atomic-Lab 真正需要补的是控制面正确性和运维工程，而不是更多攻击模块。** 当前最实质的缺口是：任务级网络 Scope 仍在 Agent 侧由 payload 自证；GET/广播路径存在写放大；Linux cgo、Mirai/MySQL 尚无端到端证据；没有 CI、pprof/Prometheus、版本化流水线和可复现发布。对应到本地包，优先级应是 `internal/api`/`internal/store`/`internal/toxnet` → `internal/agent` → CI/发布/可观测性，而不是继续引入 P2P、DHT 或破坏性模块。

---

## 1. 方法、口径与限制

### 1.1 证据来源

- **一手仓库元数据**：GitHub REST `repos/{owner}/{repo}`、`search/repositories`、`forks`、`commits`、`issues`、`languages`；star/fork/push 时间均取查询时的快照。[1][2][3][5][12][13][14][15][16]
- **一手源码/文档**：仓库 README、LICENSE、文件树、GitHub compare diff。例如 `eksses/mirai` 的新增文件由 compare diff 直接核对。[29]
- **本地证据**：本地 `README-SOURCE.md`、`CHANGELOG.md`、`docs/TOXNET-V2-RESEARCH.md`、`docs/MIRAI-LAB-EDITION.md`、`integrations/toxnetv2/README.md`，以及本次直接读取的 Go 源码行。
- **第三方只读元数据镜像**：GitHub 未认证 API 配额在调研中途耗尽后，部分 star/fork/push 由 `ungh.cc` 的 GitHub 缓存读取（例如 `ungh.cc/repos/BishopFox/sliver`），另有仓库页面 HTML 与精确 URL 的原始 README。这类数字标为约数或“快照”，不宣称实时。[45][46]

### 1.2 口径

- **fork 与 mirror 不是一回事**：GitHub 的 `fork: true` 表示服务端 fork 网络；重新上传的同名仓库可能显示 `fork: false`。本报告把“GitHub fork”“非 fork 重传”“vendor 快照”“设计来源”分开标注。
- **star/fork 会漂移**：大仓库的 GitHub API 与第三方镜像在查询时已有约 ±4 的 fork 差异（例如 `jgamblin/Mirai-Source-Code` 的 API 为 3,526，`ungh.cc` 为 3,530），表格对大仓库用约数，对小仓库写查询快照。任何数字都不是“保证当前值”。
- **last push ≠ updated_at**：`updated_at` 会因 star、描述或索引变化而变；本报告优先用 `pushed_at` / 最后提交时间判断活跃度。
- **README 声称 ≠ 已核实行为**：没有独立构建、运行或审计的声明均明确写为“声称/未核实”。不编造 issue 主题、PR 数量或测试结果。
- **搜索不是全量**：GitHub 搜索只覆盖当前可索引的公开仓库；改名、删除、私有化、无关键词仓库会漏掉。查询过程中 `0x4meliorate/toxnet` 已返回 404，但搜索索引与 fork 页面仍可见其历史痕迹。[17][18][19][20]
- **恶意仓库生命周期短**：下架、账号封禁、重新上传很常见。因此“现在 404”不等于“从未存在”，“现在有 100★”也不等于可信 provenance。

### 1.3 本地基线（用于后文差距分析）

- 上游 `mcgx1/atomic-lab`：创建/最后 push 均为 2026-12-27，默认分支 `main`，2 个提交；提交说明是导入 279 个文件的完整包与宣传 README，随后没有再提交。[2][3]
- 上游 Git tree API（`truncated=false`）返回 343 项，其中 283 个 blob、21 个 `bin/` 文件、30 个 `internal/agent/agent-test-*` 目录；**没有** `mirai/`、`internal/toxnet/`、`integrations/`、`third_party/`、`internal/stress/protocol_floods.go`、`cmd/toxrelayd/`。[4]
- 本地工作树在 2026-12-31 的 CHANGELOG 记录了 Tox 运维通道、Tox cgo sidecar、Tox 0.2.25、Mirai 实验室版、四种 UDP 向量以及 Hub/Gateway 优化；这些均不在上游那次导入中。[4]
- 本地当前主要相关包：`internal/toxnet`、`internal/stress`、`internal/gateway`、`internal/hub`、`internal/store`、`internal/agent`、`internal/api`、`internal/propagatorrpc`、`internal/autopilot`、`internal/propagation`、`internal/artifacts`、`internal/rendezvous`；新增命令 `cmd/toxrelayd`，嵌套模块 `integrations/toxnetv2`，以及独立 `mirai/` 栈。
- 本地仍没有根目录 LICENSE，也没有 `.github/workflows/`；上游同样没有 LICENSE。对于要分发的代码，这是比“再加一个 payload”更优先的阻塞项。

---

## 2. 生态目录

### 2.1 Atomic-Lab 上游与设计谱系

| 仓库 | 语言 | 快照（★ / fork；最近 push） | 关系 | 可学之处 | 质量 / 许可 / 安全备注 |
|---|---|---|---|---|---|
| [mcgx1/atomic-lab](https://github.com/mcgx1/atomic-lab) [1][2][3][4] | Go（另含 PowerShell、C） | 0 / 0；2026-12-27 | 本地工作树的公开上游；一次性导入，不是本地代码的 GitHub fork | 完整的 README/宣传页、预构建矩阵、把 C2/Agent/传播/实验模块放在一个仓库的交付形态 | 无 LICENSE；2 个提交；0 issue；21 个二进制与 30 个测试残留目录随源码提交；没有公开社区或 fork。适合作为上游快照，不足以作为长期维护基线 |
| [AtomTM/Atomic-Mirai](https://github.com/AtomTM/Atomic-Mirai) [7] | C + Go | 19 / 10；2026-05-15；1 open issue | 本地 `README-SOURCE.md` 明确把 `Atomic-Mirai` 列为设计报告来源之一；这是**设计/命名谱系**，无 GitHub fork 父子关系证据 | 简洁的 C bot + Go CNC + SQLite + loader/DLR 拓扑；C 端 attack/killer/antidebug，Go 端 admin/api/database/workers 分层清楚，适合研究经典 Mirai 变体结构 | 无 LICENSE；代码树含 C 攻击、killer、loader、dropper；README 仍要求手动改 `bot/table.c` 的 CNC 地址；没有 fail-closed CIDR、租约/幂等、审计或补丁级供应链。不要把它当安全现代实现 |
| [Egida/Atomic-Mirai](https://github.com/Egida/Atomic-Mirai) [8] | C | 0 / 0；2026-03-14 | 与 AtomTM 仓库同 README、同名；按元数据不是 fork，属于重传/派生，具体代码差异未逐文件核实 | 仅作谱系噪声识别 | 无显著社区活动；未核实完整性和许可 |
| [nyzxor/Reaper-C2](https://github.com/nyzxor/Reaper-C2) [9] | 未核实 | 1 / 0；2026-04-04 | 搜索索引中的 README 自称从 `Atomic-Mirai` fork/派生；当前未取到完整 README | 仅说明 Mirai 变体会继续分叉和改名 | 未经核验，不作为独立来源 |
| [CirqueiraDev/KryptonC2](https://github.com/CirqueiraDev/KryptonC2) [10] | Python 3（搜索索引/README） | 125 / 35；2026-06-13 | 本地 `README-SOURCE.md` 把 `KryptonC2` 列为设计来源之一；它不是 Go 项目，也不是 Atomic-Lab 的代码上游 | 极简 C2 server + bot 脚本的入门结构；可用于理解“为何需要任务账本和 Scope”的反例 | 工具类型是简单 DDoS botnet；许可未核实；搜索中大量同名 `KryptonC2-*` 仓库是同 README 重传，不能当独立实现计数 |

**谱系判断**：本地文档说 Atomic-Lab 是从设计报告实现的 Go 工作区，且“不修改原始 Atomic-Mirai 或 KryptonC2 副本”。这能证明**设计来源**，不能证明 git 历史或代码复制关系；当前工作区未包含这两个原始副本目录。[6] 公开上游 `mcgx1/atomic-lab` 本身是新建仓库而非 fork，因此最准确的称呼是“下游工作树”，不是“GitHub fork”。

### 2.2 ToxNet / ToxNetV2 与 Go 绑定

| 仓库 | 语言 | 快照（★ / fork；最近 push） | 关系 | 可学之处 | 质量 / 许可 / 安全备注 |
|---|---|---|---|---|---|
| [Sewer2K/ToxNetV2](https://github.com/Sewer2K/ToxNetV2) [11][12][15][16] | **C 为主**（C 11,297,246 B；Go 198,761 B；另有 Makefile、C++、CMake、Shell 等） | 36 / 10；2026-04-09；4 open issues | 本地 `third_party/toxnetv2/` 的直接快照来源，提交 `eae1e732...`；本地不把它当 Agent 传输，只取 Tox 身份/消息思路做 C2 侧可选入口 | 用 Tox 公钥做管理员身份、DHT/TCP relay 做管理面寻址；C2 侧 sidecar 的进程边界思路 | 无 `LICENSE` 文件，README 自称 MIT（第三方索引也仅记录 README 声明）；随仓库携带 `toxcore-0.2.22`（受 GHSA-42vg-9mg3-399f 影响，0.2.23 修复）、libsodium、跨架构静态库和旧绑定；控制面同步回调、自动接受好友、按公钥前缀判管理员、允许 raw shell 等高风险设计。绝不能当安全基线或直接整体复制 |
| [0x4meliorate/toxnet](https://github.com/0x4meliorate/toxnet) [17][18] | 历史项目（README/搜索索引为 Go + toxcore；当前不可读） | **当前 404**；deps.dev 搜索摘要记 191★（历史第三方索引，未在 GitHub 复核） | 常被称为 ToxNet 的早期 P2P Tox C2；与 Sewer2K/ToxNetV2 存在名称/血统线索，但无 API fork 关系证据 | 早期“Tox 作为 P2P C2 传输”的设计动机 | 当前不可审计；历史 star 不能当当前数据。存在多个同名镜像，provenance 需单独核 |
| [AhmedSakrr/toxnet](https://github.com/AhmedSakrr/toxnet) [19]、[Droid-MAX/toxnet](https://github.com/Droid-MAX/toxnet) [20] | 未取语言统计 | 均 0 / 0；push 分别为 2022-10-11、2023-09-22 | 同名旧项目镜像/派生；README 引用 `0x4meliorate/toxnet` 的 `net/config.go` 链接，属于归档痕迹 | 可作历史源码对照 | 无活跃维护；许可未核实；不能据此恢复“当前官方仓库” |
| [TokTok/go-toxcore-c](https://github.com/TokTok/go-toxcore-c) [23][24] | Go（cgo） | 71 / 24；2026-12-21；7 open issues；GPL-3.0 | 本地 `integrations/toxnetv2` 固定的绑定；仓库自身是 `xbee/go-toxcore` 的 fork | 直接 libtoxcore 绑定、C/Go 边界和交叉编译限制 | GPL-3.0；上游在 2026-11-28 已用新 API 替换旧绑定（本地既有研究报告引用上游提交）；本地仍 pin `v0.2.17`，必须锁定具体 commit 并做真实链接测试，不能只按 tag 推断兼容。跨平台 cgo 需目标平台的 libtoxcore/libsodium 与工具链 |
| [TokTok/c-toxcore](https://github.com/TokTok/c-toxcore) [25] | C | 约 2.7k★ / 312 fork；2026-12-30 | 本地 `third_party/c-toxcore-0.2.25` 的上游；当前基线 0.2.25 | 内存安全公告响应、发布节奏、自托管 bootstrap/relay 的实验室用法 | 本地报告记录 0.2.22 的 GHSA-42vg-9mg3-399f 及 0.2.25 修复；不能沿用 ToxNetV2 自带 0.2.22。Tox 不保证匿名，DHT 走 UDP，Tor 需 TCP-only + SOCKS5，不能复制 ToxNetV2 的 `tor.sh` 声明 |

**ToxNetV2 的 fork / 重传分析（截至查询）**

- Fork API 返回 12 个 fork 对象，而 repo 字段 `forks_count` 为 10；两者不一致本身说明 fork 网络在变动。返回的 12 个 fork 的 `pushed_at` 全部等于上游 `2026-04-09T06:52:58Z`，大小均为 15,779 KB，没有看到独立提交或改进行为；star 最高的是 `wackymaker/ToxNetV2`、`giovannyajj-jpg/ToxNetV2`，各 1★，其余 0★。[12][13]
- 非 fork 同名仓库：`asarlashmit/ToxNetV2`（0★，2026-05-17，大小 21,624 KB，语言 C）和 `L1nixxq69/ToxNetV2`（0★，2026-05-04，457 KB）没有 GitHub fork 关系，描述为空；它们可能是重新打包/删减，不能计作“社区改进分支”。[21][22]
- 公开提交历史（前 20 条）显示 2026-04-08 的仓库从 `GoyBeam` 改名到 `ToxNetV2`、清理 README/管理员公钥、删除若干预编译 `bots/*`，之后到 2026-04-09 主要是 README 与交叉编译说明；没有看到 4 月之后的代码维护。[15]
- **最活跃 fork：没有。** “最活跃”只能按 star 数指出上述 1★ fork，但它们的 push 时间与父仓库相同，不是功能改进者。

**可见 issue 主题（不是推测）**[14]

- #3 `package toxcore not found`（已关闭）：`pkg-config --cflags -- toxcore` 失败，说明构建文档/依赖准备是第一道门槛。
- #2 `startscan` 等命令没有 bot 加载，并指出没有说明 `selfrep` 要改什么（已关闭）。
- #4 指出教程没有说明要自己“感染设备”，且用户不知道如何做（开放）。
- #5 配好 qtox、看到联系人在线/离线，但发命令没有反馈，`help`/`startscan` 不可用（开放）。
- #6 不知道多个 bot 如何连接、没有 bot 的 Tox ID（开放）。
- #1 是作者自己贴图（开放）。整体主题集中在**构建、首次运行、bot onboarding、控制回路没有回执/可观测性**，与本地研究报告指出的“没有任务 ID/租约/回执”一致。

### 2.3 Mirai 原始镜像与现代变体

| 仓库 | 语言 | 快照（★ / fork；最近 push） | 关系 | 可学之处 | 质量 / 许可 / 安全备注 |
|---|---|---|---|---|---|
| [jgamblin/Mirai-Source-Code](https://github.com/jgamblin/Mirai-Source-Code) [26][27] | C | 约 9.6k★ / 约 3.5k fork；2025-10-16；archived | 2016 泄露源码的公开镜像（不是 Anna-senpai 的原始 GitHub 作者仓库）；本地 `third_party/_mirai-2016/` 记录的上游提交为 `4889a6f7...`（README-only 更新） | 经典扫描器/loader 分离、集中会话表、Bot 默认口令矩阵、IoT exploit 代码；对检测规则和协议研究有历史价值 | GPL-3.0；归档；含完整恶意代码、默认口令、随机公网扫描和旧 IoT exploit。不要在现代主机/公网运行；本地已将其隔离并在单独 `mirai/` 中重构，不应再把它接回主 Agent |
| [eksses/mirai](https://github.com/eksses/mirai) [28][29] | C + Go | 0 / 0；2026-12-19；GPL-3.0 | `jgamblin` 的直接 GitHub fork；compare diff 显示 README 重写并新增 Go Web UI 相关文件（`mirai/cnc/webui_*.go`、`webui_dist`、`WEBUI.md`），不是纯 README 镜像；README 另声称加入 Go module | 展示如何给遗留 Mirai CNC 增加嵌入式 Go Web 控制台、SSE、会话/CSRF/限速和测试；对本地 Mirai 实验栈的“只读演练 UI”有参考 | 0★ 的新 fork；README 声称“完整可工作、17 个测试、真实 MySQL/E2E 已验证”，本次没有构建或复跑；原版 CNC 仍是明文协议、共享端口、旧数据库默认值；UI 只增加操作面，不消除底层风险 |
| [AtomTM/Atomic-Mirai](https://github.com/AtomTM/Atomic-Mirai) [7] | C + Go | 19 / 10；2026-05-15 | 见 2.1；Condi-Mirai 家族的实验室变体，和本地设计谱系相关 | 小型 bot/CNC/loader 全栈，以及 SQLite 化的 CNC；可用于对照 Mirai 到 Go 控制面的迁移 | 无 LICENSE；大量 C 攻击/破坏代码；无任务账本、Scope、签名制品与审计；仅作历史对照 |
| [nyzxor/AXIS-Mirai](https://github.com/nyzxor/AXIS-Mirai) [30][31] | C + Go | 0 / 3；2026-04-01 | 2026 年的 P2P 化 Mirai 派生；README 自述“AXIS 2.0 完全去中心化 P2P，13 架构、20+ scanner”；文件树确有 `bot/p2p.c`、`p2pfile.c`、`cnc/p2p.go`、`relay/main.go` | 可研究“bot 同时做攻击/传播、UDP 命令与分块文件共享、relay 作为控制入口”的概念；不适合作为库或可信基线 | 无 LICENSE 文件；无测试/CI；README 含默认/占位口令（如 `admin`/`admin123`）和推广链接，自称 “Production Ready”，但 0★、单日 dump、未见独立验证；包含大量自动扫描/漏洞利用代码。应归类为未核实 PoC，而非成熟框架 |
| [testitok/AXIS-C2](https://github.com/testitok/AXIS-C2) [32] | 未取语言统计 | 0 / 0；2026-04-04（fork） | `nyzxor/AXIS-Mirai` 的 GitHub fork；描述改成“已不再是 Mirai，改成 P2P，仍在开发中” | 仅作分叉活跃度与 README 漂移案例 | 低可信；没有证据表明相对父仓库有可维护改进；不能当独立项目计数 |

**对 Mirai 谱系的判断**

- 公开生态里“原版镜像”很稳定（高 star/fork，但已归档），而“现代变体”大多是**低 star、新账号、短期 dump 或重传**。`eksses/mirai` 是本次唯一看到的、有明确 fork diff 和可定位新增 UI 文件的近期改进型分叉；它证明了 UI 改造可以增量做，但本报告没有验证其“完整可工作”的声明。
- `AXIS-Mirai` 的 README 把“去中心化 P2P”作为卖点，但控制入口仍是 relay/CNC，节点发现靠硬编码 seed peers，且缺少测试、许可和独立审计；这与 ToxNetV2 的“DHT 去中心化但 C2 仍中心化”是同类问题：**DHT/P2P 是传输/寻址去中心化，不等于任务语义、身份治理和信任去中心化**。
- 任何继续增加随机扫描、默认口令矩阵、自复制、破坏模块的路线都会让 Atomic-Lab 的 `Scope` 和审计叙事失效；Mirai 实验栈应继续作为隔离、可检测的靶场，而不是主 Agent 的能力来源。

### 2.4 相似 Go C2 / botnet 框架与 P2P 实验

| 仓库 | 语言 | 快照（★ / fork；最近 push） | 关系/定位 | 可学之处 | 质量 / 许可 / 安全备注 |
|---|---|---|---|---|---|
| [BishopFox/sliver](https://github.com/BishopFox/sliver) [35][36] | Go | 约 12.6k★ / 约 1.7k fork；2026-12-30 | 成熟的跨平台 adversary emulation/red-team C2，不是 botnet | 官方 README 明确支持 mTLS、WireGuard、HTTP(S)、DNS 四类 implant C2；每二进制独立非对称密钥、动态编译、原生/shellcode/反射加载、BOF/COFF；server/client 跨平台；文档与发布成熟 | GPL-3.0；功能和体量远大于 Atomic-Lab，不能为“像 Sliver”而整体引入；值得学的是**传输抽象、构建/发布工程、操作面与测试**，以及把高风险能力隔离在核心之外 |
| [Ne0nd0g/merlin](https://github.com/Ne0nd0g/merlin) [37] | Go | 约 5.7k★ / 838 fork；2026-12-29 | Go 跨平台后渗透 HTTP/2 C2 server + agent | 官方描述确认是 Go 编写的 HTTP/2 C2；README/搜索索引还列出 HTTP/1.1、TLS、h2c、HTTP/3(QUIC) 与 Agent 间 SMB/TCP/UDP P2P（这些扩展项按 README 声称，未逐项审计） | GPL-3.0；成熟但偏后渗透，不是批量 IoT/传播系统；多协议和 P2P 增加状态复杂度，Atomic-Lab 不应一次全抄；可参考传输分层与协议测试 |
| [HavocFramework/Havoc](https://github.com/HavocFramework/Havoc) [38] | Go + C/ASM（README 声称；未取语言统计） | 约 8.5k★ / 约 1.3k fork；2025-12-18 | 带 GUI/teamserver 的后渗透 C2；旗舰 Windows Demon 为 C/ASM | README 摘要展示睡眠混淆（Ekko/Zilean/FOLIAGE）、BOF、可塑 profile 等；更重要的参考是“teamserver + 多操作者 + 现代 UI + 构建产物”产品化体验 | 许可未核实（查询时许可证文件/页面抓取失败）；重 Windows 后渗透，不适合作为 Linux/IoT lab 主路径；睡眠混淆/更隐蔽的 payload 对**检测对抗**有研究价值，不应成为默认能力 |
| [InjectionSoftwareandSecurityLLC/lupo](https://github.com/InjectionSoftwareandSecurityLLC/lupo) [39][40] | Go | 37 / 8；2026-12-22 | 小型模块化 C2 server（“wolfpack” teamserver、多 listener、implant 生成） | README 列出 HTTP(S)、TCP、DNS listener、wolfpack 多人协作/聊天、客户端二进制生成、staging、webshell handler、BOF/COFF 与 PE loading；MIT 许可，适合学习 listener/插件边界、跨会话命令、发布自动化 | 37★ 的小项目，功能清单宽于可验证质量；许可宽松，但引入前需评估维护者 bus factor 和代码审计；不要把 BOF/webshell/stager 移植进 Atomic 核心 |
| [zarkones/XENA](https://github.com/zarkones/XENA) [41] | Go | 405 / 75；2025-04-26 | 全 Go 的 C2/后渗透自动化，含 c2、agent、UI、common builder、offsec modules | 文件树可见 `c2/ctrl/pipelines.go`、`modules/offsec/default-pipelines.json`、`common/builder`、agent/c2/ui 多模块与 `go.work`；说明**声明式 pipeline、模块边界、统一构建器**是 Go C2 的工程化方向 | API 许可证为 `other/NOASSERTION`，需逐字复核；最后 push 停在 2025 年，活跃度下降；UI 依赖多、功能面广，但不应以其旧攻击模块替代本地插件体系 |
| [SaturnsVoid/GoBot2](https://github.com/SaturnsVoid/GoBot2) [42][43] | Go（含 VB 工具） | 755 / 213；2021-09-24；MIT | 2017 年的 Windows Go botnet，典型“单 C2 server + bot + SQL + 管理面板” | README 列出 HTTP(S)/SQL C&C、单/选定/全部命令、bot update、系统信息、DDoS、keylogger、Tor、UPnP 等；是研究旧式 Go botnet 功能栈的完整样本 | README 自己称“更接近 advanced PoC”；包含硬编码登录后门、旧式 UAC bypass、主动防御和大量粘滞特征；仓库还提交了 `Console Server/server.key` 与 `server.crt`；最后 push 2021 年，依赖/技术均过时。只作反例与功能对照，绝不复用 |
| [AjdinHalac/Gommando](https://github.com/AjdinHalac/Gommando) [44] | Go | 4 / 4；2020-02-05 | 自称 “P2P Botnet made with Golang” | 只有 `main.go`（2,539 B）和空 README；没有可核验的 P2P、任务、持久化或测试 | 无 LICENSE；4★ 但几乎只是占位/教学 PoC；网络上把它当“Go P2P botnet 框架”会误导，不纳入能力对照 |

**补充筛选说明**

- 搜索中出现的 `aelder202/sable` 仓库页面在本次查询返回 404，故不纳入；其他搜索命中如 `teler-waf`、`OWASP-m3l3mment-framework`、`gobotnet` 等要么是防御/学习/数据集项目，要么关键词误命中，未作为 botnet 框架统计。
- “NadMesh”等 2026 年真实 Go botnet 只见于威胁情报/检测规则讨论，没有可核实的一手公开源码仓库；不混入开源框架目录。
- 上述成熟 C2 的共同点是**产品化工程**（文档、release、CI、传输抽象、UI、日志/指标、可扩展构建），而不是 README 里堆砌攻击命令；这正是 Atomic-Lab 当前最值得借鉴的部分。

---

## 3. Fork / mirror / 改进关系分析

### 3.1 副本类型判定

| 仓库/组 | 判定 | 证据 | 对 Atomic-Lab 的含义 |
|---|---|---|---|
| `mcgx1/atomic-lab` → 本地工作树 | **下游再开发**，不是 GitHub fork | 上游 0 fork；本地没有 `.git`；本地树比上游多出 Tox/Mirai/第三方目录与 2026-12-31 变更 | 本地可独立演化，但应在 README 中明确 upstream commit 与本地差异，不能声称是官方 fork；同步上游时要区分导入和重构 |
| `Sewer2K/ToxNetV2` 的 12 个 fork | **基本静止副本** | 所有返回 fork 的 `pushed_at`、大小均与父仓库相同；无独立 star 社区 | 不必追 fork；需要改进时直接基于固定版本做本地分支，并把安全修复放侧车 |
| `asarlashmit/ToxNetV2`、`L1nixxq69/ToxNetV2` | **非 fork 同名重传/变体**（未逐文件核实） | `fork:false`、0★、无描述、大小与语言不同 | 不能计入“活跃生态”；下载第三方二进制/构建脚本前需哈希与来源核验 |
| `0x4meliorate/toxnet` → AhmedSakrr/Droid-MAX 同名仓库 | **历史项目镜像** | 原始 404；同名仓库 README 引用原项目 commit 链接；均为 0★、无独立活动 | 历史链路只能作为参考；不要用“191★ 历史 star”做当前选型依据 |
| `jgamblin/Mirai-Source-Code` | **公开镜像（归档）** | 2016 创建、archived、GPL-3.0；本地 `third_party/README.md` 记录 commit 与 SHA-256 | 固定快照、只作对照；不要把它当“官方源码仓库”或可依赖的上游维护项目 |
| `jgamblin` → `eksses/mirai` | **有实质增量内容的 fork**（README + Go Web UI） | GitHub compare diff 显示新增 `mirai/cnc/webui_*.go`、`webui_dist/`、`WEBUI.md`，README 亦被重写；此前“只是 README”的猜测不成立 | 可作为“如何给 lab CNC 加 UI”的参考，但需独立复跑其测试，且不要把 UI 变成新的安全边界 |
| `AtomTM/Atomic-Mirai` → `Egida/Atomic-Mirai`、`nyzxor/Reaper-C2` | **重传/派生** | 同名、同 README/描述、低 star；GitHub 元数据无 fork 关系或仅搜索摘要自称 fork | 不要把镜像当独立项目，也不要把它们的低质量代码当上游安全基线 |
| `nyzxor/AXIS-Mirai` → `testitok/AXIS-C2` | **低可信 fork** | 父仓库 0★、3 fork、单日 dump；fork 描述改为“WIP”，无独立改进证据 | 最多作为“P2P botnet 的负面样本”，不能用于生产或实验主链 |

### 3.2 README 声称与代码/元数据对照

- **ToxNetV2：** README 自称 “Modern Go implementation”“去中心化/完全匿名”，但 GitHub 语言统计以 C 为主（C 约 11.3 MB，Go 仅约 0.2 MB），并 vendored `toxcore-0.2.22`、跨架构静态 C 库与大量 payload 模板；本地研究报告的源码审计进一步指出自动接受好友、按公钥后缀回传、broadcast 包含管理员、`popen` 原始 shell、无租约/回执。**“Go 写的薄 C2 控制器 + C bot/库集合”比“现代 Go 框架”准确。**[11][12][16]
- **ToxNetV2 许可：** 根 README 声称 MIT，但树中没有 LICENSE 文件；本地 provenance 文档明确记录“README 声称 MIT，但无 LICENSE”。这对再分发和 GPL 依赖组合是实质缺口。
- **eksses/mirai：** README 自称“有完整 console parity、17 个测试、真实 MySQL/E2E”；compare diff 证实新增 UI/文档与 Go module，但本次未复跑其测试。它自称“保留原始代码不变”，UI 增加并不等于底层明文/Telnet/默认口令风险消失。
- **AXIS-Mirai：** README 标 “Production Ready”，但元数据 0★、无测试/CI/许可证，README 自身给出默认 relay 账号口令 `admin/admin123`（QUICKSTART）并带推广链接；文件树有实现源码，但**实现存在 ≠ 达到生产质量**。
- **VisionC2：** README 声称 14 架构静态构建、六层配置混淆、TLS 1.3、RBAC、SOCKS5 中继；文件树可见 `bot/`、`cnc/`、`cnc/relay`、`setup.py` 等，支持“确有工程实现”的判断，但没有独立审计。GPL-3.0 许可证放在 `Docs/LICENSE`，GitHub 根目录不识别，属于打包细节，不应误判为“无许可”。[33][34]
- **GoBot2：** README 自己坦白是 “advanced PoC”；代码树确有 `components/DDoS.go`、`Keylogger.go`、`Spreaders.go` 等，同时提交了 `server.key`/`server.crt`，说明其安全模型（硬编码登录、私钥入库）远落后于本地 TLS pin/HMAC/Ed25519 基线。[42][43]
- **Atomic-Lab 上游：** README 描述 28 包测试通过与 21 个预构建产物，但 Git tree 同时包含 30 个 `agent-test-*` 测试残留目录；这类“先把测试产物提交进去”的发布卫生问题比代码功能更直接影响可信度。本地工作树虽在 CHANGELOG 记录清理，当前仍在测试运行中出现 `agent-test-*` 目录，说明应通过 `.gitignore` + CI 构建隔离，而不是依赖手工清理。[4]

### 3.3 可见 issue / PR 主题与限制

- **mcgx1/atomic-lab：** 查询时 `open_issues_count=0`、fork 0；由于仓库刚创建，没有可见 issue 历史。PR 列表未单独抓取，不推断数量。
- **Sewer2K/ToxNetV2：** 6 个 issue（4 开放、2 关闭）主题已列于 2.2；未见“已合并 PR 的功能改进”证据。PR API 抓取因配额失败，故不声称 PR 数为 0。
- **TokTok/go-toxcore-c：** 查询时 7 open issues；本地既有研究报告已记录 issue #48 的交叉编译限制：Linux→Windows 需预编译 c-toxcore/依赖和交叉编译器。本次未重新逐个阅读 7 个 issue，除 #48 外的主题不作推断。
- **jgamblin/Mirai-Source-Code：** 已归档且 `has_issues=false`，不适合作为活跃社区；大量 fork 不等于大量改进。
- **其他仓库：** 未逐个抓取全部 issue/PR；表里的“最近 push/star/fork”是仓库级快照，不是质量评价。

---

## 4. Atomic-Lab 缺口分析

> 目标不是把 Atomic-Lab 变成 Sliver 或 ToxNetV2；它是带 fail-closed Scope 的实验室框架。下表的判断标准是：**是否提升控制面正确性、可复现性、可观测性或安全边界**，而不是“谁的功能列表更长”。

### 4.1 已有能力（避免重复造轮子）

- TLS 1.3 + SPKI pin + HMAC 注册 + ATM2 帧；API Bearer hash、Argon2id、Admin SSH RBAC、mTLS Worker；任务 `task_assignments`、租约/重试/幂等/TTL/cancel/caps；Ed25519 签名制品与一次性下载；Agent 签名 update staging；Tox 运维通道默认拒绝/完整公钥；Mirai 独立实验室栈；多架构与本机/回环模拟测试。[6]
- 这些能力已经明显优于 GoBot2、AXIS、ToxNetV2 的原始控制面。**不要为了“功能对齐”退回简单明文协议或同步回调。**

### 4.2 缺口与建议

| 领域 | 外部参照 | 本地状态/证据 | 判断 | 建议 |
|---|---|---|---|---|
| **任务级 Scope 的 C2 侧强制** | ToxNetV2/GoBot2/AXIS 基本让调用方或 C 端自行决定目标（反例）；Sliver/Merlin 的服务端策略也不应直接照搬 | `internal/api/api.go:403-410` 允许 `attack` 等类型；创建任务只校验类型/JSON/priority/TTL，未按 `cfg.Lab` 校验网络 payload；`internal/agent/postexploit.go:650-677` 由任务 payload 的 `allowed_cidrs` 构造 Scope | **P0 正确性缺口**。API/Admin/Tox 任一操作者只要能写任务，就能让 payload 自带范围；这不是“payload 只能缩小 C2 范围”的模型 | 抽共享 `internal/taskpolicy` 或任务应用服务；落库前验证 `attack` 目标/URL、CIDR 子集、protected IP、并发/时长/请求上限；payload 只能缩小范围；Tox 默认低风险白名单；未知/无法验证即拒绝 |
| **任务读写热路径的写放大** | 其他 C2 多强调 UI/调度，但不提供可直接复制的本地修复；本地既有性能报告已给出证据 | `handleCreateTask` 对每个在线目标循环 `LeaseTaskAssignments`（`internal/api/api.go:503-524`），每次 `LeaseTaskAssignments` 都开启事务并调用 `expireAndRequeueTx`（`internal/store/task_assignments.go:340-358`）；`handleListTasks`/`handleGetTask` 在读取前调用写事务型 `RequeueExpiredTaskAssignments`（`api.go:545,564`；store `:320-335`）；Tox `handleTasks`/`handleCancel` 也在读路径调用 requeue（`internal/toxnet/router.go:234-237,318-321`） | **P0 稳定性/性能缺口**。一次 `target_selector=all` 最坏产生 O(N) 个写事务；空闲 GET 也不是纯读 | 把过期回收移至后台 reaper（固定 interval + 有界批次）；GET 只读；新增按 target 集合的批量租约事务；记录事务数、租约回收数、最老 pending 年龄；保留租赁隔离与幂等语义 |
| **可复现发布与运行时验证** | Sliver 有完整 release/CI 与多平台文档；Lupo README 记录用 GitHub Actions 自动构建；VisionC2 有一键 setup；本地 Mirai/Tox 文档明确还有未验证项 | 本地 `scripts/build-all.ps1` 为 PowerShell 流程；根目录无 `.github/workflows`；`integrations/toxnetv2/README.md:16-26,57` 说明 Linux+cgo+libtoxcore≥0.2.23 构建前提，文档化目标仍是 Linux/amd64，Windows cgo 未验证；`docs/MIRAI-LAB-EDITION.md` §8.2 明确真实 MySQL、Linux runtime、scanListen→loader→DLR→bot→CNC 端到端尚未验证 | **P0/P1 发布阻塞**。功能有源码/单元测试，不等于可部署；当前靠 Windows 主机手工重建 | 增加 Linux CI：`go test -race`、根构建矩阵、cgo sidecar 构建（容器内固定 0.2.25）、MySQL service 的 Mirai 集成测试；生成校验和、SBOM、构建日志；不把未验证二进制当默认发布物 |
| **许可与 provenance** | Sliver/Merlin GPL-3.0；Lupo MIT；VisionC2 GPL-3.0（Docs/LICENSE）；ToxNetV2 无 LICENSE；Mirai 镜像 GPL-3.0；GoBot2 MIT | 根无 LICENSE；`third_party/toxnetv2` README 自称 MIT 但无 LICENSE；Tox cgo 绑定 GPL-3.0；Mirai 快照 GPL-3.0；本地将多个来源打包但无根许可/SPDX/第三方清单 | **P0 发布前阻断**（尤其对外分发时） | 为根项目选择并加入 LICENSE；建立 `THIRD_PARTY_NOTICES`/SBOM（仓库、commit、校验和、许可证、是否链接/聚合）；对 ToxNetV2 无许可证部分先取得授权或只保留独立研究快照而不纳入发布制品；`go-licenses` 类工具加人工复核；不要把“README 写 MIT”当法律许可 |
| **多传输与受限网络可用性** | Sliver 官方 README：mTLS、WireGuard、HTTP(S)、DNS；Merlin 声称 HTTP/1.1/TLS/HTTP/2/h2c/HTTP/3 与 SMB/TCP/UDP P2P；Lupo 有 HTTP(S)/TCP/DNS listener | 本地 Agent 主线只有 TLS 1.3 + ATM2；rendezvous 能切换多个同协议端点，但不能换协议；Tox 只是 C2 侧运维入口，不是 Agent 传输 | **P2 能力缺口**。实验室默认同网段时价值有限；若要在受限网络/真实边界做实验，缺少 fallback | 第一期只考虑可选 HTTPS fallback：复用 ATM2/HMAC/pin/租约，严格证书 pin，默认关闭、独立 build tag；DNS/WireGuard 等按真实实验需求逐个设计，不引入未认证明文或自动降级 |
| **流水线/任务编排** | XENA 文件树有 `c2/ctrl/pipelines.go`、`modules/offsec/default-pipelines.json`；VisionC2 声称 Scheduled Tasks View；ToxNetV2 只是文本命令 | 本地 `internal/autopilot` 有定时 `mode=auto` 作业与 `follow_discovered_subnets`，已有 mTLS worker 租约；但 autopilot 是单类周期的单步作业，没有版本化多步 DAG、步骤依赖/回滚/暂停恢复 | **P1 高价值**；对实验室自动化比新增攻击向量更实用 | 新增纯 Go `internal/pipeline` 或扩展 `internal/autopilot`：YAML/TOML 版本化定义、步骤 ID/依赖、每步 policy、safe retry 与幂等、TTL/cancel、dry-run；每一步复用现有 job/task 表与审计；不引入独立控制面 |
| **操作面/可观测性** | Sliver GUI；Havoc GUI/teamserver；Lupo wolfpack + client 生成；VisionC2 Tor Web/TUI/Telnet；eksses/mirai 的嵌入式 Go Web UI | 本地有 Admin SSH + REST API + JSON `/api/v1/metrics`；无 GUI/TUI、无 Prometheus 文本、无 `net/http/pprof`；本地既有审查报告指出 Worker stdout 多为 `fmt`、缺 trace/阶段指标 | **P1/P2 运维缺口**。执行状态可见，但排障和跨任务关联不足 | 先做只读 Web dashboard/TUI（复用 API scope，不新建认证栈）；补 Prometheus 文本 `/metrics`、loopback-only pprof（默认关闭）、结构化 worker 日志带 `job/worker/lease/agent` 关联；指标覆盖 autopilot tick、lease reclaim、RPC 409、artifact delivery、plugin latency、DB busy |
| **安全更新/rollout** | Sliver README：动态编译与 per-binary 密钥，强调构建/发布工程；ToxNetV2 的硬编码/固定 payload 是反例 | 本地 `update` 只做下载+哈希+Ed25519 验证+staging，不做热替换（`docs/ATTACK-COVERAGE.md:19`；`docs/LAB-VM.md:166,206`）；既有架构报告指出 staging 路径/符号链接、版本/平台绑定、防降级等问题 | **P1 可靠性与安全缺口**；热替换反而会增加失败模式 | 设计“签名更新 manifest”：绑定版本、GOOS/GOARCH、URL 哈希；防降级/防重放；原子 0700 目录+O_EXCL；批次 rollout 状态（staged/verified/activated/rolled-back）；不自动热替换，保留人工确认 |
| **P2P / DHT Agent 传输** | ToxNetV2、AXIS-Mirai、Merlin README 的 P2P | 本地只在 C2 侧集成 Tox 运维入口；Agent 仍是中心 TLS/ATM2；本地研究报告明确指出 Tox 单消息 1372 B、好友关系 O(N)、无离线队列语义、DHT 不减少中心 C2 信任点 | **不建议补齐的能力**。P2P 会改变可靠性/身份/审计边界，且 cgo 破坏纯 Go 交叉构建 | 保持中心 C2；如未来确需 P2P，只做独立实验模块和威胁模型，不进主 Agent/主发布矩阵；把 Tox 继续当可选管理入口 |
| **横向 SOCKS / pivot** | VisionC2 README 有 reverse SOCKS5 relay/backconnect；Sliver 生态有 pivoting 思路（未在本报告逐项验证） | 本地有 `internal/ircbot`、`automation`、Agent 多任务和 TLS 通道，但没有 Agent 侧 SOCKS5 中继/pivot 服务 | **P2**：对授权实验室的内网可达性测试有价值，但增加目标范围与滥用面 | 在独立 build tag、默认关闭、按任务显式 Scope/时间窗/目标白名单下设计；所有代理目标在 C2 与 Agent 双重校验；审计连接元数据与字节计数；不可用时不得静默直连 |
| **反分析与隐蔽性** | Havoc、GoBot2 的 sleep obfuscation/anti-debug 等 | 本地已有 `evasion_check`、anti-debug/VM 探测、packer/loader、时间戳等；这些是 lab-only、`-enable-post-exploit` 门控 | **不应继续堆叠隐蔽性**。越多抗分析/破坏模块，越难审计且偏离检测实验目标 | 保留现有检测基准与开关；优先完善检测规则/差异对比，不移植 Havoc sleep obfuscation、AXIS 自复制或 ToxNetV2 brick/killer/locker |

### 4.3 明确“不安全/已过时、不要迁移”的清单

- ToxNetV2 `payloads/selfrep.go` 的随机公网 IPv4、硬编码 dropper、IoT exploit 批处理；`payloads/linux.go` 的 `popen` 任意 shell、cron/rc.local/systemd 粗放安装、`brick`/`killer`/`locker`；`net/admin.go` 的后缀公钥回传/广播包含管理员/status message 判平台；`tor.sh` 的全流量匿名声明。
- Mirai 原始镜像与 `AXIS-Mirai` 的默认凭据矩阵、随机公网扫描、loader/DLR 自复制、明文管理面、旧 IoT exploit；`AXIS-Mirai` 的硬编码 seed peer、默认 relay 口令、20+ 扫描器。
- GoBot2 的硬编码 C&C 登录后门、提交在仓库中的私钥/证书、旧 UAC bypass/主动防御/凭据采集和粘滞特征；GoBot2 只能作为历史功能清单。
- ToxNetV2 自带 `toxcore-0.2.22`、未固定安全版本的 cgo 依赖、`go-toxcore-c v0.2.17` 不加验证的复用；必须按本地既有报告锁定修复版并做 Linux 实际链接测试。
- P2P/DHT-to-Agent、默认 Tor 匿名承诺、用“多层 XOR/Base64”代替认证与加密（VisionC2 的“6 层混淆”不是密码学安全边界）。

---

## 5. 优先级路线图

> 原则：先让**边界可信、控制面不丢任务、构建可复现**，再增加操作面/传输。P0 是发布/正确性前置；P1 是显著工程收益；P2 是有明确实验需求再说。每一项都给出可执行的交付物与验证方式。

| 编号 | 优先级 | 交付物 | 主要落点 | 粗略验证 |
|---|---|---|---|---|
| **R1** | **P0** | 统一任务准入与 Scope 校验：为 `attack` 等带网络目标的类型建立纯 Go policy；payload 只能缩小 C2 `lab.*` 范围，目标必须是可验证 IP/CIDR；API/Admin/Tox 三条入口走同一服务；未知/不可验证直接拒绝 | 新 `internal/taskpolicy`；改 `internal/api`、`internal/admin`、`internal/toxnet`、`internal/store` 调用点；复用 `internal/propagation.Scope` | 表驱动+集成测试：越界/公网/域名/`/0`/保护 IP 拒绝且 DB 无 task；子网/精确 IP/合法端口通过；三条入口结果一致；并发/幂等重放验证；`go test -race` |
| **R2** | **P0** | 控制面热路径修复：过期回收改为后台有界 reaper；GET/列表/取消只读；广播任务批量租约（单事务或固定分块）；补事务与回收指标 | `internal/store/task_assignments.go`、`internal/api/api.go`、`internal/toxnet/router.go`、`cmd/c2`（启动 reaper） | SQLite trace/测试计数器：1000 次空闲 GET 产生 0 个写事务；N=1000 在线目标广播的 commit 数从 O(N) 降到 1 或受控批次；并发租约测试每 agent 仅一个 active lease；benchmark 与 `-race` |
| **R3** | **P0** | 发布前 provenance/许可门禁：根 LICENSE 决策；`THIRD_PARTY_NOTICES`/SBOM；逐项记录仓库、commit、SHA-256、许可证、链接/聚合方式；对 ToxNetV2 无许可源码与 GPL 依赖做分发前处理 | 根目录、`third_party/README.md`、CI license/SBOM 步骤、release 脚本 | `go-licenses`/Syft 类工具输出人工复核；CI 检查根 LICENSE、第三方清单、源码快照校验和；发布制品中不出现未声明的 GPL/无许可二进制；法务/维护者签字 |
| **R4** | **P0** | Linux 真实构建与最小 E2E 门禁：在干净 Linux 容器/CI 中构建 `tox-transport`（libtoxcore 0.2.25、libsodium、libvpx、opus）并完成离线/local-bootstrap 双侧消息 smoke；为 Mirai 栈启动 MySQL service，跑 `-init-schema`、管理员登录、模拟 bot 握手/白名单检查；记录哪些路径尚未验证 | `.github/workflows/`、`scripts/`（跨平台 check）、`integrations/toxnetv2`、`mirai/` 集成测试 fixture | 从干净 checkout 一条命令开始：根 `go test -race ./...`、sidecar `go build`/smoke、Mirai CNC `go test` + MySQL 集成；日志/产物归档；失败即阻断 release。不要用真实外网或真实设备，使用隔离 VM/loopback |
| **R5** | **P1** | 可复现发布流水线：构建矩阵（Windows/Linux/amd64/386/arm/arm64/MIPS core）、`-trimpath -ldflags`、校验和、签名 manifest、变更日志模板；停止把 `bin/` 测试产物当源码提交 | `.github/workflows/`、`scripts/build-all.ps1`、新增 `Makefile`/Linux 脚本、release 清单 | 两次干净构建产物哈希/内容可比对；release 附 SHA-256 与签名清单；CI 产出与本地脚本一致；`git status` 不出现测试数据库；发布包不含测试残留 |
| **R6** | **P1** | 版本化多步流水线/DAG：声明式步骤、依赖、每步 Scope/并发/重试策略、幂等 step ID、暂停/恢复/取消、dry-run；复用现有 job/task/lease/audit | 新 `internal/pipeline` 或扩展 `internal/autopilot`，`internal/propagatorrpc`，`internal/api`，配置模板 | 单元：DAG 拓扑/错误依赖/取消；集成：步骤重启不重复副作用任务；side-effect 步骤失败进入 `needs_reconcile`；dry-run 不落 job；审计可追踪每个 step ID；并发/租约测试 |
| **R7** | **P1** | 可观测性与只读操作台：Prometheus 文本指标、可选 loopback pprof、结构化 worker logs（job/worker/lease/agent 关联）、只读 Web/TUI（无 shell、无新认证栈） | `internal/api` 或新 `internal/telemetry`、各 worker `cmd`、`internal/store` metrics、`internal/admin`/Web 静态资源 | 指标端点有 lease/reclaim/RPC/artifact/plugin 指标；pprof 默认关闭且仅 loopback；日志无秘密；只读台无法创建/取消任务；用 API scope 测试越权/401/403；负载下指标与 DB 对账 |
| **R8** | **P1** | 安全更新 rollout：签名 manifest 绑定版本/平台/URL 哈希，防降级/重放；0700 原子 staging（O_EXCL/temp+fsync+rename）；批次发布状态与回滚手册；保持不热替换 | `internal/agent` update、`internal/artifacts`、`internal/rendezvous`/config、`cmd/c2-tool`、docs | 篡改旧版本/错误平台/错误哈希/符号链接 staging 被拒绝；并发两次更新仅一成功；staged 文件权限 0600/目录 0700；人工确认后激活；可回滚到上一已签名版本 |
| **R9** | **P2** | 可选 HTTPS fallback 传输（复用 ATM2/HMAC/pin/租约，默认关闭、独立 build tag，严格加密与 pin，不自动降级）；先不做 DNS/WireGuard/P2P | `internal/gateway`/`internal/agent` 新增传输接口，配置与证书 pin；共享协议测试 | 与 TLS 主路径的互操作/认证/重放/降级测试；关闭时二进制无该 listener；证书错配/中间人/降级直连均拒绝；负载/断开重连测试 |
| **R10** | **P2** | 可选 Scope-gated SOCKS5 pivot 实验模块：按任务显式目标白名单+时间窗，双端检查、默认关闭、审计与字节预算 | 独立 `internal/pivot`（build tag）、Agent 任务、C2 policy/审计 | 目标超出 Scope/端口拒绝；无法协商代理时失败关闭而非直连；取消/超时回收连接；审计只记录元数据与计数；与主矩阵隔离构建 |

**前五项的最小验收顺序（建议）**

1. 先做 R1 与 R2：它们修改控制面最热路径，必须先有失败用例/事务计数基线，再改代码；不要先做 UI 或协议优化。
2. 同时在独立 CI 分支做 R3/R4：先把“有哪些代码、能否在 Linux 上构建和跑最小真实交互”变成可复现证据，再决定发布版本。
3. R5–R8 在前两步稳定后并行：R6 依赖 R1 的 policy 接口；R8 依赖 R3 的签名/SBOM 口径；R7 只读台依赖 API 权限模型，不应另建一套认证。

---

## 6. 可借鉴与不借鉴清单（给实现者的压缩版）

**值得借鉴**

- Sliver：**传输接口抽象**、per-build 身份/密钥管理、跨平台构建/发布与文档纪律；只借鉴工程结构，不引入其规模。
- Lupo：**MIT 许可的模块化 listener/API 边界**、团队服务器与客户端生成、自动构建；先读代码再决定是否采用局部模式。
- XENA / VisionC2：**pipeline/模块化/一键构建的 UX 目标**；只借用产品化思路，不复制其攻击或自复制模块。
- eksses/mirai：**在隔离实验中给遗留 CNC 加只读/受限 Web UI 的增量方法**；保留本地独立栈和回环默认值。
- ToxNetV2 / 0x4meliorate：**Tox 公钥身份与 C2 侧 sidecar 边界**（本地已实现大半）；不照搬其控制面、依赖和 payload。
- GoBot2 / GoBot 系列：完整的旧式 Go botnet 功能清单和反面教材；不要使用其硬编码登录、提交密钥、旧 UAC/防分析与传播代码。

**不借鉴 / 应淘汰**

- 任何默认随机公网扫描、自动凭据喷洒、IoT 自复制、默认口令矩阵、明文管理面、`popen` 任意 shell、破坏/勒索/擦除模块。
- 把 DHT/P2P 当作“无中心信任”的证明；把 XOR/Base64/多层混淆当作加密；把 README 的测试/生产声明当作验收证据。
- 为追 star/功能列表引入更多预编译二进制、未固定依赖或许可不明源码；当前更缺的是**可验证、可复现、可审计**。

---

## Sources

以下均为本次实际访问或查询到的真实 URL；标 404 者为查询时状态，用于记录仓库生命周期而非推荐。

1. https://github.com/mcgx1/atomic-lab
2. https://api.github.com/repos/mcgx1/atomic-lab
3. https://api.github.com/repos/mcgx1/atomic-lab/commits?per_page=10
4. https://api.github.com/repos/mcgx1/atomic-lab/git/trees/9f8d31d8249ade2a331968f2e53bf59af5d4e3aa?recursive=1
5. https://api.github.com/repos/mcgx1/atomic-lab/forks?per_page=100&sort=newest
6. https://github.com/mcgx1/atomic-lab/blob/main/README-SOURCE.md
7. https://github.com/AtomTM/Atomic-Mirai
8. https://github.com/Egida/Atomic-Mirai
9. https://github.com/nyzxor/Reaper-C2
10. https://github.com/CirqueiraDev/KryptonC2
11. https://github.com/Sewer2K/ToxNetV2
12. https://api.github.com/repos/Sewer2K/ToxNetV2
13. https://api.github.com/repos/Sewer2K/ToxNetV2/forks?per_page=100&sort=newest
14. https://api.github.com/repos/Sewer2K/ToxNetV2/issues?state=all&per_page=100
15. https://api.github.com/repos/Sewer2K/ToxNetV2/commits?per_page=20
16. https://api.github.com/repos/Sewer2K/ToxNetV2/languages
17. https://github.com/0x4meliorate/toxnet
18. https://deps.dev/project/github/0x4meliorate%2ftoxnet
19. https://github.com/AhmedSakrr/toxnet
20. https://github.com/Droid-MAX/toxnet
21. https://github.com/asarlashmit/ToxNetV2
22. https://github.com/L1nixxq69/ToxNetV2
23. https://github.com/TokTok/go-toxcore-c
24. https://api.github.com/repos/TokTok/go-toxcore-c
25. https://github.com/TokTok/c-toxcore
26. https://github.com/jgamblin/Mirai-Source-Code
27. https://api.github.com/repos/jgamblin/mirai-source-code
28. https://github.com/eksses/mirai
29. https://github.com/jgamblin/Mirai-Source-Code/compare/master...eksses:mirai:master.diff
30. https://github.com/nyzxor/AXIS-Mirai
31. https://github.com/nyzxor/AXIS-Mirai/blob/master/README.md
32. https://github.com/testitok/AXIS-C2
33. https://github.com/Syn2Much/VisionC2
34. https://github.com/Syn2Much/VisionC2/blob/main/Docs/LICENSE
35. https://github.com/BishopFox/sliver
36. https://raw.githubusercontent.com/BishopFox/sliver/master/README.md
37. https://github.com/Ne0nd0g/merlin
38. https://github.com/HavocFramework/Havoc
39. https://github.com/InjectionSoftwareandSecurityLLC/lupo
40. https://raw.githubusercontent.com/InjectionSoftwareandSecurityLLC/lupo/main/README.md
41. https://github.com/zarkones/XENA
42. https://github.com/SaturnsVoid/GoBot2
43. https://raw.githubusercontent.com/SaturnsVoid/GoBot2/master/README.md
44. https://github.com/AjdinHalac/Gommando
45. https://ungh.cc/repos/SaturnsVoid/GoBot2
46. https://ungh.cc/repos/BishopFox/sliver

### 本地依据

- `atomic-lab-main/README-SOURCE.md`（设计来源、本地能力、未实现项）
- `atomic-lab-main/CHANGELOG.md`（2026-12-31 Tox/Mirai/协议向量与优化记录）
- `atomic-lab-main/docs/TOXNET-V2-RESEARCH.md`（ToxNetV2 源码审计、Tox 限制与依赖安全）
- `atomic-lab-main/docs/MIRAI-LAB-EDITION.md`（Mirai 镜像 commit、改造点、未完成的运行时验证）
- `atomic-lab-main/third_party/README.md`（ToxNetV2/Mirai/c-toxcore 快照 provenance 与校验和）
- `atomic-lab-main/integrations/toxnetv2/README.md`（Tox sidecar 构建前提与 JSONL 安全边界）
- `atomic-lab-main/internal/api/api.go:403-410,423-451,503-524,533-565`（任务类型、创建校验、广播租约、读路径 requeue）
- `atomic-lab-main/internal/store/task_assignments.go:318-358`（租约与过期回收事务）
- `atomic-lab-main/internal/agent/postexploit.go:650-677`（`attack` 的 payload 自报 Scope）
- `atomic-lab-main/internal/toxnet/router.go:234-237,318-321`（Tox 读/取消路径 requeue）
- `atomic-lab-main/docs/OPERATIONS.md:113`（无 Prometheus 文本端点）
- `atomic-lab-main/docs/ATTACK-COVERAGE.md:19`、`docs/LAB-VM.md:164-166,206`（update 仅 staging、不热替换）
