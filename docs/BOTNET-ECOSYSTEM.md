# Botnet 生态接入：离线源码集合、内嵌目录与受控适配层

> 状态基线：2026-12-31（Asia/Shanghai）。采集来源为 `docs/research/` 中 6 份 GitHub 生态/漏洞调研报告去重后的 122 个仓库。
> 本文档描述的“查询/统计/校验”都是**静态元数据查询或文件系统存在性检查**，不包含任何样本的构建、运行或动态分析。

## 1. “合并所有僵尸网络”在这里指什么

`botnet-sources/` 采集了 122 个公开的僵尸网络、C2、Loader/规避、DDoS 工具与漏洞 PoC 仓库，但**不是**把这些源码并入 Atomic-Lab 的 Go 模块，也不是把它们的能力接入运行时。接入分为三层，版本化边界各不相同：

| 层 | 位置 | 是否随仓库版本化 | 内容 |
|---|---|---|---|
| 采集层（样本） | `botnet-sources/`（含 6 个分类目录、`_zips/`、`manifest.jsonl`、`_tools/`、嵌套 `go.mod`） | **否**，被根 `.gitignore` 的 `/botnet-sources/` 忽略 | 120 个已下载仓库的解压源码与 ZIP，约 3.66 GiB；1 个超限未下载，1 个 404 |
| 目录层（元数据） | `internal/botnet/catalog.json`、`internal/botnet/families.go` | **是** | 122 条紧凑目录记录（约 31 KB，`//go:embed`）与人工维护的家族/类别画像；不含源码、ZIP 或 manifest |
| 接口层（只读） | `internal/botnet` 包、`cmd/botnet-catalog` CLI、本文档 | **是** | 查询（stats/list/show/families）与文件系统校验（verify）；未来适配器只能消费结构化元数据 |

因此：

- 重新 `git clone` 本仓库后，`stats` / `list` / `show` / `families` 以及 Go API **开箱即用**（目录已嵌入二进制）；`verify` 需要另取 `botnet-sources/`，否则会明确报“未找到集合”。
- 版本化的是“有哪些仓库、各自状态/大小、如何分类、如何查询、如何校验”，**不是**样本本体。
- `botnet-sources/go.mod` 是嵌套模块，根模块的 `go build ./...` / `go test ./...` 不会编译其中任何源码；根 `go.mod` 未修改。
- 采集目录里的源码全部是**未受信任的第三方代码/恶意样本**，只能做静态阅读、哈希校验或隔离分析；详见第 7 节。

## 2. 架构与数据流

```text
docs/research/*.md（GITHUB-IOT-BOTNETS / GITHUB-C2-FRAMEWORKS /
                   GITHUB-LOADER-EVASION / GITHUB-DDOS-TOOLS /
                   GITHUB-ECOSYSTEM-MAP / RECENT-CAMPAIGNS-2025-2026）
        │  人工调研、静态分类
        ▼
botnet-sources/                                  [.gitignore；嵌套 go.mod；untrusted]
  _manifests/catalog.csv  ──┐
  <category>/<owner>__<repo>/│
  <category>/_zips/<owner>__<repo>.zip
  <category>/manifest.jsonl  │
  _tools/download-repo.mjs   │
                             ▼
        internal/botnet/generate.go  （go generate ./internal/botnet）
                             │  只提取 8 列元数据，规范化 status，校验路径/大小
                             ▼
        internal/botnet/catalog.json  （紧凑 JSON，122 条，约 31 KB，随仓库版本化）
                             │  //go:embed
                             ▼
        internal/botnet 包
          Entry / CatalogStats / FilterOptions / FamilyProfile / VerifyReport
          All / Get / Filter / Stats / Categories / Families / Family /
          FamiliesFor / FamilyIDsForRepo / Verify / SourcePath / ArchivePath
                             │
        ┌────────────────────┼──────────────────────────┐
        ▼                    ▼                          ▼
  cmd/botnet-catalog   未来受控适配器（尚未实现）    docs/BOTNET-ECOSYSTEM.md
  stats/list/show/     只能读取结构化目录/画像，
  families/verify      不得直接执行、编译或导入样本
```

数据流的关键约定：

- `catalog.csv` 是下载器产物（位于被忽略的集合内），**不随 git 版本化**；`internal/botnet/catalog.json` 是它在仓库中的版本化快照。增删仓库后必须重新 `go generate` 并提交新的 `catalog.json`。
- `generate.go` 带 `//go:build ignore`，不属于包构建；它不导入 `internal/botnet`（避免“生成器依赖待生成文件”的循环），而是镜像同一 JSON 结构并做严格校验：未知 status、重复 repo、非 `owner/name` 形式、非安全 category、已下载条目缺 branch/非正 archive_bytes、未下载条目带非零大小等都会直接失败。
- `families.go` 是人工维护的静态分类，只引用目录里的 `owner/repo`；测试保证画像引用的每个仓库都在目录中、每个目录条目至少被一个画像覆盖、category 画像与目录分类完全一致。
- `verify.go` 只做 `os.Stat` / `os.ReadDir`（不读文件内容、不解压、不哈希、不联网）。

## 3. 采集现状

### 3.1 总量

| 项目 | 数值 |
|---|---:|
| 去重仓库条目 | 122 |
| 成功下载（规范化为 `downloaded`） | **120**（119 条 `downloaded` + 1 条 `downloaded_existing`） |
| 归档超限未下载（`too_large`） | 1 |
| 404 / 无法识别默认分支（`not_found`） | 1 |
| ZIP 归档总量（`archive_bytes` 合计） | 1,466,970,524 B ≈ 1.37 GiB（约 1,399 MiB） |
| 解压后总量（`extracted_bytes` 合计） | 2,464,810,003 B ≈ 2.30 GiB（约 2,351 MiB） |
| 解压文件数（`files` 合计） | 89,561 |

状态规范化规则（生成器内实现，`botnet.NormalizeStatus` 同规则）：

| `catalog.csv` 原始值 | `catalog.json` 的 `status` | `success` | 说明 |
|---|---|---|---|
| `downloaded` | `downloaded` | `true` | 已下载并解压 |
| `downloaded_existing` | `downloaded` | `true` | 仅 `2476818641/Blackout`；原备注“already existed; verified by second downloader run”保留在 `notes` |
| `too_large` | `too_large` | `false` | `illusionsec/DDOS-archive`，超过 600 MiB 下载上限 |
| `not_found_or_no_default_branch` | `not_found` | `false` | `0x4meliorate/toxnet`，GitHub 404 |

`local_source_path` 仅对成功条目填写，形如 `botnet-sources/<category>/<owner>__<repo>`；未成功条目为空字符串。ZIP 的期望位置是 `<root>/<category>/_zips/<owner>__<repo>.zip`（旧式 `downloaded_existing` 若是从既有目录发现，也同样有归档）。

### 3.2 分类明细

| category | 条目 | 已下载 | ZIP 字节 | 解压字节 | 文件数 |
|---|---:|---:|---:|---:|---:|
| `c2-frameworks` | 28 | 27 | 171,736,455 | 320,299,080 | 11,241 |
| `ddos-tools` | 24 | 24 | 27,492,900 | 51,213,933 | 867 |
| `ecosystem-extras` | 16 | 16 | 205,972,924 | 691,953,195 | 22,504 |
| `iot-botnets` | 21 | 20 | 739,666,604 | 1,017,516,202 | 34,753 |
| `loaders-evasion` | 21 | 21 | 14,780,549 | 31,546,811 | 1,282 |
| `vuln-pocs` | 12 | 12 | 307,321,092 | 352,280,782 | 18,914 |

分类是**下载器目录分类**，不是质量或许可证背书；同一仓库可能是 fork、镜像、README 再包装或分析资料（例如 `gelusus/wxvl` 是 99 MB 级的资料库，`Hariru0x00/IoT-Botnet-Analysis`、`deepfield/public-research` 是分析/IOC 资料而非源码）。

## 4. 分类与家族映射

目录分类（6 个 category）回答“下载到了哪里”；**家族/工具画像（27 个 profile）**回答“这份材料在生态里是什么、覆盖到什么程度”。两者都只做静态归类。

每个 `FamilyProfile` 带有：

- `kind`：`family`（家族）、`toolkit`（工具链/原语）、`category`（目录总览）；
- `group`：`iot-botnet`、`c2`、`loader-evasion`、`ddos`、`campaign-poc`、`ecosystem`；
- `summary`、`c2_model`、`capabilities`：来自公开 README 与调研报告的静态描述；
- `repos` / `related_repos`：目录中的直接关联仓库与外围资料/依赖（都必须在 `catalog.csv` 里存在）；
- `coverage`：覆盖程度（直接源码 / 合集内 / 仅分析工具 / 仅参考 / 未取得）；
- **`classification: "static-research-classification"` 与 `runtime_verified: false`**：每个画像都显式标记，不是运行时验证结论；
- `source_docs`：对应的 `docs/research/*.md` 或 `docs/BOTNET-ATTACK-TECHNIQUES.md` 等依据文档（测试会检查文件存在）。

### 4.1 主要家族 / 工具画像

| profile id | 名称 | 主要关联仓库（直接/相关） | 覆盖判断（静态） |
|---|---|---|---|
| `mirai` | Mirai | `jgamblin`、`hhy5277`、`security-prince`、`Cyb3rHash`、`Linkatplug` 的 Mirai-Source-Code；`eksses/mirai`、`1Birdo/Mirai-Variant`、`USBBios/Joker-Mirai`、`Skotizo/Mirai-Spray`、`threatland/TL-BOTS`；相关：`Hariru0x00`、`deepfield`、`xuguowong/Mirai-MAL` | 直接镜像/变种/合集；`jgamblin` 为 2016 泄露快照；`1Birdo` 明确不完整；分析类不算源码 |
| `gafgyt-bashlite` | Gafgyt / Bashlite | `ifding/iot-malware`、`threatland/TL-BOTS` | 仅合集内（`BASHLITE/`、`lizkebab/`、`TL.QBOT`）；调研未发现 2024–2026 独立完整新源码 |
| `qbot` | QBot（IoT，Lizkebab/Torlus 谱系；**不是** Qakbot 银行木马） | `threatland/TL-BOTS`、`ifding/iot-malware`、`illusionsec/DDOS-archive` | 仅间接；`DDOS-archive` 为 `too_large` 未下载 |
| `mozi` | Mozi | `kn0wl3dge/mozitools` | 仅分析/解包工具；无完整 Mozi 源码；`track` 会连真实 DHT，禁止在实验环境运行 |
| `hajime` | Hajime | 无 | 仅参考；调研只发现分析/IOC/文档，未见可核实公开源码 |
| `atomic-mirai` | Atomic-Mirai / Condi-Mirai 衍生 | `AtomTM/Atomic-Mirai`、`lion001am/Condi-Mirai`、`Egida/Atomic-Mirai`、`mahdixser/SX-C2`、`nyzxor/Reaper-C2` | 直接源码/衍生；`Reaper-C2` 仅自述为 fork，未完整审阅；README 的 layer7/OVH/NFO 绕过宣称未验证 |
| `toxnet` | ToxNet / ToxNetV2 | `Sewer2K/ToxNetV2`、`Meresye`、`testitok`(×2)、`doop23`、`AhmedSakrr`、`Droid-MAX`、`L1nixxq69`、`asarlashmit`、`0x4meliorate/toxnet`；相关：`TokTok/c-toxcore`、`TokTok/go-toxcore-c` | 上游/分叉；`0x4meliorate` 为 `not_found`；ToxNetV2 的 C2 是**中央中继**，DHT 只做寻址 |
| `byob` | BYOB (Build Your Own Botnet) | `malwaredllc/byob` | 直接源码；Python 中央反连 C2 + Web/Console + SQLite；安全宣称未验证 |
| `arachnec2` | ArachneC2 | `portbuster1337/ArachneC2` | 直接源码；libp2p DHT/GossipSub/直连流 + protobuf/Ed25519，operator 与 implant 对等 |
| `hydra` | Hydra P2P botnet | `hoangtuvungcao/hydra_botnet_p2p` | 直接源码；CNC master + UDP gossip/DHT/tracker；调研记录仓库内提交了示例密钥/默认口令，不可安全复用 |
| `axis-c2` | AXIS-Mirai / AXIS-C2 | `nyzxor/AXIS-Mirai`、`testitok/AXIS-C2` | 直接源码；UDP 49152 命令 + 49153 分块文件种子分发；调研称 P2P 命令/文件协议无认证/签名 |
| `visionc2` | VisionC2 | `Syn2Much/VisionC2` | 直接源码；中央 TLS + Tor 管理面 + SOCKS + RBAC/caps；README 与架构文档的认证算法互相矛盾 |
| `general-c2` | 通用/红队 C2（对照） | `BishopFox/sliver`、`HavocFramework/Havoc`、`Ne0nd0g/merlin`、`zarkones/XENA` | 直接源码；仅作架构对照，不属于僵尸网络家族 |
| `panix` | PANIX | `Aegrah/PANIX` | 直接源码；Linux 持久化框架（README 称 87 种技术、成对 setup/revert），调研归为检测工程导向，仍是不可信 shell |
| `harmless` | hARMless | `litemars/hARMless` | 直接源码；ARM64/x86-64 ELF packer/loader，inplace/memfd 后端、反分析、自删除；作者承认密钥内嵌在产物中、GCM 只做完整性 |
| `rpack` | rPack | `NeKroFR/rPack` | 直接源码；Rust ELF packer（x86-64，`--anti-vm`），调研记录无许可证文件 |
| `memfd-elf-loaders` | memfd / ELF 内存加载器 | `guitmz/memrun`、`kinokopio/memfd_elf`、`tanc7/LinuxShellcodeOrELFRunner`、`9nickss/shellcode-runner`、`guitmz/ezuri`、`litemars/hARMless` | 直接源码；`memfd_create`+`execve`、进程内 ELF/shellcode 映射、部分含下载/自删除/进程名伪装；是原语不是完整 botnet |
| `mhddos` | MHDDoS | `MatrixTM/MHDDoS` | 直接源码；Python 3.11+，README/调研约 25 项 L7 + L4/放大方法；未执行验证 |
| `ufonet` | UFONet | `epsylon/ufonet` | 直接源码；Python/Scapy，滥用开放重定向作为“zombies” + L3/L4 协议洪泛 |
| `goldeneye` | GoldenEye | `jseidl/GoldenEye` | 直接源码；经典 Python L7 Keep-Alive + no-cache 工具，2023 后停更 |
| `slowloris` | Slowloris | `gkbrk/slowloris`、`itsankoff/slowloris` | 直接源码；Python（MIT）半开连接 + 慢速头部；Go 变体带本地测试服务器，低星 |

### 4.2 类别画像

| profile id | category | 条目/已下载 | 说明 |
|---|---|---:|---|
| `iot-botnets` | `iot-botnets` | 21 / 20 | Mirai 镜像与变种、Atomic/Condi-Mirai、Gafgyt/QBot 合集、Mozi 工具、研究/IOC 资料混排 |
| `c2-frameworks` | `c2-frameworks` | 28 / 27 | 中央与 P2P C2、Tox 中继、区块链 dead-drop、分析仓库；`0x4meliorate/toxnet` 缺失 |
| `loaders-evasion` | `loaders-evasion` | 21 / 21 | ELF loader/packer、内存执行、持久化、进程隐藏、LKM rootkit 与合法 UPX 基线 |
| `ddos-tools` | `ddos-tools` | 24 / 24 | 独立 DDoS 工具与放大 PoC（不是僵尸网络）；大量低星重写，README 宣称未验证 |
| `vuln-pocs` | `vuln-pocs` | 12 / 12 | 2024–2026 活动入口的 CVE PoC、扫描器、nuclei 模板、IOC/研究数据；不是 botnet 源码 |
| `ecosystem-extras` | `ecosystem-extras` | 16 / 16 | ToxNet/Atomic-Mirai fork、Tox 核心库、Sliver/Havoc/Merlin 等对照、公开 atomic-lab 上游 |

`vuln-pocs` 关联的近期条目包括：CVE-2025-55182（React2Shell / React Server Components 预认证 RCE，`msanft`、`lachlan2k`、`assetnote/react2shell-scanner`）、CVE-2025-24016（Wazuh）、CVE-2025-20281（Cisco ISE）、CVE-2025-24893（XWiki）、CVE-2024-12856（Four-Faith）、CVE-2024-7120（Raisecom）、CVE-2024-3721（TBK DVR，`netsecfish/tbk_dvr_command_injection`）、`projectdiscovery/nuclei-templates`、`synthient/public-research`、`Ostorlab/agent_asteroid`。**收录不代表 PoC 可用、曾被在野利用或利用成功**；证据质量与前提条件见 `docs/research/RECENT-CAMPAIGNS-2025-2026.md`。

完整画像（含每个 profile 的 summary、capabilities、coverage、source_docs）请用 `botnet-catalog families` 或直接阅读 `internal/botnet/families.go`。

## 5. 如何查询

### 5.1 构建与环境

```powershell
Set-Location 'Y:\源码\源码\atomic-lab-main'
$go = 'Y:\源码\.tools\go\bin\go.exe'
$env:GOPATH = 'Y:\源码\.tools\gopath'
$env:GOMODCACHE = 'Y:\源码\.tools\gomodcache'
$env:GOCACHE = 'Y:\源码\.tools\gocache'
$env:GOENV = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'https://goproxy.cn,direct'

& $go build -o .\bin\botnet-catalog.exe .\cmd\botnet-catalog
```

CLI 是纯 Go、零第三方依赖；`internal/botnet` 同样只用标准库。

### 5.2 CLI

```text
botnet-catalog [-json] <command> [flags]

  stats                 总量：状态计数、分类计数、字节数、文件数
  list                  列表；支持 --category / --status / --search
  show <owner/repo>     单条详情 + 关联家族画像
  families              27 个家族/工具/类别画像（静态分类）
  verify [-root <path>] 检查本地解压目录与 _zips 归档（存在/非空/大小）
  help                  帮助
```

- `-json` / `--json` 可放在命令前或命令后、参数任意位置，输出合法 JSON。
- `list` 的 `--search` 大小写不敏感，空格分隔的多个词是 **AND**；匹配范围是 `repo`、`category`、`notes` 以及该条目关联画像的 `id`/`name`/`aliases`（不匹配 summary/capabilities）。
- `--status` 接受规范值 `downloaded` / `too_large` / `not_found`，也接受 `all`、原始拼写 `downloaded_existing`、`not_found_or_no_default_branch`；未知状态返回空结果且退出码为 0（不是错误）。
- `--category` 大小写不敏感。

示例：

```powershell
$cli = '.\bin\botnet-catalog.exe'

& $cli stats
& $cli stats -json

& $cli list --category ddos-tools
& $cli list --status too_large
& $cli list --search slowloris -json
& $cli list --category c2-frameworks --status not_found --search toxnet -json
& $cli list --search "hARMLESS"

& $cli show jgamblin/Mirai-Source-Code
& $cli show -json malwaredllc/byob

& $cli families
& $cli families -json

& $cli verify
& $cli verify -root .\botnet-sources -json
& $cli verify -root . -json          # 也接受“包含 botnet-sources/ 的仓库根”
```

`verify` 的 `-root` 省略时，从当前目录向上查找：当前目录或任意祖先若含 `_manifests/catalog.csv`，或含 `botnet-sources/_manifests/catalog.csv`，即作为集合根；在仓库内从 `internal/...`、`cmd/...`、甚至 `botnet-sources/iot-botnets/` 运行都能找到。显式 `-root` 时接受集合根，也接受包含 `botnet-sources/` 的仓库根；若路径存在但不含清单，则按普通目录检查并报告失败。

输出形态：

| 命令 | 文本 | `-json` |
|---|---|---|
| `stats` | 汇总 + 分类表 | `CatalogStats` 对象：`total/downloaded/too_large/not_found/failed/by_status/by_category/archive_bytes/extracted_bytes/files` |
| `list` | 表格（REPO/CATEGORY/STATUS/ARCHIVE BYTES/FILES/EXTRACTED BYTES/NOTES）+ 本页小计 | `[]Entry` 数组（无匹配为 `[]`），保持 `catalog.csv` 顺序 |
| `show` | 字段行 + `families: id (kind), ...` | `{"entry": Entry, "families": [{"id","name","kind","group"}]}` |
| `families` | 每个画像的可读块（kind/group/classification/runtime_verified/summary/c2_model/capabilities/repos/coverage/source_docs） | `[]FamilyProfile` |
| `verify` | root、entries 汇总、skipped 行、失败明细、`verdict: PASS/FAIL` | `VerifyReport`：`root/total/checked/ok/failed/skipped/results[]`；每个 result 含 `repo/category/status/ok/skipped/source_path/source_ok/archive_path/archive_ok/archive_size/expected_archive_bytes/problems` |

当前数据上的真实输出示例：

```text
> botnet-catalog stats
Botnet source catalog (embedded metadata, 122 entries)
  entries:          122
  downloaded:       120
  failed:           2 (too_large: 1, not_found: 1)
  archive bytes:    1,466,970,524 (1.37 GiB)
  extracted bytes:  2,464,810,003 (2.30 GiB)
  files:            89,561
...
> botnet-catalog list --search slowloris
REPO                 CATEGORY    STATUS      ARCHIVE BYTES  FILES  EXTRACTED BYTES  NOTES
gkbrk/slowloris      ddos-tools  downloaded  5,363          5      12,127           -
itsankoff/slowloris  ddos-tools  downloaded  291,212        12     294,075          -

2 entries (downloaded 2, too_large 0, not_found 0); archive bytes 296,575 (289.62 KiB); extracted bytes 306,202 (299.03 KiB); files 17
> botnet-catalog show jgamblin/Mirai-Source-Code
repo:               jgamblin/Mirai-Source-Code
category:           iot-botnets
status:             downloaded
success:            true
branch:             master
archive_bytes:      180,703
files:              79
extracted_bytes:    500,629
local_source_path:  botnet-sources/iot-botnets/jgamblin__Mirai-Source-Code
notes:              -
families:           mirai (family), iot-botnets (category)
> botnet-catalog verify
root:     Y:\源码\源码\atomic-lab-main\botnet-sources
entries:  122 (checked 120, ok 120, failed 0, skipped 2)
skipped:  illusionsec/DDOS-archive (too_large)
skipped:  0x4meliorate/toxnet (not_found)
verdict:  PASS
```

退出码约定：

| 退出码 | 含义 |
|---|---|
| `0` | 成功；`verify` 表示所有 checked 条目通过（skipped 不计失败）；`list` 无匹配、`--status` 未知值均仍为 0 |
| `1` | `verify` 失败（缺失/空目录/归档缺失或大小不符）或 I/O 错误、根路径不存在 |
| `2` | 用法错误：未知命令/flag、参数个数不对、`show` 找不到仓库、`list`/`verify` 多出位置参数 |

`verify -json` 即使校验失败也把完整报告写到 stdout，退出码为 1；`verify` 路径错误或发现不到集合时写 stderr、stdout 为空、退出码 1。

### 5.3 Go API

```go
import "atomic-lab/internal/botnet"

all := botnet.All()                                   // 122 条，副本，catalog.csv 顺序
entry, ok := botnet.Get("jgamblin/Mirai-Source-Code") // owner/repo，大小写不敏感
hits := botnet.Filter(botnet.FilterOptions{
    Category: "ddos-tools",
    Status:   "downloaded",
    Search:   "slowloris",
})
stats := botnet.Stats()                              // CatalogStats
profiles := botnet.Families()                        // 27 个画像，深拷贝
profile, ok := botnet.Family("Mirai")                // 按 id / name / alias 查找
related := botnet.FamiliesFor("malwaredllc/byob")    // 该仓库关联的家族与类别画像
report, err := botnet.Verify(root)                   // 文件系统校验；根不可用才返回 err
```

约定：`All` / `Filter` / `Families` / `Family` / `FamiliesFor` 都返回副本（切片独立），调用方修改不会污染包内数据；`Filter` 无匹配返回非 nil 空切片；`Get` 未命中返回 `(Entry{}, false)`；`FilterOptions{}` 等价于全部条目。

### 5.4 重新生成内嵌目录

`catalog.json` 是生成物，不要手改。生成器在 `internal/botnet/generate.go`：

```powershell
Set-Location 'Y:\源码\源码\atomic-lab-main'
& $go generate ./internal/botnet
# 等价于（在 internal/botnet 目录下）：
#   go run generate.go
# 或显式指定：
#   go run .\internal\botnet\generate.go -csv .\botnet-sources\_manifests\catalog.csv -out .\internal\botnet\catalog.json
```

- `go generate` 会把工作目录设为包目录，因此默认读取 `../../botnet-sources/_manifests/catalog.csv`、写出 `catalog.json`。
- 生成器只输出 8 个 CSV 字段 + 规范化的 `status`、`local_source_path`、`success`，紧凑单行 JSON（约 31 KB，122 条），不嵌入源码/ZIP/manifest，也不联网。
- 生成器严格校验表头、整数非负、repo 去重与 `owner/name` 格式、category 安全、已下载条目的 branch/archive_bytes、未下载条目的零大小；任何不符都会以非零退出并指出 CSV 行号。
- 生成后运行 `go test -count=1 ./internal/botnet ./cmd/botnet-catalog`；若仓库总数/状态/字节数/分类数变化，需同步更新测试里的期望值（这是有意的“目录变更必须显式评审”闸门）。

## 6. 如何新增一个仓库

1. **先记录调研依据**：在 `docs/research/` 对应报告里补来源、仓库质量、许可证与相关性；家族归类必须能追溯到调研文档或 README。
2. **隔离下载**：用现有 `botnet-sources/_tools/download-repo.mjs <owner/repo> --out <category> --max-mb 600`（Node 路径见 `botnet-sources/README.md`）。下载器会写入 `_zips/<owner>__<repo>.zip`、`<owner>__<repo>/` 和 `<category>/manifest.jsonl`（含 SHA-256）。下载与解压都不要在联网生产主机上进行；不要把样本放进 Go module。
3. **更新清单**：运行 `_tools/make-catalog.mjs` 重新生成 `CATALOG.md` 与 `_manifests/catalog.csv`，确认新行的 `status/branch/archive_bytes/files/extracted_bytes/notes`。若新增 category，需要同时新增/调整 category 画像与文档分类表。
4. **重新生成内嵌目录**：`go generate ./internal/botnet`。不要手改 `catalog.json`。
5. **更新家族画像**：在 `internal/botnet/families.go` 把新仓库加入合适的 `repos`（直接关联）或 `related_repos`（外围/分析/依赖）；若开辟新类别，增加一个 `KindCategory` 画像并让 `CatalogCategories` 指向新分类。保持 `Classification: ClassificationStatic`、`RuntimeVerified: false`，并在 `coverage` 中写明是直接源码、合集内、仅分析工具还是仅参考。
6. **更新测试期望**：`internal/botnet/catalog_test.go` 与 `verify_test.go` 中的 122/120/1/1、字节总量、分类计数是硬编码闸门，需要按新事实修改；`families_test.go` 会校验画像引用都存在、每个条目至少被一个画像覆盖、category 画像与目录分类完全一致。
7. **验证**：
   ```powershell
   & 'Y:\源码\.tools\go\bin\gofmt.exe' -l -w .\internal\botnet .\cmd\botnet-catalog
   & $go test -count=1 ./internal/botnet ./cmd/botnet-catalog
   & $go vet ./internal/botnet ./cmd/botnet-catalog
   & $go build -o .\bin\botnet-catalog.exe .\cmd\botnet-catalog
   & .\bin\botnet-catalog.exe verify -root .\botnet-sources
   ```
8. **提交**：只提交版本化内容（`catalog.json`、Go 代码、测试、本文档）；`botnet-sources/` 保持被忽略。不要为接入样本去改根 `go.mod`/`go.sum` 或把样本加入任何构建标签。

## 7. 安全边界

- **样本是不可信数据，永不执行**：`botnet-sources/` 包含真实僵尸网络/C2/Loader/DDoS/PoC 源码，可能含硬编码 C2、凭据、密钥、过期依赖、构建脚本与恶意代码。禁止在宿主机或联网环境编译、运行、安装依赖、`go test`、执行仓库脚本或导入其中的代码；只做静态阅读、哈希核对或在隔离 VM/容器中分析。`go vet`/`go test` 都不要指向 `botnet-sources/...`（嵌套 `go.mod` 也阻止根模块误纳入）。
- **本组件不读样本内容**：`internal/botnet` 只嵌入 `catalog.json`，不嵌入源码、ZIP 或 `manifest.jsonl`；`Verify` 只做 `Stat`/`ReadDir`（存在、是否目录/普通文件、非空、ZIP 大小等于 `archive_bytes`），不哈希、不解压、不解析、不联网、不写文件。CLI 的查询全部只读内存中的元数据。
- **`verify` 的保证有限**：它证明“120 个已下载条目的解压目录存在且非空、对应 ZIP 存在且字节数等于目录记录”，**不**证明归档未被篡改（未比对 `manifest.jsonl` 中的 SHA-256）、**不**证明解压完整（Windows 下个别符号链接未创建）、**不**证明源码可构建、**不**证明任何样本行为。`too_large`/`not_found` 条目被明确跳过（`skipped: true, ok: true`），不会伪装成“已通过内容校验”。
- **家族画像是静态研究分类**：所有 27 个画像的 `classification` 固定为 `static-research-classification`，`runtime_verified` 固定为 `false`；能力、C2 模型、覆盖率来自 README/公开分析与调研报告，未经本仓库动态验证。不要把它当作能力保证、归因结论或安全背书；`README` 的“authorized testing only”等免责声明也不改变代码的恶意/攻击属性。
- **许可证与 fork 风险**：调研记录多个仓库无许可证（如 `rPack`、`memfd_elf`、`LinuxShellcodeOrELFRunner`、`bincrypter`、`libprocesshider`），Mirai 是泄露源码；还有一些 fork 体量异常（`hhy5277`、`security-prince`）。只能借鉴思路/做检测对照，不要把无许可证或泄露代码复制进产品代码。
- **未来适配器**：只能消费 `internal/botnet` 的结构化数据并保持只读；若要基于某仓库生成检测规则/测试夹具，必须单独设计、单独评审、在隔离环境进行，绝不能把 `botnet-sources` 加入构建或运行时路径，也不能 `import` 其中任何模块。

## 8. 验证状态与本次结果

本次在 `Y:\源码\源码\atomic-lab-main` 实际执行（Go 1.27.5 windows/amd64，环境变量见 5.1）：

- `gofmt -l -w internal/botnet cmd/botnet-catalog`：无输出（格式已规范）。
- `go test -count=1 ./internal/botnet ./cmd/botnet-catalog`：两个包全部通过。`internal/botnet` 含 15 个测试（嵌入 122 条与状态 120/1/1、Get、Filter、Stats、27 个画像与必需 ID、查找/拷贝隔离、Hajime 仅参考、verify 成功/缺失/大小不符/空目录/错误文件类型/空归档/根路径校验，以及存在真实 `botnet-sources` 时的整套 verify）；`cmd/botnet-catalog` 含 CLI 的 stats/list/show/families/verify、JSON、默认根发现、退出码与格式化辅助函数测试。
- `go vet ./internal/botnet ./cmd/botnet-catalog`：通过，无告警。
- `go build -o <output>\botnet-catalog.exe ./cmd/botnet-catalog`：成功。本次为严格遵守写入范围，把验证用二进制输出到 `Y:\源码\.tools\botnet-catalog-build\`，未在仓库内保留；5.1 中的 `bin\` 是常规构建路径，已被 `.gitignore` 忽略。
- `botnet-catalog verify`（默认从仓库根发现集合）：`entries: 122 (checked 120, ok 120, failed 0, skipped 2)`，`skipped: illusionsec/DDOS-archive (too_large)`、`0x4meliorate/toxnet (not_found)`，`verdict: PASS`，退出码 0。测试同时核对磁盘上 120 个 ZIP 的实际大小之和 = `1,466,970,524` 字节，与内嵌目录的 `archive_bytes` 合计一致。
- `catalog.json`：122 条、31,311 字节（紧凑单行 + 结束换行），仅含元数据字段。

已验证 / 未验证边界：

| 已由测试或命令验证 | 未验证（明确缺口） |
|---|---|
| 内嵌目录条数、状态、字段一致性、路径格式 | 归档/源码的 SHA-256 与 `manifest.jsonl` 是否一致 |
| Filter/Get/Stats 与分类计数、总字节/文件数 | 任何仓库能否构建、运行或其宣称能力是否真实 |
| 27 个画像的必需 ID、静态标记、引用仓库存在、全目录覆盖、category 画像完整性 | 家族归类的细节正确性（仅基于调研报告与 README 的静态判断） |
| verify 对存在/非空/大小、失败与 skipped 的处理 | 解压是否完整（符号链接等）与恶意样本行为 |
| CLI 文本/JSON、退出码、默认根发现、`-root` 两种形态 | 未来适配器的行为（尚未实现） |

## 9. 已知缺口与后续工作

1. **`illusionsec/DDOS-archive` 过大未下载**（`too_large`）：下载在约 600 MiB 上限处中止（629,159,290 字节处；调研称搜索快照约 3.71 GB），没有保留部分文件；它是 Mirai/QBot 公共与私有 edits、scanners、bruters、C2/stresser 源码的合集，当前目录中只有其条目与引用它的画像，内容不可检查。若要补齐：在隔离环境放宽 `--max-mb` 重新下载并重新生成目录/测试期望。
2. **`0x4meliorate/toxnet` 为 404**（`not_found`）：`main`/`master` 均未命中，GitHub 页面复核为 404；同名早期项目仅存于 deps.dev 等索引快照（最后索引 commit `87698e8`，2026-08-24）。它与 Sewer2K/ToxNetV2 同名同主题但**没有已证实的 fork/父子关系**，只能写作“早期同名项目/可能前身”；保留该条目是为了记录采集缺口。
3. **运行时完全未验证**：没有构建、执行或动态分析任何仓库；画像中的能力/拓扑均来自调研文档与公开 README。`atomic-mirai` 的绕过宣称、`byob` 的加密 TODO、`visionc2` 的认证算法矛盾、`hydra` 仓库内提交密钥等，都需要在隔离环境中单独审计才能升级结论。
4. **Gafgyt/Bashlite/QBot 只有合集内材料**：`ifding/iot-malware`、`threatland/TL-BOTS` 内含相关目录（另有未下载的 `DDOS-archive`），没有独立完整的 2024–2026 新源码；`Hajime` 没有任何源码仓库；`Mozi` 只有分析工具 `mozitools`。画像已按“合集内/仅分析工具/仅参考”标注。
5. **完整性校验只到大小层面**：`manifest.jsonl` 中有 ZIP 的 SHA-256，但 `catalog.csv` 没有，`Verify` 目前不读取 manifest、不做哈希；也不能排除归档被替换为同尺寸内容。若需要防篡改，可另加可选 SHA-256 校验步骤（不在本次范围）。
6. **采集质量参差**：重复 fork/镜像较多（如多个 ToxNetV2、Atomic-Mirai、Mirai 镜像），部分条目是分析资料/IOC、README 包装或低星重写；调研报告对每个仓库有质量/许可证备注，本目录只记录状态与大小，画像的 `coverage` 给出粗略分层。
7. **克隆仓库不含采集目录**：`botnet-sources/` 被 `.gitignore` 忽略，新克隆环境里 `verify` 会失败直到重新下载；`stats/list/show/families` 仍可使用内嵌目录。下载脚本不取 `.git` 历史，Windows 解压可能遗漏个别符号链接（见 `botnet-sources/README.md`）。

## 10. 参考

- 调研报告：`docs/research/README.md`、`GITHUB-IOT-BOTNETS.md`、`GITHUB-C2-FRAMEWORKS.md`、`GITHUB-LOADER-EVASION.md`、`GITHUB-DDOS-TOOLS.md`、`GITHUB-ECOSYSTEM-MAP.md`、`RECENT-CAMPAIGNS-2025-2026.md`
- 既有技术文档：`docs/BOTNET-ATTACK-TECHNIQUES.md`、`docs/BOTNET-VULNERABILITY-MATRIX.md`、`docs/TOXNET-V2-RESEARCH.md`、`docs/TOXNET-V2-INTEGRATION.md`
- 采集说明：`botnet-sources/README.md`、`botnet-sources/CATALOG.md`、`botnet-sources/_manifests/catalog.csv`（均在忽略目录内，后者是生成器的输入）
- 代码：`internal/botnet/catalog.go`、`internal/botnet/families.go`、`internal/botnet/verify.go`、`internal/botnet/generate.go`、`internal/botnet/catalog.json`、`cmd/botnet-catalog/main.go` 及对应测试
