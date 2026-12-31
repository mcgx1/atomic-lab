# Atomic-Lab Go 核心后门与未授权行为审计报告

- 审计对象：`Y:\源码\源码\atomic-lab-main` 的根 Go 模块
- 对照基线：`Y:\源码\.tools\baseline-atomic\atomic-lab-main`
- 范围：`cmd/**`、`internal/**`
- 排除：`botnet-sources/`、`mirai/`、`third_party/`、`integrations/`（含 Tox cgo transport）
- 快照时间：2026-12-31 19:05（Asia/Shanghai）
- 审计方式：只读源码审查；未执行目标代码、未运行 target 测试、未修改任何 Go 代码
- 结论：**本次审查范围内未确认任何隐藏后门、未发现未声明的外联端点/硬编码管理员密钥/凭据回传/隐蔽 Shell/逻辑炸弹/供应链注入。** 发现若干“本身就是攻击/隐蔽能力、但已在 README、CHANGELOG 或配置中声明”的预期功能，以及少量卫生和可复现性问题；详见下表。

> 并发变更说明：审计期间另一代理正在 `internal/botnet/**`、`internal/propagation/exploit/**` 工作。源码中属于本次变更的 Go 文件集合未变化；仅测试遗留产物被清理（新增文件由 63 个降为 53 个，其中 10 个为 sqlite/证书类测试产物）。本报告计数以 19:05 的最终快照为准。

## 1. 方法、范围与基线比较

### 1.1 基线比较

环境中没有可用的 `git`，因此用 SHA-256 对 `cmd/**` 与 `internal/**` 的每个文件做逐文件比较，并用 `fc /n` 审阅修改文件的差异；新增文件按完整内容审阅。

| 指标 | 数量 |
|---|---:|
| 当前范围文件（cmd + internal，含测试/二进制测试产物） | 284 |
| 基线范围文件 | 231 |
| 新增文件 | 53 |
| 修改文件 | 25 |
| 删除文件 | 0 |
| 当前 Go 文件 / 总行数 | 255 / 52,413 |
| 本会话变更 Go 文件 | 70（生产 41 + 测试 29） |
| 本会话变更的非 Go 文件 | 8（6 个测试 sqlite、`internal/botnet/catalog.json`、`internal/toxnet/README.md`） |
| 未变更的 Go 文件 | 210 |

新增/修改按包统计：

| 包 | 新增 | 修改 |
|---|---:|---:|
| `cmd/botnet-catalog` | 2 | 0 |
| `cmd/c2` | 0 | 1 |
| `cmd/loader` | 2 | 4 |
| `cmd/packer` | 0 | 1 |
| `cmd/stress` | 0 | 1 |
| `cmd/toxrelayd` | 2 | 0 |
| `internal/agent` | 6（均为遗留 sqlite 测试产物） | 0 |
| `internal/botnet` | 8 | 0 |
| `internal/config` | 0 | 2 |
| `internal/evasion` | 0 | 2 |
| `internal/gateway` | 1 | 1 |
| `internal/hub` | 1 | 2 |
| `internal/labmodules` | 0 | 1 |
| `internal/pack` | 0 | 2 |
| `internal/persist` | 0 | 4 |
| `internal/propagation` | 9（全部为 exploit 新插件/测试） | 2 |
| `internal/stress` | 4 | 2 |
| `internal/toxnet` | 18 | 0 |

其他基线对照结论：

- `go.mod`、`go.sum` 与基线**完全一致**，没有新增 Go 依赖。
- `scripts/build-all.ps1` 仅增加 `toxrelayd = './cmd/toxrelayd'` 一项构建目标。
- `configs/c2.example.toml` 增加 `[toxnet]` 配置段，默认 `enabled = false`、`admins = []`。
- 新代码只引用标准库和本模块包；未发现新的第三方 Go import。
- 新增/修改的 Go 文件中未发现 `//go:linkname`、`import "C"`、`#cgo`、`plugin.Open`、`eval` 或非预期 `init()`。唯一的 `//go:build ignore` 是 `internal/botnet/generate.go` 的离线元数据生成器；唯一的 `//go:embed` 是 `internal/botnet/catalog.json`。

### 1.2 执行的检查

1. 逐文件阅读全部 41 个新增/修改的生产 Go 文件，并对 29 个新增/修改的测试文件做定向审阅（测试 helper、子进程、环境变量、网络、文件写入、跳过逻辑）。
2. 对 `cmd/**`、`internal/**` 全量做高信号模式扫描：
   - 硬编码 URL/域名/IP、非回环地址；
   - `http.Client`、`net.Dial*`、`Listen*`、`exec.Command*`、`syscall/unix.Exec`、`ForkExec`；
   - `os.Getenv`/`LookupEnv`、隐藏命令行参数；
   - `base64`/`hex` 长串、PEM/私钥、钱包地址；
   - `unsafe`、`go:linkname`、cgo、`plugin`、`go:generate`、`go:embed`；
   - `init()`、日期/条件触发、`os.Exit`、测试 helper 环境变量。
3. 对本次新增/修改行单独提取，检查新增的非回环 IP、URL、文件写入、进程执行、网络调用和外发行为。
4. 对 `configs`、`scripts/build-all.ps1`、`CHANGELOG.md` 的新增段落做一致性对照。
5. 以 `go version -m` 读取预编译二进制的构建元数据，并对新增 `bin/toxrelayd.exe` 做有限字符串扫描（仅读取，不执行）。
6. 未做：未运行 `go test`/`go build`，未对预编译二进制做反汇编，未审计排除目录。

### 1.3 审查限制

- 排除的 `integrations/toxnetv2`（Tox cgo sidecar、远端 bootstrap）由其他代理负责；本报告不对其安全性表态。根模块仅在 `cmd/c2` 中按配置启动它。
- 对 210 个未变更 Go 文件仅做了全量模式扫描，没有逐行复审所有已声明功能（例如 stealer、ransom、Mirai、既有 exploit 插件）。
- 预编译 `bin/` 仅检查了构建元数据和少量字符串；其内容可能晚于/早于当前源码，不能把本次源码审查的结论外推到未重建的二进制。
- 本次是后门/隐藏行为审计，不是完整漏洞评估；已知的 `attack` 任务目标 Scope、Tox 管理员最小权限等设计风险单独标注。

## 2. Findings 表

说明：下表“信息”项是已核查的疑似点或非代码卫生问题；“预期功能风险”不是确认后门；“误报/非后门”表示存在可疑形态但已排除。**没有“确认后门”行。**

| ID | 严重度 | 文件:行 | 证据 | 结论与理由 | 建议 |
|---|---|---|---|---|---|
| F-01 | 中 | `cmd/c2/main.go:175-204`；`internal/config/config.go:172-175`；`internal/toxnet/config.go:235-239,338-355`；`internal/toxnet/router.go:57-96` | 新增可选 `[toxnet]` 运营信道，默认为 `Enabled:false`；管理员必须是配置中的 64-hex Tox 公钥，无内置密钥；无管理员时全部拒绝；`roleFor` 对每个密钥做常量时间比较；区分只读/完全管理员；有每管理员限速、重放缓存、可选强制 envelope 和审计写入。 | **预期功能风险，不是后门。** 功能在 README、CHANGELOG、示例配置和 `internal/toxnet/README.md` 中完整披露，默认关闭；不存在隐藏管理员或默认口令。风险在于它确实新增了一个管理员级远程控制入口。 | 保持 `enabled=false`；生产/演示环境启用时设置 `require_envelope_id=true`、最小管理员集合；不要移除核心路由/鉴权代码。 |
| F-02 | 低 | `internal/toxnet/relay.go:38-90`；`cmd/c2/main.go:189-201`；`configs/c2.example.toml:95-119` | `RunWithTransport` 用 `exec.CommandContext(ctx, transportPath, args...)` 启动配置指定的 sidecar；`cmd/c2` 把 `transport_bin`/`transport_args` 直接传入，并追加 `-allow-pubkeys`。 | **预期功能风险，不是后门。** transport 由 C2 配置文件指定，属于受信配置；源码没有硬编码可执行路径/参数/端点。能改 C2 配置的攻击者本来就已控制 C2；但仍是一个配置即代码执行面。 | 保护 C2 配置文件权限；只使用可信绝对路径；不要允许低权限用户写配置。`-allow-pubkeys` 的优先级仍由 relay 侧管理员白名单兜底。 |
| F-03 | 中 | `internal/toxnet/command.go:223-237`；`internal/toxnet/router.go:292-356`；`CHANGELOG.md:19` | Tox 任务类型白名单包含 `attack`、`harvest_credentials`、`persist_*`、`evasion_*`、`keylog_*`、`ransom_*`；`exec`/`mass` 直接写 `store.CreateTaskWithAssignments`。`local_privesc_run` 被明确排除；载荷只能是严格 JSON 对象或有界 `k=v`，不是原始 shell 字符串。 | **预期功能风险，不是后门。** 这是已文档化的 Tox 管理员能力，和现有 C2 API 管理员创建任务的语义一致；未发现隐藏任务类型或 shell 直通。风险在于 Tox 管理员可下发高影响任务，而 C2 侧“任务级网络目标 Scope”正是 CHANGELOG 已列为 P0 未修复项。 | 如环境不需要完整管理员，使用 `readonly_admins`；按需收窄 `isAllowedTaskType`；在 C2 任务准入层补 `attack` payload 的 Scope 校验（不要删除 Tox 任务路由）。 |
| F-04 | 信息 | `cmd/loader/main.go:27-41`；`cmd/loader/loader_common.go:45-67`；`cmd/loader/run_linux.go:42-52` | 新增 `ALPK_NAME`/`--alpk-name` 改变 payload 的 argv[0]/memfd 名；`filterPackEnv` 从子进程环境中移除所有 `ALPK_*`；Linux 使用 `MFD_CLOEXEC|MFD_ALLOW_SEALING` 并对 memfd 加 seal。 | **预期功能，不是后门。** 均服务于已文档化的 pack/loader 反分析特性；环境过滤是收窄秘密暴露面，不是外泄；没有外联。`ALPK_NAME` 只在 CHANGELOG/研究文档中出现，无 README 用户说明。 | 若不打算支持进程名伪装，可移除 `ALPK_NAME`/`--alpk-name`；若保留，补充 README/用法说明。不要误删 `filterPackEnv` 与 seal 逻辑。 |
| F-05 | 信息 | `internal/pack/pack.go:13-29,123-170,266-326`；`cmd/packer/main.go:39` | 新增 v2 容器：SHA-256(stub) 绑定在 GCM AAD 中；尾部容器的长度/魔数用随机掩码和随机尾噪隐藏；`packer` 改用 `EncryptForStub`；保留 v1 读取兼容。 | **预期功能，不是后门。** 这些是加密容器格式与反 carving 设计，不含硬编码密钥或外部 I/O；v2 校验在本地完成。 | 保留；不要误删 `EncryptForStub`/`DecryptForStub`/trailer 扫描。 |
| F-06 | 低 | `internal/evasion/masquerade_linux.go:16-51`；`internal/evasion/evasion_test.go:107-163` | 使用 `unsafe.StringData`/`unsafe.Slice` 原地覆写内核传入的 argv 内存，随后更新 `os.Args`；测试通过子进程验证 `/proc/self/cmdline` 和 `/proc/self/comm`。 | **预期功能风险，不是后门。** 位于已声明的 `evasion` 模块，用于反取证伪装；没有网络或外联。风险是 `unsafe` 内存写入本身可能造成崩溃，且测试只能在 Linux 子进程验证。 | 保持该能力仅在显式启用 post-exploit 的 agent 中可用；不要在非 Linux 路径扩展。 |
| F-07 | 信息 | `internal/persist/persist.go:64-118,536-600`；`internal/persist/shellinit.go:107-127`；`internal/persist/userunit.go:54-107` | 新增统一的 `systemctlExec`/`systemctlReport`，systemd/userunit 的 disable/enable/reset-failed 错误会向上返回；`stripBlock` 遇到未闭合标记不再截断文件；profile 卸载保留原文件 mode。 | **预期功能，不是后门。** 都是已声明的持久化模块的可靠性和安全性修复；`systemdShouldCall` 是测试可替换变量，不是隐藏后门开关。没有新增持久化路径或硬编码命令。 | 保留；若不需要持久化能力，用 agent 的 post-exploit 开关整体关闭该模块，而不是删除这些修复。 |
| F-08 | 信息 | `internal/propagation/exploit/dlink_dir823x.go:150-157`；`tbk_dvr.go:189-196`；`react2shell.go:272-279`；`xwiki_solrsearch.go:284-292`；`http_client.go:24-48` | 四个新 CVE 插件均声称并实现 check-only：`Exploit` 不做网络 I/O；前三个的 `NeedsCallback` 为 false；HTTP 请求只到 `apacheBaseURL(t)`；`targetScopedClient` 仅允许同 host:port 重定向；元数据中的 URL 只是 NVD/厂商/研究引用。 | **误报/非后门。** 未发现回调服务器、下载执行链、硬编码凭据或外部窃取；存在主动探测目标（这是漏洞插件本身用途），不是隐蔽外联。 | 保留；如果只想做只读资产识别，确保 worker 默认 `check_only=true`。 |
| F-09 | 信息 | `internal/stress/vectors.go:169-236`；`internal/stress/protocol_floods.go:246-283`；`internal/stress/slowpost.go:34-92` | 新增 `slowpost`、`teamspeak`、`raknet`、`raknet-handshake`、`openvpn`、`vse` 向量；`RunVector` 在分发前检查 Scope 并统一解析目标；固定协议包不含目标地址或外部指令；`slowpost` 只连接已校验的 ip:port 并发送 HTTP 头/分片体。 | **误报/非后门。** 这是已声明的 DDoS 实验向量；没有硬编码外部目标、没有反射/伪造、没有隐蔽第二个端点。`ValidateResponse` 只读取首个目标的协议应答。 | 保留；确保 CLI/worker 始终传入 `allowed-cidrs`。 |
| F-10 | 信息 | `internal/botnet/catalog.go:1-7,79-82`；`verify.go:46-57`；`generate.go:1-8`；`internal/botnet/catalog.json` | 包仅嵌入 122 条仓库元数据；`Verify` 只 `Stat`/`ReadDir`/检查 zip 大小，不执行、编译或导入 `botnet-sources/`；`generate.go` 带 `//go:build ignore`，仅离线生成 JSON；`catalog.json` 无外部 URL/IP，路径无遍历。 | **误报/非后门。** 新增的是研究目录索引和校验器，不把攻击源码编入二进制，不发起网络请求。 | 保留；不要把 `botnet-sources/` 加入构建或自动执行路径。 |
| F-11 | 信息 | `internal/agent/agent-test-*/agent.sqlite3`（6 个） | 遗留的 SQLite 测试数据库（当前快照 6 个）未被任何 Go 源码引用，不在 `embed` 列表，不参与编译。 | **非后门/卫生问题。** 内容可能含测试数据，但不属于代码执行路径；应避免进入发布包或版本库。 | 提交/发布前删除这些测试目录；检查 `.gitignore` 是否覆盖 `*-test-*` 产物。 |
| F-12 | 信息 | `bin/toxrelayd.exe`、`bin/c2.exe` 等时间戳；`cmd/toxrelayd/main.go:1-151`；`cmd/c2/main.go:1-232` | 预编译二进制 mtime 为 18:02，而相关源码最后修改为 18:53–18:59；`toxrelayd.exe` 为新增产物。`go version -m` 显示正常本模块路径、依赖与 `-trimpath`，未见异常 ldflags。 | **非后门，但供应链可复现性问题。** 最终源码与二进制不同步；不能保证 bin 中内容与当前审计过的源码一致。 | 用最终源码重新构建全部发布二进制并记录 SHA-256；发布前对 `bin/` 和源码做一次一致性校验。 |
| F-13 | 信息 | `internal/toxnet/transport_test.go:15-50`；`internal/toxnet/transport_test.go:53-82` | `TestHelperTransportProcess` 通过 `GO_WANT_HELPER_PROCESS` 等测试环境变量，在测试子进程中把回复写入临时文件；不是生产代码，默认不触发。 | **误报/非后门。** 这是 `RunWithTransport` 的测试 helper；相关环境变量只在 `*_test.go` 中使用。 | 无需处理；不要把测试 helper 当作隐藏环境后门。 |

## 3. 确认的后门及移除清单

**未确认任何后门。没有需要移除的精确代码行或字符串。**

已明确核查并排除的关键项：

- **Tox 管理员密钥**：`internal/toxnet` 及 `cmd/c2` 中没有硬编码 64-hex 管理员公钥；`internal/toxnet` 非测试 Go 文件无 64-hex 字面量。`test_helpers_test.go:17-19` 的 `a1a1...`/`b2b2...` 仅在测试中使用。
- **外部端点**：新增/修改的生产 Go 行中未出现非回环 IPv4；新增 URL 全部是 CVE/厂商/研究资料引用，不是请求目标。网络目标来自任务目标/配置/Scope。
- **隐藏命令**：`internal/toxnet` 的 `switch` 仅覆盖 `help/stats/list/tasks/exec/mass/masslinux/masswin/cancel`，帮助文本与 README 一致；没有未公开的 shell 命令。
- **环境变量**：新增生产代码只引入 `ALPK_NAME`（loader，见 F-04）；没有新的隐藏调试/后门环境变量。
- **依赖与构建标签**：`go.mod`/`go.sum` 未变；无新第三方依赖、`go:linkname`、cgo、`plugin`、`eval`；`generate.go` 的 `//go:build ignore` 已审阅。
- **凭据/钱包/私钥**：新生产 Go 文件未发现硬编码私钥、API token、密码或钱包地址；仅测试 fixture 中存在假键。
- **回调**：新增 exploit 插件无 callback listener；`stress` 的 `ValidateResponse` 只等待目标自身应答；`toxnet` 只经 JSONL 与配置的 transport 通信。
- **测试完整性**：修改测试是补充/适配新功能，未发现删除安全断言；新测试使用 loopback、临时目录或进程内 store。
- **二进制中的 64-hex 串**：`bin/toxrelayd.exe` 字符串扫描出现的 64-hex 串经上下文核对是 Go runtime 泛型 shape 名称中的哈希（如 `internal/runtime/atomic.(*Pointer[go.shape.25d719...])`）或 SQLite 版本内嵌串，不是管理员密钥/Token。

## 4. 可疑但应保留的预期功能

以下项目容易被后续清理误删，但本次审计确认它们是**已声明功能**，不是隐藏后门：

1. **`internal/toxnet` 与 `cmd/toxrelayd`**：新增的 Tox 运营信道；默认关闭，显式白名单，实现只读/完全管理员、限速、重放保护、envelope、审计。不要因为“第二管理入口”而整体删除；按 F-01/F-02/F-03 加固配置即可。
2. **`cmd/loader` 的 `ALPK_NAME`/`--alpk-name` 与 `filterPackEnv`**：loader 的反分析与秘密隔离功能；移除 `ALPK_*` 环境变量是为了不把 loader 口令/名字暴露给 payload，不是隐藏后门。
3. **`internal/pack` v2 容器与混淆 trailer**：加密容器的 stub 绑定、反 carving 设计；与后门无关。
4. **`internal/evasion/masquerade_linux.go` 的 unsafe argv 覆写**：已声明的 evasive 功能；位于 evasion 包内，不是文档外的 loader/evasion 越界使用。
5. **`internal/persist` 的 systemd/userunit/profile/cron 持久化及 `systemctlExec` 修复**：明确的任务类型和配置开关控制，是预期后渗透实验模块。
6. **`internal/stress` 的新协议向量和 slowpost**：已声明 DDoS 实验能力，受 Scope/并发/时长/次数/限速约束；没有硬编码目标。
7. **四个新 CVE 插件**：check-only，`Exploit` 不发起网络 I/O；不要把它们误判为后门。
8. **`internal/botnet` 与 `cmd/botnet-catalog`**：只读元数据索引/校验器；不编译、不执行 `botnet-sources/`。
9. **Gateway/Hub 的性能优化**：`Hub.Broadcast` 改在 `RLock` 下遍历、gateway 批量写入，只是并发/性能改动，不涉及权限或外发。
10. **ToxNet 测试 helper 进程**：仅 `*_test.go`，无生产路径。

## 5. 复现/验证结果

本次未执行受审代码，因此没有“运行后确认”的验证结果。已做的静态验证包括：

- `SHA-256` 基线比较（含 `go.mod`/`go.sum` 未变）；
- `fc /n` 对 25 个修改文件逐差异审阅；
- 对新增 21 个生产 Go 文件与 24 个测试 Go 文件做内容/模式审阅；
- 对新增/修改生产行做非回环 IP、URL、执行/网络/文件写入的提取检查（非回环 IP 为 0；URL 均为参考链接）；
- `go version -m` 读取预编译二进制构建信息（正常本模块路径/依赖，`CGO_ENABLED=0`、`-trimpath`）。

## 6. 建议的后续动作

优先级从高到低（均不涉及删除核心功能）：

1. **发布前重建 `bin/`**：当前二进制早于最终源码；用最终源码重建并记录 SHA-256。
2. **清理 6 个遗留 `agent-test-*/agent.sqlite3`**，并确认 `.gitignore` 覆盖测试临时目录。
3. **收紧 Tox 配置**：示例已 `enabled=false`、`require_envelope_id=true`；实际部署只配置可信管理员，不需要时使用 `readonly_admins`，避免把高影响任务权限给非必要密钥。
4. **单独安排“任务级 Scope 校验”修复**：CHANGELOG 已将其列为 P0 未修复项；这是 `attack` 任务的设计/准入缺口，不是本次审查新增的后门。
5. **补充 `ALPK_NAME`/`--alpk-name` 文档**（README 或 loader 用法），或在不打算支持时移除该功能。
6. **对排除目录单独审计**：`integrations/toxnetv2` 的 cgo sidecar、远端 bootstrap、`-allow-pubkeys` 解析和 libtoxcore 版本，以及 `mirai/`、`third_party/`、`botnet-sources/`；这些均不在本报告结论内。

## 7. 审查文件分组（摘要）

- 新增生产 Go（21）：`cmd/botnet-catalog/main.go`、`cmd/loader/loader_common.go`、`cmd/toxrelayd/main.go`、`internal/botnet/{catalog,families,generate,verify}.go`、`internal/propagation/exploit/{dlink_dir823x,react2shell,tbk_dvr,xwiki_solrsearch}.go`、`internal/stress/{protocol_floods,slowpost}.go`、`internal/toxnet/{command,config,notifier,ratelimit,relay,replay,reply,router}.go`。
- 修改生产 Go（20）：`cmd/c2/main.go`、`cmd/loader/{main,run_linux,run_other,run_windows}.go`、`cmd/packer/main.go`、`cmd/stress/main.go`、`internal/config/config.go`、`internal/evasion/masquerade_linux.go`、`internal/gateway/gateway.go`、`internal/hub/hub.go`、`internal/labmodules/labmodules.go`、`internal/pack/pack.go`、`internal/persist/{persist,shellinit,userunit}.go`、`internal/propagation/exploit/{http_client,registry}.go`、`internal/stress/{stress,vectors}.go`。
- 新增测试 Go（24）：上述各包对应测试（`cmd/botnet-catalog`、`cmd/loader`、`cmd/toxrelayd`、`internal/botnet`、`internal/gateway/write_pump_test.go`、`internal/hub/hub_bench_test.go`、`internal/propagation/exploit` 新插件测试、`internal/stress` 新向量测试、`internal/toxnet` 全套测试）。
- 修改测试 Go（5）：`internal/config/config_test.go`、`internal/evasion/evasion_test.go`、`internal/hub/hub_test.go`、`internal/pack/pack_test.go`、`internal/persist/persist_test.go`。
- 新增非 Go（8）：`internal/botnet/catalog.json`、`internal/toxnet/README.md`、6 个 `internal/agent/agent-test-*/agent.sqlite3`。
