# Evolution 真实本地构建扩展报告（EVOLUTION-BUILD）

## 1. 结论与范围

在初始 dry-run MVP 上新增了**显式、离线、只编译不部署**的变种工厂。现在 `build` 会调用真实 Go 1.27.5 工具链，从当前 `cmd/agent` 源码编译 Linux ELF，注入构建期默认值和唯一非功能标记，落盘真实二进制、SHA-256、不可变 build manifest 与 sidecar，并写入本地构建账本。

本次实际做了三笔真实构建，全部为 **ELF64、x86-64、静态（无 PT_INTERP / PT_DYNAMIC）、`linux/amd64`**：

- `evo-build-g0003` / **full** / `13381792` 字节 / SHA-256 `ecf9045619df1245d6bf7d7ac09f03f8955ffc356403f79c86f371e52fbe6848`
- `evo-build-g0004` / **stressonly** / `8663200` 字节 / SHA-256 `16eaee15338aa5639d4454dd4decf8515a15601dd3575198b5d1ee006ff2f595`
- `tick --build` 的 selector 实际选中 `evo-g0001` / **core**，编译产物 `agent-evo-build-g0001-core-74597e9e9504` / `7835808` 字节 / SHA-256 `284fde80c1884bbe7988ba91461f11ba87866298d8a18669aef3e095e4cf7aa9`（在独立演示 root）。

没有重启 C2/VM、没有部署或启动任何编译产物、没有注册 Agent、没有提交任务、没有发压测。构建子进程强制 `GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`，使用已有模块缓存离线工作；`build` 与不带 `--c2` 的 `tick --build` 均不访问网络。默认 `tick` 仍是原 dry-run，不编译。

> 阶段一报告 [EVOLUTION-MVP-IMPLEMENTATION.md](EVOLUTION-MVP-IMPLEMENTATION.md) 保留为 dry-run 历史记录，并已加后续说明。当前 `evolution/state.json` 在阶段一 rollback 状态基础上显式 `resume` 后记录真实构建；旧状态快照在 [archive/dryrun-demo-state.json](../evolution/archive/dryrun-demo-state.json)。

## 2. Changelog / 修改文件

| 文件 | 变化 |
|---|---|
| [`cmd/agent/main.go`](../cmd/agent/main.go) | 仅在此现有入口新增构建期变量：`buildTag`（无功能，用 `runtime.KeepAlive` 保留在镜像中）、`defaultVersion`、`defaultAgentIDPrefix`、`defaultHeartbeat`、`defaultLogLevel`。未注入时行为保持原样；设置前缀时运行时在末尾追加 4 字节随机 hex，保持每个实例唯一；heartbeat 由构建期字符串解析为 duration。**未改 `internal/agent/agent.go`、协议、消息格式或任务能力。** |
| [`internal/evolution/build.go`](../internal/evolution/build.go)（新） | `BuildConfig`、进程内凭据读取与校验、真实 `go build` 执行器（离线/超时/输出限长/脱敏）、ELF 哈希与静态检查、`BuildRecord` / `BuildManifest` / canonical JSON / SHA-256 / sidecar、staging→rename、`BuildGeneration` / `BuildVariant` / `TickAndBuild`、构建完整性复核 |
| [`internal/evolution/genotype.go`](../internal/evolution/genotype.go) | `base_variant` 增加 `stressonly`（派生 tag 仅 `["stressonly"]`）；新增可选 `build_tag`（旧 planned genotype 为空且 `omitempty`，旧 canonical digest 和旧 manifests 不变）；新增 `BuildGenotype`，生成 `evo-build-gNNNN` 身份与唯一非功能 marker；候选模板 ordinal 4 为 stressonly |
| [`internal/evolution/governor.go`](../internal/evolution/governor.go) | allow-list 增加 stressonly 及其派生 tag；仍只允许 linux/amd64、raw、full/core/stressonly；危险/未知 tag 继续拒绝；预算/agent 上限不变 |
| [`internal/evolution/state.go`](../internal/evolution/state.go)、[`engine.go`](../internal/evolution/engine.go) | 新状态 `built`、可选 `BuildRecord`；内置化验证 build manifest/artifact；`built` 参与 selector，但真实编译绝不改 active 指针；rollback 现在也退役 built 代并保留构建证据；紧急控制仍只依赖结构状态，不被损坏 artifact 阻断 |
| [`internal/evolution/config.go`](../internal/evolution/config.go) | 增加 `build` 默认配置段；配置仍不含 token |
| [`internal/evolution/build_test.go`](../internal/evolution/build_test.go)（新），更新 `genotype_test.go`、`governor_test.go` | 真实最小 Go 模块构建、ELF 静态、唯一 buildTag、secret 脱敏、变体/失败重试/预算/halt/STOP/幂等/篡改/回滚测试 |
| [`cmd/evolution/main.go`](../cmd/evolution/main.go) | 新增 `build`；`tick` 新增显式 `--build`。默认仍不编译 |
| [`evolution/config.example.json`](../evolution/config.example.json)、[`evolution/build-config.json`](../evolution/build-config.json) | 默认构建配置示例及本次实际运行用的配置（最大代数 6，其余默认；无 token） |

修改范围仅上述源码、测试、配置、生成产物与 research 报告。未编辑 C2、propagator、stress、dashboard 或 `internal/agent`；`cmd/agent/main.go` 为任务明确允许的最小入口改动。`/evolution/` 与 `/artifacts/` 已在现有 `.gitignore` 中忽略，二进制/嵌入凭据不会进入版本控制，但仍落在本机磁盘。

## 3. CLI 与构建语义

```text
# 默认：计划/选择，完全 dry-run，不编译
evolution.exe tick --root evolution --config evolution\build-config.json --seed 20270101

# selector 驱动：先 tick 计划/选择；若选中非 baseline 则真实编译一次
evolution.exe tick --root evolution --config evolution\build-config.json --seed 20270101 --build
evolution.exe build --root evolution --config evolution\build-config.json --generation auto --seed 20270101

# 显式工厂：生成新的 evo-build-gNNNN genotype 并真实编译
evolution.exe build --root evolution --config evolution\build-config.json --generation auto --variant full
evolution.exe build --root evolution --config evolution\build-config.json --generation auto --variant stressonly
evolution.exe build --root evolution --config evolution\build-config.json --generation auto --variant core

# 指定已有 generation：只编译它；若已 built 幂等返回 already_built
evolution.exe build --root evolution --config evolution\build-config.json --generation evo-build-g0003
```

- `build --generation auto --variant ...` 是**显式指定受审计 variant** 的工厂路径，不调用 selector；variant 仅 `full/core/stressonly`，identity/GOOS/GOARCH/heartbeat/log 等由代码派生。它先登记 `evo-build-gNNNN` planned genotype + 原 dry-run 计划 manifest，再真实编译，成功后将状态改为 `built` 并写 build manifest。
- `build --generation auto` 不带 `--variant` 与 `tick --build` 是 **selector 路径**：调用普通 `Tick`（可能新增一个普通 planned 候选）后再编译被选中的非 baseline generation。若 selector 选 baseline，则明确报错不编译；若选中已经 built 的代，则返回 `already_built` 不重编。输出 `BuildOutcome.Selection` 保留决策 ID/arm/seed 供归因。
- `tick --build` 输出 `{plan, build}`；`build --variant` 或指定 generation 输出单个 `BuildOutcome`。`tick --build --c2` 仍只按原只读逻辑取两条遥测，构建本身不联网；本次实际验证均未传 `--c2`。
- 所有真实编译命令都绕过不了的 Safety 门：STOP/halt、generation 总预算、variant/tag allow-list、agent 上限、仅 linux/amd64；默认 `tick` 完全不进入 builder。显式 build 不改变 `active_generation_id`，`Deployed` 永远为 false。
- `--root` 决定账本和 `builds/` 输出目录；本次 `evolution/builds/<generation>/agent-<...>` 即默认 root=`evolution`。

## 4. 真实编译流水线

1. `LoadVerifiedState` 校验状态、所有计划 manifest、既有 build manifest 和 artifact 哈希；STOP/halt/预算/Governor 准入。
2. 对显式工厂：从 `NextOrdinal` 派生 `evo-build-gNNNN`，随机 4 字节 hex 形成 `build_tag=evo-build-gNNNN-<hex>`，写原 dry-run 计划 manifest、登记 planned 并原子保存状态。编译失败时保留可重试的 planned 记录。
3. 仅在构建调用内读取 `lab-credentials.txt`，取 `enrollment.persist.id`、`enrollment.persist.token`、`agent.server_pin_spki_sha256` 三项；不读取/回退到非 persist 的 enrollment。凭据结构不导出、不实现 String/JSON，错误只报告键名缺失/格式错，不回显值。字段仅允许安全字符、pin 必须 64 hex；文件/报错不含值。
4. 在内存中构造 `-ldflags` 并直接 `exec.CommandContext(go.exe, args...)`（不经过 shell）。注入变量名如下，**值不写入报告/日志/状态/manifest**：

   ```text
   -s -w
   -X main.defaultC2=<lab gateway, default 10.0.2.2:1995>
   -X main.defaultEnrollID=<enrollment.persist.id, redacted>
   -X main.defaultEnrollToken=<enrollment.persist.token, redacted>
   -X main.defaultPin=<agent.server_pin_spki_sha256>
   -X main.buildTag=<genotype EffectiveBuildTag>
   -X main.defaultVersion=<base_version + version_suffix>
   -X main.defaultAgentIDPrefix=<genotype agent_id_prefix>
   -X main.defaultHeartbeat=<heartbeat_seconds>s
   -X main.defaultLogLevel=<genotype log_level>
   ```

5. Go 命令固定 `build -trimpath [-tags atomiccore|stressonly] -ldflags ... -o <staging> <target_package>`，环境强制 `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`，清除继承的 GOARM/GOMIPS/GOAMD64，`GOROOT` 可由配置或 Go 二进制位置派生；继承进程已有的 GOPATH/GOCACHE/GOMODCACHE。默认 target=`./cmd/agent`、base version=`0.1.0`、超时 180s（本次配置 240s）。如本地缓存缺依赖会失败而不会联网下载。
6. 输出到 `evolution/builds/<generation>/.staging-<hex>`；对 staging 全文件 SHA-256、大小、`debug/elf` 解析 ELF64/EM_X86_64/无 PT_INTERP/PT_DYNAMIC；非静态或非 ELF 输出删除 staging 并拒绝记账。成功后 rename 为 `agent-evo-build-<label>-<variant>-<random12hex>`（每代唯一）；随后写 build manifest。
7. build manifest 是独立 schema `atomic.evolution.build.manifest/v1`，位置 `builds/<generation>/manifest.json` + `manifest.sha256`，`O_EXCL`、只读权限；canonical JSON SHA-256 记入 state。它含 genotype、genotype_sha256、effective tag/version、toolchain、artifact 大小/哈希/格式/静态标志，**不含 ldflags、token、path/argv 原文**。原 `generations/<id>/manifest.json` 仍保留为历史 dry-run 计划意图，不改写。
8. 成功后更新 `GenerationRecord.status="built"` + `BuildRecord` 并保存 state。之后任何普通 `LoadVerifiedState` 会重新哈希 artifact、build manifest、sidecar 并比对 state/genotype/toolchain；artifact 或 manifest 被改即 fail closed。`rollback/halt/resume` 仍可用结构状态应急，不依赖这些重哈希；rollback 将 built 置 rolled_back 但保留构建记录和文件。
9. 编译诊断只取受限 stdout/stderr（各 64 KiB），对 token、enroll ID、pin、完整 ldflags 替换为 `[REDACTED]` 后再返回错误。CI/测试断言 state、build manifest、sidecar、CLI outcome 均不含 token/ldflags。

**关键安全事实**：这种“可无参启动”的真实变种按需求把 enrollment token 嵌入了二进制只读数据段；`-s -w` 不加密它。编译期间值还会存在于进程内存和 Go 子进程 argv（`-ldflags`）；能读取本机同用户进程列表的人可能看到。二进制被复制即可提取该实验 enrollment 凭据，因此产物视为敏感文件、只留本机 ignored 目录、不部署不分发；轮换/吊销按实验流程另行处理。脱敏仅覆盖本工具输出/状态/诊断，不能把产物本身变成非秘密。

## 5. 实际构建结果

环境：`GOROOT=Y:\do\.tools\go`、`GOPATH=Y:\do\.tools\gopath`、`GOMODCACHE=Y:\do\.tools\gopath\pkg\mod`、`GOCACHE=Y:\do\.tools\gocache`、`GOPROXY=https://goproxy.cn,direct`、`GOTOOLCHAIN=local`，`go1.27.5 windows/amd64`。实际 CLI 是本次重建的 [`artifacts/evolution.exe`](../artifacts/evolution.exe)，`11379200` 字节，SHA-256 `2C8C479613BEC2CEC2C18D3574BDE74E515C3E0F32D5B4FB1BEA98C218334962`。

### 5.1 主账本：显式 full / stressonly

对阶段一账本先 `resume --reason 'continue to explicit local build factory'`，使用 [build-config.json](../evolution/build-config.json)（`max_generations=6`、`execution_mode=dry-run`、timeout 240s）。两次命令退出码 0、stderr 为空；Go 缓存已热，实测约 1.13s / 0.91s。原始输出见 [build-full-output.json](../evolution/build-full-output.json) / [build-stressonly-output.json](../evolution/build-stressonly-output.json)。

| 字段 | `evo-build-g0003` | `evo-build-g0004` |
|---|---|---|
| variant / tags | `full` / `[]` | `stressonly` / `["stressonly"]` |
| build_tag（非功能 marker） | `evo-build-g0003-d89f899f` | `evo-build-g0004-46e6f742` |
| effective version | `0.1.0-evo-build-g0003-full` | `0.1.0-evo-build-g0004-stressonly` |
| agent_id_prefix | `evo-build-g0003-full-` | `evo-build-g0004-stressonly-` |
| heartbeat / log level | 30s / info | 30s / info |
| artifact 相对路径 | [`builds/evo-build-g0003/agent-evo-build-g0003-full-2a38c76b1064`](../evolution/builds/evo-build-g0003/agent-evo-build-g0003-full-2a38c76b1064) | [`builds/evo-build-g0004/agent-evo-build-g0004-stressonly-cdcf036fc47b`](../evolution/builds/evo-build-g0004/agent-evo-build-g0004-stressonly-cdcf036fc47b) |
| 大小（字节） | 13,381,792 | 8,663,200 |
| SHA-256（独立 `Get-FileHash` 与账本一致） | `ecf9045619df1245d6bf7d7ac09f03f8955ffc356403f79c86f371e52fbe6848` | `16eaee15338aa5639d4454dd4decf8515a15601dd3575198b5d1ee006ff2f595` |
| ELF | ELF64 x86-64，静态 true | ELF64 x86-64，静态 true |
| build manifest | [`manifest.json`](../evolution/builds/evo-build-g0003/manifest.json) | [`manifest.json`](../evolution/builds/evo-build-g0004/manifest.json) |
| build manifest SHA-256（sidecar 一致） | `df00bda914ce1a4cc6e290d17d1290ea141b4c56fd8a1f57ec0bfcafc0c6ea80` | `3ef58cb057aa4b7f911a0e6ac9c4ec1572e49b0c1259d5ca7e5e15a885b8d69b` |
| built_at（UTC） | `2027-01-01T17:54:12.9524737Z` | `2027-01-01T17:54:17.1995151Z` |

两份产物的 SHA-256 不同；它们来自同一当前源码树，编译参数中 variant/tags、effective version、agent-id prefix、buildTag 均不同。`-s -w` 后无功能 buildTag 仍保留在二进制数据中（最小 fixture 测试直接验证 `-X main.buildTag` 两个值生成不同 SHA 且字符串存在）；真实 full 与 stressonly 的体积差异也符合 full 包含更多后渗透模块、stressonly 仅保留 attack 面的现有 build tags 设计。这里只证明构建/标识/静态属性，不宣称已在 Linux VM 运行或通过注册测试。

主 [state.json](../evolution/state.json) 实测：`halted=false`、`active_generation_id=evo-g0000`、`baseline_generation_id=evo-g0000`、`next_ordinal=5`、generation 数 5/6、预算余 1；`evo-g0000=baseline`、`evo-g0001=rolled_back`、`evo-g0002=rolled_back`（阶段一保留）、`evo-build-g0003=built`、`evo-build-g0004=built`。旧的 2 条 synthetic observation 和 1 条 decision 保留用于审计；两次真实构建未添加 observation。历史最后选中仍是 `evo-g0001`，不是当前 active。

### 5.2 `tick --build` 实际序列（独立 root）

在 [`evolution/tick-build-demo`](../evolution/tick-build-demo) 重新 init、提交同样两条合成观测，再运行真实 `tick --root evolution\tick-build-demo --config evolution\build-config.json --seed 20270101 --build`。退出码 0，约 0.70s，stderr 空；完整输出见 [tick-build-output.json](../evolution/tick-build-output.json)。

- plan：`planned_dry_run`，`arm_id=evo-g0001`，`reason=thompson`，并计划普通候选 `evo-g0002`。
- build：`status=built`、`variant=core`、`generation=evo-g0001`、`deployed=false`、`build_performed=true`、`effective_build_tag=evo-g0001`（原 planned genotype 无随机 marker，按规则回退到 generation id）、`effective_version=0.1.0-evo-g0001-core`。
- artifact：`evolution/tick-build-demo/builds/evo-g0001/agent-evo-build-g0001-core-74597e9e9504`，`7835808` 字节，SHA-256 `284fde80c1884bbe7988ba91461f11ba87866298d8a18669aef3e095e4cf7aa9`；ELF64 x86-64 静态。
- build manifest SHA-256：`593d3b6df312a281b55d701082566efc313423d6afc93e121a75483a0a4b001e`；路径 [`builds/evo-g0001/manifest.json`](../evolution/tick-build-demo/builds/evo-g0001/manifest.json)。
- 构建后该 root：`evo-g0000=baseline`、`evo-g0001=built`、`evo-g0002=planned`，active 仍 baseline，halted=false。没有启动 core 二进制，也没有请求 C2。

三个真实产物覆盖 full/core/stressonly；主账本的两笔走显式 `build --generation auto --variant ...`，独立 root 的 core 走 selector + `tick --build`。

### 5.3 幂等与脱敏实测

- 对已 built 的 `evo-build-g0003` 再跑 `build --generation evo-build-g0003`：退出码 0、`status=already_built`、`build_performed=false`、SHA-256 与路径不变；未重新编译、未新增文件。输出见 [build-idempotent-output.json](../evolution/build-idempotent-output.json)。
- 对真实 full/stressonly/core 账本和全部构建输出/manifest/state 做进程内内存扫描：真实 `enrollment.persist.token` 出现次数为 0；stdout/stderr 不包含凭据。实际编译产物本身当然包含嵌入的 token（敏感，未打印内容）。

## 6. 测试实际结果

最终命令（实际跑过真实最小 Go fixture 构建，因此比阶段一慢）：

```text
go test -count=1 -v ./internal/evolution/... ./cmd/evolution/... ./cmd/agent/...
```

实际结果：`ok atomic-lab/internal/evolution 1.672s`；`cmd/evolution`、`cmd/agent` 无独立测试文件；**47 个顶层 PASS，连同 113 个子测试共 160 条 PASS**，退出码 0。`go vet ./internal/evolution/... ./cmd/evolution/... ./cmd/agent/...` 无诊断、退出码 0。完整原始输出 41,076 字节见 [test-output-build.txt](../evolution/test-output-build.txt)（阶段一的 39 测试输出另存 `evolution/test-output.txt`）。

新增 8 个顶层测试全部 PASS：

```text
--- PASS: TestBuildConfigAndBuildGenotypeExtensions
--- PASS: TestCredentialParsingAndBuildOutputRedaction
--- PASS: TestExecuteGoBuildRealStaticELFFixtureAndUniqueMarker
--- PASS: TestBuildVariantCompilesRealFixtureAndNeverLeaksSecrets
--- PASS: TestTickAndBuildCompilesSelectorChosenGeneration
--- PASS: TestBuildFailureLeavesPlannedGenerationRetryable
--- PASS: TestBuildBlockedByHaltStopAndBudgetBeforeCompilation
--- PASS: TestBuildManifestCanonicalValidationAndTamper
```

覆盖要点：临时最小 Go 模块由真实 `go.exe` 离线编译；两个不同 `-X main.buildTag` 输出不同 SHA 且 marker 保留；引擎实际编译 full 与 stressonly，断言嵌入的是 fixture 假 token 而非真实凭据，并断言 state/build manifest/sidecar/outcome 不含该值；`TickAndBuild` 在强正样本下真实选中并编译 core；失败后只留 planned、artifact/build manifest 不落账、可重试成功；halt/STOP/预算在调用编译器前拒绝；artifact 篡改 fail closed 但 emergency rollback 可用；build manifest canonical/一致性/未知字段/篡改测试。旧选择器、Governor、manifest、C2、rollback 测试全部保留通过。

## 7. 限制与后续

- **只扩展真实 build，不是部署器**：没有 SSH/VM/容器拷贝、执行、注册、C2 job、探活；`active_generation_id` 和 `Deployed=false` 明确表示未上线。没有在 Linux 上运行新 ELF；运行时心跳/版本/前缀的实际生效只做了入口代码接线与编译验证，未做注册集成测试。
- **目标仅 linux/amd64 raw**。虽然 genotype 保留 GOOS/GOARCH 字段，但 Governor、ELF 检查和环境仍拒绝其它 OS/arch 与非 raw packaging；没有 alpk2、随机 padding 或其它架构。`stressonly` 仅使用仓库已有 build tag；真实产物是否具备预期任务能力仍需 VM 隔离验证，不在本次范围。
- **buildTag 是唯一/随机非功能标记，不会改变协议**。full/core/stressonly 的功能差异来自既有 Go build tags，不是新协议；`defaultAgentIDPrefix` 的随机 8 hex 后缀在 main 运行时生成，不写回 genotype。有效版本为 base version + genotype suffix；若 `agent.Version` 以后变化需同步 `build.base_version`（默认 0.1.0）。
- **秘密暴露面**：token 在编译进程 argv/内存且明文嵌入产物；offline/脱敏输出不消除本机进程观察、二进制提取或本地文件读取风险。产物必须按凭据级敏感文件处理；真实凭据没有写入源码、报告、manifest、state 或输出文件。只读文件权限和 SHA 校验仍是完整性非签名，拥有本地写权限者可同时重写 state/manifest/artifact 并重算摘要；未做签名。
- **工程化**：无后台守护/并发构建锁，同一 root 不应多进程同时 build；staging→rename→manifest→state 跨文件操作非事务，崩溃可能留下无账本 staging/artifact/manifest 孤儿，需要人工检查清理；不自动修复或重编已 built（幂等），想换非功能 marker 必须新 generation。失败 planned 可重试，但若 build manifest 已写成而 state 保存失败，重试会因不可变 manifest 冲突停止而非覆盖。
- **回滚能力边界**：rollback 只改本地账本/锁 halt，不删除构建产物（产物含明文凭据，需运维按保留策略安全清理）、不吊销已签发 enrollment、不撤销任何部署；当前本来未部署。resume 仍不回收旧代，已 rolled_back 的 built 产物只留审计。真实全链路需后续加签名、受控 enrollment 生命周期、部署/停止接口和真实观测，这些本次均未实现。
