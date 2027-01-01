# Evolution Controller MVP 实现报告

> **阶段说明（后续更新）**：本报告是初始 **dry-run MVP** 的历史记录。随后已在同一代码基础上增加显式、离线的真实本地 build 工厂（`build` / `tick --build`）、`stressonly` 变体、实际 Go 编译、ELF/静态检查与构建账本，详见 [EVOLUTION-BUILD-REPORT.md](EVOLUTION-BUILD-REPORT.md)。当前 `evolution/state.json` 已由该后续流程显式 `resume` 并记录真实构建，不再是本报告 §8 的 rollback 结束状态；阶段一结束时的状态快照保存在 [archive/dryrun-demo-state.json](../evolution/archive/dryrun-demo-state.json)，原 [demo-output.txt](../evolution/demo-output.txt) 与 [test-output.txt](../evolution/test-output.txt) 保留为当时输出。下文中“纯 dry-run / 没有编译或 artifact / `state.json` 最终 halted”等表述仅描述阶段一，已被后续报告补充或取代；最新测试计数与构建限制以新报告为准。

## 1. 交付结论

已在 `atomic-lab` 内实现一个**独立、仅 dry-run、可回滚、仅使用 Go 标准库**的 Evolution Controller 原型，未改动现有 C2、Agent、propagator 或 stress 代码，未停止 C2/VM，未启动新 Agent，未提交任何任务、构建产物或 enrollment。

本次实际结果：

- 新增包 `internal/evolution`：受审计 `Genotype`、Thompson/UCB1 选择器、Safety Governor、不可变 manifest + SHA-256、严格配置、原子状态文件、本地 planning engine、可选只读 C2 客户端。
- 新增 Windows CLI `artifacts/evolution.exe`：`init`、`status`、`observe`、`tick`、`rollback`、`halt`、`resume`。
- `go test -count=1 -v ./internal/evolution/... ./cmd/evolution/...`：**39 个顶层测试全部 PASS**，连同 84 个子测试共 **123 条 PASS**；`go test` 退出码 0，`go vet` 无输出且退出码 0。
- dry-run 演示实际选择 **`evo-g0001`**：`linux/amd64`、`core`、`raw`、`build_tags=["atomiccore"]`、heartbeat 30s、log level `info`、`agent_id_prefix=evo-g0001-core-`、`version_suffix=-evo-g0001-core`。选择原因 `thompson`，采样分数 `0.914039299304806`，后验 `Beta(11,2)`。
- 同一次 tick 计划了下一候选 **`evo-g0002`**（`full/raw`，仅把 heartbeat 从 30s 改为 60s），manifest SHA-256 为 `93d33222e892af757f9f6b739b041e86e4e1a066330d4d373b68f4e5e9026f04`。计划阶段未编译、未配置 enrollment、未启动 Agent、未提交任务、未改变 active 指针。
- 实际执行 rollback 后：`evo-g0001` / `evo-g0002` 为 `rolled_back`，`active_generation_id=evo-g0000`，`halted=true`，`rollback_count=1`；再次 `tick --c2` 返回 `blocked_halted`，未新增 manifest、未访问 C2。
- 另用单独临时 root 实测了 `tick --c2`：对正在运行的 `https://127.0.0.1:8443` 只做了 `/api/v1/metrics` 与 `/api/v1/agents` 两个 GET，得到 `agents_total=4`、`agents_by_state={"offline":2,"online":2}`、`tasks_total=20`、`propagation_jobs_total=3`、`findings_total=0`。输出与状态中均未出现 token。实时遥测只作诊断，**不自动转成任何 arm 的奖励**。

阶段一原始证据见 [demo-output.txt](../evolution/demo-output.txt)、[test-output.txt](../evolution/test-output.txt)、[archive/dryrun-demo-state.json](../evolution/archive/dryrun-demo-state.json) 与 [c2-live-read.json](../evolution/c2-live-read.json)。

## 2. 文件清单

### 2.1 新增源码

| 文件 | 作用 |
|---|---|
| [`internal/evolution/genotype.go`](../internal/evolution/genotype.go) | 闭合白名单 `Genotype`、严格 JSON 解码、规范化、校验、SHA-256、baseline 与单基因候选模板 |
| [`internal/evolution/selector.go`](../internal/evolution/selector.go) | 纯标准库 Thompson（Beta 后验，Marsaglia–Tsang gamma 采样）、UCB1、baseline 保底、衰减 ε、计数/时间双滑动窗口；注入 `*rand.Rand` |
| [`internal/evolution/governor.go`](../internal/evolution/governor.go) | `Policy`、`Governor`、allow-list、预算、危险 tag 拒绝、dry-run-only、halt/STOP 控制门 |
| [`internal/evolution/manifest.go`](../internal/evolution/manifest.go) | 确定性 canonical manifest JSON、SHA-256、`O_EXCL` + 只读权限 + 校验和 sidecar、重哈希/规范化验证 |
| [`internal/evolution/config.go`](../internal/evolution/config.go) | 默认安全配置、可选本地 JSON 配置的严格覆盖解码 |
| [`internal/evolution/c2.go`](../internal/evolution/c2.go) | 可选只读 C2 API：token 解析、仅 loopback 的 TLS 例外、无代理、禁重定向、响应限长、缩减快照 |
| [`internal/evolution/state.go`](../internal/evolution/state.go) | `State` / generation / observation / decision 结构、完整性校验、0600 临时文件 + fsync + rename 原子保存 |
| [`internal/evolution/engine.go`](../internal/evolution/engine.go) | `Init` / `Observe` / `Tick` / `Rollback` / `Halt` / `Resume`、manifest 与状态绑定验证、arms 映射、dry-run plan |
| [`cmd/evolution/main.go`](../cmd/evolution/main.go) | CLI 参数、JSON 输出、可选配置读取、stdin/文件观测输入 |

测试文件：`genotype_test.go`、`selector_test.go`、`governor_test.go`、`manifest_test.go`、`config_test.go`、`c2_test.go`、`engine_test.go`，均位于 [`internal/evolution`](../internal/evolution)。`cmd/evolution` 无独立测试文件，其端到端行为由实际二进制 dry-run 演示覆盖。

### 2.2 构建与运行产物

| 文件 | 说明 |
|---|---|
| [`artifacts/evolution.exe`](../artifacts/evolution.exe) | Windows PE，10,784,768 字节；`sha256=32D06AC238E10364E7029AC14A1BEF24528F00B3EB53BE9808454604625FD4DE` |
| [`evolution/config.example.json`](../evolution/config.example.json) | 默认配置示例；**不会自动加载**，演示使用代码内置默认值；不含 token |
| [`evolution/observations/obs-001.json`](../evolution/observations/obs-001.json) | 模拟观测 A：`online=5` |
| [`evolution/observations/obs-002.json`](../evolution/observations/obs-002.json) | 模拟观测 B：`success=3, online=2, failure=1` |
| [`evolution/run-demo.ps1`](../evolution/run-demo.ps1) | 可重复演示脚本；只重置 `evolution/state.json` 与 `evolution/generations/`，同时检查 STOP 不存在 |
| [`evolution/demo-output.txt`](../evolution/demo-output.txt) | 11 步实际 CLI 输出，33,712 字节、1,060 行 |
| [`evolution/test-output.txt`](../evolution/test-output.txt) | `go test -count=1 -v` 的完整原始输出，30,422 字节 |
| [`evolution/state.json`](../evolution/state.json) | **演示最终状态**：rollback 后已 halted，保留审计记录；不是运行中控制面，也不会被后台进程修改 |
| [`evolution/generations/evo-g000{0,1,2}/`](../evolution/generations) | 三个不可变 dry-run manifest（每个含 `manifest.json` 与 `manifest.sha256`） |
| [`evolution/c2-live-read.json`](../evolution/c2-live-read.json) | 用临时 root 做 `tick --c2` 的实际只读遥测证据；临时状态目录随后已删除，不在交付状态中 |

修改范围仅新增上述源码/报告/运行产物及明确要求的 `artifacts/evolution.exe`。未编辑现有 C2/Agent/stress/propagator 文件。

## 3. 构建、测试与运行

在 `Y:\do\atomic-lab` 下设置便携工具链环境：

```powershell
$env:GOROOT      = 'Y:\do\.tools\go'
$env:Path        = 'Y:\do\.tools\go\bin;' + $env:Path
$env:GOPATH      = 'Y:\do\.tools\gopath'
$env:GOMODCACHE  = 'Y:\do\.tools\gopath\pkg\mod'
$env:GOCACHE     = 'Y:\do\.tools\gocache'
$env:GOPROXY     = 'https://goproxy.cn,direct'
$env:GOTOOLCHAIN = 'local'

go test -count=1 -v ./internal/evolution/... ./cmd/evolution/...
go vet ./internal/evolution/... ./cmd/evolution/...
go build -trimpath -o artifacts\evolution.exe ./cmd/evolution
```

依赖全部来自 Go 标准库；未新增模块依赖，`go.mod` / `go.sum` 无需变化。

CLI 用法（默认 root 为当前目录下 `evolution`）：

```text
evolution.exe init     [--root DIR] [--config FILE]
evolution.exe status   [--root DIR] [--config FILE]
evolution.exe observe  [--root DIR] [--config FILE] --input FILE|- 
evolution.exe tick     [--root DIR] [--config FILE] [--seed INT] [--c2]
evolution.exe rollback [--root DIR] [--reason TEXT]
evolution.exe halt     [--root DIR] [--reason TEXT]
evolution.exe resume   [--root DIR] [--reason TEXT]
```

- `init`/`status`/`observe`/`tick`：若未给 `--config`，仅当 `ROOT/config.json` 存在才加载，否则用安全默认值；显式 `--config` 不存在则报错。
- `rollback`/`halt`/`resume`：**故意不加载 config**，避免坏的实验配置阻止紧急本地控制；只依赖结构有效的本地状态。不会尝试联系 C2 或停止外部进程。
- 参数错误退出 2，运行/校验错误退出 1；被 halt/STOP 阻止的 `tick` 是正常 dry-run 结果，退出 0 并输出 `blocked_halted` / `blocked_stop_file`。
- 未指定 `--seed` 时取 `time.Now().UnixNano()`；显式 seed 可复放抽样。JSON 到 stdout，错误到 stderr。
- 可选 C2 token：`c2.token_env` 指定环境变量（默认 `ATOMIC_C2_API_TOKEN`），未设置时回退到 `c2.token_file`（文件仅一行 token）。配置结构没有内联 token 字段。演示脚本不访问网络。

可重复演示：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File evolution\run-demo.ps1
```

该脚本用固定 seed `20270101`，只调用本地 exe，不设置 token、不传 `--c2`。它会清理并重建自己的 dry-run 状态与 manifests；不要把它指向保存有价值试验记录的 root。重跑后时间戳与 manifest hash 会变（CreatedAt 参与哈希），选择结果与计数在相同默认配置/seed 下可复现。

## 4. 数据结构与接口

### 4.1 Genotype（闭集白名单）

`DecodeGenotypeStrict` 使用 `DisallowUnknownFields` 并拒绝尾随 JSON；任何额外的 `token`、`ldflags`、源码补丁、URL 凭据等字段都不能进入结构。`Validate` 检查：

| 字段 | 约束 |
|---|---|
| `schema` | 固定 `atomic.evolution.genotype/v1` |
| `generation_id` / `ordinal` | `evo-gNNNN`（4–6 位数字），ordinal 必须与 ID 一致且 ≥0 |
| `parent_generation_id` | baseline(0) 必须为空；非 baseline 必须是更早的 `evo-gNNNN`，且 Governor 要求该父代已登记 |
| `base_variant` | 仅 `full` / `core` |
| `goos`, `goarch` | 仅 `linux` / `amd64` |
| `packaging` | 仅 `raw`；`alpk2` 等一律拒绝，当前不把 packer 接入闭环 |
| `build_tags` | 由 variant 派生而非自由输入：`full` 必须空；`core` 必须恰为 `["atomiccore"]` |
| `heartbeat_seconds` | 仅 `{15,30,60,120,300}` |
| `log_level` | 仅 `{debug,info,warn,error}` |
| `agent_id_prefix` | 小写安全前缀、以 `-` 结尾、≤32 字符、必须包含 generation id |
| `version_suffix` | `-` 开头的小写安全后缀、≤48 字符、必须包含 generation id |
| `enrollment_ref` | 仅 `secret-store://...` 形式的不透明引用，≤160 字符；拒绝看起来像 `token=`、`password`、`bearer`、`api_key` 的内容。**不解析、不创建、不验证真实 enrollment** |
| `max_agents` | ≥1；Governor 再检查 ≤ `max_agents_per_generation` |

危险/未知 build tag 在 `Genotype.Validate` 与 `Governor.CheckGenotype` 两处被拒；`race`、`cgo`、`unsafe`、`debug`、`netgo`、`sqlite`、`msan`、`asan` 等被明确列为危险。Governor 在结构性校验前先检查危险 tag，便于审计定位。

候选基因型由代码派生而非外部文件提供。当前 baseline：`evo-g0000` = full/raw、heartbeat 30、info、`max_agents=1`。`CandidateGenotype(ordinal, maxAgents)` 按 ordinal 循环使用三个**相对 baseline 的单基因变异模板**：

| ordinal mod 3 | variant | heartbeat | log level | mutation 说明 |
|---:|---|---:|---|---|
| 1 | core | 30 | info | `base_variant full -> core`，tags `[] -> [atomiccore]` |
| 2 | full | 60 | info | `heartbeat_seconds 30 -> 60` |
| 0 | full | 30 | warn | `log_level info -> warn` |

Identity 字段由 generation id 派生；所有实验候选的 parent 是 `evo-g0000`。当前默认 `max_generations=4`，因此可用 ordinal 1、2、3；更大的 cap 会继续循环模板但仍是新的不可变 generation/identity。这只是配置级变异，不是遗传算法改源码。`heartbeat`/`log_level` 等字段目前只是 genotype 元数据，尚未接入真实 builder 或 Agent 默认值（见 §9、§10）。

### 4.2 Config 与 Policy

`Config{schema, policy, selector, c2}`，严格覆盖在内置默认值上；未知键、尾随 JSON、非法值均报错。默认配置：

```json
{
  "schema": "atomic.evolution.config/v1",
  "policy": {
    "execution_mode": "dry-run",
    "max_generations": 4,
    "max_agents_per_generation": 2
  },
  "selector": {
    "strategy": "thompson",
    "prior_alpha": 1,
    "prior_beta": 1,
    "epsilon_initial": 0.1,
    "epsilon_min": 0.02,
    "epsilon_tau": 20,
    "baseline_probability": 0.1,
    "ucb_exploration": 1,
    "window_size": 50,
    "window_ttl_seconds": 604800
  },
  "c2": {
    "enabled": false,
    "base_url": "https://127.0.0.1:8443",
    "token_env": "ATOMIC_C2_API_TOKEN",
    "token_file": "",
    "ca_file": "",
    "timeout_seconds": 10
  }
}
```

- `execution_mode` 只接受 `dry-run`；缺省/空串归一化为 `dry-run`，显式 `execute`/其它值直接拒绝。实现中没有任何 live 执行分支。
- `max_generations` 含 baseline，硬上限 64；`max_agents_per_generation` 硬上限 32。**预算按历史总代数计算，rollback/resume 不回收名额，已退役代不可重新激活。**
- `max_generations=1` 时只创建 baseline；仍可 tick 选择 baseline，但不会再计划候选。

### 4.3 State 与状态机

`evolution/state.json` 是唯一可变账本，保存：

- `baseline_generation_id` / `active_generation_id`：当前都必须是 `evo-g0000`；dry-run 的 tick 只写“选择建议”，绝不改变 active。
- `next_ordinal`、`generations[]`、`observations[]`、`decisions[]`、`last_c2`。
- `halted`、`halt_reason`、`halted_at`、`rollback_count`、`last_rollback_at`。

GenerationRecord 保存完整 genotype、状态、mutation、manifest 相对路径与 SHA-256、创建时间。状态仅允许：`baseline`（只在首条、固定 genotype）、`planned`（dry-run 元数据候选）、`rolled_back`、`retired`。没有 `built` / `active` 的伪实现。每次加载都结构校验；计划、观测、状态展示与 tick 另行重哈希/比对每个 manifest 与 state，发现篡改 fail closed。`SaveState` 写 `state.json.tmp`（0600）→ fsync → close → rename；无并发文件锁，仍是单写者原型。

### 4.4 Manifest（不可变 dry-run 元数据）

`Manifest` 字段：`schema`、`generation_id`、`ordinal`、`parent_generation_id`、`genotype`、`genotype_sha256`、`mutation`、`created_at`、`mode:"dry-run"`、`build_status:"not_executed"`。**故意没有 artifact 哈希/签名/二进制字段，也不含 token、password 或 enrollment secret。** `enrollment_ref` 只是逻辑指向 `secret-store://atomic-lab/enrollment/evo-gNNNN`。

生成流程：

1. 规范化 genotype（full 的 tags 固定为 `[]`，不能是 `null`），计算 `genotype_sha256`。
2. `json.Marshal` 对结构体按固定字段顺序输出确定性 canonical JSON。
3. 对该 JSON 字节求 SHA-256，得到 manifest digest。
4. 写入 `generations/<id>/manifest.json`：`O_CREATE|O_EXCL`、只读权限 `0444`；校验和写入同目录 `manifest.sha256`，内容为 `<64hex>  manifest.json\n`。
5. digest、相对路径和 mutation/created_at 同时记入 state。相同内容重复写幂等；同路径不同内容报 immutability violation。
6. 验证时同时核对：文件字节 SHA-256 == state 期望值 == sidecar；严格解码；重新 canonical 化后字节必须完全相同；manifest 与 state 的 ID/ordinal/parent/mutation/time/genotype 内容互相一致。只改 manifest 或只改 sidecar 都失败。

**限制：SHA-256 是完整性/防意外篡改，不是身份认证或数字签名。** 当前没有 Ed25519 密钥、签名或外部可信时间戳；拥有本地写权限者可同时重写 state 与 manifest。只读权限在 Windows 上也只提供有限的误写保护，不是安全边界。未来应在 canonical manifest 上做域分离签名并单独保护密钥。

### 4.5 Observation 与奖励映射

`observe --input` 接受严格 JSON：

```json
{
  "generation_id": "evo-g0001",
  "success": 3,
  "failure": 1,
  "online": 2,
  "censored": 0,
  "source": "simulated",
  "note": "optional short note",
  "observed_at": "optional RFC3339"
}
```

| 字段 | 语义 | 是否进入 Beta 后验 |
|---|---|---|
| `success` | 明确的非“上线”正结果计数 | 是，正样本 |
| `online` | 上线/留存正结果计数 | 是，正样本 |
| `failure` | 负结果计数 | 是，负样本 |
| `censored` | 删失/尚不可判定 | 否，仅保留审计 |
| `source` | `[A-Za-z0-9._:-]`，≤64；省略为 `manual` | — |
| `note` | ≤256 字节、无控制字符 | — |
| `observed_at` | RFC3339；省略为当前时间；比当前时间晚 >5 分钟拒绝 | 用于窗口 |

调用者必须保证 `success` 与 `online` 是**互不重叠**的正事件，否则会重复计数。每字段范围 `[0,10000]`，至少一项 >0；未知 field、未知 generation、负数、非法 source/note/时间均拒绝且不改状态。当前没有 observation 幂等键或去重：相同 JSON 提交两次就会计两次。

奖励映射：正样本数 = `success + online`，负样本数 = `failure`；每个计数展开为同时间戳的 Bernoulli `Sample{At,Success}`。因此演示的 `online=5` + `success=3,online=2,failure=1` 得到 10 个正、1 个负，先验 Beta(1,1) 更新为 **Beta(11,2)**。删失只记录不拉低成功率。`online` 是否应进入奖励是此 MVP 的显式建模选择：如果未来把它当纯遥测，应改用独立计数而不是同时作为奖励使用。

`source` 为 `simulated` 的两条数据是**人为合成的演示输入，不是实验测量，也不构成效果证据**。

### 4.6 Decision 与 Plan

每次成功 tick 追加一条 `DecisionRecord{id, at, seed, policy, selector, planned_new_generation, plan_only:true}`。`selector` 保存 strategy、arm_id、reason、explored、epsilon、baseline_probability、window_trials、score 和所有 eligible arms 的 trials/successes/failures/empirical_mean/posterior/score。`TickPlan` 输出 schema `atomic.evolution.plan/v1`，包含本次新增候选、选择记录、选中 genotype/状态、guardrails、可选 C2 快照，以及全 false 的 `ExecutionIntent{mode,build_performed,enrollment_provisioned,agents_spawned,tasks_submitted,active_generation_changed,next_step}`。

## 5. 选择算法

### 5.1 Thompson Sampling（默认）

对每个 eligible arm，先取所选时间窗内的 Bernoulli 样本，再加分别位于两端先验 α/β（默认各 1）：

```text
α_i = α0 + window_successes_i
β_i = β0 + window_failures_i
θ_i ~ Beta(α_i, β_i)
选择 argmax θ_i
```

Beta 采样用标准库 `math/rand`：`X~Gamma(α,1)`、`Y~Gamma(β,1)`、`X/(X+Y)`；Gamma 用 Marsaglia–Tsang，shape<1 时用 `G(shape+1)*U^(1/shape)` 提升。非有限/非正参数拒绝；极端和为零或非有限时退回后验均值 α/(α+β)。没有外部 stats 依赖，没有使用全局随机源。测试以固定 seed 验证重复决策完全一致，并用 20,000 次 Beta(2,5) 样本检查范围与均值约 2/7。

### 5.2 UCB1（可选）

`strategy="ucb1"` 时，利用阶段用确定性上置信界：

```text
mean_i = successes_i / trials_i          (无样本时为 0)
score_i = mean_i + c * sqrt(ln(N + 1) / (n_i + 1))
```

`N` 是所有 eligible arms 的窗口内总 trial 数，`n_i` 是 arm i 的 trial 数，默认 `c=1.0`。全无数据时 score 全 0，按平局规则选 baseline。`ucb1` 的利用阶段不消耗随机数；baseline 保底/ε 路径仍会消耗随机数。实际测试验证 UCB 结果与 seed 无关，以及 `2/3 + sqrt(ln(4)/4)` 的手算值。

### 5.3 Baseline 保底、ε 探索与滑动窗口

1. 过滤 `Enabled=false`（rolled_back、退役、或不符合当前 policy 的 planned 代），按 arm ID 字典序排序。空集合报错；重复 ID、非法 prior 报错。baseline 必须存在且符合当前 Governor，否则拒绝 tick。
2. 对每个 eligible arm 计算有效窗口：先丢弃 `At > now` 的未来样本，再丢弃早于 `now - WindowTTLSeconds` 的样本（TTL=0 表示不限期），最后只保留最近 `WindowSize` 个。然后加先验。
3. `epsilon_t = max(epsilon_min, epsilon_initial / (1 + t / epsilon_tau))`，其中 `t` 是本次窗口内所有 eligible arms 的有效 trial 总数（不是历史决策总数）。默认 t=11 时 ε=`0.1/(1+11/20)=0.06451612903225806`。
4. 若 baseline eligible 且 `baseline_probability>0`，抽一个均匀数；小于该概率则直接选 baseline，`reason=baseline_floor, explored=false`，但此时也记录 baseline 的 Beta 采样分数。基线的最终概率 ≥ 该保底值（未命中保底后 Thompson 仍可能选它）。
5. 否则若 ε>0，再抽均匀数；命中则从所有 eligible arms 均匀随机选一个，`reason=epsilon_explore, explored=true`。这是唯一令 `Explored=true` 的路径；Thompson 利用阶段本身也有随机性。
6. 否则 Thompson 对每个 eligible arm 各抽一次 Beta 取最大，或 UCB1 取最大确定性分数。`reason=thompson` 或 `ucb1`，`explored=false`。平局先选 baseline，否则按已排序的较小 ID（当前排序使首个保留）。强制保底/ε 路径只为实际选中的 arm 填采样/UCB分数，其余 arm 该次 `score=0`，不应当作已采样证据。

所有分数保持有限、无 NaN/除零；配置校验覆盖 strategy、prior、epsilon、baseline probability、UCB c、window size/TTL、tau 以及 epsilon_min≤epsilon_initial。

**当前没有实现的研究特性：** 后验 `P(best)` 阈值、相对 baseline 的最小期望提升 δ、按 target class 分层的先验、上下文联合臂、最小有效样本门控、exploit-only 自动锁定、按 arm 的独立 trial 次数上限等。当前每个 tick 都会给出选择建议，只是默认带保底与 ε，不声称小样本统计显著，也不自动永久承诺某个 arm。

## 6. Governor、控制与 C2 只读边界

- **生成准入**：`CheckGenotype` 校验闭集、目标仅 `linux/amd64`、variant 仅 full/core、packaging 仅 raw、危险/未知 tag 拒绝、每代 agent 上限。`CheckNewGeneration` 再检查 ordinal>0、总数不超 `max_generations`、ordinal<cap、ID/ordinal 不重复、父代已登记。Governor 是纯函数，不进行 I/O。
- **预算**：`Init` 在 cap>1 时创建 baseline 与 ordinal 1；以后每个允许的 tick 最多新增一个候选，直到 `len(generations)==cap`。演示中 init 后 2 代，tick 计划 `evo-g0002` 后 3 代，未达到第 4 个；下一次允许的 tick 会计划 ordinal 3 后封顶。测试覆盖 cap=1、cap=3 以及重复 tick 不会超额。
- **控制门**：每 tick 先检查 STOP 文件与持久化 halt。`STOP` 文件存在优先于一切，返回 `blocked_stop_file`，不读 token、不发 GET、不写 manifest/状态。halt 返回 `blocked_halted`。`halt` 仅锁存标志，不退役 planned 代；`rollback` 将所有非 baseline 的 planned/retired 代置 `rolled_back`、把本地 active 指针指向 baseline，并同时锁存 halt；`resume` 仅清 halt，不恢复已回滚代、不绕过预算。重复 rollback/halt/resume 在已处于目标状态时幂等返回 `already_in_state=true`。
- **紧急控制**：rollback/halt/resume 使用结构状态加载而不依赖 manifest 完整性，所以证据损坏时仍可锁存安全状态；它们不会“修复”或隐藏篡改，之后 status/plan/observe 仍对损坏证据 fail closed。紧急控制只写本地账本，**不会停止正在运行的 Agent、正在执行的 job、外部构建或远程产物**。
- **可选 C2 只读**：`tick --c2` 或 `c2.enabled=true` 时，仅在通过 STOP/halt 检查后读取 token，然后**恰好两个** `GET /api/v1/metrics`、`GET /api/v1/agents`，Bearer 放在请求头。无任何 POST/PUT/PATCH/DELETE、无任务提交、无下载、无构建调用。
- **TLS/重定向**：token 先于网络校验，缺口即报错且不写状态。无 `ca_file` 时，只有 URL hostname 字面等于 `127.0.0.1` 才设 `InsecureSkipVerify`；`localhost`、`127.0.0.2` 和其它主机都必须验证证书。提供 `ca_file` 时即使在 loopback 也恢复证书链验证。明文 HTTP、userinfo、query/fragment、路径前缀被拒；Transport 的 `Proxy=nil`（不继承环境代理），HTTP 客户端拒绝所有重定向，响应限 4 MiB，超时 1–60s（默认 10s）。保留 loopback 自签例外意味着本机被恶意证书劫持时可被中间人读取 token，这是本地实验取舍；提供 CA 可消除该例外。
- **最小化遥测**：持久化快照只含 base URL、抓取时间、metrics 计数字段（collected_at、agents/tasks/propagation_jobs 的 total/by_state、findings total）和 agents 的 count、online_count、online_by_version。**不保存原始响应、agent id、source_ip、内核、token 或 Authorization**。原始 HTTP 响应即使带未来字段也只解码需要的字段。
- **奖励隔离**：账户级 metrics 和版本聚合无法可靠归因到单代，且可能包含历史/其它实验流量，所以仅保存为诊断快照，不自动生成 observation、不改变后验。需要严格因果归因的真实观测应来自后续受控 trial 的上线/留存事件与版本/前缀关联（见 §9）。
- **原因**：所有候选基因由控制器派生，不接受任意 `build_tags`/`ldflags`/源码；`heartbeat` 等白名单值也只是数据，不会变成 shell 命令或 HTTP 请求。

### 6.1 对运行中 C2 的实际只读验证

在单独临时 root 中以默认配置初始化，使用从本地实验凭据文件读入进程环境变量的 token 执行 `tick --root <temp> --seed 20270101 --c2`；token 从未写入命令行参数、日志或报告输出，结束后清除环境变量并删除临时 root。实际结果为：

```text
status=planned_dry_run
c2.fetched_at=2027-01-01T13:17:59.4048425Z
c2.base_url=https://127.0.0.1:8443
metrics.agents_total=4   by_state={"offline":2,"online":2}
metrics.tasks_total=20
metrics.propagation_jobs_total=3
metrics.findings_total=0
agents.count=4           agents.online_count=2
agents.online_by_version={"0.1.0":2}
execution.build_performed=false   execution.tasks_submitted=false
token_leaked_in_output=false      token_leaked_in_state=false
selected_generation_id=evo-g0002
```

此 root 没有人工观测，三臂后验相同，所以 Thompson 在 seed 下随机选到了尚无数据的新候选 `evo-g0002`，`reason=thompson`。这再次说明：**选中只是待评估建议，不是已证明更优，更不是已部署。** 完整计划见 [c2-live-read.json](../evolution/c2-live-read.json)。上面的 C2 计数是抓取时刻快照，不应假定之后保持不变。

## 7. 单元测试实际结果

最终执行的命令、环境与 crate 路径见 §3。实际 verbose 输出（保留在本机 [test-output.txt](../evolution/test-output.txt)）的所有顶层测试如下，均 PASS：

```text
--- PASS: TestC2ConfigValidation
--- PASS: TestTLSVerificationExceptionOnlyForLiteralLoopbackIPv4
--- PASS: TestResolveTokenPrecedenceAndNoEmbeddedToken
--- PASS: TestDefaultConfigAndPartialOverlay
--- PASS: TestConfigRejectsUnsafeOrUnknownValues
--- PASS: TestLoadConfigFileAndMissingFile
--- PASS: TestInitCreatesBaselineCandidateAndImmutableManifests
--- PASS: TestInitWithSingleGenerationBudgetCreatesOnlyBaseline
--- PASS: TestObserveRewardMappingAndValidation
--- PASS: TestTickThompsonDryRunPlansAndSelectsWithoutActivation
--- PASS: TestTickUCB1DeterministicChoice
--- PASS: TestTickHonorsGenerationBudget
--- PASS: TestRollbackLatchesHaltAndResumeKeepsRetiredIneligible
--- PASS: TestHaltBlocksTickWithoutRetiring
--- PASS: TestStopFileBlocksBeforeAnyMutationOrAPI
--- PASS: TestManifestTamperFailsClosed
--- PASS: TestTickReadsOnlyC2MetricsAndAgents
--- PASS: TestC2FailureDoesNotMutateState
--- PASS: TestObserveAfterRollbackRemainsAuditOnly
--- PASS: TestBaselineAndCandidateGenotypes
--- PASS: TestGenotypeRejectsOutOfPolicyValues
--- PASS: TestDecodeGenotypeStrict
--- PASS: TestGenotypeCanonicalHash
--- PASS: TestPolicyDefaultsAndValidation
--- PASS: TestGovernorGenotypeAllowList
--- PASS: TestGovernorGenerationBudget
--- PASS: TestGovernorControlState
--- PASS: TestManifestCanonicalDigestAndValidation
--- PASS: TestWriteImmutableVerifyAndTamperDetection
--- PASS: TestDecodeManifestStrictRejectsUnknownAndTrailing
--- PASS: TestSelectorConfigValidation
--- PASS: TestThompsonDeterministicAndExploitsObservedSuccess
--- PASS: TestBaselineFloorWinsEvenWhenWeaker
--- PASS: TestEpsilonForcedExploration
--- PASS: TestSlidingWindowByCountAndAge
--- PASS: TestUCB1DeterministicSelection
--- PASS: TestEpsilonDecaysWithWindowTrials
--- PASS: TestSelectorEligibilityAndErrors
--- PASS: TestSampleBetaStatisticallySane
PASS
ok  	atomic-lab/internal/evolution	0.326s
?   	atomic-lab/cmd/evolution	[no test files]
```

计数：39 个顶层 `--- PASS: Test...`，含 84 个子测试共 123 条 `PASS:`。`go vet ./internal/evolution/... ./cmd/evolution/...` 最终无诊断输出、退出码 0。测试覆盖的核心负例包括：危险/未知 tag、错误的 OS/arch/packaging、未知 JSON 字段、非法计数/未来观测、损坏 manifest/错误 sidecar、预算超限、C2 401、C2 失败不落状态、halt/STOP 时不读 token、回滚后不重选旧臂、UCB/Thompson 固定 seed 复现。

测试中的 C2 使用 `httptest.NewTLSServer` 仅绑定本机；真实只读验证另外用现有 loopback API 执行了 §6.1 的两条 GET。未运行 `-race`；未做性能/并发压测（本任务明确不发压测）。

## 8. dry-run 演示实际输出

构建后的 exe 运行 [run-demo.ps1](../evolution/run-demo.ps1)，命令序列与真实输出完整保存于 [demo-output.txt](../evolution/demo-output.txt)（11 步）：

1. `status`：未初始化，`initialized=false`，仅显示默认 guardrails，不创建状态。
2. `init`：创建 baseline `evo-g0000` 与首个 planned 候选 `evo-g0001`，写两份 manifest。
3. `status`：`initialized=true`，2 代，观测计数/决策数均为 0，两臂均无 reward 样本。
4. `observe --input evolution\observations\obs-001.json`。
5. `observe --input evolution\observations\obs-002.json`。
6. `status`：`observation_count=2`；`evo-g0001` 的 `reward_positive=10`、`reward_negative=1`。
7. `tick --seed 20270101`（无 `--c2`）。
8. `status`：3 代，`evo-g0002` 已 plan，active 仍 baseline。
9. `rollback --reason "restore baseline after dry-run demo"`。
10. `status`：halted、两实验代 `rolled_back`、active baseline、观测/决策记录仍在。
11. `tick --seed 20270101 --c2`：直接 `blocked_halted`，未访问 token/API、未新增 manifest。

### 8.1 实际观测与后验

输入 A（合成）：`online=5, failure=0`；输入 B（合成）：`success=3, online=2, failure=1`。全部记在 `evo-g0001`，未提供真实 C2 遥测作为奖励。故：

```text
evo-g0001 positive = (0+5) + (3+2) = 10
evo-g0001 negative = 0 + 1 = 1
prior Beta(1,1) -> posterior Beta(11,2)
window trials = 11, successes = 10, failures = 1
empirical mean = 10/11 = 0.9090909090909091
```

### 8.2 tick 实际选择

默认配置、`seed=20270101`，保底/ε 两次随机门均未命中，进入 Thompson 利用。实际输出关键字段：

```json
{
  "status": "planned_dry_run",
  "seed": 20270101,
  "planned_new_generation": {
    "generation_id": "evo-g0002",
    "mutation": "heartbeat_seconds 30 -> 60",
    "manifest_path": "generations/evo-g0002/manifest.json",
    "manifest_sha256": "93d33222e892af757f9f6b739b041e86e4e1a066330d4d373b68f4e5e9026f04"
  },
  "selection": {
    "selector": {
      "arm_id": "evo-g0001",
      "strategy": "thompson",
      "reason": "thompson",
      "explored": false,
      "epsilon": 0.06451612903225806,
      "baseline_probability": 0.1,
      "window_trials": 11,
      "score": 0.914039299304806
    },
    "planned_new_generation": "evo-g0002",
    "plan_only": true
  },
  "selected_generation_id": "evo-g0001",
  "selected_generation_state": "planned",
  "execution": {
    "build_performed": false,
    "enrollment_provisioned": false,
    "agents_spawned": false,
    "tasks_submitted": false,
    "active_generation_changed": false
  }
}
```

以上为实际输出的字段摘录（省略了未列出的 genotype/arms 等，不是另造的完整 JSON）。实际三次采样分数：

| arm | 窗口 trials | 后验 | 本次采样 θ / 输出 score |
|---|---:|---|---:|
| `evo-g0000` baseline full | 0 | Beta(1,1) | 0.8746649549061615 |
| `evo-g0001` candidate core | 11 (10 正/1 负) | **Beta(11,2)** | **0.914039299304806** ← 选中 |
| `evo-g0002` 本次新 plan full/hb60 | 0 | Beta(1,1) | 0.9108377278040128 |

因此实际选中的 genotype 是：

```json
{
  "schema": "atomic.evolution.genotype/v1",
  "generation_id": "evo-g0001",
  "ordinal": 1,
  "parent_generation_id": "evo-g0000",
  "base_variant": "core",
  "goos": "linux",
  "goarch": "amd64",
  "packaging": "raw",
  "build_tags": ["atomiccore"],
  "heartbeat_seconds": 30,
  "log_level": "info",
  "agent_id_prefix": "evo-g0001-core-",
  "version_suffix": "-evo-g0001-core",
  "enrollment_ref": "secret-store://atomic-lab/enrollment/evo-g0001",
  "max_agents": 2
}
```

它是 `core` 档相对 baseline `full` 的单基因 profile 变异。同时 tick 先计划了 `evo-g0002`（相对 baseline 仅 heartbeat 30→60，full/raw/info，tags=[]，max_agents=2，parent=`evo-g0000`）供未来评估；本次选中仍是 `evo-g0001`。这满足“选择下一代待构建基因型 + 写计划 manifest”，但**没有**把 `evo-g0001` 标成已构建/已上线。

实际新 manifest `evo-g0002` 位于 [manifest.json](../evolution/generations/evo-g0002/manifest.json)，其 SHA-256 与 [manifest.sha256](../evolution/generations/evo-g0002/manifest.sha256) 及阶段一状态中记录一致。完整 `evo-g0001` 的 manifest digest 保存在 [archive/dryrun-demo-state.json](../evolution/archive/dryrun-demo-state.json) 和当时输出中；本报告不复制易受 CreatedAt 影响、会随重跑变化的其它 digest。最终运行中 `evo-g0002` digest 见上。

### 8.3 rollback 验证

实际 rollback 输出：`action=rollback`、`rolled_back_generations=["evo-g0001","evo-g0002"]`、`rollback_count=1`、`halted=true`、`active_generation_id=evo-g0000`、`already_in_state=false`。阶段一结束时 [state.json](../evolution/state.json) 实测：`halted=true`、`rollback_count=1`、`active_generation_id=evo-g0000`、`next_ordinal=3`、状态为 `evo-g0000=baseline, evo-g0001=rolled_back, evo-g0002=rolled_back`；观测与最后选中记录继续保留供审计。随后 `tick --c2` 输出 `status=blocked_halted`，message 为 `evolution: controller is halted: rollback: restore baseline after dry-run demo`，没有新 manifest 或 C2 请求。该历史快照仍可在 [archive/dryrun-demo-state.json](../evolution/archive/dryrun-demo-state.json) 查看；当前状态见后续构建报告。

## 9. 接入真实构建/观测的后续步骤

以下是阶段一结束时的后续建议，部分已被 [EVOLUTION-BUILD-REPORT.md](EVOLUTION-BUILD-REPORT.md) 的真实本地 build 扩展实现，其余仍未实现，需要后续独立改动与评审：

1. **先接真实 Builder，而不是把 dry-run 当部署。** 为 `cmd/agent` 增加受控的构建期默认值（version、agent-id 前缀等）或受审计的启动包装；目前 `-version`、`-heartbeat`、`-log-level` 是现有 Agent 的运行参数，`agent_id_prefix` 没有现成注入路径。`heartbeat_seconds`/`log_level` 应在部署模板中实际传递或做成 build-time defaults，且需要确认日志级别不会引入敏感输出。不得把任意 ldflags/源码变化当 genotype。
2. **受控构建与产物验证。** 只从已准入的 Genotype 生成构建参数：`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`、`-trimpath`、full 无 tags / core `-tags atomiccore`；在隔离 staging 中编译，核对 ELF 架构/静态属性、大小上限与行为冒烟。输出二进制哈希、大小、源码版本、Go 版本和产物存储 ID。当前 manifest 故意没有 artifact 字段；应在构建成功后以新 schema/记录引用不可变产物，不在原 dry-run manifest 上改字节。构建器应串行、有超时和清理，不把 token 放命令行或日志。
3. **单独管理 enrollment secret。** `enrollment_ref` 目前只是逻辑 URI；真实接入时由控制器/运维调用现有受控 enrollment 管理路径，为一代创建独立、短 TTL、有限 max_uses 的 enrollment，token 仅经内存/受保护句柄注入，不写 state/manifest/选择日志。每个带 secret 的构建必须不同 artifact ID；过期/回滚时吊销或等待过期。公开报告不得展示 token。
4. **建立真实生命周期与签名。** 扩展生成状态为 `building → verified → active → retired/rolled_back/failed`，只有经过静态验证和签名的 artifact 才可成为活跃代。canonical manifest 用独立 Ed25519 密钥做域分离签名；验证字节摘要、manifest 签名、artifact 存储记录、genotype SHA 四者一致。签名前不得改变 canonical 字段顺序/编码。当前 `resume` 只清 halt，未来应确保只恢复已验证的 active baseline。
5. **显式上界与真实 Agent 计数。** 当前 `max_agents` 只是计划字段；真实部署前必须由构建/注册层强制每代新建数量与 TLS/CA/endpoint 绑定，不能在 C2 之外直接假设 Agent 会自愿遵守。profile/core 选择需要核对实际功能差异和心跳/日志行为，再决定是否把相关字段放进可奖励臂。
6. **真实观测适配器。** 目前 `observe` 是人工/外部提供的聚合，易重复计数且无 trial 归属。下一步由受控 trial 系统写不可变 observation，带 trial_id/job_id/generation_id/stage/unit_key 幂等键；上线反馈优先用 Agent 的 version/prefix 新出现窗口、在线时长/留存，而不是账户级 metrics。`tick --c2` 的 `/agents` 汇总可作为诊断或候选关联信号，但需处理重启、时钟偏差、迟到数据、删失、不同目标类型分层与混杂。先做小规模 shadow 观测与人工审批，再考虑自动调整。
7. **真实提交执行与回滚联动。** 若要接入现有 C2 API 的写路径，应另设显式 opt-in 命令/配置和最小范围校验，保持 autopilot 与 evolution 只有一个 planner；提交前检查不得已有冲突活跃 job，记录幂等键与 job→trial。Rollback/halt 仍应能立即可用，并进一步联动取消/停止当前试验与清理 enrollment；注意现有 C2 job 是否有取消能力需另行核实。本 MVP 没有实现任何提交或取消。
8. **并发/存储加固。** 若未来有多个进程或后台循环，增加单实例锁/跨进程文件锁，或改用仓库现有 SQLite 风格独立账本；当前 state.json 只适合单写者手动/单循环。观测幂等、保留期/归档、状态 schema 迁移与密钥轮换需要正式设计。

## 10. 诚实限制清单

- **纯 dry-run**：没有编译、没有 artifact、没有真实 enrollment、没有 Agent/VM 操作、没有任务提交或攻击流量；manifest 只标记 `mode=dry-run`、`build_status=not_executed`。演示中“先完成 10 个正/1 个负观测再选择 core”是合成闭环测试，不代表真实环境 core 更好。
- **Genotype 的部分字段尚未生效**：`heartbeat_seconds`、`log_level` 目前只有白名单和计划语义，没有 builder；`agent_id_prefix`/`version_suffix` 尚未注入现有 Agent；`enrollment_ref` 是逻辑 URI。没有修改 Agent 协议或二进制。
- **统计简化**：只有两个 variant + 简单单基因模板；没有上下文分层、后验最优概率/提升门控、最少样本、多重比较校正或自动收敛声明。大 cap 时模板循环，同一配置可重复出现但仍是独立 identity。默认窗口按 trial 样本数 + TTL，可能受非平稳和小样本波动影响；默认行为始终可能探索，不能作为无人值守生产调度。
- **观测可信性/幂等性**：`observe` 信任输入者，无签名、无 trial_id 去重、无防重复提交；`success` 与 `online` 不重叠仅靠约定。在线状态只是计数，不等同于真实安装成功或持久化；未实现自动观测。C2 只读遥测不进入奖励。
- **完整性不是认证**：manifest + sidecar + state 的三方 SHA 校验能发现单点意外/篡改，但没有 Ed25519 签名、密钥隔离或防回滚的单调计数器；本地攻击者若同时改写全部可写状态可重新计算哈希。只读权限只是减误写。Windows 上当前未实现权限 ACL 加固或远端审计存储。
- **回滚/halt 的作用域有限**：仅本地 `evolution/state.json` 的状态和 active 指针。不撤销已编译产物、不注销 enrollment、不杀进程、不取消 C2 job、不还原任何远端状态；当前 dry-run 未产生这些外部效果，所以“回滚”仅验证了账本语义。Resume 不回收旧代，预算不重置。STOP 文件只在 tick 入口检查，不是后台守护进程；`observe` 仍可在回滚后追加审计记录，但旧臂不会重新 eligible。
- **TLS 例外**：loopback 自签 API 在未配置 CA 时跳过验证（仅字面 `127.0.0.1`、禁代理/重定向）；可被本机持证中间人截获 Bearer token，真实使用建议配置 `ca_file`。Token 在进程环境/内存中，无法防御本机同权限读取者；没有硬件密钥或远程 secret manager。真实只读验证的输出/状态已检查不含 token，但这不是形式化保密证明。
- **工程化未完成**：无并发锁、无后台调度、无远程存储/告警、无 UI/API server、无 Windows 服务、未跑 race/模糊测试/长期 soak；仅在本机 Windows Go 1.27.5 构建与运行测试，未在 Linux 宿主重跑（本原型本来就是 Windows 端 dry-run sidecar）。`cmd/evolution` 没有独立单测，CLI 用实际演示验证；核心逻辑均有包内测试。
- **真实 C2 数值仅一次快照**：`c2-live-read.json` 记录的是本次只读验证时点；实验运行、Agent 上下线会改变 counters，不应当作持续监控或结果评估。
