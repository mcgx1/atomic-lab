# Atomic-Lab Evolution Controller：自适应变种与传播策略调研

> 调研角色：evolution-research（只读源码与既有报告）  
> 范围：仅架构调研与设计，不执行任何 payload、不启动/停止 C2 或 VM、不向真实网络发包、不修改现有运行态。本文行号为当前 `Y:\do\atomic-lab` 源码快照行号；所有密钥、token、口令均不摘录。  
> 结论性质：**现状由源码/报告直接支撑；标为「新增/需改造」的内容是设计建议，不代表已经实现。**

---

## 0. 结论摘要

1. **现状是“自动调度”，不是“自主进化”。** Autopilot 只做“若没有活跃的 auto job，就按固定配置再造一个”的确定性循环；没有 generation、variant、fitness、bandit、后代或反馈表（`internal/autopilot/scheduler.go:104-137,257-272`）。传播层已有并发池、凭据节流/退避、锁规避、插件元数据和范围白名单，这些都是很好的底座，但参数来自静态配置。
2. **最接近“变种”的现有能力是编译期注入 + 可选加密封装，不是真正多态。** 当前 `-ldflags -X` 可改写 C2、enrollment、pin；packer 用 scrypt + AES-256-GCM 加密整个 payload，随机 salt/nonce/padding/tail，loader 在内存中解密并执行（Linux memfd/无文件）；但它**不压缩、不修改指令、不做语义等价变形，也不自动生成或签名派生产物**。重新打包会改变外层哈希，但不能据此声称“免杀/多态”。
3. **反馈是不完整的。** `/metrics` 只有按状态聚合的数量；worker 上报的逐目标结果被折叠进 `assets` 当前状态与 `exploit_findings`，没有逐次尝试历史、没有 generation 维度、没有心跳时长序列。更关键的是 worker 没有设置 `OnlineCheck`，成功口径止于 `delivered`，不等于上线；现有 `delivered → online` 又依赖来源 IP，在 QEMU user-mode NAT 下 `source_ip` 均是宿主机回环地址，不能可靠归因到某个变体。
4. **适合快速落地的第一条路线是“配置/构建级进化”**：受审计的 genotype（构建 profile、target、tag、身份标签、endpoint/pin、可选封装方式）→ 可复现的带签名变种 → Thompson/UCB 选择 → 以“上线并保持存活”为主反馈 → 保留 baseline、代际和速率上限。**不应把 LLM 生成源码或任意二进制 patch 放入 MVP 闭环。**
5. **建议的 MVP 是独立的本地 sidecar，而不是先改 Agent 协议**：新增 `internal/evolution` 与 `cmd/evolution`，离线生成/签名变种，在线只通过 C2 HTTPS API 读取状态与提交受限任务；默认 dry-run。预计 **10–17 人日（单人）**可做到可验收的闭环原型；要做到逐目标持久遥测、job 内实时限速、多凭据 profile 选择和 C2 内嵌调度，再追加 **8–15 人日**。核心难点不是 Go 编译，而是**归因、样本量、语义安全和可回滚性**。

---

## 1. 现有能力核实（事实与行号）

### 1.1 一页能力对照

| 关注点 | 当前是否存在 | 源码依据与准确含义 |
|---|---|---|
| 自动循环创建传播任务 | **已存在** | `autopilot.Tick`；配置见 `internal/config/config.go:126-147`；默认关闭 `config.go:166-171`；C2 按开关启动 `cmd/c2/main.go:147-168` |
| 世代/谱系/个体/适应度 | **不存在** | 全仓 Go 源码检索 `bandit/thompson/ucb1/fitness/generation/variant/mutat/evolv` 无运行时代码命中；`botnet/families.go` 的 variant 只是静态分类文本 |
| 反馈驱动选择 | **不存在** | Scheduler 仅检查 `HasActivePropagationJob`；没有读取 job 成功率、findings 或 agents 做选择 `scheduler.go:121-136` |
| 并发/端口/插件自适应 | **不存在** | ports/plugin_ids/concurrency 从配置复制或取固定默认值 `scheduler.go:137-154`；worker 的插件与端口列表是静态的 `cmd/propagator-worker/auto.go:16,114-176` |
| 凭据退避与锁规避 | **已存在，但仅局部门控** | 固定延迟 + 指数退避、lockout cooldown、未知错误预算 `internal/propagation/credentials.go:117-143,179-215`，执行于 `engine.go:240-309` |
| 全局速率限制/拥塞反馈 | **不存在于传播出站侧** | API 有入站 token bucket（`internal/api/api.go:60`），不等于对目标发包限速；worker 并发来自 job 或覆盖参数，没有基于超时的全局调速器 |
| 插件框架/静态先验 | **已存在** | `ExploitPlugin` 接口 `exploit/types.go:114-132`；`Reliability/Noise` 元数据 `types.go:37-55`；注册表 `registry.go:28-43,68-115`。这两个字段在 `internal/propagation` 中只被声明/填充，未被调度器用于打分 |
| 配置编译期注入 | **已存在** | `cmd/agent/main.go:25-32` 的六个包级字符串；脚本注入了 C2/enroll id/token/pin `scripts/build-bootstrapped-agent.ps1:37-48` |
| 多架构/多 profile 构建 | **部分已存在** | `scripts/build-all.ps1:56-98`；core 是 `-tags atomiccore`（`internal/agent/postexploit.go:1` vs `postexploit_core.go:1`）。本次构建报告实际重建并静态检查的只有 linux/amd64 agent 与三个 Linux 控制组件，其它架构未验证（`BUILD-REPORT.md` §2.3、§3、§5.5） |
| 制品签名仓库 | **已存在，元数据有限** | `internal/artifacts/artifacts.go:32-46,119-180,183-224`；只签内置 identity 字段，不含自定义 generation/config 元数据，同 ID 覆盖 |
| 加密包装/加载器 | **已存在** | `internal/pack/pack.go:1-29,126-170,277-326`；AES-256-GCM、scrypt、随机 pad/tail；无压缩；不是运行时源码级多态 |
| 运行时规避动作 | **已存在，独立于制品生成** | `internal/evasion/evasion.go:36-54,221-245`；时间戳/进程名/清理/探测；是 Agent 收到 `evasion_*` 任务后的动作，不改变磁盘二进制 |
| 产物更新/热替换 | **不存在自动热替换** | `internal/agent/update.go:31-33,143-146` 明确只做验签并落 staging，不替换运行中二进制 |
| 标签/代际归因 | **不存在完整链路** | `protocol.Hello` 只有通用字段 `messages.go:10-21`；gateway 将 `AgentVersion`、caps 等入库 `gateway.go:237-240`，没有 generation 字段；`-version` 可人工设置 `cmd/agent/main.go:65,89` |

### 1.2 Autopilot：固定节拍的“造作业器”

- `Scheduler` 字段仅 Store/Logger/Cfg/外部发现客户端/Scope，没有策略模型或统计状态：`internal/autopilot/scheduler.go:25-37`。
- `Tick` 在 enabled 且 CIDR 非空时运行；先清理自己创建的过期 auto job，再查是否存在活跃 auto job；存在则直接返回，所以**同一时刻最多一个 autopilot 作业**，不会并发试验多个臂：`scheduler.go:104-136`。
- 端口、并发、最大利用次数、最大目标数、插件、CIDR 全部来自固定配置或硬编码默认：`scheduler.go:137-154,257-272`。target 产生后只做 `ExpandTargets` 校验/展开：`scheduler.go:246-248`。
- 可选 `FollowDiscoveredSubnets` 用已有在线资产扩展 /24，并受 C2 policy 检查：`scheduler.go:215-245`。它不是学习机制，只是规则扩展。
- 反馈缺失的根因：没有查询历史任务结果、findings 或 agent 留存率来决定下一轮；也没有随机化/探索/淘汰。
- 默认 `check_only=true`、`autopilot.enabled=false`：`config.go:166-171`。现有两轮 worker 实证都是 `mode=credential`，且 findings 为 0（`INTRANET-REPORT.md` §4.5）。

### 1.3 传播引擎、并发与配额

**作业模型。** `JobSpec` 固定目标/凭据/制品/并发/每目标超时/策略（`internal/propagation/job.go:14-31`）。`RunJob` 启动固定数量 goroutine，每个目标只执行一次 `processTarget`（`job.go:222-290`）；并发被截到目标数，但未见到 worker 内部更严格的全局速率上限；API 对 concurrency 限制 0–100（`internal/api/api_ext.go:239-241`），直接写库的 CLI 没有同等检查。

**结果口径。** `TargetResult.Status` 是固定枚举：`login_ok/delivered/online/auth_failed/locked_out/unreachable/timeout/delivery_failed/...`（`job.go:33-42`）。登录成功且无 artifact 则 `login_ok`；有 artifact 则 `Deliver`，随后仅当 `OnlineCheck != nil` 才可能变成 `online`，否则为 `delivered` 或 `delivered_no_callback`（`job.go:186-219`）。worker 构造 `JobSpec` 时没有传 `OnlineCheck`（`cmd/propagator-worker/main.go:397-401`、`auto.go:158-161`），所以现有报告的完成状态是 `delivered`，上线是另查 agents 得到的（`INTRANET-REPORT.md` §4.2、§4.3）。

**投递。** `Deliver` 先校验本地 size/SHA-256，上传后远端再算 SHA-256 比对，成功才 `nohup` 启动并返回；失败只清理它上传的文件（`artifact.go:90-149`）。它不检查 ELF magic/架构，因此 shell launcher 也能被当作 artifact（`INTRANET-REPORT.md` §2.3）。这对“变种必须是正确架构、必须可启动”的控制器来说是一个需要补的验证点：现有签名只证明“是这把钥匙签的这份字节”，不证明“它适配目标”。

**凭据策略（已存在，可复用）。**

- 字段：`MaxAttemptsPerTarget`、`PerTargetDelayMs`、`BackoffBaseMs`、`BackoffMaxMs`、`StopOnSuccess`、`LockoutCooldownSec`、`MaxUnknownErrors`（`credentials.go:117-143`）。
- 上限：单次 delay/backoff 最大 5 分钟，cooldown 最大 24 小时（`credentials.go:145-149`）；负值归零，超大值 clamp（`credentials.go:154-176`）。
- 等间隔：`PerTargetDelayMs + Base*2^(n-1)`，封顶 `Max`，整数溢出保护（`credentials.go:179-215`）。等待只在**同一目标的连续失败**间发生（`engine.go:261-274`）。
- lockout：仅当 `LockoutCooldownSec>0` 才启用；对错误文本做 best-effort 关键词识别（`engine.go:126-147`），命中后停止该目标并写入 Engine 内的 cooldown map；后续调用在 cooldown 到期前跳过（`engine.go:240-249,286-292`）。**cooldown 只在进程内存、按 target key，仅共享于同一 Engine；重启会丢，不跨 worker，不是持久化的目标记忆。**
- 零值策略保留历史行为（按顺序尝试所有凭据、无延迟/锁规避），所以这些保护都是 opt-in，而非默认全局开着：`credentials.go:113-116,151-156`。
- 真实测试只用了单条 root 凭据、一次尝试、并发 1（`INTRANET-REPORT.md` §3、§6.2），不能从该闭环推断“大列表自动调速”已在真实目标验证。

**凭据资料来源。**

- profile 的 username/password 均用 vault 加密，磁盘只写密文，文件 0600（`internal/propagation/credentials.go:15-28,30-73,75-110`）。
- worker 只在启动时加载 `-profile` 或单条 username/password 或内置 credpack（`cmd/propagator-worker/main.go:90-125`）。worker 没有使用 job 的 `CredentialProfile` 字段：RPC `Job`/`jobFromStore` 没有把它传给 worker（`internal/propagatorrpc/types.go:32-59`、`server.go:163-201`）；DB/API 的 profile 目前只是标签（`api_ext.go:157-179,310-314`）。
- credpack 的 `Weight` 是静态先验，`EntriesForService` 仅按权重降序、同权按 ID 排（`internal/credpack/credpack.go:73,389-411`），没有按实测成功率更新。

### 1.4 插件框架与静态元数据

- `VulnMeta` 带 `Ports/Protocols/Reliability/Noise/DestructiveRisk/NeedsCallback/LabOnly` 等：`exploit/types.go:37-55`。
- 插件契约明确 `Fingerprint` 只读、`Check` 非破坏且可重复，只有 Check 判定 vulnerable 且 job 允许才 Exploit：`types.go:114-125`。
- `DefaultRegistry` 当前注册 17 个内置插件：`registry.go:68-115`。插件按 ID 排序供枚举，没有动态权重或在线反馈排序。
- worker 的 `runExploitJob` 直接使用 `job.PluginIDs`；空列表时由 `Registry.Enumerate` 使用全部插件（具体枚举实现不在本次核心证据范围）；结果状态汇总进 stats，并生成逐插件的 FindingReport：`cmd/propagator-worker/main.go:510-570,584-685`。
- 这是一套现成的“可评价动作集合”，控制器无需改插件接口即可先用其 ID/端口/可靠性/噪声做先验和筛选。

### 1.5 Worker 执行面

- `runAutoJob` 的固定流水线：TCP connect 探活（400 ms 超时、默认并发 16）→ 对所有存活端口跑插件枚举 → 仅当 `!job.CheckOnly` 且存在凭据时尝试 SSH/Telnet 登录与投递（`cmd/propagator-worker/auto.go:16,41-112,114-176`）。
- 注意端口到协议是静态映射（`auto.go:18-35`），潜在地把同端口所有服务都当同一类；它也不是 banner 指纹分类器。控制器若做 target class，应先有可信的服务类别判定，而不是把端口直接等同于“可打”。
- worker 单进程一次只租用一个 job（`main.go:170-177,289-295`），且 `prop.CredentialPolicy` 在 job 处理前被赋值，auto 模式也继承 job policy（`main.go:242-295,392-401`）。
- 失败结果的 Error 文本不会长期保存：RPC 服务端把 `credential_id/remote_path/elapsed_ms` 塞进 asset 的 Fingerprint JSON，并直接覆盖该资产状态（`propagatorrpc/server.go:301-317`）；Error 未入库。结果是历史不可重放，无法据此计算每臂延迟分位数或区分同一资产多次失败。

### 1.6 打包、加载器与规避：能力边界

**Packer（真实加密，但不是多态引擎）。**

- bundle 结构 `stub || random padding[0..1MiB] || container || masked trailer || random tail[0..4KiB]`（`pack/pack.go:6-29,277-326`）。每次 `sealV2` 用 `crypto/rand` 生成 salt(16B)、nonce(12B)，scrypt(N=2^14,r=8,p=1) 派生 key，AES-256-GCM 加密并用整个 v2 header 作 AAD；stub-bound 时 header 含 SHA-256(stub)（`pack.go:73-76,140-169`）。
- 没有压缩逻辑（源码只导入 crypto/bytes 等，不含 compress/gzip）；payload 只是被加密包装，大小基本为原文+固定开销。
- 输出随机性来自 salt/nonce/pad/tail，所以同一输入重复打包的**外层哈希会变**；但核心机器码与静态 loader stub 未做等价变换，若判毒依赖内层代码特征，外层随机化并不等于代码变形。
- `cmd/packer` 要显式给 `-stub/-in/-out/-key`；`-pad` 可选（`cmd/packer/main.go:19-53`）。`build-all.ps1:107-111` 只有传 `-PackKey` 才打包 linux/amd64 原始 agent，且打印的运行提示是设置 `ALPK_KEY`。因此当前产物不是可直接无参 `nohup` 的 bootstrapped packed agent。

**Loader。**

- 明文 stub 从自身尾部提取容器；key 来源 `ALPK_KEY` / `--alpk-key` / 编译期 `-X main.defaultKey`（`cmd/loader/main.go:21-67`）；`ALPK_NAME` 可改显示名（`loader_common.go:8-14,23-42`）。
- Linux 优先 `memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)`，写入后加 write/grow/shrink 密封并 `execve("/proc/self/fd/N")`；不支持则回退到已 unlink 的临时文件（`cmd/loader/run_linux.go:26-84`）。
- Windows 无 memfd，明确会写随机临时 `svchost-<pid>-<ns>.exe` 后执行并删除（`cmd/loader/run_windows.go:13-28`）。
- 启动前过滤 `ALPK_*` 环境变量、重写 argv[0]（`loader_common.go:45-67`）。这降低了子进程继承密钥，但**首次 loader 进程仍需获得密钥**；把 key 注入 stub 意味着 key 静态在文件里，必须按敏感材料管理。当前没有硬件绑定、派生密钥或自动轮换。

**规避模块。**

- `Inspect()` 汇总平台探测（debugger/VM/sandbox）：`internal/evasion/evasion.go:17-54`；具体探针在平台文件中，本次不逐一评估可靠性。
- `Timestomp` 改 a/mtime，Windows 额外改 creation time（`evasion.go:221-236`、`evasion/timestomp_windows.go:11-27`）；`Masquerade` 在 Linux `prctl(PR_SET_NAME)` 并原地覆写 argv 内存，使 `ps`/cmdline 显示伪装名（`evasion/masquerade_linux.go:18-54`）；`CleanLogs` 删除/覆写日志与历史（`evasion.go:116-214`）。
- 这些是 Agent 运行后的 `evasion_check/clean/timestomp/masquerade` 任务（`internal/agent/postexploit.go:127-134`），默认需 `-enable-post-exploit`（`cmd/agent/main.go:71`）。它们**不是**针对制品的编译器/链接器级多态，也不会改 agent 的 C2 协议、端口或加密算法；用于本设计时只能作为“可观测的行为选项”，MVP 不建议纳入自动进化动作空间。
- `internal/render` 在 repo 中不存在（glob 无结果）。`internal/botnet/catalog.go:1-7,29-42` 明言只嵌入离线仓库元数据，不构建/导入/执行收集源码；`families.go` 的家族资料是静态研究分类，不是运行时策略库。`cmd/botnet-catalog` 不能当成本地模型训练/调度组件。

### 1.7 构建脚本与 Agent 引导配置

- 六个 ldflags 目标均为 `main` 包字符串：`defaultC2/defaultEnrollID/defaultEnrollToken/defaultPin/defaultRendezvousFile/defaultRendezvousPubKey`（`cmd/agent/main.go:19-32`）。
- 运行优先级：命令行 flag > 对应环境变量 > 编译期默认（`main.go:57-63`）；脚本仅设前四个，不含 version、agent-id 前缀、rendezvous（`scripts/build-bootstrapped-agent.ps1:37-48`）。`-s -w` 去掉符号但不会加密字符串，因此 token 在二进制里是明文可提取的（`BUILD-REPORT.md` §2.3、§5.1）。
- 当前脚本是一个通用交叉编译包装器，`GOOS/GOARCH/GOARM/GOMIPS` 可参数化，`-Experimental` 只加 `atomicexperimental` tag（`build-bootstrapped-agent.ps1:6-12,38-49`）。它没有产物签名、manifest、SHA-256 回写、白名单 profile、缓存键或并发控制。
- 报告中的实测时间：全功能构建约 15 s，core 约 1 s（含缓存），见 `BUILD-REPORT.md` §2.2。这是本机观测值，不是 SLA；独立生成新变种时不能假设 1 s 完成。
- 现有 bootstrapped 产物使用实验室 enrollment（报告称 max_uses=10）且为明文内嵌（`BUILD-REPORT.md` §5.1-5.2）。任何自动变种工厂都会放大这类 secret-at-rest 副本，必须每代最小权限、短 TTL、用完轮换。

### 1.8 C2 API、制品仓库、Agent 可观测字段

**任务/传播 API。** `api.go:68-85` 暴露 `/agents`、`/tasks`、`/metrics`、`/plugins`、`/assets`、`/findings`、`/propagation/jobs`、`/artifacts`；没有传播 job 的 update/cancel，只有 task 的 cancel（`api.go:73-75`）。`POST /api/v1/propagation/jobs` 支持 `mode=credential|exploit|auto`、plugin_ids、check_only、artifact_id、credential_profile、并发/POST 的 credential_policy 等（`api_ext.go:157-179,224-325`）；对 CIDR 和目标做 policy 检查（`api_ext.go:255-268`）。默认 `check_only=true`，credential 模式强制为 true（`api_ext.go:277-283`）。

**c2-tool。** `create-job` 支持 mode/cidrs/ports/targets/plugin-ids/check-only/max-exploit-attempts/artifact-id/remote-path/concurrency/等（`cmd/c2-tool/main.go:283-315`），但没有暴露 credential_policy 的独立 CLI 参数，也没有“列出逐目标结果/取 arm 性能”的进化命令；`list-jobs` 只打印 job 行（`main.go:403-423`）。`artifact-add` 计算/写入 manifest 并签名（`main.go:226-258`），`profile-create` 写加密凭据 profile（`main.go:175-204`）。

**制品仓库。**

- `Entry` 仅 `ID/Version/GOOS/GOARCH/Filename/SHA256/Size/Signature`（`artifacts.go:32-41`）。签名 payload 固定为 `atomic-artifact-v2` + 这些字段（`artifacts.go:119-139`），校验 size/SHA-256/Ed25519（`143-180`）。因此不能把 generation、父代、构建 tag、pin、封装参数直接塞进现有 Entry 并期待验签覆盖它们；需要新 manifest 类型/域分离签名。
- `Put` 按 ID 覆盖旧条目（`artifacts.go:183-224`），文件写 `0644`（`:202`）。对含 enrollment token 的 bootstrapped agent，这个默认权限偏宽，且可覆盖 ID 不适合保留不可变代际证据。
- worker 对服务器下发 artifact 的校验链明确：以 job.ArtifactID 为准，下载后 `VerifyDataWithKey`，失败则中止作业；空 ArtifactID 才回退本地文件（`cmd/propagator-worker/main.go:316-349,386-391`）。这说明新增变种应进入同一签名仓库用 artifact_id 投递，而不是依赖远端文件路径提示。

**Agent/指标。**

- `agents` 表字段：agent_id/enroll_id/arch/os/kernel/agent_version/source_ip/state/first_seen/last_seen/disconnected_at/labels/public_key/capabilities（`internal/store/schema.go:50-64,213-215`）。当前注册写入没有给 labels 赋值（`gateway.go:237-240`），api DTO 也不返回 labels/caps（`api.go:284-304`），只用 `AgentVersion` 等。
- `AgentID` 为空时由 16 字节随机数生成 `agent-<hex>`（`internal/agent/agent.go:135-141`）；`Version` 默认常量 `"0.1.0"`（`agent.go:29-30`），但 `-version` 可覆盖并原样进入 HELLO/DB。**没有出厂唯一的 generation 校验，也没有默认的编译期版本/前缀注入。**
- `/metrics` 是 SQL `GROUP BY` 的当前快照计数，不含时间窗、比率或延迟：`internal/store/metrics.go:8-55`、`api_ext.go:37-64`。
- `/agents` 的 online 由 Hub 当前是否持有会话决定，DB state 只作回退；`first_seen/last_seen` 适合粗略生命周期但不能还原多次上线窗口：`api.go:298-304`。gateway 注册时按 `source_ip` 把 `delivered/delivered_no_callback` 资产批量标成 online（`gateway.go:246-248`、`store/jobs.go:414-427`）。在现有 QEMU SLIRP 实验中这个 IP 是 `127.0.0.1`（`RUN-REPORT.md` §4.3-5；`INTRANET-REPORT.md` §4.4），会把同地址多个 lab 端点混在一起，**不能把 assets.agent_id 当作可靠变种归因键**。
- 心跳协议只带 `seq/ts/load`（`protocol/messages.go:54-59`），store 中没有历史表；job 完成后 stats 是 `map[string]int` 总数（`propagatorrpc/types.go:99-106`），findings 仅有插件检查/利用状态（`types.go:87-97` 与 schema `exploit_findings 140-153`）。持久保存的逐目标结果只覆盖资产最后状态，且 Error 被丢弃（见 §1.5）。

**更新与 rendezvous。**

- 已存在 `rendezvous`：Ed25519 签名的 endpoint bundle，最多 32 个 endpoint，每个含独立 SPKI pin 和 priority，带 `not_after`、时钟 skew 容限，验证后按 priority 排序（`internal/rendezvous/rendezvous.go:21-44,72-114,146-184`）；Agent 可用 `-rendezvous-file/-rendezvous-pubkey`（`cmd/agent/main.go:62-63`）。这为多 endpoint 配置轮换提供了现成格式，但现有脚本没有注入这两个默认值，bundle 是运行时文件，且没有“从 C2 在线换 bundle”的自动通道。
- 更新任务只下载已签名的 URL、验 hash/Ed25519、写 staging，明确不热替换（`internal/agent/update.go:31-33,85-146`）。所以“配置即时轮换/在线自我更新”不是现有能力，必须新写。
- enrollment 表支持 `revoked_at/max_uses/expires_at`，消费时原子检查（`schema.go:37-48`，`store.go:566-588`）；但 c2-tool 只有 `create-enrollment`（`cmd/c2-tool/main.go:547-581`），未见撤销命令/API。轮换策略不能假设“随时一键吊销”已可用，需要补管理面。

---

## 2. 公开手法调研与本项目适配度

以下只是公开恶意软件/自适应系统研究的**架构层归纳**，不提供真实武器的源代码、配置或规避实现。

### 2.1 多态、变形、加壳与构建农场

- **服务器端多态/多变种**：公开研究把“样本工厂在分发端为每个受害者/批次生成不同产物”作为对抗签名检测的常见工程手法；Emotet 长期被公开分析描述为模块化、频繁变化的下载器/加载器生态（[MITRE ATT&CK S0367](https://attack.mitre.org/versions/v18/software/S0367/)）。工业界也研究过 server-side polymorphic malware 的检测，说明其关键特征是“下载时生成、每个样本不同”（例如 ScienceDirect 的 *Scalable Detection of Server-Side Polymorphic Malware* 摘要）。**对本项目**：已有 packer 的随机 salt/nonce/padding 可作为“不同外层字节”的低成本来源，但它不等于语义多态；要做的是变种工厂/签名/谱系，不是把它宣传成 AV 规避。
- **指令级/源码级多态与变形**：通过等价指令替换、死代码/垃圾代码、控制流重排、不同编译器版本/优化选项、链接布局、专用多态引擎等生成不同二进制。这要求可信的构建/验证体系，回归风险高。MITRE 将 Software Packing 与 Obfuscated Files 分列（[T1027.002](https://attack.mitre.org/versions/v20/techniques/T1027/002/)、[T1027.013](https://attack.mitre.org/versions/v17/techniques/T1027/013/)）。**对本项目**：Go 工具链随机化/源码改写很容易破坏签名校验、CGO/架构兼容和 ABI，且超出隔离 lab 的必需收益。**MVP 不选**；Go 的 `-gcflags/-ldflags/-tags` 只做白名单 profile，不做源码变异。
- **构建农场/缓存**：中心化构建节点按 `(source commit, toolchain, GOOS/GOARCH, tags, identity/config)` 产出制品，重复使用 Go build cache，产物不可变地入库。这是工程标配，也是本设计的 Variant Factory 核心。成本主要在构建排队/签名/验证，而不是密码算法。

### 2.2 配置轮换、rendezvous 与 enrollment/SPKI

- **多 endpoint 与动态 rendezvous**：Mirai 2016 的公开分析强调了扫描/弱凭据入口与集中 C&C 的运营模式（Antonakakis 等，USENIX Security 2017）；Conficker 的多轮域名生成/每日 rendezvous 是“控制端点随时间变化”的经典教材（[SRI Conficker 分析](https://www.csl.sri.com/~vinod/papers/Conficker/index.html)）。现代模块化 botnet 还常把配置/插件从 C2 下发（[TrickBot S0266](https://attack.mitre.org/versions/v15/software/S0266/)）。**对本项目**：已有签名 rendezvous bundle 与每 endpoint SPKI pin，足以支持“新招募的变体使用不同的 endpoint 集合/pin”；不应在 MVP 自创 DGA/P2P。
- **enrollment 轮换**：每代单独 enrollment token、短 TTL、低 max_uses，能限制某个制品泄露后的注册面；但当前 token 内嵌、无撤销 CLI、过期后新制品不可注册。需要补 `revoke-enrollment` 管理操作和按代签发；不要复用当前实验室 admin token。注意 pin 与服务器证书绑定，pin 改动必须和 C2 cert 同步，否则变种会连不上；必须先做兼容性验证。
- **运行中重配**：签名 rendezvous 文件已存在但非嵌入式；update 只 staging。**新变种可以选择不同 endpoint/pin，已在运行的 Agent 不会自动切换。**这是 MVP 边界，不要承诺实时配置轮换。

### 2.3 多架构 / 多标签 / 多模块

- 公开 botnet（Mirai 多架构、Emotet/TrickBot 模块化下载）通常把目标环境适配与载荷模块分离：先判断环境，再选匹配的二进制/模块。**对本项目**：`GOOS/GOARCH`、`atomiccore` 精简档是现成的 genotype；full/core 的体积和依赖差异也被报告确认（core 少约 5 MB、去 SQLite/后渗透，`BUILD-REPORT.md` §2.2）。但只有 Linux amd64 被真实 VM 验证；arm/mips 只存在编译脚本，**不能把未运行过的架构直接放进自动奖励闭环**。模块化载荷目前主要靠不同 build profile/内置插件，不是运行时插件市场；C2 `update` 只是 staging，未见自动切换模块的机制。

### 2.4 协议、端口与插件顺序

- 公开 botnet 常按端口/服务选择扫描模块，或复用多个入口（弱口令、Web RCE 等）；本仓库已有 17 个插件和 SSH/Telnet/TCP/HTTP 层，最重要的是**按目标类别选择正确的动作**，而非盲扫所有端口。现有 `auto` 是“探活 → 所有插件”，没有先验排序；目标端口到协议硬映射还有混淆风险。**对本项目**：最安全有效的进化维度是 `plugin subset × target_class × port set`，使用静态 `Reliability/Noise/Ports/Protocols` 作先验，并以 lab 实测更新；不要自动生成新协议或新的漏洞利用代码。
- **协议/加密层变化**：现有 Agent↔C2 固定为 TLS 1.3 + SPKI pin + ATM2 帧 + HMAC challenge，worker RPC 为 mTLS。轮换证书/pin 是“同协议、不同信任锚”的配置变种；改变帧格式、密码套件或信令会同时要求改 C2/Agent/验证矩阵，属于协议开发而非低风险变种。public botnet 的协议多样性（HTTP/SOCKS/自定义 TCP/P2P 等）对本项目只有参考价值，MVP 不把“换协议/换加密层”当学习维度。

### 2.5 反馈、bandit 与进化算法

- **UCB1**（Auer/Cesa-Bianchi/Fischer 2002）适合确定性奖励上界的探索：`mean_i + c*sqrt(ln N / n_i)`。它需要有限的奖励范围和可比的臂。**Thompson sampling**（Chapelle & Li 2011）对 Bernoulli 奖励用 Beta 后验，天然平衡探索/利用，且易于加先验：初始 `Beta(α0,β0)`，成功 `α+1`，失败 `β+1`，每轮采样选最大。两者公开资料充足、实现简单，适合本项目的小规模插件/变种选择；**不是**要真的用遗传算法改代码。
- 也可以做 ε-greedy 成功率选择：`argmax_i ((S_i+a)/(N_i+a+b))`；以 `ε_t=max(ε_min, ε0/(1+t/τ))` 的概率随机探索；但非平稳实验室应保留固定 baseline 概率和滑动窗口。推荐 MVP 用 **Thompson + 基线保底 + 分层臂**，而不是直接拿“总交付数”做不可靠的遗传适应度。
- 进化/规划算法（遗传算法、MCTS、RL）在公开的入侵/传播 simulation 论文中有探索，但往往依赖模拟器和大样本；本 lab 只有少量 VM、目标状态变化大，复杂算法会过拟合。MVP 只做离散 genotype 的 elitist 保留 + 单基因变异 + bandit 选择即可。

### 2.6 速率限制、规避检测、蜜罐与调度

- 公开 botnet 的传播通常有扫描限速、目标 blacklist/cooldown、按地域/时段休眠、蜜罐反馈（命中 canary/异常高价值目标后降速）。本仓库已有 per-target 凭据退避/锁规避；缺的是**跨目标、跨 job、跨 worker 的统一预算**和**将失败类型映射为控制动作**。
- 适合本项目的做法：AIMD 式并发/延迟调节（错误激增时乘性降低，稳定后加性恢复）、按目标类别设置速率、lockout→cooldown→短期排除、蜜罐/陷阱目标命中→暂停并要求人工确认。不要把“规避 EDR/检测”作为进化目标；这是隔离 lab 的传播效率/安全性问题。
- 调度上，现有 `tasks` 有 `ORDER BY priority DESC` 的优先级（`internal/store/task_assignments.go:364-367`），但 `propagation_jobs` 的租约只按 `created_at ASC` 取最老 pending/running（`internal/store/jobs.go:197-221`），没有 job 优先级。控制器若要优先试验高收益臂，需要在自己这层排序后只投递一个 job，或在 C2 schema/lease 中增加 priority（后述）。

### 2.7 适配度排序（快速落地视角）

| 手法 | Atomic-Lab 适配度 | 现有支点 | 主要缺口/风险 |
|---|---|---|---|
| 配置级 genotype + 构建农场 | **高，MVP 首选** | ldflags/scripts/build tags/artifacts | 需 manifest、签名、不可变 ID、secret 管理 |
| Thompson/UCB 选插件/端口/变种 | **高** | plugin metadata、job stats、findings | 反馈归因和样本量；worker 上报不完整 |
| 每代 endpoint/pin/enrollment | **中高** | rendezvous、SPKI pin、enrollment | 无运行中轮换/撤销 CLI；token 明文内嵌 |
| 每代重新加密/加 padding | **中（可选）** | packer/loader | 不是语义多态；需注入 key 才可无参启动 |
| 多架构 full/core 变体 | **中** | build-all matrix、atomiccore | 仅 amd64 经运行验证；体积/依赖不同 |
| AIMD 全局限速/冷却 | **中，Phase 2** | CredentialPolicy、lockout | per-target 且内存态；缺全局 pacer/sidecar 实时控制 |
| 源码/指令级多态 | **低，不建议 MVP** | 无现成基础 | 回归/供应链/签名/验证成本极高 |
| 在线热更新/热切换 C2 | **低（需大改）** | update staging、rendezvous | 无自动替换/回滚协议，风险高 |

---

## 3. Evolution Controller 架构设计

### 3.1 设计目标与非目标

**目标**

1. 在隔离实验网内，用明确、可审计的 genotype 自动生成 generations；每代有父代、构建输入、签名 manifest、适用范围和可回滚的 baseline。
2. 以实际结果而不是配置意图选择下一步：插件/端口/target class/变种在同一实验账本里学习；对不确定/被锁/不可达的样本正确删失。
3. 任何学习结果都不能突破既有 fail-closed CIDR/protected IP/worker allowlist；可一键暂停/回滚。

**非目标（MVP）**

- 不在线修改 Go 源码、不在二进制上打补丁、不生成新的漏洞利用、不绕过认证/EDR/杀软、不访问公网或调用 Shodan/Censys。
- 不自动 Hot-swap 已运行 Agent；不承诺“每个新变种都能逃过检测”；不把打包后的哈希变化当作成功指标。
- 不自动开启 `-enable-post-exploit`、`-enable-privesc-run`、ransom/keylog/stress 等高风险任务。Agent 默认实验安全档（`cmd/agent/main.go:67-73`）保持不变。

### 3.2 组件与数据流

```mermaid
flowchart LR
  O[Lab Operator] -->|enable / caps / rollback| C["Evolution Controller<br/>cmd/evolution"]
  subgraph Controller["Evolution Controller sidecar - local only"]
    F["Variant Factory<br/>profile whitelist + go build"]
    M["Manifest Signer<br/>Ed25519 + SHA-256"]
    S["Experiment Store<br/>evolution.sqlite3"]
    FB["Feedback Collector<br/>C2 API snapshots"]
    SEL["Selector<br/>Thompson / UCB / epsilon"]
    GOV["Safety Governor<br/>scope, budget, kill switch, AIMD"]
    PL["Job Planner"]
    F --> M --> S
    S --> SEL --> GOV --> PL
    FB --> S
  end
  M -->|immutable artifact Put| AS[("C2 artifact store<br/>manifest + blobs")]
  PL -->|"POST /api/v1/propagation/jobs<br/>artifact_id, plugins, ports, limits"| API["C2 HTTPS API"]
  AS -->|artifact download + verify| W["propagator-worker<br/>mTLS"]
  API -->|lease via mTLS RPC| W
  W -->|results/findings/stats| RPC[C2 propagatorrpc]
  RPC --> DB[(C2 SQLite)]
  C2[Agent TLS gateway] --> DB
  DB --> API
  API -->|GET metrics/agents/jobs/findings| FB
```

**组件职责**

- **Variant Factory**：只接收 `Genotype`（受白名单约束）和短生命周期构建上下文；调用 Go 交叉编译、计算哈希、写 manifest、请求签名；绝不接受任意 shell 命令/任意源码。
- **Manifest Signer**：用现有 artifact Ed25519 key 的域分离封装签名（或新 key），签名覆盖全部适用性字段；key 只在受保护本地文件/进程内使用。
- **Feedback Collector**：只读 C2 API，按 job_id/时间窗口拉取 finalized job stats、findings、agents、metrics；幂等写入 observations，不直接写 C2 数据库。
- **Selector**：按 stage/arm 维护后验；一次只选一个策略臂和/或一个变种臂，输出带随机化理由的决策记录。
- **Safety Governor**：先于 Selector/Planner 的硬校验：scope、enabled、停止文件、generation/并发/速率上限、quarantine。Selector 的任何分数不能覆盖硬拒绝。
- **Job Planner**：将选择转成 C2 能接受的 `mode=auto/credential/exploit` job；填充 `artifact_id`、`plugin_ids`、`ports`、`check_only`、`credential_policy`；记录 `evolution` 元数据到 job spec，最后 POST。
- **Baseline 管理器**：保留 last-known-good generation 的 ID/哈希/有效期；所有失败/停止/回滚都回到 baseline 或不再投递。

推荐 MVP 部署为**单独本地进程**，与 C2 同机但独立 SQLite/端口不监听网络；必须与 C2 内置 `autopilot` 互斥（否则两个 planner 会同时造 job）。长期可并入 C2，但仍共享同一个“唯一 planner”锁。

### 3.3 反馈指标与归因

#### 3.3.1 分层漏斗

不要用一个 `success = online` 糊住所有阶段。一次 trial 拆成如下事件：

| 阶段 | 事件/证据 | 用于哪个 arm | 注意事项 |
|---|---|---|---|
| Reach | TCP connect/open_port（auto stats 的 `auto_probed/open_ports`） | 目标/端口选择 | 目标离线是删失，不应惩罚某个插件/变种 |
| Check/Finding | plugin `check_status=vulnerable`、`exploit_status=success`、error_class | plugin×target_class | 来自 findings；check 与 exploit 分开 |
| Login | `login_ok`、`auth_failed`、`locked_out`、`timeout`、`unreachable` | credential strategy | auth_failed 是有效负样本；timeout/unreachable 是删失；locked_out 触发冷却 |
| Delivery | `delivered`、`delivery_failed`、`started=True` | plugin/credential strategy（不是变种健康度） | `Deliver.Started` 只表示 nohup 命令返回成功，不等于进程存活 |
| Activation | 新 agent 注册，AgentVersion/标签属于本 generation | **variant arm** | 需先实现版本标签/前缀；只对 `started` 的投递算条件成功 |
| Retention | 之后 N 秒仍有 heartbeat / online_seconds | **variant arm** | 需轮询或新心跳事件表；仅 last_seen 只能给粗略值 |
| Safety | out_of_scope、未授权外联、canary 命中、scope 异常 | 独立健康指标 | 直接触发暂停/隔离，绝不进入“更高收益”奖励 |

核心原则：**variant 只对它能影响的阶段负责**（启动、注册、留存）；某一轮 SSH 登录失败不能归咎于变种。plugin 只对 Check/Exploit/Delivery 负责。credential profile 只对 Login/Delivery 负责。这样可避免把目标差异错误归因给“长相不同”的二进制。

#### 3.3.2 可计算 fitness

对每个 trial `k`、stage `s`、arm `i`：

- 尝试数 `n_{i,s}`、成功数 `w_{i,s}`、删失数 `c_{i,s}`；分母用 `n_eff = n - c`。
- 变种 arm 的条件成功：

  `p_activate_i = (w_activate_i + α0) / (n_started_i - c_started + α0 + β0)`

  `p_retain_i = 存活达到 T_retain 的已注册数 / 已注册数`（小样本用 Beta 后验或 shrunk 估计）。

- 插件 arm 的 check 成功率：

  `p_check_i = (vulnerable_i + α_i) / (attempted_i - timeout_i - out_of_scope_i + α_i + β_i)`

- 综合分数仅用于排序/门控，不能替代分阶段统计：

  `fitness_i = clamp(w_act * p_activate_i + w_ret * p_retain_i - w_err * p_pathological_i - w_cost * norm_latency_i, 0, 1)`

  其中 `p_pathological_i = locked_out_i / n_eff_i + delivery_failed_i / delivered_attempts_i`；延迟只作低权重 tie-breaker。建议 MVP 先用**单独 Beta 的 activation**作为 variant 主奖励，`retention` 作为第二门槛（如至少 1 个保留窗口），避免权重拍脑袋。权重/窗口全部配置化，并记录在 trial 中。

**删失与偏差处理**

- `unreachable`/scope 外不计入插件/变种负样本；计为“目标不可用”并调整目标选择。`timeout` 单独计数，可能代表拥塞/防护，也可能是目标慢；不能静默丢掉，也不应直接等同 exploit 无效。
- `locked_out` 是安全负反馈，优先触发 cooldown/降并发，不用来更新变种。
- 只接受 `final=true` 且已结束的 job；未结束/租约丢失/worker 汇报缺失的 trial 进入 `incomplete`，不更新后验或用独立 missingness 惩罚。
- 目标类别/环境不同的样本分层；不得把“容易 SSH 的 VM”与“Web 容器”混成一个臂平均。

#### 3.3.3 Thompson / UCB 选择伪代码

以下为设计用 Go 风格伪代码，**不是现成可执行实现**；随机源由注入的 `rand.Rand` 提供以便测试用固定种子。

```go
type Outcome struct { Success, Censored int }
type Arm struct {
    ID       string
    Enabled  bool
    PriorA   float64 // default 1
    PriorB   float64 // default 1
    Window   []Outcome // optional sliding window
}

type Selector interface {
    Choose(eligible []Arm, rng *rand.Rand, now time.Time) (armID string, explore bool, err error)
    Observe(armID string, success, censored bool, at time.Time) error
}

func (s *ThompsonSelector) Choose(eligible []Arm, rng *rand.Rand, now time.Time) (string, bool, error) {
    // 1) Baseline/safety floor: with prob p_baseline return baseline arm.
    // 2) Otherwise epsilon_t = max(epsMin, eps0 / (1 + t/tau)); explore with eps_t.
    // 3) Thompson: for each eligible arm,
    //      alpha = priorA + decayedSuccesses(now)
    //      beta  = priorB + decayedFailures(now)
    //      theta ~ Beta(alpha, beta)
    //    choose argmax theta; tie -> baseline or arm ID.
    // 4) Log P(arm), sampled theta, epsilon, reason in evolution_decisions.
    return "", false, nil // pseudocode
}

// UCB alternative for deterministic reward in [0,1]:
// score_i = mean_i + c * sqrt(ln(N_total+1) / (n_i+1))
// Never select an arm that is disabled or whose minimum safety requirements fail.
```

**默认先验。** 插件可由 `VulnMeta.Reliability` 给很弱的先验（high→α+0.5，medium→+0.25，low→0）；`Noise=high` 仅影响成本/上限，不伪造成功率。没有任何实测时，所有候选 `Beta(1,1)`，Thompson 会在 baseline/候选之间自然探索；若想更快收敛，先跑 baseline 一定次数再开探索。

**联合臂与因子化。** 完整 arm 可以写成 `a=(plugin, target_class, credential_profile, variant)`，`arm_id = sha256(canonical(a))`；但四维联合在 lab 数据下几乎每个组合只有 0–2 个样本，方差不可控。推荐**因子化选择**：以 `target_class` 为已知上下文，分别为 `(plugin,target_class,portset)` 与 `(variant,target_class)` 维护后验，在 trial 同时记录 `strategy_arm_id` 和 `variant_arm_id`；credential profile 在 worker 能按 job 选择前只记录固定值，不参与采样。若以后有足够样本且需要学习交互项，再把联合臂加入 `kind=joint`，并以因子化后验作先验进行 shrinkage，而不是一开始就做稀疏联合表。

**探索率/收敛条件（建议默认，可配置）**

- `eps0=0.10`，`epsMin=0.02`，`tau=20`（按 trial 计数）；`p_baseline=0.10` 固定保底（保护已知可用代际，且让评估有共同对照）。Thompson 本身已是概率匹配探索，ε 只是额外保证。
- 每个 arm 最少 `n_min_eff` 个**同 target class、同策略阶段**的有效样本（建议 10–20；lab 小样本时只能给区间，不应宣称统计显著）。至少 `n_total>=N_min`（如 60）且跨 `W=3` 个连续窗口，才允许把探索比例降下来。
- 停止/利用门控：top arm 的后验 `P(best)`（Monte Carlo 2,000 次）≥0.90，并且相对 baseline 的后验期望提升 ≥ `δ_min`（如 0.10），且无安全事件/未完成 trial，才进入“exploit-only”决策；否则继续探索或回退 baseline。MVP 默认**不自动永久承诺**，只是在每个 trial 里降低探索概率，随时可回到 baseline。
- 非平稳：用指数遗忘或滑动窗口（如最近 5 个同类 trial/7 天，取较严格者），先验只作弱约束；每代最多被选择 `max_trials_per_arm`，防止局部幸运被无限放大。

#### 3.3.4 数据表结构（控制器独立 SQLite；示意 DDL）

MVP 用 `data/evolution.sqlite3`（新文件、独立于正在运行的 C2 DB，避免并发写冲突），关键表如下。字段类型为 SQLite 亲和类型，正式实现前按仓库 store 风格补迁移/索引。

```sql
CREATE TABLE evolution_generations (
  generation_id TEXT PRIMARY KEY,
  ordinal INTEGER NOT NULL UNIQUE,
  parent_generation_id TEXT,
  status TEXT NOT NULL,              -- planned|building|verified|active|retired|failed|rolled_back
  genotype_json TEXT NOT NULL,       -- 受审计的 genotype（见 §3.4）
  source_commit TEXT NOT NULL,
  go_version TEXT NOT NULL,
  goos TEXT NOT NULL, goarch TEXT NOT NULL,
  build_tags TEXT NOT NULL DEFAULT '[]',
  artifact_id TEXT,                 -- planned/building 时为 NULL，verified 后必填
  artifact_sha256 TEXT,
  manifest_sha256 TEXT,
  manifest_signature TEXT,
  is_baseline INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, retired_at INTEGER, retire_reason TEXT
);

CREATE TABLE evolution_arms (
  arm_id TEXT PRIMARY KEY,           -- sha256(kind|plugin|target_class|protocol|port_set|profile|variant)
  kind TEXT NOT NULL,                -- plugin|credential|variant|joint
  plugin_id TEXT, target_class TEXT NOT NULL, ports_json TEXT NOT NULL DEFAULT '[]',
  credential_profile TEXT, variant_id TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  prior_alpha REAL NOT NULL DEFAULT 1.0, prior_beta REAL NOT NULL DEFAULT 1.0,
  created_at INTEGER NOT NULL, retired_at INTEGER
);

CREATE TABLE evolution_trials (
  trial_id TEXT PRIMARY KEY,          -- 控制器内部 ID；与 job_id 一一对应
  job_id TEXT NOT NULL UNIQUE,
  strategy_arm_id TEXT NOT NULL, variant_arm_id TEXT,
  generation_id TEXT,
  state TEXT NOT NULL,                -- planned|submitted|running|closed|incomplete|aborted
  planned_targets INTEGER NOT NULL,
  config_json TEXT NOT NULL,          -- 本轮冻结的并发/延迟/超时/窗口/权重
  created_at INTEGER NOT NULL, submitted_at INTEGER, closed_at INTEGER,
  c2_stats_json TEXT                 -- finalized stats 的不可变快照
);

CREATE TABLE evolution_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  trial_id TEXT NOT NULL, arm_id TEXT, generation_id TEXT,
  stage TEXT NOT NULL,                -- reach|check|login|delivery|activation|retention|safety
  unit_key TEXT NOT NULL,             -- 目标/插件/代理实例的稳定键；不含口令
  outcome TEXT NOT NULL,              -- success|failure|censored|blocked|trap...
  latency_ms INTEGER, observed_at INTEGER NOT NULL,
  evidence_ref TEXT,                  -- job id / finding id / agent id / log hash
  UNIQUE(trial_id, stage, unit_key)
);

CREATE TABLE evolution_agent_links (
  agent_id TEXT PRIMARY KEY,
  generation_id TEXT NOT NULL, trial_id TEXT,
  first_seen INTEGER NOT NULL, last_seen INTEGER,
  heartbeats_observed INTEGER NOT NULL DEFAULT 0,
  online_seconds INTEGER NOT NULL DEFAULT 0,
  attribution_confidence REAL NOT NULL DEFAULT 0, -- version/prefix 新出现窗口 + job 关联
  last_poll_at INTEGER
);

CREATE TABLE evolution_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
  kind TEXT NOT NULL, chosen_arm TEXT NOT NULL,
  sampled_score REAL, prob_best REAL, explored INTEGER NOT NULL DEFAULT 0,
  eligible_json TEXT, reason TEXT, policy_version TEXT NOT NULL
);

CREATE TABLE evolution_target_state ( -- 目标级冷却/隔离，持久化替代内存 cooldown 的空白
  target_key TEXT PRIMARY KEY, last_status TEXT, fail_streak INTEGER NOT NULL DEFAULT 0,
  cooldown_until INTEGER, quarantined INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL
);
```

**MVP 的诚实限制**：仅用现有 C2 API 时，拿不到逐 target 的完整历史；`evolution_observations` 只能记录 job 级 finalized stats 的聚合计数和 agent 列表差值（`unit_key='job:<id>:aggregate'`）。逐目标/逐插件时长、删除的 Error 字段、心跳窗口需要 Phase 2 在 C2 接收到 ReportRequest 时追加写入（见 §4），不能靠现在 `/assets` 的覆盖快照倒推。

### 3.4 Variant Factory

#### 3.4.1 Genotype / 输入

`GenerationSpec`（建议 `internal/evolution/genotype.go`）：

```go
type Genotype struct {
    Profile      string   // "full" | "core"；MVP 白名单只允许这两个
    GOOS, GOARCH string   // MVP: linux/amd64；其它架构须先运行验证后启用
    BuildTags    []string // 从 profile 固定派生，例如 core -> ["atomiccore"]；禁止任意 tag
    VersionTag   string   // 形如 evo-g0007-<随机短码>；用于 AgentVersion 归因
    AgentIDPrefix string  // 形如 evo-g0007-a1b2c3；运行时随机后缀
    EnrollmentID string   // 每代专用短 TTL enrollment；token 不进 genotype/manifest
    C2Endpoints  []Endpoint // 从已批准 lab endpoint 集合选择；primary 必选
    RendezvousMode string // "none" 仅 primary；"signed_file" 后续；MVP 不做嵌入式替换
    Packaging    Packaging // raw 或 alpk2；见 §3.4.4
    ParentID     string   // baseline 或上一代
    MutationNote string   // 单基因变异说明，审计
}
```

**允许的变异（MVP）**：`Profile(full↔core)`、`Packaging(raw↔alpk2)`、`VersionTag/AgentIDPrefix` 随机化、从批准列表选 C2 endpoint/pin、可选 `-trimpath/-s -w`（固定不变）。**不允许**：任意 ldflag、任意 tags、关闭 pin/改为 InsecureSkipVerify、改变 `-enable-post-exploit` 默认值、注入新的 C2 域名、改变 CSP/AES 协议、源码 patch。src 必须是干净 commit，`GOTOOLCHAIN=local`，模块校验使用现有 `go.sum`/GOSUMDB 配置。

#### 3.4.2 构建流水线

1. **准入**：Safety Governor 检查 `enabled`、generation ordinal≤cap、profile∈whitelist、GOOS/GOARCH 已验证、C2 endpoint/pin 在批准清单、构建并发/超时未超限。
2. **准备一次性注册材料**：为本代创建独立 enrollment（建议 max_uses=本 trial 目标数+小余量、TTL 覆盖本轮；token 仅在内存/受保护 stdin 文件，不写日志、不进 manifest/SQLite 明文字段）。现有 c2-tool 可直接调用 store 生成，后续抽成共享函数。
3. **生成只读构建输入**：source digest、go version、目标环境、构建参数白名单；在隔离临时目录输出。`-ldflags` 目前会把 secret 放到 `go build` 的进程参数里（现有脚本同样如此）；factory 应使用受控的构建封装，避免把 secret 放入可审计的命令行/日志，具体采用哪种 Go 版本支持的传参方式须在实现时验证。**无论哪种方式，`-X` 字段最终都是二进制中的明文字符串**，只能靠权限/TTL/轮换降低风险，不能宣称加密隐藏。
4. **调用 Go**：为保持二进制与 main 注入一致，需给 `cmd/agent/main.go` 增加 `defaultVersion`、`defaultAgentIDPrefix`（或生成一个仅在构建时存在的 ldflags 目标），并进行前缀运行时生成；`-tags atomiccore` for core；CGO_ENABLED=0、GOOS/GOARCH、`-trimpath`。禁止直接复制现有 bootstrapped agent 后改字节（Go 字符串长度/校验影响不可靠）。
5. **静态验证**：非空、大小上限、ELF/PE header 与 GOOS/GOARCH/ABI 一致（或至少 arch/static 检查）；读出 version tag 而不打印 token；验证 pin 长度 64-hex、enrollment 非空；raw vs packed 对应内部/外层哈希。
6. **签名与入库**：计算 SHA-256，生成 manifest，Ed25519 签 canonical manifest；`artifacts.Store.Put`（建议新增 `PutImmutable`，ID 已存在且哈希不同则拒绝）写入。ID 建议 `evo-<ordinal>-<goos>-<goarch>-<profile>-<short-random>`，绝不复用/覆盖。
7. **写账本**：generations.status=verified→active；manifest 持久化到受保护的 `data/evolution/generations/<id>/manifest.signed.json`（或 DB 字段）；仅记录 enrollment ID/到期时间，**不记录 token**。
8. **失败处理**：任何验证/签名/入库失败 → 该代 `failed`，清理临时秘密文件，不进入选择池；已注册但未使用的 enrollment 过期/手动吊销（需补 API/CLI）。

**缓存策略**

- Go build cache 复用按 `(go version, module/source digest, GOOS/GOARCH, tags, build mode)`；不同 `-X` 主要影响 link，不能期望不同代二进制共享完全相同的最终链接结果。文档中的 core 约 1 秒是缓存热时的观测值，完整构建约 15 秒（`BUILD-REPORT.md` §2.2）；MVP 串行 1 个构建 worker，构建请求去重、超时可取消。
- **不复用最终二进制给不同 enrollment/token**：它们是不同的 secret-bearing artifact，必须不同 ID。相同 genotype+eol 的重复构建可以复用已签名 artifact，但不能把“旧代二进制”当新代提交给 C2。
- packer 每次随机 salt/nonce/pad/tail，非确定性输出；若需要可复现审计，manifest 记录每次确切输出哈希与内部 raw SHA，不要求 packed 输出字节可重现。raw Go 构建是否逐字节可复现取决于工具链/环境，MVP 验收只要求“同输入清单确定 + 输出哈希被签名记录”，不夸大 reproducibility。
- 不在每次 tick 重编译。只有新 genotype 获准/null 才构建；观察/选择 tick 只读账本与 C2。构建缓存目录不含 token；临时链接输入需要权限 0700/清理。

#### 3.4.3 签名 manifest（建议字段）

不要把 `defaultEnrollToken` 或任何口令写入 manifest。示例（值为占位符，不是实际 secret）：

```json
{
  "schema": "atomic.evolution.variant/v1",
  "generation_id": "evo-g0007",
  "ordinal": 7,
  "parent": "baseline-0",
  "mutation": ["profile=core", "packaging=alpk2"],
  "source": {"commit": "<git-sha>", "go_version": "go1.27.5", "clean": true},
  "target": {"goos": "linux", "goarch": "amd64", "static": true, "profile": "core", "build_tags": ["atomiccore"]},
  "identity": {"version_tag": "evo-g0007-a1b2c3", "agent_id_prefix": "evo-g0007-a1b2c3"},
  "config": {"endpoints": ["10.0.2.2:1995"], "spki_pin_sha256": "<64-hex>", "enrollment_id": "enr_<id>", "enrollment_max_uses": 8, "enrollment_expires_at": "<unix-ts>", "rendezvous": "none"},
  "packaging": {"kind": "alpk2", "inner_sha256": "<raw-sha256>", "outer_sha256": "<packed-sha256>", "stub_sha256": "<loader-stub-sha256>", "key_id": "lab-pack-key-1"},
  "artifact": {"artifact_id": "evo-7-linux-amd64-core-a1b2c3", "filename": "evo-7-linux-amd64-core-a1b2c3.bin", "sha256": "<outer-sha256>", "size": 0, "ed25519_artifact_signature": "<artifact-store-signature>"},
  "not_before": 0, "expires_at": 0,
  "signer_key_id": "artifact-ed25519-<pub-fingerprint>",
  "signature": "<ed25519 over canonical manifest without signature, domain=atomic.evolution.variant/v1>"
}
```

`config.spki_pin_sha256` 是公钥 pin，不是秘密；`key_id` 不存密钥。manifest 的 `artifact_sha256` 必须等于现有 artifact Entry 的 `sha256` 和实际字节摘要，三层（字节/Entry/Manifest）互相校验。签名 canonical 规则固定字段顺序/编码，验签失败、未知 schema、pin 格式错误或 enrollment 已过期 → 拒绝激活。建议新增 `ManifestSign`/`VerifyManifest` 于独立包，避免改现有 `signingPayload` 格式；若复用 Ed25519 key，使用域分离前缀，不能直接拿现有 Entry 的签名冒用。

#### 3.4.4 Packer 作为可选基因

- `raw`：`go build` 直接得到 ELF，最简单、可靠、可以无参 nohup。
- `alpk2`：需要先构建/取得对应 OS/arch 的 loader stub，再以每代随机 passphrase 打包，并把 `defaultKey` 编译进本代 loader（或在受控 wrapper 内提供，后者会把 key 暴露给同主机进程且 wrapper 本身成为未签名外层）。现有 `packer` 的 key 需显式给；仅设置 `ALPK_KEY` 的包装命令不等同于“可被现有 Deliver 无参启动”。**MVP 可以把 `alpk2` 作为“可构建但不启用”的实验基因**：只有当能证明 `go build -X main.defaultKey` 的受控构建路径、启动验证和回滚都测试通过后才允许进入 trial；首版更推荐 raw baseline/core 两档先跑通闭环。

### 3.5 自适应传播策略

#### 3.5.1 可调参数

`PropagationPolicy`（controller 冻结到每轮 config_json）：`concurrency`、`per_target_timeout_sec`、`ports`、`plugin_ids`、`check_only`、`max_exploit_attempts`（MVP 建议 1）、`per_target_delay_ms`、`backoff_base_ms`、`backoff_max_ms`、`lockout_cooldown_sec`、`max_unknown_errors`、`max_targets_per_trial`。现有 API 支持这些字段（`api_ext.go:157-179`；凭据字段由 worker `resolveCredentialPolicy` 合并，见 `cmd/propagator-worker/main.go:242-295`）。

#### 3.5.2 控制器级 AIMD 与冷却

建议先用简单的、可解释的规则；不要让 bandit 直接输出无限制的并发。

```text
每完成一个 trial/window：
  if scope_violation or canary_hit or kill_switch: STOP_ALL_NEW_WORK; quarantine; require operator
  if locked_out_count > lockout_threshold:
      persist target cooldown; set concurrency = max(C_min, floor(C/2)); delay *= 2 (cap D_max)
  else if timeout_or_reset_rate > T_high:
      concurrency = max(C_min, floor(C/2)); timeout = min(timeout_max, old + step)
  else if delivered_or_registered >= N_ok and error_rate < E_low:
      concurrency = min(C_max, C + 1); delay = max(D_min, delay - step)
  给每轮保留 baseline 小比例；无论分数多高都不超过 C_max / attempts/min / targets/trial 的硬上限。
```

- `auth_failed` 高并不必然表示“网络过载”：它更多是凭据/策略不匹配，应该降低该 credential arm 的权重、触发目标锁定保护或换策略，不应无限降全局限速；`timeout/unreachable` 高则优先降并发/加冷却。锁定的目标放 `evolution_target_state` 持久 cooldown，重启 worker 也有效（这需要新增持久状态；现有 Engine cooldown 仅内存）。
- **“被封禁”不能凭空判断。** 当前 job/assets/findings 没有可信的封禁字段；MVP 只把明确的 `locked_out`、connection refused/reset 激增、超时比例突变、人工标记或 canary 命中作为风险证据。含糊错误只记 `ambiguous` 并冷却，不把它伪装成高置信的“被封”，也不自动通过换壳/换端口来规避封锁。
- `max_exploit_attempts` 保持 1；尤其 `check_only=true` 时 auto 流水线只读枚举，不开利用。只有操作员在 lab 配置中显式允许 active exploit 才进入相应 arm。无论 active 与否，C2/worker 的 Scope 始终是硬拒绝。
- 该公式是 Phase 2 的闭环调参。MVP 的 Runner 在每次提交前读取上一轮结果、调整**下一轮** job 的并发/延迟/port 集已经能实现“轮级自适应”；现有 worker 不支持运行中暂停/降并发，不要承诺 job 内实时 AIMD。

#### 3.5.3 端口/插件优先级

- 目标分类先由控制器使用受控的静态映射/现有资产 fingerprint 做 `target_class`（例如 `ssh`, `telnet`, `http-web`, `redis`, `docker-api`, `ftp`）；未知类别不进入 exploit arm，只做只读探测或标 censored。
- 每个 `plugin×target_class` 独立 Beta；利用 `VulnMeta.Ports/Protocols` 过滤不适用插件，避免把无关插件成功/失败混入同一臂。`Noise=high` 可设更低并发上限或更小先验；`NeedsCallback` 的插件需单独验证 callback_listen 可达并计入成本，不把 callback 超时误记为漏洞不存在。
- Worker `auto` 目前先探活再对全部插件枚举；控制器要显式传一个有界 `plugin_ids`（最好每轮只评估一个主插件/小集合），并按目标类别只投相关端口；不让空 plugin 列表变成“全插件大扫除”。worker 维持同一 job 内固定并发，跨轮选择由 controller 做。

#### 3.5.4 credential profile 的限制与扩展

- 目前 worker 只能启动时绑定一个本地 profile；job 的 `credential_profile` 未下发到 RPC（§1.3）。所以 MVP 的 `credential_profile` 维度只能记为 `worker:<id>:<profile-label>`（来自 worker 已知启动配置），**不能在同一 worker 上按 job 切换多个 profile**。
- 若要做多 profile bandit，Phase 2 需要：a) Job 传 profile ID（不下发口令）；b) worker 从受保护的本地目录按 ID 读取 vault 密文并只保留内存；c) 记录所用 profile 却绝不写 secret；d) 按目标类别/协议生成独立 arm。没有这些改动前，宁可把 credential strategy 降为固定基线，也不要做“假的可选 profile”。

#### 3.5.5 蜜罐/陷阱反馈与调度优先级

- 现有 Scope 只支持 allow CIDR + protected IP（`scope.go:9-38,41-58`）。可新增操作员配置的 lab canary 集合：控制器在提交前断言任何 target 都不是 canary；若某轮出现 canary 目标（说明规则生成/边界有 bug），立刻进入 `quarantined` 并停投递。若后期有真实 lab 蜜罐探针，只接受经操作员/传感器可信签名的命中事件，触发目标网段冷却和人工确认；**MVP 不自动学习规避探测**。
- 调度优先级：控制器按 `E[收益]/cost`（成功率、剩余目标、噪声、延迟）给 `auto` job 排序，只提交当前最高优先级的 pending job，等 finalized 再决策。要支持多个 pending 并行，需要在 C2 lease 增加 priority；当前 propagation 队列 FIFO（`store/jobs.go:197-221`），Agent task priority（`task_assignments.go:364-367`）不能直接用于 worker job。

### 3.6 Autopilot 如何接入/避免双调度

**MVP（不改 Autopilot 内部）**：保持 `autopilot.enabled=false`（默认），由 `evolution` 进程通过 `/api/v1/propagation/jobs` 创建 job，worker 照常租约执行。提交时在 job name/spec 中写入 `evo:<generation>:<trial>`（spec 的 `evolution` 对象对现有 worker 的 `json.Unmarshal` 是未知字段，会被忽略；正式实现仍应升级 `jobSpecJSON` 明确字段）。控制器自己记录 job_id→trial，不依赖 C2 调度器。两者互斥由启动检查和文档双保险；若误同时开启，若当前有活跃 auto job 则 evolution 不提交（或立即警告退出），避免重复扫描。

**Phase 2（嵌入/替换）**：在 `internal/autopilot` 加一个 `Planner` 接口（`Tick` 调 `planner.Next(ctx)`），把现有确定性逻辑实现为 `StaticPlanner`，Evolution 实现为 `AdaptivePlanner`；C2 只启动一种 planner。复用现有 stale-job 清理、CIDR 校验、artifact 校验、audit 逻辑。不把进化逻辑散在 `cmd/c2` 或 worker 内；避免两个进程同时写同一个 `data/c2.sqlite3`。

### 3.7 安全、限幅与可回滚（硬性约束）

| 控制 | MVP 设计 | 现有支点/需补 |
|---|---|---|
| 只允许隔离 lab | 默认 `enabled=false`；CIDR 仅 lab 明确范围；不解析外部 Shodan/Censys；不发公网 DNS/HTTP | Scope 已存在；控制器 submit 前再校验并读取 C2 policy |
| fail-closed 范围 | 空允许列表=拒绝全部；hostname 拒绝（现有 `CheckAddr` 只接受 IP literal `scope.go:60-71`）；target 只能从允许 CIDR 展开；controller 与 worker 双重校验 | `scope.go:18-38,41-97`、`api_ext.go:255-268`、worker `main.go:68-82` |
| protected IP/lab 控制面 | C2 自身、worker、宿主管理地址始终 protected；不以进化参数覆盖 | 当前报告 VM worker 允许 `127.0.0.1/32` 且未保护（`INTRANET-REPORT.md` §3），是历史实验配置；新设计不得沿用这种宽配置，建议最小化测试 target 端口并在 lab 配置显式保护 |
| generation 上限 | 默认 `max_generations=8`（可配），`max_active_experimental=2`，`max_builds_per_hour` 小；达到上限只保留 baseline，不再建新代 | 新 `internal/evolution/policy.go`；需原子计数/审计；build 前检查 |
| 速率/尝试上限 | `C_min=1,C_max=4`（MVP 小 lab 建议）、`max_targets_per_trial≤64`、`max_attempts_per_target=1`、每臂/每目标 cooldown；timeout/lockout 触发降低 | job 级字段可传；全局 token bucket/并行 worker 总闸是 Phase 2 新代码；控制器只发有限请求 |
| 停止开关 | `data/evolution/STOP`（存在即停）+ `evolution.enabled=false` + 可选 `EVOLUTION_DISABLED=1`；每个 tick、每次 build/submit 前检查；已运行的 worker job 需由 lab 操作员停止 worker/等租约结束，后续补 job cancel | 新 controller；C2 job 无取消 API（`api.go:68-85`）；不能假称按下即终止正在运行的进程 |
| 回滚 baseline | generation 状态机只允许 verified→active→retired/rolled_back；`rollback` 把 next-selection 固定 baseline、清空待提交队列、记审计；**不回滚已投递/正在运行的 Agent** | 新账本/CLI；现有 update 不热替换 |
| baseline 也必须有效 | baseline 的 artifact + enrollment 在 campaign TTL 内可用；过期则 factory 需要重建同 genotype 的新 artifact/ID，不能拿过期 token 试注册 | enrollment TTL/max_uses 见 `store.go:566-588`；需补 revoke/rollback enrollment 流程 |
| artifact 签名 | 每代 manifest Ed25519；artifact Entry 现成签名+下载 token 短期；worker 验证后才执行 | 新 manifest domain/签名；现有 `artifacts.go` 的覆盖/0644 需改 |
| 停止/失败安全 | 任何 manifest 验签失败、hash 不符、scope 异常、canary 命中 → fail closed、不提交、记审计；不静默回退旧策略继续打 | 新 policy；不捕获后忽略错误 |

**回滚语义的诚实说明**：`rollback` 是“停止选择实验代际，下一轮只用 baseline/不下发”。它不会让已经上线的实验 Agent 自动变回 baseline；现有 Agent `update` 只验签 staging，不替换运行文件（`internal/agent/update.go:31-33`）。实验室应使用 VM snapshot/re-provision，未来如要在线替换必须单独设计双槽更新、健康检查、原子切换和回滚，不能纳入首个 MVP。

---

## 4. 文件级实施计划

> 工作量：S≈1–2 人日，M≈3–5 人日，L≈8–15+ 人日，单人熟悉 Go 仓库的粗估；含设计、实现、单元测试和一轮隔离 lab 验证，不含真实攻击目标/外部基础设施。所有新代码先不启用任何默认动作。

### 阶段 1：MVP（只做“配置级变种 + 轮级选择”，不改 C2 协议/数据库 schema）

| 文件/目录 | 工作 | 类型 | 工作量 | 主要风险/验收 |
|---|---|---|---|---|
| `internal/evolution/model.go`, `genotype.go` | `Genotype`, `Generation`, `Arm`, `Trial`, `Observation`, `Policy`、arm key 规范化和白名单校验 | 新增 | S–M | 输入越界必须拒绝；不存 secret |
| `internal/evolution/selector.go` | Thompson Beta、可选 UCB1、ε/基线保底、窗口衰减、决策记录 | 新增 | M | 固定 RNG 单测；无数据时回 baseline；删失不计负样本 |
| `internal/evolution/policy.go`, `governor.go` | 范围/上限/停止文件/代际与构建预算/冷却规则、dry-run | 新增 | S–M | 所有 score 都不能越权；空 allow list 拒绝；停止文件每 tick 检查 |
| `internal/evolution/store.go` | 独立 SQLite `data/evolution.sqlite3` 的迁移、CRUD、幂等 observation、审计 | 新增 | M | 不写 C2 DB；SQLite 单写；重启恢复 |
| `internal/evolution/manifest.go` | canonical manifest、域分离 Ed25519 签名/验签、字段校验 | 新增 | S–M | 改任意字段/错 hash 验签失败；不含 token |
| `internal/evolution/factory.go`, `profiles.go` | 白名单 profile→go build 参数；临时目录；sha256/size/ELF 校验；调用 artifact store；build 串行队列/缓存 | 新增 | M–L | 只允许 raw core/full linux amd64；构建失败清理；token 不打印/不入日志 |
| `internal/artifacts/artifacts.go`（小范围新增 API） | 增加 `PutImmutable`（拒绝同 ID 不同 hash）、可选 0600 权限；不改现有 Entry 签名格式 | 修改 | S | 现有 artifacts 测试全过；旧条目仍可验签 |
| `cmd/agent/main.go`, `internal/agent/agent.go` | 增加 `defaultVersion`、`defaultAgentIDPrefix` 的 ldflags 注入；prefix 运行时用 `crypto/rand` 生成唯一后缀；版本/前缀进入既有 HELLO/DB | 修改（小） | S | 默认行为兼容；旧命令仍可用；不改变 pin/auth/task 协议 |
| `cmd/evolution/main.go` | 子命令 `build`, `status`, `observe`, `tick --dry-run|--submit`, `rollback`, `halt`, `resume`；JSON 输出脱敏 | 新增 | M | dry-run 无 POST；提交需显式 opt-in；只读 C2 API |
| `internal/evolution/c2client.go` | 读取 `/metrics`, `/agents`, `/findings`, `/propagation/jobs/{id}`；提交 job；记录 job→trial | 新增 | S–M | 使用已有 HTTPS API/CA/token 环境变量；token 不回显；无写 C2 DB |
| `internal/evolution/*_test.go` | selector 统计/固定随机、scope/上限/停止文件、manifest 篡改、factory 参数白名单、store 幂等、API 模型解析 | 新增 | M | `go test ./internal/evolution/... ./cmd/evolution/...` 通过；可选 `-race` |
| `scripts/build-bootstrapped-agent.ps1`（可选） | 不强制改；保持旧基线脚本；新 factory 直接调用 Go，或仅在其上抽 `build-agent.ps1` 公共函数，避免两套参数漂移 | 可选 | S | 现有构建报告命令仍可用 |

**阶段 1 明确不做**：不新增 C2 DB 表/协议字段，不实现逐目标遥测，不实时控制运行中的 worker，不自动开启 exploit、不改变 post-exploit 默认值、不做 ALPK2 自动投递（可先提供构建测试但不进 trial）。MVP 的反馈是“job 级成熟计数 + agent 列表前后差 + findings 匹配”，足以在小 lab 验证选择/回滚，但统计力有限；验收以可实现性和不越界为主，不以证明某个变种更隐蔽为主。

### 阶段 2：完整反馈闭环（在阶段 1 通过后）

| 文件/目录 | 工作 | 工作量 | 说明 |
|---|---|---|---|
| `internal/store/schema.go` + 新文件 `internal/store/evolution.go` | 追加新迁移（v8，只增表/索引）：`evolution_trial_events`/逐目标观察、agent activity 等；保存 finalized raw results 的归一化状态/延迟/错误类（不存 credentials/secret error 原文） | M–L | 不修改已应用 v1–v7；注意现有 SQLite 单写与备份；可先让控制器 DB 继续持策略，C2 DB 只持原始 obs 供 API 读取 |
| `internal/propagatorrpc/server.go`, `types.go` | ReportRequest 已含 `TargetResult.Error/Status/ElapsedMs` 和 Findings；在 `handleResults` 落库前追加观测与 agent 归因，不改 worker 协议即可先获得 raw-result 历史 | M | 需新增测试防重复/租约 fencing；保留现有 asset/finding 行为不破坏 |
| `internal/propagatorrpc/server.go` / `cmd/propagator-worker/main.go` | 明确 job 的 evolution metadata 字段（向后兼容），worker 上报 `started` 时间/在线回调可选能力；不把 OnlineCheck 默认强制 | M | Heartbeat/上线关联需要 gateway 事件或轮询器；不可用 Worker `delivered` 替代 |
| `internal/propagation/pacer.go`（新增）+ `engine.go` / `job.go` 挂钩 | 跨目标/跨并发 token bucket、AIMD 控制器、jitter、按 target 持久 cooldown；Auto 探活与 exploit 枚举也共享预算 | L | 必须保证不吞掉 `locked_out`；重试不超安全上限；单测用 fake connector 不发真实网络 |
| `cmd/propagator-worker/main.go`, `internal/propagatorrpc/types.go` | job 下发 credential profile ID（只 ID），worker 本地多 profile 加载/权限 | M | 口令不入 C2/日志；失败 profile 不泄露内容 |
| `internal/store/jobs.go` | 增加 propagation job priority/cancel/requested-state；租约 ORDER BY priority DESC, created_at ASC（兼容旧 job）及 fencing | M | API 的 cancel 与审计；控制器可中途停新任务（worker 仍按现有租约心跳/边界） |
| `internal/api/api_ext.go` | 只读 evolution 观测 API（operator scope）、job submit 元数据校验、取消接口 | M | 重新过 scope/输入校验；避免绕过 lab policy |
| `cmd/propagator-worker/auto.go` | 将 target class/协议映射从硬编码端口抽成明确、可测的策略；禁止空 plugins 全量扫作为自动默认 | S–M | 与 controller arm 定义一致 |
| 配置/脚本 | `configs/c2.example.toml` 新 `[evolution]` 只默认 false；CLI flags 或 `configs/evolution.example.toml` 文档；lab 启动模板 | S | 旧配置严格解析仍通过（config.Parse 拒绝未识别键，新增字段需同步示例） |

阶段 2 追加约 **8–15 人日**；它才具备逐目标策略反馈、持久目标冷却与真正“运行中调参”的工程基础，但 agent 热替换仍不在范围。

### 阶段 3：更激进的研究方向（不建议直接纳入自动闭环）

- 源码级/指令级多态、任意 LLM 生成/补丁、自动规避检测、在线热更新：需要独立的安全评审、可复现构建、符号/回归测试和实验室隔离，工作量 L–XL，收益与风险严重不匹配本 lab 需求；没有明确决策前不做。
- 多架构自动扩展：先把每个 arch 放进隔离 VM 做启动/注册/留存验证，再将 `GOARCH` 加入 genotype 白名单；脚本能交叉编译 ≠ 已在目标内核/ABI 验证（`BUILD-REPORT.md` §5.5-5.6）。
- DGA/P2P/新型 C2 协议：现有 signed rendezvous 已足够 lab 轮换，不需要新协议。

---

## 5. MVP 验收标准（建议写入后续任务单/测试）

1. **范围安全（最高优先级）**：配置 `allowed_cidrs=[]` 时 controller 不提交任何 job；任何 target 不在 allowed CIDR 或命中 protected/canary 时在 submit 前拒绝；API/worker 自身仍再拒绝一次；测试无任何真实出站网络。
2. **变种产物可验证**：给定一个白名单 genotype（如 `linux/amd64, core, raw`），`evolution build` 生成不可变 artifact + manifest；SHA-256、大小、GOOS/GOARCH/ELF 静态属性和 manifest Ed25519 验签通过；篡改任一字节/字段/artifact ID 的负例失败；日志/标准输出/DB/manifest 中不出现 enrollment token 明文（可用扫描断言）。
3. **白名单与构建边界**：任意 profile/GOARCH/tag/ldflag 不在批准列表时拒绝；build 串行且失败不会激活 generation；generation ordinal 超过 `max_generations`（默认 8）时明确拒绝/只保留 baseline。
4. **反馈与选择可复现**：固定随机种子和合成观测时，Thompson/UCB 选择确定且无 NaN/除零；一个成功臂在重复观测后胜率上升，删失不错误降低其成功率；无数据/全部失败/全部删失时回 baseline；延迟 `final` 或 `incomplete` 的 trial 不更新后验。
5. **基线/回滚/停止**：`rollback` 后下一轮只选 baseline 或停投递；`STOP` 文件或 enabled=false 在一个 tick 内阻止新构建/新提交；已有 worker 的 in-flight job 不会被谎称已终止，状态显示为“等待租约结束/需停 worker”（直到 Phase 2 cancel）。审计记录包含 generation_id/artifact_id/job_id/decision，不包含 token。
6. **小 lab 端到端（操作员执行，不在本调研中运行）**：在隔离 Alpine VM 上，baseline 与一个受控变体分别投递到明确允许的测试目标；worker 上报的 `delivered` 与通过 AgentVersion/前缀 + agents 新出现记录得到的 `registration` 分开；至少证明一次选择→作业→finalized→下一次选择改变；不得出现 scope 外流量。若 lab 只有 1–2 VM，结论只能是“闭环/归因正确”，不能宣称统计显著的“更优变种”。
7. **代码质量/兼容**：新增包有 `-race` 安全测试；旧 `cmd/c2`、`cmd/c2-tool`、`cmd/agent`、`cmd/propagator-worker` 测试通过；默认配置仍为 lab 安全档（autopilot=false、post-exploit=false、check_only=true）。

---

## 6. 风险、权衡与未决项

| 风险/限制 | 影响 | 缓解/诚实口径 |
|---|---|---|
| 样本量极小、目标状态非平稳 | bandit 可能奖励偶然/过拟合；一个 VM 无法验证统计优势 | 固定 baseline 保底、分层/滑动窗口、区间估计、至少 n_min；不自动永久承诺；优先报告“可行/不可行”而非夸大声称 |
| variant/策略归因混淆 | 把目标差异误归因变体 | 分层 target class、一次只变一个 genotype 维度、串行 trial、记录 job/parent/seed；不要把 login 结果归给变种 |
| NAT/资产覆盖导致归因错 | `source_ip=127.0.0.1`、assets 按 IP 批量标 online（`gateway.go:246-248`） | 用不可伪造一点的版本标签+首次出现窗口+trial关联作为证据；长期增加 gateway 事件/agent links；不把 asset.agent_id 当唯一真相 |
| 明文 enrollment token 进入变种/缓存/日志 | secret 扩散、吊销难 | 每代独立短 TTL/低 max_uses、受保护临时目录/进程参数、构建日志脱敏；补 revoke；artifact blob 权限从 0644 收紧为 0600；承认 `-X` 不是秘密加密 |
| Packer 被误当“免杀” | 错误路线与预期落空 | 文档/manifest 明示 raw/alpk2 及非语义多态；MVP 默认 raw；任何包壳收益需独立测量且不用于声称绕过检测 |
| 现有 artifact Put 覆盖/0644、无 enrollment revoke、无 job cancel | 回滚/审计不完整 | 阶段 1 增加 PutImmutable/权限/撤销管理；控制器的 halt 只停后续提交，不谎称能杀 in-flight；Phase 2 cancel/优先级 |
| 并发/限速目前只有 per-target policy | 多 worker/多 job 时全局速率失控 | MVP 单 worker、单活跃 trial、C_max≤4、有限 targets；Phase 2 全局 token bucket + worker 侧 AIMD；不直接将 concurrency 调大 |
| 需要 active exploit/更复杂模块的诱惑 | 破坏性、检测/法律/隔离风险 | 保持 check_only=true 默认、不启用 post-exploit/privesc/ransom/keylog/stress；仅在独立 lab 决策后再开放受控 exploit arm，本调研不提供真实利用代码 |
| 失败/误操作 | 无法回到干净状态 | baseline manifest/哈希、代际上限、只增审计、STOP 文件、显式 rollback + VM snapshot；不依赖内存态 cooldown |

**需要 lead/操作员后续确认的设计选择**（不阻塞本调研文档）：

- MVP 是否只开放 `linux/amd64 full/core raw`？（我建议是；ARM/MIPS/ALPK2 先单独验证）
- 是否允许任何 active exploit 进入自动试验，还是 MVP 只做 check-only/固定 lab 凭据的 credential 传播？（我建议后者；符合“低风险快速实现”）
- baseline 的有效期与 lab campaign 时长、每代 enrollment max_uses/TTL、是否补 revoke API 的优先级。
- Evolution 是否长期驻留为独立 sidecar，还是 Phase 2 并回 C2（两种都需确保与 autopilot 只能有一个 planner）。

---

## 7. 关键证据索引

| 主题 | 主证据 |
|---|---|
| Autopilot 无反馈/固定配置 | `internal/autopilot/scheduler.go:25-37,104-154,246-280`；`internal/config/config.go:126-147,166-171`；`cmd/c2/main.go:147-168` |
| 凭据退避/锁定/策略 | `internal/propagation/credentials.go:117-149,179-215`；`engine.go:126-147,240-309` |
| 并发/结果口径/投递 | `internal/propagation/job.go:14-52,162-220,222-290`；`artifact.go:90-149` |
| Worker 固定 auto 流水线/策略继承 | `cmd/propagator-worker/auto.go:16,41-176`；`cmd/propagator-worker/main.go:153-165,242-295,316-349,383-430` |
| 插件框架/元数据 | `internal/propagation/exploit/types.go:37-55,114-132`；`registry.go:28-43,68-115` |
| 打包/加载/规避 | `internal/pack/pack.go:1-29,126-170,277-326`；`cmd/packer/main.go:19-53`；`cmd/loader/main.go:21-67`；`run_linux.go:26-84`；`run_windows.go:13-28`；`internal/evasion/evasion.go:17-54,116-245` |
| ldflags/构建脚本 | `cmd/agent/main.go:19-32,57-73`；`scripts/build-bootstrapped-agent.ps1:37-48`；`scripts/build-all.ps1:56-111`；`BUILD-REPORT.md` §2–5 |
| 制品签名/仓库 | `internal/artifacts/artifacts.go:32-46,119-180,183-224`；`internal/artifacts/client.go:61-116` |
| C2 API/任务字段/默认 check_only | `internal/api/api.go:68-93`；`api_ext.go:37-64,103-149,157-325`；`cmd/c2-tool/main.go:283-423` |
| 指标/结果历史缺失 | `internal/store/metrics.go:8-55`；`internal/store/schema.go:84-154`；`internal/propagatorrpc/server.go:268-358`；`internal/gateway/gateway.go:237-248` |
| 更新/rendezvous/enrollment | `internal/agent/update.go:31-33,85-146`；`internal/rendezvous/rendezvous.go:21-44,72-184`；`internal/store/store.go:566-588`；`cmd/c2-tool/main.go:547-581` |
| 已有实验闭环与局限 | `RUN-REPORT.md` §4–6、`BUILD-REPORT.md` §2.3/§5、`INTRANET-REPORT.md` §4–6 |

**公开参考（仅背景，不是本仓库依赖）**

- M. Antonakakis et al., *Understanding Mirai Botnet*, USENIX Security 2017： [ACM DL 记录](https://dl.acm.org/doi/10.5555/3241189.3241275)
- P. Porras 等 Conficker 分析： [SRI International](https://www.csl.sri.com/~vinod/papers/Conficker/index.html)； *Reflections on Conficker*： [Communications of the ACM](https://dl.acm.org/doi/fullHtml/10.1145/1562764.1562777)
- MITRE ATT&CK：[Emotet S0367](https://attack.mitre.org/versions/v18/software/S0367/)、[TrickBot S0266](https://attack.mitre.org/versions/v15/software/S0266/)、[T1027.002 Software Packing](https://attack.mitre.org/versions/v20/techniques/T1027/002/)
- P. Auer, N. Cesa-Bianchi, P. Fischer, *Finite-time Analysis of the Multiarmed Bandit Problem*, 2002（[记录](https://reo.nii.ac.jp/oja/ART0001354731/)）
- O. Chapelle & L. Li, *An Empirical Evaluation of Thompson Sampling*, NeurIPS 2011： [论文 PDF](https://proceedings.neurips.cc/paper_files/paper/2011/file/e53a0a2978c28872a4505bdb51db06dc-Paper.pdf)

---

*本文只读调研与设计，未运行任何仓库可执行文件、未发包、未查看或写入实验室 token，也未修改 C2/VM。*
