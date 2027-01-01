# Atomic-Lab 调研：自我变种、免杀、反分析与持久化（防御视角）

> 调研角色：`polymorph-evasion-research`（子代理）  
> 日期：2027-01-01（UTC+08:00）  
> 工作目录：`Y:\do`；被调研仓库：`Y:\do\atomic-lab`  
> 方法：只读当前工作树源码、既有报告、README/CHANGELOG 与公开资料；**未编译、未打包、未运行仓库内任何 Agent/Loader/Packer、未访问任何真实 C2、未修改任何现有代码**。本文只新增这一份调研文档。  
> 证据约定：源码行号均指本次读取到的当前快照；标为「已有 / 部分 / 缺失」的结论由源码直接支撑；「建议 / 方案」是设计，不代表已经实现；未在隔离环境实测的行为明确标为「未验证」。

---

## 0. 执行摘要

1. **Atomic-Lab 现在是“加密打包 + 构建期配置注入”，不是“多态/自我变种引擎”。** `internal/pack` 的随机 salt/nonce、随机 `pad/tail` 只能让**外层容器**每次哈希不同；内层 Go 机器码、静态 loader stub、明文 `ALPK2` 容器魔数和运行行为都没有等价变换。按 MITRE ATT&CK 的口径，这更接近 Software Packing / Encrypted File（[T1027.002](https://attack.mitre.org/techniques/T1027/002/)、[T1027.013](https://attack.mitre.org/techniques/T1027/013/)），不是运行时自我变体的 Polymorphic Code（[T1027.014](https://attack.mitre.org/techniques/T1027/014/)）。
2. **当前快照的 `internal/evolution` 已从旧调研里的“完全不存在”推进到“仅 dry-run 的元数据原型”。** `genotype.go` 有封闭白名单的 `Genotype`，可在 full/core、heartbeat、log_level 间生成候选；`manifest.go` 明确 `mode=dry-run`、`build_status=not_executed`，`engine.go:24` 说明没有 builder / live executor。它还不能生成二进制，也没有把所有计划与 C2 实际产物绑定。
3. **最大的工程缺口不是“再上一种更强的壳”，而是来源、身份与生命周期不闭合。** 现有 `artifacts.Entry` 只签 `id/version/goos/goarch/filename/sha256/size`，不覆盖 generation、父代、构建 seed、tags、打包参数；`Put` 按 ID 覆盖旧条目；`cmd/packer` 不产出任何 manifest；`internal/agent/update.go` 只验签并 staging，不做热替换。先补“可复现、可验签、不可覆盖、可回滚”的变种账本，收益高于盲上混淆。
4. **Linux loader 的 memfd 路线方向正确，但要在文档里避免过度承诺。** `cmd/loader/run_linux.go:38-84` 使用 `memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)`、写入后封 `WRITE/GROW/SHRINK/SEAL`、经 `/proc/self/fd/N` 执行，失败时回退到已 unlink 的临时文件。它降低落盘窗口，但没有消除可观测面：`/proc/<pid>/exe` 的 `/memfd:<name> (deleted)`、`/proc/<pid>/maps`、audit/eBPF 的 exec 事件仍然可见；未封存或未设置的名称可被主动查询。它不是“内存不可见”。
5. **Windows loader 目前明确会落盘，而且临时文件在子进程整个生命周期内都保留。** `run_windows.go:16-29` 写 `%TEMP%\svchost-<pid>-<ns>.exe`，随后 `cmd.Run()` 等待子进程退出，`defer os.Remove(path)` 才执行。对长期驻留的 Agent 来说，这个“临时”PE 会长期留在磁盘，loader 也作为父进程存在；父进程被强杀时清理不保证执行。这一实现应如实描述为“短时落盘的临时执行”，不能宣传为 Windows 无文件。
6. **`internal/evasion` 是低成熟度的环境探针与事后动作，不是反分析门控。** Linux 查 `TracerPid`、父进程名、maps 关键词、`LD_PRELOAD`、DMI/CPU/MAC/容器痕迹；Windows 查 `IsDebuggerPresent` 等 API 与注册表/服务/驱动/沙箱路径。`Inspect()` 只返回报告，且 `Suspicious = Debugger || VM || Sandbox` 是“任一命中即可疑”的二值逻辑。它非常适合作为实验观察器，但会系统性误报云主机、CI runner、容器和——讽刺地——本实验室自己的 VM。没有时间/硬件/用户活动类检查，也没有 sleep 混淆、直接 syscall、AMSI/ETW 规避等进阶能力。
7. **持久化覆盖面在实验框架里算广，但可靠性设计不足。** Linux 8 种（cron、systemd 服务、rc.local、profile、systemd user unit、XDG autostart、SSH authorized_keys、usercron）与 Windows 3 种（HKCU Run、ONLOGON schtasks、Startup 文件夹）已实现；但全仓 Go 源码未发现 flock / LockFileEx / 命名互斥量之类的单实例锁，且持久化默认使用 `os.Executable()`。**从打包产物（memfd 或已删临时文件）安装持久化时，写进 cron/unit 的是已经失效的路径，重启必然启动失败。** 另外没有统一卸载收据、跨方法事务回滚或安装后自检。
8. **对“自我变种”的 MVP 建议：先做“受控构建型变种工厂”，不做源码/指令级多态。** 以受白名单约束的 genotype + 随机 `build_nonce` 生成每代不同但可解释的身份（version/agent-id 前缀）、构建 profile 与打包参数；产物进入**不可变、域分离签名、覆盖全部字段**的 manifest；再用现有 `detect-bench.ps1` 产出可比较的检测回归结果。衡量指标应是“可追溯性、唯一性、可复现性、稳定性、清理完整性”，不能把“杀软是否报毒”作为自动优化的适应度，更不能把“哈希变了”说成“免杀”。
9. **防御视角的核心结论：外层随机化只能打掉精确哈希匹配，打不掉行为与来源。** 真正有效的检测面是 exec/内存/映射、持久化入口的基线差异、进程与模块的完整性、父子链、签名与 provenance、以及异常时间线。蓝队应在构建期、分发期、执行期、驻留期四层布点，而不是只维护样本哈希库。

---

## 1. 范围、方法与术语

### 1.1 范围

- 调研：公开文献/官方文档中关于多态与变形、加壳、loader/无文件执行、反分析、持久化的**技术分类、成本与检测面**。
- 对照：Atomic-Lab 当前 `internal/pack`、`cmd/packer`、`cmd/loader`、`internal/evasion`、`internal/agent/postexploit.go`、`internal/persist`、`internal/artifacts`、`internal/agent/update.go`、`internal/evolution`、构建脚本与既有调研文档。
- 不涉及：针对真实目标的操作、可上线的恶意载荷、真实 C2 地址/凭据、绕过商业安全产品的具体步骤或脚本。本文的高级技术只写到**机制、约束、遥测与验证方法**，不给可直接投递的利用代码。
- 不做：修改任何现有代码、运行任何实验室二进制、重新构建产物、生成或传播可用于真实环境的载荷。

### 1.2 术语校准

| 术语 | 本文口径 | 常见误用 |
|---|---|---|
| 构建期变体（build-time variant） | 同一源码/近似配置经不同合法构建输入产出不同制品；输入、父代、签名可审计 | 把所有“重新打包”都叫多态 |
| 多态（polymorphic） | 样本在运行或每次生成时改变代码/数据形态，保持语义；ATT&CK 的 T1027.014 更强调运行时足迹变化 | 只改 salt/nonce、只换文件名 |
| 变形（metamorphic） | 等价改写代码结构（指令替换、控制流变换、重排），不依赖固定解密器 | 只做字符串异或 |
| 加壳/加密壳（packer/crypter） | 用 stub 解压/解密后执行原程序；可能改文件结构或仅追加加密容器 | 认为 AES 加密负载就“绕过检测” |
| Obfuscation（混淆） | 增加理解成本：标识符/字符串/控制流/数据编码；不保证语义不可见 | 与加密、压缩混为一谈 |
| Loader / 无文件 | 减少或隐藏磁盘上的最终载荷；Linux memfd 仍经内核 ELF loader 与 exec 事件，Windows 的许多“内存”技术也不是真的无痕 | 认为 memfd/临时文件等同不可检测 |
| 反分析 | 检测调试器、VM、沙箱、分析环境或延迟恶意行为；属于规避检测的一类 | 把“实验 VM 里能运行”当作反分析有效 |
| 持久化 | 重启/登录/触发条件后重新获得执行；包括调度、服务、登录项、认证后门、动态链接劫持等 | 把“进程重启”误当“主机重启恢复” |

> 工程上最有用的区分是：**“让字节不同”（multi-build / repacking）、“让结构难懂”（obfuscation）、“让运行时不可见”（loader/anti-analysis）、“让重启后还在”（persistence）是四个独立问题。** 本文分开评估，避免把四者混合成“免杀能力”一个词。

### 1.3 公开资料基线（访问日期：2027-01-01）

本文对公开技术的分类主要参考：MITRE ATT&CK 的混淆/加壳/无文件/进程注入/反调试/反虚拟化/持久化技术条目；Go 官方工具文档与 `debug/buildinfo`；Linux man-pages；Microsoft Learn 的 PE、AMSI、ETW、Sysmon、Run 键文档；YARA、capa、Elastic Security Labs、PANIX 等防御与检测工程资料。完整链接见 §12。公开项目（如 memrun、hARMless、UPX、garble）只用于说明技术形态与成本，**未下载、未执行、未验证其恶意用途效果**。

---

## 2. 现有实现核验（源码事实）

### 2.1 能力总览

| 关注点 | 当前状态 | 关键源码依据 |
|---|---|---|
| 加密容器 | 已有 | `internal/pack/pack.go:1-29,48-77,130-170`：scrypt(N=2^14,r=8,p=1)→32B key；AES-256-GCM；16B salt、12B nonce；v2 65B header；header 全量 AAD；`EncryptForStub` 把 SHA-256(stub) 放进 header |
| 容器/包装随机性 | 已有 | `sealV2` 每次 `crypto/rand` 生成 salt/nonce；`BundlePadded` 在 stub 与容器间加 `0..1 MiB` 随机 pad、尾部 `0..MAXTail=4096` 随机 tail；trailer 40B 被 nonce 派生的掩码与截断校验隐藏 |
| 容器定位/完整性 | 已有 | `ExtractWithStub` 从末尾最多 `40+4096` 字节向前扫描 trailer；AAD/GCM 认证 header+密文；校验 stub hash 时使用常量时间比较。尾部没有整体签名；trailer 校验是截断 SHA-256，不是密钥 MAC |
| Packer CLI | 已有，功能有限 | `cmd/packer/main.go:19-53`：显式 `-stub/-in/-out/-key`，`-pad` 默认 0；无 manifest、无签名、无打包记录、无 key 源抽象；`-key` 可出现在进程参数 |
| Linux loader | 已有，较完整 | `cmd/loader/main.go:21-67`；`run_linux.go:38-84`：`memfd_create(MFD_CLOEXEC\|MFD_ALLOW_SEALING)`，写入、chmod、F_SEAL_WRITE/GROW/SHRINK/SEAL；`unix.Exec("/proc/self/fd/N")`；失败回退到 `os.CreateTemp("", ".name-*")` + 写 + chmod + unlink + exec |
| Windows loader | 已有，落盘执行 | `run_windows.go:16-29`：`%TEMP%\svchost-<pid>-<unixnano>.exe`，`os.WriteFile`、`cmd.Run()` 等待、`defer os.Remove`；无 process injection/reflective loading |
| 环境变量与名称 | 已有 | `loader_common.go:48-67` 过滤子进程环境中的全部 `ALPK_*`；`main.go:27-41` 支持 `ALPK_NAME`/`defaultName`/`--alpk-name` 重写 argv[0]；Linux `processName` 清洗为安全 basename（`loader_common.go:69-91`） |
| 运行时反分析探针 | 已有，基础 | `internal/evasion/evasion.go:17-54`；Linux `probes_linux.go:55-169`；Windows `probes_windows.go:43-181`；仅报告 `Debugger/VM/Sandbox/Suspicious` 与逐项 `Check` |
| 反取证动作 | 已有，高风险 | `evasion.go:56-245`；`agent/postexploit.go:280-388`：清理日志/历史、时间戳、进程名；受 `-enable-post-exploit` 与 `PostExploitRoots` 约束，但能力本身是破坏性的 |
| Linux 持久化 | 已有 8 种 | `internal/persist/persist.go:125-136`；`Methods()` 返回 `cron, systemd, rclocal, profile, userunit, xdg, sshkey, usercron`；具体实现见 `persist.go:490-893`、`shellinit.go`、`userunit.go` |
| Windows 持久化 | 已有 3 种 | `persist_windows.go:14-98`：HKCU Run、`AtomicLab-<name>` ONLOGON schtasks、Startup `.cmd`；`Methods()` 还列有跨平台 `xdg/sshkey` |
| 持久化回滚 | 部分 | 11 种方法各自有 Uninstall/Status 与标记块；但无全量收据、无二进制清理、无跨方法事务；`persistTask` 安装时至少一种成功即返回 ok（`postexploit.go:216-237`） |
| 构建期注入 | 已有，手工 | `cmd/agent/main.go:25-32,57-74` 注入 C2/enroll/token/pin/rendezvous；`scripts/build-bootstrapped-agent.ps1:37-48`；`scripts/build-all.ps1:107-110` 可选打包 |
| 制品签名 | 已有，字段有限 | `internal/artifacts/artifacts.go:32-46,119-180`：Ed25519 签 v2 canonical JSON；`Put` 按 ID 替换（`:182-224`）；`Entry` 不含 generation/seed/pack 参数 |
| 更新 | 部分 | `internal/agent/update.go:31-34,85-146`：下载、SHA-256、Ed25519 验签、临时文件 + fsync + rename 到 staging；明确不替换运行中二进制 |
| 变种元数据原型 | 部分（dry-run） | `internal/evolution/genotype.go:54-73,138-143,270-304`；`manifest.go:22-40,100-105`；`engine.go:24`；候选仅 full/core、heartbeat、log_level；角色/秘密引用只是字符串，未接入 C2 或构建 |
| 检测回归脚本 | 已有，离线 | `scripts/detect-bench.ps1:22-75`：对 `bin` 文件调用可选 capa/YARA；缺失工具记为 skipped；输出 JSON；未自动绑定到构建/变种流水线 |

### 2.2 Packer 的准确边界

`pack.go` 的 v2 容器结构可概括为：

```text
[loader stub ELF/PE] [random pad 0..1 MiB] [ALPK2 header 65B + AES-GCM ciphertext] [masked trailer 40B] [random tail 0..4096B]
```

- **随机性是真的**：salt/nonce 影响密文；pad/tail 长度与内容随机；同输入同一 key 两次打包，外层 hash 不同（已有测试与源码逻辑）。这能对抗“按精确文件哈希查杀/封禁”，但不能对抗字符串、结构、行为或内存检测。
- **内层不变**：被加密的 payload 是原样字节，无需解密即可知道其是 Go 静态 ELF/PE（从文件场景推断）；运行时解密后的内存映像与原始程序等价，解包点、memfd/exec 行为是稳定特征。
- **stub 不变**：若不重建 stub，stub 的 Go 构建信息、常量、入口、TLS/Go runtime 特征固定；`EncryptForStub` 绑定的是 stub 字节，不使 stub 变形。`defaultName` 可通过 `-X` 改变，但只是字符串/名称差异，不是指令多态。
- **`ALPK2` 仍是明文魔数**：v2 的 trailer 被掩码，但容器头明文可见；`ExtractWithStub` 需要它。随机尾部的存在会使纯文件尾扫描变复杂，不等于容器不可定位。
- **默认 pad 为 0**：手工运行 `packer` 若不加 `-pad`，stub 与容器之间没有随机空隙；随机尾部仍有 0..4096B，但容器的可见魔数位置离 stub 末尾很近。`build-all.ps1` 的 `-PackPad` 默认也是 0。
- **无压缩**：没有 `compress/*` 逻辑；容器大小约为 payload+固定开销，不能靠压缩降低传输体积或降低熵。GCM 对密文做认证；scrypt 只在加载时工作一次（注释称典型约 50ms，未在本机实测）。
- **密钥来源**：`ALPK_KEY` 环境变量、`--alpk-key` 参数、`-X main.defaultKey` 嵌入，三者取一。`filterPackEnv` 只清除**交给 payload 的**环境副本；loader 自己启动期间的环境/参数仍可能被同用户或 root 从 `/proc` 读取；嵌入 key 可被静态提取。当前无 key 轮换、key ID、硬件绑定或密钥托管。

### 2.3 Loader 的准确行为

**Linux（`cmd/loader/run_linux.go`）**

1. `memfd_create(name, MFD_CLOEXEC|MFD_ALLOW_SEALING)` 创建匿名内存文件；`name` 来自 `processName(os.Args[0])`，不是密钥或随机名（除非调用方传入）。
2. 写入完整 ELF 后 `Fchmod 0700`；尝试封 `F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE`；失败则放弃该 memfd 并回退。
3. `unix.Exec("/proc/self/fd/<fd>", argv, env)`；`MFD_CLOEXEC` 的 fd 在 exec 后关闭，但 `/proc/<pid>/exe` 会继续指向该 memfd（常见显示为 `/memfd:name (deleted)`）；`/proc/<pid>/fd` 中是否仍可见取决于 fd 是否关闭与 procfs 权限。
4. 失败时回退 `os.CreateTemp("", "."+name+"-*")`，写、chmod、`os.Remove` 后再经 `/proc/self/fd/<fd>` exec；临时文件是 unlinked inode，父目录项已消失，但底层 inode/日志/创建与删除事件并非必然消失。
5. 子进程环境移除全部 `ALPK_*`；`argv[0]` 可伪装为名称；Linux 的 `comm` 在 exec 时被内核重置为可执行路径 basename 的语义，loader 不会在 exec 后替 payload 改 `comm`。这与 payload 运行后再调用 `evasion.Masquerade` 是两回事。

**Windows（`cmd/loader/run_windows.go`）**

1. 在 `os.TempDir()` 写 `svchost-<pid>-<UnixNano>.exe`；Windows 上 `0o700` 不是 ACL 的等价表达，实际访问控制由默认目录/继承 ACL 决定。
2. `exec.Command(path, ...)`、继承 stdio、过滤 `ALPK_*` 后 `cmd.Run()`；**loader 进程一直存活到被加载的程序退出**。
3. 只有 `cmd.Run()` 返回后 `defer os.Remove(path)` 才尝试删除；程序长期驻留 => 临时 PE 长期存在；loader 被终止/崩溃/被杀软拦截时，临时文件可能遗留。这是生命周期问题，也是高价值检测点（父 loader + `%TEMP%` 随机 PE + 长时间存在）。
4. 没有进程空心化、Doppelgänging、反射式 DLL、CLR、APC、Module Stomping、callback 等 Windows 高级加载；不要把它写成具备这些能力。

### 2.4 Evasion 的准确边界

| 层面 | 已实现 | 局限/误报风险 |
|---|---|---|
| Linux 调试器 | `TracerPid`；父进程 comm 匹配 gdb/lldb/strace/rr/frida/ltrace；`/proc/self/maps` 关键词；`LD_PRELOAD` 关键词 | `TracerPid` 需被调试器附加；名称可改；`LD_PRELOAD` 对静态 Go agent 通常无注入效果；不检测硬件断点、ptrace 以外的内核监控器 |
| Windows 调试器 | `IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`NtQueryInformationProcess(ProcessDebugPort=7, DebugObjectHandle=0x1e, DebugFlags=0x1f)` | 直接调用 ntdll 用户态导出；易被用户态 hook/绕过；EDR 内核遥测仍可见；只读检查，不影响执行 |
| Linux VM/沙箱 | CPU `hypervisor` flag/厂商型号；DMI/BIOS/board/chassis；`.dockerenv`/`.containerenv`; cgroup v1 关键词；MAC OUI；hostname/进程 comm/env 关键词 | 云主机天然是 VM；容器被归入 `vm` 而非 `sandbox`（语义偏差）；cgroup v2、systemd 命名、MAC 覆盖会改变命中；关键词误报/漏报都高 |
| Windows VM/沙箱 | BIOS 注册表厂商/产品名、Disk Enum、VirtIO/VMware 服务、驱动文件、MAC OUI；用户名/域/主机名关键词、Sandboxie 路径、环境变量前缀 | `msft` 作为 Disk Enum 关键词过宽；Hyper-V/Azure 等正常环境命中；只读探测对 EDR 不是隐蔽的 |
| 报告模型 | `Report{Platform, Debugger, VM, Sandbox, Suspicious, Checks}`；`Suspicious` 为三者 OR | 无权重、无置信度、无错误通道、无探测耗时、无基线；任一低质量探针可把整个报告染红；不区分实验预期环境 |
| 事后动作 | `CleanLogs`（删除/覆盖日志与历史；journalctl/wevtutil）、`Timestomp`（Linux atime/mtime；Windows creation time）、`Masquerade`（Linux prctl+原地 argv；Windows 仅 os.Args） | 删除审计/历史是高噪声破坏；ext4/btrfs/XFS/SSD 覆盖不保证；Windows `$FILE_NAME` 属性、USN、ETW 不会因 SetFileTime 消失；默认名固定容易与真实进程对不上；受 post-exploit 开关与根目录 jail 约束 |

### 2.5 持久化现状与“重启恢复”核对

- `internal/persist/persist.go:168-190`：`Options.Binary` 为空时取 `os.Executable()`；`CronSpec` 默认 `*/5 * * * *`；`User` 默认 root。
- Linux cron（`:490-513`）写入 `/etc/cron.d/<name>`，包含 `@reboot` 与周期任务；systemd（`:524-568`）写 `/etc/systemd/system/<name>.service`，`Restart=always`、`RestartSec=10`、`Wants/After=network-online.target`；userunit（`userunit.go:21-66`）写 `~/.config/systemd/user/<name>.service` 并尝试 `systemctl --user enable`。rc.local、profile、xdg、sshkey、usercron 分别修改启动脚本/shell 配置/桌面自启/授权密钥/用户 crontab。
- Windows Run key 写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<name>`；schtasks 用 `/SC ONLOGON /RL HIGHEST /F`，任务名 `AtomicLab-<name>`；startup 写 `%APPDATA%\...\Startup\<name>.cmd`。
- **单实例锁：缺失。** 对全仓 Go 源码按 `flock|Flock|LockFileEx|CreateMutex|single.?instance|pidfile` 检索，只有进程内 `sync.Mutex`/并发锁，没有 Agent 级跨进程单实例；`Agent` 结构（`internal/agent/agent.go:81-97`）只有进程内互斥与内存状态。cron 每 5 分钟 + `@reboot` + systemd `Restart=always` + profile 同时成功时会竞态启动多个连接。
- **稳定路径前提：没有检查。** `persist_install` 的 `Binary` 默认值来自当前进程的 `os.Executable()`。若当前 Agent 是经 Linux memfd 启动，该路径是不可持久的 `/memfd:...`/fd 路径；若经 Windows loader 启动，它是 loader 的 `%TEMP%\svchost-*.exe`，子进程退出后会被删。持久化入口因此会在目标重启后指向不存在的镜像。
- **身份连续性：依赖调用方。** Agent 未指定 `-agent-id` 时每次启动生成新的随机 `agent-<hex>`（`agent.go:135-141`）；`persistPayload.Args` 可显式带 `--agent-id`，但持久化模块不会自动补全，构建期也没有 `defaultAgentIDPrefix` 变量。重启后即使执行成功，C2 也可能把它记为新的 Agent。
- **清理范围：不足。** `persist_uninstall` 只对指定/默认方法逐项 Uninstall；不会删除已投放的二进制、loader 临时文件、更新 staging 文件、日志或正在运行的进程；没有安装 ID/收据来区分“本工具安装的”与“原有同名配置”；安装结果只要有任一方法成功就返回 ok，部分失败不会回滚。
- **重启恢复验证缺口：** 仓库的单元测试主要覆盖文件写入、标记块、partial failure 等本地行为；本次静态阅读未见“打包→memfd/临时文件启动→安装持久化→VM 重启→同一 agent ID 重连→卸载清理”的端到端测试。已有 `VM-PERSIST-REPORT.md` 的具体结论应以其报告为准，不能替代对当前快速变化快照的复测。

### 2.6 构建/制品/更新的核验

- `internal/artifacts/artifacts.go` 的 `Entry`（`:32-41`）与 v2 签名 payload（`:119-132`）只有基础字段；`Put`（`:182-224`）按 ID 替换，文件权限 `0644`，manifest 原子 rename，但没有不可变代际语义。
- `internal/evolution/genotype.go` 的字段（`:57-73`）是封闭集合；`Validate` 只允许 full/core（core 必须恰带 `atomiccore` tag）、linux/amd64、raw packaging；`EnrollmentRef` 只允许 `secret-store://...` 形态，拒绝明显凭据字样（`:159-167`）。`CandidateGenotype` 仅循环 3 种变异模板。
- `internal/evolution/manifest.go` 生成 `atomic.evolution.generation.manifest/v1`，明确 `mode=dry-run`、`build_status=not_executed`（`:22-40,100-105`）；不可变写入仅对 manifest 文件做 O_EXCL/只读，不是二进制产物。
- `scripts/build-bootstrapped-agent.ps1:37-48` 把 C2、EnrollID/Token、Pin 直接放进 `-ldflags -X`，输出到固定名；`scripts/build-all.ps1:42-110` 构建并可选打包；没有 per-build seed、签名 manifest、哈希记录或可复现日志。
- `internal/agent/update.go` 验证 SHA-256 + Ed25519 后下载到 staging；签名是对下载字节的，不是对“该字节属于哪个 generation”的；没有自动替换/回滚。

### 2.7 证据支持的主要缺口（按影响排序）

| 编号 | 缺口 | 影响 | 建议优先级 |
|---|---|---|---|
| G1 | 变种仍停留在 dry-run 元数据；没有真实 builder | 无法自动产出可审计代际 | P0（MVP 核心） |
| G2 | 构建/打包 provenance 未被签名覆盖；artifact 可覆盖 | 无法证明哪个 hash 属于哪一代；审计链断裂 | P0 |
| G3 | 默认配置下 `packer -pad 0`、无打包 manifest；随机性只在外层 | 容易把“哈希变化”误当“能力提升” | P0（认知/工具） |
| G4 | Key 经 env/argv/嵌入传递；无 key ID/轮换 | 同用户进程可读、静态可提取；错误轮换导致不可用 | P0/P1 |
| G5 | Linux fallback 与 memfd 仍有可观测路径；loader 本身不持久化 | 无法支持持久化/重启恢复，监测面明确 | P1 |
| G6 | Windows 临时 PE 整个子进程生命周期存在 | 与“无文件”表述不符；易检测、易遗留 | P1（先改文档/生命周期） |
| G7 | `os.Executable()` 作为持久化 Binary 的默认值对 memfd/临时路径不安全 | 重启恢复失败 | P0/P1 |
| G8 | 无跨进程单实例锁；持久化多方法并发 | 重复 Agent、重复心跳、重复任务、日志噪声 | P0/P1 |
| G9 | 无统一卸载/收据/事务/残留清理 | 实验环境污染、不可回滚；报告无法证明清理完成 | P1 |
| G10 | Evasion 为二值、无置信度/基线；探针覆盖有限 | 云/容器/CI 高误报；不可用于对照实验 | P1 |
| G11 | 进阶反分析/Windows 注入 loader 均未实现 | 与“高级能力”宣传有差距；盲做风险高 | P2/研究 |
| G12 | 检测回归未与变种流水线自动绑定 | 变种效果不可比较，易产生“孤立样本结论” | P1 |

---

## 3. 多态、变态、编译期随机化与加壳

### 3.1 技术层次

| 层次 | 改变什么 | 主要收益 | 成本/风险 | 公开定位 |
|---|---|---|---|---|
| 分发容器随机化 | salt/nonce/pad/tail/压缩包元数据 | 同内容的外层哈希不同，干扰按文件哈希的封禁 | 低；不影响内层语义 | packer 的常规能力，属于 T1027.002/T1027.013 范畴 |
| 构建身份随机化 | 构建号、版本串、agent-id 前缀、资源/签名时间 | 归因、防止固定标识复用；不同 hash | 低；不改变机器码与行为，属于“差别构建” | 工程变种工厂（本报告 MVP） |
| 编译配置多样性 | tags、优化/内联/链接选项、GOOS/GOARCH、full/core | 生成不同大小、依赖和符号集的制品 | 中；配置空间有限，需测试矩阵 | 构建级多 profile |
| 源码级变形 | 标识符重命名、死代码、函数/基本块重排、等价表达式 | 改变代码布局/指纹 | 中高；破坏测试、栈回溯、补丁维护；编译器 DCE/内联会吃掉噪声 | 源码级多态/变形 |
| 字面量/字符串混淆 | 编译期或运行期加密常量、拆字符串、标识符混淆 | 静态 strings/特征匹配变难 | 中；反射、错误信息、构建缓存/调试受影响 | 混淆（garble 等） |
| 指令/控制流混淆 | LLVM pass：指令替换、虚假控制流、控制流平坦化、MBA、间接跳转 | 增加反编译/符号分析成本 | 高；性能、稳定性、工具链维护；检测可看结构异常 | OLLVM/Hikari/Pluto 等 |
| 运行时自修改/自生成 | 运行中解密代码页、改写自身、生成下一阶段 | 最接近 ATT&CK T1027.014 | 很高；W^X/内存完整性告警、Go runtime/TLS/GC 兼容性、调试极难 | 真·多态引擎，不适合当前 Go 静态 agent |
| Polyglot/文件格式滥用 | 双格式、畸形容器、隐藏区、资源载体 | 绕过只解析一种格式的工具 | 中高；解析器差异大，易损坏可执行性 | 结构变形/隐写，非核心 |

MITRE ATT&CK 将 [Software Packing (T1027.002)](https://attack.mitre.org/techniques/T1027/002/)、[Encrypted/Encoded File (T1027.013)](https://attack.mitre.org/techniques/T1027/013/)、[Polymorphic Code (T1027.014)](https://attack.mitre.org/techniques/T1027/014/) 分列；其检测策略也指出，多态代码看重的是“执行期间二进制 hash、熵或内存 section 的变化”，而非静态文件里有随机字节。这个区分应直接用于项目的对外表述与验收指标。

### 3.2 Go 静态 ELF 可快速实现的构建参数

依据 Go 官方 [cmd/go](https://pkg.go.dev/cmd/go)、[cmd/link](https://pkg.go.dev/cmd/link)、[debug/buildinfo](https://pkg.go.dev/debug/buildinfo)：

| 手段 | 现状/用法 | 能改变什么 | 不能做到什么 | 建议 |
|---|---|---|---|---|
| `-trimpath` | 构建脚本已使用 | 去除源码绝对路径，降低路径泄漏并利于可复现 | 不改逻辑，不隐藏符号/字符串 | 保留；构建日志记录 |
| `-ldflags "-s -w"` | 构建脚本已使用 | 去符号表/DWARF，缩小体积，降低朴素符号分析收益 | 不是加密；Go 运行时代码、常量、build info 仍在 | 保留；不要把剥离当免杀 |
| `-ldflags "-X main.var=value"` | 已有 6 个 bootstrap 变量 | 只能改**未初始化或常量初始化**的 string 变量；可注入 per-build version/ID/prefix | 不能改 `const Version`；值可按字符串/构建信息恢复；不能注入任意 flag | 新增 `defaultVersion`、`defaultAgentIDPrefix`、`defaultBuildID` 等专用 string 变量；**严禁注入长期 token 作为“保护”** |
| `-tags` | 已用 `atomiccore`/`atomicexperimental` | 改变条件编译与依赖集合 | 不是控制流混淆；tag 组合必须可测试 | 仅白名单 full/core；新增 tag 必须带 CI |
| `-buildvcs=false` | 未在脚本中显式使用 | 不在二进制内嵌 VCS revision/dirty 状态，避免把构建机状态带入 | 同时失去二进制内 provenance；Git 信息仍可被外部记录 | 采用，但由签名 manifest 补回来源；或保留 buildvcs 并记录其输出 |
| `-buildmode=pie` | 未使用 | 改变装载布局/地址随机化形态 | 对规避检测收益有限；对不同目标/内核兼容性需测试 | 非 MVP；不把 PIE 当混淆 |
| `-gcflags`（如 `-l`） | 未使用 | 关闭内联等会改变代码尺寸与 hash | 不是可靠的混淆；可能影响性能/栈 | 不建议作为变种基因 |
| 手动 `-buildid`/伪造 GNU build-id | 未实现，Go 自动计算 | 可能改变标识 | 不等于源码变化；工具链可能覆盖；破坏缓存/调试 | 不承诺；使用 per-build 内容自然产生的 ID |
| 编译后加随机 section/overlay | 未实现 | 文件大小/hash 变化 | 易被规范化工具剥离；可能破坏签名/装载 | 低收益，非 MVP |

**关键工程现实：** Go 的 `gc` 工具链不使用 LLVM；`-X` 值是数据而非加密代码。同一种工具链、同一组源码、模块与 flags 在干净环境中通常可复现，但 cgo、外部链接、构建时间/路径、插件和地图遍历等会破坏确定性。**“可复现”应被实现为受控测试，而不是口头保证**：同一 `(source, toolchain, profile, build_nonce)` 两次构建 hash 应一致；仅更换 `build_nonce` 时 identity 与 hash 应变化。若实测不满足，应降低承诺并把构建环境差异写入 manifest，而非伪造“确定性”。

另外，`go version -m <binary>` 可读取 Go build info；`-s -w` 不是删除 build info。因而 per-build 元数据适合**归因**，不适合当秘密。把 enrollment token 嵌入 `-X` 的现有做法应视为“把秘密放在可被提取的二进制内”；若必须用于离线实验，应做到每代独立、最短 TTL、最小 `max_uses`、只放在一次性 lab artifact、禁止进入 Git/报告/manifest，并在实验后吊销（当前仓库是否已有完整吊销命令需另行核对，本文不作已实现假设）。

**外部工具评估：** [garble](https://pkg.go.dev/mvdan.cc/garble) 通过包装 Go 工具链做标识符/字面量/Tiny 模式混淆，文档说明其面向 Go 1.22+、支持 `-literals`、`-tiny`、`-seed`（`-seed=random` 每次不同），并明确指出常量表达式/`const` 不会被字面量混淆。它可能破坏依赖反射/运行时类型名的代码，也会增加构建复杂度与缓存管理。适合作为**受控 Stage 2 实验**，不适合作为默认构建链；任何采用都必须固定工具版本、记录 seed 与工具 hash、跑全量回归。LLVM 路线（[LLVM Passes](https://llvm.org/docs/Passes.html)、[OLLVM](https://github.com/obfuscator-llvm/obfuscator)、[Pluto-Obfuscator](https://github.com/bluesadi/Pluto-Obfuscator)、[Hikari](https://github.com/HikariObfuscator/Hikari)）对 C/C++/Rust 等 LLVM 前端更直接；**对当前 Go 静态 agent 需要更换/改造编译器，成本高、偏离仓库技术栈，不是快速落地路径**。把 OLLVM pass 名堆进报告不等于它在 Go 上可用。

### 3.3 运行时多态/变形引擎

- 运行时多态常见做法：把第二阶段加密保存，在内存中解密到可执行页；按环境/时间变更解密密钥；执行后重加密或自修改；定期改变函数指针/基本块。检测面是内存权限翻转、匿名可执行页、代码页内容与磁盘映像不一致、线程起始地址异常、熵在短时间变化。现代 EDR 的内存扫描、eBPF/内核回调与硬件辅助监控都会增加其成本；对 Go 而言还要与 GC、栈增长、goroutine 调度、TLS、sealed memfd 冲突。
- 变形引擎（等价指令替换、垃圾代码、控制流重排）在构建期比运行时更可控，但需要对每个架构做语义验证；Go 源码级变换还要绕过编译器优化并保持 panic/stack/reflect 语义。对隔离实验室的小规模 agent，**收益主要是“研学研究/检测规则生成”，不是可靠生产工程**；不建议进入 MVP 闭环。
- 一个务实替代是**分发端构建农场**：按目标架构/角色生成不同 build profile，外层 hash 与身份不同，代码行为清晰可测。这属于 server-side polymorphism 的工程形态，但**不应当被描述成 T1027.014 的运行时自我变体**。

### 3.4 加壳、加密壳与 stub

- **已知压缩壳（UPX 等）**：实现简单、跨平台，但特征明显（魔术/节名/高熵、可解包），还常与 Go runtime、TLS、PIE、证书/签名冲突。UPX 官方仓库是公开合法工具（[upx/upx](https://github.com/upx/upx)），适合做“有壳/无壳”的检测对照，不适合作为“免杀增强”。
- **自研加密壳（当前路线）**：stub 只负责定位、解密、装载；被加密 payload 是整体。优点是实现与审计可控、每次 salt/nonce 随机；缺点是 stub 明文、体积大（Go stub 自带 runtime 与标准库，通常以 MB 计）、容器魔数/格式可识别、密钥在运行环境出现。当前实现已具备 AEAD 与 stub 绑定，这比“纯 XOR/异或循环”强得多，值得保留。
- **资源混淆/资源段藏载荷**：在 PE 中把压缩/加密数据放入 resource/.rsrc 或新节，是常见手法；ELF 没有 Windows resource 概念，只能加自定义 section/overlay。对 Go ELF 的额外价值低，且新 section、高熵区、异常大小本身是高信号。若未来做 Windows loader，资源段变形需同时考虑 Authenticode 与 PE 解析兼容性，成本中高。
- **stub 多态化**：每代用 per-build `-X main.defaultName`、不同编译标识、随机小尾部可让 stub hash 与容器绑定变化；但核心 stub 代码相同，行为特征（读自身、scrypt、GCM、memfd/exec 或 temp drop）不变。真正的 stub 多态（指令变异、每代不同解密例程、随机寄存器/控制流）需要专门代码生成/混淆框架，投入产出比远低于先做好 manifest 与生命周期。
- **压缩**：先压缩再加密可减小文件、略改熵结构，但会增加 CPU/内存与解压错误面；对 lab 内网传输收益有限。可选优化，不应与“多态”混为一谈；若加，必须限制解压后大小（zip bomb 防护）并纳入测试。
- **公开 ELF loader 生态**：[memrun](https://github.com/guitmz/memrun) 是最小 memfd+exec 基线；[hARMless](https://github.com/litemars/hARMless) 展示了 AES-GCM、随机 stub/filler/变体 syscall 表、in-place/memfd 多后端与自删等更复杂组合；[rPack](https://github.com/NeKroFR/rPack)、[bincrypter](https://github.com/hackerschoice/bincrypter) 代表打包/反分析/运行时 crypter 思路。这些项目仅作公开形态参考，未在本机验证；其 README 也普遍承认结构仍可被静态分析识别。对 Atomic-Lab 的启示是**“可检测性并未消失，只是从文件字符串转移到格式/内存/行为”**。

### 3.5 文件结构变形、签名与 ROP

| 技术 | 机制概述 | 对静态 Go ELF/PE 的适配 | 主要风险/检测 | 结论 |
|---|---|---|---|---|
| ELF section 改名/删除 section header | 改变工具识别/布局；保留可装载 program headers | 静态 ELF 可做，但 Go 工具链产物节较多，易破坏调试/签名/部分加载器 | readelf/objdump 异常、section 布局与正常 Go 构建不符 | 非 MVP，低收益 |
| 添加 overlay / 新 section | 在文件尾或节中藏数据 | 当前 packer 已是“尾附容器”；无需再改节 | 文件尾部异常、高熵、ALPK2；规范化工具可剥离 | 继续用现有容器即可 |
| PE 新节/入口点/TLS callback/资源改写 | 以 stub 为入口，TLS callback 提前执行或资源藏载荷 | 主要面向 Windows；Go PE 对节/重定位操作脆弱，改签后 Authenticode 失效 | PE 节熵/入口异常、证书失效、加载失败；TLS callback 是 ATT&CK 监测点 | 不在本期实现 |
| 签名混淆/证书滥用 | 用窃取/滥发证书签名、篡改签名结构骗信任 | 不属于合法实验室功能；改动已签名字节会导致签名失效 | [T1553.002 Code Signing](https://attack.mitre.org/techniques/T1553/002/)；证书吊销/信誉、签名与哈希不匹配 | **明确非目标**；只讨论检测，不实现 |
| ROP/code reuse | 复用已有代码 gadget 或伪造调用链执行 | 对 Go 静态大二进制理论可行但工程极高；需要栈布局/架构细节 | CFG/CET/栈检测、异常调用栈、内存访问模式 | 不做；与当前 agent 目标无关 |
| 动态 API/解析 | 运行时解析符号/哈希隐藏导入（T1027.007） | 静态 Go 自身已运行时调度多；手写 resolver 只增加复杂度 | 调用栈/导入表异常与执行期解析行为 | 不适用当前阶段 |

Linux ELF 没有与 Authenticode 完全对应的单文件签名；完整性通常依赖包管理器签名、dm-verity/IMA 等系统机制（[IMA 文档](https://docs.kernel.org/security/ima.html)）。这既是 Linux 方向可利用的空间，也是防御方必须靠 manifest/运行时度量补足的原因。对于本项目，**内部 Ed25519 artifact 签名**保护“这份字节被我方构建系统认可”，与操作系统代码签名不是同一层，不能混淆。

---

## 4. Loader 与无文件执行

### 4.1 Linux 路线

| 路线 | 公开机制 | 依赖/前提 | 可观测面 | 与本项目适配 |
|---|---|---|---|---|
| memfd + `/proc/self/fd/N` exec | `memfd_create` 创建匿名文件，写入 ELF，`execve` procfs 路径 | Linux ≥3.17；procfs；seccomp 允许；新内核 `vm.memfd_noexec` 策略可能要求 `MFD_EXEC` | audit/eBPF 的 exec、`/proc/<pid>/exe`、`maps` 中 `/memfd:`/`(deleted)`、fd 符号链接 | **已有，主路线**；比落盘窗口小，但不是无痕 |
| memfd + `execveat(fd, "", …, AT_EMPTY_PATH)` | 直接用 fd 执行，不依赖 `/proc` 路径 | 内核支持 `execveat`；脚本/解释器场景需注意 flags | 同样是 exec 事件与 memfd 映射 | 可作为兼容性改进方向；需跨内核测试，当前未实现 |
| unlinked 临时文件 | 创建临时文件、写 ELF、open fd、unlink、经 fd exec | 可写 tmp；挂载策略允许执行该 inode | 创建/写入/unlink/exec 审计事件，短暂目录项；inode 可能残留/可恢复 | **已有 fallback**；应限制名称与清理残留，不能当主路线 |
| `dlopen` + memfd | 在 memfd 写入 `.so`，用 `/proc/self/fd/N` 作为 path 调 `dlopen` | 目标是动态共享库；依赖解析/符号版本；Go plugin 兼容性差 | 新共享库映射、dlopen、匿名/内存支持的库路径 | 不适用于静态 Go ELF；高成本，非 MVP |
| 匿名 `mmap` + `mprotect(PROT_EXEC)` shellcode | 调函数指针直接执行位置无关代码 | 架构/ABI 匹配；需自行实现 syscall/运行时桥接 | 匿名 RWX/RX 映射、无文件映像、异常调用栈 | 不适合承载 Go runtime；高信号，非 MVP |
| 进程内 userland ELF loader | 自行映射 PT_LOAD、处理 PT_INTERP/重定位/TLS/auxv，再跳到 entry | 对静态/PIE/TLS/Go runtime 极复杂；不重置信号/凭据/namespace | `/proc/pid/exe` 仍是 loader；匿名可执行映射；内存/磁盘映像不一致 | 公开项目有演示，但 Go agent 风险很高；放在 Stage 3 研究，不入 MVP |
| ptrace/dlinject 类注入 | attach 目标进程，写内存/调用 `dlopen` | 同 UID 或 CAP_SYS_PTRACE；Yama；同架构/libc/namespace | 短暂 `TracerPid`、跨进程写入、`PTRACE_ATTACH`、新库映射 | 不适用“自我加载”；强噪声，非 MVP |
| `LD_PRELOAD`/`LD_AUDIT` | 动态链接器在被执行前加载指定库 | 目标必须动态链接；setuid/secure-exec 会忽略；Go 静态 ELF 基本不受 preload 影响 | `/proc/<pid>/environ`、`maps`、ld.so 审计、文件落地 | 用于持久化/劫持研究，不是 Go 静态 ELF 的 loader |

官方语义参见 [memfd_create(2)](https://man7.org/linux/man-pages/man2/memfd_create.2.html)、[execveat(2)](https://man7.org/linux/man-pages/man2/execveat.2.html)、[dlopen(3)](https://man7.org/linux/man-pages/man3/dlopen.3.html)。memfd 的“匿名”是相对目录项而言，它仍是内核管理的文件对象，可被 procfs 与审计看到；`MFD_ALLOW_SEALING` 只允许 seal，不自动禁止执行；新内核的 `MFD_NOEXEC_SEAL`/`vm.memfd_noexec` 默认策略需要纳入兼容性矩阵（当前 loader 未显式传 `MFD_EXEC`）。另外 memfd loader 仍经过内核 ELF loader 的权限、解释器、映射检查；`execve("/proc/self/fd/N")` 并不等于绕过所有 LSM/seccomp/Lockdown 策略。

**对当前的针对性结论：**

- `CLOEXEC + seals` 是正确硬化：避免 payload 继承 fd、降低可写映像被篡改的概率；应继续保留测试覆盖“seal 失败时回退”分支与 `noexec`/受限 seccomp 场景。
- fallback 名称 `"."+name+"-*"` 具有可预测前缀，且 unlink 只是移除目录项；高价值检测点是写+chmod+unlink+exec 的短时间序列，以及 `/proc/<pid>/exe` 指向的已删除 inode。
- payload 的 `argv[0]`/memfd 名可伪装；但 `os.Executable()` 与持久化的冲突必须优先修复（见 §6）。
- 对“高级 loader”应把 in-process ELF loader 与 `execveat` 分开评估：前者复杂度跃升且破坏 Go runtime 假设，后者只是兼容性/路径可见性优化。

### 4.2 Windows 路线（公开概念，不提供实现）

| 技术 | 核心思想 | 公开参考 | 主要遥测/限制 | 与本项目 |
|---|---|---|---|---|
| Process Hollowing | 以挂起方式创建合法进程，解除/替换其映像，恢复主线程执行 | [T1055.012](https://attack.mitre.org/techniques/T1055/012/) | 进程创建后映像/路径不一致、跨进程写/保护变更、线程恢复；Sysmon 1/8/10/25 等 | 不实现；成本高，EDR 覆盖成熟 |
| Process Doppelgänging | 利用 NTFS 事务在事务内替换可执行文件，再以事务映像创建进程并回滚文件 | [T1055.013](https://attack.mitre.org/techniques/T1055/013/)、[PoC](https://github.com/hasherezade/process_doppelganging) | TxF 已不推荐、文件系统/内核版本限制；事务与映像不一致痕迹 | 不实现；兼容性/稳定性差 |
| Transacted Hollowing | 结合进程空心化与事务映射的混合技术 | [hasherezade/transacted_hollowing](https://github.com/hasherezade/transacted_hollowing) | 同样依赖事务/映像差异、内存与磁盘比对 | 不实现 |
| Process Herpaderping | 在映像 Section 已建立后改写磁盘文件内容，使磁盘映像与运行映像不同 | [jxy-s/herpaderping](https://github.com/jxy-s/herpaderping) | 文件/内存不一致、关闭句柄前后内容差异、内核回调 | 不实现 |
| Reflective DLL Injection | DLL 在目标进程内自映射并解析导入/重定位，不经 `LoadLibrary` 的模块跟踪 | [T1620](https://attack.mitre.org/techniques/T1620/)、[Stephen Fewer PoC](https://github.com/stephenfewer/ReflectiveDLLInjection) | 私有 RX 内存、模块列表缺失、PE 头/线程起始地址、异常调用栈 | 不纳入 Go agent；需单独 C/汇编组件 |
| CLR / .NET 加载 | 通过 .NET 运行时加载字节数组程序集并调用入口；可由 PowerShell/.NET loader 承载 | T1620/T1055 家族；[AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) 对 .NET 加载有额外扫描点 | .NET ETW、Assembly Load 事件、AMSI 内容扫描、模块布局 | 与 Go 原生 agent 不同技术栈；不适用 |
| Early Bird APC | 以挂起创建进程，在主线程开始执行前向 APC 队列投递代码，恢复线程触发 | [T1055.004](https://attack.mitre.org/techniques/T1055/004/)、[Cyberbit 公开分析](https://www.cyberbit.com/endpoint-security/new-early-bird-code-injection-technique-discovered/) | 挂起→跨进程分配/写→QueueUserAPC→ResumeThread 的时序；线程/APC ETW、Sysmon 8/10 等 | 不实现；高噪声 |
| Module Stomping/Overloading | 把合法 DLL 载入目标，再覆盖其代码/入口，执行藏在“有合法磁盘背书”的模块里 | [T1055.001](https://attack.mitre.org/techniques/T1055/001/) 中的变体说明 | 已加载模块的代码页与磁盘哈希不一致、私有/映像混合映射、调用栈不指向真实导出 | 不实现；需强内存完整性检测对抗 |
| 回调执行（callback execution） | 把代码地址注册给合法的枚举/定时/线程池回调接口，由系统在受信调用栈上触发 | ATT&CK [T1106 Native API](https://attack.mitre.org/techniques/T1106/) 相关场景；公开样本分析常见（如枚举字体/窗口/区域回调） | 匿名可执行内存、回调目标不在已加载模块、调用栈/线程起始异常；不能只看是否调用 `CreateThread` | 不实现；作为检测规则设计素材 |
| 其他 | 线程执行劫持、AtomBombing、TLS callback、Extra Window Memory 等 | [T1055](https://attack.mitre.org/techniques/T1055/) 子技术 | 各有独立的调用栈/内存/窗口对象异常 | 均非 MVP |

**为什么当前不把 Windows 注入加进默认 loader：** 这些技术的收益是规避“文件型/路径型”检测，但代价是极强的内存与调用栈异常、版本/架构脆弱性、与 EDR 内核遥测对抗的持续军备竞赛，以及对非 C/汇编 Go 代码的集成成本。对一个以 Linux 静态 ELF 为主的实验框架，正确顺序是：先让 Windows 临时文件路径、清理与行为描述**诚实且可测**，把高级注入留作独立、显式开关、无生产出口的 Stage 3 研究。

### 4.3 Loader 检测信号与局限（防御视角）

- **Linux**：auditd `execve`/`execveat`、eBPF `sched_process_exec` 的路径/参数；`/proc/<pid>/exe` 指向 `/memfd:` 或 `(deleted)`；`/proc/<pid>/maps` 中 memfd/匿名可执行映射；`memfd_create` 与随后 exec 的时间关联；loader 的 scrypt/AES 高 CPU 与内存峰值；父进程在 exec 后退出/仍等待。局限：memfd 名可选良性名；容器内 procfs 可见性受权限影响；ES 自身可被 rootkit 干扰。
- **Windows**：Sysmon 事件 1（进程创建/命令行/父进程）、7（ImageLoad）、8（CreateRemoteThread）、10（ProcessAccess）、11（FileCreate）、25（ProcessTampering）；ETW-TI/内核回调；内存扫描私有 RX、映像页与磁盘不一致；临时目录下随机 PE 与长生命周期 loader 父子链。局限：带内 ETW/用户态 hook 可被绕过或干扰，需内核/受保护遥测补充；内存扫描有性能与加密盲区。
- **测试原则**：在隔离 VM 同时采集“文件、进程、内存、内核事件”四类证据；只拿 `ps` 输出或单个 YARA 规则判定“不可见”会制造错误结论。对当前 Atomic-Lab，最有价值的对照实验是：原始 ELF vs packed+memfd vs packed+fallback vs packed+Windows temp，逐项记录可观测面，而不是追求杀软零报。

---

## 5. 反分析、反沙箱、反调试

### 5.1 检测域与工程代价

| 检测域 | 公开常见探针 | 说明/限制 | Atomic-Lab 现状 |
|---|---|---|---|
| 调试器/追踪器 | `TracerPid`、父进程名、ptrace 权限、调试对象/端口/句柄、硬件断点、异常行为、时序差 | 名称/环境变量类非常弱；内核调试或受保护 EDR 不一定体现在 `TracerPid`；自检测可能崩溃 | 部分 Linux/Windows，仅 API 级 |
| 虚拟机/管理程序 | CPU hypervisor flag/厂商串、DMI/BIOS、SMBIOS、MAC OUI、磁盘/服务/驱动、注册表、设备树 | 云实例天然命中；SMBIOS/网卡可被管理员改；纯布尔误报高 | 部分（DMI/CPU/MAC/服务/驱动） |
| 容器/沙箱 | `/.dockerenv`、cgroup、容器运行时进程、hostname/用户名/域/环境变量关键词、分析工具进程、路径 | cgroup v2/命名空间/k8s 让字符串规则不稳定；CI/VDI/管理员主机也会命中“analysis” | 部分，且把容器归到 vm |
| 硬件/时间 | CPU 核数、RAM/磁盘、启动时长、时钟跳变、sleep 前后时钟差、性能计数器、RDTSC | 阈值难通用；低配 IoT 与 CI runner 误报；时间加速型沙箱才易命中 | 未见 |
| 用户活动/交互 | 鼠标/键盘、前台窗口、剪贴板、最近文件、浏览器历史、域账户、屏幕分辨率 | 可能涉及隐私；无交互自动化/服务器同样“无活动” | 未见；lab 不宜默认启用 |
| 环境/身份键控 | 外网 IP/ASN、域名、主机名、已装软件、语言、时区；由环境派生解密密钥 | 可让样本只在目标解密；但降低可复现性、阻断面窄，分析方可用强制环境/符号执行应对 | 未见；不建议 MVP |
| 父进程/命令行/完整性 | 父进程是否调试器/脚本宿主、启动参数、映像签名、模块列表 | 名称可伪造；签名需在线/缓存吊销检查；Go 静态程序导入很少，模块完整性需平台特定实现 | 仅 Linux 父 comm 关键词；无签名/模块完整性 |

MITRE 将 [T1622 Debugger Evasion](https://attack.mitre.org/techniques/T1622/)、[T1497 Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/)（含 System Checks、User Activity Checks、Time Based Checks）分类；这些是攻击者视角的“检测对手”，防御方对应的是**观察对手的观察行为**。像 [al-khaser](https://github.com/LordNoteworthy/al-khaser) 与 [Pafish](https://github.com/a0rtega/pafish) 这样的公开测试工具可用于验证探针覆盖与误报基线，但其覆盖不是权威标准。

### 5.2 进阶反分析/反检测概念与反制约束

以下仅作机制综述；**不提供实现步骤或可直接使用的脚本**。

- **ptrace 自检/多进程互检/异常处理**：自附加、`PTRACE_TRACEME`、`SIGTRAP` 处理、父进程看门狗等可干扰调试器；但会导致 `TracerPid`/进程树异常、信号行为不稳定、与正常 crash 处理冲突。内核级追踪（eBPF/kprobe/硬件虚拟化）不依赖被调试进程的 ptrace 状态，检测方应优先采用此类遥测。
- **直接系统调用 / 规避用户态 hook**：Windows 上 EDR 常在 `ntdll!Nt*` 设 inline hook；直接或间接 syscall、从新副本恢复 `ntdll`、解析 SSN 等（如 [Hell's Gate](https://github.com/am0nsec/HellsGate) 公开方法）可绕开部分用户态 hook。但内核回调、ETW-TI、调用栈/返回地址校验、syscall 指令位置异常、驱动级内存完整性仍可暴露；这些技术对 Go 原生程序的适用性也低于 C/汇编 shellcode，且不是本项目范围。
- **睡眠混淆（sleep obfuscation）**：利用定时器/等待回调在睡眠时加密内存映像、醒来再解密，使内存扫描错过明文；代表公开研究如 [Ekko](https://github.com/Cracked5pider/Ekko)。检测研究方向包括线程/定时器行为、内存权限翻转、睡眠期间内存熵、调用栈（如 [Hunt-Sleeping-Beacons](https://github.com/thefLink/Hunt-Sleeping-Beacons)）。其代价是复杂同步、稳定性与内存扫描对抗升级，主要面向 Windows；不纳入本 Go agent MVP。
- **调用栈伪造/回调链变换**：修改或复用合法调用栈降低异常栈检测；检测方用内核栈回溯、CFG/CET、线程起始地址、模块区间比对。对 Go 静态 ELF 的 Linux 部分没有等价的成熟实践。
- **AMSI/ETW**：AMSI 是 Windows 面向应用/反恶意软件的可扫描接口，主要覆盖 PowerShell、.NET 程序集加载、Office/VBScript 等；**纯 Go 原生二进制不会自动把自身内容交给 AMSI**，只有通过 CLR/PowerShell/脚本宿主加载时才相关。ETW 是 Windows 内核暴露的追踪设施；[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)、EDR、ETW-TI 消费这些事件。攻击者可能 patch/disable 用户态 AMSI/ETW provider，但内核遥测与受保护消费者仍是防御基线；本项目没有 AMSI/ETW 相关代码，不应宣称具备绕过。
- **Go 静态二进制的特殊点**：不依赖 glibc 动态链接，`LD_PRELOAD`/GOT hook 对主体基本无效；这降低了某些用户态 hook 的可用性，也意味着**基于 ld.so 的 agent 侧隐藏/持久化技术主要适用于别的动态程序**。相应地，防御方需要 audit/eBPF/LSM/内核遥测，而不能只靠用户态 `LD_PRELOAD` 监控。

### 5.3 误报矩阵（设计评估必须覆盖）

| 场景 | 可能命中的探针 | 为什么不是恶意 | 建议处理 |
|---|---|---|---|
| 公有云/私有云 VM 上的 lab agent | CPU hypervisor、DMI/QEMU/VMware/Hyper-V、MAC OUI、虚拟磁盘服务 | 云/虚拟化本身就是运行环境；本 lab 就依赖 VM | 将 `VM` 作为 `environment_class` 而非恶意分数；报告中显式说明预期环境 |
| Docker/K8s/CI runner | `/.dockerenv`、cgroup、镜像名、hostname 含 `build`/`analysis`、环境变量 | 容器/CI 是正常部署形态；cgroup v2 可能不匹配 v1 关键词 | 单独分类容器；使用运行时自省而非名称猜测 |
| 管理员/分析师主机 | 调试器、抓包工具、Frida 存在；用户名/路径含 analysis；`LD_PRELOAD` 调试 | 分析工具本来就在分析机运行；不能单凭存在判断 | 用“工具进程是否附加到本进程”“调用链”“会话交互”而非仅枚举存在 |
| 老旧/低配设备 | 硬件规格小、启动快、无交互 | 嵌入式/IoT 的真实正常状态 | 不将硬件阈值作为单独判定；仅评分/提示 |
| 自动化压缩/重打包工具 | 高熵、overlay、未知 section、文件尾附加数据 | 合法打包/签名/安装器也会如此 | 与执行行为、签名/来源、基线关联；不要只凭 entropy |
| Windows 正常虚拟化/磁盘管理 | `Disk\Enum` 含 msft、虚拟化服务/驱动、Hyper-V 集成组件 | Hyper-V/Azure/开发机常见 | 缩小关键词；区分系统组件与异常进程/路径 |
| Go 自身特征 | 静态大二进制、含 `go1.` build info、大量 runtime 字符串、`(deleted)` 映射 | 合法 Go 程序同样如此；容器中常见 | 不用“是 Go 写的”或“文件大”作恶意判据 |

### 5.4 对 Atomic-Lab 的改进建议（与 Top10 对应）

1. **保持“只报告、不自动 gate”**：`evasion_check` 的观察价值大于执行门控价值；自动按探针禁止执行会把 VM/CI 正常环境误伤，也会让实验不可复现。
2. **报告 v2**：`Report` 增加 `schema`、每项 `Check` 增加 `id/category/detected/confidence/weight/evidence/error/elapsed_ms`；`Suspicious` 保留兼容但新增 `risk_score`、`environment_class`、`signals[]`、`missing_probes[]`。权重与阈值要按场景配置，不把 `VM => malicious` 写死。
3. **可测试化**：把文件系统、`/proc`、注册表、环境变量、进程枚举抽成可注入的只读接口；用 golden fixtures 模拟“裸机/云 VM/容器/被调试/禁用工具”，避免测试结果依赖当前宿主机。当前 `TestInspectReturnsChecks` 只验证非空，无法测出误报结构。
4. **增量探针**：优先加 `uptime/时钟差/hardware class`、进程祖先链（父→祖父→调试器/脚本宿主）、解释器/命令行异常；对敏感的用户活动类探针，仅在 lab 显式开关下采集。
5. **与检测方共享 ground truth**：把 `evasion_check` 输出作为实验记录的一部分，与宿主实际环境（是否 VM/调试器附加）对照，计算误报/漏报；不要用“绕过检测成功率”作唯一目标。

---

## 6. 持久化：公开技术面与 Atomic-Lab 现状对照

### 6.1 Linux 持久化谱系

公开资料中，Linux 持久化通常分为：调度/启动单元、shell/登录初始化、认证后门、动态链接器劫持、内核/引导层、包管理/容器层。Elastic Security Labs 的 Linux Detections 系列与 [PANIX](https://github.com/Aegrah/PANIX)（自述 87 种、每种有 setup/revert，面向检测工程）提供了很好的能力地图；[Elastic 的 Linux 持久化终章](https://security-labs.elastic.co/security-labs/the-grand-finale-on-linux-persistence) 也强调从启动、PAM、包管理、容器等多层验证检测。以下只列与本项目相关且不依赖内核 rootkit 的主流项。

| 技术 | 触发/位置 | 前提 | 主要检测信号 | Atomic-Lab 状态 |
|---|---|---|---|---|
| cron（系统） | `/etc/cron.d/<name>`；`@reboot` + 周期 | cron 服务、root 写权限、正确 owner/mode | 新文件/内容变化、`@reboot`、路径指向临时/隐藏目录、与包管理清单不符 | **已有**（`persist.go:490-513`，默认 `*/5 * * * *`） |
| usercron | `crontab -l` 读取后写回用户 crontab | `crontab` 可用、用户 cron 允许 | 用户 crontab 变更、`crontab -` 写入行为、周期/路径 | **已有**（`shellinit.go:172-225`，用 fake 测试） |
| systemd system service | `/etc/systemd/system/<name>.service` + `multi-user.target.wants` 链接 | root、systemd、`systemctl`；`After/Wants=network-online` | 新 unit、enable 链接、`Restart=always`、`ExecStart` 非常规路径 | **已有**（`persist.go:524-568`；错误会返回） |
| systemd user unit | `~/.config/systemd/user/<name>.service` + `default.target.wants` | 用户 systemd 会话/linger；无 root | 用户级 unit、`systemctl --user enable`、`Restart=always` | **已有**（`userunit.go:21-66`） |
| systemd timer | `*.timer` + 对应 service | systemd；时间触发器 | timer enable 状态、OnCalendar/OnBootSec、短间隔 | **缺失** |
| rc.local | `/etc/rc.local`（在 `exit 0` 前插入标记块） | 发行版启用 rc-local；root | rc.local 变更、执行权限、启动日志 | **已有**（`persist.go:632-746`；依赖发行版） |
| profile/rc 类 shell 配置 | `~/.bashrc`/`~/.profile`/`~/.zshrc`（`shellinit.go:14-172`）；`/etc/profile` 等系统级并未默认纳入 | 用户登录/新 shell；写权限 | shell 启动文件新增 `nohup ... &`、标记块、异常后台进程 | **部分**（仅用户级 profile；系统级常用文件未列） |
| XDG autostart | `~/.config/autostart/<name>.desktop` | 图形会话登录；desktop 环境 | 新 .desktop、Exec 隐藏/临时路径 | **已有**（`persist.go:749-777`） |
| SSH authorized_keys | 用户/root `~/.ssh/authorized_keys` 标记块 | sshd、正确权限/格式 | 新公钥、`authorized_keys` 修改、登录来源 | **已有**（`persist.go:779-893`；历史研究提示需校验收到的公钥格式） |
| `/etc/ld.so.preload` / `LD_PRELOAD` | 系统级/环境加载攻击者 `.so` | root 或环境注入；目标动态链接；静态 Go/静态 busybox 无效 | 文件出现、非常规 `.so`、`maps` | **缺失**（测试显式拒绝 `ld-so-preload`） |
| `LD_AUDIT`、glibc-hwcaps、NSS、PAM 模块 | 动态加载器/认证链回调 | root 写入、动态 glibc | 新库/配置、`ldd`/maps、PAM 调用链 | **缺失** |
| `BASH_ENV`、`/etc/environment`、`/etc/skel`、Git hook、Python `.pth` 等 | 触发条件多样 | 写权限、对应运行时 | 配置/文件修改基线、子进程环境 | **缺失**；多属 PANIX 扩展面，非高优先级 |
| LKM/eBPF/rootkit、initramfs/GRUB、固件 | 内核/引导持久化 | root、内核配置/签名策略；极高风险 | 模块签名/taint、`/proc/modules` 差异、安全启动、镜像完整性 | **明确不纳入**；超出本 lab 常规能力，误伤系统 |

参考：[cron(8)](https://man7.org/linux/man-pages/man8/cron.8.html)、[systemd.service(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)、[ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html)、[sshd_config(5)](https://man7.org/linux/man-pages/man5/sshd_config.5.html)、[Bash Startup Files](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html)、[T1543.002 Systemd Service](https://attack.mitre.org/techniques/T1543/002/)、[T1053.003 Cron](https://attack.mitre.org/techniques/T1053/003/)、[T1546.004 Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/)、[T1574.006 Dynamic Linker Hijacking](https://attack.mitre.org/techniques/T1574/006/)、[T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/)。`ld.so.preload` 对静态 Go 主体无意义；它可以作为**系统的**持久化/注入研究面，但不应该被写成“给本 agent 加隐藏”。此外该文件是空白分隔的路径列表，**通常不支持注释标记块**，任何实验性实现都必须保存原始内容/哈希并精确还原，不能照搬带 marker 的 profile 逻辑。

### 6.2 Windows 持久化谱系

| 技术 | 触发/位置 | 前提 | 主要检测信号 | Atomic-Lab 状态 |
|---|---|---|---|---|
| HKCU Run | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<name>` | 当前用户，登录触发 | 注册表 Run 值新增/变更；[Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) 可见；[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) 注册表事件 | **已有**（`persist_windows.go:19-66`） |
| Scheduled Task | `schtasks /SC ONLOGON /RL HIGHEST /F`，名称 `AtomicLab-<name>` | 当前用户/管理员；ONLOGON 触发 | 任务创建/更新、TaskScheduler 操作日志、ONLOGON+最高权限+可疑路径 | **已有**（`:68-97`，行为有日志） |
| Startup 文件夹 | `%APPDATA%\...\Startup\<name>.cmd` | 用户交互登录；资源管理器 | 新 `.cmd/.lnk` 在 Startup、内容指向非常规路径 | **已有**（`startup_windows.go:12-76`） |
| Windows Service | SCM 注册服务（自动启动/失败恢复） | 管理员；服务二进制落盘；`sc.exe`/SCM API | 服务创建 7045、ImagePath、ServiceType、异常二进制/签名 | **缺失** |
| WMI permanent event subscription | `__EventFilter` + `CommandLineEventConsumer`/ActiveScript 等 | 管理员；WMI 仓库持久化 | WMI-Activity 日志、`__EventConsumer`/`__FilterToConsumerBinding` 新增、可疑 PowerShell/命令行 | **缺失** |
| 其他 | Winlogon Shell/Userinit、IFEO、COM 劫持、AppInit_DLLs、RunOnce、打印机/驱动器等 | 多为管理员/写权限；各有检测面 | 对应注册表/文件完整性 | **缺失**；不建议近期扩展，噪声大 |

参考：[Run/RunOnce 注册表](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)、[schtasks](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks)、[T1547.001 Boot or Logon Autostart Execution](https://attack.mitre.org/techniques/T1547/001/)、[T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)、[T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/)、[T1546.003 WMI Event Subscription](https://attack.mitre.org/techniques/T1546/003/)。

### 6.3 与当前实现的缺口对照

| 关注点 | 公开成熟工程通常需要 | Atomic-Lab 当前 | 结论/后果 |
|---|---|---|---|
| 安装目标文件 | 稳定路径上的已验签二进制；由安装器复制到目标目录并写清所有权 | `Options.Binary` 默认 `os.Executable()`；调用方可传任意路径；无签名/持久性前置检查 | **缺失**；memfd/temp 启动时重启恢复必失败；可被调用方传入错误路径 |
| 单实例 | 跨进程文件锁/命名互斥量/单实例端口；重复启动静默退出并记录原因 | 只有进程内 mutex；无 flock/LockFileEx/CreateMutex 等实现（全仓 Go 检索未见） | **缺失**；cron+systemd+profile 同时生效会重复上线、重复执行任务、放大噪声 |
| 触发冲突/退避抖动 | 只安装一种主机制，或按优先级互斥；随机抖动/最大重试 | 默认 `persistTask` 调用 `persist.Methods()` 的所有方法；cron 固定 5 分钟、`@reboot`；systemd `Restart=always` 固定 10 秒 | **部分/缺失**；重启风暴、重复进程、显眼的活动模式 |
| 身份连续性 | 持久化参数固定 `--agent-id`/实例名，重启后同一身份回归 | 未指定 `-agent-id` 时每次随机生成；持久化不会自动补 | **缺失**；重启后 C2 记录成新 Agent，实验归因断裂 |
| 配置/秘密传递 | 秘密文件 0600、DPAPI/凭据存储、或每代短期嵌入；unit 中仅引用 | `persistPayload` 只有 Args，不暴露 `Options.Env`；C2 token 若要持久化通常只能参数或嵌入 | **不足**；token 出现在 `ps`/unit/cron 或二进制里；轮换困难 |
| 安装收据与事务 | 生成安装 ID + 记录所有文件/注册表项/服务/原始值；失败回滚；卸载只删自己拥有的对象 | 各方法独立安装；`persistTask` 只要有一个成功即 ok；无 receipt、无 rollback | **缺失**；部分安装难清理，卸载可能删同名但非本工具的配置 |
| 卸载/清理 | 停服务/任务，禁用触发，精确还原被改文件，删除投放物与临时文件，校验残留 | 各方法有 Uninstall/Status；不删二进制/loader 临时文件/staging；不处理运行中进程 | **部分**；实验室快照外的环境可能留残留；无法给出“已清理”证明 |
| 启动后自检 | 重启后验证持久化入口存在、可执行、hash 正确、同一身份重连；失败自动回退 | 没有端到端重启恢复测试/自检 | **缺失**；无法证明“失陷后重启恢复” |
| 平台差异 | Linux no root 的用户方法较稳；Windows 需管理员/服务/任务策略 | Windows `schtasks /RL HIGHEST` 未提权可能失败；systemd user unit 需 linger 才会在无登录时运行；rc.local 常未启用 | 文档/验收需明确前提，不可写“全部稳定” |

### 6.4 设计建议

1. **先做 Path Preflight 与单实例锁，再谈新增方法。** 没有这两项，增加持久化种类只会制造更多竞态和失效配置。
2. **持久化只引用稳定、可信、可验证的镜像。** 建议把“已签名、被验证的持久镜像”作为独立 install 步骤：复制到操作者允许的目录、校验 SHA-256/Ed25519、 chmod 0700、fsync 目录，然后持久化该路径。对 memfd/临时文件启动的 Agent，`persist_install` 应返回明确错误（如 `ERR_PERSIST_EPHEMERAL_EXECUTABLE`）或要求显式 `binary` + 校验，而不是静默写入无效路径。
3. **单一主机制 + 退避。** 实验默认只选一个方法（例如 systemd 或 Run key），其他方法需显式列出；`RestartSec` 增加抖动，cron 周期不要固定 5 分钟全量并发。减少噪声同时提高诊断性。
4. **持久化收据。** 记录 install ID、generation、binary hash、方法、写入路径、原始文件哈希/备份位置（不存秘密）、时间与操作者；卸载按收据逆序处理，重复执行幂等。Systemd unit 用独立文件，profile/rc.local 用完整标记块；`ld.so.preload` 若未来实现必须按原始字节保存并精确还原。
5. **可选扩展优先级**：若目标是提高实验覆盖，先做 `systemd timer`（可控触发时间）与 Windows `Service`（稳定重启）；WMI event subscription 与 `ld.so.preload` 可作高阶高噪声模块，但必须显式 opt-in、仅在一次性 VM、默认关闭。不要默认安装全部方法。
6. **验收不止“文件写成功”**：在隔离 VM 做“reboot → 同 agent ID 重连 → 心跳稳定 → 卸载 → 再重启后无残留”的闭环；同时用 auditd/Sysmon/Autoruns 确认可观测。现有单元测试用 temp root 是好的，但需要与真实 VM 测试互补。

---

## 7. 检测面与蓝队视角

### 7.1 分层遥测

| 层 | 可观测数据 | 对本文技术的例子 | 主要限制 |
|---|---|---|---|
| 静态文件/制品 | 文件 hash、PE/ELF 头、section/overlay、strings、熵、签名、Go build info | `ALPK2` 魔数、异常尾部 overlay、Go 构建信息、stripped 符号 | 加密内容直到解密前不可见；随机外层轻易改变 hash；单一熵阈值误报高 |
| 进程/执行 | auditd/eBPF `execve`、命令行/argv、父进程、cwd、UID、exe 路径 | `/proc/self/fd/N`、`/memfd:`、已删除 exe、loader 父进程、Windows 随机 `%TEMP%` PE | 名称/argv 可伪造；容器/命名空间；短命进程需高吞吐采集 |
| 内存/映射 | `/proc/pid/maps`/`smaps`、EDR 内存扫描、内核页表/模块完整性 | memfd 可执行映射、匿名 RX/RWX、映像与磁盘不一致、私有 RX | 内存扫描有性能/时序限制；可加密/混淆；需避开正常 JIT/运行时映射误报 |
| 内核/运行时 | auditd、eBPF/kprobe、fanotify、LSM；Windows ETW-TI、Sysmon、内核回调 | memfd_create/exec 序列、进程创建/远程线程/进程访问、注册表/服务变更 | 传感器覆盖/性能；用户态 ETW/AMSI 可被干扰；需多源交叉 |
| 持久化/配置基线 | systemd units、cron、shell 启动文件、SSH keys、Run key、任务、服务、WMI 仓库 | 新 unit、`@reboot`、Startup `.cmd`、WMI consumer、`ld.so.preload` | 变更频繁的正常运维；需基线/白名单/审批关联 |
| 网络 | TLS 元数据、连接周期、目的地址、证书 pin/SNI、代理/DNS | 规律心跳、固定非标准端口、自签/固定 pin 的 TLS、异常出站 | 端到端加密内容不可见；C2 可多层代理；仅网络无法可靠识别 |
| 身份/资产/供应链 | 制品签名与 provenance、构建系统日志、发布者、镜像/包完整性 | Ed25519 manifest、generation 链、构建机凭据使用、artifact 替换 | 若构建/签名系统本身失陷，签名成为“可信地签了恶意物”；需强隔离与最小权限 |

### 7.2 YARA / capa / 检测工程思路

- **YARA**（[文档](https://yara.readthedocs.io/en/latest/)）适合：识别已知 loader/packer 的格式特征、PDB/构建路径、独特字符串、节/overlay 结构、文件大小与熵规则组合。对本项目，规则应只作为**回归夹具**：例如“ELF 文件 + 明文 `ALPK2` 容器魔数 + stub/尾部结构”可高置信识别当前未进一步变形的打包产物；内存 dump 中可搜索解密后的阶段/字符串。但规则对随机 salt/nonce/pad 不敏感、对换名/加密/新格式易失效；必须与版本管理、误报样本集一起维护。
- **capa**（[capa](https://github.com/mandiant/capa)、[capa-rules](https://github.com/mandiant/capa-rules)）：把已反汇编/IR 中的 API、字符串、常量组合映射到 ATT&CK/能力。对未解包的加密负载，静态 capa 通常只能看到 stub（crypto/exec/temp file 能力）；要先在隔离环境中解包/导出内存镜像再分析。capa 规则以 YAML 表达能力组合，适合把“memfd 创建→写入→exec”“创建进程/映射写入”等能力形成可审计的描述，但不等同于完整内存取证。
- **示例检测假设（非生产规则，仅说明结构）**：

```yara
rule lab_alpk_v2_container_marker
{
    meta:
        author = "atomic-lab defensive research"
        note = "regression fixture only; tune before any operational use"
    strings:
        $elf = { 7F 45 4C 46 }
        $magic = "ALPK2" ascii
    condition:
        $elf at 0 and $magic
}
```

该规则只验证当前实现的公开格式特征，**不会**覆盖 v3/重命名/编译期混淆后的变体；它故意不作为通用检测能力声明。

- **Sysmon**（[文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)）：事件 1 进程创建（含命令行/父进程/哈希）、7 映像加载、8 CreateRemoteThread、10 ProcessAccess、11 FileCreate、12/13 注册表、19/20/21 WMI、22 DNS、25 ProcessTampering 等，是 Windows 持久化/注入/临时 PE 的基础素材。**注意**：这些事件需要正确配置/部署，且事件本身并不能区分合法管理工具与攻击；要结合上下文与基线。
- **Linux**：auditd 规则（如 execve、memfd_create、文件写入）与 eBPF/Falco/Tetragon（[Falco](https://falco.org/)、[Tetragon](https://tetragon.io/)）可补足静态 Go 程序没有 libc 调用的问题；重点在 syscall/exec/file/网络层。审计规则要限制采集面，避免性能与日志洪泛。
- **内存/磁盘取证**：Volatility 3 等工具或 EDR 内存扫描可看进程映像、映射与网络端点；但采样时点、加密、反取证会影响结论；单次内存扫描阴性不能证明“无文件”。

### 7.3 检测逃逸趋势与限制

1. **hash 时代进一步后退**：随机 padding、按代重打包、合法构建/签名和频繁小改动使“精确样本 hash 黑名单”越来越弱。防御转向行为、内存/调用链、基线、签名/provenance 和攻击路径阻断。
2. **重心从文件转向内存与“合法二进制”**：memfd、临时文件、合法进程宿主/回调、脚本/LOLBins 等减少“独特磁盘文件”的信号；但产生新的内存/进程/网络遥测。检测方需要内核/运行时层观测，而不是只看文件系统。
3. **加密与延迟压缩可观测窗口**：加密负载保护静态内容，但运行时要解密/映射/执行；检测方通过内存权限、映射、线程/回调、调用栈与时机分析抓取；攻击者则通过延迟、反调试、睡眠混淆降低捕获概率。这是成本更高的对抗，双方都不保证“必然可见”。
4. **检测并非无限**：全量内存扫描成本高；内核传感器可能被更高权限篡改；加密网络流量内容不可见；云/容器命名空间隐藏部分 procfs；快速短命进程可能逃过低频采样。蓝队需做**传感器覆盖差距评估**与多源关联，而不是追求单一“银弹”。
5. **本 lab 的合理 KPI**：每代构建的 provenance 可验证率、打包/加载的成功率与兼容性、重启恢复成功率、卸载残留数、检测基准的召回/误报与可解释性、平均分析时间。**不以“绕过某个 AV 的成功率”作为自动进化回路的奖励**；那既难复现，也会把工程引向不可审计的优化。

---

## 8. Atomic-Lab 能力矩阵

状态：**已有** = 当前源码实现且行为与描述基本一致；**部分** = 有相关能力但字段/覆盖/可靠性不足；**缺失** = 当前源码未实现或仅有描述；**N/A/不适用** = 不建议在本技术栈实现。

| # | 能力 | 状态 | 当前证据/边界 | 主要缺口与优先级 |
|---:|---|---|---|---|
| 1 | full/core 构建 profile 与多架构交叉编译 | 已有 | `atomiccore` tag；`build-all.ps1 -Matrix`；构建报告仅部分架构实机验证 | 未验证架构不能进入自动适应度；R2 |
| 2 | 构建期 C2/enroll/pin 注入 | 已有 | `cmd/agent/main.go:25-32`；脚本 `-X` | secret-at-rest；无 per-build 身份注入；R2/R3 |
| 3 | per-build version/agent-id/build 标识注入 | 部分 | 有 `-version` 与随机 agent-id，但 version 是 const、agent-id 无编译期前缀 | 需 `defaultVersion/defaultAgentIDPrefix/defaultBuildID`；R2 |
| 4 | 受控 genotype → 实际二进制 builder | 部分（仅 dry-run） | `internal/evolution/genotype.go`、`manifest.go`、`engine.go:24`；候选仅 3 模板 | 无构建/签名/投递；R2 |
| 5 | 签名构建 provenance manifest | 缺失 | `artifacts.Entry` 只覆盖固定字段；evolution manifest 是 dry-run 元数据 | R1 |
| 6 | 不可变、按内容/代际区分 artifact | 缺失 | `Put` 按 ID 覆盖，文件 0644 | R1 |
| 7 | `-trimpath` / `-s -w` | 已有 | 构建脚本；仅减小信息暴露 | 不隐藏 build info/字符串；保持 |
| 8 | 源码级等价变形 / 运行时自我变体 | 缺失 | 无源码改写/自修改引擎 | 高成本；不作为 MVP；R10 仅研究 |
| 9 | Go 标识符/字面量混淆 | 缺失 | 未引入 garble 等 | Stage 2 受控实验；R8 |
| 10 | LLVM 指令/控制流混淆 | N/A | 当前为 Go gc 工具链，未接 LLVM | 换工具链成本过高；不纳入默认 |
| 11 | 加密容器 + 密钥派生 | 已有 | scrypt^14/8/1 + AES-256-GCM + 随机 salt/nonce | 保留；压缩/格式升级非优先 |
| 12 | 随机 pad/tail、掩码 trailer | 已有 | `BundlePadded`；`pad` 0..1MiB，`tail` 0..4096B | `-pad` 默认 0；外层随机≠语义多态；R3 |
| 13 | stub 绑定与 AEAD 整体性 | 已有 | AAD=65B v2 header；`EncryptForStub`；常量时间比较 | 尾部不签；后续 v3 需域版本化；R1/R3 |
| 14 | 每次构建不同 stub/loader 形态 | 缺失 | 仅 `-X main.defaultName` 之类字符串；核心 stub 不变 | 高成本低收益；R3 可做轻量身份，非多态 |
| 15 | 受控密钥源、轮换、key ID | 缺失 | env/argv/嵌入，无 key ID/托管 | R3 |
| 16 | Linux memfd + seals + `/proc/self/fd` exec | 已有 | `run_linux.go:38-58` | 内核策略兼容需测；R3/R10 |
| 17 | `execveat(AT_EMPTY_PATH)` | 缺失 | 仅 `/proc/self/fd` 路径 | 可做兼容性备选，不等于隐蔽；R3 可选 |
| 18 | Linux unlinked temp fallback | 已有 | `run_linux.go:59-83`，前缀 `.name-*` | 前缀可预测；清理/测试；R3 |
| 19 | Windows 临时 PE 执行 | 已有（落盘） | `run_windows.go:16-29`；子进程存活期间文件在 | 命名/生命周期/父进程残留；R3 |
| 20 | Windows 注入/hollowing/反射 DLL/APC/CLR/callback | 缺失 | 无相应代码 | 高成本高噪声；R10 研究，不入默认 |
| 21 | Linux 调试器/VM/沙箱探针 | 已有（基础） | `probes_linux.go:55-169` | 关键词弱、无时间/硬件；R6 |
| 22 | Windows 调试器/VM/沙箱探针 | 已有（基础） | `probes_windows.go:43-181` | API 级、`msft` 过宽；R6 |
| 23 | Evasion 评分/置信度/可注入测试 | 缺失 | `Inspect` 二值 OR；测试只断言非空 | R6 |
| 24 | Sleep 混淆、callstack spoof、直接 syscall、AMSI/ETW 绕过 | 缺失 | 无实现 | 超出 MVP；只在蓝队/研究范围评估 |
| 25 | Linux 持久化方法（8 种） | 已有 | cron/systemd/rclocal/profile/userunit/xdg/sshkey/usercron | 默认方法多、部分依赖发行版；R4/R5/R7 |
| 26 | Windows 持久化方法（3 种） | 已有 | Run/schtask/startup | 缺 service/WMI；R7 |
| 27 | 单实例锁 | 缺失 | 全仓无跨进程锁 | 重复实例风险；R4 |
| 28 | 持久化路径合法性/持久性检查 | 缺失 | 默认 `os.Executable()` | memfd/temp 路径失效；R4 |
| 29 | 持久化安装收据/事务/统一卸载 | 部分/缺失 | 方法级 Uninstall/Status；任务级无收据；部分成功即 ok | R5 |
| 30 | 重启后身份连续性与自检 | 缺失 | 随机 agent-id；无 reboot 自检闭环 | R4/R5 验收 |
| 31 | 离线 YARA/capa 检测回归 | 已有（基础） | `scripts/detect-bench.ps1`；缺失工具 skipped | 未入构建门禁；R9 |
| 32 | 动态检测基准（auditd/Sysmon/内存） | 缺失 | 只有静态离线脚本 | R9；需 VM 夹具 |

---

## 9. 下一步 Top 10 可落地改进

评级口径：**收益** H/M/L（对研究质量、可追溯性、可靠性和防御评估的价值）；**成本** S ≤ 约 1–2 人日、M 约 3–8 人日、L > 8 人日或需要新工具链/长期维护；**风险** S 低（修改局部、可回滚）、M（会影响兼容性/检测面或有中等误用风险）、H（破坏性/高检测噪声/需强治理）。人日为粗估，实施前应按本仓库实际 CI 成本复核。

### 9.1 汇总表

| 排名 | 改进 | 收益 | 成本 | 风险 | 阶段 |
|---:|---|---|---|---|---|
| 1 | 构建 provenance manifest + 不可变 artifact | H | M | L | Phase 1 |
| 2 | 白名单 builder：genotype + build_nonce + per-build 身份 | H | M | L | Phase 1 |
| 3 | Packer/Loader 参数策略、密钥接口与 Windows 生命周期修正 | M | M | M | Phase 1 |
| 4 | 稳定路径 preflight + 单实例锁 | H | M | L | Phase 1 |
| 5 | 收据化卸载/回滚/残留清理（不含日志擦除） | H | M | M | Phase 1 |
| 6 | Evasion Report v2 + 可注入探针测试 | M | S | L | Phase 1 |
| 7 | 持久化扩展（timer/service/ld.so.preload 等）仅显式 opt-in | M | M | H | Phase 2 |
| 8 | Go 字面量/标识符混淆（garble 等）受控 spike | M | M | H | Phase 2 |
| 9 | 静态 + 动态检测回归接入变种流水线 | H | M | L | Phase 1/2 |
| 10 | 高级 loader 研究（in-process ELF / Windows 注入变体） | M | L | H | Stage 3（不默认） |

### 9.2 逐项设计

#### R1. 构建 provenance manifest + 不可变 artifact（H/M/L）

- **目标**：把“这份二进制是谁、从哪代、用何输入、如何打包、由哪个密钥签的”变成可验证事实，而不是把版本号当装饰。
- **建议落点**：新增 `internal/buildmanifest`（或扩展 `internal/artifacts`，但建议域分离，避免破坏已上线 v2 验签）；`cmd/evolution` / 新 `cmd/variant-build` 产出；`internal/c2-tool` 增加只读校验/展示。不要修改现有 artifact v2 的签名语义；新增 `atomic.build.manifest/v1` 和 `atomic-artifact-v3` 域。
- **接口建议**：

```go
type PackagingInfo struct {
    Kind        string // raw | alpk2 | future...
    PackerVer   string
    OuterSHA256 string
    PadBytes    int
    TailBytes   int
    StubSHA256  string
    KeyID       string // 标识，不是密钥
}

type BuildManifest struct {
    Schema, ArtifactID, GenerationID, ParentGenerationID string
    SourceCommit, Toolchain, BuildNonce                    string
    GOOS, GOARCH, BuildTags, VersionSuffix, AgentIDPrefix string
    Packaging    PackagingInfo
    ArtifactSHA256 string
    Size         int64
    CreatedAt    time.Time
    SignerKeyID  string
}

func SignBuildManifest(priv ed25519.PrivateKey, m BuildManifest) ([]byte, error)
func VerifyBuildManifest(pub ed25519.PublicKey, data []byte) (BuildManifest, error)
```

- **要求**：规范化 JSON（字段顺序/空值规则固定）；签名域分离且覆盖**所有**字段；manifest 禁止包含 token、passphrase、私钥；`BuildNonce` 可为公开随机值，但不能当密钥；artifact 存为不可变（ID 含 generation 或内容哈希，存在即拒绝覆盖）；文件权限至少 0600（当前 0644 对含 secret 的 bootstrap 产物偏宽）。保留 `existing Entry` 读取兼容。
- **测试/验收**：单元测试逐字段篡改（ID/SHA/size/builder/nonce/packaging/parent）验签必须失败；未知字段/截断/尾随 JSON 拒绝；同 ID 不同字节拒绝覆盖；跨代同输入但不同 nonce 不得复用 artifact ID；manifest 与 blob 读取时都校验 SHA-256；缺失 manifest 的旧 artifact 进入兼容读取但要标记 legacy。

#### R2. 白名单 builder：genotype + build_nonce + per-build 身份（H/M/L）

- **目标**：让 `internal/evolution` 从“计划元数据”变成可执行、可复现、可归因的构建器；**只做构建级变异**，不接受任意源码、任意 shell、任意 ldflags。
- **建议落点**：`internal/evolution/build.go`（或 `internal/buildgen` 独立包，避免把执行与状态机耦合）；`cmd/evolution` 新子命令；`cmd/agent/main.go` 增加专用构建期变量：

```go
var (
    defaultVersion         string // 注入到 -version 默认值
    defaultAgentIDPrefix   string // 非空时生成 "<prefix><random>"，用于代际归因
    defaultBuildID         string // 可选，仅标识
)
```

- **接口建议**：`type Builder interface { Build(ctx context.Context, req BuildRequest) (BuildResult, error) }`；`BuildRequest{Genotype Genotype, BuildNonce []byte, OutputDir string}`；`BuildResult{InnerSHA256, Size, Version, BuildInfo}`。初期限定 `linux/amd64`、full/core、raw；其他架构/打包作为后续显式扩展。当前 genotype schema 是封闭字段；若新增字段，升级到 `v2` 或把 nonce 留在 builder 请求/manifest，避免悄悄破坏旧解码。
- **身份派生**：从随机 128-bit nonce 用域分离哈希派生 generation/build/agent prefix；不把 nonce 放入密钥角色。注入的 `version` 至少由 generation id + nonce 短摘要构成；`agentIDPrefix` 采用校验过的允许字符集（例如已有 pattern 的扩展）。
- **构建环境**：受控 GOROOT/toolchain 版本、`GOTOOLCHAIN=local`（若可用）、`GOFLAGS`、`CGO_ENABLED=0`、`GOMODCACHE` 只读、断网/无 secret 环境；显式 `-trimpath -buildvcs=false -ldflags "-s -w -X main.defaultVersion=... -X main.defaultAgentIDPrefix=... -X main.defaultBuildID=..."`；不要拼接未经校验的字符串到 ldflags。保留源码 commit 与 toolchain 作为外部 manifest 字段。
- **测试/验收**：同输入重复构建（若工具链确定性成立）两次 hash 一致；仅 nonce 改变时 version/agent prefix 与 hash 变化；恶意/越界字段（tag 注入、ldflags 注入、非 linux/amd64、未知 JSON 键）拒绝；产物 `go version -m` 符合预期且**不包含任何秘密**；builder 不能读取 C2 token 之外的任意 host secret（最好只接收 secret-store 引用，由单独 materializer 注入短期凭据）；生成的版本串能被 C2 记录并用于分析；测试在干净目录运行并清理临时文件。

#### R3. Packer/Loader 参数策略、密钥接口与 Windows 生命周期修正（M/M/M）

- **目标**：保留已验证的 AEAD 容器，减少“随机性只是表层”的误读；让打包参数可记录、可复现测试、密钥使用可审计；把 Windows loader 能力描述与清理修到真实。
- **建议落点**：`internal/pack/pack.go`；`cmd/packer/main.go`；`cmd/loader/main.go`、`run_linux.go`、`run_windows.go`；构建/文档。
- **接口/行为建议**：
  - 增加 `pack.Options{KDF: v2固定或版本化参数, PadMin, PadMax, TailMin, TailMax int, Rand io.Reader}`；生产默认 `crypto/rand`，范围默认可配置（例如 pad 的随机范围不依赖操作者总传 0）。测试可注入确定性 reader，但 CLI **不要暴露“弱随机 seed”生产模式**；若提供测试 seed，必须编译标签隔离/明确 lab-only。
  - `cmd/packer` 输出（或由上层 builder 生成）一个非秘密的 `PackRecord`：源 payload hash、stub hash、容器格式版本、pad/tail 实际字节数、输出 hash、key ID；该记录纳入 R1 manifest，而不是只打印一行 stdout。
  - 容器魔数/格式并非必须本轮改；若发现 `ALPK2` 固定魔数带来实验室检测对照价值，保留它并在检测基准中显式记录“这是已知特征”。真正提升需要新格式（v3）时另立 RFC/测试，不与本轮混做。
  - **KeySource**：建议新增接口 `type KeySource interface { Load() ([]byte, string, error) }`，支持文件描述符/管道/受保护 secret-store；`--alpk-key`/`ALPK_KEY` 保留为 lab-only 兼容但输出警告；嵌入 key 仅允许显式 `-allow-embedded-lab-key` 构建/打包开关并强制标记。loader 读取后尽早清除 env（`unsetenv` 对自身环境有限，至少不再传给子进程；已在 `filterPackEnv` 做子进程过滤）、关闭 key fd；尽量不在 `argv` 传密钥。记录 key ID 而非 key 值。
  - Linux：保留 memfd+seals 主路线；测试 `MFD_CLOEXEC`/seals、`vm.memfd_noexec`/`MFD_EXEC` 兼容；把 fallback 前缀缩到受控 tmp 子目录/随机名，失败时清理；评估 `execveat` 作为无需 procfs 的 fallback（可选，需内核矩阵）。
  - Windows：短期最小修正是**修正文档与清理**：说明 PE 落盘、loader 作为父进程存活；在 loader 正常返回路径清理 temp；处理异常退出遗留的过期 `.exe`（仅在自有目录、按前缀+年龄+可选 hash 匹配，避免误删）；不要继续用 `svchost-` 伪装名作为安全卖点。中期再评估用受控目录 + Delete-on-close/Job Object 等合法生命周期手段，不能宣称无文件。
- **测试/验收**：20 次打包外层 hash 全不同，解密后内层 hash 恒等于输入；篡改任意 header/ciphertext/stub 被拒绝；错误 key 被拒绝；无 key/空 key/低熵 key 被拒绝；manifest 中无秘密；Linux 在普通内核/禁用 memfd/限制 seccomp 的回退路径上可启动；Windows 正常退出/强杀 loader 的遗留被记录并按规则清理；测试只使用 lab key/临时目录。

#### R4. 稳定路径 preflight + 单实例锁（H/M/L）

- **目标**：修复“重启恢复必失败”和重复实例两个可靠性缺陷；这两项与隐蔽无关，但直接决定实验结果可信度。
- **建议落点**：`internal/persist/preflight.go`（或 `internal/agent` 下的路径检查）；`internal/agent/lock_linux.go`、`lock_windows.go`、`lock_other.go`；`cmd/agent/main.go` 与 `persistTask`。
- **接口/行为建议**：
  - `ValidatePersistentExecutable(path string) error`：解析 symlink/真实路径；拒绝 `/proc/*`、包含 `/memfd:`、带 `(deleted)`、`os.TempDir()` 下的临时执行文件、不可执行/非普通文件；允许操作者显式提供已部署到稳定目录且 hash 已验签的路径；在 `persist_install` 的 `Binary==""` 路径默认调用。
  - 持久化身份：`persistPayload` 增加可选 `instance`/`agent_id`，安装时若缺省，提示必须在 Args 中固定 `--agent-id` 或在构建期注入 stable prefix；不要偷偷用随机值写 unit。
  - 单实例锁：`AcquireInstanceLock(instanceID string) (release func(), err error)`；Linux 用 `flock` 在 `/run/user/<uid>/atomic-lab/` 或 `$XDG_RUNTIME_DIR`（无则安全 tmpfallback）；Windows 用当前用户/会话的命名互斥量或锁定文件；锁 key 由显式 `instance` 或稳定的 generation/agent prefix 确定，**不能仅由当前二进制 hash 决定**（否则升级会产生并存旧实例）。第二实例应快速失败并返回清晰错误或退出码，不抢锁、不删锁文件。
  - 锁只解决单机单用户；不同用户/命名空间各自实例属于预期，应在报告中标注。
- **测试/验收**：Linux 并发启动 2 个 helper，恰 1 个执行任务/持锁，另一个退出；进程被 SIGKILL 后锁自动释放；Windows mutex 对应测试；持久化从 memfd 启动时 `persist_install` 返回 `ERR_PERSIST_EPHEMERAL_EXECUTABLE`；显式稳定 binary + 固定 agent ID 的 VM 重启后 C2 看到同一 ID。

#### R5. 收据化卸载/回滚/残留清理（H/M/M）

- **目标**：让“卸载”从删几条配置升级为可证明的生命周期操作；与 `evasion_clean` 的日志擦除完全不同，不建议混入自动动作。
- **建议落点**：`internal/agent/uninstall.go` 或 `internal/lifecycle`；`internal/persist` 增加 receipt 结构；`cmd/c2-tool`/C2 task 暴露 dry-run/确认；`cmd/loader` 清理 hook。
- **接口/行为建议**：安装时生成随机 `install_id`，在受保护状态目录写 `receipt.json`（0600，内容不含密钥），记录 generation、binary hash、方法、目标路径、原始文件备份/原始哈希、创建者、时间；所有修改必须幂等并带 install_id/marker。卸载按收据逆序：先停任务/禁用 unit、再删持久化项、再恢复原始配置、删除本安装拥有的二进制/临时 staging、最后清理 receipt；**默认保留日志与系统审计**，只清本工具自产文件。若某步失败，保留收据并返回部分完成与剩余项，支持重试。禁止根据用户输入任意路径删除；只删 receipt 指向且通过路径/所有权校验的对象。
- **测试/验收**：临时 root 下安装 → status 全量 → 卸载 → 文件/注册表模拟项回到基线；重复卸载幂等；不存在项记为 absent 而非错误；安装中途失败可回滚或给出残留清单；同名非本工具配置不被删；运行中 Windows exe 的清理用延迟/重启后 helper 完成（或明确记录需人工），不能假装删掉。

#### R6. Evasion Report v2 + 可注入探针测试（M/S/L）

- **目标**：让反分析结果可解释、可复现、可比较；只读观察，不做自动 gate。
- **建议落点**：`internal/evasion/evasion.go`、`probes_linux.go`、`probes_windows.go`、`evasion_test.go`；`postexploit.go` 的 `evasion_check` 输出保持兼容或带 schema 版本。
- **接口建议**：`type Check struct { ID, Category, Name string; Detected bool; Confidence float64; Weight int; Evidence string; Error string; ElapsedMS int64 }`；`Report` 增加 `Schema`、`RiskScore`、`EnvironmentClass`、`MissingProbes`，保留旧字段并明确 deprecated/兼容期。探针依赖接口 `type ProbeEnv interface { ReadFile, Stat, Environ, ProcEntries, Registry... }` 或按平台拆小接口，测试传 fake；真实环境用默认实现。可加探针：uptime/时钟差、CPU/RAM/磁盘 class、父进程链、启动时间、解释器/命令行、容器运行时类型；敏感用户活动探针只在显式 lab 选择项启用。
- **测试/验收**：golden fixtures 覆盖“裸机、云 VM、容器、被调试、分析工具存在、读取失败”；同一 fixture 输出确定；无单个弱探针直接导致 `Suspicious` 的单元测试；缺失/权限错误进入 `Error/MissingProbes` 而不静默当作未命中；`evasion_check` 仍不改变执行流程。

#### R7. 持久化扩展仅显式 opt-in（M/M/H）

- **目标**：补齐高价值研究面（Linux timer、Windows service/WMI、`ld.so.preload` 等）而不把默认实验变成噪声/残留制造机。
- **建议落点**：`internal/persist/timer.go`（Linux），`persist_windows.go` 的 service 实现（调用 SCM 或受控 `sc.exe`，需管理员、显式参数），`internal/persist/preload_linux.go`（若做）与对应 Uninstall/Status；`persistTask` 明确默认只用 `defaultMethods()` 的稳定子集，扩展方法只能 payload 显式列出。
- **约束**：systemd timer 需要独立 unit 名与钩子，启用/禁用需可回滚；Windows service 要使用 SCM API/明确二进制路径/启动类型并记录 7045；WMI subscription 必须保存原始对象并在卸载时精确删除自己创建的 filter/consumer/binding；`ld.so.preload` 是高危全局劫持，仅一次性 VM、默认关闭、需原文件备份与精确还原；不得默认全量安装。
- **测试/验收**：每个新方法都有 temp-root/fake 后端单测；默认 `persist_install` 不调用扩展方法；只有显式 opt-in + lab 配置才真实注册；快照 VM 上测重启恢复与卸载；审计日志能看到对应事件；失败不破坏原配置。

#### R8. Go 混淆受控 spike（M/M/H）

- **目标**：验证“字面量/标识符混淆是否值得引入”，不是立即把 garble 放进默认构建。
- **建议落点**：独立脚本/分支或 `scripts/experiment-garble.ps1`；`internal/pack` 不动；构建 manifest 记录 tool 名/版本/hash/seed 摘要。仅对少量白名单包/构建启用 `-literals`/`-seed` 等。
- **测试/验收**：固定版本；构建成功且核心功能（注册、心跳、任务、pack/loader、持久化、update 验签）回归全绿；记录体积、启动时延、内存、panic/stack 可读性、reflect/json 相关行为；`go version -m`/strings 仍泄漏信息要记录；与 baseline 做静态检测对照（R9）。若任一关键功能不稳定或维护成本超预算，结论应为“不纳入默认”，不得为了规避检测牺牲正确性。LLVM 路线不在此 spike（需另立换工具链项目）。

#### R9. 检测回归接入变种流水线（H/M/L）

- **目标**：让每代变体都有可追溯的静态/动态检测记录，避免“只报成功不报可检测面”。
- **建议落点**：扩展现有 `scripts/detect-bench.ps1`（保留离线 skip 语义）；新增 `scripts/variant-bench.ps1`/`internal/validation`（或由 CI 包装）；产物旁生成 `detection-report.json` 并纳入 manifest/hash 引用；动态部分在隔离 Linux/Windows VM 中由测试夹具采集（auditd/进程/内存、Sysmon/ETW 视许可与工具可用性）。检测规则仅使用自有 lab YARA/capa-rules，不引入对真实 malware 的依赖。
- **测试/验收**：已知打包样本命中预期规则；原始样本作为阴性对照；缺失工具明确 `skipped`，不得把 skipped 当“未被检测”；报告记录工具版本/规则集 hash/时间/目标环境；artifact 被修改后旧报告失效；CI 中不向公网发送样本，不自动把“检测率最低”作为发布决策。动态基准先做“可观测性清单”（看到了哪些事件）+ 手工复核，再谈自动评分。

#### R10. 高级 loader 研究（M/L/H，Stage 3，不默认）

- **目标**：仅作为隔离实验室的可行性研究，明确回答“是否值得继续”，而不是为了能力清单硬塞进产品。
- **候选与判断门槛**：Linux `execveat`（低成本、可作兼容性改进）优先于 in-process ELF loader（高复杂度、与 Go runtime 强冲突）；Windows 仅选一种做深度 PoC（如反射 DLL 或 callstack/回调类研究），不同时铺开 hollowing/doppelgänging/CLR/Module Stomping。研究必须在独立分支、独立构建 tag、无自动投递、一次性 VM 快照中进行。
- **验收**：写清威胁模型/检测对照/失败模式/版本兼容；至少在一个受控 VM 上稳定运行并给出完整遥测证据；若不能稳定或无法定义清理/回滚，应停止而不是并入默认。**本阶段不进入 MVP，也不修改默认取证/日志策略。**

---

## 10. 分阶段路线图与“自我变种”MVP

### 10.1 MVP 的精确定义

MVP 名称建议：**受控构建型变种工厂（Controlled Build-Variant Factory）**。它只改变三类“公开、非秘密、可审计”的基因：

1. **身份基因**：`build_nonce` 派生的 `generation`、`version_suffix`、`agent-id prefix`、可选 `build_id`；用于归因与区分制品，不用于加密。
2. **构建基因**：当前白名单内的 `full/core`、`heartbeat_seconds`、`log_level`；初始只允许 `linux/amd64`、`raw`。后续能否加入打包由单独开关控制。
3. **包装基因**：是否 `alpk2` 打包；pad/tail 范围；loader stub 的编译期名称（仅从安全字符集派生）。不改变源码、不改机器码、不做运行时自修改。

MVP **不是**：自动生成新漏洞利用、自动变异源码、在线热替换运行中 Agent、用杀软结果自动选择“最免杀”变种、自动擦除日志或自动投递到真实目标。上述均保持关闭或明确禁止。

### 10.2 数据流（设计）

```text
operator-approved Genotype (internal/evolution)
        + fresh BuildNonce (128-bit,非秘密)
        + whitelist/policy (R2)
                 |
                 v
        Builder (sanitized env, pinned toolchain, temp dir)
                 |
                 +--> raw: inner ELF --sha256--+
                 |                              |
                 +--> optional pack: ALPK2 -----+--> outer SHA256
                                  |                  |
                         PackRecord/keyID            v
                                   +------> BuildManifest (R1, Ed25519)
                                                       |
                                                       v
                                     immutable artifact store (拒绝同 ID 覆盖)
                                                       |
                                     detect-bench / VM telemetry (R9)
                                                       |
                                     operator review -> C2 artifact_id
```

### 10.3 Phase 1：MVP（建议 8–12 人日，单人粗估）

| 工作包 | 内容 | 交付物 | 退出条件 |
|---|---|---|---|
| M1 Provenance | R1 的 manifest 签名、不可变 artifact、兼容旧 Entry | `internal/buildmanifest`、artifact v3 入口、c2-tool 校验命令 | 逐字段篡改验签失败；同 ID 覆盖被拒绝；manifest 不含秘密 |
| M2 Builder | R2 的 linux/amd64 白名单 builder；新增 `defaultVersion/defaultAgentIDPrefix` | `internal/evolution/build.go`（或 buildgen）、cmd 子命令、构建日志 | 3 个 genotype × 2 nonce = 6 个产物全部可验证；同输入复现性按实测记录；注入字段越界拒绝 |
| M3 Pack/Loader | R3 最小集：pad/tail 范围、PackRecord、密钥文件描述符/secret-store、Windows 文档与清理 | pack.Options、packer 参数、loader key 读取、Windows 正常退出清理 | 20 次外层 hash 唯一、解密内层 hash 一致；错误 key/stub/密文被拒；Windows 临时文件生命周期在 VM 中记录 |
| M4 Recovery | R4 路径 preflight + 单实例锁 + 固定身份参数 | `internal/persist` preflight、agent lock、cmd 参数 | 从 memfd 安装持久化被拒；稳定二进制重启后同 agent ID 重连；双实例并发恰一个存活 |
| M5 Cleanup | R5 收据、幂等卸载、临时/二进制/ staging 残留清理（不擦日志） | uninstall/lifecycle 任务、receipt schema | 临时 root 与 VM 上卸载后 owned 残留为 0；重复卸载幂等；部分失败可恢复 |
| M6 Evidence | R6 Report v2 最小集 + R9 静态 detect-bench 接入 | evasion 报告 schema、探针 fixture、detection.json | 6 类环境 fixture 通过；缺失工具显示 skipped 不算通过；产物 hash 与报告绑定 |

**Phase 1 明确不做**：garble、LLVM、自修改、Windows 注入、`ld.so.preload`、WMI、用户活动检测、实际日志擦除自动化。Phase 1 的核心成功标准是“可归因、可验证、可回滚”，不是“绕过检测率”。

### 10.4 Phase 2：受控增强（建议 8–15 人日，按结果裁剪）

- R7：只在显式白名单和一次性 VM 中增加 `systemd timer`、Windows Service；WMI/`ld.so.preload` 作为更后面的高噪声实验，不默认暴露。
- R8：固定版本 garble 的 `-literals`/seed spike；对功能、性能、反射/错误行为、检测对照形成 go/no-go 报告；不通过则不合并。
- R9 动态部分：在 Linux VM（auditd/eBPF/进程/内存）与 Windows VM（Sysmon/ETW 视可用性）采集与产物的对应关系；先人工复核，再谈自动评分。
- R3 后续：`execveat` 备选、`MFD_EXEC`/内核策略兼容矩阵、密钥轮换/key ID、容器与无 systemd 环境的降级路径。
- 退出条件：每项新能力有 opt-in 开关、可回滚、检测对照记录；任何导致宿主残留/重复实例/秘密泄漏的改动不得进入默认构建。

### 10.5 Stage 3：研究性 loader（不设固定工期，独立分支）

- 仅评估 R10；优先 `execveat` 这类低风险兼容性改进；in-process ELF loader 与 Windows 注入类技术需单独立项，带有明确的检测对抗、稳定性、清理与法律/实验治理评估。
- 任何原型都不得默认启用、不得自动投递、不得进入 `build-all.ps1` 的默认产物矩阵；若无法稳定/清理/复现，应记录为“不采用”。
- 结论可能是“成本大于收益，不继续”，这应被视为成功的研究产出。

### 10.6 MVP 验收清单

1. 每个 artifact 同时具有：不可变 ID、构建 manifest、Ed25519 签名、artifact SHA-256、父代/基因信息；篡改任一字节或字段在读取/验证时失败。
2. 同一 `(source, toolchain, profile, nonce)` 的重复构建 hash 一致（需在目标构建机实测）；仅更换 nonce 时 version/agent prefix 与 hash 不同；任何注入字段通过白名单校验。
3. 打包 20 次：外层 hash 全部不同，内层解密字节 hash 恒等于源 payload；错误 key、错误 stub、GCM 篡改均失败；Pad/tail/KeyID 写入 PackRecord，而非仅打印。
4. Linux VM：原生 ELF → packed→memfd、packed→fallback、临时禁用 memfd/受限 seccomp 三种路径均可解释；auditd/eBPF 记录 exec、`/proc` 可观察信息；不以“ps 看不到”作为不可检测证据。
5. Windows VM（若范围包含）：正常退出后临时 PE 被清理；强杀/异常退出遗留被检测并按受控策略处理；报告不写“无文件”。
6. 重启恢复：从稳定且 hash 已验签的二进制安装持久化 → VM reboot → 仅一个实例、同一 agent ID、C2 心跳正常；从 memfd/临时路径安装则明确拒绝。
7. 卸载：仅移除本安装 receipt 拥有的项目、恢复被改文件、删除本工具产物；重复执行幂等；系统日志与审计基线不被默认清除。
8. Evasion Report v2：fixtures 覆盖裸机/云 VM/容器/被调试/分析工具存在/读取失败；无单一弱探针直接决定 `Suspicious`；`evasion_check` 不改变执行流程。
9. 检测回归：已知 packed 样本与原始样本有对照结果；capa/YARA 缺失为 skipped；工具版本、规则 hash、产物 hash、环境记录完整。
10. 默认回归：`gofmt`、`go vet`、相关包 `go test -count=1` 全通过；无默认开启的高风险能力；无 token/key 出现在 manifest、日志或文档。

---

## 11. 限制、风险与非目标

- 本报告是静态阅读与公开资料研究，不替代 VM 实测；尤其是内核/系统调用兼容、Windows 版本差异、EDR 行为、Go 运行时与 memfd 的交互都必须实测。
- 不承诺“免杀”；任何依赖特定杀软版本的结果都会过时。外层随机化的收益仅限于增加 hash 级区分，不能替代行为/内存/供应链检测。
- 不将 eviction/anti-forensics 的破坏性动作自动放进变种流水线：日志清理、时间戳修改、ransom/stealer/stress 等继续要求显式后渗透开关与根目录限制；本期不改变默认。
- 不实现内核 rootkit、eBPF 隐藏、LKM、固件持久化、真实目标投递、真实 C2 访问、商业 AV/EDR 的具体绕过代码。Stage 3 研究也必须停留隔离 lab。
- 公开仓库引用只证明技术形态与工程先例；不复制其代码，不保证其安全性/许可/当前维护状态。所有链接和日期见下节。

---

## 12. 参考来源

> 访问日期：2027-01-01。ATT&CK 链接为公开技术页；同一技术族只列代表条目，以免重复。源码行号见 §2 各表。

### 12.1 分类、攻击技术与检测策略

- MITRE ATT&CK：[T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)、[T1027.002 Software Packing](https://attack.mitre.org/techniques/T1027/002/)、[T1027.007 Dynamic API Resolution](https://attack.mitre.org/techniques/T1027/007/)、[T1027.013 Encrypted/Encoded File](https://attack.mitre.org/techniques/T1027/013/)、[T1027.014 Polymorphic Code](https://attack.mitre.org/techniques/T1027/014/)。
- Reflective loading / injection：[T1620 Reflective Code Loading](https://attack.mitre.org/techniques/T1620/)、[T1055 Process Injection](https://attack.mitre.org/techniques/T1055/)、[T1055.001 DLL Injection](https://attack.mitre.org/techniques/T1055/001/)、[T1055.004 APC](https://attack.mitre.org/techniques/T1055/004/)、[T1055.012 Process Hollowing](https://attack.mitre.org/techniques/T1055/012/)、[T1055.013 Process Doppelgänging](https://attack.mitre.org/techniques/T1055/013/)。
- Anti-analysis：[T1622 Debugger Evasion](https://attack.mitre.org/techniques/T1622/)、[T1106 Native API](https://attack.mitre.org/techniques/T1106/)、[T1497 Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/)、[T1497.001 System Checks](https://attack.mitre.org/techniques/T1497/001/)、[T1497.003 Time Based Checks](https://attack.mitre.org/techniques/T1497/003/)。
- Persistence：[T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)、[T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/)、[T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)、[T1546.003 WMI Event Subscription](https://attack.mitre.org/techniques/T1546/003/)、[T1543.002 Systemd Service](https://attack.mitre.org/techniques/T1543/002/)、[T1053.003 Cron](https://attack.mitre.org/techniques/T1053/003/)、[T1546.004 Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/)、[T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/)、[T1574.006 Dynamic Linker Hijacking](https://attack.mitre.org/techniques/T1574/006/)。
- 代码签名与信誉：[T1553.002 Code Signing](https://attack.mitre.org/techniques/T1553/002/)；Detect 策略：[T1027.014 DET0324](https://attack.mitre.org/versions/v20/detectionstrategies/DET0324/)（仅作检测思路参考）。

### 12.2 Go、编译器与二进制格式

- Go 官方：[cmd/go](https://pkg.go.dev/cmd/go)、[cmd/link（含 -X 语义）](https://pkg.go.dev/cmd/link)、[debug/buildinfo](https://pkg.go.dev/debug/buildinfo)、[garble](https://pkg.go.dev/mvdan.cc/garble)。
- LLVM：[LLVM Passes](https://llvm.org/docs/Passes.html)、[Obfuscator-LLVM](https://github.com/obfuscator-llvm/obfuscator)、[Pluto-Obfuscator](https://github.com/bluesadi/Pluto-Obfuscator)、[Hikari](https://github.com/HikariObfuscator/Hikari)。
- 格式与打包：[UPX](https://github.com/upx/upx)、[LIEF](https://lief.re/)、[Microsoft PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)、[System V ELF ABI](https://refspecs.linuxfoundation.org/elf/elf.pdf)。

### 12.3 Linux/Windows loader、系统调用与反分析公开研究

- Linux 官方手册：[memfd_create(2)](https://man7.org/linux/man-pages/man2/memfd_create.2.html)、[execveat(2)](https://man7.org/linux/man-pages/man2/execveat.2.html)、[dlopen(3)](https://man7.org/linux/man-pages/man3/dlopen.3.html)、[ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)、[proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html)、[Yama LSM](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)、[IMA](https://docs.kernel.org/security/ima.html)。
- 公开 ELF loader/crypter 形态：[memrun](https://github.com/guitmz/memrun)、[hARMless](https://github.com/litemars/hARMless)、[rPack](https://github.com/NeKroFR/rPack)、[bincrypter](https://github.com/hackerschoice/bincrypter)。
- Windows 注入公开条目：[Early Bird（Cyberbit）](https://www.cyberbit.com/endpoint-security/new-early-bird-code-injection-technique-discovered/)、[transacted_hollowing](https://github.com/hasherezade/transacted_hollowing)、[process_doppelganging](https://github.com/hasherezade/process_doppelganging)、[herpaderping](https://github.com/jxy-s/herpaderping)、[ReflectiveDLLInjection](https://github.com/stephenfewer/ReflectiveDLLInjection)。
- Anti-analysis 公开工具/研究：[al-khaser](https://github.com/LordNoteworthy/al-khaser)、[Pafish](https://github.com/a0rtega/pafish)、[HellsGate](https://github.com/am0nsec/HellsGate)、[Ekko](https://github.com/Cracked5pider/Ekko)、[Hunt-Sleeping-Beacons](https://github.com/thefLink/Hunt-Sleeping-Beacons)。

### 12.4 持久化、遥测与检测工程

- Linux/Windows 官方：[cron(8)](https://man7.org/linux/man-pages/man8/cron.8.html)、[systemd.service(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)、[ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html)、[sshd_config(5)](https://man7.org/linux/man-pages/man5/sshd_config.5.html)、[Bash Startup Files](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html)、[Run/RunOnce registry](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)、[schtasks](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks)。
- 检测框架/项目：[PANIX](https://github.com/Aegrah/PANIX)、[Elastic Security Labs: Linux Persistence](https://security-labs.elastic.co/security-labs/the-grand-finale-on-linux-persistence)、[YARA 文档](https://yara.readthedocs.io/en/latest/)、[capa](https://github.com/mandiant/capa)、[capa-rules](https://github.com/mandiant/capa-rules)、[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)、[Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)、[Falco](https://falco.org/)、[Tetragon](https://tetragon.io/)、[AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal)、[ETW](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing)、[auditd(8)](https://man7.org/linux/man-pages/man8/auditd.8.html)。

### 12.5 本仓库直接依据

- `research/RESEARCH-EVOLUTION.md`、`ANALYSIS.md`、`README.md`、`CHANGELOG.md`、`docs/research/GITHUB-LOADER-EVASION.md`。
- 代码：`internal/pack/pack.go`、`cmd/packer/main.go`、`cmd/loader/*`、`internal/evasion/*`、`internal/agent/postexploit.go`、`internal/persist/*`、`internal/artifacts/artifacts.go`、`internal/agent/update.go`、`internal/evolution/*`、`cmd/agent/main.go`、`internal/agent/agent.go`、`scripts/build-all.ps1`、`scripts/build-bootstrapped-agent.ps1`、`scripts/detect-bench.ps1`。

---

## 13. 最终结论（Top 5）

1. **现有“变种”主要是包装层随机性与手工 ldflags/profile 差异，不是多态引擎。** 随机 salt/nonce/pad/tail 与外层 hash 唯一性有工程价值，但不能作为免杀或语义多样性的证据；真正可复现的变种首先需要签名的构建 provenance。
2. **最快的自我变种 MVP 是“构建型变种工厂”：genotype + build_nonce → 每代不同但可归因的身份/profile → 签 manifest → 不可变 artifact → 检测回归。** 不碰源码改写、不碰运行时自修改、不自动按 AV 结果进化；当前 `internal/evolution` 的 dry-run 原型是良好起点，但尚无实际 builder。
3. **Linux memfd loader 是本项目最成熟、最值得保留的高级加载能力；Windows 仍是临时文件落盘。** 前者要正确记录 `/proc`/audit/eBPF 可观测面与内核兼容性，后者必须如实标注并在生命周期/清理上补齐，不能称“无文件”。
4. **持久化的下一优先级不是增加更多手法，而是修复可靠性与单实例：** memfd/临时路径不能作为持久化的 `os.Executable()`；当前无跨进程锁、无收据化卸载、无重启后端到端验证。先做路径 preflight、flock/命名互斥量、固定身份、receipt 和幂等清理。
5. **检测应转向行为、内存/调用链、基线与 provenance；** 外层哈希随机化会继续让纯哈希查杀贬值，但加密/内存技术仍留下映射、进程、文件生命周期与持久化痕迹。蓝队与实验设计都应把“可观测性清单”和“误报矩阵”作为一等产物，而不是把“免杀成功率”当唯一指标。

> 文档结束。本文未包含任何实验室凭据、密钥、token；所有建议仅为隔离实验室的研究与防御评估，不表示已在真实环境验证。
