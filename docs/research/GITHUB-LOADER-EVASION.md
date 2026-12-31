# GitHub 调研：Linux/IoT 加载器、投递器、持久化与防御规避

> 调研日期：2026-12-31 · 范围：ELF loader / dropper / in-memory execution / packer / persistence / rootkit / anti-analysis
> 明确排除：完整 botnet CNC、纯 DDoS 攻击仓库（由其他调研负责）。Mirai 仅取 loader / DLR / bot 的加载与规避部分。
> 本文只读取仓库页面、README 与 GitHub 元数据，**未下载或执行任何第三方代码**；所有"如何工作"的描述来自 README/仓库描述，未逐行读源码的地方已注明。

## 0. 关键结论

1. **内存执行已从 PoC 走向工程化打包器**。2018 年的 `memrun` 是 memfd + 改 argv[0] 的 100 行级 PoC；2025–2026 年的 `hARMless`、`rPack`、`bincrypter` 已具备"加密容器 + 多态 stub + 反分析 + 自删除"的完整流水线。但它们的作者自己承认：`hARMless` 的密钥内嵌在产物里，GCM 只做完整性校验而非保密性；"多数 loader 结构仍可被静态分析识别" [3]。
2. **持久化是数量与检测对抗的主战场**。`PANIX` 单仓库覆盖 87 种 Linux 持久化手法，并为每一种提供配对的 `setup_*/revert_*` [9]，可作为 Atomic-Lab `internal/persist` 的"能力地图"与"检测用例库"；Atomic-Lab 目前实现 11 种（Linux 8 + Windows 3），覆盖了最主流的 cron/systemd/rc.local/profile/xdg/sshkey/runkey/schtask/startup。
3. **Mirai 栈的价值不在"多强"，而在其规避手法已成检测基线**：无 libc 的 syscall-only DLR（1–2 KB）、`dvrHelper` 落盘 + HTTP `GET /bins/mirai.<arch>`、bot 自删除、禁用 `/dev/watchdog`、`SIGTRAP` 反 gdb、argv[0]/`comm` 随机化、竞争进程清理、XOR 字符串表 [8]。这些手法在 Atomic-Lab 的 `mirai/` 实验版中大多保留，且已经做了回环默认、白名单 fail-closed、长度/上限校验等硬化 [docs/MIRAI-LAB-EDITION.md]。
4. **Atomic-Lab 现有实现是"正确的骨架 + 若干可验证的缺口"**：`internal/pack` 的 AES-256-GCM + scrypt + memfd 方向正确，但 trailer 明文泄漏容器长度与偏移、memfd 未加 seal、密钥经环境变量继承给 payload、argv[0] 未伪装；`internal/evasion` 的 `Masquerade` 只改了 Go 的 `os.Args` 切片（很可能没有改写 `/proc/self/cmdline` 背后的 argv 内存），现有测试也只断言了 `os.Args[0]`；`internal/persist` 的 `stripBlock` 在缺少结束标记时会删到文件末尾、`uninstallProfile` 把文件权限硬编码回 0644。这些都应列入 P0/P1（见 §5）。
5. **许可证现实**：16 个目录仓库中 5 个无许可证（`memfd_elf`、`LinuxShellcodeOrELFRunner`、`bincrypter`、`rPack`、`libprocesshider`），2 个许可为 GitHub `NOASSERTION/Other`（`Diamorphine`、`upx`），`Mirai-Source-Code` 是泄露源码（GPL-3.0 仅为镜像标注）。**无许可证的仓库只能借鉴思路，不能复制代码**；Mirai 只作检测/对照参考。

## 1. 方法与边界

### 1.1 方法

- **检索词**（`web_search`，2026-12-31）：`site:github.com memfd shellcode loader Linux ELF`、`ELF crypter packer linux loader`、`linux persistence rootkit`、`mirai loader source dlr telnet`、`anti-debug anti-VM Linux ELF`、`Linux timestomp log wiping`、`linux process masquerade argv prctl`、`ELF injector ptrace`、`multi-arch dropper`、`IoT firmware persistence` 等，约 20 组。
- **元数据核实**：优先 `https://api.github.com/repos/<owner>/<repo>`（未认证 REST，2026-12-31 当日），取得 `stargazers_count / language / created_at / pushed_at / archived / license.spdx_id / fork`（例如 [22]）。请求约 20 次后触发匿名限流（HTTP 403），其余仓库改用 `img.shields.io/github/{stars,last-commit,languages/top}/...json` 徽章数据（带缓存，可能有延迟）或 README/仓库描述，**均在目录中逐项标注来源**。
- **内容核实**：读取 `raw.githubusercontent.com/.../README.md` 或仓库首页描述；未能读取源文件的仓库只写"README 声称"。
- **本地对照**：先读 Atomic-Lab 源码 `internal/pack`、`cmd/loader`、`cmd/packer`、`internal/persist`、`internal/evasion`、`mirai/loader`、`mirai/dlr`、`mirai/mirai/bot`、`docs/MIRAI-LAB-EDITION.md`，报告中的行号均指当前工作树。

### 1.2 标注约定

| 标注 | 含义 |
|---|---|
| [API] | 2026-12-31 经 GitHub REST API 直接核实（stars/language/pushed/license/archived） |
| [徽章] | 经 shields.io 徽章核实（缓存数据，可能滞后） |
| [描述] | 仅来自仓库 description / 搜索摘要，未独立核实 |
| [未核实] | 任何数字或行为都未验证，不应引用为事实 |

### 1.3 合法安全工具 vs 恶意代码

README 的免责声明（"for authorized testing only"）**不能**作为分类依据——`bincrypter`、`Diamorphine`、`azazel` 都有类似措辞。本报告按"仓库定位 + 能力组合 + 是否面向真实设备/数据 + 可逆性"三分：

- **A. 明确合法/防御性工程工具**：`UPX`（通用可执行压缩器，可 `-d` 解包，官方发行版）[7]；`PANIX`（README 自述面向 detection engineering，被 Elastic Security Labs 的 Linux 持久化检测系列文章引用，所有模块带 revert）[9]；`DynastyPersist`（CTF/审计定位的持久化脚本）[10]。
- **B. 双重用途红队/研究 PoC**：`memrun`、`hARMless`、`rPack`、`bincrypter`、`memfd_elf`、`LinuxShellcodeOrELFRunner`、`SandMan`、`azazel`、`libprocesshider`、`Diamorphine`、`blackpill`、`TL-WR841N`。这些仓库的能力组合本身即攻击原语；在隔离 VM/实验室里可用于验证检测规则，但**不应进入生产主机或对第三方设备使用**。
- **C. 真实恶意软件源码/泄露样本**：`jgamblin/Mirai-Source-Code`（已 archived，description 明言 "Leaked Mirai Source Code for Research/IoC Development Purposes"）[8]。Atomic-Lab 自己的 `mirai/` 即基于该快照改造。

另外需要区分**"原语"与"完整恶意软件"**：单个 memfd loader 或 LD_PRELOAD hider 是原语；当仓库同时提供 loader + 持久化 + rootkit + 杀安全软件（Mirai bot 的 `killer.c`）时，它就是完整恶意软件生态。本次目录**不含**任何带 CNC/攻击模块的完整 botnet（Mirai 只作为 loader/DLR/bot 规避手法的对照源）。

## 2. 仓库目录（16 个）

| # | 仓库 | 语言 | Stars | 最近 push | 许可 | 类别 | 平台/架构 | 核实 |
|---|---|---|---|---|---|---|---|---|
| 1 | [guitmz/memrun](https://github.com/guitmz/memrun) | Assembly (Go 工具) | 178 | 2021-10-06 | MIT | ELF 内存执行 | Linux x86_64 | [API] |
| 2 | [kinokopio/memfd_elf](https://github.com/kinokopio/memfd_elf) | C | 7 | 2025-12-15 | 无 | memfd 下载执行器 | Linux | [API] |
| 3 | [litemars/hARMless](https://github.com/litemars/hARMless) | C | 62 | 2026-11-21 | MIT | ELF packer/loader | Linux ARM64 / x86-64 | [API] |
| 4 | [tanc7/LinuxShellcodeOrELFRunner](https://github.com/tanc7/LinuxShellcodeOrELFRunner) | C | 5 | 2025-09-22 | 无 | shellcode/ELF runner | Linux | [API] |
| 5 | [hackerschoice/bincrypter](https://github.com/hackerschoice/bincrypter) | Shell | 470 | 2026-04-11 | 无 | 运行时 crypter | ELF 通用（x86_64/aarch64/arm6/mips） | [API] |
| 6 | [NeKroFR/rPack](https://github.com/NeKroFR/rPack) | Rust | 4 | 2026-12-20 | 无 | ELF packer + 反分析 | Linux x86-64 | [API] |
| 7 | [upx/upx](https://github.com/upx/upx) | C++ | 18108 | 2026-12-29 | Other (UPX 自带) | 通用打包器（基线） | ELF/PE/Mach-O 多架构 | [API] |
| 8 | [jgamblin/Mirai-Source-Code](https://github.com/jgamblin/Mirai-Source-Code) | C | 9616 | 2025-10-16（archived） | GPL-3.0（镜像标注） | Telnet loader + DLR + bot | Linux IoT 多架构 | [API] |
| 9 | [Aegrah/PANIX](https://github.com/Aegrah/PANIX) | Shell | 960 | 12 月（年份未显示） | 未核实 | Linux 持久化框架 | Linux（Debian/Ubuntu/RHEL/CentOS 等） | [徽章]+README |
| 10 | [Trevohack/DynastyPersist](https://github.com/Trevohack/DynastyPersist) | Shell 93.5% | 161 | 2025-09 | 未核实 | Linux 持久化工具 | Linux | [徽章] |
| 11 | [adamhlt/TL-WR841N](https://github.com/adamhlt/TL-WR841N) | 未核实 | 42 | 11 月（年份未显示） | 未核实 | IoT 固件后门/持久化 | MIPS 路由器（TL-WR841N） | [徽章]+README 摘要 |
| 12 | [chokepoint/azazel](https://github.com/chokepoint/azazel) | C | 814 | 2024-03-07 | GPL-2.0 | LD_PRELOAD rootkit | Linux（glibc） | [API] |
| 13 | [m0nad/Diamorphine](https://github.com/m0nad/Diamorphine) | C | 2530 | 2026-11-03 | Other | LKM rootkit | Linux 2.6.x–7.x，x86/x86_64，ARM/ARM64 | [API] |
| 14 | [gianlucaborello/libprocesshider](https://github.com/gianlucaborello/libprocesshider) | C | 1137 | 2019-08-02 | 无 | LD_PRELOAD 进程隐藏 | Linux（glibc） | [API] |
| 15 | [shard77/blackpill](https://github.com/shard77/blackpill) | Rust | 338 | 2026-02-27（archived） | GPL-3.0 | 内核 rootkit（eBPF/hypervisor） | Linux（x86-64，需 VT-x/SVM） | [API] |
| 16 | [sha-420/SandMan](https://github.com/sha-420/SandMan) | Go | 0 | 2025-02 | 未核实 | 沙箱/VM 检测与规避 | Linux/Windows（Go） | [徽章]+README |

> 说明：`magisterquis/hARMless` 是 fork（0★，parent=`litemars/hARMless`）[API]，不计入目录，引用时用上游。

### 2.1 内存执行与加载器

**1. guitmz/memrun** — 最小可用的"从内存运行 ELF 并指定进程名"工具。README/描述：Small tool to run ELF binaries from memory with a given process name。工作方式：把目标 ELF 读入内存 → `memfd_create` → 写入 → 以用户指定的 `argv[0]` 执行 `/proc/self/fd/<fd>`；典型用途是红队演示"无落盘执行 + 进程名伪装"。依赖：Go 工具链、Linux memfd（3.17+）。成熟度：2018 年创建、2021 年后停止更新，178★/32 fork [API]；代码量小、思路清晰，但无加密/完整性/反分析，只能作为教学基线 [1]。

**2. kinokopio/memfd_elf** — 2025-12 新建的 C 项目。描述："Linux fileless execution framework that downloads and executes ELF binaries in memory using memfd_create(), featuring self-deletion and process spoofing" [API]。即"下载 → memfd 执行 → 自删除 → 进程名伪装"的完整链。依赖：Linux 3.17+、C 编译器。成熟度：7★/2 fork、创建 9 天后停更、无许可证；README 未能拉取，具体实现细节 [未核实]。价值：证明 2025 年后新出现的 PoC 已把"自删除 + 伪装"作为默认配置，检测侧不能只盯 `/tmp` 落盘 [2]。

**3. litemars/hARMless** — 目前公开资料里设计最完整的 ELF packer/loader（ARM64 + x86-64，MIT，62★/23 fork，2026-11 仍在更新）[API]。README 细节：
- **加密**：AES-256-GCM，每次输出用 OpenSSL `RAND_bytes` 生成新 256-bit key + 96-bit IV，80 字节 `HARMGCM1` 头；**密钥内嵌在产物中**，作者明确写明这只是 payload 认证/损坏检测，不是发布者签名 [3]。
- **执行后端**：`inplace`（直接在进程内映射 `PT_LOAD` 段和解释器、修正 auxv、清 TLS、走原始栈跳转，**不调用 memfd/io_uring/`/proc/self/fd`/第二次 execve**）；`memfd`（write / mmap / io_uring 三种拷贝路径）；`auto` 先 inplace 后 memfd。README 自述 inplace 不会重置凭据、信号、namespace、seccomp 状态——这是其与真 execve 的关键差异，也是检测/稳定性缺口的来源。
- **多态**：每次 stubgen 生成随机 magic、256 字节随机 filler、0–4095 字节随机 padding、重编码 syscall 表（XOR key 每次不同）、随机进程名编码、76 字节头 OTP 盲化、512 字节执行代码变异、清洗 `.symtab/.strtab` 并清零 section header。
- **规避细节**：`setrlimit(RLIMIT_CORE, 0)` 抑制 core dump；三遍覆写（0/1/random）清内存；`PR_SET_NAME` 用内核风格随机名；可选 `SELF_DELETE=1` 自删启动器；默认动态链接 OpenSSL `libcrypto`，`STATIC=1` 仅配合 memfd。
- **依赖/成熟度**：gcc/clang + make + OpenSSL ≥1.0.1 开发包 + pkg-config；交叉编译需对应工具链。作者自评"defeats exact-file hash matching…most of the loader remains structurally recognizable to deeper static analysis"。**这是研究/红队工具，不是可靠的安全产品** [3]。

**4. tanc7/LinuxShellcodeOrELFRunner** — 小型 C PoC，"Runs both shellcode and ELFs (.text and full ELFs) entirely in memory" [API]。README 摘要显示其 `memfd_loader` 采用 Adam Cornelissen 的"第一级 loader 完整加载第二级 ELF"方案，并给出用 `xxd -p`/`grep -abo '7f454c46'` 验证内嵌 ELF 头的步骤 [4]。依赖：Linux、C 编译器。成熟度：5★、2025-09 后停更、无许可证；代码量很小（仓库 16 KB）。价值：证明"完整的 userland ELF loader"已是被复制的公开模板，但其可维护性与跨架构正确性 [未核实]。

### 2.2 Packer / Crypter / 混淆

**5. hackerschoice/bincrypter** — "A Linux Binary Runtime Crypter - in BASH!"（470★/64 fork，THC 组织，2025-03 创建，2026-04 更新）[API]。README 声称：加密 + 压缩任意 ELF 或 shell 脚本；**100% 内存执行、不落临时文件**；只依赖目标上的 `/bin/sh` + `perl` + `openssl`（LotL）；架构无关（x86_64/aarch64/arm6/mips）；同一二进制可二次/三次加密；可加密码（运行时提示输入）；`strings` 只见乱码；可选绑定目标机器（"Lock a binary to a target system"）。实际加密算法、压缩方式、是否用 memfd 执行——README 未写、本次未读源码 [未核实]。依赖：目标必须有 perl 与 openssl——这在 IoT 设备上非常罕见，既是优势也是高信号 [5]。

**6. NeKroFR/rPack** — Rust 编写的 Linux x86-64 ELF packer（4★/2 fork，2025-06 创建，2026-12-20 仍更新）[API]。描述："ELF Packer, providing security against static and dynamic analysis"。README 摘要：`rpack [--anti-vm] [--quiet] <input> <output>`，`--anti-vm` 开启生成的运行时中的反 VM/反调试检查（**默认关闭**）[6]。具体打包算法（压缩/加密/是否改 section）[未核实]。成熟度：极早期、社区很小、无许可证、无发布说明可查；适合作为"Rust 生态出现 ELF packer"的趋势观察 [6]。

**7. upx/upx** — 合法开源打包器（C++，18108★/1558 fork，2026-12-29 仍活跃）[API]。ELF/PE/Mach-O 多架构压缩壳：运行期 stub 解压原映像到内存后跳转。对防御方的意义：**它就是"最好检测的壳"**——`UPX!` 魔术、`UPX0/UPX1` section 名、`upx -d` 可直接还原，`strings` 可见。Atomic-Lab 用它做"打包 vs 未打包"的检测对照组最合适，不应把 UPX 当规避手段（Go 二进制经 UPX 后常因 TLS/goroutine 与 `PT_LOAD` 布局出问题，且高信号）[7]。

### 2.3 持久化与 IoT 固件

**8. jgamblin/Mirai-Source-Code** — 2016 Mirai 泄露源码镜像（C，9616★/3526 fork，2016-10 创建，2025-10-16 仅 README 更新，已 archived）[API]；Atomic-Lab 的 `mirai/` 建立在同一快照上（上游 commit `4889a6f…` 见 `docs/MIRAI-LAB-EDITION.md` §1）。与本次范围相关的三个组件：
- **loader**（`mirai/loader/src/`）：从 stdin 读 `ip:port user:pass arch`，为每个目标起状态机；用 busybox 的 `echo -e`（把 `dlr.<arch>` 转成 `\xNN` 十六进制回显写入）、`wget` 或 `tftp` 把 DLR/bot 送到目标，`chmod 777` 后执行，最后清理（`binary.c` 把 `bins/dlr.*` 编码为 hex 行；`server.c:547-548,631-657,720-735`）。loader 自身不做 HTTP 托管。
- **DLR**（`mirai/dlr/main.c`）：无 libc、全部 raw syscall 的 ~1–2 KB ELF；输出 `MIRAI\n` → 连 `MIRAI_LOADER_ADDR:PORT` → 发 `GET /bins/mirai.<arch> HTTP/1.0` → 只接受 HTTP 200 状态行（响应头上限 8192 字节）→ 写入当前目录 `dvrHelper`（`O_CREAT|O_TRUNC`，0777）→ 上限 16 MiB → 输出 `FIN\n` 后 `exit(5)`（exit code 即状态）。原版由 loader 随后执行 `./dvrHelper`。
- **bot**（`mirai/mirai/bot/`）：`unlink(argv[0])` 自删、`SIGTRAP`+`raise(SIGTRAP)` 反 gdb、打开 `/dev/watchdog` 并 `ioctl(0x80045704)` 禁用看门狗、`chdir("/")`、`fork`+`setsid`、关闭 stdio、`PR_SET_NAME` 随机 `comm` + argv[0] 随机化、单实例端口、`killer` 进程清理、字符串表 XOR。
成熟度：2016 年代码，现代内核/编译器上需大量修补（Atomic-Lab 已做 C99、musl、测试等改造）。**只作检测/教学对照** [8]。

**9. Aegrah/PANIX** — 当前最完整的 Linux 持久化框架：README（v3.0.0）列出 **87 种**技术，每种有 `setup_*.sh` 与 `revert_*.sh` 配对，`--revert all` 可整体回滚；按 root/user 标注权限；测试矩阵写 Debian 11/12、Ubuntu 22.04、RHEL 9、CentOS Stream 9/7（部分技术受限，如 Diamorphine 在 Ubuntu 22.04 不可用）[9]。覆盖范围（仅列与目录相关的代表项）：cron、at、systemd（service/timer/drop-in/path/socket/shutdown/sleep/generator/user environment generator）、rc.local、init.d、shell profile、XDG autostart、authorized_keys、SSHD AuthorizedKeysCommand、SSH rc、PAM、sudoers、sudo 插件、LD_PRELOAD、LD_AUDIT、glibc-hwcaps、NSS 模块、binfmt_misc（shadow SUID）、udev、modprobe / sysctl `kernel.modprobe`、tmpfiles.d、logrotate、dpkg/APT hooks、motd、Python `.pth`、`BASH_ENV`、Git hook、Vim 插件、initramfs、GRUB、LKM、eBPF tc 魔术包后门、ACPI 事件、CUPS、snmpd extend、tcp wrappers、containerd 逃逸容器等。统计：960★、Shell 100%、最近提交 12 月（年份未显示）[徽章]。许可 [未核实]。**这是防御方做检测规则的最佳用例库**（README 列出被 Elastic Security Labs 的 5 篇 "Linux Detection Engineering" 系列引用）[9]。

**10. Trevohack/DynastyPersist** — "A Linux persistence tool!"（Shell 93.5%，161★，最近提交 2025-09）[徽章]。搜索摘要列出的功能：cronjob 持久化、root 的 systemd service、修改既有 systemd service 以实现持久化等 [10]。成熟度/维护：[未核实]；定位为 CTF/审计脚本，规模远小于 PANIX，可作为"最小 systemd/cron 变体"参考。

**11. adamhlt/TL-WR841N** — "TL-WR841N Router Hardware Hacking - Reversing and Backdooring"（42★，最近提交 11 月〔年份未显示〕）[徽章]。搜索摘要：用 `vuln.py` 向重打包的 rootfs 注入漏洞/后门，且"idempotent and fully revertible"；具体包括 dropbear SSH（信任 `/root/.ssh/authorized_keys`，`--pubkey` 注入）、telnetd、netcat 反弹 shell、DNS 劫持、**cron 持久化**。这是"IoT 固件级持久化/后门"在 GitHub 上的典型公开实验：不是在运行时改设备，而是**改固件镜像后重刷**——检测面完全不同（固件完整性/签名、启动项、额外服务），运行期 agent 类工具（如 Atomic-Lab）不覆盖这一层 [11]。具体脚本细节 [未核实]。

### 2.4 Rootkit / 注入 / LD_PRELOAD

**12. chokepoint/azazel** — LD_PRELOAD 用户态 rootkit（基于 Jynx 技术，C，814★/180 fork，2014 年创建，2024-03 最后更新，GPL-2.0）[API]。README 功能清单：anti-debugging；规避 unhide/lsof/ps/ldd 检测；隐藏文件/目录/进程/远程连接/登录；PCAP hook 阻止本地抓包；两个 accept() 后门（Crypthook 加密版 + 明文版，均为完整 PTY）；PAM 后门（本地提权 + 远程入口）；按 PTY 清理 utmp/wtmp 记录 [12]。工作方式：`/etc/ld.so.preload`（或 `LD_PRELOAD`）加载其 `.so`，hook `readdir/readdir64`、`open/openat`、`unlink`、`stat` 等 libc 符号，把含关键字（如 `azazel`）的条目过滤掉。局限：对静态链接二进制、直接 syscall、非 glibc（musl/busybox）、容器内 `/proc` 遍历无效；现代 glibc 符号版本化与 64 位 ABI 需持续适配；`/etc/ld.so.preload` 本身是检测点。许可 GPL-2.0，可学习但属老代码 [12]。

**13. m0nad/Diamorphine** — 公开最知名的 Linux LKM rootkit 之一（C，2530★/491 fork，2013 年创建，2026-11 仍更新，许可 GitHub 标 Other）[API]。描述："LKM rootkit for Linux Kernels 2.6.x-7.x (x86/x86_64 and ARM/ARM64)"。功能（README 摘要）：`insmod diamorphine.ko` 加载；通过 hook `sys_call_table`/`getdents`、`kill` 等实现隐藏文件、隐藏进程、隐藏自身模块、给调用者提权；`kill -63` 等信号卸载。依赖：root、内核头文件、`CONFIG_MODULES`；现代发行版内核模块签名（`CONFIG_MODULE_SIG_FORCE`）、Secure Boot、lockdown 模式会直接阻止加载；跨内核版本的 struct 偏移/符号解析极易碎（需按版本维护）。检测：`/proc/modules` 与 `lsmod` 不一致、`/sys/module` 残留、`/proc/kallsyms` 被改、缺少签名模块加载记录、内核 taint。**仅限离线 VM 研究** [13]。

**14. gianlucaborello/libprocesshider** — 极简 LD_PRELOAD 进程隐藏器（C，1137★/318 fork，2014 年创建，2019-08 后停更，无许可证）[API]。README：把编译出的 `libprocesshider.so` 路径写入 `/etc/ld.so.preload`，hook `readdir()` 过滤指定进程名；对 `ps`/`top`/`ls /proc` 生效，对直接读 `/proc` 或静态工具无效；配套 sysdig 博客讲解原理。成熟度：仅适合作为最小教学样例；glibc 上 `readdir64`/`readdir64_r` 是否都覆盖 [未核实]；无许可证不得复用 [14]。

**15. shard77/blackpill** — Rust 内核态 rootkit PoC（338★/46 fork，2024-09 创建，2026-02 最后 push，**已 archived**，GPL-3.0）[API]。描述：使用自研 type-2 hypervisor + eBPF XDP/TC 程序的 Linux 内核 rootkit。搜索结果中的 README 片段显示其"persistence"目前只是用 `/bin/touch` 建测试文件来演示特权能力（占位实现），说明多数功能未完成。依赖：x86-64 硬件虚拟化（VMX/SVM）、内核模块/BPF 加载权限、特定内核版本。**已归档 + 占位功能**，只适合作为"eBPF/hypervisor 类 rootkit 趋势"参考，不适合作为可复用工程 [15]。

### 2.5 反分析

**16. sha-420/SandMan** — Go 编写、面向 Go 恶意软件的沙箱/VM 检测与规避库（0★，最近提交 2025-02；语言 Go 见 socket.dev 模块页）[徽章/描述]。README 称基于 ColdFire 与 VM-Detection 的工作做"打分"：通用检查 CPU、RAM、MAC 厂商、时间压缩；Linux 专门检查 DMI 表、内核 hypervisor 标志、`/proc/cpuinfo` hypervisor flag / User Mode Linux、设备树、内核模块中的 VM 工具；Windows 查注册表黑名单与设备树；Evasion 部分 README 被截断 [16]。成熟度：stars 为 0，未核实测试；但它是目录中唯一聚焦 **Go 生态**的 VM/沙箱检测库，正好可与 Atomic-Lab 的 Go `internal/evasion` 对照。

### 2.6 补充观察（未纳入主目录）

| 仓库 | 观察 | 核实 |
|---|---|---|
| [K0D3IN/R0DEV](https://github.com/K0D3IN/R0DEV) | C，0★，2026-07-05 创建，MIT；LD_PRELOAD rootkit：hook `fopen/read/kill` 隐藏进程/文件/连接，声称支持 ptrace 运行时注入，仅 glibc。 | [API] |
| [callrbx/elf-inject](https://github.com/callrbx/elf-inject) | ptrace 注入 `.so` 的 `dlinject` 类工具：单可执行文件、不调用 shell/gdb/外部 ELF 工具；要求同架构/位数/libc/mount namespace 且允许 trace。 | [描述] 未核实 |
| [9nickss/shellcode-runner](https://github.com/9nickss/shellcode-runner) | 3★[徽章]；memfd + mmap（rwx）fileless shellcode runner，多种策略。 | [徽章]+描述 |
| [voidr3aper-anon/ghost](https://github.com/voidr3aper-anon/ghost) | "GHOST" Linux 反取证脚本：日志粉碎、时间戳篡改、shell history 清理，分模式（含 "brutal"）。 | [描述] 未核实 |
| [gotr00t0day/Linux-Malware-Evasion-Techniques](https://github.com/gotr00t0day/Linux-Malware-Evasion-Techniques) | 文档型仓库：argv[0] 改写、`prctl(PR_SET_NAME)`、伪装成 `[kworker/0:1]`、父进程伪造等条目。 | [描述] 未核实 |
| [guitmz/ezuri](https://github.com/guitmz/ezuri) | Go 编写的 ELF crypter，被 bincrypter README 列为相关工作；本次未核实数据。 | [未核实] |

## 3. 技术深潜

### 3.1 ELF 内存执行的三条路线

| 路线 | 代表 | 机制 | 关键约束 |
|---|---|---|---|
| A. memfd + execve | `memrun`、`memfd_elf`、`cmd/loader`、`DLR`（落盘后 exec） | `memfd_create(name, flags)` → 写 ELF → `fchmod 0700` → `execve("/proc/self/fd/N", argv, envp)` | 内核 ≥3.17；`/proc` 必须挂载；seccomp 可能拦 `memfd_create`/`execveat`；可执行文件不能有 setuid 位；仍需经过内核 ELF loader（所以内核/审计/EDR 的 execve 钩子能看到路径 `/memfd:name (deleted)`） |
| B. in-process userland ELF loader | `hARMless` inplace、tanc7 runner 的 "full ELF loader" | 在进程内 `mmap` 各 `PT_LOAD`，加载 `PT_INTERP`（ld.so），修 auxv，清 TLS，跳到 `e_entry` | 不经过 execve、不落盘、`/proc/pid/exe` 仍是原 loader；但**不重置**凭据/信号/namespace/seccomp；对 static-PIE、ifunc、RELRO、glibc 内部状态极敏感；一个错误就是崩溃——hARMless 自己给出 inplace/memfd/auto 三后端正是因为这个不确定性 [3] |
| C. mmap RWX shellcode | `9nickss/shellcode-runner`、tanc7（shellcode 路径） | 读 shellcode 到匿名映射，`mprotect(PROT_READ|WRITE|EXEC)` 或 memfd+mmap 后 `call` 入口 | 匿名可写可执行映射是 EDR/PaX/SELinux `execmem`/lockdown 的首选告警；不恢复栈/寄存器易崩；32/64 位兼容性差 |

**ptrace 注入（路线 D）**：`callrbx/elf-inject`（dlinject 类）用 `PTRACE_ATTACH`/`PTRACE_GETREGS`/`PTRACE_POKETEXT` 在目标进程里调用 `dlopen` 或直接写 `.so` 并修 link_map；要求同 uid 或 `CAP_SYS_PTRACE`、Yama `ptrace_scope` 允许、同架构/libc/mount namespace；attach 期间 `TracerPid` 非零（可被目标自检发现）；对多线程进程要在正确线程停住，脆弱。它属于"进程注入"而非"加载器"，本次只作为技术对照。

**动态链接/`.so` 注入**（§3.2）则介于两者之间：只改"加载哪些库"，不改入口。

**检测信号与局限（内存执行）**：
- memfd 路线：`/proc/<pid>/exe` → `/memfd:name (deleted)`（空名时为 `/memfd: (deleted)`），`/proc/<pid>/maps` 中出现 `(deleted)` 的可执行映射；`/proc/<pid>/fd` 可见 memfd 符号链接；fanotify/inotify 抓不到落盘但 auditd `execve`/eBPF `sched_process_exec` 能看到 `/memfd:` 路径；内核 5.x+ 的 `execveat` 同理。
- 临时文件回退（如 `cmd/loader` 的 `/tmp/.alpk-*` + unlink）：落盘窗口极短但 `inotify`/fanotify/审计会记录 `open(O_CREAT)` 与 `unlink`；文件名前缀可被规则命中；tmp 挂载 `noexec` 时 `execve("/proc/self/fd/N")` 仍取决于 inode 所在挂载点（`noexec` 会失败）。
- in-process 路线：`/proc/pid/maps` 出现匿名 `r-xp` 区段且没有对应文件；`/proc/pid/exe` 与实际执行代码不符（可结合 `/proc/pid/maps` 的 `[anon]` 与 `smaps`）；但 EDR 若只做路径/文件哈希会完全漏掉。
- 局限：以上信号在容器、`hidepid=2`、受限 `/proc` 或用户命名空间里对普通用户不可见；内核 6.x 引入的 memfd 名称限制/密封并不阻止 execve。

### 3.2 动态链接技巧与 .so 注入

- **`LD_PRELOAD` 环境变量**：只影响被 exec 的子进程，对静态链接无效，setuid 二进制在 secure-execution 模式下忽略。优点：不改文件系统、可随单次命令注入（`LD_PRELOAD=/tmp/x.so someapp`）；缺点：进程启动后无法生效、`/proc/pid/environ` 可见、子进程继承导致"全家桶"可见。
- **`/etc/ld.so.preload`**：系统级、对几乎所有动态链接（含 setuid）进程生效，等于"持久化 + 注入"一体。检测：`cat /etc/ld.so.preload`、`stat` 该文件、检查 `.so` 是否被 dpkg/rpm 拥有、`ldd`/`LD_DEBUG=libs`、`/proc/pid/maps` 中非常规路径的库。局限：busybox 多为静态链接，IoT 上常常无效；musl 不支持 `ld.so.preload`（只认 `LD_PRELOAD`）。
- **`LD_AUDIT`、`glibc-hwcaps`、NSS 模块、PAM 模块**：PANIX 均列为持久化/劫持项（`--ld-audit`、`--hwcaps`、`--nss`、`--pam`）[9]。共同点是"把恶意库放进动态加载器/glibc 的搜索或回调链"，不依赖环境变量；检测面分别是 `ld.so.audit`? 实际是 `LD_AUDIT` 环境变量或 `/etc/ld.so.preload` 的 `audit`? 更准确：`LD_AUDIT` 可经 `/etc/environment`、profile、systemd `DefaultEnvironment=`、PAM 环境注入；hwcaps 通过 `/usr/lib/glibc-hwcaps/...` 目录（需 root、对 glibc 2.33+ 有效）；NSS 模块通过 `/etc/nsswitch.conf` + 放到库路径的 `libnss_*.so`。均需 root 或等价写权限，且对静态/非 glibc 程序无效。
- **直接 `.so` 注入（ptrace）**：见 §3.1，信号是短时 `TracerPid`、目标进程内存中出现新的可执行映射、`dlopen` 被调用；需要 `ptrace_scope` 与权限，且与 Yama 默认值（1=只能 trace 子进程，2=仅 CAP_SYS_PTRACE，3=禁止）强相关。

### 3.3 持久化

**Atomic-Lab 已实现的 11 种及位置**（`internal/persist/persist.go:62-72, 424-784`、`shellinit.go:14-209`、`userunit.go:15-103`、`persist_windows.go:18-98`、`startup_windows.go:43-83`）：

| 方法 | 位置 | 权限 | 备注 |
|---|---|---|---|
| `cron` | `/etc/cron.d/<name>`，`@reboot` + 周期 | root | 文件含 `atomic-lab:<name>` 注释与 SHELL/PATH 头 |
| `systemd` | `/etc/systemd/system/<name>.service` + `multi-user.target.wants/` 符号链接；`systemctl daemon-reload/enable` | root | `Restart=always`、`RestartSec=10`、`After=network-online.target` |
| `rclocal` | `/etc/rc.local` 中插入带标记块（在末尾 `exit 0` 之前） | root | 依赖发行版启用 rc-local 服务 |
| `profile` | `~/.bashrc`、`~/.profile`、`~/.zshrc`（有则改，无则建 `~/.profile`） | user | `nohup ... &`，登录/新 shell 时触发 |
| `userunit` | `~/.config/systemd/user/<name>.service` + `default.target.wants/`；`systemctl --user enable` | user | 无 root；需 user 会话/linger 才在无登录时运行 |
| `xdg` | `~/.config/autostart/<name>.desktop` | user | 图形会话登录触发 |
| `sshkey` | `/root/.ssh/authorized_keys`、`$HOME/.ssh/authorized_keys`（带标记块，0600） | root/user | 公钥行格式错误会被 sshd 跳过；安装前应校验公钥格式 |
| `usercron` | `crontab -l` 读出、去重、加块、`crontab -` 写回 | user | 测试用内存 fake |
| `runkey` (Win) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<name>` | user | 登录触发 |
| `schtask` (Win) | `schtasks /Create /SC ONLOGON /RL HIGHEST /F`，任务名 `AtomicLab-<name>` | user/admin | HIGHEST 在未提权时可能失败 |
| `startup` (Win) | `%APPDATA%\...\Startup\<name>.cmd`，内容 `start "" "<cmd>"` | user | 交互式登录触发 |

**PANIX 的 87 种手法给出的能力地图** [9] 可归纳为 6 族：
1. **调度/启动**：cron、at、systemd（service/timer/user/drop-in/generator/path/socket/shutdown/sleep）、rc.local、init.d、XDG、profile、`BASH_ENV`、`/etc/skel`。
2. **认证与访问**：authorized_keys、SSH rc、`AuthorizedKeysCommand`、PAM、sudoers、sudo 审计插件、passwd 注入、UID=0 后门用户、polkit。
3. **动态链接/运行时劫持**：`ld.so.preload`、LD_AUDIT、hwcaps、NSS、`binfmt_misc` shadow SUID、`kernel.modprobe`、udev、modprobe.d、tmpfiles.d。
4. **事件触发**：ACPI、CUPS、D-Bus、DHCP、dpkg/APT、fail2ban、git hook、logrotate、mail、motd、NetworkManager、needrestart、rsyslog omprog、SNMP extend、tcp wrappers、`core_pattern`、vim、gdb、less、tmux、inputrc、bash completion。
5. **内核/引导**：LKM、eBPF tc 魔术包、initramfs、GRUB、fstab mount helper。
6. **打包/容器/Web**：恶意 DPKG/RPM、恶意容器（nsenter 逃逸）、web shell、bind/reverse shell。

**检测信号**：
- 文件面：`/etc/crontab`、`/etc/cron.{d,hourly,daily,weekly,monthly}`、`/var/spool/cron/crontabs/*`、`/var/spool/at/*`、`/etc/systemd/system`、`/run/systemd/system`、`~/.config/systemd/user`、`/etc/rc.local`、`/etc/init.d`、`/etc/profile*`、`/etc/bash.bashrc`、`~/.bashrc`、`~/.profile`、`~/.zshrc`、`~/.config/autostart`、`~/.ssh/authorized_keys`、`/etc/ld.so.preload`、`/etc/ld.so.conf.d`、`/etc/sudoers.d`、`/etc/pam.d`、`/usr/lib/glibc-hwcaps`、`/usr/lib/security`、`/etc/nsswitch.conf`、`/etc/modprobe.d`、`/etc/modules-load.d`、`/etc/udev/rules.d`、`/etc/tmpfiles.d`、`/etc/update-motd.d`、`*.pth`、`/etc/environment`。
- 行为面：`systemctl list-timers --all`、`systemctl --user list-unit-files`、`atq`、`ss -lntp`、`sshd -T | grep authorizedkeyscommand`、`find / -xdev -newermt <基线> -type f`、`dpkg -V`/`rpm -Va`、`systemd-analyze verify`、auditd 对上述路径的 `watch`。
- 时效性：cron 一分钟级触发、`* * * * *` 很显眼；systemd `Restart=always`+`RestartSec=10` 的反复重启会产生可统计的 unit 状态抖动；仅改文件不 `daemon-reload` 的 systemd 持久化在重启前不生效（Atomic-Lab 会执行 `systemctl daemon-reload/enable`，但**忽略报错**，见 §4.2）。
- 局限：容器里无 cron/systemd/rc.local；systemd user unit 在无 linger 时关机即停；`atd` 常未安装；`/etc/ld.so.preload` 写入失败（只读根/`/etc` 保护）在加固系统上很常见。

### 3.4 watchdog、单实例与进程清理（Mirai bot）

- **看门狗抑制**：`mirai/mirai/bot/main.c:78-88` 打开 `/dev/watchdog`（或 `/dev/misc/watchdog`）并 `ioctl(wfd, 0x80045704, &one)`（WDIOC_SETOPTIONS / WDIOS_DISABLECARD 语义）后关闭。需要 root 与设备节点存在；现代嵌入式设备可能用硬件看门狗或 `systemd` watchdog，不认这个 ioctl；检测点是内核对 `/dev/watchdog` 的 open/ioctl 审计（auditd `-w /dev/watchdog -p rwxa`）。
- **单实例**：`main.c:560-606` 绑定 `127.0.0.1:48102`，失败则向该端口发一个连接请求旧实例自杀，再 `killer_kill_by_port(48102)` 清理占用者。这是"端口即锁"的经典做法，但对普通用户可见（`ss -lntp` 能看到 127.0.0.1:48102）。
- **进程清理（killer）**：`killer.c:30-110` 在 init 时按端口杀占用 22/23/80 的进程（通过 `/proc/net/tcp` + `/proc/<pid>/fd` 映射）；`killer.c:146-248` 遍历 `/proc/<pid>/exe`：路径含 `.anime` 或已删除（`open(exe)` 失败）即 `kill -9`，并用内存扫描匹配其他 Mirai 变种；对早期 PID 做回扫处理 pid 回绕。检测：短时间大量 SIGKILL、`/proc/net/tcp` 读取模式、`/proc/*/exe` 遍历；局限：误杀正常服务（sshd/httpd），需要 root 才能杀非本用户进程，现代容器 `/proc` 限制会失效。**这是恶意软件行为，不应进入 Atomic-Lab 默认能力**。

### 3.5 进程/argv 伪装

- **`prctl(PR_SET_NAME)`**：只改调用线程的 `comm`（≤15 字节 + NUL），`/proc/pid/comm`、`ps -o comm`、`top` 显示它；`/proc/pid/cmdline`、`/proc/pid/exe` 不变。Atomic-Lab `masquerade_linux.go:14-27` 做了 `PR_SET_NAME` + 截断 15 字节。多线程程序中其他线程 `comm` 不变（`/proc/pid/task/*/comm`）。
- **argv[0] 改写**：`ps aux`、`/proc/pid/cmdline` 读的是进程启动时的 argv 内存区（`arg_start..arg_end`）。Mirai 用随机串覆写 `args[0]` 原内存（`main.c:140-151`，长度不超过原 argv[0]），所以 `ps` 看到乱码。**只改 Go 的 `os.Args[i]` 字符串头不会写回该内存区**——`os.Args` 在 Linux 上通常是指向原始 argv 内存的 string 视图，重新赋值只是让切片指向新字符串，原内存不变；所以 `/proc/self/cmdline` 仍是旧值。Atomic-Lab 的 `Masquerade` 目前正是 `os.Args[i] = name`（`masquerade_linux.go:23-25`），而测试 `evasion_test.go:104-119` 只断言 `os.Args[0]` 与 `/proc/self/comm`，**没有断言 `/proc/self/cmdline`**。要真正生效需用 `unsafe` 拿到原 argv 指针逐字节覆写（且长度不得超过原 `argv[0]`，必要时把剩余字节清零，否则读到的 cmdline 会连带旧尾巴）。
- **伪装成内核线程**：把 `comm` 设为 `kworker/u8:2`、`[kworker/0:1]` 等。破绽：内核线程无 `/proc/pid/exe`、`cmdline` 为空、`/proc/pid/stat` 的 flags 无 `PF_KTHREAD` 却挂内核名、PPID 为 2（kthreadd）等；EDR 做 `comm`↔`exe`↔`cmdline` 交叉校验即可命中。
- **默认名选择**：Atomic-Lab `evasion.go:240-245` 默认 `systemd-networkd`，容易与真实进程重名；且真实 `systemd-networkd` 的 exe 在 `/usr/lib/systemd/`，从 `/tmp` 或 `/opt` 运行的同名进程本身即异常。分层校验（`exe` 路径、父进程、cgroup、启动时间）可破。

### 3.6 timestomp 与日志/历史清理

- **POSIX 时间戳**：`utimensat(2)`/`os.Chtimes` 可改 atime/mtime（以及 `UTIME_OMIT` 精细控制）；**ctime（inode change time）无法由用户态设置**，每次改时间戳 ctime 都会变成"现在"，`stat` 一眼可见 `ctime > mtime`；ext4 还有 `crtime`（birth time，`statx` 可读）。因此 Linux 上的 timestomp 只能"骗过只看 mtime 的 `ls -l`/`find -mtime`"，对 `stat`/`debugfs`/`statx` 无效。Atomic-Lab `evasion.go:222-236` 仅 `os.Chtimes`；Windows 版 `timestomp_windows.go:13-27` 额外用 `SetFileTime` 改创建时间（NTFS `$STANDARD_INFORMATION` 可改），但 `$FILE_NAME` 中的时间戳（更可信）不随之改变，且 USN 日志/`$MFT` 更改序列号仍会暴露。
- **日志清理**：`internal/evasion/evasion.go:75-94` 默认清单覆盖 `/var/log/{auth.log,secure,syslog,messages,kern.log,cron,daemon.log,audit/audit.log,btmp,wtmp,lastlog,faillog}`、`/var/run/utmp` 以及 `.bash_history`/`.zsh_history`/`.python_history`/`.mysql_history`/`.psql_history`/`.rediscli_history`/`.viminfo`/`.lesshst`/`.wget-hsts`/fish history；`clean_linux.go:12-64` 额外 `journalctl --rotate/--vacuum-time=1s/--vacuum-files=1` 并删除 `/run/log/journal`、`/var/log/journal` 下的 `.journal` 文件。
- **局限**：(1) `Secure` 的"写零再删除"在 ext4 日志、btrfs/XFS COW、快照、SSD 磨损均衡上不保证覆盖原数据块；(2) 删除 `/var/log/wtmp`、`btmp` 会破坏登录审计，本身即高信号；journald 若启用 `Storage=persistent` 与远程转发（`systemd-journal-remote`）则本地 vacuum 无用；auditd 的 `audit.log` 被删不等于内核 audit backlog 清空；文件删除/truncate 行为本身会进 audit/EDR 遥测；(3) 需要 root 才能删 `/var/log/*`；非 root 只能清自己的 history；(4) 会把实验室证据一起清掉——Atomic-Lab 若在 VM 里做检测演练，应默认关闭或要求显式开关。

### 3.7 反调试 / 反虚拟机 / 沙箱检查

- **Linux 反调试**（`probes_linux.go:55-84`）：`/proc/self/status` 的 `TracerPid`（非 0 即被 trace）；父进程 `comm` 是否 gdb/lldb/strace/rr/frida/ltrace；`/proc/self/maps` 是否含 frida/gadget/libinject/libsubstitute/libcycript；`LD_PRELOAD` 是否含 frida/inject。绕过面：改名 gdb 二进制、`ptrace_scope` 限制、attach 后在目标读取前隐藏（LD_PRELOAD hook `open/read`）、用 `prctl(PR_SET_DUMPABLE, 0)` 或 seccomp 直接阻断 trace。Mirai 的 `SIGTRAP` 技巧（`main.c:124-126`：argv0 为 `./dvrHelper` 时 `raise(SIGTRAP)`，`anti_gdb_entry` handler 为空壳、`main.c:326-329`）属于干扰分析者而非可靠检测：调试器在场时信号会被调试器先捕获。更强的检测还有 `ptrace(PTRACE_TRACEME)` 自陷、`/proc/self/task/*/status`、时序测量（`rdtsc`/`clock_gettime` 差值）、`personality(ADDR_NO_RANDOMIZE)` 等——Atomic-Lab 均未实现 [未核实]。
- **Linux 反 VM**（`probes_linux.go:86-131`）：`/proc/cpuinfo` 的 `hypervisor` flag 与 QEMU/VMware/VirtualBox/Microsoft Hv/Xen/KVM 型号串；`/sys/class/dmi/id/{product_name,sys_vendor,board_vendor,bios_vendor,chassis_vendor}`；`/.dockerenv`、`/run/.containerenv`、`/proc/1/cgroup` 的 docker/kubepods/lxc/containerd/podman；网卡 MAC OUI（VMware 00:0c:29/00:50:56/00:05:69/00:1c:14，VirtualBox 08:00:27/0a:00:27，Hyper-V 00:15:5d，QEMU 52:54:00，Xen 00:16:3e，Parallels 00:1c:42）。
- **沙箱**（`probes_linux.go:133-169`）：hostname 含 sandbox/cuckoo/malware/analysis；`/proc/*/comm` 出现 strace/gdb/frida-server/frida/tcpdump/wireshark/dumpcap/cuckoo/qemu-ga/vboxservice/vmtoolsd/xenservice；环境变量前缀 `SANDBOX*`/`CUCKOO*`/`FRIDA*`。
- **Windows**（`probes_windows.go:43+`）：`IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`NtQueryInformationProcess(ProcessDebugPort=7)`（以及后续 ProcessDebugObjectHandle/ProcessDebugFlags 类检查，本报告未逐行核对）。
- **共同局限**：**云主机本身就是 VM**，`hypervisor` flag/DMI 在云上为真，必然误报；容器环境同样触发 `vm` 分类（Atomic-Lab 把 docker 归到 `vm` 而不是 `sandbox`，语义上可商榷）；这些检查只做**识别**，不做反制（不 gate 执行、不退出），所以对"检测工程演练"是合适的，对真实对抗远远不够——而 `SandMan` 这类库把检测做成**打分**而非布尔，是值得借鉴的设计（降低单点误报）[16]。

### 3.8 多架构 dropper 与 Telnet/SSH 加载链

- **Mirai loader 状态机**（`mirai/loader/src/server.c`）：连接目标 telnet → 等 `login:`/`Password:` 提示 → 发送凭据 → 等 shell 提示（`#`/`$`/`>`）→ 发 `shell` 或 `/bin/busybox ps`、`cat /proc/mounts` 探测环境 → 在 writable dir 用 `/bin/busybox cp /bin/echo <name>; chmod 777` 或 `wget`/`tftp` 投递 → 执行 `./<name>` → 等 `MIRAI`/`FIN` 等回显 → 清理。`binary.c:31-116` 在启动时把 `bins/dlr.*` 每个架构编码成 `\xNN` 行，供 `echo -e`/`printf` 无 wget 环境使用。多架构覆盖 arm/arm7/m68k/mips/mpsl/ppc/sh4/spc/x86（`mirai/loader/bins/`）。
- **DLR 协议**（`mirai/dlr/main.c:204-327`）：`MIRAI\n` → HTTP `GET /bins/mirai.<arch> HTTP/1.0\r\nConnection: close` → 校验状态行 `HTTP/x.y 200`、响应头 `\r\n\r\n` ≤8192 字节 → 只写 body → 上限 `MIRAI_DLR_MAX_BYTES`（默认 16 MiB）→ 写 `dvrHelper`（0777）→ `FIN\n` → exit 5。无 TLS、无 User-Agent、无完整性校验、固定 URL 前缀与文件名——网络侧与主机侧都极易签名。
- **SSH 加载**：本次检索没有发现"仅 loader、不含 CNC"的公开 SSH 加载器仓库（多为 CNС 附带或完整 botnet，按范围排除）；SSH 侧的持久化/入口原语在 PANIX 的 `authorized_keys`、`SSHD AuthorizedKeysCommand`、`~/.ssh/rc` 中覆盖 [9]。
- **检测信号**：同一源主机在极短时间对大量目标 23/2323 端口发起连接并发送 `shell`/`busybox`/`wget` 字符串（网络 IDS 特征）；目标侧 `wget`/`tftp` 进程、`/tmp` 或 `/var/run` 下随机名可执行文件、`chmod 777`、`dvrHelper` 文件名、`MIRAI`/`FIN` 回显；HTTP 服务器被请求 `/bins/mirai.*`；DLR 的 raw-socket 无 libc 特征（`ldd` 显示 "not a dynamic executable"，`strings` 极少）。局限：IoT 设备本身缺 EDR/审计，检测主要靠网络侧与蜜罐；loader 用 `echo -e` 纯 shell 投递时不留下载文件，只在进程/回显中短暂出现。

### 3.9 检测信号速查表

| 技术 | 主机侧信号 | 网络侧信号 | 主要局限 |
|---|---|---|---|
| memfd exec | `/proc/pid/exe`=`/memfd:… (deleted)`；maps 中 `(deleted)` 可执行段；memfd fd 符号链接；audit/eBPF execve | 无 | 需内核/EDR 可见 `/proc`；容器与 hidepid 削弱可见性 |
| 临时文件回退 | `open(O_CREAT)`+`unlink` 事件；`.alpk-*` 等命名；tmp noexec | 无 | 窗口极短，需 inotify/fanotify/审计 |
| in-process ELF mapping | 匿名 `r-xp`/`rwxp` 映射且无文件 backing；`exe` 与 maps 不符 | 无 | EDR 只做文件哈希会漏；实现本身易崩 |
| mmap RWX shellcode | 匿名 `rwxp`；`execmem`/PaX/lockdown 告警 | 无 | 现代内核收紧 W^X |
| LD_PRELOAD/`ld.so.preload` | `/etc/ld.so.preload` 内容；maps 中非包管理器路径的 `.so`；`ldd` 异常 | 无 | 静态/busybox 失效；musl 不认 |
| cron/systemd/rc.local | 文件路径、`systemctl list-timers`、`atq`、unit 状态抖动；audit watch | 周期回连 | 容器/精简系统无这些组件 |
| 进程/argv 伪装 | `comm` vs `exe` vs `cmdline` 不一致；`[kworker]` 名却无内核线程特征 | 无 | `PR_SET_NAME` 只改 15 字节 comm；argv 真改需 unsafe 覆写 |
| watchdog 禁用 | `/dev/watchdog` open+ioctl 审计 | 无 | 需 root/设备存在；软看门狗无效 |
| timestomp | `ctime > mtime`、`statx` birth time、Windows `$FILE_NAME` 时间/USN | 无 | POSIX 无法改 ctime；NTFS 仍有旁证 |
| 日志清理 | 日志/历史缺失、journal 被 vacuum、文件删除审计 | 日志外发缺失=信号 | 需 root；COW/SSD 覆写不保证；破坏证据 |
| 反调试 | `TracerPid`、父进程名、maps 含 frida、`LD_PRELOAD` | 无 | 改名/attach 后隐藏可绕；只检测不反制 |
| 反 VM/沙箱 | DMI/CPU hypervisor flag/MAC OUI/dockerenv/cgroup | 无 | 云主机与容器必然误报；易伪造 SMBIOS/MAC |
| DLR/Telnet dropper | `dvrHelper`、`chmod 777`、固定 URL 前缀请求 | 23 端口大量短连接 + `busybox`/`wget` 串；`GET /bins/mirai.<arch>` | IoT 无主机遥测；HTTP 无 TLS 易被网络规则命中 |

## 4. 工程评审：对照 Atomic-Lab 现状

### 4.1 `internal/pack` + `cmd/loader` + `cmd/packer`

**已做对的**：
- AES-256-GCM（认证加密）+ scrypt（N=2^14,r=8,p=1，16 MiB）+ 16 字节 salt + 12 字节 nonce，密文绑定 `ContainerMagic` 作为 AAD（`internal/pack/pack.go:55-116`）；解密在内存完成，**校验失败直接返回 `ErrDecrypt`**（测试 `pack_test.go:30-40` 覆盖 wrong key 与末位翻转）。
- `BundlePadded` 在 stub 与容器间插入 0–1 MiB 随机 padding（`pack.go:134-153`），`cmd/packer/main.go:24` 暴露 `-pad`。
- Linux loader：`memfd_create("", 0)` → `writeAllFD`（处理 EINTR）→ `fchmod 0700` → `unix.Exec("/proc/self/fd/N", argv, os.Environ())`；memfd 不可用时回退到 `os.CreateTemp("", ".alpk-*")` → chmod 0700 → **先 unlink 再 exec `/proc/self/fd/N`**（`cmd/loader/run_linux.go:29-63`）。这比"写临时文件再运行"干净一档。
- `argv` 透传：`--alpk-key <key>` 被消费后不传给 payload，其余参数原样（`cmd/loader/main.go:21-36`）。
- Windows：明确承认无匿名可执行，写 `%TEMP%\svchost-<pid>-<ns>.exe`、继承 stdio 运行、`defer os.Remove`（`run_windows.go:16-26`）——诚实且可测。

**缺口/风险（按严重度）**：
1. **Trailer 明文泄漏容器偏移**：`Extract` 从文件末尾 16 字节读 `uint64le(len)` + `ALPKEND1`（`pack.go:155-176`）。即使加了 `-pad`，分析者只要读最后 16 字节就得到容器长度 `n`，容器起点 = `filelen - 16 - n`——**padding 实际没有隐藏偏移**，只能骗"固定偏移扫描"。同时末尾 8 字节恒为 `ALPKEND1`、容器首 5 字节恒为 `ALPK1`，是稳定的静态特征。改进：把长度/偏移用 build-time 常量或与 stub 绑定的派生值编码；或把 trailer 也纳入加密容器（长度字段 XOR 固定 key），或改为在 stub 里内嵌偏移占位符、由 packer 回填。验收：`tail -c 16` 不再出现 `ALPKEND1`；对 10 个随机 `-pad` 产物做"仅读末尾 16 字节"脚本无法推导出容器起点。
2. **容器不绑定 stub**：GCM AAD 只有 `ContainerMagic`（`pack.go:83,111`），同一个密钥下可以把 A 产物的容器拼到 B stub 后仍解密成功。改进：AAD 加入 stub 的 SHA-256 或 `(stub_hash, version)`；验收：换 stub 后 `Decrypt` 必须失败（`ErrDecrypt`）。
3. **memfd 未密封、未 CLOEXEC**：`MemfdCreate("", 0)`（`run_linux.go:31`）没有 `MFD_ALLOW_SEALING|MFD_CLOEXEC`，也没 `F_ADD_SEALS(F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL)`；payload 继承一个指向自身镜像的可写 fd，可被同进程/子进程改写；`/proc/self/fd/N` 会出现在 payload 的 fd 表里。改进：`MFD_ALLOW_SEALING|MFD_CLOEXEC` + 写完后加 seal（注意：execve 时 CLOEXEC 在加载镜像后才关闭 fd，不影响执行）；验收：Linux 单测中 payload 读 `/proc/self/fdinfo/N` 看到 `seal: 15`? 或改为检查 payload 的 `/proc/self/fd` 不含该 memfd。
4. **密钥经环境变量泄漏给 payload**：`unix.Exec(..., os.Environ())`（`run_linux.go:35,60`）把 `ALPK_KEY` 原样传给 payload；同 uid 进程/root 读 `/proc/pid/environ` 可见；`--alpk-key` 在 cmdline 可见；`-X main.defaultKey` 的默认口令是二进制里的明文（`cmd/loader/main.go:16-19`）。改进：读取后 `os.Unsetenv("ALPK_KEY")`（或构造过滤后的 envp）；`--alpk-key` 改为 `--alpk-key-file`/stdin；文档明确"这是混淆不是保密"；验收：payload 打印 `ALPK_KEY` 必须为空；`strings loader | grep <defaultKey>` 在未注入时无命中。
5. **argv[0] 不伪装**：payload 的 `argv[0]` = loader 路径（`run_linux.go:30`），`ps` 显示的是带 `.alpk`/loader 名的进程；`comm` 是 loader 文件名。改进：增加 `--alpk-name`（或构建期常量），exec 前把 `argv[0]` 设为目标名（memfd 名同步设置），并注意 `PR_SET_NAME` 15 字节限制；验收：payload 的 `/proc/self/cmdline` 首个字段等于指定名，`comm` 等于截断后的名。
6. **回退路径无开关**：`memfd_create` 失败/被 seccomp 拦时会**静默**落盘再 unlink；实验室里想验证 "memfd-only" 行为时无法强制失败，想验证回退时也无法强制触发。改进：`ALPK_EXEC_MODE=memfd|temp|auto`（默认 auto）；验收：`memfd` 模式下 `strace -f -e trace=memfd_create,openat,execve` 不出现 `.alpk-*` 写入；`temp` 模式下 inotify 能捕获创建+unlink。
7. **`ExtractSelf` 依赖 `/proc/self/exe`**：`os.Executable()`（`pack.go:179-189`）在二进制已被删除（自删除 loader）或 loader 本身从 memfd 启动时会失败；改进：允许通过环境变量/编译期常量注入自身路径，或直接从已打开的 fd 读；验收：单测模拟"文件已 unlink、fd 仍打开"时 `Extract` 仍可用（读取 `/proc/self/exe` 实际仍可读到 deleted inode——但 Go `os.Executable` 返回的路径 `readlink` 是 `<path> (deleted)`，`os.ReadFile` 在部分内核上仍成功，行为需实测）。此项标注为"待实测"。
8. **整文件读入内存**：`ExtractSelf` 读整个可执行文件再切片（`pack.go:184-188`），packer 产物大小 = stub + payload + 16；大 payload 双倍内存；改进：用 `io.ReaderAt`/`ReadAt` 只读末尾 16 字节与容器区间；验收：`pprof` 或单测 hook 确认峰值内存 < 文件大小。

### 4.2 `internal/persist`

**已做对的**：`Root` 前缀使所有文件方法可在临时目录单测（`persist.go:24-26`）；ID 去重（`stripBlock`）；`rc.local` 正确插到末尾 `exit 0` 之前（`persist.go:587-598`）；`profile` 安装保留原文件权限（`shellinit.go:58-66`）；`sshkey` 0600 且带标记；`usercron` 通过变量注入可 fake `crontab`（`shellinit.go:133-152`）；Windows `startup` 的 `.cmd` 写明 `@echo off` + `start ""`（`startup_windows.go:33-38`）。

**缺口/风险**：
1. **`stripBlock` 缺结束标记时吞到 EOF**（`persist.go:550-569`）：一旦 begin 行存在而 end 行被手工删除/截断，卸载/重装会把 begin 之后的所有内容删掉。改进：找不到 end 时只删除 begin 行本身并在 `Result.Detail` 里报错，或拒绝修改；验收：单测——begin 有、end 无 → 文件其余部分逐字节保留。
2. **`uninstallProfile` 把权限重置为 0644**（`shellinit.go:102`）而安装时保留原 mode（`shellinit.go:58-66`）。改进：卸载时同样读原 mode；验收：`chmod 600 ~/.bashrc` → 安装 → 卸载 → 仍为 600。
3. **systemd 安装/卸载忽略 `systemctl` 错误**（`persist.go:493-499`、`517-520`）：`daemon-reload`/`enable` 的退出码被丢弃，结果仍报 "installed"；卸载只删文件 + `daemon-reload`，没有 `systemctl disable`、`reset-failed`。改进：收集错误到 `Result.Detail`/返回 error（至少 `_ =` 变为记录）；验收：在无 systemd 的容器（`systemctl` 存在但 exit 1）里安装，`Status` 应报告 "unit written; systemctl enable failed: …" 而不是成功。
4. **明文标记 `atomic-lab:<name>`**：对"可清理、可归因"是优点，对"规避/隐蔽"是反模式（`grep -r atomic-lab /etc` 即中）。改进：保留标记用于 lab 归因（这是 Atomic-Lab 的定位），但在文档/能力描述里明确"可检测性设计"，不要把它包装成隐蔽持久化；可选 `--no-marker`（默认关闭，仅用于检测演练的反例）。验收：新增 `--no-marker` 时文件无该字符串，且卸载靠结构化路径/内容匹配完成。
5. **`Status` 只查文件存在**（`persist.go:528-540`）：不验证 cron 语法、systemd enabled 状态、rc.local 可执行位；改进：Linux 上 `Root==""` 时调用 `systemctl is-enabled`、`systemctl --user is-enabled`、解析 `crontab -l`；验收：`systemctl disable` 后 `Status` 应显示 unit present but disabled。
6. **方法覆盖**：缺 `at`、`ld.so.preload`、`~/.ssh/rc`、systemd timer/drop-in、`/etc/profile.d`（只在 home 的 profile 里改）；Windows 缺 HKLM Run、服务（`sc create`）、WMI 订阅。按 Atomic-Lab 的实验室定位，建议优先补 **`ld.so.preload`**（root、单文件、可测、且是检测工程高频项）与 **systemd timer**（与 service 并列），不必追 PANIX 的 87 种。

### 4.3 `internal/evasion`

**已做对的**：`Inspect()` 只读不写、按 debugger/vm/sandbox 分类汇总（`evasion.go:36-54`）；Linux 探针覆盖 TracerPid/父进程/maps/LD_PRELOAD、CPU/DMI/容器/MAC、hostname/进程/环境（`probes_linux.go:55-169`）；Windows 用 `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/`NtQueryInformationProcess`（`probes_windows.go:43-60`）；`CleanLogs` 支持 `Root` 前缀、拒绝删除目录、错误汇总（`evasion.go:118-172`）；`TestTimestompAndSpoof`、`TestWipeFileOverwritesThenRemoves`、`TestMasquerade` 存在（`evasion_test.go:63-119`）。

**缺口/风险**：
1. **`Masquerade` 的 argv 部分很可能无效**（§3.5）：`os.Args[i] = name` 只改 Go 切片；需改为在 Linux 上 `unsafe` 覆写原始 argv 内存（`len ≤ 原 argv[0]`，余下清零），并补 `/proc/self/cmdline` 断言；Windows 上 `masquerade_other.go` 只说 argv（注释称无法改进程名）——同样的问题（Go `os.Args` 不改底层 argv 内存），且 Windows 的进程名来自 PE 映像/`GetCommandLine`，仅改 argv 对任务管理器无效。验收：Linux 单测子进程读 `/proc/self/cmdline` 首字段 == 伪装名；`ps -o args=` 显示伪装名。
2. **`Inspect()` 把容器归到 `vm`**（`probes_linux.go:109-122`）：docker/k8s 场景 `VM=true` 语义不准；建议新增 `container` 分类或把 `/.dockerenv`、cgroup 归 `sandbox`；验收：在容器内运行 `evasion_check`，`vm_detected=false`、`sandbox_detected=true`（若按新分类）。
3. **探针只报不反制**：这是合理设计（检测工程），但能力描述要写清"检测非对抗"；若要补反制，最小集是 `prctl(PR_SET_DUMPABLE, 0)`、`ptrace(PTRACE_TRACEME)` 自检、每线程 `TracerPid`（`/proc/self/task/*/status`）、时间差检测（`clock_gettime` 两次），并全部用 build tag/开关隔离；验收：被 `strace -f` 附加时探针能报 `TracerPid != 0`，未被附加时无假阳。
4. **`CleanLogs` 默认 `Secure: true` 且默认清单直接删 wtmp/btmp/utmp**：在真实主机上高破坏、高信号；建议在 CLI/agent 任务上加 `--dry-run` 与 `--confirm`，默认不删登录记账文件（或移到 `--aggressive`）；验收：`evasion_clean` 在无 `--confirm` 时只输出计划、不删文件；删除时逐项记入 `CleanReport.Wiped`。
5. **Windows timestomp 只改 `$STANDARD_INFORMATION` 可见的三时间**：明确文档"不覆盖 `$FILE_NAME`/USN"；验收：测试里对 NTFS 文件 `fsutil usn readjournal` 仍能看到创建记录（需管理员）——或至少在文档标注局限。

### 4.4 `mirai/loader`、`mirai/dlr`、`mirai/mirai/bot`

已做的硬化（依据 `docs/MIRAI-LAB-EDITION.md` §3.3、§7 与实际源码核对）：
- loader：编译期 IPv4 字面量校验、端口 1..65535、`MAX_OPEN ≤ 4096`、`WORKERS ≤ 32`、`TIMEOUT 1..600`、超长 stdin 行丢弃（`main.c:65-123,147-181`）；`id_tag` 字符白名单；`binary.c:31-116` 校验 `dlr.<arch>` 文件名并跳过不支持 arch；连接状态机单状态超时与输入上限（`server.c` 内 `util_sockprintf` 调用已做 shell quote）。
- DLR：默认回环地址、`BOT_ARCH` 字符集校验（`main.c:160-177`）、响应头 ≤8192、只接受 200、body ≤16 MiB、`total_bytes==0` 即退出码 6、`MIRAI_LOADER_PORT` 编译期范围检查。
- bot：C2/回调默认 `127.0.0.1`；`MIRAI_SCAN_CIDRS` 默认只允许 `127.0.0.0/8`，非法/空/超限 fail-closed（最多 8 个 CIDR，拒绝 `/0` 与 `0.0.0.0/N`）；端点表 XOR 混淆（仅混淆，非加密）；单实例端口改 48102；`argv0` 覆写不再越界（`main.c:140-151`）；`PR_SET_NAME` 15 字节截断（`main.c:153-162`）；`unlock_tbl_if_nodebug` 改为确定性表初始化（`main.c:611-637`）。

仍需注意的弱点/改进点（均为 lab-only，**不建议**用于真实目标）：
1. **DLR 无完整性校验**：不验证 bot 的哈希/签名，HTTP 明文可被中间人替换；固定 `dvrHelper` 文件名 + 0777（`dlr/main.c:286`）；建议（仅 lab 检测演练用）加 `-DMIRAI_DLR_SHA256` 编译期校验与 `-DMIRAI_DLR_FILENAME` 可配置，验收：篡改 body 后 DLR 以非 5 退出码结束，不写文件。
2. **loader 侧 `chmod 777`**（`server.c:547-548,631-657,720-735`）：可检测性极高且不必要；lab 版可改 0700/0755 以降低噪声（但会改变"原始 Mirai 行为"的对照价值——建议用编译期开关保留原行为，默认 0755）。
3. **bot `killer.c` 的破坏性**：在共享宿主上会杀 22/23/80 端口进程；仅可运行于一次性 VM/网络命名空间；建议在文档与启动脚本里强制 `unshare -n`/独立 VM，且在 `MIRAI_LAB_SAFE=1` 时禁用 `killer`/`unlink`/watchdog 代码路径（编译期 `#ifndef MIRAI_LAB_SAFE`）。验收：`MIRAI_LAB_SAFE=1` 构建的 bot 不调用 `unlink(argv[0])`、不打开 `/dev/watchdog`、不 fork killer（`strace` 验证）。
4. **`docs/MIRAI-LAB-EDITION.md` 已自认未做 Linux 运行时端到端联调**（§8.2）：`scanListen → loader → DLR → bot → CNC` 只完成交叉编译；建议把"回环全链路 smoke test"作为 P1 验收（见 §5）。

### 4.5 可测试性 / 权限 / 脆弱性矩阵

| 方法 | 实验室可安全测试 | 需 root | 脆弱/过时点 |
|---|---|---|---|
| `internal/pack` + `memfd` loader | ✅（VM/容器内） | 否 | 回退路径依赖 `/proc`、`noexec`；未密封；key 在 env |
| hARMless 式 inplace mapping | ✅（仅离线 VM） | 否 | 静态 PIE/ifunc/TLS 兼容性；非真 execve 语义 |
| mmap RWX shellcode | ✅ | 否 | W^X 限制、易崩 |
| ptrace `.so` 注入 | ✅ | 否（同 uid，ptrace_scope 允许时） | Yama/容器 seccomp；多线程脆弱 |
| LD_PRELOAD / `ld.so.preload` | ✅ | 系统级需 root | 静态/musl/busybox 无效；glibc 版本适配 |
| cron / systemd / rc.local | ✅ | root | 容器无；rc.local 常未启用；systemctl 错误被忽略 |
| profile / userunit / xdg / usercron | ✅ | 否（user） | 需登录/linger；`crontab` 非交互环境行为差异 |
| Windows Run/Schtask/Startup | ✅（Windows VM） | Run/Startup 否；Schtask HIGHEST 可能需管理员 | 高信号；无 HKLM/服务 |
| LKM（Diamorphine）/ eBPF（blackpill） | ⚠️ 仅专用离线 VM | root | 模块签名/Secure Boot/lockdown 直接拦；内核版本强绑定；可能 panic |
| Mirai bot（含 killer/watchdog/自删） | ⚠️ 仅一次性隔离 VM + 独立网络 | root | 破坏宿主服务；被检测为恶意软件；历史代码需修补 |
| timestomp / 日志清理 | ⚠️ 仅临时 VM | 删系统日志需 root | ctime/birth time 不可改；COW/SSD 覆写不保证 |
| firmware 重打包（TL-WR841N 式） | ⚠️ 需要真实/模拟设备与刷砖恢复 | 否（但需硬件） | 设备变砖风险；固件校验/签名 |

## 5. 对 Atomic-Lab 的改进建议（P0 / P1 / P2）

> 原则：Atomic-Lab 的定位是"实验室安全工程/检测演练"，不是面向真实目标的武器。所有建议都以**可观测、可回滚、可验收**为准；隐蔽性只作为"可被检测性"的对照维度。

### P0（正确性/安全默认值，必须做）

| 编号 | 改进 | 理由 | 验收测试 |
|---|---|---|---|
| P0-1 | **pack：把 trailer 长度/魔术从明文改掉**（长度 XOR build key 或纳入 GCM；容器偏移由 stub 内嵌常量/回填给出，不再由末尾长度推导） | 当前末尾 16 字节直接泄漏 `container_len`，`-pad` 形同虚设；`ALPKEND1`/`ALPK1` 是稳定静态特征（`pack.go:155-176`） | 单测：对 `BundlePadded(pad=0..N)` 的产物，读取最后 16 字节无法还原容器起点；`tail -c 16` 不含 `ALPKEND1`；全部现有 `pack_test.go` 通过 |
| P0-2 | **pack：AAD 绑定 stub 哈希 + 协议版本** | 当前 AAD 只有 `ContainerMagic`（`pack.go:83,111`），容器可跨 stub 移植 | 单测：同一 key 下把 A 产物容器拼到 B stub，`Decrypt` 返回 `ErrDecrypt`；stub 版本不匹配同样失败 |
| P0-3 | **loader：memfd 加 `MFD_ALLOW_SEALING|MFD_CLOEXEC` 并 `F_ADD_SEALS`；新增 `ALPK_EXEC_MODE=memfd|temp|auto`** | 当前无 seal、fd 继承、回退不可控（`run_linux.go:31-41`） | Linux 单测：`memfd` 模式 strace 无 `.alpk-*` 写入；payload 的 `/proc/self/fd` 不含 memfd fd；`temp` 模式 inotify 捕获 create+unlink |
| P0-4 | **loader：解密后清 `ALPK_KEY`（并支持 key 从文件/stdin 读取）；文档声明"密钥内嵌/环境变量=混淆非保密"** | 环境变量会被 payload 继承并被 `/proc/pid/environ` 读到；`--alpk-key`/ldflags 默认口令明文 | 单测：payload 打印 `ALPK_KEY` 为空；`strings` 默认构建产物不含口令；`--alpk-key-file` 0600 文件读取路径有测试 |
| P0-5 | **persist：`stripBlock` 在缺 end 标记时不吞 EOF；`uninstallProfile` 保留原权限** | `persist.go:550-569` 会丢数据；`shellinit.go:102` 破坏 0600 等权限 | 单测：begin 有/end 无 → 文件逐字节不变；`chmod 600 ~/.bashrc` 安装再卸载后仍 600 |
| P0-6 | **evasion：`Masquerade` 真正覆写 argv 内存（unsafe，≤原长度，余字节清零），并修 Windows 侧同样问题或明确不支持** | 当前 `os.Args[i]=name` 只改 Go 切片，`/proc/self/cmdline`/`ps aux` 不变（`masquerade_linux.go:23-25`）；测试只断言 `os.Args[0]`（`evasion_test.go:110`） | Linux 单测：子进程读 `/proc/self/cmdline` 首字段 == 目标名且无旧尾巴；`comm` == 15 字节截断名；原 `TestMasquerade` 加强为读 `/proc` |

### P1（能力补全与可观测性）

| 编号 | 改进 | 理由 | 验收测试 |
|---|---|---|---|
| P1-1 | **persist：`Install`/`Uninstall` 收集并上报 `systemctl` 错误；`Status` 用 `systemctl is-enabled`/`crontab -l` 校验真实启用状态** | `persist.go:493-499,517-520` 吞错；`Status` 只看文件存在 | 容器内（systemctl 失败）安装应返回可读错误；`systemctl disable` 后 Status 报 disabled |
| P1-2 | **persist：新增 `ld.so.preload` 与 systemd timer 两种方法（root，带备份与 revert）** | PANIX 高频项；补足"动态链接劫持"这一类检测工程需要 | `Root` 前缀单测：写入/状态/卸载 + 备份恢复；未 root 时返回权限错误 |
| P1-3 | **loader：`--alpk-name` 重写 argv[0]/memfd 名/comm；`ExtractSelf` 支持指定自身路径** | 当前 `ps` 仍显示 loader 路径；自删除场景 `os.Executable` 可能失效（`run_linux.go:30`、`pack.go:179-189`） | payload 的 `/proc/self/cmdline[0]` == 指定名；unlink 后仍能解密（或返回明确错误） |
| P1-4 | **evasion：容器从 `vm` 拆出为 `container`/`sandbox` 分类；增加每线程 `TracerPid`、`PR_SET_DUMPABLE` 反制开关、`evasion_check --json` 稳定 schema** | 当前 docker 被判为 VM（`probes_linux.go:109-122`）；反制缺失 | 容器内运行：`vm_detected=false`、`container_detected=true`；`strace -f` 附加时 `TracerPid` 检查命中 |
| P1-5 | **evasion_clean：默认 `--dry-run`；把 wtmp/btmp/utmp 移到 `--aggressive`；保留 `CleanReport` 逐项明细** | 默认 `Secure:true` 且删登录记账文件，破坏证据且高信号（`evasion.go:75-94`） | 无 `--confirm` 时文件不变、报告列出计划；`--aggressive` 才删 wtmp/btmp |
| P1-6 | **mirai lab：为 loader/DLR/bot 增加 `MIRAI_LAB_SAFE=1` 编译开关（禁用 unlink/watchdog/killer/`chmod 777` 改 0755）；DLR 增加可选 SHA-256 校验；补一条回环端到端 smoke test** | 防止实验版误用于共享宿主；`docs/MIRAI-LAB-EDITION.md` §8.2 自认未做运行时联调 | `MIRAI_LAB_SAFE=1` 构建 `strace` 无 `unlink(argv0)`/`open(/dev/watchdog)`/`kill`；`scanListen → loader → DLR → bot → CNC` 回环脚本一键通过（Linux runner） |
| P1-7 | **pack：`ExtractSelf` 改为 `ReadAt` 只读 trailer+容器区间** | 当前整文件读入内存（`pack.go:184-188`） | 大文件单测：峰值内存 < 文件大小（在测试里用 `ReadAt` 包装计数断言读取字节数 ≈ 容器大小 + 16） |

### P2（打磨与文档）

| 编号 | 改进 | 理由 | 验收 |
|---|---|---|---|
| P2-1 | **可检测性矩阵文档**：把 §3.9 与 Atomic-Lab 每个能力（pack/persist/evasion/loader/mirai）对应的主机/网络信号写成 `docs/DETECTION-MATRIX.md`，并给出样例 Sigma/auditd 规则 | Atomic-Lab 的价值是"能演练检测"；PANIX 被 Elastic 引用说明这类映射最有用 | 文档评审通过；每条能力至少 1 条信号 + 1 条局限 |
| P2-2 | **Pack 删除明文注释/gopclntab 之外的体积优化**：`-trimpath -ldflags "-s -w"` 作为默认构建参数（不是隐蔽手段，是产物体积）；注明 Go buildinfo 仍可被 `go version -m` 读取 | Go 二进制体积/构建信息是稳定指纹，抹不掉就别假装 | `scripts/build-all` 产物 `go version -m` 仍显示模块信息（诚实）；体积对比记录 |
| P2-3 | **Windows loader：temp 文件名去特征化、支持 `--alpk-wait` 运行**；文档注明"落盘不可避免" | `svchost-<pid>-<ns>.exe` 在 `%TEMP%` 是高信号；但 Windows 无 memfd，只做记录 | 单测：文件名不含 `svchost-`（可选开启）；运行方式切换有测试 |
| P2-4 | **persist：允许 `--no-marker`（仅检测演练反例）并保证无标记卸载** | 标记是"可归因/可清理"的优点，但会限制演练场景覆盖 | 单测：无标记安装后文件不含 `atomic-lab`，卸载后原文件逐字节恢复 |
| P2-5 | **Diamorphine/blackpill 等内核级能力不进入 Atomic-Lab 产品路径，只保留调研文档与检测规则** | 模块签名/Secure Boot 使其脆弱，且 LKM rootkit 超出 Atomic-Lab 现有边界 | 文档明确"不实现"；检测规则覆盖 `lsmod`/`/proc/modules` 不一致等 |

### 值得借鉴

- **PANIX 的 setup/revert 配对与 `--revert all`** → Atomic-Lab `persist` 已有 `uninstall`，可再加"整体回滚脚本/清单"与备份文件（`.bak`），把"可逆性"做成硬验收 [9]。
- **hARMless 的"认证 + 多态 + 自删除可选"**：认证（GCM tag）先于解密执行、自删除默认关闭（可调试）这两点值得保留；其"随机 magic/filler/padding/重编码表"说明**多态只能改变字节，不改变结构**——不要为多态牺牲可复现构建 [3]。
- **bincrypter 的"依赖即门槛"**：把 perl/openssl 当运行时依赖在 IoT 上反而是高信号；Atomic-Lab 的 Go 静态 loader stub 不依赖目标工具链，是更稳的路线 [5]。
- **Mirai DLR 的"极小化 + 状态码协议"**：无 libc、exit code 表示阶段，便于在网络受限设备上运行；但固定文件名/明文 HTTP/无校验是刻意的不隐蔽——lab 版应可选加固 [8]。

### 反模式（避免）

1. **让测试只断言"内存里的变量"而不验证外部可观测效果**（如 `TestMasquerade` 只断言 `os.Args[0]`）——会产生"测试绿但功能无效"的假象。
2. **把"加密"当作保密性宣传**：密钥内嵌产物、放环境变量、ldflags 默认值，都只算混淆；文档必须如实。
3. **把 Mirai 的 `unlink(self)`、watchdog 禁用、killer 杀进程带入通用 agent**：破坏宿主、丢证据、无法调试，且这些行为本身是全网检测重点。
4. **`chmod 777`、固定文件名（`dvrHelper`）、固定 URL 路径（`/bins/mirai.<arch>`）、明文 `atomic-lab` 标记同时出现在"号称隐蔽"的功能里**——自相矛盾，检测一条即中。
5. **依赖 `ctime` 级时间伪造或 overlay/COW 上的"安全擦除"**：POSIX 不可改 ctime、SSD/COW 不保证覆盖；把这些写进验收目标会失败。
6. **用 LKM/eBPF rootkit 作为默认能力**：内核签名、Secure Boot、lockdown、版本漂移会让功能在目标上直接失败；风险/收益不成立。

## 6. 来源

1. guitmz/memrun — https://github.com/guitmz/memrun （API 元数据：https://api.github.com/repos/guitmz/memrun ）
2. kinokopio/memfd_elf — https://github.com/kinokopio/memfd_elf / https://api.github.com/repos/kinokopio/memfd_elf
3. litemars/hARMless（原仓库，`magisterquis/hARMless` 为其 fork）— https://github.com/litemars/hARMless / https://api.github.com/repos/litemars/hARMless / README https://raw.githubusercontent.com/litemars/hARMless/main/README.md
4. tanc7/LinuxShellcodeOrELFRunner — https://github.com/tanc7/LinuxShellcodeOrELFRunner / https://api.github.com/repos/tanc7/LinuxShellcodeOrELFRunner
5. hackerschoice/bincrypter — https://github.com/hackerschoice/bincrypter / https://api.github.com/repos/hackerschoice/bincrypter / README https://raw.githubusercontent.com/hackerschoice/bincrypter/main/README.md
6. NeKroFR/rPack — https://github.com/NeKroFR/rPack / https://api.github.com/repos/NeKroFR/rPack
7. upx/upx — https://github.com/upx/upx / https://api.github.com/repos/upx/upx
8. jgamblin/Mirai-Source-Code — https://github.com/jgamblin/Mirai-Source-Code / https://api.github.com/repos/jgamblin/Mirai-Source-Code
9. Aegrah/PANIX — https://github.com/Aegrah/PANIX / README https://raw.githubusercontent.com/Aegrah/PANIX/main/README.md （stars/语言/最近提交经 shields.io：https://img.shields.io/github/stars/Aegrah/PANIX.json 、https://img.shields.io/github/languages/top/Aegrah/PANIX.json ）
10. Trevohack/DynastyPersist — https://github.com/Trevohack/DynastyPersist （shields.io：https://img.shields.io/github/stars/Trevohack/DynastyPersist.json 、https://img.shields.io/github/last-commit/Trevohack/DynastyPersist.json ）
11. adamhlt/TL-WR841N — https://github.com/adamhlt/TL-WR841N （shields.io：https://img.shields.io/github/stars/adamhlt/TL-WR841N.json ）
12. chokepoint/azazel — https://github.com/chokepoint/azazel / https://api.github.com/repos/chokepoint/azazel / README https://raw.githubusercontent.com/chokepoint/azazel/master/README.md
13. m0nad/Diamorphine — https://github.com/m0nad/Diamorphine / https://api.github.com/repos/m0nad/Diamorphine
14. gianlucaborello/libprocesshider — https://github.com/gianlucaborello/libprocesshider / https://api.github.com/repos/gianlucaborello/libprocesshider
15. shard77/blackpill — https://github.com/shard77/blackpill / https://api.github.com/repos/shard77/blackpill
16. sha-420/SandMan — https://github.com/sha-420/SandMan / README https://raw.githubusercontent.com/sha-420/SandMan/master/README.md （shields.io：https://img.shields.io/github/stars/sha-420/SandMan.json 、https://img.shields.io/github/last-commit/sha-420/SandMan.json ）
17. K0D3IN/R0DEV — https://github.com/K0D3IN/R0DEV / https://api.github.com/repos/K0D3IN/R0DEV
18. callrbx/elf-inject — https://github.com/callrbx/elf-inject （搜索摘要，未核实元数据）
19. 9nickss/shellcode-runner — https://github.com/9nickss/shellcode-runner （shields.io stars）
20. voidr3aper-anon/ghost — https://github.com/voidr3aper-anon/ghost （搜索摘要，未核实元数据）
21. gotr00t0day/Linux-Malware-Evasion-Techniques — https://github.com/gotr00t0day/Linux-Malware-Evasion-Techniques （搜索摘要，未核实元数据）
22. 本地 Atomic-Lab 源码（当前工作树）：
    - `internal/pack/pack.go`、`internal/pack/pack_test.go`
    - `cmd/loader/main.go`、`cmd/loader/run_linux.go`、`cmd/loader/run_windows.go`、`cmd/packer/main.go`
    - `internal/persist/persist.go`、`internal/persist/shellinit.go`、`internal/persist/userunit.go`、`internal/persist/persist_windows.go`、`internal/persist/startup_windows.go`、`internal/persist/persist_test.go`
    - `internal/evasion/evasion.go`、`internal/evasion/probes_linux.go`、`internal/evasion/probes_windows.go`、`internal/evasion/masquerade_linux.go`、`internal/evasion/clean_linux.go`、`internal/evasion/timestomp_windows.go`、`internal/evasion/evasion_test.go`
    - `mirai/dlr/main.c`、`mirai/loader/src/{binary.c,main.c,server.c}`、`mirai/mirai/bot/{main.c,killer.c}`、`docs/MIRAI-LAB-EDITION.md`
23. GitHub API 限流说明（本次调研中匿名请求返回 HTTP 403 "API rate limit exceeded"）；后续统计改用 shields.io JSON 接口，已在上文逐项注明。
