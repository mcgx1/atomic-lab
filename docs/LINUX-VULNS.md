# 近年 Linux 漏洞候选清单（实验室调研，2022–2025）

> 用途：为 Atomic-Lab 的 Linux 漏洞插件 / `local_privesc_check` 提供近期 CVE 候选。
> **仅限隔离 Host-only VM / 自建靶机验证**；本清单不是自动化攻击公网的指南。版本/修复状态以发行版安全公告为准，Linux 发行版常回移补丁，不能只看上游版本号。

## 1. 高价值漏洞一览

| CVE / 名称 | 年份 | 类型 | 影响组件 / 大致范围 | 前置条件 / 利用特点 | 与本项目结合方式 |
|---|---:|---|---|---|---|
| **CVE-2024-1086** nf_tables UAF/double-free | 2024 | Linux 内核本地提权 (LPE) | netfilter `nf_tables`；受影响内核需按发行版公告核实（Ubuntu 22.04/20.04/18.04 等旧内核已修复于后续版本） | 本地非特权用户；依赖 `CONFIG_USER_NS` + `CONFIG_NF_TABLES`；通过 `NF_DROP` verdict 错误触发 double free/UAF → 提权。Ubuntu 建议无需要时禁用 unprivileged userns 缓解 | `local_privesc_check` 候选（low/hint）；真实利用需 PoC + disposable VM，`local_privesc_run` 默认禁用 |
| **CVE-2023-32233** nf_tables anonymous set UAF | 2023 | Linux 内核 LPE | Linux kernel through 6.3.1；nf_tables batch 处理匿名集合时 UAF | 本地非特权用户；可读写内核内存并提权 | `local_privesc_check` 候选（low）；按内核版本提示，需发行版补丁状态核验 |
| **CVE-2023-0386** OverlayFS capability copy-up | 2023 | Linux 内核 LPE | OverlayFS 子系统的 uid mapping / 将带 capability 的 setuid 文件从 nosuid 挂载复制到另一挂载；Ubuntu 22.04/22.10 已修复 | 本地用户；依赖 OverlayFS 环境（容器/用户命名空间常见）；CVSS 7.8 | `local_privesc_check` 候选（low）；可在 lab 容器/VM 环境验证 |
| **CVE-2022-0847** Dirty Pipe | 2022 | Linux 内核 LPE | `copy_page_to_iter_pipe`/`push_pipe` 未初始化 flags；内核 5.8+，修复于 5.16.11 / 5.15.25 / 5.10.102（发行版回移不同） | 本地非特权用户；可覆盖只读 page cache 文件（如 SUID 二进制）提权 | `local_privesc_check` 候选（medium，版本范围 5.8–<5.16.12）；不自动执行内核 PoC |
| **CVE-2023-4911** Looney Tunables | 2023 | glibc 动态加载器 LPE | GNU C Library `ld.so` 处理 `GLIBC_TUNABLES` 时缓冲区溢出；glibc 2.34+ 受影响（发行版补丁不同） | 本地用户；构造 `GLIBC_TUNABLES` 启动 SUID 程序提权；Debian 修复于 2.36-9+deb12u3 等 | `local_privesc_check` 候选（low，需核对 glibc 版本）；真实利用需 lab PoC harness |
| **CVE-2025-32463** sudo `--chroot` nsswitch | 2025 | sudo 本地 root | sudo < 1.9.17p1；`--chroot` 使用用户可控目录下的 `/etc/nsswitch.conf`；Ubuntu 24.04/24.10/25.04 修复，22.04 及更早不受影响 | 本地用户；需要可用的 sudo 授权/规则触发条件；Ubuntu CVSS 9.3 Critical | `local_privesc_check` 候选（low，需核对 sudo 版本与 sudoers 权限）；不自动执行 |
| **CVE-2024-6387** regreSSHion | 2024 | OpenSSH 服务端未认证远程竞争条件 | OpenSSH server 8.5p1–9.7p1（上游修复 9.8p1；Ubuntu 各版本已发补丁）；glibc Linux 环境 | 未认证远程攻击者；需在 `LoginGraceTime` 内触发信号处理竞争，利用复杂/竞争窗口小；Ubuntu CVSS 8.1 High，缓解可设 `LoginGraceTime 0` | 适合作为 **远程服务插件候选**（先做 SSH banner 指纹/版本检查与安全检测；真实 RCE 需专门 harness，不能伪造成功） |
| **CVE-2024-3094** xz/liblzma 后门 | 2024 | 供应链后门（非普通 CVE 漏洞） | xz-utils 5.6.0/5.6.1 源码发布包被植入后门，构建时篡改 liblzma；可影响链接 liblzma 的 sshd 等；Ubuntu 官方发布版本未受影响（仅 noble-proposed 曾出现并被移除） | 不是可远程触发的协议漏洞；检测重点为包版本/构建来源与发行版公告；CVSS 10.0 | 可做 **资产/软件版本盘点规则**（检查 xz/liblzma 版本与发行版建议）；不编写后门载荷 |
| **CVE-2024-0582** io_uring pbuf ring | 2024 | Linux 内核 UAF/内存泄漏（潜在 LPE） | io_uring `IORING_REGISTER_PBUF_RING` 注册/映射/释放流程；Debian 修复版本见公告 | 本地用户；可导致 crash 或潜在提权；需按发行版内核确认 | 可选 `local_privesc_check` 扩展候选（需核实内核与 io_uring 配置） |

## 2. 对 Atomic-Lab 的建议映射

### 2.1 已有 `local_privesc_check`（只读候选）
已把上述本地提权候选加入 `internal/agent/tasks.go` 的只读候选输出（包括 Dirty Pipe、CVE-2024-1086、CVE-2023-32233、CVE-2023-0386、Looney Tunables、CVE-2025-32463 等）。它只读取 os-release / kernel release 并返回**需要人工核验的候选**，不执行任何提权载荷。

- `Local Privesc Run` 仍默认 `EnablePrivescRun=false`；开启后当前构建返回 `ERR_LAB_HARNESS_REQUIRED`，不会伪造成功。
- 若要真正验证内核 LPE：在 disposable lab VM 快照中，人工/独立 harness 使用对应 PoC；每次测试后恢复快照。

### 2.2 远程服务插件候选（`internal/propagation/exploit`）
优先考虑适合自动化指纹/检测、且能在 mock/Host-only lab 中验证的：
1. **OpenSSH regreSSHion (CVE-2024-6387)**：已实现 `V-13-openssh-regresshion`（见 `internal/propagation/exploit/openssh_regresshion.go`）：SSH banner 解析 + OpenSSH 8.5p1–9.7p1 候选 Check（confidence 0.5，提示需核对发行版补丁）；Exploit 诚实返回 `lab_harness_required`，不伪造 RCE；auto 模式默认端口 22 会自动尝试该检测插件。
2. **CUPS / 打印服务链**、**Samba / SMB**、**glibc iconv/其他服务漏洞**：需继续调研近期公告后决定是否添加插件。
3. 内核 LPE 不建议作为远程 worker 插件自动扫描（需要已登录/本地执行权限）；应归入 Agent `local_privesc_check` 与 lab harness。

### 2.3 不进自动利用的项
- **CVE-2024-3094 xz 后门**：属于供应链后门，不是常规 exploited-in-the-wild 漏洞；只做版本/来源盘点与修复建议。
- 内核 LPE 的自动 `local_privesc_run` 仍需显式 lab 开关与独立 harness；不进入默认自动利用。
- `local_privesc_run` 支持运维人员将独立 lab harness 可执行文件放入 `PrivescHarnessDir`，命名为 `<CVE>`（Windows 可 `<CVE>.exe`）：仅在 `EnablePrivescRun=true`、CVE 属于 `LocalPrivesc` 目录时，Agent 直接执行该文件（不经 shell，60s 超时，512KiB 输出限制）；默认构建不捆绑任何 exploit 二进制。
- **实验性内置 lab harness（Linux amd64 + `-tags atomicexperimental`）**：`CVE-2022-0847`（Dirty Pipe）位于 `internal/agent/builtin_privesc_linux.go`，默认 Agent 构建不包含该 harness（返回外部 harness 路径或 `ERR_LAB_HARNESS_REQUIRED`）；需显式 `go build -tags atomicexperimental` 才会编译。它通过 Dirty Pipe 覆盖一个 root setuid ELF 二进制（如 `/usr/bin/su`）首页并执行自制 x86_64 ELF payload，验证 UID=0 标记后恢复。仅当 `EnablePrivescRun=true` 且 payload 为 `{"cve":"CVE-2022-0847"}` 时触发；只支持 linux/amd64，且尚未在真实受影响内核 VM 上验证。实验模式仍需严格 disposable 快照并自担风险；其他 CVE 通过 `PrivescHarnessDir/<CVE>` 外部 harness。

## 3. 权威来源（已检索/阅读）

- CVE-2024-1086（Ubuntu Security：描述、CVSS 7.8、缓解、版本状态）：https://ubuntu.com/security/CVE-2024-1086
- CVE-2023-32233（Debian Security Tracker：描述、受影响范围 through 6.3.1、修复版本）：https://security-tracker.debian.org/tracker/CVE-2023-32233
- CVE-2023-0386（Ubuntu Security：OverlayFS 描述、CVSS 7.8、Ubuntu 修复版本）：https://ubuntu.com/security/CVE-2023-0386
- CVE-2022-0847（Debian Security Tracker：Dirty Pipe 描述、修复版本、Dirty Pipe 参考）：https://security-tracker.debian.org/tracker/CVE-2022-0847
- CVE-2023-4911（Debian Security Tracker：Looney Tunables 描述、glibc 修复版本）：https://security-tracker.debian.org/tracker/CVE-2023-4911
- CVE-2025-32463（Ubuntu Security：sudo chroot 描述、CVSS 9.3、修复版本）：https://ubuntu.com/security/CVE-2025-32463
- CVE-2024-6387（Ubuntu Security：regreSSHion 描述、CVSS 8.1、版本状态、缓解）：https://ubuntu.com/security/CVE-2024-6387
- CVE-2024-3094（Ubuntu Security：xz/liblzma 后门描述、CVSS 10.0、Ubuntu 受影响状态）：https://ubuntu.com/security/CVE-2024-3094
- CVE-2024-0582（Debian Security Tracker，搜索摘要）：https://security-tracker.debian.org/tracker/CVE-2024-0582
- NVD CVE-2024-1086：https://nvd.nist.gov/vuln/detail/CVE-2024-1086
- NVD CVE-2024-6387：https://nvd.nist.gov/vuln/detail/CVE-2024-6387

## 4. 使用提醒

- 版本范围仅为调研摘要：Ubuntu/Debian/RHEL 等发行版会把补丁回移到旧内核版本号，**必须看发行版安全公告/实际包版本**。
- 所有 CVE 的 PoC / 利用测试只能在隔离 lab VM 快照中进行；不要对公网/未授权主机运行。
- 自动 `mode=auto` 当前能自动探测开放端口并调用现有插件；新增内核 LPE 不会自动执行，仍由 Agent 候选报告 + 人工 lab harness 完成。

## 5. 主流 Linux 远程服务漏洞插件（已封装，2026-12-26）

以下三个是主流、广泛被扫描利用的 Linux 服务端漏洞，已按 `ExploitPlugin` 接口实现并注册进 `DefaultRegistry`，Worker 的 `deliverySupportedKind` 已允许其 Executor 承载制品投递：

| 插件 ID | CVE | 目标 / 版本 | 检查（只读） | 利用 / Executor | 测试 |
|---|---|---|---|---|---|
| `V-22-redis-lua-sandbox` | CVE-2022-0543 | Debian/Ubuntu 打包的 Redis（Lua 5.1 动态链接） | 无口令 Redis 上执行 `EVAL` 纯 Lua 表达式，探测 `package.loadlib` 是否可达；`NOAUTH` 直接判不可用 | 依次尝试 x86_64/aarch64/armhf/i386 的 `liblua5.1.so.0` 路径（可 `payload_options.redis_lua_lib` 指定），加载 `luaopen_io` 后经 `io.popen` 执行命令；`redis-lua-rce` Executor 支持 Run（每条命令一次 EVAL）与 base64 Upload | `redis_lua_test.go`：mock RESP 服务器覆盖漏洞/已修补（`SAFE`）、候选路径轮询（首个路径 `NOLIB`、第二个成功）、Executor Run/Upload/Close |
| `V-23-webmin-15107` | CVE-2019-15107 | Webmin 1.890–1.920，`passwd_mode=2`（过期密码修改启用） | HTTP(S) 指纹识别 `MiniServ`/Webmin 登录页；向 `/password_change.cgi` POST `expired=2&old=test\|echo <marker>&new1=...&new2=...`，响应含 marker 即漏洞 | 同一注入点执行任意 shell 命令；`webmin-cve-2019-15107` HTTP Executor，用 begin/end 标记界定输出；支持 Run/Upload（4 MiB） | `webmin_15107_test.go`：httptest mock（漏洞/已修补）、TLS 自签默认 https 路径、Executor Run/Upload/Close |
| `V-24-vsftpd-234-backdoor` | CVE-2011-2523 | vsftpd 2.3.4（2011 年被植入后门的源码包） | 仅读 FTP 220 banner 解析版本，**不发触发指令**；版本恰为 2.3.4 则报告候选 | Exploit 发 `USER anonymous:)` + `PASS` 触发后门，随后回连目标 6200/tcp（`payload_options.backdoor_port` 可覆盖），返回 `vsftpd-backdoor` 行协议 Executor，支持 Run/Upload | `vsftpd_backdoor_test.go`：mock FTP + mock 后门 shell；校验 Check 未触发后门、Exploit 触发并执行 `id`/echo/Upload、已修补版本拒绝 |

另外修复 **Ghostcat (CVE-2020-1938)** 的实现：之前的 AJP ForwardRequest 直接用 `req_uri=/WEB-INF/web.xml`，真实 Tomcat 会被安全约束拦截导致漏报；现已改为普通 `req_uri=/index.txt` 并携带经典 PoC 所需的 `javax.servlet.include.request_uri=/`、`javax.servlet.include.path_info=/WEB-INF/web.xml`、`javax.servlet.include.servlet_path=/` 三个属性。仍保持诚实边界：仅确认文件读取，不伪造 RCE。

Worker auto 默认端口新增 `10000`（映射 https）与 `21`（映射 ftp），使 Webmin 与 vsftpd 插件能被 `mode=auto` 命中。

**边界说明**：三个插件均只在 mock 服务器（loopback）上验证过协议/状态机与已修补拒绝逻辑，尚未在真实受影响 VM 上验收；对上表版本范围外的发行版回移补丁需以实际包为准。内核本地提权类（CVE-2024-1086、CVE-2023-32233、CVE-2023-0386、CVE-2023-4911、CVE-2025-32463、CVE-2024-0582、CVE-2022-0847）维持 `local_privesc_check` 候选提示 + 外部/实验 harness 路线，不作为远程 worker 插件自动利用；CVE-2024-6387 仍为 banner 候选检测。

## 6. 内置本地提权利用 harness（真实利用，2026-12-26 更新）

`local_privesc_run`（仍需显式 `-enable-privesc-run` / `EnablePrivescRun=true`，默认关闭）在 Linux 上现在内置三个**真实利用尝试**（不是只读候选、不伪造成功）：

| CVE | 内置 harness | 架构 | 利用逻辑 | 成功判据 |
|---|---|---|---|---|
| **CVE-2022-0847** Dirty Pipe | `builtin-dirtypipe-suid-elf` | linux/amd64 | 已移除 `atomicexperimental` 构建标签，**默认 linux/amd64 agent 即内置**：Dirty Pipe 覆盖 root setuid ELF（如 `/usr/bin/su`）首部并执行自制 x86_64 ELF payload（setuid(0)/setgid(0) 后以 euid 0 创建 marker） | marker 文件属主 UID=0 且内容 `ROOT`；随后恢复目标首部。失败/超时会尝试恢复并返回错误 |
| **CVE-2021-4034** PwnKit | `builtin-pwnkit-gconv-path` | linux/amd64、linux/arm64 | 在 `/tmp` 构造 `GCONV_PATH=./{gconv-modules,pwnkit.so}`（内嵌由 `assets/pwnkit_gconv.c` 用 Zig 交叉编译的 gconv 模块）；以空 argv（argc==0）`ForkExec("/usr/bin/pkexec", [], env)`，env 首项为裸字符串 `pwnkit`、`PATH=GCONV_PATH=.`、`CHARSET=PWNKIT`、`SHELL=pwnkit`、`ATOMIC_PWNKIT_CMD=<root命令>`；pkexec 重新执行时通过 iconv 加载模块，构造函数 `setgid(0)/setuid(0)` 后以 root 执行命令并退出 pkexec | 根命令写入的 marker 文件属主 UID=0 且内容包含 `uid=0(root)`；同时返回 pkexec 输出 |
| **CVE-2019-14287** sudo `-u#-1` | `builtin-sudo-uid-minus-one` | 全 Linux 架构 | 真实执行 `sudo -n -u#-1 /bin/sh -c "id -u; id"`；利用旧 sudo（<1.8.28）在 `ALL=(ALL, !root)` 规则下对 uid -1 的误判 | 退出码 0 且输出含 `uid=0(root)`（或首行 `0`）；否则返回 `ERR_HARNESS_FAILED` 与实际输出 |

- **构建**：`internal/agent/assets/pwnkit_amd64.so`（6832 B）与 `pwnkit_arm64.so`（7176 B）已随源码内嵌（`go:embed`）；重新生成用 `scripts/build-pwnkit-assets.ps1`（需要 Zig，`zig cc -target x86_64-linux-gnu / aarch64-linux-gnu -shared -fPIC`）。Zig 工具链仅在构建机 `..\.tools\zig` 使用，不随仓库分发。
- **测试**：Windows 构建机可验证的部分已覆盖——`TestPwnkitEnvOrderAndGconvTree`（env 首项/顺序、gconv 目录布局、空模块拒绝）、`TestEmbeddedPwnkitAssetsAreELFSemantics`（ELF ET_DYN、EM_X86_64/EM_AARCH64、存在 `.init_array` 构造函数节）、`TestSudoUidMinusOneArgsAndParser`（参数向量与 root 输出解析、防误报）；Linux-only 的 `TestDirtyPipeOverwriteRejectsInvalidOffsets` 保持交叉编译。**真实漏洞 VM 运行时验收仍待完成**（本机为 Windows，无法执行 Linux 提权）。
- **边界**：三个 harness 都要求 Agent 以非 root 用户运行（已是 root 直接报错，不冒领成功）；目标已修补时返回 `ERR_HARNESS_FAILED` 并附带实际输出。`resolvePrivescCVE` 仅接受 `LocalPrivesc=true` 的目录条目；`CVE-2021-4034`、`CVE-2019-14287` 已加入 `linuxvuln.Catalog`，`local_privesc_check` 也新增 `sudo_uid_neg1` 候选提示。
- **仍未内置真实利用的重型内核/堆利用**（CVE-2024-1086、CVE-2023-32233、CVE-2023-0386、CVE-2023-4911、CVE-2025-32463、CVE-2024-0582、CVE-2021-3156 等）：继续走 `PrivescHarnessDir/<CVE>` 外部 harness 路线，不伪造成功。这些需要逐版本内核/glibc 的堆布局与大量可靠性调优，不适合以未经验证的代码直接并入默认 Agent。
