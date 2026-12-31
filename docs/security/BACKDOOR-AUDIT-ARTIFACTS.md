# Atomic-Lab 制品、凭据与 botnet-sources 后门审计

- 审计日期：2026-12-31（Asia/Shanghai）
- 审计对象：`Y:\源码\源码\atomic-lab-main`
- 审计方式：**只读静态审计**。未运行任何下载得到的脚本、程序或二进制；未对 GitHub、C2、Shodan、Censys、Tox 或任何外部主机发起网络请求。
- 一句话结论：**在第一方源码和 `bin/` 制品中未发现可确认的隐藏后门、真实生产凭据、外部 C2 回连地址或密钥外泄。** `botnet-sources` 的 120 个 ZIP 全部通过 SHA-256/字节数校验，解压统计与目录清单逐仓库一致；风险主要来自下载集合中**显式恶意工具的宿主持久化能力**，以及少数仓库的**构建/安装期远程代码获取**，不是被篡改的隐藏钩子。

> 以下路径除特别说明外，均相对 `atomic-lab-main/`。

---

## 1. 方法与范围

### 1.1 检查范围

| 范围 | 处理方式 |
|---|---|
| 第一方源码、配置、脚本、文档、Mirai 实验栈、`integrations/` | 枚举并扫描文本文件；重点规则扫描后回读上下文；核对二进制中的预期端点与源码对应关系 |
| `bin/` | 共 34 个文件、208.59 MiB：13 个 PE、21 个 ELF（其中 `bin/mirai/` 12 个）。全部做 ASCII + UTF-16LE 字符串提取（不执行）；覆盖题目点名的 `bin/*.exe` 和 `bin/mirai/**`，并额外覆盖其余 `bin` 制品 |
| `botnet-sources/` 完整性 | 读取 `_manifests/catalog.csv`、6 个 `manifest.jsonl`，逐个计算 120 个 ZIP 的 SHA-256/大小，核对解压目录、文件数与字节数；读取 ZIP 中央目录检查路径穿越、绝对路径、符号链接与重名条目 |
| `botnet-sources/` 构建/打开风险 | 枚举全部 89,561 个解压文件与目录名；检查 `.git`/hooks、`.gitmodules`、`.vscode`、`.idea`、`.devcontainer`、`package.json` 生命周期脚本、`setup.py`/`pyproject.toml`、`Makefile`/CMake、MSBuild 前后构建事件、`build.rs`、PowerShell/批处理/Shell 脚本中的远程执行与宿主持久化模式 |
| 下载与目录工具 | 逐行阅读 `botnet-sources/_tools/download-repo.mjs` 与 `make-catalog.mjs`，核对网络目标与子进程调用 |
| 顶层异常文件 | 检查 `atomic-lab-main` 根目录所有文件、点文件、备份/密钥/环境文件与自动生成残留 |

### 1.2 排除范围

- 做凭据扫描时按任务要求排除了：`botnet-sources/**`、`bin/**`、`third_party/toxnetv2/cross_libs/**`、`third_party/c-toxcore-*/**`、`third_party/_mirai-2016/**`。
- 另外排除了 `third_party/toxcore-0.2.25-windows-x86_64/**`（随附的预编译 Tox Windows 依赖包，含 13 个 exe/dll 与静态库），未对其做秘密扫描。
- `internal/botnet/**`、`internal/propagation/exploit/**` 有其他代理同时修改；本次只按审计当时快照检查，不对其源码正确性下结论，也没有改动它们。

### 1.3 使用的检查

- PowerShell 5.1 / .NET：文件枚举、SHA-256、ZIP 中央目录读取、原始字节字符串提取（ASCII 与 UTF-16LE）、正则秘密与域名/IP 规则扫描。
- 文本规则覆盖：GitHub/Slack/Google/AWS/Stripe/OpenAI 风格令牌、JWT、Discord/Telegram webhook、URL 内嵌口令、Bearer 令牌、PEM 私钥、SSH 密钥、钱包地址、泛型 `password/token/secret/api_key` 赋值、64 位十六进制串。
- 人工回读：对每个命中项核对调用点、预期用途、是否测试夹具；对 `botnet-sources` 的构建入口和异常路径回读源码。
- 本机没有可用的 `git` 命令，也没有 `.git` 目录；无法做 Git 历史、提交差异或 tracked/untracked 核验。

---

## 2. 凭据与密钥扫描

### 2.1 扫描结果摘要

- 范围内共 2,233 个文件；成功作为文本/二进制内容扫描 2,077 个，跳过 156 个二进制、图片、数据库或超大文件，读取失败 0 个。
- **真实生产凭据：0 个。** GitHub/Slack/AWS/Google/Stripe/OpenAI 风格密钥、JWT、Discord/Telegram webhook、带口令 URL、Bearer 字面量、真实 PEM 私钥、SSH 私钥、钱包地址均未发现。
- 高置信度规则在源码中只命中 3 个 `-----BEGIN ... PRIVATE KEY-----` 头，全部是 Go 单元测试里的**明显假密钥夹具**，详见下表。
- 泛型凭据赋值命中中，唯一不属于测试/文档的是 `internal/credpack/default_pack.json` 的 68 条默认口令；这是仓库明确声明的内置默认凭据包，不是误提交的真实密钥。
- 对 `internal/agent/agent-test-*` 下的 19 个测试遗留 SQLite 文件（含 4 个 `-wal/-shm` 边车）做原始字符串扫描：未命中 URL、JWT、GitHub/AWS 或 PEM 规则；属测试残留，不是凭据泄漏。

### 2.2 发现项表

| ID | 严重度 | 位置 | 值（脱敏） | 分类 | 处置建议 |
|---|---|---|---|---|---|
| F-01 | 中 | `mirai/mirai/cnc/schema.sql:33-38, 77-80`；`docs/MIRAI-LAB-EDITION.md:242-246`；`mirai/README.md:110-114`；`mirai/mirai/cnc/database_test.go:320` | 用户名 `admin`；口令 `Mira…Me!`；库内仅存 `sha256:add3bb47…` | **已文档化的实验引导凭据**，不是外部泄漏。用于本地隔离 Mirai CNC；若暴露到非隔离网络即成为默认管理员口令 | 首次登录后立即改密；发布构建不要把固定种子作为唯一管理员；强制首次改密或按安装随机化 |
| F-02 | 信息 | `internal/credpack/default_pack.json:4-71` | 68 组 IoT/路由器默认 `用户名/口令`（如 `xc35…`、`vizx…`） | 有意随源码分发的公开默认凭据库，供 `propagator-worker -cred-pack` 使用；不是站点/个人真实口令 | 保留；明确仅用于授权实验靶机；不要把它误报为密钥泄漏 |
| F-03 | 信息 | `internal/agent/postexploit_test.go:167-170`；`internal/stealer/stealer_test.go:46, 49, 55, 60` | 测试用 PEM 头 + 占位 body；`aws_secret_access_key=<fixture>`；`DB_PASSWORD=<fixture>` | Go 测试临时目录内的假凭据夹具；仅用于验证“窃取器能否识别并上报” | 无需清理；属测试覆盖 |
| F-04 | 信息 | `internal/api/api_test.go:70-71`；`internal/persist/persist_test.go:187, 192`；`internal/config/config_test.go:97`；`cmd/loader/loader_common_test.go:39` | `admin-…` / `viewer-…` 测试令牌；`ssh-ed25519 …LabOnlyKeyPlaceholder…`；64 hex 只读测试 key；`ALPK_KEY=supe…` | 测试夹具、占位公钥、测试口令，不可用于实际服务 | 无需清理 |
| F-05 | 信息 | `integrations/toxnetv2/internal/bootstrap/bootstrap.go:44-70` | 5 个 64-hex 公钥（`7E56…` 等）、公开 Tox DHT bootstrap 地址 | 公共 Tox DHT bootstrap 节点与**公钥**；不是私钥、API Key 或用户秘密 | 保留；若节点列表过期可更新，但不在本次安全问题范围 |

### 2.3 未命中的规则与另一类误报

- 钱包地址规则命中 17 处，均为误报：`internal/protocol/frame_test.go:53` 的测试字符串，以及 libsodium 测试向量/CMake 哈希中的十六进制串。无真实 BTC/ETH/XMR/TRON 地址。
- 测试或文档中出现了 `ATOMIC_LAB_PASSWORD=<lab...>`、`<DB_PASSWORD>` 等占位符，但没有实际值；`cmd/*` 中相应口令/token 的默认来源是环境变量或空字符串，未硬编码真实值。
- 文档中的 `hackforums.net`、`github.com/mcgx1/atomic-lab`、NVD/Debian/Ubuntu/CVE 参考链接均为项目文档或研究引用，不是回传端点。

---

## 3. 二进制制品字符串审计

### 3.1 总量与结论

- 扫描了 `bin/` 下全部 **34 个制品**（13 个 PE、21 个 ELF）；`bin/mirai/` 12 个。未执行、未加载、未调试、未反汇编；仅从原始字节提取 ASCII/UTF-16LE 可打印串。
- **未发现**：Discord/Telegram webhook、pastebin/requestbin/OAST/交互式回连域名、GitHub/Slack/AWS 等令牌、`Bearer` 字面令牌、PEM/OpenSSH 私钥、证书私钥、钱包地址、`enr_...` 形式的嵌入 enrollment ID、硬编码外网 C2 域名或公网 C2 IP、明文 `MiraiLab-ChangeMe!` 或 `AKIA...` 类密钥。
- 域名/IP 规则的原始命中量较大（域名候选 57 个、IPv4 命中 417 次/30 个候选），但逐类复核后都是 Go 运行时/依赖模块名、ASN.1 OID/符号与版本串、压缩/随机字节误匹配，或预期研究链接。**没有发现题目所找的“意外外部端点”。**

### 3.2 需逐项说明的具体字符串

| 制品 | 偏移（文件内） | 编码 | 提取串（为可读性截断） | 评估 |
|---|---:|---|---|---|
| `c2-tool.exe` | `0x4BDDAB` | ASCII | `https://raw.githubusercontent.com/The-Z-Labs/linux-exploit-suggester/master/linux-exploit-suggester.sh` 紧邻 `Linux` | 对应 `internal/linuxvuln/tools.go:22-24` 的**人工工具清单**；不是自动下载器。尾部 `Linux` 是 Go 只读串相邻拼接，不是 URL 的一部分。二进制内未发现自动拉取逻辑 |
| `c2-tool.exe` | `0x4B894A`、`0x4B9590`、`0x4AFCDB`、`0x4BC3C2`、`0x4B7F1D` | ASCII | `github.com/The-Z-Labs/linux-exploit-suggester…`、`github.com/diego-treitos/linux-smart-enumeration…`、`github.com/liamg/traitor…`、`github.com/Notselwyn/CVE-2024-1086/releases/download/v1.0.0/exploit…`、`github.com/xairy/linux-kernel-exploitation…` | 与 `internal/linuxvuln/tools.go:20-57` 同一份精选清单一致；README 说明这些工具由操作员手工获取，不由程序自动运行 |
| `c2.exe` | `0x67DC0A` | ASCII | `https://api.shodan.iogateway:` | 真实源码常量为 `https://api.shodan.io`（`internal/automation/automation.go:367`）；`gateway:` 是相邻串。属于显式可选 Shodan 客户端，不是隐藏回连；二进制内未发现密钥 |
| `c2.exe` | `0x680A7E` | ASCII | `https://search.censys.ioconfig:` | 真实源码为 `https://search.censys.io`（`internal/automation/automation.go:424`）；`config:` 是相邻串。显式可选 Censys 客户端 |
| `propagator-worker.exe` | `0x5B7590`、`0x5B75BC` | ASCII | `https://127.0.0.1:7443worker`、`https://127.0.0.1:8443artifact` | 实际地址是回环 `https://127.0.0.1:7443` 与 `https://127.0.0.1:8443`（`cmd/propagator-worker/main.go:38, 50`）；尾部单词为相邻串。仅本机 RPC/API，符合预期 |
| `mirai/loader` | `0xC01` | ASCII | `http://%s:%u/bins/mirai.%s` | 运行时 URL 模板；主机/端口由编译期宏注入。`scripts/build-mirai.ps1:92-104` 未覆盖 loader 主机宏，`mirai/loader/src/headers/config.h:20-33` 默认 `127.0.0.1:8080`，不是公网地址 |
| `mirai/mirai.x86_64` | —（C2 被按运行时表 XOR 混淆） | — | 未出现明文公网 C2 | 通过源码+构建参数核对：`mirai/mirai/bot/config.h:22-33` 默认 CNC `127.0.0.1:23`、扫描回调 `127.0.0.1:48101`；`table.c:25-36,111-116` 只把这两个编译期主机写入混淆表；`scripts/build-mirai.ps1:82-88` 未传入公网 `-DMIRAI_CNC_HOST`。此项为静态源码对照结论，**未做反汇编或运行时解码验证** |
| `mirai/cnc.exe`、`mirai/cnc-linux-amd64` | `0x2BE9EA`、`0x2B0A16` | ASCII | `Ex: 8.8.8.8,127.0.0.0/29` | 管理员帮助文本里的示例目标；不是 C2/回连地址 |
| `propagator-worker.exe` | `0x5DAABB` 起 | ASCII | `xc3511`、`vizxv`、`ipcam_rt5350`、`raspberry` 等 | 来自 `internal/credpack/default_pack.json` 的嵌入默认凭据库，属预期数据（F-02）；不是硬编码真实凭据 |

### 3.3 已复核的误报模式

- `http://upgradeUpgradechunkedCreatedIM`、`http://RefererversionFloat64…`：Go 标准库只读字符串区相邻拼接，不是 URL。
- `https://H9`、`https://127.0.0.1:7443worker`、`https://api.shodan.iogateway:` 等：正则跨过 Go 字符串边界，把相邻符号吃进主机/路径。已回读源码去噪。
- `lg.hk`、`t0.sh`、`5.uk`、`9.uk`：随机/压缩数据或符号字节恰好满足 TLD 规则，不是域名；例如 `lg.hk` 在所有命中制品中位于同一段非文本字节。
- `1.1.1.1`、`2.5.4.62` 等“IP”：实为 Go 符号后缀或 ASN.1 OID 片段（如 `2.5.4.102.5.4.112…`）；只有 `127.0.0.1`、`127.0.0.0`、`192.168.0.1`、`192.168.56.0`、`10.0.0.0`、`255.255.255.255` 与 Mirai 帮助示例 `8.8.8.8` 是实际点分 IPv4 字面量。
- `c2-tool.exe` 的 `sk-ecdsa-sha2-nistp256-cert-v01` 被 OpenAI 风格规则误命中，实际是 SSH 密钥算法名。

---

## 4. `botnet-sources` 完整性与构建风险

### 4.1 清单、ZIP 与解压目录

| 检查项 | 结果 |
|---|---|
| `catalog.csv` 总行数 | 122 个去重仓库 |
| 成功下载 | **120**（iot-botnets 20、c2-frameworks 27、loaders-evasion 21、ddos-tools 24、vuln-pocs 12、ecosystem-extras 16） |
| 未完成 | 2：`illusionsec/DDOS-archive`（too_large）、`0x4meliorate/toxnet`（未找到/无默认分支） |
| ZIP 存在 | 120/120 |
| ZIP 字节数 | 120/120 与 `catalog.csv` 及各自最终下载 manifest 记录一致；合计 1,466,970,524 字节（1,399.02 MiB） |
| ZIP SHA-256 | 120/120 与 manifest 的 `archive_sha256` 一致；**0 个不匹配** |
| 解压目录存在 | 120/120 |
| 解压文件数/字节数 | 120/120 与 `catalog.csv` 逐仓库一致；合计 **89,561 文件 / 2,464,810,003 字节（2,350.63 MiB）** |
| 孤立/缺失 ZIP | 0 |
| 下载工具记录的路径 | manifest 中的 `dest`/`zip` 仍指旧目录 `源码\github-botnet-sources\…`，与最终 `atomic-lab-main\botnet-sources\…` 不一致；只影响追溯可读性，不影响 SHA/内容校验。`_logs/batch.log` 同样记录旧路径 |

未执行 `make-catalog.mjs` 或下载脚本；上述校验为独立只读计算。`make-catalog.mjs` 自身并不校验 SHA，它只统计状态和文件大小，因此不能替代本次手工完整性校验。

### 4.2 ZIP 条目、符号链接、重解析点与隐藏文件

- 120 个 ZIP 中央目录均可打开（98,235 个条目）。
- **路径穿越 0 个，绝对路径 0 个**（未发现 `../`、`..\`、`/` 开头或盘符开头条目）。
- ZIP 内符号链接 **24 个，分布于 4 个仓库**：
  - `ecosystem-extras/asarlashmit__ToxNetV2.zip`：18 个 `cross_libs/**/libsodium.so`、`libtoxcore.so`，目标均为同目录相对 `libsodium.so.23.3.0` / `libtoxcore.so.2`；
  - `iot-botnets/ifding__iot-malware.zip`：4 个 libssh `.so`，目标为同目录 `libssh.so.4` / `libssh_threads.so.4`；
  - `c2-frameworks/hoangtuvungcao__hydra_botnet_p2p.zip`：`README.md -> docs/README.md`；
  - `ecosystem-extras/TokTok__c-toxcore.zip`：`other/deploy/apple/LICENSE -> ../../../LICENSE`（仍在目标仓库根目录内，不是绝对路径或宿主路径）。
- ZIP 内有 **2 个完全重名条目**（均在 `iot-botnets/gelusus__wxvl.zip`）：
  - `wxvl-main/doc/2025-06/nps之Socks流量分析以及未授权复现.md`
  - `wxvl-main/doc/2026-04/人工智能重要安全漏洞的通报-openclaw多个安全漏洞.md`
  - 当前解压目录文件数与 `catalog.csv` 一致，表现为后者覆盖前者；不是目录外写入，也未发现据此形成的隐藏文件，但完整性上应视为“重名条目导致的覆盖”异常。
- 解压后的 `botnet-sources/` 目录树：**0 个 Windows 重解析点/符号链接/联接点**（安全遍历未进入链接）。扫描有 3 个文件因 Windows 260 字符路径限制无法单独 `GetAttributes`，均位于 `iot-botnets/gelusus__wxvl/doc/`；该仓库 ZIP 本身没有符号链接，且解压文件统计仍与清单一致。**未把这 3 个文件的属性校验声称为已完成。**
- 未发现 `.git/` 目录、`.git/hooks`、`.lnk`、`.reg`、用户目录 `.ssh`、用户 `authorized_keys`。唯一 `authorized_keys` 是 `iot-botnets/ifding__iot-malware/busybotnet/libssh-0.7.4/tests/keys/.ssh/authorized_keys`，属于 libssh 测试密钥夹具（内容是公开测试 RSA 公钥），不是宿主机授权文件或私钥。
- 未发现 `.env`、`.env.local`、`.npmrc`、`.gitconfig`、`.git-credentials`、`.netrc`、`.pypirc`、`.pgpass` 等凭据文件；`.bashrc`/`.profile`/`.zshrc`/`known_hosts`/`id_rsa`/`id_ed25519` 文件数为 0（存在包含这些路径字符串的恶意脚本，不是当前目录中实际存在的密钥文件）。

### 4.3 打开/克隆/构建时可能执行的钩子与脚本

| 检查面 | 发现 | 评估 |
|---|---|---|
| `.gitmodules` | 8 个文件；URL 指向 `github.com` 上的 spdlog、nlohmann/json、toml11、TokTok/cmp、Rust-for-Linux/linux、upx vendor、wazero 文档主题、netipx corpus 等 | 均为正常公开 GitHub 仓库；没有凭据或非 GitHub 主机。当前集合是 codeload ZIP，不含 `.git`；`git submodule update` 仅在使用 Git 初始化仓库后才会联网 |
| Git hooks / `.vscode/tasks.json` / `.code-workspace` | 0 个 `.git/hooks`、0 个 `tasks.json`、0 个 `.code-workspace` | **未发现仅打开仓库即由编辑器执行的任务**。`zarkones/XENA` 的 3 个 `.vscode/launch.json` 只有调试配置，且 `AUTH_TOKEN` 是占位符 `yoursecrethere`，没有 `preLaunchTask` 或远程下载 |
| `.idea` | 2 个仓库仅有基础模块/检查 XML，无 workspace 运行配置或外部工具 | 无自动执行面 |
| `.devcontainer` | 5 个（ToxNetV2 fork×4、TokTok/c-toxcore×1），配置相同：`bash-command` 执行 `git submodule update --init --recursive`，并安装 apt 依赖 | 若操作员主动“Reopen in Container”会触发标准子模块拉取；未见 curl/PowerShell/宿主密钥读取。无 `.git` 时通常直接失败 |
| `package.json` 生命周期 | 10 个 `package.json`；唯一 `postinstall` 是 `ecosystem-extras/BishopFox__sliver/docs/sliver-docs/package.json`，执行本地 `node ./prebuild/run-prebuild.js` | 已逐个阅读 `prebuild/*.js`：只做本地读取/生成 JSON/写文件，无 `fetch`/`http`/`child_process`/`exec`；不是外部载荷 |
| `.pre-commit-config` | 2 个：nuclei-templates、Sliver vendor 下 mautrix | 仅使用公开 GitHub pre-commit hooks；只有操作员显式安装并运行 pre-commit 才执行 |
| `Makefile` / CMake | 267 个 Makefile/CMakeLists；543 个 `CMakeLists.txt`/`.cmake`。未发现 `file(DOWNLOAD)`、`FetchContent_Declare`、`ExternalProject_Add`；仅 1 处 `execute_process(COMMAND sh autogen.sh)`（`ifding/iot-malware` 的 json-c 本地脚本） | 未发现配置阶段自动下载并执行。若干 vendor/开发 Makefile 含 `curl … | sh` 或下载源码，见 4.4 |
| MSBuild 前后构建事件 | 244 个项目/属性文件，56 条事件命令，仅 8 种唯一命令：复制 `version.h`/配置头、调用 `GenVersion.bat`、`process.bat`、`wintest.bat` | 均为 libsodium/libpcap/json-c 的本地构建步骤，未发现网络、PowerShell 下载或宿主目录写入 |
| `build.rs` | 4 个；仅 `NeKroFR/rPack` 调 `cargo`/`cc`，`shard77/blackpill` 用 `cargo_metadata` | 未发现 `Command::new("curl")`、网络库或宿主密钥访问 |
| Shell/批处理/PowerShell | 776 个脚本；208 个命中远程/持久化/宿主敏感模式，绝大多数是恶意样本自身功能（见 4.4）。最高信号的 `curl/wget | sh` 仅 4 行：BYOB 注释、Flooodles rustup 安装、TL-BOTS 两次 NodeSource 安装 | 没有发现伪装成“自动 post-checkout”的钩子；显式运行样本脚本仍是高风险行为 |

### 4.4 高风险仓库（按“不得在宿主执行”处理）

| 风险 | 仓库/证据 | 性质与建议 |
|---|---|---|
| 高 | `c2-frameworks/malwaredllc__byob/byob/setup.py:53-78`；`c2-frameworks/malwaredllc__byob/byob/requirements.txt:2` | 当 `import pip` 失败且以 root 运行时，`setup.py` 直接 `exec(urlopen("https://bootstrap.pypa.io/get-pip.py").read())`，再以 `sudo` 运行 `pip install -r`；同时依赖未锁定的 `git+https://github.com/jtgrassie/pyrx.git#egg=pyrx`。URL 是官方 PyPA，不是攻击者域名，但这是**安装时远程代码执行且无哈希锁定**的真实构建链风险。不要运行 `python setup.py` / 按其手册安装 |
| 高 | `loaders-evasion/Aegrah__PANIX/panix.sh:435, 836, 1122`；`modules/setup_ssh_config.sh:265`；`modules/setup_adduser_hook.sh:231` | 显式的 Linux 持久化/rootkit 工具：写 SSH `authorized_keys`/`Match exec`/systemd/定时任务并建立反向 shell。不是隐藏钩子，但**运行即宿主持久化**；只读阅读不需要运行其中任何脚本 |
| 高 | `loaders-evasion/Trevohack__DynastyPersist/src/dynasty.sh:140-142, 167-169, 246, 265-274` | 明确安装 systemd/定时任务/APT pre-invoke 后门并 wget 拉取文件；属宿主持久化样本。不得执行或作为“构建脚本”运行 |
| 高 | `iot-botnets/threatland__TL-BOTS/TL.MISC/BIN.ARCHIVE/MIRAI/XMRMINER.86.105.49.215/a.sh:3-8`；`TL.P2P/P2P.jsp2p/jsp2p.sh:25, 34-36` | 归档包含 `crontab -r`、下载/执行 XMRig、外部 IP 拉取、`curl … | bash`。这是大型恶意软件样本集合，危险行为是样本内容，不是安装钩子；在宿主上打开/解压可以，执行脚本或跟随其中构建说明不可以 |
| 中 | `c2-frameworks/skoveit__skovenet/Makefile:50-61` | `make sgen` 用 `curl -fSL` 下载 `go.dev` 的 Go 工具链到 `sgen/assets/`，没有 SHA-256 校验；URL 官方但完整性未锁定。不要直接运行目标；如需构建，在自己的隔离构建环境先固定哈希 |
| 中 | `ddos-tools/franckferman__Floodles/install.sh:59` | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`，安装 Rust 时把远程脚本直接交给 shell。属标准 rustup 引导方式，但仍是显式远程代码执行；仅在一次性构建环境执行 |
| 中 | `ddos-tools/MatrixTM__MHDDoS/requirements.txt:9`；`ddos-tools/Doseuser__DDOSER/requirements.txt:9` | 直接依赖 `git+https://github.com/MatrixTM/PyRoxy.git`（MHDDoS 固定到 `ea0f88…`，DDOSER 未固定提交）；`pip install` 会拉取并构建外部仓库。未审计 PyRoxy 内容，不能保证安装结果 |
| 中 | `c2-frameworks/Syn2Much__VisionC2/setup.py:49-50, 694-846` | 交互式 C2 构建器：`os.system("clear"/"cls")`、OpenSSL 处理、`subprocess.run(["bash", build_script], …)`。未见远程下载或隐藏钩子，但运行会生成证书、改写/构建仓库并执行本地脚本；仅在一次性隔离环境、明确知情后运行 |
| 低 | Sliver vendor 下多个开发/测试 Makefile（如 `vendor/github.com/atc0005/go-teams-notify/v2/Makefile:48`、`vendor/github.com/go-playground/universal-translator/Makefile:6`、`vendor/gopkg.in/go-playground/validator.v9/Makefile:6`、`vendor/github.com/PagerDuty/go-pagerduty/Makefile:31`）含 `curl … | sh`；`golangci-lint`/goreleaser 等 | 位于 vendored 第三方目录，不是 Sliver 默认构建入口；仍不应盲目执行这些辅助目标 |

补充：`ecosystem-extras/mcgx1__atomic-lab` 是 `atomic-lab` 自身的 GitHub ZIP 快照，包含同类 `bin/*.exe` 与构建脚本。未发现其额外的隐藏端点或钩子，但它是第三方下载副本，不能替代当前源码，也不得直接运行其二进制。由于时间限制，未做它与当前树的全量 diff。

### 4.5 下载/目录工具完整性

| 文件 | 网络与执行面 | 结论 |
|---|---|---|
| `botnet-sources/_tools/download-repo.mjs` | 仅：`https://github.com/${owner}/${name}`（记录用，不请求，42 行）、`https://api.github.com/repos/${owner}/${name}`（默认分支，66 行）、`https://codeload.github.com/${owner}/${name}/zip/refs/heads/...`（ZIP，79 行）；解压调用 `spawnSync('tar', ['-xf', zipPath, '-C', tmpDir, '--strip-components', '1'])`（179 行） | **未发现额外域名、凭据、eval、shell 拼接或执行下载代码。**无认证头。风险点：`tar` 解压前不做路径穿越/链接目标白名单校验；当前 120 个 ZIP 已确认 0 穿越、0 绝对路径。`--force` 或临时目录非空时会 `rmSync(destDir)`（189 行），仅影响 `--out` 下目标目录；这是设计行为 |
| `botnet-sources/_tools/make-catalog.mjs` | 无网络导入/调用；只读 `manifest.jsonl`、`readdirSync`/`statSync`，写 `_manifests/catalog.csv` 与 `CATALOG.md` | **未发现网络端点、子进程或下载代码执行。**它不校验 ZIP 哈希，只生成目录统计；完整性依赖单独校验（本次已完成） |

两份工具均未发现与任务描述不一致的“后门/回传”增量。现有 `manifest.jsonl` 是当时从临时目录 `源码\github-botnet-sources\...` 移动到当前目录前写入的，因此路径字段过期；重新下载/重建目录时建议修正为相对路径。

### 4.6 顶层与异常文件

| 位置 | 内容/数量 | 评估 | 建议 |
|---|---|---|---|
| `atomic-lab-main/` 根 | 仅有 `.gitignore`、`CHANGELOG.md`、`FORUM-POST.md`、`go.mod`、`go.sum`、`PACKAGE-INFO.txt`、`README*.md`（共 9 个文件）及正常目录 | 无 `.env`、`.npmrc`、`.gitconfig`、`.git-credentials`、`.netrc`、`.ssh`、私钥、备份、压缩包或顶层可执行文件 | 无需清理；`.gitignore` 已忽略 `/bin/`、`/botnet-sources/`、`agent-test-*/` 与 SQLite |
| `internal/agent/agent-test-*` | 19 个目录、23 个文件、共 3,256,480 字节；为 agent 测试遗留的 SQLite 数据库与 WAL/SHM，日期在 2026-12-27 至 2026-12-31 | 被 `.gitignore` 明确忽略（`agent-test-*/`、`*.sqlite3`），未发现真实秘密；属**测试残留**，不应进入发布包 | 由 lead 在确认没有测试进程占用后清理，见第 6 节 |
| `botnet-sources/iot-botnets/_logs/batch.log` | 唯一不在 README 目录树中的分类级额外目录，11,219 字节、21 行日志 | `iot-botnets` 目录实际 21 个子目录，其中 20 个是已下载仓库，第 21 个是 `_logs`；日志记录旧临时路径及一个 Node `MaxListenersExceededWarning`，不是代码/钩子 | 可删除；不影响 120 个仓库完整性（catalog 不引用它） |
| `botnet-sources/go.mod` | 42 字节：`module atomic-lab/botnet-sources`、`go 1.21`；README 目录树未列出 | 疑似刻意把 `botnet-sources` 设为独立 Go 模块边界，避免 `go test ./...` 纳入下载源码；内容无恶意逻辑 | 若是有意隔离，在 README 补一句说明；否则可移除以减少异常项 |
| `botnet-sources/manifest.jsonl` 内路径 | `dest`/`zip` 为旧路径 `源码\github-botnet-sources\…` | 过期路径，不是完整性不匹配；SHA/字节/解压统计均正确 | 下次生成目录时统一为相对路径；保留旧记录也可，但要在 README 说明迁移历史 |

---

## 5. 分类结论：应清理的后门/泄漏 vs 预期实验凭据 vs 误报

### 5.1 可确认的“植入型后门 / 真实凭据泄漏”

- **第一方代码与 `bin/`：无。** 未发现隐藏的外部回连、Discord/Telegram webhook、硬编码真实令牌、私钥、嵌入式 enrollment token、未文档化的公网 C2。
- **下载集合：未发现被篡改为“看似正常构建钩子”的隐藏后门。** 当前 ZIP 全部与下载时记录的 SHA-256 一致，未发现路径穿越/绝对路径/解压后符号链接或编辑器自动任务。
- 因此**没有必须“删除”的真实秘密文件**；需要处理的是测试残留、额外日志，以及对高风险离线样本和构建入口的隔离/禁用。

### 5.2 预期实验凭据/测试夹具（保留，但要控制暴露）

- Mirai 文档化引导管理员：`admin` / `Mira…Me!`，只在本地隔离环境使用；不得作为公开部署默认值。源码 schema 和文档均有说明（F-01）。
- `internal/credpack/default_pack.json`：68 条公开 IoT 默认凭据，是实验凭据包（F-02）。
- 测试代码中的 `labpass`、`hunter2`、`AKIATEST`、`admin-token-…`、假 PEM 等：全部是测试夹具（F-03/F-04），不是可复用凭据。
- Tox bootstrap 节点及 64-hex 公钥：公共网络节点与公钥（F-05）。

### 5.3 误报/非安全项（不应当作为“后门”删除）

- `c2-tool.exe` 中的 `raw.githubusercontent.com/.../linux-exploit-suggester.sh`、Notselwyn PoC release URL：来自 `internal/linuxvuln/tools.go` 的人工工具清单，不自动下载。按当前代码无需删除；若要最小化暴露，可考虑发布版编译时裁剪工具清单（非必须）。
- `c2.exe` 的 Shodan/Censys URL：文档化的可选外部情报集成，仅在配置 `shodan_queries`/`censys_queries` 并使用环境变量密钥时使用。
- 上面列出的 Go 字符串相邻拼接、随机字节 `lg.hk`、ASN.1 OID 形状的 IPv4 命中，均为静态扫描误报。
- `botnet-sources` 中 24 个 ZIP 内符号链接与 2 个重名条目：已在 ZIP 中央目录核验相对目标/无路径穿越，解压后没有重解析点，不构成宿主路径逃逸证据。重名条目建议在完整性报告中保留“覆盖”备注，但不需要按后门删除。

### 5.4 必须按“恶意/高风险”对待的下载仓库

即便它们不是“篡改”，以下仓库在宿主上运行或按其安装说明操作会造成真实宿主机风险，因此应标记为**禁止在宿主执行**：

- `loaders-evasion/Aegrah__PANIX`
- `loaders-evasion/Trevohack__DynastyPersist`
- `iot-botnets/threatland__TL-BOTS`
- 构建/安装链额外风险：`c2-frameworks/malwaredllc__byob`、`c2-frameworks/skoveit__skovenet`、`ddos-tools/franckferman__Floodles`、`ddos-tools/MatrixTM__MHDDoS`、`ddos-tools/Doseuser__DDOSER`、`c2-frameworks/Syn2Much__VisionC2`

---

## 6. 清理/加固命令（由 lead 审核后执行；本次审计未执行）

> 删除命令会修改工作区；先确认没有其他代理正在使用这些目录。若保留 `botnet-sources` 作为只读离线样本库，最重要的是**不运行**其中脚本/构建目标，而不是删除全部样本。

### 6.1 清理本次发现的多余日志与测试残留

```powershell
$root = 'Y:\源码\源码\atomic-lab-main'

# 1) 额外下载日志（不在 catalog 中）
Remove-Item -LiteralPath "$root\botnet-sources\iot-botnets\_logs" -Recurse -Force

# 2) 仅删除已确认命名模式的 agent 测试残留（先确认没有测试在运行）
Get-ChildItem -LiteralPath "$root\internal\agent" -Directory -Force |
  Where-Object { $_.Name -match '^agent-test-\d+$' } |
  Remove-Item -Recurse -Force
```

### 6.2 轮换 Mirai 引导管理员口令（若初始化过 CNC 数据库）

```sql
UPDATE users
SET password = CONCAT('sha256:', SHA2('<NEW_STRONG_PASSWORD>', 256))
WHERE username = 'admin'
  AND password = 'sha256:add3bb471cf2f7102fdfe8f3b9b155f3f09fdfbfccdd66294c5d781b1baf12f6';
```

- `<NEW_STRONG_PASSWORD>` 替换为仅存在于实验室的强随机口令；不要复用 F-01 的默认值。
- 更彻底的做法：从对外发布/打包流程中移除固定初始哈希，改为首次启动生成随机口令或强制首次登录改密；仅保留在隔离实验环境。

### 6.3 如不打算随包分发这些高风险仓库，整体隔离（可选）

优先做法是**保留只读证据、不执行**，并在 README 中继续标注不可信；若交付物不能携带这些代码，建议移出整个 `botnet-sources`（它已在 `.gitignore` 中），或至少移出以下仓库目录及对应 ZIP、然后重跑目录清单，避免 manifest 声称“已下载校验”但目录不存在：

```powershell
$root = 'Y:\源码\源码\atomic-lab-main\botnet-sources'
$riskyDirs = @(
  'c2-frameworks\malwaredllc__byob',
  'c2-frameworks\skoveit__skovenet',
  'c2-frameworks\Syn2Much__VisionC2',
  'ddos-tools\franckferman__Floodles',
  'ddos-tools\MatrixTM__MHDDoS',
  'ddos-tools\Doseuser__DDOSER',
  'loaders-evasion\Aegrah__PANIX',
  'loaders-evasion\Trevohack__DynastyPersist',
  'iot-botnets\threatland__TL-BOTS'
)
$riskyDirs | ForEach-Object {
  $p = Join-Path $root $_
  if (Test-Path -LiteralPath $p) { Write-Output "TODO quarantine: $p" }
}
```

- 上表仅输出待隔离路径，未自动删除；真正移除时应同时更新对应 `manifest.jsonl`/`catalog.csv` 或明确标记“未随包分发”，否则会破坏 4.1 的 120/120 校验结论。
- 不要仅为“让扫描器安静”而重命名/删除 `setup.py`、`Makefile` 或去掉 ZIP：那会制造“已校验但内容被改”的新不一致。保持原始校验值并在外层隔离更可靠。

### 6.4 供应链加固建议

- 保留 `botnet-sources` 网络隔离与只读挂载；Windows 上可用只读 ACL（待 lead 决定）或放到无凭据、无 SSH agent、无浏览器配置的独立虚拟机。
- 若必须执行其中任何构建，使用一次性隔离 VM/容器，不挂载宿主目录、不注入环境变量、不暴露 SSH agent，并在执行后丢弃。
- 对 `skoveit` 的 Go 工具链下载、Flooodles 的 rustup 引导、MHDDoS/DDOSER 的 git 依赖，加固定哈希/提交并在离线镜源中预取；当前状态只适合静态阅读。
- `bin/` 没有随附签名清单；若发布预编译二进制，建议生成 `bin/SHA256SUMS` 并用发布签名密钥签署，便于用户验证当前工作区二进制确为预期构建产物（本次未发现被篡改，但无法以无签名清单证明与源码一一对应）。

---

## 7. 未完成项与限制

- **没有执行或动态验证任何样本/二进制**；结论限于静态字符串、目录结构、清单与源码对照。未进行反汇编、反编译、PE 校验和/签名验证、解包加壳载荷或沙箱运行。
- `bin/mirai` 的 C2 表运行时 XOR 混淆；字符串里看不到明文是设计使然。本次通过源码默认宏和构建脚本判断应为 `127.0.0.1`，未通过运行时内存/反汇编解码验证。
- `botnet-sources` 的 89,561 个文件做了全量文件名/类型/权限属性枚举与 ZIP 全量清单，但**没有逐行人工审阅全部第三方源码**；构建面检查以模式扫描+高风险入口回读为主，可能漏掉高度混淆的恶意逻辑。未递归解压仓库内部的嵌套 `zip/rar/gz` 样本。
- 有 3 个超长路径文件无法在 Windows 下直接取得属性（见 4.2）；其所在 ZIP 无符号链接，解压树其余部分无重解析点。
- 未对 `third_party/toxnetv2/cross_libs/**`、`third_party/c-toxcore-*/**`、`third_party/_mirai-2016/**`、`third_party/toxcore-0.2.25-windows-x86_64/**` 做逐文件秘密/行为审查；这些是任务排除或随附依赖范围。
- 未穷尽审阅全部 `.github/workflows` CI 配置；本地打开/构建不会执行 CI workflow，故未将其当作宿主钩子。`gatiella/orchardnet-api` 内有异常的嵌套 `.github/workflows/.github/workflows` 目录，抽查为普通 Go 构建/发布/ lint workflow，没有宿主回连；未对每个仓库每条 workflow 做语义审计。
- 时间限制下未对下载集合中的 `ecosystem-extras/mcgx1__atomic-lab` 与当前第一方树做逐文件 diff；该副本与当前树同源，按不可信副本处理。
- 其他代理正在修改 `internal/botnet/**` 和 `internal/propagation/exploit/**`，且本会话期间根目录 README/CHANGELOG 的修改时间发生变化；报告仅记录本审计时间点的证据，不保证覆盖随后提交。
