# GitHub 生态中的 IoT/嵌入式僵尸网络源码调研

> **调研日期**：2026-12-31（Asia/Shanghai）
> **范围**：GitHub 上 Mirai 家族及其近亲（Gafgyt/Bashlite/QBot、Mozi、Joker/Condi-Mirai 等）的泄露源码、镜像、Telnet 扫描器、loader/DLR、合集与分析仓库。不含通用 C2 框架、通用 DDoS 库、服务器 CVE PoC。
> **本地基线**：本仓 `mirai/` 实验室栈与 `third_party/_mirai-2016/` 2016 快照；相关文档 [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md)、[BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md)。

## 0. 摘要

1. **生态主体仍是 2016 年泄露 Mirai 的镜像/再发布。** 权威镜像 `jgamblin/Mirai-Source-Code` 9,616★ / 3,526⑂、已归档（GPL-3.0）；`hhy5277`、`security-prince` 等 fork 只是历史副本，`Linkatplug`、`Cyb3rHash` 是 2025–2026 的 README/文档再包装，**不代表新变种**。
2. **2025–2026 仍有活跃项目**：`AtomTM/Atomic-Mirai`（Condi-Mirai 变种，2026-02 建库、2026-05 仍在提交）、`mahdixser/SX-C2`（2026-12，与 Atomic-Mirai 大量文件内容哈希一致，属再包装+扫描器）、`eksses/mirai`（2026-12，原版 fork + 内嵌 Web UI 与测试）、`illusionsec/DDOS-archive`（2026-12 仍在 push）、`deepfield/public-research`（Jackskid/Aisuru 研究 + IOC）。
3. **Gafgyt/Bashlite/QBot 源码以“合集/泄露样本”形态存在**（`ifding/iot-malware`、`threatland/TL-BOTS`）；本轮未发现 2024–2026 独立、完整的新 Gafgyt 源码仓库。
4. **Mozi 公开仓库以分析工具为主**（`kn0wl3dge/mozitools`：修 UPX `p_info`、解密配置、模拟节点走 DHT）；未发现完整 Mozi 源码。
5. **RondoDox、Gayfemboy、Hajime、Nexcorium、Aisuru/KimWolf、Jackskid 在本轮检索中只有分析、IOC 或文档**，未见可核实的公开源码。不要把分析仓库当作源码；也不要把“带 `educational` 免责声明的仓库”当作可合法再分发。

## 1. 方法与边界

- **检索**：`web_search` 查询 `site:github.com Mirai botnet source`、`github Gafgyt Bashlite source`、`github Mozi botnet source`、`github IoT botnet loader`、`github mirai variant scanner`、`github awesome botnet`，以及 `site:github.com gafgyt|bashlite|mozi|mirai loader|iot botnet scanner telnet`、`github RondoDox|Gayfemboy|Aisuru|Nexcorium|Hajime`、`github "Atomic-Mirai"`、`github mozi DHT` 等定向查询。`awesome botnet` 未返回可用的专门清单，改由 GitHub topics（`mirai`/`botnet`/`mozi`/`gafgyt`）与上述定向查询补足。
- **核实**：`web_fetch` 读取仓库页、README（raw.githubusercontent / jsDelivr 镜像）、GitHub REST API（`api.github.com/repos/...`，共 4 个仓库成功返回）、`ungh.cc/repos/...`（GitHub API 的只读镜像，返回 createdAt/pushedAt/stars/forks）、`img.shields.io`（stars/forks 交叉核对）、`data.jsdelivr.com` 文件清单与文件内容哈希、`github.com/<repo>/commits.atom` 近期提交。命令行直连 GitHub 在本机被 TLS 阻断，因此全部元数据来自上述在线接口。
- **元数据口径**：活动列写“建库日 → 最近 push 日”，均取自 2026-12-31 的 API/镜像返回值；`stars/forks` 为同日快照。**语言字段**：`jgamblin`/`hhy5277`/`security-prince`/`1Birdo` 为 GitHub API 返回值，其余按文件清单/README 推断（表内加 `≈`）。
- **注意事项**：
  - **镜像/ fork 不等于独立来源**：fork 与“README 重写版”常与上游逐文件同源；若需引用，先比对文件哈希，并记录 commit。`jgamblin` 的 `pushed_at=2025-10-16` 是 README-only 更新（见本仓 [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md)），源码自 2016 起未变。
  - **“最新 push”常是文档改动**：`updated_at` 会因 star/编辑变化，不能当作源码活跃度。
  - **“Educational/Research Only”不是许可证**：不少仓库无 LICENSE 或自定条款；泄露代码的授权链本身存疑。
  - **预编译二进制不可信**：`dlr/release/dlr.*`、`loader/bins/dlr.*` 等为 2016 年产物，来源与哈希仅能按仓库记录，不应在隔离环境之外执行。
  - GitHub 的搜索/仓库 API 在调研中途对本出口 IP 限流（HTTP 403），故多数仓库未逐一读源码，只读了 README、文件清单、提交记录或话题页；未读到的部分本文不做断言。

## 2. 仓库目录（16 个主表项 + 补充观察）

| # | 仓库 | 语言 | 活动（建库 → 最近 push） | Stars / Forks | 内容 | 家族 / 技术 | 相关性 / 风险 |
|---|---|---|---|---|---|---|---|
| 1 | [jgamblin/Mirai-Source-Code](https://github.com/jgamblin/Mirai-Source-Code) | C/Go/Shell | 2016-10-02 → 2025-10-16（已归档） | 9,616 / 3,526 | 2016 泄露版完整树：`mirai/bot`、`mirai/cnc`、`mirai/tools`、`loader/src`、`dlr/`、预编译 `dlr.*`（`loader/bins` 9 个 + `dlr/release` 8 个）、`scripts/`、`ForumPost.md` | Mirai 原版：Telnet 弱口令 + raw TCP 扫描、loader/DLR 分离、多架构、DDoS、killer | **基准镜像**（本仓 `third_party/_mirai-2016` 的上游）；双用途高风险；GPL-3.0（GitHub 识别） |
| 2 | [hhy5277/Mirai-Source-Code](https://github.com/hhy5277/Mirai-Source-Code) | C | 2016-11-10 → 2016-11-03（fork） | 0 / 0 | `jgamblin` 的 fork；API `size`≈208,034 KB（上游 189 KB），疑似夹带归档/二进制，未逐文件核实 | 同原版 | 无独立价值；引用前需哈希比对 |
| 3 | [security-prince/Mirai-Source-Code](https://github.com/security-prince/Mirai-Source-Code) | C | 2016-10-25 → 2016-10-25（fork） | 1 / 1 | `jgamblin` 的 fork；API `size`≈208,025 KB | 同原版 | 同上；不要与原始快照混用 |
| 4 | [Linkatplug/Mirai-Source-Code](https://github.com/Linkatplug/Mirai-Source-Code) |≈ C/Go/Shell/Docker | 2025-02-25 → 2026-02-09 | 0 / 0 | 原版树 + README 宣称的 `docker-compose`、`DOCKER.md`、`QUICKSTART.md`、`ANALYSIS.md`；README 出现默认口令 `admin/password123`、`cnc.changeme.com`、MySQL `root` 空口令示例 | Mirai 原版 + 容器化/文档包装 | 2025–2026 再包装；可复现性未验证；默认口令与 compose 网络隔离需审计 |
| 5 | [ifding/iot-malware](https://github.com/ifding/iot-malware) |≈ C（多家族） | 2017-05-21 → 2021-01-13 | 324 / 130 | 泄露 IoT 恶意源码合集：`BASHLITE/`、`lizkebab/`（其 README 称蜜罐捕获、改为 OpenWrt/x86，需改 `server.c`/`client.c` 配置）等；README 讨论 Hydra/LightAidra/Wifatch/BASHLITE/Mirai 等家族（其余目录未逐项核实），并被 ACM ASIACCS 2020 论文引用 | Gafgyt/Bashlite/Lizkebab + Mirai（README 所述） | 本轮少数可直读的 Gafgyt 系源码；第三方修改过，许可/完整性未核实；README 自述 BASHLITE 的 C2 IP 硬编码在载荷中 |
| 6 | [USBBios/Joker-Mirai-Botnet-Source-V1](https://github.com/USBBios/Joker-Mirai-Botnet-Source-V1) |≈ C/Go | 2020-10-05 → 2023-03-17 | 148 / 62 | `$ Joker $/bot`：`scanner.c`(33 KB)、`attack_method.c`(71 KB)、`huawei.c`、`thinkphp.c`、`zyxel_scanner.c`、`killer.c`；`$ Joker $/cnc/`(Go)、`loader/`、`dlr/main.c`、`scanListen.go`、`TUT.txt`；`README.txt` 仅 81 字节（“credits to IoTnet”） | Joker V1 Mirai 变种 + 设备漏洞扫描扩展 | MIT（LICENSE 已读）；描述自称含 L7/绕过；无文档化构建验证；泄漏的商业源码，质量未知，风险高 |
| 7 | [AtomTM/Atomic-Mirai](https://github.com/AtomTM/Atomic-Mirai) |≈ C/Go/SQLite | 2026-02-09 → 2026-05-15 | 19 / 10 | Condi-Mirai 变种：`bot/`（`attack_tcp.c` 42 KB、`attack_udp.c` 20 KB、`antidebug.c`、`killer.c`、`table.c`）、`cnc/`(Go)、`loader/src`、`dlr/main.c`、`dropper.sh`、`tools/{xor.c,gen_keys.c}`、`assets/{data.sql,server.toml}`、`tutorial.txt` | Mirai 变种（Condi 系）；提交记录显示“随机化 TCP options/源 IP 处理”“UDP 去限速+随机载荷”“非阻塞 TCP” | **无 LICENSE 文件**；是本轮少数 2026 年仍在改的完整栈；高风险，仅隔离研究 |
| 8 | [mahdixser/SX-C2](https://github.com/mahdixser/SX-C2) |≈ C/Go/Rust | 2026-12-05 → 2026-12-05 | 0 / 0 | Bot(C)+CNC(Go)+Client(Go) 三层；新增 `client/`、`scanner/C`（`telnet.c`/`http.c`/`creds.h`）与 `scanner/rust`(20 KB)；README 宣称 12 架构、Telnet+HTTP 爆破、loader 推送；端口 admin 666 / bot 1995 / API 81 / HTTP 80 | Mirai 衍生（README 致谢 Atomic-Mirai） | 与 Atomic-Mirai 大量文件哈希相同（见 §4.2）；再包装 + 扫描器；0★、无测试证据、2026-12 新库，谨慎对待 |
| 9 | [eksses/mirai](https://github.com/eksses/mirai) |≈ C/Go | 2026-12-19 → 2026-12-19 | 0 / 0 | 原版 Mirai 全量 fork + 内嵌 Go Web UI（`mirai/cnc/webui_*`，默认 `127.0.0.1:8080`，会话/CSRF/CSP/SSE）；README 宣称 17 个测试与真实 CNC+MySQL 协议级 E2E | Mirai 原版 + Web 控制面 | 2026-12 新库、0★；README 示例默认 `root/password`、DLR `127.0.0.1`；攻击下发 Web 面属额外暴露面；文档/测试宣称未独立复核 |
| 10 | [1Birdo/Mirai-Variant](https://github.com/1Birdo/Mirai-Variant) | C | 2023-07-10 → 2025-07-15 | 6 / 3 | README 自述“已弃用”；含 Server+Client 变种；明确声明**未加入完整源码**（“similar to the rest that is currently public”），需与原版拼接编译 | Mirai 变种（残缺） | MIT；不完整、低可信；仅作历史文本，不作代码来源 |
| 11 | [lion001am/Condi-Mirai](https://github.com/lion001am/Condi-Mirai) |≈ C | 2022-07-07 → 2022-08-11 | 50 / 18 | README 仅一行卖点“layer7 mirai private layer4 ovh bypass nfo bypass”+ 图片 + 泄愤文字；无构建/文档 | Condi-Mirai 私有变种（宣称 L7/绕过） | 未验证可编译；README 自述“leaked”；只能当样本线索/历史材料 |
| 12 | [threatland/TL-BOTS](https://github.com/threatland/TL-BOTS) |≈ 混合（C/Go/脚本/归档） | 2019-10-02 → 2019-10-09 | 571 / 136 | `README.md`/`RESEARCH.md`：`TL.MIRAI`（至 2019-05 几乎全部 Mirai 变种）、`TL.QBOT`（2014 起 Lizkebab/Torlus）、`TL.P2P`、`TL.TOOLS`、`TL.EXPLOIT_SCAN`；文件按 SHA1 前缀去重 | Mirai + QBot/Gafgyt 大全 | README 自述 as-is、无功能保证；体量大、许可未核实；**不得整库导入**，只可按需查阅 |
| 13 | [illusionsec/DDOS-archive](https://github.com/illusionsec/DDOS-archive) |≈ 混合（归档） | 2025-04-01 → 2026-12-19 | 47 / 22 | README：Mirai/QBot 公共与私有 edits、scanners、bruters、bot compilers、C2 sources、stresser sources、vuln lists；搜索快照称约 3.71 GB | Mirai/QBot 私改合集 | 自定 `ToS.md`；来源/许可不明；2026-12 仍活跃；属“黑产工具货架”，只做情报观察 |
| 14 | [kn0wl3dge/mozitools](https://github.com/kn0wl3dge/mozitools) |≈ Go | 2020-11-08 → 2022-11-13 | 52 / 8 | README：修 UPX `p_info`（`p_filesize`/`p_blocksize` 置空避免“不脱壳”标记）、UPX 解包、恢复/解密配置、伪造 Mozi 节点经 DHT 拉配置、导入 Elasticsearch；`unpack`/`decode`/`track` 子命令 | **Mozi**（P2P/DHT、配置签名、UPX 反脱壳） | 本轮检索到的主要代码级 Mozi 工具；`track` 会连接真实 DHT 节点——**禁止在公网运行**；compose 自述不适合生产 |
| 15 | [Skotizo/Mirai-Spray](https://github.com/Skotizo/Mirai-Spray) |≈ C++ | 2020-01-28 → 2020-01-28 | 2 / 0 | 单个 `main.cpp`：把 Mirai loader/hostlist 的 `IP PORT USER PASS` 交给 Hydra 对 Telnet/SSH 验证，支持 Tor socks5 | Mirai loader 凭据验证/喷洒 | 低技术含量、依赖 Hydra；凭据喷洒工具，不作为能力引入 |
| 16 | [deepfield/public-research](https://github.com/deepfield/public-research) | 研究资料（Markdown/CSV/IOC） | 2026-03-10 → 2026-12-23 | 80 / 4 | `jackskid/`（README + `report.md` + `iocs/{domains,ips,hashes,keys}.csv`）、`aisuru/iocs`；Jackskid（CNCERT 称 RCtea）与 Aisuru gen2 同源：RC4+LCG、XTEA 6 轮、ChaCha20、DoH C2、60–84 端口池、14 种 DDoS、Telnet 143+ 凭据、ADB 感染、ARM/x86/x86_64/MIPS | 研究/IOC（不是源码） | 最适合检测工程与 IOC 对照；数据有时效；无恶意代码 |

**补充观察（未入主表）**

- [Cyb3rHash/Mirai-Source-Code](https://github.com/Cyb3rHash/Mirai-Source-Code)：2025-01-18，0★/0⑂；README 直接复制了 `jgamblin` 的旧统计（自称 8.6k stars），属照搬式 2025 再上传；无独立价值。
- [Hariru0x00/IoT-Botnet-Analysis](https://github.com/Hariru0x00/IoT-Botnet-Analysis)：2026-02-25 → 2026-03-09，2★/1⑂；Mirai/Gafgyt ELF 静态与隔离动态分析笔记（README 自述）；是资料不是源码。
- [xuguowong/Mirai-MAL](https://github.com/xuguowong/Mirai-MAL)：2023-09-13，2★/1⑂；Mirai 变种（含 Satori 等）资料汇编，内容未逐项核实。
- [murugiclin/darknet](https://github.com/murugiclin/darknet)：2025-05-31，7★/0⑂；README 自称 C 版 IoT botnet（Telnet 23 默认凭据、UDP/TCP/GRE、TCP 6666 C2），自述“CTF use only”；属教学玩具，质量/可运行性未核实。
- **未发现源码的家族**：RondoDox（Bitsight 称其 GitHub 仅提供被利用 CVE/exploit 清单，本轮未取得该链接；页面被 Cloudflare 403）、Gayfemboy（仅 [gelusus/wxvl 收录的 XLab 分析](https://github.com/gelusus/wxvl/blob/fd6bfc7054fe099c75d5a91d9bad932a6101cf0d/doc/2025-01/Gayfemboy%EF%BC%9A%E4%B8%80%E4%B8%AA%E5%88%A9%E7%94%A8%E5%9B%9B%E4%BF%A1%E5%B7%A5%E4%B8%9A%E8%B7%AF%E7%94%B10DAY%E4%BC%A0%E6%92%AD%E7%9A%84%E5%83%B5%E5%B0%B8%E7%BD%91%E7%BB%9C.md)）、Hajime（NDSS'19 论文与零散解包脚本，无完整源码）、Nexcorium、Aisuru/KimWolf（仅 [deepfield 的 IOC](https://github.com/deepfield/public-research/tree/main/aisuru/iocs) 与厂商报告）。

## 3. 技术拆解（按代码/README 可核实的证据）

> 未标注出处的行号均指本仓只读快照 `third_party/_mirai-2016/`；它与 `jgamblin/Mirai-Source-Code` 文件树一致（`data.jsdelivr.com` 清单核对路径）。

### 3.1 Telnet 默认凭据 + raw TCP 扫描

- `mirai/bot/scanner.c`：`scanner_init()` 以 `socket(AF_INET, SOCK_RAW, IPPROTO_TCP)` 建原始套接字（快照 L81），自组 TCP 包并对响应嗅探，不是 `connect()` 扫描；状态机含 `scanner_connection`/`setup_connection`（L646）。
- 凭据表在 `mirai/bot/scanner.c` L123 起用 `add_auth_entry(...)` 硬编码（XOR 后的字节串），如 `root/xc3511`、`root/vizxv`、`admin/admin`、`root/root`、`root/(none)`——快照统计 **62 组**（含函数定义共 63 处 `add_auth_entry(` 匹配）。
- 扫描结果回传：bot 把 `ip(4B)+port(2B)+user+pass` 发往 `TABLE_SCAN_CB_DOMAIN:TABLE_SCAN_CB_PORT`（`table.c`，默认端口 48101）；`mirai/tools/scanListen.go` 在 `0.0.0.0:48101` 监听并打印 `ip:port user:pass` 供 loader 读取。
- 变种/配套：`Joker` 的 `bot/scanner.c` 33 KB、`huawei.c`/`thinkphp.c`/`zyxel_scanner.c` 把设备漏洞扫描并入 bot；`SX-C2/scanner/C`（`telnet.c`、`http.c`、`creds.h`）与 `scanner/rust` 增加 HTTP Basic/Form 与 Telnet IAC 状态机；`Skotizo/Mirai-Spray` 用 Hydra 二次验证主机表。

### 3.2 架构探测与多架构 payload

- `loader/src/connection.c`：`connection_consume_arch`（快照 L465）读 ELF 头，按 `e_machine` 映射 arm/mips/x86（L495–506），再用 `"ARMv7"`/`"ARMv6"` 细分 `arm7`（L538 起）。
- 预编译 DLR：`loader/bins/dlr.{arm,arm7,m68k,mips,mpsl,ppc,sh4,spc,x86}`（9 个，1.2–2.0 KB）；`dlr/release/dlr.*` 另有一套（无 x86）；`dlr/main.c` 按 `BOT_ARCH` 宏请求 `GET /bins/mirai.<arch>`（快照 L131），头部读取与落盘/执行在同一文件。
- 交叉编译：原版 `scripts/cross-compile.sh` 安装 armv4l/armv5l/armv6l、mips/mipsel、powerpc、sparc、m68k、sh4、i586 工具链；`Joker`、`Atomic-Mirai`、`SX-C2` 各自有 `build.sh`（`SX-C2` README 宣称 12 架构并装 `upx-ucl`）。
- 本仓改造（[MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) §3.2/§8.2）只验证了 `x86_64-linux-musl`，其余架构仍是缺口。

### 3.3 Loader / DLR 分离

- 原版链条：bot（扫描）→ `scanListen`（48101）→ loader（Telnet 状态机、凭据登录）→ `wget`/`tftp` 下发 `dlr.<arch>` → DLR 下载 `mirai.<arch>` 并执行。
- `loader/src/connection.c` 有 `/bin/busybox kill -9`、`.nippon` 临时文件校验等交互（快照 L299、L388、L407）；`loader/src/server.c` 先探测 `/bin/busybox wget; /bin/busybox tftp;`（L379 等）决定上传方式；loader 自身**不托管** HTTP/TFTP（本仓 [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) §6.4）。
- `dlr/main.c` 在快照里 `#define HTTP_SERVER utils_inet_addr(127,0,0,1) // CHANGE TO YOUR HTTP SERVER IP`（L8）——默认回环；实际部署时（原版流程也是如此）必须改成实际 HTTP 服务器地址。

### 3.4 C2 注册帧与保活

- bot 握手：`send(fd_serv, "\x00\x00\x00\x01", 4)` + 1 字节 `id_len` + `id_buf`（`mirai/bot/main.c` L263–267）；CNC 在 admin 同一端口（默认 23）用 `initialHandler` 多路复用（`mirai/cnc/main.go` L52）。
- 保活：`mirai/cnc/bot.go` 的 `Handle()` 读 2 字节并原样写回，每次读 deadline 180 s。
- 新变种差异：`Jackskid`（[deepfield jackskid README](https://github.com/deepfield/public-research/blob/main/jackskid/README.md)）改用 DoH（mbedTLS）C2、端口从 60–84 池随机、RC4+LCG（seed `0xe0a4cbd6`）/XTEA/ChaCha20；`eksses/mirai` 在保留原协议的同时加了 Web UI 会话与 SSE（`webui_*`）；`Atomic-Mirai` 的 CNC 改为 Go + SQLite + `server.toml`（README）。

### 3.5 攻击向量与变种增强

- 原版 10 个向量：UDP、VSE、DNS、SYN、ACK、STOMP、GRE-IP、GRE-ETH、UDP-plain、HTTP（本仓 [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md) §8.1 已逐项列出实现文件与机制）；UDP/SYN/ACK/GRE 支持 `source` 伪造；HTTP 实现含 Cloudflare/DOSarrest 状态机（`mirai/bot/attack_app.c`）。
- `Joker` 的 `attack_method.c` 71 KB，远大于原版 5.9 KB 的 `attack.c`，并在 README 描述里宣称 L7/绕过；`Atomic-Mirai` 提交记录显示：TCP 源地址处理与 TCP options 随机化、移除 UDP 限速并随机选载荷、非阻塞 TCP socket（`commits.atom` 2026-02 至 2026-05）。这些是**变种演进点**，对检测规则有价值，不应作为能力增强引入本仓。

### 3.6 驻留、killer 与反取证

- 原版 Mirai **不落盘持久化**：`main.c` L61 `unlink(args[0])` 自删除；L70–72 打开 `/dev/watchdog`、`/dev/misc/watchdog` 关看门狗；`ensure_single_instance()`（L420–471）占用 `SINGLE_INSTANCE_PORT`（本仓实验室版改为 48102）；`killer.c` 杀竞争进程，并有 `KILLER_REBIND_TELNET/SSH/HTTP` 条件编译分支（L40–87）重绑服务以独占。
- 反调试：原版 `mirai/tools/nogdb.c` 把 ELF 的 `e_shoff/e_shnum/e_shstrndx` 改为 `0xffff` 以妨碍 GDB；`Atomic-Mirai`/`SX-C2` 增 `bot/antidebug.c`（约 0.67 KB）。
- 其他家族：`ifding/iot-malware` README 称 BASHLITE 把 C2 IP 硬编码在载荷内、便于监测；Mozi 通过 UPX 打包与 `p_info` 篡改抗脱壳，并使用 DHT 分发配置（`mozitools` README；本仓 [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md) L173 记录其配置使用 ECDSA384 签名）；Jackskid 额外通过 ADB 感染 Android 设备（deepfield README）。

### 3.7 构建系统与依赖

- 原版：`mirai/build.sh`（`release`/`debug` × `telnet`/`ssh`）、`mirai/mirai/build.sh`、`loader/build.sh`、`dlr/build.sh`、`scripts/cross-compile.sh`、`scripts/db.sql`；依赖 2016 年的 gcc 交叉工具链、`electric-fence`、MySQL；CNC 源码含明文 DB 凭据常量（`mirai/cnc/main.go`）。
- 现代改造：本仓实验室版用 Go modules + Zig；`eksses/mirai` 声明 Go ≥1.16 并加 `go.mod`、`go test ./cnc`；`Atomic-Mirai` README 要求 Ubuntu 20.04+、GCC 交叉编译器、Go 1.20+、SQLite3、Nginx；`SX-C2` README 列 gcc 多架构工具链、`upx-ucl`、nginx/Linux 防火墙放行 666/1995/81。
- **文件哈希证据**：用 `data.jsdelivr.com` 文件清单对比，`SX-C2` 与 `Atomic-Mirai` 的 `bot/attack.c`、`bot/attack_tcp.c`、`bot/attack_udp.c`、`bot/main.c`、`bot/killer.c`、`cnc/database.go`、`cnc/api.go`、`cnc/attacks.go`、`cnc/methods.go`、`loader/src/connection.c`、`loader/src/server.c`、`dlr/main.c` 哈希相同；`SX-C2` 仅改 `bot/table.c`、`bot/antidebug.c`、`cnc/{admin,colors,list,main,workers}.go` 等并新增 `client/`、`scanner/*` 与文档。可认定 `SX-C2` 是 `Atomic-Mirai` 的直接再包装，而非独立开发。

## 4. 质量与安全评估

### 4.1 完整性分级

| 级别 | 仓库 | 依据 |
|---|---|---|
| 完整原版 | `jgamblin`、`hhy5277`/`security-prince`（fork）、`Linkatplug`（文档包装）、`eksses`（加 Web UI） | 文件树含 bot/cnc/loader/dlr/tools/scripts；本仓快照与 `jgamblin` 清单一致 |
| 近似完整变种 | `AtomTM/Atomic-Mirai`、`USBBios/Joker` | 文件清单含 bot/loader/dlr/cnc；`Atomic-Mirai` 有 2026 提交记录，`Joker` 缺构建验证 |
| 仅 README/元数据 | `lion001am/Condi-Mirai` | 未读文件清单；README 仅一行卖点，完整性/可编译性未核实 |
| 再包装/衍生 | `mahdixser/SX-C2` | 多数核心文件与 `Atomic-Mirai` 哈希相同；新增 scanner/client |
| 残缺 | `1Birdo/Mirai-Variant` | README 自述未含完整源码、需与原版拼接 |
| 合集/样本库 | `ifding/iot-malware`、`threatland/TL-BOTS`、`illusionsec/DDOS-archive` | README/目录描述为多家族源码集合；非单一可构建项目 |
| 分析/研究（非源码） | `kn0wl3dge/mozitools`、`deepfield/public-research`、`Hariru0x00/IoT-Botnet-Analysis`、`xuguowong/Mirai-MAL` | README/搜索摘要显示为解包/解码/追踪/IOC/笔记合集（`xuguowong` 未逐项核实） |
| 玩具/脚本 | `Skotizo/Mirai-Spray`、`murugiclin/darknet` | 单文件 Hydra 包装 / 自述 CTF 玩具，未见测试 |

### 4.2 已知缺口与风险点

- **没有 CI/测试证据**的开源仓库占绝大多数；`eksses/mirai` 声称 17 个测试和端到端验证、`Atomic-Mirai` 有提交记录，但均未在本机复核。
- 原版依赖 2016 工具链与 `electric-fence`，现代编译器/Go 下常有重复符号、缺原型等问题（本仓 [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) §3.2 记录已修复项；上游本身没有这些修复）。
- 原版 CNC 使用明文口令/API key 与固定常量（本仓实验室版已改成 `sha256:` + 环境变量/flag，见 [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) §3.1）；外部仓库的默认 `root/password`、`admin/password123`、空 MySQL 口令是最常见的“开箱即弱口令”来源。
- `Linkatplug` 的 Docker/Compose 文档、`eksses` 的 Web UI 默认 `WEBUI_ENABLED=1`、`SX-C2` 的 666/1995/81 监听，都会把控制面变成额外暴露面；仅能在无出站隔离网络使用。
- `hhy5277`/`security-prince` fork 的 API `size` 远大于上游（约 208 MB vs 189 KB），未核实是否含构建产物或第三方归档，不能默认“等于原版”。

### 4.3 硬编码端点、凭据与预编译件

- 原版 `table.c` 的 `cnc.changeme.com` 是占位符，但各变种会把真实 C2 写入 `table.c`/`includes.h`（`Atomic-Mirai` README 明确要求用 XOR 工具改 `bot/table.c` 并设 `assets/server.toml`）；`Joker`/`SX-C2` 同样需要手改节点地址。
- `dlr/main.c` 默认 `127.0.0.1`（快照 L8）；`SX-C2`、`Atomic-Mirai`、`eksses` 的 README 也把 127.0.0.1 写进默认示例——这是**唯一安全默认**，导入时不要改成公网。
- `jgamblin` 的 `loader/bins/dlr.*`、`dlr/release/dlr.*` 是 2016 年预编译二进制；`mozitools` 的 release 二进制虽为分析工具，也应自行从源码构建（仓库提供 Containerfile）。
- 凭据：原版 scanner 62 组；本仓 `internal/credpack/default_pack.json` 为 68 条（README 亦载）；再多凭据也不应变成对公网的喷洒列表。

### 4.4 许可与再分发

- `jgamblin`：GPL-3.0（GitHub API）；`hhy5277`/`security-prince` 作为 fork 继承；`Linkatplug` README 标 GPL；`Joker`：MIT（LICENSE 正文为 “Copyright (c) 2020 USBBios”）；`1Birdo`：MIT；`AtomTM/Atomic-Mirai`：文件清单中无 LICENSE，仅 README 免责声明；`SX-C2`：有 LICENSE（未读正文）；`threatland/TL-BOTS`、`illusionsec/DDOS-archive`、`ifding/iot-malware`：未核实到明确许可，且内容是泄露/第三方源码。
- 上游泄露代码的版权与授权链本就不清；即使仓库标注 GPL/MIT，也不意味着可把其中的恶意代码或预编译二进制再分发到产品中。**本仓只做隔离研究对照，不复制代码、不再分发二进制。**

## 5. 映射到 Atomic-Lab 与本地 `mirai/` 栈

### 5.1 已覆盖（依据本仓文档与代码）

| 能力 | 本地现状 | 来源 |
|---|---|---|
| Mirai 原版形态 | CNC(Go) / bot(C99, Zig) / loader / DLR / tools 全套，独立 Go module，不随根构建 | `mirai/`、[MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) |
| 范围控制 | CNC/loader/DLR/scanListen 默认回环；bot `MIRAI_SCAN_CIDRS` 默认 `127.0.0.0/8`、非法即拒绝（最多 8 段、拒 `/0`）；编译期端点校验 | 同上 §3.2、§7 |
| 扫描/凭据 | 本仓 `CredentialPolicy`（68 条默认凭据包）、SSH/Telnet 连接器、Scope 检查；Mirai bot 的 62 组 Telnet 字典仅限 allowlist 内 | README §5、`internal/credpack`、`mirai/mirai/bot/scanner.c` |
| 投递 | `cmd/loader`、`cmd/packer`、Ed25519+SHA-256 签名制品、memfd 执行；Mirai loader 的架构探测与 DLR 链保留在 `mirai/` | README、[MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) §6.4 |
| 攻击向量 | `stress`：http/udp/tcp/syn/slowloris/dnsq + teamspeak/raknet/openvpn/vse；Scope 强制、**不做源伪造/反射**，时长与并发上限 | `internal/stress/vectors.go`、[BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md) §8.2 |
| 反分析/持久化 | `internal/evasion`（清理、时间戳、伪装，opt-in）；`internal/persist`（cron/systemd/rclocal/profile/sshkey 等） | README、[BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md) §8.2 |
| 家族知识 | 已有 Mirai/Nexcorium/Mozi/Hajime/Gafgyt/RondoDox/Gayfemboy 的公开分析综述与攻击矩阵 | [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md)、[BOTNET-VULNERABILITY-MATRIX.md](../BOTNET-VULNERABILITY-MATRIX.md) |
| IRC 文本通道 | `internal/ircbot` 仅是一个最小化 lab-only IRC 客户端（mock 测试用），不是 Gafgyt/QBot 的 C2 模拟 | `internal/ircbot/irc.go` |

### 5.2 缺口（相对本轮 GitHub 生态观察）

1. **端到端未联调**：本仓文档明确 `scanListen → loader → DLR → bot → CNC` 未在 Linux 上实跑；CNC 仅 sqlmock 测试，未接真实 MySQL（[MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md) §8.2）。
2. **架构矩阵未验证**：仅 `x86_64-linux-musl`；loader 的 `e_machine` 探测、ARMv6/ARMv7 细分只在代码层，未用多架构 ELF 样本验证。
3. **检测规则/PCAP 语料缺位**：没有针对 Mirai 握手（`00 00 00 01` + 源名）、scanListen 二进制回传、loader 命令指纹（`/bin/busybox wget; /bin/busybox tftp`、`.nippon`）、`GET /bins/mirai.<arch>`、Mozi UPX 异常的规则与回归用例。
4. **QBot/Gafgyt 与 Mozi 只有文档层**：`internal/ircbot` 只是客户端；没有 QBot/Gafgyt IRC-like 协议的分析夹具，也没有 Mozi 配置解密/UPX `p_info` 检查的离线工具。
5. **现代变种进化点未建模**：Jackskid/Aisuru 的 DoH C2、RC4+LCG/XTEA/ChaCha20；`Atomic-Mirai` 的 TCP options 随机化；Joker 的漏洞扫描器并入 bot。
6. **多架构投递依赖 2016 预编译 `dlr.*`**：`mirai/loader/bins/dlr.*` 来源为上游快照，未由本仓源码重建。

### 5.3 不应导入

- **互联网随机扫描**：原版 `scanner.c` 的随机 IPv4 目标生成、`threatland/TL-BOTS`/`illusionsec/DDOS-archive` 的扫描器与 bruter、`Skotizo/Mirai-Spray` 的凭据喷洒流程、`mozitools track` 对真实 DHT 节点的探测。
- **硬编码 dropper 与预编译二进制**：`jgamblin` 的 `loader/bins/dlr.*`、`dlr/release/dlr.*`，`Joker`/`Atomic-Mirai`/`SX-C2` 的 `dropper.sh`/默认 server 配置，任何写死公网 C2 的 `table.c`/`includes.h`。
- **独占与反取证默认启用**：`killer.c` 的杀进程/重绑 Telnet/SSH/HTTP、自删除、watchdog 关闭、`antidebug.c`/`nogdb.c`——本仓 Mirai 实验室版出于“作者级样本行为分析”保留，但不应接入默认路径或产品二进制。
- **L7 绕过与设备漏洞扫描器**：Joker 的 `huawei.c`/`thinkphp.c`/`zyxel_scanner.c`、`attack_method.c` 中的绕过逻辑、`SX-C2/scanner` 的 HTTP/Telnet 爆破。
- **整库搬运**：`TL-BOTS`、`DDOS-archive`、`ifding/iot-malware` 这类合集许可不明、体量大且含大量不可信二进制，只可在线查阅，不应 clone 进构建链。
- **Web 控制面照搬**：`eksses/mirai` 的 Web UI 默认开启并可直接下发攻击；本仓已有 TLS/Bearer/RBAC 控制面，不需要也不应复制它的默认口令与明文协议。

### 5.4 建议（可落地）

1. **隔离的“虚拟 IoT 设备”端到端夹具**：在 Host-only/无出站 VM 中运行 Telnet 仿真（BusyBox 风格 banner、登录提示、假 shell + `wget`/`tftp`）与静态 HTTP `bins/` 服务，跑通 `scanListen → loader → DLR → bot → CNC` 全链路并落 PCAP；同时覆盖 allowlist 拒绝路径（越界 CIDR、`/0`、格式错误）。产物放 `scripts/` 或 `internal/labfixture`，默认 `go test` 不启用。
2. **检测内容包（YARA/Zeek/Suricata）**：以第 1 项的 PCAP 为金样本，编写并回归：Mirai 握手 `00 00 00 01` + 1 字节长度 + 源标签；scanListen 的 4B IP + 2B port + 凭据二进制帧；loader 的 `busybox wget; busybox tftp`、`.nippon`；DLR 的 `GET /bins/mirai.<arch>`；Mozi UPX `p_info` 异常；Jackskid/Aisuru 的 RC4+LCG（seed `0xe0a4cbd6`）、XTEA 6 轮、DoH C2。
3. **变种差分基线**：把 `Atomic-Mirai ↔ SX-C2`（同哈希 vs 改动文件）、`Joker` 的扫描器扩展、`eksses` 的 Web UI 作为“变异点清单”，用第 1 项夹具做行为差分（只观察与记录，不增强攻击能力），更新 [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md) 的变种对照表。
4. **多架构 ELF 与 loader 架构探测矩阵**：用 Zig/交叉工具链为 x86、arm、arm7、mips、mpsl、ppc、m68k、sh4、spc 构建 bot/DLR（小体积桩即可），对 `connection_consume_arch` 的分类表做单元/样本测试并记录 SHA-256；用本仓自建的 DLR 取代 2016 预编译 `dlr.*` 作为夹具。
5. **Mozi/Gafgyt 离线分析模块**：参考 `mozitools` 的接口，实现只读的 UPX `p_info` 检查与 Mozi 配置字段解析（不启用 `track` 的 DHT 外联）；为 QBot/Gafgyt 的 IRC-like 文本协议补文档与本地 mock IRC 测试（扩展现有 `internal/ircbot`），补齐当前仅 Mirai 的协议覆盖。

## 6. 来源

**GitHub 仓库（均已实际访问；元数据取 2026-12-31）**

1. jgamblin/Mirai-Source-Code — https://github.com/jgamblin/Mirai-Source-Code （API、README、文件清单；本地快照 `third_party/_mirai-2016` 对照）
2. hhy5277/Mirai-Source-Code — https://github.com/hhy5277/Mirai-Source-Code
3. security-prince/Mirai-Source-Code — https://github.com/security-prince/Mirai-Source-Code
4. Cyb3rHash/Mirai-Source-Code — https://github.com/Cyb3rHash/Mirai-Source-Code
5. Linkatplug/Mirai-Source-Code — https://github.com/Linkatplug/Mirai-Source-Code
6. ifding/iot-malware — https://github.com/ifding/iot-malware ；`lizkebab/README.md`：https://github.com/ifding/iot-malware/blob/master/lizkebab/README.md
7. USBBios/Joker-Mirai-Botnet-Source-V1 — https://github.com/USBBios/Joker-Mirai-Botnet-Source-V1 （LICENSE、`README.txt`、文件清单）
8. AtomTM/Atomic-Mirai — https://github.com/AtomTM/Atomic-Mirai ；提交记录：https://github.com/AtomTM/Atomic-Mirai/commits/main.atom
9. mahdixser/SX-C2 — https://github.com/mahdixser/SX-C2 （README、文件清单、LICENSE 文件条目）
10. eksses/mirai — https://github.com/eksses/mirai （README）
11. 1Birdo/Mirai-Variant — https://github.com/1Birdo/Mirai-Variant （README）
12. lion001am/Condi-Mirai — https://github.com/lion001am/Condi-Mirai （README）
13. threatland/TL-BOTS — https://github.com/threatland/TL-BOTS ；`RESEARCH.md`：https://github.com/threatland/TL-BOTS/blob/master/RESEARCH.md ；`QBOT_HISTORY.md`：https://github.com/threatland/TL-BOTS/blob/master/QBOT_HISTORY.md
14. illusionsec/DDOS-archive — https://github.com/illusionsec/DDOS-archive （README）
15. kn0wl3dge/mozitools — https://github.com/kn0wl3dge/mozitools （README）
16. Skotizo/Mirai-Spray — https://github.com/Skotizo/Mirai-Spray （README）
17. deepfield/public-research — https://github.com/deepfield/public-research ；Jackskid README：https://github.com/deepfield/public-research/blob/main/jackskid/README.md
18. Hariru0x00/IoT-Botnet-Analysis — https://github.com/Hariru0x00/IoT-Botnet-Analysis
19. xuguowong/Mirai-MAL — https://github.com/xuguowong/Mirai-MAL
20. murugiclin/darknet — https://github.com/murugiclin/darknet
21. gelusus/wxvl 收录的 XLab《Gayfemboy：一个利用四信工业路由 0DAY 传播的僵尸网络》（2025-01-07）— https://github.com/gelusus/wxvl/blob/fd6bfc7054fe099c75d5a91d9bad932a6101cf0d/doc/2025-01/Gayfemboy%EF%BC%9A%E4%B8%80%E4%B8%AA%E5%88%A9%E7%94%A8%E5%9B%9B%E4%BF%A1%E5%B7%A5%E4%B8%9A%E8%B7%AF%E7%94%B10DAY%E4%BC%A0%E6%92%AD%E7%9A%84%E5%83%B5%E5%B0%B8%E7%BD%91%E7%BB%9C.md
22. Bitsight, “RondoDox Botnet: From Zero to 174 Exploited Vulnerabilities”（搜索快照；直接抓取被 Cloudflare 403）— https://www.bitsight.com/blog/rondodox-botnet-infrastructure-analysis
23. Security Affairs, “RondoDox botnet expands arsenal targeting 174 flaws…”（2026-03-17）— https://securityaffairs.com/189569/malware/rondodox-botnet-expands-arsenal-targeting-174-flaws-and-hits-15000-daily-exploit-attempts.html
24. Foresiet, “Mirai Botnet Jackskid Resurgence”（2025-11，deepfield README 引用）— https://foresiet.com/blog/mirai-botnet-jackskid-resurgence-nov-2025-iot-threats/
25. “Measurement and Analysis of Hajime”（NDSS'19 论文）— https://www.cs.umd.edu/~ricro/research/publications/ndss19_hajime.pdf
26. “About Gafgyt”（VB2020 论文 PDF，含 Lizkebab 源码引用）— https://vb2020.vblocalhost.com/uploads/VB2020-30.pdf
27. kn0wl3dge, mozitools 博客 — https://kn0wledge.fr/projects/mozitools
28. 元数据/文件清单接口：https://api.github.com/repos/jgamblin/mirai-source-code 、https://ungh.cc/repos/ifding/iot-malware 、https://data.jsdelivr.com/v1/packages/gh/AtomTM/Atomic-Mirai@main?structure=flat 、https://img.shields.io/github/stars/AtomTM/Atomic-Mirai.json

**本地对照**

29. 本仓 [MIRAI-LAB-EDITION.md](../MIRAI-LAB-EDITION.md)、[BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md)、[GITHUB-TOOLS.md](../GITHUB-TOOLS.md)、`mirai/`、`third_party/_mirai-2016/`、`internal/stress/vectors.go`、`internal/ircbot/irc.go`。
