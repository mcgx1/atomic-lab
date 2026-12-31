# 2025–2026 僵尸网络活动与漏洞利用更新

> Atomic-Lab 专题研究 · 检索与核对日期：2026-12-31  
> 范围：2025–2026 年 Mirai 谱系、Mozi、Gafgyt/Bashlite 变种、IoT/边缘设备与服务器入口、Loader-as-a-Service、住宅代理僵尸网络，以及相关 GitHub PoC/研究仓库。  
> 定位：本文只写 2025–2026 的增量证据与工程含义；Mirai 生命周期的通用拆解见 [BOTNET-ATTACK-TECHNIQUES.md](../BOTNET-ATTACK-TECHNIQUES.md)，漏洞矩阵见 [BOTNET-VULNERABILITY-MATRIX.md](../BOTNET-VULNERABILITY-MATRIX.md)，GitHub 源码生态见 [GITHUB-IOT-BOTNETS.md](./GITHUB-IOT-BOTNETS.md)。本次未执行任何恶意样本、PoC 或在野利用代码。

## 1. 方法、证据分级与限制

### 1.1 检索与核对方法

- **一手漏洞字段**：通过 NVD CVE API 2.0 查询 CVE 记录（发布时间、CVSS、CWE、受影响版本、KEV 日期），并与 Cisco、React、D-Link 等厂商/项目公告交叉核对。NVD API 的本次查询时间为 2026-12-31 10:10–10:13 UTC；API 入口见 [S1]。
- **威胁研究原文**：优先抓取 Fortinet、Palo Alto Networks Unit 42、Akamai、Cloudflare、Google/React、Synthient、Nokia Deepfield、奇安信 XLab、LACNIC、ESET 的原文。
- **媒体转述**：The Hacker News 仅用于定位或补充一手报告；关键 CVE 字段仍以 NVD/厂商为准。
- **GitHub**：使用 GitHub Web 页面与 REST API 检索仓库、README、创建/推送时间和 star 数；仓库 star 为 2026-12-31 匿名 API 快照。抓取多个仓库后匿名 API 配额耗尽，未能取得全部仓库的精确统计，因此表中不写未取得的数字。
- **限制**：Akamai、CloudSEK、DOJ 的部分页面在本次网络环境下返回 403/超时；相关条目改用 The Hacker News、HKCERT、SecPod 或搜索索引摘要，并在文中标注。未运行任何 PoC、未下载恶意样本、未独立验证任何“成功感染”数量。

### 1.2 证据分级

| 等级 | 含义 | 本文用法 |
|---|---|---|
| A | 一手权威：NVD/CISA KEV、厂商 PSIRT、项目官方公告；或研究机构对自有样本/遥测的原始报告 | CVE 编号、CVSS、版本、KEV 时间；Fortinet/Unit 42/XLab/Synthient/Cloudflare 的样本与遥测结论 |
| B | 可信二手：The Hacker News 对 A 级报告的转述、KrebsOnSecurity、F5 Labs、HKCERT/ThaiCERT、FreeBuf 转发的行业通报 | 用于补充活动时间线、攻击链摘要；不把转述中的每个数字都当作独立测量 |
| C | 未完全核实：原文 403/超时后仅取得搜索索引摘要；或单一来源、缺少第二方佐证 | 只保留高层结论；明确标注“未核实”，不用于核心定量判断 |

### 1.3 需要先说明的五个坑

1. **“感染设备数”不可直接横比。** 观测口径可能是活跃 IP、IP 累计、去重设备或蜜网回连；DHCP、NAT、设备离线都会改变数字。例如 Kimwolf 在 2025-12 被 XLab 评估为至少 180 万台，2026-01 Synthient 评估超过 200 万台，2026-03 Deepfield 记录 300 万台以上活跃设备；DOJ 2026-03 则说四个僵尸网络合计不少于 300 万台。这些数字并不互相矛盾，但不能拼成一条“同一时刻的精确规模”。
2. **“尝试利用”不等于“成功感染”。** CVE-2023-33538 在 2025–2026 有大量自动化尝试，但 Unit 42 发现样本参数写错，实际没有成功利用；Gayfemboy 的 IPS 覆盖里有 CVE-2025-20281，也不等于已证明大规模攻陷 Cisco ISE。
3. **CVSS 不是部署可利用性。** CVE-2024-3721 的 CNA 评分为 6.3（PR:L），CVE-2024-12856 为 7.2（PR:H），CVE-2024-7120 的 CNA 评分为 6.3 而 NVD 主评分为 9.8；实际在野利用往往由默认口令、暴露的管理面或固定 Cookie 补足权限前提。CVE-2025-29635 的 NVD 3.1 分数为 7.2，而 Akamai/媒体采用 8.8，应并列而不是二选一。
4. **“没有见过某家族源码”不等于 “GitHub 上不存在”。** 本轮针对 RondoDox、Gayfemboy、tuxnokill、C0XMO 的仓库名检索返回 0；对 Aisuru/Kimwolf 主要找到研究资料和 IOC。未做需要登录的 GitHub Code Search，因此结论限定为“仓库名/描述/README 层面的公开检索未发现可构建的 bot 源码”。
5. **时间重叠。** 一个活动常跨越两年：RondoDox 从 2025-06 延续到 2026-01；Kimwolf 从 2025-08 延续到 2026-08；Mozi 的残余传播横跨 2025-01 至 2026-11。时间线按“首次披露/关键节点”拆分到 2025 与 2026，不代表活动只存在于该年。

---

## 2. 关键漏洞：版本、CWE、前置条件与在野语境

> 下表 NVD 字段均来自 [S1] 的 NVD CVE API 2.0 查询（2026-12-31）；CVE 详情页可直接核对。CVSS 分数前的“NVD/CNA”表示来源，不代表本报告认可某一方评分。  
> `PR:L`/`PR:H` 分别为低/高权限前提；`AV:A` 为相邻网络。KEV 日期为 CISA 加入 Known Exploited Vulnerabilities 的日期。

| CVE | 受影响产品/版本 | 类型与 CWE | CVSS（来源） | 权限/触发前提 | 2025–2026 在野语境 |
|---|---|---|---|---|---|
| [CVE-2024-3721](https://nvd.nist.gov/vuln/detail/CVE-2024-3721) | TBK DVR-4104、DVR-4216，至 20240412 | OS 命令注入；CWE-78；`/device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___` 的 `mdb`/`mdc` | 6.3（CNA；AV:N/AC:L/PR:L） | NVD 记为低权限；公开 PoC 仅带固定 `Cookie: uid=1`，没有口令认证；权限模型的差异本身值得审计 | RondoDox（2025）；Nexcorium（2026）用它投递多架构 ELF [S7][S2] |
| [CVE-2024-12856](https://nvd.nist.gov/vuln/detail/CVE-2024-12856) | Four-Faith F3x24、F3x36，固件 2.0 | OS 命令注入；CWE-78/CWE-1392；`apply.cgi` 修改系统时间 | 7.2（CNA；PR:H） | 认证后；但 2.0 出厂默认 `admin:admin`，未改口令时等效于未认证 | RondoDox（2025-07 起）[S7] |
| [CVE-2024-7120](https://nvd.nist.gov/vuln/detail/CVE-2024-7120) | Raisecom MSG1200、MSG2100E、MSG2200、MSG2300，3.90 | OS 命令注入；CWE-78；`list_base_config.php` 的 `template` | CNA 6.3（PR:L）；NVD 主评分 9.8（PR:N） | 至少需要登录管理面；NVD 与 CNA 对权限字段分歧很大 | Gayfemboy（2025）[S13]；Dayzddos 的利用清单亦列出 [S14] |
| [CVE-2023-33538](https://nvd.nist.gov/vuln/detail/CVE-2023-33538) | TP-Link TL-WR940N v2/v4、TL-WR740N v1/v2、TL-WR841N v8/v10 | 命令注入；CWE-77；`/userRpm/WlanNetworkRpm` 的 `ssid1` | 8.8（NVD；PR:L） | 需路由器 Web 认证；大量在野样本抓错参数，实际失败 | CISA KEV 2025-06-16；2025–2026 出现类 Mirai/Condi 的自动化尝试，但 Unit 42 未能确认成功 [S36][S3] |
| [CVE-2023-1389](https://nvd.nist.gov/vuln/detail/CVE-2023-1389) | TP-Link Archer AX21（AX1800），固件 < 1.1.4 Build 20230219 | 命令注入；CWE-77；`/cgi-bin/luci;stok=/locale` 的 `country` | 8.8（NVD；AV:A，无认证） | 攻击者需能访问管理面；原向量为相邻网络，但暴露到不可信网络的管理面等同远程入口 | RondoDox、Gayfemboy（2025）；tuxnokill 同时尝试（2026）[S7][S13][S3] |
| [CVE-2017-17215](https://nvd.nist.gov/vuln/detail/CVE-2017-17215) | Huawei HG532 的某些定制版本 | 输入校验不足；CWE-20；TCP 37215 的 DeviceUpgrade/`NewStatusURL` 路径 | 8.8（NVD；PR:L） | NVD 描述为已认证攻击者；公网暴露的 37215 是历史 Mirai 变种的常用入口 | Nexcorium 内置利用（2026）；Resbot（2025）[S2][S17] |
| [CVE-2025-29635](https://nvd.nist.gov/vuln/detail/CVE-2025-29635) | D-Link DIR-823X 240126、240802 | 命令注入；CWE-77；POST `/goform/set_prohibiting` | NVD 7.2（PR:H）；Akamai/THN 报道 8.8 | NVD 记为高权限；D-Link 已将设备列为 EoL，无官方修复 | CISA KEV 2026-04-24；tuxnokill 自 2026-03 起在蜜罐中投递 [S3][S4][S5] |
| [CVE-2025-20281](https://nvd.nist.gov/vuln/detail/CVE-2025-20281) | Cisco ISE、ISE-PIC 3.3.0 至 3.4.0 Patch 1（修复于 3.3 P7、3.4 P2） | API 输入校验不足；CWE-74；未授权 root RCE | 10.0（Cisco；PR:N） | 未认证即可提交构造 API 请求 | KEV 2025-07-28；Cisco 称 2025-07 见到利用尝试；Gayfemboy 的 IPS 覆盖包含它，但“成功感染 ISE”未被公开证据确认 [S16][S13] |
| [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182) | React Server Components 19.0.0、19.1.0、19.1.1、19.2.0 的 `react-server-dom-webpack/parcel/turbopack`；Next.js 等框架受影响 | 不安全反序列化；CWE-502；Server Function 端点预认证 RCE | 10.0（Meta/NVD；PR:N） | 未认证；即使没有显式 Server Function 端点，只要应用支持 RSC 也可能受影响；修复版本 19.0.1、19.1.2、19.2.1 | 2025-12-03 披露；KEV 2025-12-05；Darktrace 称数小时内出现利用；RondoDox 2025-12 起投放 `/nuts/*` 载荷 [S11][S12][S10] |
| [CVE-2025-24893](https://nvd.nist.gov/vuln/detail/CVE-2025-24893) | XWiki Platform 5.3-M2 至 <15.10.11、16.0.0-rc1 至 <16.4.1 | 模板/表达式注入；CWE-95/CWE-94；`SolrSearch` 的 RSS 输出路径 | 9.8（NVD；PR:N） | 任何 guest 可触发；无需认证 | KEV 2025-10-30；RondoDox 2025-11 将其加入利用面 [S10] |
| [CVE-2025-24016](https://nvd.nist.gov/vuln/detail/CVE-2025-24016) | Wazuh 4.4.0 至 <4.9.1 | 不安全反序列化；CWE-502；DistributedAPI 的 `__unhandled_exc__` | 9.9（CNA；PR:L，S:C） | 需要 API 访问；某些配置下被攻陷的 agent 也可触发；不是“对公网无前置条件” | KEV 2025-06-10；Akamai 在 2025-03、2025-05 观察到 LZRD/Resbot 投递 [S17] |
| [CVE-2025-3248](https://nvd.nist.gov/vuln/detail/CVE-2025-3248) | Langflow < 1.3.0 | 代码注入/缺失认证；CWE-306/CWE-94；`/api/v1/validate/code` | 9.8（NVD；PR:N） | 未认证，能访问 HTTP 服务即可 | KEV 2025-05-05；2026-07 Akamai 观察到 Gafgyt/Bashlite 变种投递 [S35] |
| [CVE-2021-27137](https://nvd.nist.gov/vuln/detail/CVE-2021-27137) | DD-WRT < 45724（Fortinet 写作 changeset before 45723） | 栈缓冲区溢出；CWE-121；SSDP `ssdp_msearch` 处理超长 `ST:uuid:` | 8.1（NVD；AV:N/AC:H；PR:N） | 需启用 UPnP；UPnP 默认关闭且默认仅监听内网接口；这解释了“漏洞可远程”与“实际暴露面有限”的差异 | 2026-03 C0XMO 在野利用；CVE 直到 2026-07-16 才发布，KEV 2026-07-21 [S33][S34] |
| [CVE-2024-29973](https://nvd.nist.gov/vuln/detail/CVE-2024-29973) | Zyxel NAS326 < V5.21(AAZF.17)C0、NAS542 < V5.21(ABAG.14)C0 | 命令注入；CWE-78；`setCookie` 参数 | 9.8（CNA；PR:N） | 未认证 HTTP POST；CVE 标注为“support when assigned”的停产设备 | Dayzddos 的利用清单列出它（2025）；独立成功证据未核实 [S14] |

**读表要点：** 这些入口的真正共同点不是某个 CWE 或 CVSS 区间，而是“管理面可达 + 口令/权限前提被默认配置削弱 + 设备可出站下载”。React2Shell 是例外：它把入口从 IoT/CPE 扩展到 Web/云原生，并且从披露到利用的窗口被压缩到小时级。C0XMO 则是另一种例外：漏洞修补早在 2021 年，但 CVE 与公开分析到 2026 年才出现，说明“没有 CVE 可查”不等于“没有可复用的旧漏洞”。

---

## 3. 时间线

### 3.1 2025 年

| 日期 | 活动/家族 | 初始入口或向量 | 投递/载荷 | 持久化 | C2 与能力 | 主要目标 | 来源 |
|---|---|---|---|---|---|---|---|
| 2025-02/03 | Wazuh CVE-2025-24016 利用窗口开启；约 03 月出现第一波 | Wazuh DistributedAPI 反序列化；需 API 访问；公开 PoC 早于利用出现 | shell 脚本下载多架构 Mirai；LZRD（含 neon/vision/V3G4 变体） | 报告未给出统一、可确认的持久化细节 | 自定义 Mirai C2；DDoS、扫描、Telnet/SSH 爆破 | 暴露 Wazuh 服务器；后续横向到 IoT | [S17][S1] |
| 2025-04-18 → 05 月初 | Gafgyt 变种 **Dayzddos** | Telnet 弱口令 + 漏洞利用；清单含 CVE-2024-7120、CVE-2024-29973 | 基于 Gafgyt 深度改造；隐藏副本；攻击采集设施 | 修改 `.bashrc`、`rc.local`；System V/systemd；隐藏文件；进程/日志对抗 | 20+ TCP/UDP/ICMP/HTTP 攻击；接收 C2 指令后才启动扫描 | 中国境内网关、NAS、服务器；政府/媒体/DNS/游戏 | [S14] |
| 2025-05 → 10 | **Aisuru** 规模上升 | 未锁定单一初始 CVE；以 IoT 弱口令/N-day 扫描为主；XLab 称其涉嫌利用 TOTOLINK 更新服务器分发脚本（未独立核实） | 多架构 ELF；后续出现 Android 过渡 APK | 因版本/样本而异；公开摘要无统一持久化说明 | DNS A/HTTP → DNS TXT + CAFEBABE XOR；DDoS、住宅代理 | 家用路由器、摄像头、DVR、ISP 用户 | [S18][S24][S21] |
| 2025-06-15 → 07-03 | **RondoDox** 首次披露 | CVE-2024-3721（TBK DVR）、CVE-2024-12856（Four-Faith） | shell 下载脚本 → `rondo.*`；ARM/MIPS 起步，后扩展至多种架构 | `/etc/init.d/rondo`、`/etc/rc3.d/S99rondo`、`rcS`、`init.d/rcS`、`inittab`、crontab | XOR 配置；C2 `83[.]150[.]218[.]93`；HTTP/UDP/TCP DDoS；伪装 OpenVPN/游戏流量 | TBK DVR、Four-Faith 路由器 | [S7] |
| 2025-07 → 08-22 | **Gayfemboy** 重新活跃 | CVE-2023-1389、CVE-2024-7120 等；Fortinet 同时列出 DrayTek CVE-2020-8515/14993、2024-45884/85/87/88/90/91、2024-48074 与 CVE-2025-20281 的 IPS 覆盖 | 下载路由 `x`（脚本）、`j`（Gayfemboy）、`xm`（XMRig）；UPX 修改魔数；ARM/MIPS/PPC/x86/x86-64 | 进程级自恢复和 watchdog；未确认重启级持久化 | 5 个 C2 域名经公共 DNS 解析；扫描 15 个端口；DDoS、反连 shell、iptables 修改 | DrayTek、TP-Link、Raisecom、Cisco ISE（尝试）；多国制造/科技/建筑/媒体 | [S13] |
| 2025-09-25 | **Loader-as-a-Service** 报告 | 弱口令、未净化输入、旧 CVE；SOHO 路由器/IoT/企业应用 | RondoDox、Mirai、Morte、多架构挖矿载荷 | 未统一说明 | 多 C2、快速轮换基础设施；2025-07 至 08 攻击量据称增长 230% | SOHO/IoT/企业应用 | [S15]（原文 403；THN 与 Trend Micro 转述见 [S9]） |
| 2025-10-06 / 10-08 | Aisuru 刷新 DDoS 记录 | 僵尸网络 | — | — | 约 29.6 Tbps 的短暂测试；10-08 对 TCPShield 的 15 Tbps 攻击 | 游戏托管/ISP | [S18] |
| 2025-10-13 | RondoDox 扩展为“漏洞霰弹枪” | 56 个漏洞、30+ 厂商，其中 18 个当时无 CVE | 多架构加载器 | 延续上一阶段的多路自启动 | HTTP/UDP/TCP DDoS；loader-as-a-service 共打包 Mirai/Morte | DVR/NVR/CCTV、路由器、Web 服务器等 | [S9] |
| 2025-12-03 → 12-05 | **React2Shell** 披露与 KEV | CVE-2025-55182；RSC 不安全反序列化 | RondoDox 自 2025-12 起投放 `/nuts/poop`（矿工）、`/nuts/bolts`（健康检查/清竞争者）、`/nuts/x86`（Mirai 变种） | `/nuts/bolts` 设置 `/etc/crontab`；约每 45 秒清理非白名单进程 | RondoDox C2；DDoS、挖矿、竞争清除 | Next.js/React 服务器、IoT | [S11][S12][S10] |
| 2025-12-17 | **Kimwolf** 首次公开分析 | 住宅代理 + 暴露的 Android ADB 5555（不是传统公网扫描） | APK + 多架构 ELF；APK 伪装 `SystemService`，释放 ELF | Android 前台服务、BOOT_COMPLETED、wakelock、电池优化绕过；APK 证书同源 | TLS/WebSocket；ECDSA 签名 C2 认证；13 种 DDoS；SOCKS/HTTP 代理 | Android TV/电视盒/机顶盒；评估 180 万台以上 | [S21] |
| 2025-12-19 → 2026-02-05 | **Aisuru-Kimwolf**“The Night Before Christmas” | 僵尸网络 | — | — | HTTP DDoS 平均约 4 Tbps/54 Mrps；峰值约 24 Tbps/205 Mrps；Q4 另有 31.4 Tbps/35 秒记录（2025-11） | Cloudflare 基础设施与客户 | [S19][S20] |

### 3.2 2026 年

| 日期 | 活动/家族 | 初始入口或向量 | 投递/载荷 | 持久化 | C2 与能力 | 主要目标 | 来源 |
|---|---|---|---|---|---|---|---|
| 2026-01-01（报道） | RondoDox 利用 React2Shell 的阶段总结 | CVE-2025-55182；Shadowserver 称 2025-12-31 仍有约 90,300 个暴露实例 | `/nuts/poop`、`/nuts/bolts`、`/nuts/x86`；Mirai 变种 | `/etc/crontab`；健康检查器持续杀非白名单进程 | RondoDox C2；DDoS/挖矿 | Next.js 服务器、IoT | [S10] |
| 2026-01-02 | Synthient 评估 Kimwolf 超过 200 万台 | 住宅代理到设备自身 loopback，再命中 ADB 5555 | APK/ELF；`mreo*.apk` 等 | Android 启动服务；Bundle 安装 | 代理转发、DDoS、应用安装/代理带宽变现 | Android TV 盒 | [S22][S21] |
| 2026-02-03 → 08-11 | **Kimwolf v7** 被发现、随后公开 | 外部 loader 负责初始访问；ADB 仍是主要传播面 | v7 ELF；移除扫描/利用/爆破模块；APK 仍可捆绑 ELF | APK 前台服务/BootReceiver；ELF 进程伪装 `netd_service` | ENS（5 个公共 Ethereum RPC）+ 硬编码 Tor + 本地代理 `127.0.0.1:23075`；15 种 DDoS；HTTP/2 + Chrome 指纹；ARM NEON | Android TV、机顶盒 | [S25][S26] |
| 2026-03-19/20 | **DOJ 联合执法** | 针对 C2 基础设施，不是漏洞 | — | — | 查封 Aisuru、KimWolf、JackSkid、Mossad 的 C2；四者合计估计 ≥300 万台 | 美国、加拿大、德国协作 | [S27][S28] |
| 2026-03 → 04-21/22 | **tuxnokill** | CVE-2025-29635；同时尝试 CVE-2023-1389 与 ZTE ZXV10 H108L 的 RCE | `dlink.sh` 从 `88.214.20[.]14` 下载多架构 Mirai；XOR key 0x30 | 报告未给出可确认的持久化细节 | C2 `64.89.161[.]130:44300`；Mirai 常见 TCP SYN/ACK/STOMP、UDP、HTTP null 等 DDoS | D-Link DIR-823X（EoL） | [S3][S4][S5][S6] |
| 2026-03 → 06-03 | **C0XMO**（Gafgyt 变种） | CVE-2021-27137；DD-WRT UPnP/SSDP 栈溢出；目标含日本科技公司，源 IP 在德国 | ELF（ARM/M68K/MIPS/PPC/SuperH/x86/AMD64）；独立 Python 扫描器 | `/tmp/.sys`、`/var/tmp/.sys`、`/dev/shm/.sys`、`$HOME/.sys`；`*/15` cron；`.profile`/`.bashrc` 追加；进程被杀后自重启 | 自定义握手；C2 `85[.]215.131[.]70`；19 种攻击（含 NTP/Memcached 放大、HTTP 变体）；扫描器覆盖 Telnet/SSH/HTTP/ADB | DD-WRT 路由器、DVR/VMS、Android | [S33][S34] |
| 2026-04-17/18 | **Nexcorium** | CVE-2024-3721；内嵌 CVE-2017-17215；Telnet 弱口令 | `dvr` 脚本 → `nexuscorp.arm/.mips/.x86`；FNV-1a 自校验 | 复制到 `/usr/local/bin/sysd`；`inittab`、`rc.local`、systemd `persist.service`、cron；删除原文件 | C2 域名 `r3brqw3d[.]b0ats[.]top`；12 种 DDoS 命令；`killattk`/`botkill` | TBK DVR、Huawei HG532、内网 Telnet 设备 | [S2][S3] |
| 2026-04-16/22 | CVE-2023-33538 的自动化尝试被复盘 | TP-Link 多款 EoL 路由器；需要 Web 认证 | 类 Mirai/Condi 样本；样本字符串含 `Condi`；具备自更新和“感染后当 Web 服务器”的能力 | 未确认成功持久化 | DDoS、传播 | TP-Link TL-WR940N v2/v4、TL-WR740N v1/v2、TL-WR841N v8/v10 | [S36][S3] |
| 2026-05-21/22 | Kimwolf 运营者被捕 | — | — | — | 美国 DOJ 宣布加拿大 23 岁男子 Jacob Butler（aka Dort）被控；称 Kimwolf 发出 >25,000 条 DDoS 命令 | 加拿大/美国 | [S29] |
| 2026-07-14/15 | **Langflow → Gafgyt** | CVE-2025-3248；`/api/v1/validate/code` 未认证代码注入 | 从 `184.174.96.191:8088` 下载 `bot.x86_64` 到 `/tmp` 后执行 | 公开摘要未给出可靠持久化细节（未核实） | 定制 Gafgyt/Bashlite；修改版 RC4 隐藏 C2；面向 DDoS（UDP/TCP 洪泛、keep-alive 连接耗尽） | 暴露的 AI 开发/Langflow 服务器 | [S35]（原文 403；细节来自搜索索引摘要，C 级） |
| 2026-07-16/21 | CVE-2021-27137 公开与 KEV | 2021 年的 DD-WRT 缺陷终于获得 CVE；KEV 2026-07-21 | — | — | 在野利用（C0XMO，2026-03）早于 CVE 发布 | DD-WRT 用户 | [S33][S1] |
| 2026-08-11 | Kimwolf v7 技术分析公开 | 外部 loader；ADB；住宅代理 | 15 种 DDoS 方法；HTTP/2 + Chrome 指纹；ARM NEON UDP | APK 变体、`netd_service` 伪装 | ENS + Tor + 本地代理；C2 取指 | Android TV | [S25][S26] |
| 2026-08-18 → 11 | **Mozi 残余种群再次活跃** | Telnet 弱口令；每个 bot 仍保有传播副本 | 下载文件 `i`，从另一台 bot 获取；传播模块是 2020 年编译的版本 | 既有自启动脚本；kill switch 后残留持久化 | 无操作员、无统一 C2；靠 DHT/P2P 与残余副本传播 | LACNIC 区域及全球 IoT | [S30][S31][S32] |
| 2026-12-02/08 | LACNIC 发布 Mozi 两篇观察 | 同上 | 同上 | 同上 | 2025 年平均每天约 12,500 台受感染设备；2026-08-18 后出现新命令格式/新种群 | LACNIC 蜜网 | [S30][S31] |

---

## 4. 重点活动深挖（10 组）

### 4.1 RondoDox：从两个 DVR 漏洞到 React2Shell 与 LaaS

**时间线。** Fortinet 在 2025-07-03 首次披露 RondoDox，称其至少从 2025-06 起利用 CVE-2024-3721 与 CVE-2024-12856；F5 Labs 自 2025-07-15 起从传感器持续观察，称其是“Mirai 的变体”，特点是少量分发 IP、简单改名和大量漏洞并用 [S7][S8]。Trend Micro 在 2025-10 把利用面扩展到 56 个漏洞（其中 18 个当时无 CVE）、30+ 厂商；CloudSEK 在 2025-09 将其纳入 Loader-as-a-Service 的分发体系 [S9][S15]。2025-12，CloudSEK 观察到它转向 React2Shell [S10]。

**初始访问。** 早期两入口是 TBK DVR（CVE-2024-3721）与 Four-Faith 路由器（CVE-2024-12856）。前者由 `/device.rsp` 的 `mdb/mdc` 注入命令，后者通过 `apply.cgi` 改系统时间注入命令；后者虽要认证，但固件 2.0 的默认 `admin:admin` 常使权限门槛名存实亡。2025 年晚些时候的 56 个漏洞面覆盖 D-Link、TVT、LILIN、Fiberhome、Linksys、TOTOLINK、NETGEAR、QNAP、Zyxel、Cisco、Apache 等；2025-11 加入 XWiki CVE-2025-24893，2025-12 加入 React2Shell CVE-2025-55182 [S7][S9][S10]。

**投递与载荷。** 早期是 shell 下载脚本，选择 ARM/MIPS 等架构的 `rondo.*`；后来扩展到 Intel 80386、MC68000、MIPS R3000、PowerPC、SuperH、ARCompact、x86-64、AArch64。脚本先屏蔽多种信号、枚举 `/dev`、`/dev/shm`、`/tmp`、`/var/tmp` 等可写且未 `noexec` 的目录，再下载执行主程序，并清理命令历史 [S7]。2025-12 的 React2Shell 链使用 `/nuts/poop`（矿工）、`/nuts/bolts`（加载器/健康检查器）、`/nuts/x86`（Mirai 变种）；`/nuts/bolts` 会清除已知竞争僵尸网络、Docker 载荷与旧 cron 任务，并约每 45 秒枚举 `/proc` 杀非白名单进程 [S10]。

**持久化。** `/etc/init.d/rondo`、`/etc/rc3.d/S99rondo` 符号链接；追加到 `/etc/rcS`、`/etc/init.d/rcS`、`/etc/inittab`、root 与用户 crontab；React2Shell 阶段另有 `/etc/crontab`。RondoDox 还修改文件权限、重命名系统工具（如 `iptables`、`ufw`、`passwd`、`shutdown`、`reboot`），提高清除和恢复难度 [S7][S10]。

**C2 与攻击。** 配置用 XOR（早期 key 0x21；C2 地址用 key `rondo` 解码），早期 C2 为 `83[.]150[.]218[.]93`；DDoS 以 HTTP、UDP、TCP 为主，并把载荷伪装成 Valve、Minecraft、Roblox、RakNet、Discord、OpenVPN、WireGuard、STUN/DTLS/RTC 等流量 [S7]。这不是新 C2 协议，而是“协议拟态 + 多入口 + 多架构”的低成本规模化策略。

**检测。** 关注 `/device.rsp?...___S_O_S_T_R_E_A_MAX___`、`/goform/set_prohibiting`、`/api/v1/validate/code`、`/xwiki/bin/get/Main/SolrSearch...` 等入口路径；`/tmp/lib` 目录、`rondo` 进程名与自启动链接；`/etc/init.d/rondo`、`S99rondo`、异常 `/etc/inittab`/cron 条目；`/proc` 高频枚举与大规模 `kill`；`/nuts/poop`、`/nuts/bolts`、`/nuts/x86` 路径（仅在相应链路的样本中出现，不能当作通用 IOC）[S7][S10]。

**判断。** RondoDox 是 2025–2026“N-day 长尾 + LaaS + 多协议拟态”的典型；它不靠 0-day 起家，而是把大量低门槛入口拼成“总有一个能中”的概率游戏。

### 4.2 Gayfemboy：被 UPX 和反分析增强的 Mirai 变种

**时间线。** 2025-07 重新活跃，Fortinet 于 2025-08-22 公布分析。受影响平台包括 DrayTek Vigor2960/3900/300B、TP-Link Archer AX21、Raisecom MSG1200/2100E/2200/2300、Cisco ISE/ISE-PIC [S13]。

**初始访问。** Fortinet 的 IPS 覆盖与遥测涉及 CVE-2020-8515、CVE-2020-14993、CVE-2023-1389、CVE-2024-7120、DrayTek 的 CVE-2024-45884/45885/45887/45888/45890/45891、CVE-2024-48074 与 CVE-2025-20281 [S13]。这些是“被尝试/被签名覆盖”的集合，不能逐条等同于成功感染；特别是 CVE-2025-20281 的 ISE 目标，需要独立的失陷证据才能归因。

**投递与载荷。** 下载器脚本按产品名（如 `asus`、`vivo`、`zyxel`、`realtek`）取不同脚本，路由 `x` 返回脚本、`j` 返回 Gayfemboy、`xm` 返回 XMRig。载荷按架构使用不寻常文件名（`a4le`、`a5le`、`a6le`、`a7le`、`aale`、`mbe`、`mle`、`ppc`、`xle`、`xale`）。样本经 UPX 打包，但把 `UPX!` 魔数改成 `10 F0 00 00`；运行后输出 `twinks :3` [S13]。

**驻留与对抗。** “Monitor”持续监控进程/线程，加载 47 条命令字符串并扫描 `/proc/<pid>/cmdline`，命中即杀；进程被杀后尝试重启自身；watchdog 绑定 UDP 47272，另一实例通过 `127.0.0.1:47272` 发送心跳；沙箱规避包括 50 纳秒睡眠失败后回退约 27 小时；另有约 24 小时的时间检查。这里的“Self-Persistence”是**进程级自恢复**，公开分析没有确认它通过 cron/systemd 实现重启级持久化 [S13]。

**C2 与能力。** 5 个硬编码域名（`cross-compiling[.]org`、`i-kiss-boys[.]com`、`furry-femboys[.]top`、`twinkfinder[.]nl`、`3gipcam[.]com`）通过 1.1.1.1/8.8.8.8/8.8.4.4 等公共解析器解析，然后扫描 15 个端口（1900、80、443、23、53、69、21、123、1111、2222、3333、99、8080、2659、25）寻找可用 C2。4 字节命令用十六进制标识（如 `0x6c6c6f66` 重置连接、`0x55555555` 睡眠、`0x11111111` 回传系统信息）；较长命令支持下载执行、终止、ACK、反连 `/bin/sh`、发起 DDoS、改 iptables 等。DDoS 向量包括 UDP、UDP bypass、TCP、TCP SYN、ICMP、Heartbeat 与 Backdoor module；下载器还投递 XMRig，说明变现同时覆盖 DDoS 与挖矿 [S13]。

**检测。** 修改过的 UPX 魔数；异常架构文件名；`/proc` 高频扫描与竞争进程终止；UDP 47272；`meowmeow`/`whattheflip` 等字符串；公共 DNS 解析非常见 C2 域名；从 `/tmp` 等目录执行 ELF 并伴随 `wget/tftp`。这些特征会随版本变化，应优先以行为（进程扫描、杀安全工具、异常自恢复、公共 DNS 解析）而非固定域名布防。

### 4.3 Aisuru：从 IoT 到百万级 DDoS 基础设施

**定位。** Aisuru 不是 2025 年才出现的新家族：公开资料称其至少自 2024-08 活跃，Mirai 衍生，后来分化为 Linux/IoT 的 Aisuru 与 Android 侧 Kimwolf。2025 年它成为全球 DDoS 容量的主要来源之一 [S24][S21]。

**入口。** 公开资料没有给出单一主入口。Krebs 2025-10 的报道把其增长归因于 IoT 弱口令、暴露服务与“供应链式”分发，并引述 XLab：Aisuru 的一个运营者据称在 2025-04 入侵了 TOTOLINK 的固件更新服务器，向下载脚本植入恶意逻辑（“multiple sources indicate”“allegedly”，属于指控性/情报性表述，未在本文独立核实）[S18][S24]。2025-08 后 Kimwolf 通过住宅代理命中 Android ADB，成为另一条独立传播支线 [S21][S25]。

**C2 演进。** Deepfield 的记录把 Aisuru 分为两代：2024-08 的 DNS A + HTTP GET；2024-10 的 DNS TXT + `CAFEBABE` XOR 编码 IP；截至 2026-03 的 README 记录其已采用 `0x1CEB00DA` 协议魔数与 HMAC-SHA256 认证。支持 x86、x86-64、ARM、AArch64、MIPS、ARC700；连接 C2 前会先对合法第三方站点做 HTTP GET 连通性检查 [S24]。这说明“中心化 C2”并未消失，而是向 TXT 记录、加密配置和双向认证演化。

**DDoS 规模。** Krebs 记录：2025-05 对 KrebsOnSecurity 约 6.35 Tbps；数天后超过 11 Tbps；9 月底公开示能 22 Tbps；10-06 对测量目标的短暂测试约 29.6 Tbps；10-08 TCPShield 遭 15 Tbps 级攻击，源 IP 大量位于美国 ISP 的 IoT 设备 [S18]。Cloudflare 把 2025-11 的 31.4 Tbps/35 秒记录及 12-19 的“Night Before Christmas”归到 Aisuru-Kimwolf；后者平均约 4 Tbps、54 Mrps，峰值约 24 Tbps、205 Mrps [S19][S20]。

**变现与归属。** Krebs 引述 Netscout 称 Aisuru 同时出售住宅代理；DOJ 2026-03 起诉材料则把四组僵尸网络描述为“cybercrime as a service”，称 Kimwolf 与 JackSkid 出售对“原本被家庭路由器隔离的设备”的访问 [S18][S27]。XLab 给 Kimwolf 估算的 ByteConnect 月收入（约 8.8 万美元，按 180 万台与 70% opt-in 套用厂商公开公式）是**估算**，不是核实的银行流水 [S21]。

**观察。** Aisuru 的规模估计从 2025-10 的约 30 万台上调到 2025-12 的 100–400 万台、到 2026-03 的“四个网络合计 ≥300 万台”。差异既可能来自真实增长，也可能来自统计口径、接管 C2 后看到的重叠 IP 与时间窗口 [S18][S19][S27]。引用时保留日期和口径，比给一个“精确总数”更有价值。

### 4.4 Wazuh CVE-2025-24016：服务器侧的“新 CVE + 旧 Mirai 套件”

**事件。** Akamai 在 2025-03 和 2025-05 观察到两波不同的僵尸网络利用 Wazuh 的 CVE-2025-24016；该漏洞是 Wazuh 4.4.0 至 <4.9.1 的 DistributedAPI 反序列化问题，CVSS 9.9，需要 API 访问（某些配置下被攻陷 agent 也可触发），修复于 4.9.1。公开 PoC 早于 Akamai 观察到的利用；利用发生在 2025 年春天 [S17][S1]。

**两波投递。** 第一波执行 shell 下载器，从 `176.65.134[.]62` 取多架构 Mirai；样本被归为 LZRD，基础设施上还出现 neon、vision 与 V3G4 变体。第二波使用意大利语命名的域名，投递 Resbot（Resentual）；它除 Wazuh 外还尝试 FTP/21、Telnet 与 CVE-2017-17215（Huawei HG532）、CVE-2014-8361（Realtek SDK）、CVE-2017-18368（ZyXEL P660HN-T v1），并复用 Hadoop YARN、CVE-2023-1389、ZTE ZXV10 H108L 等入口。Akamai 没有认定两波属于同一运营者 [S17]。

**意义。** 这是一条典型的“服务器管理面 → 多架构 Mirai → 再回到 IoT”路径：目标不是 DVR，而是装有 Wazuh 的服务器；载荷仍是旧 Mirai 套件的再打包。它支持 2025 年的一个趋势判断：**入口在向服务器/Web 管理面迁移，但执行层仍大量复用 2016 年的 IoT 攻击代码**。

**检测。** Wazuh API 的异常反序列化/错误结构；从 Wazuh 服务器向 `176.65.134[.]62` 等外部地址下载多架构 ELF；随后出现 Telnet/SSH 扫描与 Mirai C2 流量；Wazuh 版本低于 4.9.1 且 API 暴露面可达。不要把“有 PoC”当作“必须立刻在公网验证”；这类服务器应优先升级与限制 API 来源。

### 4.5 Gafgyt/C0XMO（2026）：旧家族、无 CVE 编号的旧缺陷、模块化扫描器

**发现与入口。** Fortinet 在 2026-03 发现 Gafgyt 变种 C0XMO，2026-06-03 公开；受害目标是一家日本科技公司，攻击源 IP 在德国。初始入口是 DD-WRT 的 CVE-2021-27137：SSDP 解析器处理 M-SEARCH 中 `ST:uuid:` 超长值导致栈溢出，UDP 1900 可达且 UPnP 已启用是前提；UPnP 默认关闭、默认仅监听内网接口。补丁在 changeset 45724；CVE 直到 2026-07-16 才发布 [S33][S34][S1]。

**投递与驻留。** 主程序下载到 `/tmp/.cache`，随后复制到 `/tmp/.sys`、`/var/tmp/.sys`、`/dev/shm/.sys`、`$HOME/.sys`，权限 755；创建 `*/15 * * * *` cron；向 `~/.profile`、`~/.bashrc`、`~/.bash_profile` 追加启动命令；若进程被杀则尝试重新执行。它还会枚举 `/proc` 杀竞争僵尸网络、清掉对方的 cron/rc.local/init.d/系统服务/用户 profile 持久化，并删除对方二进制 [S33]。

**C2 与攻击。** C2 为 `85[.]215.131[.]70`；自定义握手（magic 字符串、共享 secret、`HANDSHAKE_OK`、`BOT`/`OK`、`FFFF...75`）；命令含 `ping`、`stop`、`scan`、`stopscan` 与攻击。支持 19 种攻击：UDP bypass、TCP、TCP+UDP 混合、SYN、VSE、Discord、FiveM、OVH TCP/UDP bypass、Hex 模式、NTP 放大、Memcached 放大、ICMP、Ping of Death、HTTP Storm、HTTP Slow/IO、HTTP Spoof、HTTP GET、Cloudflare Bypass [S33]。其中 NTP/Memcached 放大是相对 Mirai 基线的显著扩展，也说明“Gafgyt/Bashlite 只会直接洪泛”的旧印象已不准确。

**扫描器。** 主程序还会从 `217[.]160[.]125[.]125:15527` 下载一个 Python 扫描器并安装 `requests`、`paramiko`、`beautifulsoup4`，以 `--rand`、`--rand-ports 23,22,80,443,8080,5555,...` 等参数运行；扫描器按黑名单跳过蜜罐/研究机构/已知 bot 节点/失败 IP，使用 Telnet/SSH 弱口令、UPnP/SOAP、HNAP、GLPI htmLawed/barcode、AVTECH、NVMS-9000、Zyxel SysTools 与 ADB 未授权访问进行传播。扫描器与主程序解耦，是 2026 年“扫描/投递模块化”的直接证据 [S33]。

**检测。** `/tmp/.sys`、`/var/tmp/.sys`、`/dev/shm/.sys`、`$HOME/.sys`；15 分钟 cron；`.bashrc/.profile` 异常追加；`/proc` 枚举与竞争进程删除；Python 扫描器进程及 `pip install requests paramiko beautifulsoup4`；对 UDP 1900 的异常 M-SEARCH；UDP 1900 入站、`85[.]215.131[.]70` 出站。UPnP 关闭时不应被该入口命中，资产侧应确认 UPnP 实际状态而不是只看版本。

### 4.6 tuxnokill：EoL 路由器 + KEV 的“晚到但有效”组合

**事件。** Akamai 蜜罐在 2026-03 初观察到利用 CVE-2025-29635 的活动；THN 2026-04-21/22 补充分析与 Akamai 博客。攻击者向后端/管理接口发送 POST 到 `/goform/set_prohibiting`，成功后下载 `dlink.sh`，再从 `88.214.20[.]14` 取名为 `tuxnokill` 的多架构 Mirai 载荷。D-Link DIR-823X 240126/240802 是 EoL 设备，D-Link 无修复；CVE 被加入 CISA KEV 于 2026-04-24 [S3][S4][S5]。

**能力与 IOC。** 载荷保留 Mirai 常见 DDoS 能力（如 TCP/UDP/HTTP 洪泛），XOR 配置 key 0x30；二手分析给出 C2 `64.89.161[.]130:44300`、下载 IP `88.214.20[.]14`、字符串 `AI.NEEDS.TO.DIE` 与若干 SHA-256 [S6]。这些 IOC 来自 SecPod 转述；原始 Akamai 页面 403，未能直接核对全部哈希和 C2 字段，应视为 B/C 级。

**同波次的另外两个入口。** 除 CVE-2025-29635 外，攻击还尝试 CVE-2023-1389 与 ZTE ZXV10 H108L 的 RCE；HKCERT 也确认攻击者同时扫描 TP-Link、ZTE 等 EoL 设备 [S3][S5]。因此 tuxnokill 不是只针对单一 CVE 的“专用 bot”，而是典型的“多入口 Mirai 变种 + 一个新 KEV 领跑”的活动。

**检测。** `/goform/set_prohibiting` 的异常 POST；从 `88.214.20[.]14` 下载 `dlink.sh`；`tuxnokill` 字符串；XOR 0x30 配置；`64.89.161[.]130:44300`；随后出现 Mirai 式 C2 与洪泛流量。建议把“设备已 EoL”作为独立资产标签，而不是只在 CVE 命中后处理。

### 4.7 Nexcorium：把“持久化”写进 Mirai 的 2026 变种

**事件。** Fortinet 2026-04-17 分析，攻击者利用 CVE-2024-3721 攻击 TBK DVR-4104/4216，下载脚本 `dvr`，再取 `nexuscorp.arm`/`.mips`/`.x86` 等样本。HTTP 请求带自定义头 `X-Hacked-By: Nexus Team – Exploited By Erratic`，Fortinet 据此建议追踪“Nexus Team”这一不广泛为人知的行为者 [S2]。THN 2026-04-18 报道并补充了 tuxnokill 与 TP-Link 的尝试 [S3]。

**投递与持久化。** 样本先做 XOR 配置解码（Fortinet 图例给出 key 0x13/0xFD），存储 C2 域名/端口、持久化命令、Telnet 口令表、攻击表和 CVE-2017-17215 利用代码。它检查 `/proc/self/exe`、计算 FNV-1a 哈希；若原文件缺失/哈希不符则复制自身并设 0700；若不在 `/usr/local/bin` 下则复制为 `/usr/local/bin/sysd`，随后写 `/etc/inittab`、`/etc/rc.local`、`/etc/systemd/system/persist.service`、crontab，删除原文件 [S2]。

**C2 与攻击。** C2 域名 `r3brqw3d[.]b0ats[.]top`；命令表含 12 个攻击 ID（UDP、ACK、SYN、TCP generic、SMTP、PSH、SYN 变体、URG、UDP blast、VSE、TCP ACK+PSH 等），另有 `killattk`/`botkill`。扫描器内嵌 CVE-2017-17215 利用，并对内网 Telnet 做硬编码口令爆破；成功后取 shell、判定架构、下载对应样本 [S2]。

**检测。** `/usr/local/bin/sysd`、`persist.service`、`inittab`/`rc.local`/cron 的异常改动；`X-Hacked-By` 头；`nexuscorp` 字符串；`r3brqw3d[.]b0ats[.]top` 解析；从 `/tmp` 或设备工作目录删除自身的行为。注意“Mirai 不持久化”的旧结论在这里完全不成立。

### 4.8 Kimwolf / Aisuru-Android：住宅代理如何把“内网 ADB”变成入口

**传播链。** Kimwolf 针对 Android TV/电视盒/机顶盒；核心不是公网扫描，而是滥用住宅代理。Synthient 记录：攻击者通过住宅代理访问 `xd[.]resi[.]to`，该域名解析到 `0.0.0.0`，指向运行代理 SDK 的设备自身；攻击者随后在本机 loopback/本地网络上命中未认证的 ADB 5555，获得 shell，下载 APK/ELF。APK 伪装 `SystemService`（包名如 `com.n2.systemservice0644`），执行时探测 root、执行内置 ELF `lib...kernel.so`/`libdevice.so` [S22][S25][S21]。

**规模与变现。** XLab 2025-12-17 称 Kimwolf 至少 180 万台，C2 观察到的累计源 IP 超过 366 万（不等于设备数）；Synthient 2026-01-02 评估超过 200 万台；Deepfield 2026-03-15 记录 300 万台以上活跃设备；DOJ 2026-03 说四组僵尸网络合计 ≥300 万台 [S21][S22][S27]。XLab 的 C2 命令统计显示约 96.5% 是代理服务命令，其余才是 DDoS；这也是 Deepfield 把 Kimwolf 描述为“住宅代理为主、DDoS 为辅”的依据 [S21][S23]。XLab 还发现 Rust 编写的代理客户端与 ByteConnect SDK，后者是商业代理/应用变现 SDK；PacketStream 也在 Deepfield 的摘要中出现 [S21][S23]。

**C2 与 v7。** 早期样本使用 TLS/WebSocket、ECDSA 签名 C2 认证；2025-12-12 后引入 ENS（如 `pawsatyou.eth`），把 C2 藏在文本记录中，并用每变种 XOR 解码。v7（Unit 42 于 2026-02-03 发现、2026-08-11 公布）进一步：移除扫描/利用/爆破模块，交给外部 loader；C2 由 ENS（5 个公共 Ethereum RPC）+ 硬编码 Tor v3 地址 + 本地代理 `127.0.0.1:23075` 组成；DDoS 方法合并为 15 种，新增由 `nghttp2` 构造的 HTTP/2 洪泛并伪装完整 Chrome 指纹，UDP 洪泛使用 ARM NEON 优化 [S25][S26]。

**APK 驻留。** Deepfield 摘要列出前台服务、BOOT receiver、wakelock、电池优化绕过与捆绑 Tor 回退；Unit 42 的 APK 样本中亦见 `TorService`/`BootReceiver` 持久化组件 [S23][S25]。这与 Linux ELF 版本的“内存驻留”不同，判断设备是否失陷不能只看 `/tmp` 可执行文件。

**执法。** DOJ 2026-03-19 联合加拿大、德国查封 Aisuru、KimWolf、JackSkid、Mossad 的 C2；2026-05-21/22 宣布逮捕 Kimwolf 运营者 Jacob Butler（23 岁，加拿大）。DOJ 称 Kimwolf 发出超过 25,000 条 DDoS 命令，并出售对受感染设备的访问权 [S27][S28][S29]。这说明住宅代理僵尸网络已从“技术现象”进入执法与平台治理阶段，但执法不等于设备被清理。

### 4.9 Mozi：不是“复活”，而是没有操作员的残余传播

**背景。** Mozi 不是 Mirai 的直系变种：LACNIC 称它由三款 IoT 恶意家族拼合而来，2019 年出现，使用扩展 Mainline DHT 与 ECDSA384 签名配置；早期利用路由器/DVR 的 Telnet 弱口令与多类漏洞 [S30]。ESET 2023-11 记录了 kill switch：2023-08 印度、中国先后骤降；攻击者（或取得私钥的一方）通过 UDP 下发配置，停掉父进程、替换 Mozi 本体、禁用 sshd/dropbear、用 iptables 封端口，但仍保留持久化 [S32]。

**2025–2026 观察。** LACNIC CSIRT 蜜网在 2025-01 至 2026-11 记录到数百万次 Mozi 感染尝试，2025 年平均每天约 12,500 台受感染设备，2026-08-18 起出现新的命令格式/新种群。LACNIC 的判断是：这不是“操作员重新上线”，而是一批受感染设备仍携带 2020 年编译的传播模块，在没有 C2 指令的情况下继续互相感染；下载 URL 甚至已经“指向不存在的地方” [S31][S30]。因此把它称为“Mozi resurgence”时要加引号：**没有证据表明原来的运营体系恢复；恢复的是残余 bot 的自主传播。**

**攻击面与检测。** 入口仍是 Telnet 弱口令；下载文件名为 `i`，从另一台 bot 获取。检测重点不是找原始 C2（可能早已失效），而是找 DHT 流量、异常 Telnet 扫描、`i` 文件、已有自启动脚本/进程名伪装与 iptables 封锁 22/23 等残余行为。清除时应覆盖设备固件/配置，而不是只删一个文件。

### 4.10 Gafgyt 外溢：Dayzddos（2025）与 Langflow 投递（2026）

**Dayzddos（2025）。** 中国“信息通信网络安全联防联控高级运营与创新中心”在 2025-05 初发现，2025-07-22 发布风险提示；它称该变种自 2025-04-18 起通过放马设施发起利用，基于 Gafgyt 源码深度改造，使用 DNSPod 等国内 DNS、中文口令字典，并主动跳过部分美国 IP。利用清单含 CVE-2024-7120 与 CVE-2024-29973；传播同时依赖 Telnet 弱口令。样本在 `.bashrc`、`rc.local`、System V/systemd 自启动、隐藏副本、日志关闭、父子进程互保、信号劫持、`chattr` 锁定系统命令与 OOM 豁免上做了明显增强；支持 20+ TCP/UDP/ICMP/HTTP DDoS，并有独立采集设施 [S14]。

> 证据说明：该活动的细节几乎全部来自中国行业通报经 FreeBuf 转发；本轮未找到独立西方厂商的样本分析。把“20+ 攻击方法”“CVE 清单”视为该通报的事实陈述，而非本报告独立复核的结论。

**Langflow → Gafgyt（2026）。** Akamai 在 2026-07-14/15 公布：攻击者利用 Langflow <1.3.0 的 CVE-2025-3248（`/api/v1/validate/code` 未认证代码注入），从 `184.174.96.191:8088` 下载 x86-64 Linux ELF `bot.x86_64`，放到 `/tmp` 后执行；载荷是高度定制的 Gafgyt/Bashlite 变种，去掉了挖矿等附加功能，使用复杂的修改版 RC4 流密码隐藏 C2，重点做 UDP/TCP 洪泛与 keep-alive 连接耗尽 [S35]。Akamai 原文本次 403，上述细节来自搜索索引摘要，未核实其持久化细节与完整 C2 协议。

**意义。** 同一 Gafgyt 家族在 2025 年仍主要打路由器/NAS，在 2026 年已经能通过 AI 开发服务器（Langflow）进入高带宽主机；这与 RondoDox 从 DVR 扩展到 React2Shell/Next.js 的方向一致：**漏洞入口在泛化，载荷家族仍是旧代码的再组合**。

---

## 5. GitHub PoC / 研究仓库

> 直接链接与说明如下。star 数、创建/推送时间为 2026-12-31 GitHub API 快照；未取得 API 元数据的条目不写数字。未在本机执行这些仓库。  
> **总体结论：** 针对 RondoDox、Gayfemboy、tuxnokill、C0XMO 的仓库名检索返回 0 条；Aisuru/Kimwolf 主要找到研究资料/IOC 而不是可构建源码。下列仓库中，除 deepfield/synthient 外都是**漏洞 PoC、扫描器或检测模板**，不是这些僵尸网络的 bot 源码。

| 仓库 | 对应对象 | 实现/语言 | 活动度与质量（快照） | 类型 | 与在野利用的先后 |
|---|---|---|---|---|---|
| [netsecfish/tbk_dvr_command_injection](https://github.com/netsecfish/tbk_dvr_command_injection) | CVE-2024-3721（TBK DVR） | Markdown 说明 + `curl` 请求；PoC 仅带 `Cookie: uid=1` | 17 star；2024-04-11 创建，之后无推送；短小、可读 | exploit PoC/技术写文 | 早于 RondoDox（2025-07）与 Nexcorium（2026-04） |
| [nu113d/CVE-2024-12856](https://github.com/nu113d/CVE-2024-12856) | CVE-2024-12856（Four-Faith） | Python；用设备默认 `admin:admin` 获取反连 shell | 3 star；2025-01-11 创建并推送；单文件、低关注度 | exploit PoC | 早于 RondoDox 2025-07 报告 |
| [jokeir07x/CVE-2024-7120-Exploit-by-Dark-07x](https://github.com/jokeir07x/CVE-2024-7120-Exploit-by-Dark-07x) | CVE-2024-7120（Raisecom） | Python exploit | 1 star；2025-04-24 创建并推送；低关注度 | exploit PoC | 早于 Gayfemboy 2025-07 |
| [projectdiscovery/nuclei-templates: CVE-2025-29635.yaml](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2025/CVE-2025-29635.yaml) | CVE-2025-29635（D-Link DIR-823X） | YAML Nuclei 模板；HTTP 检查 | 上游模板库持续维护；单条检查不等于完整利用链 | scanner/detection template | 该模板本身不提供完整链；CVE 公开早于 2026-03 的蜜罐观测 |
| [c111mb3r/CVE-2025-20281-2-Cisco-ISE-RCE](https://github.com/c111mb3r/CVE-2025-20281-2-Cisco-ISE-RCE) | CVE-2025-20281（Cisco ISE ERS API） | Python；未授权 PoC，向 `InternalUser` 资源注入命令 | 约 1 star；2025-06-27 推送（搜索索引；未再取 API）；极简单文件 | exploit PoC | 2025-06 发布；Cisco 2025-07 称见到利用尝试 |
| [MuhammadWaseem29/CVE-2025-24016](https://github.com/MuhammadWaseem29/CVE-2025-24016) | CVE-2025-24016（Wazuh） | PoC；THN 报道补丁发布前后公开 | 本次未取得 API 元数据；未执行 | exploit PoC | 早于 Akamai 观察的 2025-03/05 利用 |
| [Ostorlab/agent_asteroid: cve_2024_7120.py](https://github.com/Ostorlab/agent_asteroid/blob/main/agent/exploits/cve_2024_7120.py) | CVE-2024-7120（同时有 CVE-2023-1389 模块） | Python；作为自动化攻击 agent 的 exploit 模块 | 非独立 PoC 仓库；PR #90 于 2024-08-07 合并（搜索索引）；质量取决于上游项目 | exploit 模块/agent | 2024-08 早于 Gayfemboy 2025-07 |
| [gunzf0x/CVE-2025-24893](https://github.com/gunzf0x/CVE-2025-24893) | CVE-2025-24893（XWiki） | Python；SolrSearch/RPC 触发 | 23 star；2025-08-04 创建，2025-08-22 推送 | exploit PoC | 早于 RondoDox 2025-11 的 XWiki 利用 |
| [msanft/CVE-2025-55182](https://github.com/msanft/CVE-2025-55182) | CVE-2025-55182（React2Shell） | Python；完整 RCE PoC（README 称 Explanation and full RCE PoC） | 1,436 star；2025-12-04 创建，12-08 最后推送 | exploit PoC | 晚于披露（12-03）与“数小时内”利用；12-04 创建 |
| [assetnote/react2shell-scanner](https://github.com/assetnote/react2shell-scanner) | CVE-2025-55182 / CVE-2025-66478 | Python；高保真检测 | 2,453 star；2025-12-04 创建，12-07 最后推送 | scanner | 同日/次日出现，处于在野利用快速跟进期 |
| [lachlan2k/React2Shell-CVE-2025-55182-original-poc](https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc) | CVE-2025-55182 | JavaScript；漏洞报告者原始 PoC | 1,067 star；2025-12-05 创建并推送 | exploit PoC（原始） | 晚于披露；与在野利用几乎同时 |
| [deepfield/public-research](https://github.com/deepfield/public-research) | Aisuru、Kimwolf 等 | YARA、Markdown、CSV IOC | 80 star；2026-03-10 创建，2026-12-23 最后推送；持续维护 | 研究数据集/IOC | 不是利用代码；适合检测规则与 IOC 对照 |
| [synthient/public-research](https://github.com/synthient/public-research/tree/main/2026/01/kimwolf) | Kimwolf | IOC、样本哈希与目录 | 未取得精确统计；研究仓库 | 研究数据集/IOC | 不是利用代码；与 Synthient 2026-01-02 报告配套 |

**PoC 与在野利用的先后关系（要点）：**

- **多数 IoT N-day 是“PoC 先公开，bot 后采用”。** CVE-2024-3721（2024-04 PoC）、CVE-2024-12856（2024-12 公开细节、2025-01 PoC）、CVE-2024-7120（2024 年公开、2025-04 PoC）都早于 2025 年的 RondoDox/Gayfemboy 活动；CVE-2023-33538 的公开 PoC 更早，2025–2026 只是自动化尝试的“迟到者”。
- **CVE-2025-24016、CVE-2025-24893、CVE-2025-3248 也是 PoC/细节先行。** 前者在 2025-02 公开、03/05 出现 bot 利用；XWiki 的 PoC 在 2025-08，RondoDox 约 2025-11 采用；Langflow 2025-04 披露，Gafgyt 2026-07 才用。
- **CVE-2025-29635 是“PoC 存在但链接先坏、利用晚到”。** NVD 的利用参考指向 `mono7s/Dir-823x`，本报告 2026-12-31 访问返回 404；该漏洞 2025-03 公开，2026-03 才见蜜罐投递，2026-04 进 KEV。依赖 NVD 的 Exploit 链接做自动化优先级会漏掉它。
- **React2Shell 是“利用窗口缩短到小时级、公开 PoC 紧随其后”。** 披露 2025-12-03；Darktrace 称数小时内出现利用；msanft 的 PoC 仓库在 12-04 创建，报告者的原始 PoC 在 12-05。严格到小时的先后无法从公开仓库时间戳证明，但“先有在野利用/同时扩散，公开 PoC 迅速跟进”是合理表述。
- **C0XMO 是“在野利用早于公开漏洞编号”。** CVE-2021-27137 的补丁在 2021 年，C0XMO 在 2026-03 已利用；CVE 直到 2026-07-16 才发布。不是 0-day，但说明“补丁 diff 可被私有化利用，公开 CVE 不是前提”。
- **NVD 的 Exploit 链接寿命很短。** CVE-2023-33538 的原始 GitHub PoC 链接被 NVD 标为 Broken Link（仅存 Web Archive）；CVE-2025-29635 的 `mono7s` 仓库现已 404。做资产排序时，不能只以“NVD 有 exploit reference”为充分条件。

---

## 6. 趋势分析：相对 2016 Mirai 变了什么

| 维度 | 2016 Mirai | 2025–2026 观察 | 含义 |
|---|---|---|---|
| 初始入口 | Telnet 默认口令；随机扫 IPv4 23/2323 | 默认口令仍在；叠加 CVE N-day、服务器/Web、住宅代理+ADB | 入口从“设备端口”扩展到“管理面、供应链、代理内网” |
| 目标 | 摄像头、路由器、DVR | 路由器、DVR/NVR/CCTV、Android TV 盒、服务器、AI 开发服务器 | 僵尸网络不再只是 IoT；高带宽服务器也可成为 DDoS 节点 |
| 载荷/投递 | 预编译多架构 ELF；独立 loader | shell 下载器、Python 扫描器、APK+ELF、外部 LaaS；仍多架构 | 架构适配仍是基础，但投递链更模块化、更多脚本化 |
| 持久化 | 主要内存驻留、自删除 | Nexcorium 四路持久化；RondoDox 多路 rc/cron；C0XMO cron/profile；Kimwolf APK 服务 | “Mirai 不持久化”不能再作为通用判断 |
| C2 | 中心化自定义 TCP；明文 | TLS、WebSocket、DoT、DNS TXT、ENS、Tor、ECDSA/HMAC 认证 | 去中心化/加密提升接管成本，不等于没有中心化控制 |
| DDoS | 直接洪泛；VSE/DNS/SYN/ACK/GRE/HTTP | 超大流量、HTTP/2 浏览器指纹、游戏/VPN 协议拟态；Gafgyt 出现 NTP/Memcached 放大 | 应用层识别与容量防御同时受压；协议拟态成为新变量 |
| 变现 | DDoS 租赁、攻击 Minecraft/防护勒索 | DDoS-for-hire、住宅代理带宽、应用安装、挖矿、出售访问权 | 变现多元化，代理网络本身成为产品 |
| 传播/分工 | 扫描与投递分离（bot 扫描 → loader 投递） | LaaS 将“入口/投递”商业化；Kimwolf v7 干脆把扫描从 bot 中移除，交给外部 loader | “看到 bot 没在扫描”不代表没有传播；检测必须覆盖 loader 侧 |
| 反分析 | 自删除、杀竞争进程、关闭 watchdog | UPX 魔数修改、沙箱延时、杀调试/抓包工具、清历史、伪装系统进程、删除对手持久化 | 单靠文件哈希/静态签名不够；行为与 EDR 仍是核心 |

### 6.1 仍然成立的 Mirai 经济学：N-day 比 0-day 更常见，但 0-day 窗口在缩短

2016 Mirai 的核心经济学是“低成本默认口令 + 海量扫描”；2025–2026 只是把“默认口令”替换成“默认口令 + 公开 PoC + 停产设备 + EoL 管理面”，单位感染成本仍然极低。RondoDox 的 56 个漏洞、30+ 厂商，C0XMO 的 19 种攻击与 Python 扫描器，都是把已有漏洞与旧代码重新组合。

但“0-day 不是主流”不能写成“没有 0-day”：React2Shell 在 2025-12-03 披露后数小时内即被利用，RondoDox 在 2025-12 用它投放；这是“关键 Web/云原生 RCE → 小时级武器化”的明确案例。更准确的表述是：**IoT 边缘的主流仍是 N-day；服务器/Web 侧的 0-day 与近 0-day 会以更快速度进入同一批 bot 的利用库**。

### 6.2 哪些防御假设失效

| 假设 | 2025–2026 的反例 | 应该改为 |
|---|---|---|
| “设备不暴露公网就安全” | Kimwolf 通过住宅代理进入家庭内网，命中本机 `0.0.0.0`/ADB 5555；JackSkid/Mossad 也复用该路径 [S22][S27] | 管理面默认关闭与最小化；ADB 关闭/仅 USB；检测代理 SDK 与 loopback 访问；零信任不仅看公网 IP |
| “补丁/支持周期会解决问题” | CVE-2025-29635、CVE-2023-33538 的受影响设备 EoL；CVE-2021-27137 的旧缺陷长期无 CVE | 资产台账要带 EoL 与“无补丁”字段；替换优先于虚拟补丁；KEV 与 CISA SSVC 纳入排序 |
| “封 C2 域名/IP 就行” | Kimwolf ENS + Tor + 本地代理；Gayfemboy 公共 DNS；RondoDox 简单 XOR 但多 IP；Aisuru DNS TXT | Egress 白名单、RPC/Tor 访问监测、行为检测；把“无法解析 C2 域名”视为可能已失陷，而不是安全 |
| “TLS 解密 + 签名能识别 DDoS” | Kimwolf v7 HTTP/2 完整 Chrome 指纹；RondoDox 伪装 OpenVPN/游戏/VPN；Gafgyt 20+ 攻击形态 | 客户端分布、请求/连接速率、TCP/TLS 指纹一致性、跨客户聚合；不能只依赖单请求特征 |
| “IoT VLAN 就够” | 代理链可在设备自身 loopback 完成“入口”；被感染设备就是 VLAN 内的攻击源 | 分段仍必要，但必须加出站限制、ADB 禁用、代理 SDK 盘点、设备身份与行为基线 |
| “清洗容量可以买” | 31.4 Tbps/35 秒；四组 botnet 峰值约 30 Tbps；ISP 侧也被上游塞满 [S18][S19][S27] | 需要 ISP 出站抑制、Anycast/云清洗协同；单点 on-prem 设备无法解决 |
| “Mirai 不持久化，重启即好” | Nexcorium、RondoDox、C0XMO、Kimwolf APK 均可重启后继续 | 清除流程要查 cron/systemd/inittab/rc.local/profile/服务/APK 服务；不能只重启 |

### 6.3 哪些遥测仍然有效

- **局域网 ADB 5555**：Android TV/机顶盒的 ADB 监听、代理 SDK 对 `127.0.0.1:5555` 的连接、外部代理到本机 `0.0.0.0` 的异常访问。这是 Kimwolf 路线最直接的资产侧信号 [S22][S25]。
- **代理节点与 SDK**：TV 盒/Android 设备上出现非应用商店安装的、带 `SystemService`/`NetworkSyncService` 等名称的 APK；进程 `netd_service`/`tv_helper`；本地 23075 端口；设备主动连接公共 Ethereum RPC、Tor、陌生代理控制域 [S25]。
- **异常进程树与文件**：设备 `/tmp`、`/var/tmp`、`/dev/shm`、`$HOME` 下的 `.cache`/`.sys`；cron `*/15`；`/usr/local/bin/sysd`；`/etc/init.d/rondo`；`persist.service`；下载后 `chmod 777`、删除原文件、杀安全/抓包工具、清 shell 历史 [S2][S7][S33]。
- **Telnet/SSH 与 HTTP 管理面**：对 23/2323、22、80/443、7547、37215、8080/8443 的异常失败/成功登录；`/device.rsp?...S_O_S_T_R_E_A_MAX`、`/goform/set_prohibiting`、`/api/v1/validate/code`、`/xwiki/bin/get/Main/SolrSearch`、RSC 请求等路径；从设备出站 `wget/curl/tftp/ftpget` [S7][S9][S10][S35]。
- **DNS/加密解析**：设备向 8.8.8.8/1.1.1.1:853 的 DoT；TXT 查询含 `CAFEBABE`；`.su`/`.st`/`.ru` 等可疑域；通过公共 Ethereum RPC 查询 ENS；这些信号需结合设备类型看，普通 PC 访问 RPC 不应被误报 [S21][S24][S25]。
- **出站洪泛与异常聚合**：IoT 网段出现持续 Gbps 级出站；HTTP/2 请求速率突增但客户端指纹/连接行为高度同质；同一 ASN/网段多个设备同时打同一目标；ISP 侧上下行不对称。单台设备不一定触阈，聚合视角更有效 [S18][S20]。
- **竞争清除行为**：枚举 `/proc`、杀其他 bot/矿工/安全工具、重命名系统二进制、改 iptables、删对手 cron/服务。这类行为对 EDR/FIM 友好，且比固定 IOC 更耐久 [S7][S33]。

---

## 7. 对 Atomic-Lab 的具体建议

### 7.1 现有能力与缺口

根据当前仓库源码与 [ATTACK-COVERAGE.md](../ATTACK-COVERAGE.md)：

- `internal/propagation/exploit` 默认注册约 13 个插件（Shellshock、Apache、Log4Shell、Webmin、Redis、Docker、Ghostcat、Struts2、Drupalgeddon2、regreSSHion 候选、vsftpd 等），**没有 2024–2026 的 IoT/边缘 CVE 插件**。
- `cmd/c2-tool` 的 `--check-only` 默认 `true`；`internal/autopilot` 默认 `CheckOnly: true`；`ExploitPlugin.Check` 约定为非破坏、可重复；`Exploit` 只有在 `EnableExploit` 且 Check 返回 vulnerable 时才运行。这些约束应继续保留，新插件必须沿用。
- `internal/stress` 的向量为 http、udp、tcp、slowloris、syn、dnsq、teamspeak、raknet、openvpn、vse；设计上**无源地址伪造、无反射放大、无响应等待**。这应作为不可破坏的边界。
- `internal/rendezvous` 已支持 TLS/SPKI pin、HMAC enrollment、签名 endpoint bundle failover；没有 ENS/Tor/住宅代理。Mirai 实验室版仍是 2016 代码：Telnet 扫描、内存驻留、10 个攻击向量，无 CVE 模块。

### 7.2 建议新增/调整的插件与功能

> 插件 ID 为建议值，合入前按 `internal/propagation/exploit/registry.go` 的实际编号重排；以下都要在 `VulnMeta` 中如实填写 `RequiredAccess`、`AffectedHint`、`NeedsOutbound`、`LabOnly`，默认只做 Check。

| 项 | 动作 | 具体落点 | 验收/注意 |
|---|---|---|---|
| `V-25-tbk-dvr-2024-3721`（CVE-2024-3721） | **新增 Check-only** | `Fingerprint` 识别 `/device.rsp` 端点/页面特征；`Check` 使用只读/非破坏的标记请求；`Exploit` 不提供下载/执行链 | 元数据按 NVD 的 PR:L 标为 authenticated，并注明公开 PoC 仅用固定 `Cookie: uid=1`；`CheckOnly` 下不得触发下载 |
| `V-26-dlink-dir823x-2025-29635`（CVE-2025-29635） | **新增 Check-only（认证后）** | 对 `/goform/set_prohibiting` 做存在性与受限探针；`RequiredAccess=authenticated`；不自动尝试默认口令 | 受 EoL/无补丁影响；默认 job 不携带凭据；只报候选/版本证据，不把 8.8/7.2 之争写进插件逻辑 |
| `V-27-react2shell-2025-55182`（CVE-2025-55182） | **新增 Check-only 优先；完整利用链不默认提供** | 通过响应/版本/框架特征做候选识别；若未来要验证，仅在独立、显式开启的 lab harness 中做“无副作用标记”，不下载、不执行命令 | 避免把公开 PoC 贴进默认 registry；`CheckOnly` 必须不发送反序列化 gadget；防止误报（RSC 支持的框架很多） |
| `V-28-xwiki-2025-24893`（CVE-2025-24893） | **新增 Check-only** | 识别 XWiki/版本区间与 `SolrSearch` 路径存在性；不在默认检查里执行 Groovy | 版本/布局可能被主题改写；标记低置信候选，避免把所有 XWiki 都当 vulnerable |
| `V-29-langflow-3248`（CVE-2025-3248） | **新增 Check-only** | 识别 Langflow 版本/`/api/v1/validate/code` 暴露；不提交代码 | 该端点本身执行 Python，任何“验证”都是利用行为；默认只做非执行指纹 |
| `V-30-wazuh-24016`（CVE-2025-24016） | **新增 Check-only（需 API 访问）** | 通过 Wazuh API 版本/端点做候选；`RequiredAccess=authenticated`；不发送反序列化 payload | 不得默认使用管理员凭据；某些配置下 agent 也可触发，元数据要写明 |
| `V-31-cisco-ise-20281`（CVE-2025-20281） | **新增 Check-only** | 识别 ISE/ISE-PIC 管理 API/版本；不调用对象创建/注入路径 | 高价值企业系统；默认仅候选，避免生产干扰；Gayfemboy 的成功归因未核实 |
| `V-32-dd-wrt-27137-candidate`（CVE-2021-27137） | **新增低置信候选探测；不实现溢出利用** | UDP 1900 SSDP 存在性 + 版本线索；不做畸形 `ST:uuid:` 溢出 | UPnP 默认关闭/仅内网，误报与暴露面判断很关键；CVE 2026-07 才发布，NVD 与 Fortinet 的版本边界有差异 |
| “IoT N-day 包”：CVE-2024-12856、CVE-2024-7120、CVE-2023-1389 | **新增 Check-only 包（P1）** | 先做 HTTP 指纹/端点存在性；只有用户显式提供认证信息时才做认证后只读检查 | 这些是 RondoDox/Gayfemboy 的主入口；不要把 2025 样本整包导入 registry |
| 家族资料库 | **新增只读数据，不实现行为** | 可在 `docs/research/campaigns/` 下存 `*.yaml`（CVE、投递阶段、持久化路径、C2 类型、DDoS 类型、报告 URL、证据等级）供报告/检测规则生成用 | 不含可执行的 PoC/下载链接；与 `deepfield/public-research` 的 IOC 格式区分“观测到”与“推断” |
| 检测回归夹具 | **新增合成夹具** | 在 `scripts/` 或 `testdata/` 放 HTTP 请求、PCAP/字符串夹具：`/device.rsp`、`/goform/set_prohibiting`、`/api/v1/validate/code`、RSC POST；YARA 规则（`/tmp/.sys`、`persist.service`、`nexuscorp`、`netd_service` 等）用合成样本验证 | 不下载真实恶意样本；`scripts/detect-bench.ps1` 只消费本仓生成的制品/夹具；把误报基线写进报告 |

**为什么优先这些：** 它们覆盖了本轮最具体的“新入口 + 高影响”组合：TBK DVR（RondoDox/Nexcorium 双重利用）、D-Link（KEV/EoL/tuxnokill）、React2Shell（RondoDox/Next.js/10.0）、XWiki/Langflow/Wazuh（RondoDox/Gafgyt 的服务器迁移）；Cisco ISE 与 DD-WRT 是低概率但高价值/高争议的候选，适合 Check-only 而非默认利用。

### 7.3 应该测试什么

1. **CheckOnly 不变量**：为每个新插件写 `httptest`/mock 测试，分别模拟“脆弱、已修复、未知”；断言 `CheckOnly=true` 时 `Exploit` 不运行、无下载、无回调、无持久化写入；断言 `MaxExploitAttempts` 生效。沿用 `cmd/c2-tool` 默认 `check-only=true` 的既有测试。
2. **证据诚实性**：只看到版本/页面特征时，`Check` 必须返回候选而非 `vulnerable`；特别是 React2Shell、XWiki、Langflow、Wazuh，不能因为“版本低”就报已失陷。
3. **认证边界**：CVE-2025-29635、CVE-2025-24016、CVE-2024-7120 等必须在 `VulnMeta.RequiredAccess` 标为认证后；测试无凭据不得发起认证后探针。
4. **入口夹具**：为新端点生成合成 HTTP 请求/响应；确认 WAF/EDR 规则能识别异常路径与恶意命令模式，但不会把正常管理请求误报。
5. **检测规则回归**：用合成 PCAP/字符串验证 `netd_service`、`/tmp/.sys`、`persist.service`、`/etc/init.d/rondo`、DoT 853、Ethereum RPC 等规则；把 clean baseline 与 hit 输出并列。
6. **载荷与范围**：确认 `internal/stress` 没有因新建议引入源伪造或反射；确认 Mirai 实验室版仍只允许 `127.0.0.0/8` 默认扫描范围，除非显式配置实验网段。
7. **不做公网验证**：任何 PoC 验证只在隔离实验网/本地 mock 上；不把真实公网 IP 写入 test fixture。

### 7.4 明确不建议加入

- **ENS/Tor/区块链 C2、DoT、住宅代理 SDK、ADB 隧道**：这些是 Kimwolf 的传播/抗封禁能力，不是 Atomic 做检测验证所必需；加入会增加逃逸与滥用面，且难以在封闭 Scope 内可控验证。需要研究时，用只读资料和离线解析夹具，不写入 Agent/CNC 运行路径。
- **HTTP/2 浏览器指纹洪泛、游戏/VPN 协议拟态、NTP/Memcached 反射放大**：`internal/stress` 当前不做伪造/反射/响应等待，应保持；C0XMO 已证明 Gafgyt 会带放大向量，但这不构成在 Atomic 里实现它们的理由。若要做反射研究，单独做离线流量模型与防御规则，不接入 live stress engine。
- **挖矿、APK/NDK dropper、多架构恶意载荷构建、WAF/AV 绕过升级**：与 Atomic 的“可控检测与回归”目标不匹配。Mirai 实验室版的 2016 自删除/watchdog 等已有能力也仅限隔离实验，不应再加“2026 逃避套件”。
- **为 Mirai 实验室版新增 CVE 利用或重启级持久化**：保持它作为 2016 基线样本。Nexcorium/C0XMO/RondoDox 的持久化行为用 `internal/persist` 的现有 lab 模块和合成夹具覆盖，不写入 `mirai/`。
- **把真实公网目标/默认口令喷洒接入新插件**：新插件只接受 Scope 内的显式目标；不自动尝试厂商默认口令，不把“访问管理面”作为默认发现行为。

### 7.5 对本地 Mirai 实验室版的含义

**继续保留：** Telnet 扫描器与 62 组凭据、CIDR allowlist、独立 loader 与 DLR 的架构探测、10 个原始攻击向量、自删除/argv 混淆/killer/watchdog。这些仍然是研究“2016 基线”的最佳材料；本次看到的 2025–2026 家族在载荷阶段仍在大量复用它们 [S2][S13][S33]。

**仅作为资料/夹具增加：**

- 一份“2016 vs 2025–26 对照实验说明”：把 `mirai/` 的 loader → DLR → bot 链与 RondoDox/Nexcorium 的“shell 下载器 → 多架构 ELF”、Kimwolf 的“APK → ELF”并列，标出哪些阶段相同、哪些不同；不要求修改 bot 代码。
- 合成检测夹具：telnet 提示符/凭据尝试、`busybox wget`、`tftp`、`/tmp/.sys`、`inittab`/`rc.local`/`persist.service`、C2 端口等，用于训练检测规则。
- 可选只读遥测：把扫描器 allowlist、loader 并发、CNC 时长/并发限制打印到实验报告，方便和 2026 数据比较。

**不要做：** 给本地 Mirai 添加 CVE-2024-3721/CVE-2025-29635 利用模块、ENS/Tor C2、住宅代理、ADB 传播、HTTP/2 指纹洪泛、反射放大、Android APK。否则会把“可解释的 2016 基线”变成难以审计的混合恶意软件；与 Atomic 的 check-only 插件路线冲突。

---

## 8. 结论

1. **2025–2026 的主流仍是“旧代码 + 新入口”。** RondoDox 的 56 个漏洞、Nexcorium 对 CVE-2017-17215 的复用、Gafgyt C0XMO 对旧 DD-WRT 缺陷的利用、tuxnokill 对 EoL 路由器的利用，说明攻击者的边际成本仍在下降；Mirai 的 loader/DLR/多架构 DDoS 骨架仍是可复用基础设施。
2. **“Mirai 不持久化”已过时。** 2025–2026 的多个高活跃家族在 rc.local、inittab、systemd、cron、shell profile、Android 服务上建立了可重启的驻留；检测和清除必须覆盖这些位置。
3. **C2 的去中心化是“抗接管”而非“不可观测”。** ENS/Tor/DoT/DNS TXT 让域名/IP 封禁变难，但设备侧的 Ethereum RPC、853、Tor、localhost 代理端口与异常进程仍可被行为遥测捕获。
4. **住宅代理把“不可路由的内网设备”变成可攻击面。** Kimwolf 的核心创新不是新 ELF，而是利用代理 SDK 的 `0.0.0.0` 语义，从设备自身 loopback 命中 ADB 5555；这类入口不会出现在公网扫描里。
5. **0-day 窗口在服务器侧压缩到小时级。** React2Shell 披露后数小时内被利用并进入 RondoDox；但 IoT 边缘的主入口仍是 N-day、默认口令和 EoL。两者要分开建模。
6. **公开 PoC 大多先行，但不是全部。** 多数 IoT N-day 的 PoC 早于 bot 化；C0XMO 的在野利用早于公开 CVE；React2Shell 的公开 PoC 紧随在野利用。把“PoC 是否存在/何时出现”作为单一优先级会失真。
7. **Atomic-Lab 的正确路线是扩大“可验证的检测与候选发现”，而不是复制 2026 恶意能力。** 新增插件保持 Check-only、认证前提诚实、默认不启用利用；不移植 ENS/Tor/住宅代理/HTTP2 指纹/反射放大/挖矿/APK；Mirai 实验室版继续做 2016 基线，不承载 2026 exploit。

---

## 9. 来源

以下 URL 均为本次实际检索或直接引用的公开地址（2026-12-31 访问）。标注“原文受限”的条目，因 403/超时仅使用可取得的摘要或二手转述，正文已标明证据等级。

1. NVD, CVE API 2.0（本次按 CVE ID 查询，2026-12-31）. https://services.nvd.nist.gov/rest/json/cves/2.0
2. Fortinet FortiGuard Labs（Vincent Li）, “Tracking Mirai Variant Nexcorium: A Vulnerability-Driven IoT Botnet Campaign”, 2026-04-17. https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign
3. The Hacker News（Ravie Lakshmanan）, “Mirai Variant Nexcorium Exploits CVE-2024-3721 to Hijack TBK DVRs for DDoS Botnet”, 2026-04-18（2026-04-22 更新）. https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html
4. Akamai Security Research, “CVE-2025-29635: Mirai Campaign Targets D-Link Devices”, 2026-04（原文 403；通过 THN/HKCERT/SecPod 与搜索索引摘要核对）. https://www.akamai.com/blog/security-research/2026/apr/cve-2025-29635-mirai-campaign-targets-d-link-devices
5. HKCERT, “Botnet Alert - Mirai Botnet Targets End-of-Life D-Link Routers”, 2026-04-23. https://www.hkcert.org/security-bulletin/botnet-alert-mirai-botnet-targets-end-of-life-d-link-routers_20260423
6. SecPod（Manasvini R）, “Mirai Turns Unsupported D-Link Routers into DDoS Weapons Using CVE-2025-29635”, 2026-04-27（二手技术摘要）. https://www.secpod.com/learn/security-research/mirai-turns-unsupported-d-link-routers-into-ddos-weapons-using-cve-2025-29635
7. Fortinet FortiGuard Labs（Vincent Li）, “RondoDox Unveiled: Breaking Down a New Botnet Threat”, 2025-07-03. https://www.fortinet.com/blog/threat-research/rondobox-unveiled-breaking-down-a-botnet-threat
8. F5 Labs（Malcolm Heath）, “Tracking RondoDox: Malware Exploiting Many IoT Vulnerabilities”, 2025-11-24. https://www.f5.com/labs/articles/tracking-rondodox-malware-exploiting-many-iot-vulnerabilities
9. The Hacker News（Ravie Lakshmanan）, “Researchers Warn RondoDox Botnet is Weaponizing Over 50 Flaws Across 30+ Vendors”, 2025-10-13. https://thehackernews.com/2025/10/researchers-warn-rondodox-botnet-is.html
10. The Hacker News（Ravie Lakshmanan）, “RondoDox Botnet Exploits Critical React2Shell Flaw to Hijack IoT Devices and Web Servers”, 2026-01-01. https://thehackernews.com/2026/01/rondodox-botnet-exploits-critical.html
11. React Team, “Critical Security Vulnerability in React Server Components”, 2025-12-03（2026-01-26 更新）. https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components
12. Darktrace, “React2Shell: How Attackers Exploited CVE-2025-55182 Within Hours”（标题与页面可访问；具体时间线以标题/正文摘要为据）. https://www.darktrace.com/blog/react2shell-how-opportunist-attackers-exploited-cve-2025-55182-within-hours
13. Fortinet FortiGuard Labs（Vincent Li）, “The Resurgence of IoT Malware: Inside the Mirai-Based Botnet Campaign”, 2025-08-22. https://www.fortinet.com/blog/threat-research/iot-malware-gayfemboy-mirai-based-botnet-campaign
14. FreeBuf（转发信息通信网络安全联防联控高级运营与创新中心）, “关于Gafgyt新型变种Dayzddos僵尸网络的风险提示”, 2025-07-22. https://www.freebuf.com/articles/440639.html
15. CloudSEK, “Botnet Loader-as-a-Service Infrastructure Distributing RondoDoX and Mirai Payloads”, 2025-09-25（原文 403；通过 THN 与搜索索引摘要核对）. https://www.cloudsek.com/blog/botnet-loader-as-a-service-infrastructure-distributing-rondodox-and-mirai-payloads
16. Cisco PSIRT, “Cisco Identity Services Engine Unauthenticated Remote Code Execution Vulnerabilities”（CVE-2025-20281/20282；修复 3.3 P7、3.4 P2）. https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ise-unauth-rce-ZAd2GnJ6
17. The Hacker News（Ravie Lakshmanan）, “Two Distinct Botnets Exploit Wazuh Server Vulnerability to Launch Mirai-Based Attacks”, 2025-06-09. https://thehackernews.com/2025/06/botnet-wazuh-server-vulnerability.html
18. Krebs on Security（Brian Krebs）, “DDoS Botnet Aisuru Blankets US ISPs in Record DDoS”, 2025-10-10. https://krebsonsecurity.com/2025/10/ddos-botnet-aisuru-blankets-us-isps-in-record-ddos/
19. Cloudflare（Omer Yoachimik, Jorge Pacheco）, “2025 Q4 DDoS threat report: A record-setting 31.4 Tbps attack caps a year of massive DDoS assaults”, 2026-02-05. https://blog.cloudflare.com/ddos-threat-report-2025-q4/
20. The Hacker News（Ravie Lakshmanan）, “AISURU/Kimwolf Botnet Launches Record-Setting 31.4 Tbps DDoS Attack”, 2026-02-05. https://thehackernews.com/2026/02/aisurukimwolf-botnet-launches-record.html
21. 奇安信 X 实验室（Wang Hao, Alex.Turing, rootkiter, Acey9）, “Kimwolf Exposed: The Massive Android Botnet with 1.8 Million Infected Devices”, 2025-12-17. https://blog.xlab.qianxin.com/kimwolf-botnet-en/
22. Synthient, “A Broken System Fueling Botnets”, 2026-01-02. https://synthient.com/blog/a-broken-system-fueling-botnets
23. Nokia Deepfield public research, “Kimwolf” README, last updated 2026-03-15. https://raw.githubusercontent.com/deepfield/public-research/refs/heads/main/kimwolf/README.md
24. Nokia Deepfield public research, “Aisuru” README, last updated 2026-03-11. https://raw.githubusercontent.com/deepfield/public-research/refs/heads/main/aisuru/README.md
25. Palo Alto Networks Unit 42（Asher Davila, Chris Navarrete, Doel Santos）, “Kimwolf v7: An Evolution of the Kimwolf Botnet”, 2026-08-11. https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/
26. The Hacker News（Ravie Lakshmanan）, “Kimwolf v7 Android Botnet Makes HTTP/2 DDoS Traffic Look Like Legitimate Browsing”, 2026-08-11. https://thehackernews.com/2026/08/kimwolf-v7-android-botnet-makes-http2.html
27. The Hacker News（Ravie Lakshmanan）, “DoJ Disrupts 3 Million-Device IoT Botnets Behind Record 31.4 Tbps Global DDoS Attacks”, 2026-03-20. https://thehackernews.com/2026/03/doj-disrupts-3-million-device-iot.html
28. U.S. Department of Justice, U.S. Attorney’s Office, District of Alaska, “Authorities disrupt world’s largest IoT DDoS botnets responsible for record breaking attacks targeting victims worldwide”, 2026-03-19（原文本次超时；经 THN 引述核对）. https://www.justice.gov/usao-ak/pr/authorities-disrupt-worlds-largest-iot-ddos-botnets-responsible-record-breaking-attacks
29. The Hacker News（Ravie Lakshmanan）, “Kimwolf DDoS Botnet Operator Arrested in Canada Over DDoS-for-Hire Attacks”, 2026-05-22. https://thehackernews.com/2026/05/kimwolf-ddos-botnet-operator-arrested.html
30. LACNIC Blog（Guillermo Pereyra）, “Mozi: The Botnet That Was Shut Down in 2023 but Continues to Infect Devices”, 2026-12-02. https://blog.lacnic.net/en/mozi-botnet/
31. LACNIC Blog（Guillermo Pereyra）, “Mozi, a ‘Zombie’ Malware that Continues to Infect Devices in the LACNIC Region”, 2026-12-08. https://blog.lacnic.net/en/mozi-malware-zombi/
32. ESET Research（Miloš Čermák, Ivan Bešina, Michal Škuta）, “Who killed Mozi? Finally putting the IoT zombie botnet in its grave”, 2023-11-01. https://www.eset.com/blog/en/research/who-killed-mozi-finally-putting-the-iot-zombie-botnet-in-its-grave/
33. Fortinet FortiGuard Labs（Vincent Li）, “Inside the Cross-Platform Propagation of a New Gafgyt Variant C0XMO”, 2026-06-03. https://www.fortinet.com/blog/threat-research/inside-cross-platform-propagation-of-new-gafgyt-variant-c0xmo
34. ThaiCERT, “New C0XMO Botnet Malware Targets DD-WRT Router Vulnerability”, 2026-06-09. https://www.thaicert.or.th/en/2026/06/09/new-c0xmo-botnet-malware-targets-dd-wrt-router-vulnerability/
35. Akamai Security Research, “Langflow Exploited to Build Custom DDoS Gafgyt Botnets”, 2026-07-14/15（原文 403；细节来自搜索索引摘要，C 级）. https://www.akamai.com/blog/security-research/langflow-exploited-build-custom-ddos-gafgyt-botnets
36. Palo Alto Networks Unit 42（Asher Davila, Malav Vyas, Chris Navarrete）, “A Deep Dive Into Attempted Exploitation of CVE-2023-33538”, 2026-04-16. https://unit42.paloaltonetworks.com/exploitation-of-cve-2023-33538/

### GitHub 仓库（正文表 5 的直接链接）

- https://github.com/netsecfish/tbk_dvr_command_injection
- https://github.com/nu113d/CVE-2024-12856
- https://github.com/jokeir07x/CVE-2024-7120-Exploit-by-Dark-07x
- https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2025/CVE-2025-29635.yaml
- https://github.com/c111mb3r/CVE-2025-20281-2-Cisco-ISE-RCE
- https://github.com/MuhammadWaseem29/CVE-2025-24016
- https://github.com/Ostorlab/agent_asteroid/blob/main/agent/exploits/cve_2024_7120.py
- https://github.com/gunzf0x/CVE-2025-24893
- https://github.com/msanft/CVE-2025-55182
- https://github.com/assetnote/react2shell-scanner
- https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc
- https://github.com/deepfield/public-research
- https://github.com/synthient/public-research/tree/main/2026/01/kimwolf

---

### 仍未核实/未纳入核心结论的事项

- Akamai、CloudSEK、DOJ 原文本次部分返回 403/超时；相关 C0XMO、Kimwolf v7、tuxnokill、Langflow 的细节以其他一手/二手来源能交叉的部分为准，未把未能核对的哈希、完整 C2 域名或 persistence 断言写成事实。
- Dayzddos 的 20+ 攻击方法、CVE 清单与中国境内目标占比来自单一行业通报；未找到独立复现。
- 没有发现 RondoDox、Gayfemboy、tuxnokill、C0XMO 的公开可构建 bot 源码；本结论限于本轮 GitHub 仓库名/描述/README 检索。

