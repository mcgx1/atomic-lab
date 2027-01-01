# RESEARCH-BOTNET-LANDSCAPE

## 2024–2026 僵尸网络家族、架构演进、攻防生态与 Atomic-Lab 差距

- 调研日期：2027-01-01（Asia/Shanghai）；公开资料重点窗口：2024-01 至 2026-12。
- 调研角色：botnet-landscape（子代理）；产物是**公开资料调研 + 仓库静态对照**，不含利用代码、样本、密钥或可执行攻击配置。
- 证据边界：仅使用公开网页/报告/论文与 `Y:\do\atomic-lab` 内文档；没有连接任何真实 C2、没有下载或运行恶意样本、没有访问暗网或受害设备、没有向任何目标发包，也没有读取运行态凭据文件。本文所有实验室细节只取自仓库内已有的静态调研记录。
- 统计口径：覆盖 **30 个家族/变种簇/追踪标签**；别名合并；另列 **PyLoose、c0ldmove、LockBit** 三条名称核验（不计入 30）。其中 AGoent、Hajime、BADBOX 2.0、Pandora 属于相邻类别，已在表中标明，不与典型 Mirai DDoS 家族混算能力。

---

## 0. 执行摘要

1. **Mirai 没有“消失”，而是变成了一个持续分叉的软件生态。** 二手汇总引述 Pulsedive/Spamhaus 对 2025 年下半年的观察：Mirai 源码已衍生出 116+ 个变种、21,000+ 个样本，全球活跃 C2 服务器增加 24%、超过 21,000 台。[S35] 这一计数的口径受传感器和命名影响，但方向与 Cloudflare、Akamai、NETSCOUT、XLab、Fortinet、Unit 42 的一手观测一致。
2. **2025–2026 的竞争焦点是“规模 × 可用性 × 变现”，不是单一 DDoS 峰值。** Aisuru 在 2025 年把 DDoS 从 11.5 Tbps 推到 29.7 Tbps/14.1 Bpps，并在 2025-11 与 2026 Q4 前后出现 31.4 Tbps 级记录；同时增加代理、反向 Shell、节点测速等模块，把受控设备转化为住宅代理库存。[S02][S03][S04][S05][S36][S37] Kimwolf 约 96% 的指令被用于节点代理化而非直接攻击。[S08]
3. **传播面从“Telnet/SSH 弱口令 + 路由器”迁移到“供应链 + 住宅代理 + Android ADB + 快速 Nday”。** Aisuru 相关团伙被指入侵 Totolink 固件更新服务器；Kimwolf 利用廉价 Android TV 盒子预装的代理 SDK，穿越 NAT 到达本机未认证 ADB；Jackskid 在 2026 年转向 ADB 多阶段投递；Zerobot 在 2026-01 把路由器漏洞与 n8n 工作流平台 RCE 放进同一波传播。[S02][S05][S06][S07][S34]
4. **控制面韧性优先于“单点打掉”。** DNS TXT、DoH、ENS 智能合约、Tor 隐藏服务、OpenNIC 替代 TLD、每连接轮换端口、快速轮换 A 记录，在 2024–2026 同时出现。[S05][S06][S07][S17] 执法与 sinkhole 能显著削弱单体，但会促使运营者迁移；RapperBot 被压制后设备被 Aisuru 吸收，Kimwolf 在 2025-12 多次受扰后发布 v7，Mozi 的 2023 “签名 kill switch” 之后 2025 年仍日均约 12,500 台感染主机。[S07][S24][S42]
5. **对 Atomic-Lab 的定位：底座强于多数野生产品，但“进化闭环”和“IoT 实战面”仍明显偏薄。** 已具备 TLS 1.3 + SPKI pin、ATM2、签名制品、多端点 failover、任务租约、多架构 Go 编译矩阵、17 个插件和 12 个压测向量；缺失的是**服务端强制的全局传播治理、代际/适应度归因、闭环选择、IoT HTTP/SOAP 利用面、2024–2026 在野 Web/Linux RCE 覆盖、轻量 C 载荷与架构选择**。[README][EVO][IOT][LINUX][DDOSV][DDOSA]

**五条关键判断（给决策者）：**

- 目前最值得补的不是“更凶的 DDoS”，而是**能把“哪个变种、在哪类目标、用什么动作、结果如何”闭合起来的数据平面**；没有它，自我变种只是随机重打包。
- 2024–2026 增量最大的攻击面是 **IoT 命令注入 + 近实时 Nday + 代理/ADB 供应链**，不是新的内存破坏大杀器；这与 Atomic 现有 Go 插件框架高度可复用。
- **“去掉 bot 内扫描器、把传播外包给 loader”是成熟运营者的明确选择**（Aisuru、Kimwolf v7、Jackskid 最新构建）；这同时说明评估必须分层：投放层、驻留层、变现层各自计分。
- 检测应从“hash/IOC 黑名单”转向**行为与资产基线**：扫描扇出、短时多端口、异常 DoH/TXT/ENS、localhost 代理、ADB、systemd/cron/authorized_keys 改动、出站多协议混合流量。
- 在隔离实验室里做“进化”之前，先补**服务器端强制范围、跨 job 全局限速/熔断、不可变代际制品与吊销**；否则优化压力会直接放大实验误差和越界风险。

---

## 1. 范围、方法与命名澄清

### 1.1 证据分级

| 等级 | 含义 | 本文例子 |
|---|---|---|
| A（一手） | 厂商/ CERT / 执法机关原始公告，或同行评审论文；能拿到方法、样本行为或控制链细节 | Cloudflare、XLab、Unit 42、Fortinet、Qualys、USENIX、LACNIC、DOJ/FBI |
| B（二手但可交叉） | 对一手材料的全文转载、CERT 摘要、学术聚合；数字和日期常需回查 | ThaiCERT 转述 XLab/Synthient、NJCCIC 转述 NSFOCUS、安全媒体转述 DOJ |
| C（弱/存疑） | 只有搜索摘要、单一名录或产品营销页，未能核对方法 | “c0ldmove”相关命中、部分 botnet 百科的活跃期 |

本文正文把关键数字后的来源写在句末；个别政府在检索时出现连接超时，相关事实以搜索摘要或一手厂商的交叉引用为准，不把未能直读的页面伪装成已读全文。

### 1.2 什么算“僵尸网络”

本文把一个实体计入家族表，需要至少满足以下之一：①公开报告显示其具备远程控制节点池并用于 DDoS/代理/挖矿等滥用；②是已被广泛研究的 P2P/蠕虫式 IoT 网络；③是明确处于僵尸网络传播链上的 loader/agent 追踪标签。单纯的文件投递器、挖矿脚本、勒索软件操作者不自动计入；这也是 PyLoose、LockBit 被单独列出的原因。

### 1.3 名称核验（不计入 30 个）

| 名称 | 核验结论 | 依据与对调研的含义 |
|---|---|---|
| **PyLoose** | **不是严格意义上的 botnet**：2023-06 发现、约 200 个云实例被用于挖矿的 Python 无文件投递活动；入口是暴露的 Jupyter Notebook，脚本把 XMRig 经 `memfd` 直接载入内存。[S30] | 有 loader + 加密挖矿，但公开材料没有展示规模化 C2 节点池、横向传播或 DDoS。可作“无文件 loader 检测样例”，不计入 botnet 数量。 |
| **c0ldmove** | **本次检索未找到可信公开证据**证明存在以此命名的僵尸网络。 | 搜索只命中 Coldmove 电信/ISP、Coldmove Ltd.、游戏 `clc_move` 封包等无关内容。可能是记忆误写、内部代号或与 Coldmove 混淆；标为未证实，不进入统计。 |
| **LockBit** | **勒索软件 RaaS，不是 botnet**。 | 其生态由勒索载荷、窃密/初始访问代理与基础设施组成，公开材料没有把它定义成被租用的 IoT DDoS 节点池。其“联盟+变现”可作运营模式类比，但不能混入家族计数。 |
| HailBot 同名 | 存在**两个容易混淆的 HailBot 叙述**：Antiy/NSFOCUS 追踪的是 Mirai 衍生 DDoS 家族；XLab 还描述过一个源自 CatDDoS 泄露源码、复用 ChaCha20 默认常量的 Hailbot 分支。[S05][S13][S14] | 表中 HailBot 行以 Mirai 衍生、CVE-2017-17215/CVE-2023-1389 为主；不把 CatDDoS 分支的加密常量直接套到它身上。 |
| Satori 同名 | 2025 年 HUMAN Security 的 “Satori” 是**威胁情报团队名**，不是 2017 年 Mirai 变种 Satori。 | 检索时需按上下文区分，否则会把 BADBOX 2.0 与 Satori 僵尸网络错误关联。 |
| “Pandora” 同名 | 本文采用 Dr.Web 2023-09 的 Android.Pandora/`pandoraspearrk` 与 XLab 的 Bigpanzi/Pandoraspear 集群；不泛指其他同名木马。 | Dr.Web 记录其经恶意固件更新到达低价 Android TV 设备；XLab 将同一生态扩展到盗版影视 APK、eCos 机顶盒、P2P CDN 与代理。[S31][S32] |

### 1.4 阅读限制

- 厂商对“感染设备数/日活/C2 数量”的统计取决于可见面（sinkhole、telemetry、扫描器、DNS、样本库），**不同来源不可直接相加**。典型例子：XLab 2025-09 称 Aisuru 约 300,000 节点，Cloudflare 同期估计其生态 1–4M 主机；前者是 Aisuru 节点口径，后者含更大生态和不同测量窗。[S02][S03]
- 很多“active since”是样本/域名首次出现，不等于注册日、首侵日或公开披露日。本文把“首见/活跃”并列，避免混淆。
- 公开报告里的技术细节仅用于**防御对照与实验框架设计**；不复述可用作直接入侵的密钥、凭据、完整 payload 或绕过步骤。

---

## 2. 2016–2026 时间线（关键节点）

| 时间 | 事件/家族 | 为什么是关键 |
|---|---|---|
| 2016 | Mirai、Hajime | Mirai 用 Telnet 默认口令 + 中央 CNC 打出 DYN 级事件，源码 9 月外泄；Hajime 用 P2P/DHT，并在端点封堵 Mirai 端口。[S01][S26] |
| 2017-12 | Satori | 内嵌 HG532/Realtek 命令注入，蠕虫式传播，标志“IoT 利用从口令扩展到 HTTP/SOAP”。[S50] |
| 2018-01 | Okiru | 首个针对 ARC 嵌入式 CPU 的 Mirai 派生集群，说明架构扩展是竞争力。[S50] |
| 2018-05 | Wicked / Owari / Omni / SORA | Fortinet 把下载器/传播器与后续 DDoS bot 家族串起来，是“多阶段 loader”早期样本。[S38] |
| 2019-12 | Mozi | 360 Netlab 命名；P2P/DHT + ECDSA384 签名 config；非 Mirai 直系。[S24][S25] |
| 2022-06 | RapperBot | 从 Telnet 转向 SSH 口令爆破，替换 authorized_keys、建 uid 0 账户、cron 自修复。[S12] |
| 2023-08/09 | Mozi kill switch；Dr.Web 披露 Pandora | 签名控制消息能“关停”部分 Mozi；Android TV/机顶盒成为 DDoS 与代理节点的新矿。[S24][S31] |
| 2023–2024 | NoaBot、Condi、HailBot、Zergeca | 加密货币挖矿/SSH、TP-Link AX21、华为 HG532、Go+DoH+Smux 等多条路线并行。[S28][S19][S13][S17] |
| 2024-02 | Gayfemboy 首见 | Four-Faith 工业路由器 0-day 被用于 IoT bot；后续持续扩展。[S22][S23] |
| 2024-05 | 911 S5 被 dismantle；Zergeca 样本出现 | 住宅代理“超级基础设施”被打击；Zergeca 代表 Go 编写、DoH、systemd 自愈的新式 bot。[S17][S40] |
| 2024-07 | Murdoc 战役开始；GorillaBot 运行期开始 | 老漏洞长期复用（AVTECH/Huawei）；Gorilla 用两个月做出 30 万+ 攻击指令。[S15][S16][S18] |
| 2024-08 | Aisuru/AIRASHI 活动起点 | 后续两年最高峰的主角；2025 年才被系统披露。[S02][S05] |
| 2025-01 | Aisuru/AIRASHI 被公开分析；NoaBot 追踪延长到 2024-12；DeepSeek 遭 DDoS | 当时 RapperBot 与 HailBot 被安天关联为攻击样本；Aisuru 开始进入主流视野。[S02][S13][S28] |
| 2025-04 | Aisuru 相关团伙被指入侵 Totolink 固件更新服务器 | 供应链更新通道成为 botnet 扩员捷径；短期超过 10 万台。[S02] |
| 2025-05 | 911 S5 后住宅代理仍是主战场；Android TV 恶意生态被持续曝光 | 代理服务与 DDoS botnet 的边界进一步消失，Kimwolf 之后直接吃下这条链路。[S07][S40] |
| 2025-07 | RondoDox、Gayfemboy 再活动 | TBK DVR/Four-Faith 等旧接口持续被扫；Gayfemboy 兼具 DDoS、挖矿、后门。[S22][S23][S34] |
| 2025-08 | RapperBot 运营者被捕；BADBOX 2.0 被 FBI 公开警告 | 个人被诉与 C2 被压制是不同层面；被拿下的“节点”很快被其他家族接手。[S11][S42][S45] |
| 2025-09 | Aisuru 11.5 Tbps；Gorilla 论文预印；100k 级代理化 | XLab 记录对 185.211.78.117 的 11.5 Tbps 攻击；Aisuru 的商业模式向代理延伸。[S02] |
| 2025-10/11 | 29.7 Tbps/14.1 Bpps；Aisuru 与 Eleven11 被视为 TurboMirai；31.4 Tbps 记录 | “直接型多向量 + 地毯式端口轰炸”成为新常态，不依赖反射。[S03][S04][S36][S37] |
| 2025-12 | Kimwolf 被 XLab 公开；Jackskid 被 Foresiet 公开；Aisuru-Kimwolf “Night Before Christmas”活动 | Android TV/STB 与住宅代理成为核心入口；HTTP 洪水推到 20+ Mrps，报告的最大瞬时值更高。[S04][S06][S08] |
| 2026-01 | Kimwolf 规模估计到 2M+；Zerobot 利用 n8n；Jackskid ADB 战役升级 | 攻击面从 IoT 深到 CI/自动化与工作流平台；代理 DNS/ADB 的攻击链被更多团伙复用。[S06][S09][S34] |
| 2026-03-19 | Aisuru、Kimwolf、Jackskid、Mossad C2 被国际联合行动 disrupt | 只打基础设施不抓人，且不摧毁 ENS/Tor 备用解析；`Jackskid` 和 `Kimwolf` 随后继续迭代。[S05][S07][S10] |
| 2026-04/08 | Nexcorium 活动；Unit 42 披露 Kimwolf v7 | 新变种继续拿 TBK DVR；v7 把 HTTP/2 浏览器指纹、ENS+Tor、本地代理整合。[S07][S21] |
| 2026 全年 | Mirai 变种数量继续增长；P2P 长尾仍在 | Pulsedive/Spamhaus 汇总：116+ 变种、21,000+ 样本；Mozi 2025 仍日均约 12,500 台。[S24][S35] |

---

## 3. 家族对比总表（30 个）

> 表中“规模记录”是各报告自己的测量口径，不等价于全网总量；“—”表示公开来源未给出可信数字，而不是为零。IOC 只写类型或已 defang 的样例，不列恶意样本哈希。

### 3.1 2024–2026 现代/近期活跃（16）

| # | 家族/别名 | 首见·活跃 | 目标架构·设备 | 传播向量 | C2 架构/加密 | 关键能力、规模与 IOC 类型 |
|---:|---|---|---|---|---|---|
| 1 | **Aisuru / AIRASHI**（含 gen1/gen2、与 Kimwolf/Jackskid/Mossad 生态）[S02][S03][S05][S36] | 活动 2024-08 起；XLab 2025-01/09 披露；2026-03 C2 被 disrupt | x86、x86-64、ARM、AArch64、MIPS、ARC700；家用路由器、IPC、DVR/NVR、CPE | Bot **无内嵌扫描器/口令表**；独立 loader 用 N-day/0-day（HG532、TBK DVR 等）；2025-04 Totolink 固件更新服务器被篡改 | DNS A（gen1）→ DNS TXT（gen2，Base64 + XOR 0xCAFEBABE）→ 多 IP；ChaCha20 消息 + 改 xxHash；配置/字符串用改 RC4+LCG（seed 0xE0A4CBD6）；TLS 不是主要特征 | 12 类攻击 handler；代理、反向 Shell、执行命令、测速、扫描上报；约 300k 节点（XLab 2025-09）；29.7 Tbps/14.1 Bpps；31.4 Tbps；OOM score -1000、进程名伪装、VM/debugger 检测。IOC：`.su` TXT 解析域名、VPS IP/ASN、TXT 查询异常、自定义 RC4 指纹 |
| 2 | **Kimwolf**（Aisuru 的 Android/代理分支；v7）[S07][S08][S09] | Android 化约 2025-08；XLab 2025-12 公开；v7 样本 2026-02-03 发现、2026-08 披露 | ARM32 ELF（静态 NDK/Bionic/Clang）；Android 电视盒、机顶盒、平板、数码相框 | 廉价 AOSP 设备预装代理 SDK；经代理隧道访问本机/内网 **未认证 ADB 5555**；部分设备出厂即被预置；不靠 Telnet 扫描 | 三层：五公共 Ethereum RPC + 操作者 RPC facade 查 ENS 文本记录；失败回退硬编码 Tor v3 onion；全部过本地代理 `127.0.0.1:23075`；HTTPS/TLS 与自定义二进制；APK+ELF 互持久化 | 1.8M+（XLab）至 2M+（Synthient）；c2 指标峰值曾入 Cloudflare 流量前列；v7 精简为 15 个 DDoS 方法（含 HTTP/2、TLS/HTTPS、SYN/ACK/RST、ICMP、UDP NEON 加速），保留 SOCKS5 代理；>96% 指令是代理化；进程 `netd_service`/`TVHelper`，APK 伪装系统服务。IOC：`.eth` 名称、Ethereum JSON-RPC、`.onion`、APK 包名/签名证书、localhost:23075、本机 5555 探测 |
| 3 | **Jackskid / RCtea / softbot**[S05][S06] | Foresiet 2025-11 首报；CNCERT 称 RCtea（2026-02）；2026-03 仍在迭代 | ARM、x86、x86-64、MIPS；Android TV、Linux IoT、机顶盒 | Telnet/SSH 口令表（143+ 条，交叉构建带 IoT 常见账号）；2026-01 后加入 **ADB 多阶段**：ADB shell → stager → ELF + APK 包装；不再依赖单一入口 | DoH（mbedTLS）解析；60→84 端口池随机选；备份域名与 fast-flux（40–50 IP/域名）；后期单 C2 域 + 外置投递；RC4+LCG、XTEA（6 轮）、ChaCha20；`CAFEBABE` 握手魔数 | 14 类攻击（GRE、STOMP、TCP handshake 等）；cron + `dbus-kworker.service`；APK 伪装 Google/系统更新包名；反 VM（hypervisor/virtio/vblk 字样）；竞争清除 `0clKiller`；Foresiet 称 40,000+ 活跃节点。IOC：DoH 目的地、随机端口池、`.xyz/.su` 域、`X-Hacked-By`、异常 systemd/APK 包名 |
| 4 | **MossadProxy / Mossad**[S05][S10] | C2 域注册 2026-01；样本 2026-03；2026-03-19 被 disrupt | Android TV / IoT；ARM ELF + APK `com.android.door` | ADB，与 Kimwolf 共享设备池；APK 与 ELF 互保活、互相拉起 | 自研 DNS 解析（Cloudflare/Quad9/Level3/OpenDNS/Yandex）；UDP 20 字节 peer 握手找 C2；RC4 配置 + ChaCha20/xxHash 通信；无 ENS | 8+ DDoS（UDP 三变种、SYN、连接洪泛、DNS 放大/反射）、远程 Shell、对手清除 watchdog；连接端口伪装成 25565/27015/9987/6379/5432；与 Aisuru 完全相同的 15 个有序端口池。IOC：APK 名、peer 握手、游戏/数据库端口异常出站 |
| 5 | **Cecilio**（CatDDoS 衍生、与生态有运营交叠）[S05] | 样本 2025-05 至 2026-02；与 Jackskid 同期活跃 | 主要 Linux；公开样本以 x86 为主（未逐架构核实） | 口令扫描/漏洞投递；与 CatDDoS 生态共享工具链，非 Aisuru 代码 | OpenNIC 替代 TLD（`.dyn/.oss/.geek`）解析 + `.su` 公共 DNS；DNS TXT 解码：Base64、跳过 4 字节、XOR 32 字节 token；静态 256 字节 RC4 key，**j 不重置**的变体 RC4 | 以 DDoS/代理为主；与 Jackskid 有 111 个同序口令；基础设施快速轮换。IOC：OpenNIC 专用解析、`.su` TXT、RC4 变体特征、与 Jackskid 共用的域名族 |
| 6 | **GorillaBot**[S15][S16] | 运行期 2024 秋–2025 夏；2024-10 被北欧 CERT 关注；USENIX Security 2026 论文 | Mirai 衍生多架构（论文按样本展开） | 早期 bot 自己扫描 Telnet 弱口令形成蠕虫；两阶段开发后改进传播/攻击；剔除独立 loader 暴露面 | 自研/改造 Mirai C2；论文用“milkert”伪装 bot 接入 C2 跟踪命令；多次更新 C2；未公开说明类 ENS 机制 | 2024-09-04 至 09-27 发出 30 万+ 攻击指令，峰日 2 万+，覆盖 113 国/2 万+ 组织；19 种攻击方法；长期运行（约一年）异常突出；论文总结其“两阶段开发 + 从旧版学习”。IOC：C2 IP/端口、下载 URL、Telnet 扫描扇出、DDoS 目标行业（游戏/电信/ISP） |
| 7 | **HailBot**（Mirai 衍生主支）[S13][S14] | 2023 首见；2025-01/02 三个变种因 DeepSeek 攻击被分析 | ARM32、AMD64 等（Mirai 常见多架构）；路由器/光猫、摄像头、DVR | CVE-2017-17215（华为 HG532）为主；b/c 加 CVE-2023-1389（TP-Link AX21）；b 有 45 条、c 有 96 条口令的暴力破解；分层（ChaCha20 加密配置） | 多个 C2/下载点（2023 NSFOCUS 称 500+ C&C）；上线包不同（a/b/c 各自魔数式字节）；ChaCha20 字符串/域名；无证据显示 DGA | a/b/c 分别 8/15/10 个 DDoS 指令，含 TCP、SSDP、GRE-IP、SYN、UDP 512/1024、STOMP、ACK；2025-01 与 RapperBot 同被安天关联到 DeepSeek 攻击样本。IOC：HG532 UPnP/37215 请求、AX21 locale 注入路径、ChaCha20 解密后的 C2、特定 banner 字符串 |
| 8 | **RapperBot / Eleven11bot / CowBot**[S11][S12][S13][S42] | 2022-06 首见；2024 向 Telnet/DVR 扩展；2025-02 后 Eleven11 规模激增；2025-08 运营者被捕、C2 停摆 | ARM、MIPS、SPARC、x86；DVR/NVR、摄像头、路由器，以及可 SSH 的 Linux 主机 | 早期 SSH 口令爆破（客户端标识 `SSH-2.0-HELLOWORLD`）；2024–2025 变种转向 Telnet 默认口令/DVR 相关入口，扩大节点池 | 自定义 TCP，命令/凭据/上报分端口（历史样本 443、4343–4345、48109）；按 source 标签识别投递链；非标准 Mirai 上线帧 | 早期 DDoS 仅 UDP/TCP STOMP；2025 Eleven11 峰值规模达数万/报告称约 8.6 万；DOJ 称最大攻击可能超过 6 Tbps；持久化：替换 `~/.ssh/authorized_keys`、写 `/etc/passwd`/`shadow` 建 uid 0 的 `suhelper`、`/etc/cron.hourly/0` 每小时恢复；NICT 2025-06 对 C2 域做 sinkhole，8 月初 C2 流量停止。IOC：SSH 客户端串、替换 authorized_keys 的命令、suhelper、cron 文件、C2 多端口 |
| 9 | **Zergeca / geomi**[S17] | 2024-05-20 首见；2024-06 后持续更新 | x86-64（Go 静态 ELF）；Linux 服务器/路由器/弱口令设备 | Telnet 弱口令 + 已知漏洞：CVE-2022-35733、CVE-2018-10561/10562、CVE-2017-17215、CVE-2016-20016 | 多解析器：优先 Cloudflare/Google DoH，回退公共/本地 DNS/OpenNIC；Smux 多路复用承载命令，XOR 加密敏感串（6 字节 key）；C2 基础设施曾用作 Mirai loader/CNC | 修改 UPX magic；`geomi.service` `Restart=always`；自更新、代理、反向 Shell、文件传输；7 个 DDoS 向量（Minecraft、httpPPS、syn、ack、push、rst、pushOVH）；`silivaccine` 杀 Mozi/Kinsing/Kaiten/矿工。IOC：修改 UPX magic、`/usr/bin/geomi`、`/run/geomi.pid`、Smux 端口、DoH 流量 |
| 10 | **Murdoc**（Corona Mirai 变种）[S18] | 2025-01-21 Qualys 披露；活动从 2024-07 起 | Mirai 多架构 ELF（x86/x86-64 样本为主）；AVTECH 摄像头、华为 HG532 | CVE-2024-7029（AVTECH AVM1203 命令注入）+ CVE-2017-17215；bash 脚本 wget/ftpget → chmod → 执行 → 删除；混淆 base64 命令 | 100+ 套分发/解密服务器（含挂载远程目录的 SMB 路径）；最终 C2 由 ELF 内置；未披露具体加密细节 | 500+ ELF/脚本样本；约 1,300 个活跃 IP；主要目标马来西亚、泰国、墨西哥、印尼；DDoS 为主、带持久化/反分析未公开。IOC：`dvrHelper`/`meow.arm5` 文件名、SMB 挂载、旧 DVR/CCTV 漏洞路径 |
| 11 | **RondoDox / Rondo**[S19][S34] | 2025-07 首现并公开；2025–2026 持续多波 | Linux IoT/DVR/路由器；后期多架构 | TBK DVR CVE-2024-3721、Four-Faith CVE-2024-12856 起步；后续以漏洞投递为主，2026 年武器化 React2Shell CVE-2025-55182 | HTTP 下载 `rondo.<device-type>.sh`（CloudSEK 记录 C2 `38.59.219[.]27`）；多阶段脚本取 ELF/挖矿；多种变体 | 从 IoT 扩到 Web/云工作负载，兼具 DDoS 与挖矿；CloudSEK 称九个月持续、10+ 变体；后续追踪称覆盖 50+ 漏洞/30+ 厂商（该扩展数字来自二级聚合，可信度 B）。IOC：带设备类型的脚本名、TBK `/device.rsp`、Four-Faith 登录接口、React2Shell HTTP 异常、矿池连接 |
| 12 | **Gayfemboy**[S22][S23] | 2024-02 XLab 首见；2025-01 活跃；2025-07/08 Fortinet 再披露 | Mirai 衍生；DrayTek、TP-Link、Raisecom、Cisco、Four-Faith 等路由器/工业 IoT | 2024 年利用 Four-Faith 工业路由器 0-day（后 CVE-2024-12856）；2025 年累计利用 20+ 漏洞 + Telnet 弱口令 | 多个 C2；更新版用 UPX 壳与字符串混淆；具体端到端加密未公开；含后门/下载模块 | 兼具 UDP/TCP/SYN/ICMP 洪水、DDoS、XMRig 挖矿、反向 Shell；XLab 称 40+ 分组、15,000+ 日活节点；运营者曾对追踪研究者发起 DDoS。IOC：Four-Faith 路径、UPX 样本、矿池域、Telnet 默认口令尝试、DrayTek/TP-Link 漏洞路径 |
| 13 | **Condi / CondiBot**[S19][S20] | Condi 2023-06 起；2024-04 仍活跃；2026-03-06 Eclypsium 捕获新变种 | Condi 早期 Mirai 多架构；CondiBot 新样本 arm、mips、x86（C，静态/多架构） | Condi：TP-Link Archer AX21 CVE-2023-1389 的未认证命令注入、可经 GeoServer 等暴露服务投递；CondiBot 传播链未完全披露 | Condi C2 `bn[.]networkbn[.]click`（2024）；CondiBot C2 `65.222.202.53:20480`（报告时非活跃）；Mirai 风格指令协议 | 32 个已注册攻击 handler；禁用 reboot/shutdown 二进制、操纵硬件 watchdog、杀竞争对手 bot；具有“DDoS 即服务”售卖页；新变种被评估为多架构 C 二进制。IOC：reboot 二进制缺失/被删、watchdog ioctl、`work` 上线参数、C2 20480、TP-Link locale 注入 |
| 14 | **Nexcorium**[S21] | 2026-04 Fortinet/ThaiCERT 披露 | 多架构 Mirai 变种（ARM/MIPS/x86-64 等）；TBK DVR-4104/DVR-4216、EOL TP-Link 路由器 | CVE-2024-3721 未认证 OS 命令注入；下载器脚本取多架构 ELF；EOL TP-Link 已知漏洞 | 配置经 XOR 解码，C2/攻击命令/持久化脚本在内；Mirai 风格 C2；具体地址随样本变化 | 持久化 + 规避；**自带 Web 服务**对外传播（把被控设备变下载点）；自更新；DDoS（UDP/TCP 洪水等）；样本含 `nexuscorp.x86`；代码/字符串与 Condi 有交叉但另立追踪。IOC：`nexuscorp.*`、`X-Hacked-By`（报道称疑似 Nexus Team）、TBK `/device.rsp` |
| 15 | **Zerobot**（2026 再活动）[S34] | 2026 活动至少自 2025-12 初；Akamai 蜜罐 2026-01 中旬观测；此前 2021–2022 已有同名 Go Mirai 家族 | 多架构 Linux/IoT；Tenda AC1206 路由器、暴露的 n8n 工作流平台 | CVE-2025-7544（Tenda AC1206）+ CVE-2025-68613（n8n 表达式沙箱逃逸 RCE，2025-12 中披露）；下载 `zerobotv9` 多架构 ELF | 脚本化多阶段下载；Mirai 衍生 C2；2026 活动也被观察到窃取环境变量（API key）与持久化迹象（二手摘要，B 级） | 把 IoT 与自动化平台纳入同一 bot 活动；历史 Zerobot 具 DDoS/挖矿能力；2026 样本主打多架构下载与后门。IOC：`zerobotv9`、n8n 工作流表达式 POST、Tenda 管理接口异常、环境变量外传 |
| 16 | **BADBOX 2.0**（相邻：供应链预置后门，不是典型 DDoS）[S33][S45] | HUMAN 2025-03 披露；FBI/IC3 2025-06-05 警告；2025-06 后 Shadowserver sinkhole | 低价、未认证的 AOSP 平板、电视盒、智能投影仪、TV；非 Play Protect 认证设备 | 供应链预置后门中间件/服务；不是扫描漏洞；出厂即带恶意组件；后续下载/代理组件 | 多阶段域名/服务；FBI 公布域名清单；后端被 sinkhole 后 >1,000,000 设备转向 Shadowserver；具体协议未公开 | 住宅代理转售、广告欺诈、点击欺诈；HUMAN 称从 74,000 增至 1,000,000 台（2025-03）；FBI 称“数百万台”潜在受影响；与 Kimwolf 共享“预装/代理 SDK → 住宅内网”的受害基础。IOC：OEM 固件哈希、预装包名、代理 SDK 域名、出站代理行为 |

### 3.2 经典/基础与 2024 次级活动（14）

| # | 家族/别名 | 首见·活跃 | 目标架构·设备 | 传播向量 | C2 架构/加密 | 关键能力、规模与 IOC 类型 |
|---:|---|---|---|---|---|---|
| 17 | **Mirai**[S01] | 2016；源码 2016-09-30 外泄 | ARM、MIPS、x86、PPC、SPARC、94K/68K 等；IPTV/摄像头/路由器/DVR | 62 组 Telnet 默认口令；原始 SYN 扫描 23/2323；scanner 成功上报 loader/DLR | 中央 CNC + 独立 loader/scanListen；明文 XOR 配置表；单/少量硬编码 C2 | 10 个 DDoS 向量：UDP/VSE/DNS/SYN/ACK/STOMP/GRE IP/GRE ETH/UDP plain/HTTP；每 bot 128 并发、160 raw pps（实验栈复现值）；`killer` 清竞争进程。IOC：CNC 端口、scanner SYN 指纹、DLR/loader 下载 URL |
| 18 | **Satori**[S50] | 2017-12；后续 Satori 家族持续演化 | MIPS/ARM 等嵌入式路由器/网关 | 初版不用 Telnet scanner，内嵌 CVE-2017-17215（HG532）与 CVE-2014-8361（Realtek miniigd）两个 HTTP/SOAP 利用 | 早期硬编码/受控下载 URL；后续变体演化出多 C2；无 P2P | 蠕虫式自我传播；DDoS；对 IoT 漏洞利用工程化有标志意义。IOC：37215/52869 端口 SOAP 路径 |
| 19 | **Okiru**[S50] | 2018-01；后续作为变体/样本标签存在 | **ARC 嵌入式 CPU**，并扩展到常见 ARM/MIPS/x86 | 继承 Satori/Masuta 的 IoT 漏洞与 Telnet 路径；具体入口依变种 | 中心化 C2，Mirai 风格；加密/上线帧随衍生变体变化 | 首个针对 ARC 的 Mirai 系恶意软件，证明“新指令集 = 新设备面”；DDoS。2024–2026 没有新的大规模一手报告，不宜把沙箱标签当新战役。IOC：ARC ELF 魔数、Mirai 上线帧 |
| 20 | **Owari / Wicked / Omni / SORA**（Wicked 作者系簇）[S38] | Wicked 2018-05 首见；Owari 2017 末；SORA/Omni 同期；2025 沙箱仍见 Owari/Sora 文件名但多为历史/复用 | 多架构嵌入式 Linux；路由器、DVR、CCTV、已被控 Web 服务器 | **Wicked** 是下载/传播器：扫描 8080/8443/80/81，利用 Netgear DGN1000/DGN2200、CCTV-DVR、CVE-2016-6277、被侵 Web 服务器 webshell，下载 Owari/Omni | 中心化 HTTP 下载点；下载点目录包含 `/bins`、`/exploit`；各 bot 家族自有一套 C2 | DDoS；作者“Wicked”承认 Sora/Owari 同源，后由 Omni 取代；是“一个传播器喂多个 bot 家族”的早期案例。IOC：`WICKED`/`SoraLOADER` 字符串、`owari.<arch>`、`omni` 文件、特定 URI 路径 |
| 21 | **Hajime**（P2P 蠕虫，相邻）[S26][S27] | 2016-10；长尾至 2024+（IEEE 望远镜研究） | ARM/MIPS 等多架构；路由器、DVR、摄像头 | Telnet 默认口令 + 其他蠕虫式漏洞；感染后作为 DHT 节点继续扫描 | **BitTorrent Kademlia DHT + uTP**；无中心 C2；每个节点自托管自身/配置；配置经签名校验、每日更新；节点可协商 RC4 | 原版以“占位/封堵”为主：封 TCP 23/7547/5555/5358，阻止 Mirai 再感染；未见与大型 DDoS 攻击直接绑定的可靠证据，故不与 DDoS 家族同口径。IOC：DHT 节点、uTP、端口过滤规则、`.i`/`.s` 文件 |
| 22 | **Mozi / MoZombie**（DHT，独立直系）[S24][S25][S51] | 2019-12 起；2023-08/09 kill switch；2025 仍活跃 | 路由器、DVR、摄像头、IoT；多架构（常见 ARM/MIPS 等） | Telnet 弱口令 + 长期未修漏洞（Netgear/D-Link/华为等）；节点兼作服务器，无集中 loader | **扩展 DHT P2P**；528 字节 config（428 data + 96 sign + 4 flag），ECDSA384 验签；XOR 混淆；每个节点都是潜在分发者 | 曾是最大 IoT botnet；2023 签名 kill switch 停用部分节点；DIMVA 2026 测得 2025 日均约 12,500 台仍感染、依赖旧漏洞与长寿命节点；LACNIC 2026 仍见数百万感染尝试。IOC：DHT 查询、`Mozi.a/.m`、config 签名、异常 UDP |
| 23 | **NoaBot**（相邻：挖矿 botnet，不是 DDoS）[S28] | 2023-01 起观察到；Akamai 2024 报告；活动图延至 2024-12 | Linux 服务器/嵌入式（uClibc、静态、多架构变种） | **SSH 口令爆破**（非 Telnet），自带不同的凭据列表；入侵后部署多个模块 | 与另一 botnet 共用过 C2；C2/矿池域改变过至少两次；配置隐藏、XMRig 自编译/修改以减少明文字符串 | 修改版 XMRig 挖矿；隐藏进程名；字符串混淆；没有公开的 DDoS 记录；提醒“僵尸网络”不只等于 DDoS。IOC：SSH 爆破源、矿池域、隐藏名进程、异常 CPU/矿池连接 |
| 24 | **EnemyBot**（Keksec 系混合）[S29] | 2022-03 起；2024-07 仍有活跃记录（二手，B 级）；2025–2026 无新一手大报告 | ARM/MIPS/x86 等多架构；路由器、Web 服务器、Android、CMS | 大量“1day/Nday”快速纳入：VMware Workspace ONE、F5 BIG-IP、Adobe ColdFusion、WordPress、PHP Scriptcase 等，以及 IoT 漏洞 | 由 Mirai、Qbot、Zbot 源码混合 + 自研；中心化 C2；兼有反调试 (`anti_debug_shift`)、cron 持久化 | DDoS；漏洞适配速度快，是“1day 工程化”的早期典型；2024 仍有样本说明长尾，但话题度已被新家族替代。IOC：多厂商 Web 漏洞扫描、Qbot/Mirai 混合 YARA、cron 改动 |
| 25 | **Pandora / Pandoraspear / Pandora-CDN（Bigpanzi 生态）**[S31][S32] | Dr.Web 2023-09；Bigpanzi 活动至少 2015；XLab 2024 起持续披露 | Android TV 盒子/智能电视（如 Tanix TX6、MX10 Pro 6K、H96 MAX X3 等低价设备）、eCos 机顶盒 | 恶意固件更新（2023-12-03 发现样本）、盗版影视 APK、预装/侧载；不是典型漏洞扫描 | `Pandora-CDN`/P2P CDN、SRS 边缘节点、SS/KCP 代理；`pandoraspear` 通过 `/data/.ms` 等配置与 C2 通信；DDoS 任务由 C++ 组件 `dropstask` 等承担 | DDoS 8 种向量、代理、流量变现、广告欺诈；日均 80–90 万、峰值 158 万（Botconf 2025 摘要）；XLab 单独口径 100k+ 日活，峰值约 10.8 万（2024-10-13）；二者口径不同。IOC：`pandoraspearrk`、`.ms` 配置、SRS/SS 进程、异常 P2P CDN 端口 |
| 26 | **Gafgyt / Bashlite**（含 Gafgyt 变体）[S19][S44] | 2014 起；2024 仍多波；2025–2026 与 Mirai 代码交叉复用 | Linux/IoT 多架构；路由器、DVR、IoT，2024 扩至 Docker 主机 | Telnet 弱口令 + 漏洞；2024 利用 CVE-2023-1389；2024-12 趋势：暴露的 **Docker Remote API** 被用来创建 alpine 容器执行恶意二进制 | 变体分裂大：有原始 TCP/自定义 C2，也有 IRC 风格；2024 样本从 C2 收 PING 及 UDP/XMAS/VSE/TCP/HEX/STOP 命令 | DDoS；2024 变体与 Mirai 代码融合，显示“家族边界”越来越模糊；2026 React2Shell 利用活动中也被 VulnCheck 列为利用家族之一（二手摘要）。IOC：`bins.sh`/`rebirth.*`、Docker API 未授权创建容器、alpine 镜像异常容器 |
| 27 | **Tsunami / Kaiten**（IRC backdoor + DDoS）[S43] | 2001 前后出现，长期维护；Trend Micro 2025-02 仍登记 ELF_KAITEN.SME/SM | Linux/嵌入式 DVR/路由器/服务器 | 弱口令 Telnet/SSH、已知 IoT/Web 漏洞；变种持续通过扫描传播；具体入口依版本 | **IRC 服务器 + channel/private message**；命令包括 PING/PONG、PRIVMSG、SH、UDP、TCP、PAN（SYN）等；随机昵称；对称混淆 | 传统 IRC 控制面，DDoS 为 TCP/UDP/SYN 等；持久化常见 `rc.local`、init 脚本、进程名伪装；2025 仍在野说明 IRC 并未消亡。IOC：IRC 6667/其他端口会话、JOIN/PING 模式、`ELF_KAITEN` 特征 |
| 28 | **Moobot**（2024 次级活动）[S19] | 2020 起；2024-04 Fortinet 观测借 CVE-2023-1389 扩散 | Mirai 衍生，多架构 Linux/IoT；路由器、DVR、摄像头 | TP-Link AX21 CVE-2023-1389；下载脚本 `1.sh` 取多架构 ELF；更早也利用 Hikvision 等 IoT 漏洞 | 硬编码 C2 域（2024 样本 `fjsnsinfinsf[.]ngcv[.]top`）；Mirai 风格上线；硬编码字符串 XOR `0xDEADBEEF` 与特征串 | DDoS（UDP/TCP/SYN 等 Mirai 向量）；自删除；口令扫描模块；2024 年与 AGoent、Gafgyt、Miori、Mirai 等一起争夺 AX21。IOC：`0x00000e9` 控制台标记、`w5q6...` 特征串、`1.sh` 下载脚本 |
| 29 | **Miori**（2024 次级活动）[S19] | 2023 出现；2024-04 见于 AX21 争夺 | Mirai 衍生，多架构；路由器/IoT | TP-Link AX21 CVE-2023-1389；HTTP/TFTP 双下载脚本；内置口令表 | 硬编码 C2 `rooty[.]cc:33335`；XOR 解码配置（样本 key `0xDFEDDEEF`）；Mirai 风格指令 | DDoS；`your device just got infected...` 自报字符串；以旧 Mirai 变种代码为底，快速换目标。IOC：C2 33335、`shk` 下载脚本、特征横幅 |
| 30 | **AGoent**（相邻：Go 下载器/agent 标签）[S19] | 2024-04 与 AX21 活动同批被 Fortinet 观测 | 多架构 Linux ELF（386 样本被重点分析） | TP-Link AX21 CVE-2023-1389；`exec.sh` 逐架构下载/试跑 ELF、清理痕迹 | C2 接收新建账号口令；具体协议未公开；Go 实现 | 创建随机用户名/口令并上报 C2，具备下载、落盘、持久化意图；**公开材料未证实完整 DDoS 能力**，因此只作为传播/loader 追踪标签，不计入“典型 DDoS botnet”。IOC：`exec.sh`、短时多架构 ELF 试跑、随机新增本地用户 |

---

## 4. 重点家族与生态深读

### 4.1 Aisuru 生态：一个“运营商”，多套代码与五条 C2 通道

**时间与规模。** XLab 在 2025-01 以 AIRASHI 之名分析并公开（活动至少从 2024-08 起），2025-09 以 AISURU 披露 11.5 Tbps 攻击。Cloudflare 在 2025 Q3 报告将 29.7 Tbps/14.1 Bpps 归于 Aisuru；2025 Q4 报告又记录 31.4 Tbps 的 UDP 峰值和 2025-12-19 起的 Aisuru-Kimwolf “Night Before Christmas” 混合活动（HTTP >20 Mrps，报告的最大指标更高）。[S02][S03][S04] NETSCOUT 将其归入 **TurboMirai**：保留古典 Mirai 的直接 UDP/TCP/GRE/DNS 查询洪水，加上地毯式目标分布、端口/标志随机化与混合层（L3–L7）能力。[S36][S37]

**传播。** Aisuru bot 本身没有内嵌口令表或自传播扫描器，这与 2016 年 Mirai 截然不同。Deepfield 明确指出：其分布由独立 loader 基础设施完成，该基础设施在整个生态中共享。XLab 记录了大量 Nday 利用（华为 HG532、TBK DVR、Zyxel、Realtek、D-Link、A-MTK、LILIN、UNIMO、TVT 等），并指出 cnPilot 0-day 自 2024-06 起持续使用；2025-04 相关团伙被指篡改 Totolink 固件更新服务器，让路由器“升级即感染”，节点短时间超过 10 万。[S02][S05]

**C2 与加密。** gen1（约 2024-08 至 2025-03）使用 DNS A 记录、16 字节循环 XOR 字符串与 SOCKS5 模块；gen2（2025-04 起）转向 DNS TXT：Base64 解码后再 XOR `CAFEBABE` 得 C2 IP，域名为硬编码（多为 `.su`），运营者更新 TXT 即可换 IP。通信为 1 字节 msgType + 随机长度 + body 长度 + 4 字节 hash 的自定义帧，ChaCha20 加密并改造 xxHash 校验；从 2025-03 中起又用改造 RC4（5 轮 LCG S-box，seed `0xE0A4CBD6`）加密配置/字符串与通信 key。[S02][S05]

**自保与反分析。** 启动时检查 `tcpdump/wireshark/tshark/dumpcap` 与 VMware/VirtualBox/KVM/Microsoft/QEMU 字样后退出；把 `/proc/self/oom_score_adj` 写为 -1000 以避免 OOM 清理；不删除自身且改名 `libcow.so`/常见系统进程名（telnetd、watchdog、ntpd 等）；动态加载 `.so` 以对抗只看“短命/无文件”的竞争清除手法；具备反向 Shell、远程命令、代理、节点测速上报（挑选高带宽节点做住宅代理）。[S02][S05]

**2026 年被打掉的是什么。** 2026-03-19，美国 DOJ 与加拿大、德国及多家公司宣布法院授权的行动，disrupt 了 Aisuru、KimWolf、JackSkid、Mossad 的 C2 基础设施。DOJ 称 Aisuru 发出超过 20 万条 DDoS 攻击指令、JackSkid 9 万、KimWolf 2.5 万、Mossad 1,000+。[S10] Akamai 称协助行动，四者可产生 >30 Tbps、14 Bpps、300M HTTPS RPS 级攻击。[S10 的厂商转述] 但 ENS、Tor、快速轮换域与本地代理并不因一次 C2 查抄而消失；Jackskid 在 2026-03 仍在迁移 C2，Kimwolf 在 2026-02 已出现 v7。[S05][S07]

**生态谱系（Deepfield，2026-03）。** Aisuru 与 Jackskid 共享改造 RC4+LCG 指纹、`PJbiNbbeasddDfsc` 表 key、`CAFEBABE` 与 crossover 样本，**代码同源置信度高**；Aisuru 与 Kimwolf 共享过渡 APK、签名证书、VPS 基础设施，是**运营桥接（中等置信）**；MossadProxy 与生态共享 15 个完全同序的 C2 端口、allowlist Kimwolf 的 `libdevice.so`、`kamru` 域与 ASN，**运营协同（中高）**；Cecilio 源自泄露的 CatDDoS，与核心代码不同源，但共享 111 条同序口令、`.su` 偏好与 IP/域名线索，**低置信交叠**。[S05] 这说明“按家族名追踪”会漏掉真实运营关系，必须按代码指纹、基础设施和投递链分层关联。

### 4.2 Kimwolf：从 Linux 固件到 Android 电视盒的“代理优先”路线

**为什么是分水岭。** 传统 IoT botnet 的入口是公网可路由的 Telnet/HTTP；Kimwolf 的目标大量位于 NAT/CGNAT 之后，从公网根本扫不到。它依靠**预装在廉价 Android 设备上的住宅代理 SDK** 作为初始 foothold：操作者把代理转发目标指向 `0.0.0.0`，在设备本地解析到 loopback，命中监听在 5555 的未认证 ADB，然后安装 APK/ELF。部分设备出厂即含代理 SDK，甚至已被打包成代理节点。[S07][S08][S33]

**规模与变现。** XLab 称 1,800,000+ 活跃 Android 设备（TV 盒、机顶盒、平板；后来 Synthient/FBI 称 2M+）；泰媒转述 XLab 在 2025-11 末的三天观测到约 17 亿条“指令”，其中 96%+ 是把节点转成代理而不是 DDoS；这一数字更可能是控制面消息/心跳总和，不能解读为 17 亿次攻击。[S08][S09] v7 二进制有 13 个命令 handler：10 个原始套接字 DDoS + 代理转发 + STUN/NAT 穿透 + 外部 IP 发现；代理组件是 SOCKS5 relay，DDoS 组件负责 IP 欺骗类洪水。[S05]

**v7 的技术增量（Unit 42，2026）。**[S07]

- 编译：Android NDK、Clang、Bionic libc、静态链接 BoringSSL 与 nghttp2；进程名伪装 `netd_service`；单实例 Unix domain socket。
- 攻击：15 个保留编号的 DDoS 方法，包含 TCP socket/UDP 多形态/27015 游戏端口/DNS/SYN/ACK/SYN-ACK/RST/ICMP/连接洪泛/TLS HTTPS/HTTP2；UDP 校验和用 ARM NEON SIMD 加速，体现对 Android TV ARM 硬件的定向优化；HTTP/2 洪水构造完整 Chrome 风格头部指纹，使应用层缓解更难。
- 控制：五个公共 Ethereum RPC + 一个疑似操作者控制的 RPC facade (`eth.rpcuniverse[.]com`) 查 ENS 文本记录；失败回退硬编码 v3 onion；所有 clearnet/Tor 流量先经 `127.0.0.1:23075` 本地代理，便于独立更新代理组件；TLS 端点解析走 DNS-over-TLS。
- 投递：APK Java 包装（`SystemService`/`systemservice0644` 类名）内嵌 ARM/x86 ELF；早期 x86 样本命名 `libcow.so`，后续用 `libdevice.so` 伪装共享库；APK 带 BootReceiver/TorchService 持久化。v7 去掉了扫描/利用/暴力破解模块，说明**传播被完全外包，bot 只负责攻击与代理**。

**对检测的启示。** 只看公网扫描看不到 Kimwolf；必须看住宅网络里 Android TV 的异常：设备向 `0xrpc[.]io` 等公共 RPC 的 HTTPS、向 `.onion` 的连接、本机 23075/5555 监听/连接、未知系统服务 APK、`netd_service` 进程做与 DNS 无关的大量外联、HTTP/2 流量 UA/头部结构“像浏览器但时序/指纹不一致”。[S07]

### 4.3 Jackskid / RCtea：快速迭代、加密栈叠加与 ADB 化

- **代码关系**：由 Foresiet 2025-11 首报；Nokia Deepfield + Comcast CTRL 对 80+ 样本、13 个构建代分析，确认其自定义 RC4+LCG 与 Aisuru gen2 同指纹；未脱符号构建暴露内部名 `softbot`、`0clKiller`。CNCERT 以 RCtea 追踪的“RC4+ChaCha20+TEA”加密栈与 Jackskid 多份样本一致。[S05][S06]
- **C2**：mbedTLS 实现 DoH，域名看起来是普通 HTTPS；每连接在 60–84 个端口随机挑一个；域名从多个备份（`boatdealers[.]su`、`ipmoyu[.]xyz` 等）迁移并加 fast-flux（每域 40–50 IP）；到 2026-03 构建把 C2 收敛到单域、传播全部外置到 ADB，体现“控面集中、传播外包”的相反策略。[S05]
- **加密**：配置/字符串 RC4+LCG；通信 XTEA（6 轮）+ ChaCha20；握手魔数 `CAFEBABE`；跨构建 key/非ce 有复用，成为检测线索但也可能被运营者迅速改掉。[S05][S06]
- **传播**：扫描器带 143+ 口令，跨构建与 IoT 常见 `Pon521/Zte521/telecomadmin` 等；2025-08–12 的 crossover 产线把 Aisuru 表架构与 Jackskid 口令扫描组合。2026-02-17 至 03-16 的五阶段 ADB 战役从 SELinux bypass/`/system` 重挂载，演进到 ADB 验证绕过、电池优化白名单、多层启动兜底、系统应用包名伪装，并卸载 `com.android.docks` 等竞争 bot 包。[S05]
- **持久化/规避**：cron、systemd `dbus-kworker.service`；APK `com.example.bootsync` → `com.google.android.gms.update` → `com.google.play` → `com.google.alarm` 等命名演进；反 VM 检查 hypervisor/virtio/virtblk；竞争清除固定化。[S05][S06]
- **攻击**：14 类，包括 TCP SYN/ACK/STOMP/handshake、UDP 多形态、GRE、ICMP 缺失但 UDP/RakNet/VSE 等存在；与 Aisuru 10/14 重合、与 Kimwolf 7/14 重合，支持“Aisuru 衍生 + 与 Kimwolf 互相借鉴攻击思路”的判断。[S05]

### 4.4 GorillaBot：长期运行的 DDoS-for-Hire 与“会学习的开发流程”

USENIX Security 2026 的论文是目前对 Gorilla 最系统的公开研究。作者用自建 C2 “milkert” 伪装成 bot 接入，结合网络望远镜、NetFlow 和样本逆向来量化其攻击与基础设施。[S15]

- 运营期约 2024 秋到 2025 夏，明显长于一般 Mirai 变种；2024-10 北欧 CERT 因其针对关键基础设施的 DNS 放大活动而注意。[S15][S16]
- 2024-09-04 到 09-27 发出 300,000+ 攻击指令，单日峰值 20,000+，覆盖 113 个国家、20,000+ 组织，使用 19 种方法。[S16]
- bot 早期自己扫描 Telnet 设备，承担传播；没有 Aisuru 式独立 loader/报告/loader 服务器三段架构，暴露面更大但部署更简单。[S15 摘要/搜索结果]
- 论文将 longevity 归因于两个软件开发阶段、从先前版本吸取经验、商业化的 DDoS-for-hire 运营与目标行业选择（游戏、电信、ISP）；没有证据表明其使用真正的机器学习或 AI 变异。[S15]

**启示**：Gorilla 是“有产品迭代的僵尸网络”，其优势来自发布节奏、C2 恢复与客户运营，而非单点黑科技；Atomic 的 Evolution Controller 若只追求二进制变形、不建立发布质量和客户/目标反馈，会走偏。

### 4.5 Zergeca：Go 编写、DoH、Smux 与 systemd 自愈

Zergeca 由 XLab 在 2024-05-20 捕获（`/usr/bin/geomi`），是 Go 静态 ELF，使用**修改过 magic 的 UPX**；脱壳后符号基本保留，说明开发者工程化程度不低。[S17]

- 字符串 XOR 解密 key 为 `EC 22 2B A9 F3 DD`（只用前 6 字节），正文中 120 处解密；分析者可自动恢复 111 个字符串。
- 解析器有 Public DNS、本地 DNS、DoH、OpenNIC 四种；优先 Cloudflare/Google DoH，因而 DNS 监控看不到 C2 域名解析；C2 通信走 Smux（xtaci/smux）多路复用，外层 XOR 加密，heartbeat 为 `ff 00 00`，在线包仅 4 字节 `13 3a 12 79`。
- 持久化：systemd `geomi.service`，`ExecStart=/usr/bin/geomi`、`Restart=always`；进程被杀后自动重启。
- 功能：代理、反向 Shell、文件传输、自更新、DDoS（7 向量：minecraft/httpPPS/SYN/ACK/push/RST/pushOVH）、扫描启停；`silivaccine` 持续杀 Mozi、Kinsing、Kaiten、矿池进程并删文件。
- 分母：C2 IP 自 2023-09 起先后做过扫描器、Mirai loader/CNC、下载器，Zergeca 在 2024-04-29 起复用同 IP，提示运营者经验迁移与基础设施复用。[S17]

**价值**：Go 二进制 + 修改 UPX + 自定义 Smux + 系统服务自愈，是“现代 Go bot”与“传统 C Mirai”之间的一种折中：开发快、跨平台容易，但体积、Go 运行时特征和 DoH 外联更显眼，给检测留下特征。

### 4.6 HailBot 与 RapperBot：Mirai 长尾的两种“变轨”

- **HailBot**：Antiy 将 2025-01 DeepSeek 攻击相关样本分成 a/b/c 三个变种。a 只带 CVE-2017-17215；b 加 CVE-2023-1389 与 45 条口令；c 加 96 条口令；三者都用 ChaCha20 加密字符串，但 key/nonce 与上线包不同；DDoS 指令数分别 8/15/10，新增 SSDP、GRE-IP、UDP 512/1024 等，显示“旧框架 + 新攻击面”的渐进演化。[S14] NSFOCUS 2023 年报告称其拥有 500+ C&C，且会从 2023 年 AX21 新 CVE 中获得新入口；这是“漏洞 freshness”与“C2 冗余”并重的典型。[S13 引述/搜索摘要]
- **RapperBot**：Fortinet 2022 年记录了它的“非典型”开局：Mirai 代码 + SSH 爆破，客户端标识 `SSH-2.0-HELLOWORLD`；样本按 source 标签区分传播方式；命令走 443，凭据列表从 4343–4345 下载，有效凭据上报到 48109；成功后替换 `authorized_keys`，随后进一步写 passwd/shadow 建 UID 0 `suhelper` 并写 cron 每小时重加。[S12] 2025 年 Eleven11bot 以 DVR/NVR 为目标大规模扩张，DOJ 称其单次最大攻击可能超过 6 Tbps，2025-08-06 对 Ethan Foltz 提起指控；NICT 在 2025-06 对未注册 C2 域做 sinkhole，8 月初 C2 通信停止。[S11][S42] Aisuru 随后利用被释放/遗留的节点，说明“打掉一个品牌 ≠ 清空设备”。[S37]

### 4.7 Condi → CondiBot、Nexcorium、RondoDox、Gayfemboy、Zerobot：旧漏洞、新组合

- **Condi**（Fortinet 2023 起）是 DDoS-as-a-service，2024-04 仍借 CVE-2023-1389 扩散；样本会删除/篡改 reboot/shutdown 工具、扫描并杀竞争进程，自报“工作”参数；2026-03 Eclypsium 捕获 CondiBot：多架构 C、32 个攻击 handler、破坏/操纵 hardware watchdog、继续杀竞争对手，C2 指向 `65.222.202.53:20480`。它的卖点是“持久在线 + 攻击方法丰富”，而不是新入口。[S19][S20]
- **Nexcorium**（2026-04）：仍拿 TBK DVR CVE-2024-3721 与 EOL TP-Link；除了 DDoS 还自带 HTTP 服务、自更新、持久化，且代码中出现 `Condi` 字符串。将其单列，是因为它具备独立传播/自更新行为；但其“旧 DVR 长尾 + 服务化投放”与 Condi/RondoDox 是同一类打法。[S21]
- **RondoDox**（2025-07 起）：从 TBK/Four-Faith 起步，多架构 ELF + `rondo.<device>.sh`，后续加入 React2Shell 与挖矿；它的增长说明“初始漏洞组合”并非护城河，代码/投递链复用让操作者可以快速把同一 bot 指向新漏洞。[S19][S34]
- **Gayfemboy**（2024-02 起，2025-07 再起）：Mirai 衍生，把 Four-Faith 工业路由器 0-day 当敲门砖，2025 年利用 20+ 漏洞和 Telnet 弱口令；同时带 DDoS、XMRig 挖矿、反向 Shell；对研究者反打 DDoS，说明部分团伙具备主动对抗研究的意愿。XLab 统计 40+ 分组、15,000+ 日活。[S22][S23]
- **Zerobot**（2025-12 起，2026-01 蜜罐）：经典 Go/Mirai 血统，但 2026 年选择 Tenda 路由器与 n8n 工作流平台两类完全不同的目标；n8n CVE-2025-68613 是表达式沙箱逃逸 RCE，说明漏洞猎取范围已越过“传统 IoT”，进入自动化平台/CI 边缘。[S34]

### 4.8 Pandora / Bigpanzi：机顶盒经济与“流量套利”

Dr.Web 2023-09 发现低价 Android TV 设备上的 `pandoraspearrk`：其母体是 Android.Pandora.10 后门（早先伪装为固件更新），改造成包含 Mirai 能力的 DDoS 组件；目标包括 Tanix TX6、MX10 Pro 6K、H96 MAX X3 等。恶意更新于 2023-12-03 出现，说明供应链/固件入口至少从那时起活跃。[S31]

XLab 随后把 Bigpanzi 描述为 2015 年起运营、控制多条变现线的团伙：Android 盗版影视 APK、eCos 机顶盒、Pandoraspear 后门、Pandora-CDN（用被控机顶盒的带宽做 P2P CDN/代理/流量转售）；其 C2 通过 `.ms` 配置、代理与 CDN 多组件协作；DDoS 只是其中一个模块。[S32] Dr.Web 与 XLab 统计口径不同（7 万、17 万至 158 万峰值，以及 XLab 100k 日活），但这些数字共同指向“数万至百万级的家庭电视设备长期在线、低关注度”的现实。

**对防御的启示**：不要只监控“异常可执行文件”；机顶盒上的合法 CDN/P2P、直播和代理进程同样会带来大量上行；运营商侧看“机顶盒在无观看时段持续向陌生 AS/VPS 上行”往往比看单个域名更稳。

### 4.9 Mozi 与 Hajime：打掉控制者之后，P2P 还剩下什么

- **Mozi** 不是 Mirai 直系，而是 Gafgyt/Mirai 等代码片段与服务端重构的混合；2019-12 由 360 Netlab 命名。它的控制面不是 URL：每个节点加入扩展 DHT；指令封装在 528 字节 config（428 数据 + 96 字节 ECDSA384 签名 + 4 字节 flag）；样本内置两个 XOR 加密公钥，分别验证加密前和解密后 config；节点只接受合法签名，因而第三方不能直接接管。一个节点同时是受害者与服务器，没有中心 loader 可打。[S24][S25]
- 2023-08-08 起印度、随后中国感染活动骤降；ESET 2023-09-27 认定是网络内一条“kill switch”消息：用运营者原私钥签名，停用 Mozi 进程、关闭 SSH 等服务、封堵端口并替换恶意件为无害版本。没有执法机关公开认领，说明它更像操作者/内部人发出的自毁指令。[S24]
- 2026 年 LACNIC CSIRT 观测到数百万次 Mozi 感染尝试；DIMVA 2026 `MoZombie` 论文测得 2025 年日均约 12,500 台仍感染，依赖旧漏洞、没有维护者、没有新 config，长寿命节点相互维持。**kill 只能触达当时在线且收到消息的节点**。[S24]
- **Hajime** 同理：Kademlia DHT + uTP，每个节点自托管并每日取配置；代码签名使伪造更新困难。它早期封堵 23/7547/5555/5358，不带 DDoS，是“同行相争/自我保护”型；但未经授权占用设备本身仍属恶意。它的持续存在说明 P2P 的取证价值在于**节点和协议特征**，而不是找中心服务器。[S26][S27]

### 4.10 NoaBot 与 EnemyBot：两条容易被忽视的侧线

- **NoaBot**（Akamai，2024）：Mirai 基因 + SSH 爆破 + XMRig。不同点：用 SSH 而非 Telnet；uClibc 编译导致杀软签名变化；用不同的口令列表；投递“修改版 XMRig + 配置隐藏器”，把矿池配置从 argv/配置文件中移到运行时提取；新版本加密字符串；C2 与另一 botnet 共用。[S28] 它说明 botnet 的 KPI 可以是 CPU/挖矿，而非 Tbps；对防御者，相同 SSH 爆破与持久化信号可以服务 DDoS、挖矿、勒索前置。
- **EnemyBot**（LevelBlue/AT&T，2022）：Mirai + Qbot + Zbot 的混合体，Keksec 系；2022 年 3 月首见后“军备竞赛”式把 VMware Workspace ONE、F5 BIG-IP、ColdFusion、WordPress、Scriptcase、Android 等新洞纳入；自带反调试与 cron 持久化。其“1day 工程化速度”在今天被 Aisuru 式团伙（n-day + 0-day + 快速 loader 组合）继承；2025–2026 没有新的独立大报告，但作为前身值得留在观察名单。[S29]

### 4.11 Gafgyt、Kaiten 与“旧协议长尾”

- **Gafgyt** 2024-12 的 Docker 扩张是一个重要信号：攻击者用暴露的 Docker Remote API 创建 alpine 容器，把传统 IoT bot 放进容器执行；同一批 2024-04 的 AX21 活动中还能看到 Gafgyt、Moobot、Miori、Mirai、AGoent 共抢同一设备。[S19][S44] 到 2026 年 VulnCheck 的 React2Shell 观察中，Gafgyt 与 Mirai、RondoDox 仍并列出现（二手摘要，B 级）。这说明“Gafgyt 已死”的论断不成立，它只是分散为多个小运营者。
- **Tsunami/Kaiten** 仍有 2025-02 的 ELF 检出；它的 IRC 控制与 `PRIVMSG` 指令（SH、UDP、TCP、PAN 等）是检测明文/半混淆命令面的天然入口，但加密 IRC/TLS 化后需靠流特征与端点行为。[S43]

---

## 5. “进化”机制拆解：2024–2026 到底进改了什么

### 5.1 机制 × 代表家族 × Atomic 现状

| 机制 | 2024–2026 在野证据 | 代表 | Atomic 状态/差距 |
|---|---|---|---|
| 多阶段 loader / 外置投递 | Aisuru bot 不含扫描/口令，loader 共享；Kimwolf APK→ELF；Jackskid ADB stager→ELF+APK；Zergeca 自更新+文件传输 | Aisuru、Kimwolf、Jackskid、Murdoc、Zergeca | 部分：packer+loader（memfd/临时文件）、Mirai lab DLR；主 C2 无自动架构探测/投递编排 |
| 架构感知 payload | Mirai loader 读 ELF `e_machine` 选择 token；Aisuru 6 架构；Murdoc/Zerobot/Nexcorium 多架构下载器；Kimwolf x86→ARM；Jackskid ARM/x86/MIPS | Aisuru、Mirai lab、Kimwolf、Jackskid、Zerobot | 部分：Go 交叉编译矩阵有 8 类目标，但无运行时架构探测→制品选择；MIPS 仅 core；无 ARC/ARMv4/PPC/SH4 |
| 加密配置/自定义密码学 | 改 RC4+LCG（Aisuru/Jackskid）；XTEA+ChaCha20（Jackskid）；改 RC4 j 不重置（Cecilio）；ChaCha20（HailBot）；XOR 多层（Zergeca/Jackskid）；配置整块加密 | 除 Mirai 2016 之外的多数现代变种 | 部分：TLS 1.3 + SPKI pin、AES-GCM/scrypt packer、vault；缺每代 config 加密/自定义协议演化和 key 轮换策略 |
| DNS TXT 控制 | TXT 存 C2 IP，base64+XOR；更新记录即可换 IP 无需重编译；可见于 DNS 监测 | Aisuru gen2、Cecilio | 缺失：主 Agent 只连静态/签名 rendezvous 端点 |
| DoH / DoT 控制解析 | mbedTLS DoH（Jackskid）；优先 Cloudflare/Google DoH（Zergeca）；DoT 解析 RPC 端点（Kimwolf） | Jackskid、Zergeca、Kimwolf | 缺失：无 DoH/DoT 解析器；TLS pin 与 SNI 固定，流量基线反而更显眼 |
| ENS/区块链 C2 | ENS text record 存 C2 IP；公共 Ethereum RPC 查询；无法靠查封注册商取下 | Kimwolf、MossadProxy（peer 发现） | 缺失；Tox DHT 仅是运营通道，不提供这种“数据可用性”抗查抄 |
| Tor / 替代 TLD | Kimwolf 自带 Tor 客户端，onion 备用；MossadProxy 使用自定义 DNS + peer 发现；Cecilio 用 OpenNIC `.dyn/.oss/.geek`；Zergeca 回退 OpenNIC | Kimwolf、MossadProxy、Cecilio、Zergeca | 缺失；无隐藏服务/替代根域名的隔离仿真 |
| 端口/域名快速轮换 | Jackskid 每连接 60–84 端口随机、fast-flux 40–50 IP/域；Aisuru 多 C2 IP；MossadProxy 伪装游戏/DB 端口；Zergeca 多解析器 | Jackskid、Aisuru、MossadProxy | 部分：rendezvous 支持 32 endpoint/pin 与 expires；但由文件驱动、不能在线轮换，无 fast-flux/端口池抽象 |
| IRC / TG 控制 | Tsunami/Kaiten IRC 长尾；2026 出租模式通过 Telegram/Discord 招客（Pulsedive/Spamhaus 摘要）；未把 TG 当主 bot 控制面 | Kaiten、DDoS-for-hire 市场 | 部分：有最小 `ircbot` 模块；无 Telegram/Discord，也无“市场/租户”层 |
| P2P/DHT 节点发现 | Mozi、Hajime 用 DHT 自托管/签名 config；节点兼服务器；长期无维护仍存活 | Mozi、Hajime | 缺失；Tox（operator sidecar）不可等同；Mirai lab 无 DHT；P2P 仅防御研究/离线仿真 |
| 签名/可验证更新 | Mozi ECDSA384、Hajime 签名 config；Aisuru/Jackskid 的 C2 命令依赖共享对称 key，非每命令公钥签名 | Mozi、Hajime；对比 Aisuru | 已具备：Ed25519 签名 rendezvous/manifest、SHA-256；缺每代/每命令域分离和吊销自动化 |
| TLS 证书 pin / HTTPS 伪装 | Atomic 的 SPKI pin 强于公开可见的多数 IoT 家族；Kimwolf 用 BoringSSL + HTTPS/TLS，HTTP/2 洪水模仿浏览器指纹；Jackskid DoH 混入 HTTPS | Atomic、Kimwolf、Jackskid | 已具备 pin；缺“HTTPS 前端/JA4 画像管理”；DDoS 目前是 HTTP/1.1，不是 h2 |
| 反 VM/反调试/进程伪装 | Aisuru 检查 tcpdump/VM 字样并退出；Zergeca 杀分析/竞争进程；Jackskid 反 hypervisor 检查；Kimwolf 用 `netd_service`；NoaBot 隐藏进程名 | 多数现代家族 | 部分：`evasion` 有探测/伪装/时间戳/日志清理；默认关闭；没有“检测到分析环境即停手”的闭环规则 |
| 自更新/自愈/竞争清除 | systemd `Restart=always`、watchdog、cron、authorized_keys/suhelper、APK+ELF 互拉、杀对手、自删除/保留 `.so`；Nexcorium 自带 Web 分发 | Zergeca、RapperBot、Kimwolf、MossadProxy、Nexcorium、CondiBot | 部分：update 仅 staging、无自动替换；persist 有实验室选项；Mirai lab 有 killer，但主 Agent 未整合；无清理验证 |
| 供应链/第三方投毒 | Aisuru 借 Totolink 固件更新服务器；Kimwolf/BADBOX 2.0 依赖预装 SDK/固件；Mozi/Hajime 靠源码/二进制生态；Cecilio 等借泄露的 CatDDoS 源码；xz 是通用供应链样本 | Aisuru、Kimwolf、BADBOX、Pandora | 部分：制品签名强，但构建不可复现、无 SBOM；依赖的 tox/第三方快照需供应链审计 |
| 无文件/内存执行 | PyLoose memfd（非 botnet）；Atomic loader Linux memfd；Mirai 原始 bot 不落盘不必然；Zergeca 修改 UPX 后内存加载 | PyLoose、Atomic loader | 已具备（memfd/临时回退），但仅对打包产物，且不是默认路径 |
| 加密挖矿/代理变现 | Aisuru 代理指令、Kimwolf SOCKS5 relay、Pandora-CDN、NoaBot XMRig、Gayfemboy XMRig、RondoDox 挖矿 | Aisuru、Kimwolf、Pandora、NoaBot、Gayfemboy | 缺失：Atomic 是压测/后渗透框架，无 SOCKS5 relay/住宅代理或矿池模块；这限制了研究“通用节点池”的能力 |

### 5.2 多阶段 loader 与架构感知：不是“加个壳”

公开样本的典型形态可归纳为四层：

1. **初始触达**：Telnet/SSH 爆破、HTTP/SOAP 注入、暴露 Docker API、n8n 表达式、ADB、固件更新、预装 SDK/盗版 APP。
2. **引导脚本/stager**：`wget/ftpget/curl/tftp` 取 shell 脚本或直接执行；脚本 `chmod +x`、运行、删除；或只做 base64 解码、挂载远程 SMB；或与 C2 建会话后接收文件。
3. **架构适配与落盘/内存执行**：脚本按 `uname -m`/尝试执行选择；loader 读 ELF header（Mirai loader）；APK 包装 ELF（Kimwolf）；memfd（Atomic loader、PyLoose）；Mirai DLR 只在 wget/tftp 不可用时经 echo 回退。
4. **驻留与任务化**：systemd/cron/init/authorized_keys/suhelper/watchdog；之后才接收 DDoS/代理/挖矿/Shell 指令。

**演化方向**：① 把“传播”从 bot 里拿出去，改成单独的 loader/下载器；② 每个架构一份极小 payload，控制面与数据面分离；③ 通过修改 UPX/字符串加密/多层脚本降低静态签名命中；④ 多入口并发，哪一个成功都能落到同一 C2。Atomic 的构建矩阵和签名制品适合做这一层的实验基础设施，但现有 `packer` 只提供外层随机化，`artifacts` 只签固定 identity 字段，不能表达“父代、genotype、架构、标签、目标类型、构建指纹”。[EVO]

### 5.3 C2 的“去中心化”其实是多条独立通道

Mirai 2016 是单 C2/单 loader；现代生态则呈现五种平行通道：

1. **明文/自定义 TCP/UDP + 自定义加密**（Mirai 系、Gorilla、Condi）——成本低，易被端口/协议指纹化。
2. **DNS TXT/A 记录**（Aisuru gen2、Cecilio）——耐 IP 轮换，但 DNS 日志/被动 DNS 极易暴露；Aisuru 因此用 `.su` 等可疑 TLD 并改名换域。
3. **DoH 解析**（Jackskid、Zergeca）——把 C2 域名解析藏进 HTTPS；DoH 服务器成为高价值检测点，但对托管型 resolver 有隐私/加密边界。
4. **公共链数据**（ENS/Kimwolf）——内容存在链上，抗注册商查封；可用性依赖公共 RPC，RPC 域名/请求行为成为新指纹。MossadProxy 用 peer UDP 发现做补充。
5. **P2P/DHT**（Mozi、Hajime）——无中心解析；签名配置防第三方接管，但节点枚举和协议指纹可被测量；适合防守方长期观测，不易彻底查抄。

**核判断**：与其继续堆“单一 C2 的加密/证书 pin”，更值得补的是**多解析通道的抽象与安全仿真**——既能训练检测器（TXT/DoH/ENS/peer 发现分别长什么样），也能让红队在授权 lab 里验证“某条通道被切断后节点如何降级”。但默认必须关闭/回环，不应把这些公共链或 Tor 接入真实实验节点。

### 5.4 反蜜罐/反沙箱、自更新与签名

- **环境识别**：Aisuru 的 `tcpdump/wireshark/tshark/dumpcap` 与 QEMU/VMware 字符串检查是最低成本的“检测到分析就退出”；更成熟的做法（Jackskid 的 `virtio/vfio/virtblk` 检查、Kimwolf 伪装系统服务）把“是否沙箱”的判断和业务解耦。[S02][S05][S07]
- **反竞争**：Zergeca 的 `silivaccine`、CondiBot 的杀对手、MossadProxy 的 watchdog 说明同一设备是稀缺资源；防守方看到的“多个恶意进程互相杀”本身就是高置信信号。
- **签名与供应链**：Mozi/Hajime 用签名让第三方无法发伪造命令，是运营者提高控制的工具；xz CVE-2024-3094 则说明攻击者能从维护者信任、构建脚本和测试数据一层层藏进发行物，最终经 `liblzma` 进入 `sshd` 认证路径。它不是僵尸网络，不应被算作系列，但对 Atomic 的直接含义是：**签名只证明“谁签的”，不证明“构建过程干净/可复现”**。[S39]

### 5.5 xz CVE-2024-3094 的供应链课（不计入 botnet 数量）

- 公开 CVE 记录：恶意代码进入 xz 上游 tarball 5.6.0/5.6.1；复杂混淆使 liblzma 的构建过程从伪装的测试文件中提取预编译对象，并干扰 sshd 认证。[S39]
- 影响路径依赖 `sshd → libsystemd → liblzma` 的间接链接；不是所有发行版都受影响；CVSS 10.0，但利用者/最终目的未被正式确认。[S39]
- 对实验框架的映射（防御性）：① 构建只信可复现产物而非“来源看起来正常”；② 第三方二进制/预编译库和“测试夹具”同等审计；③ 签名/校验需绑定构建输入、工具链与源提交；④ 依赖更新与警告处置必须有责任人。Atomic 现有 `manifest.json + SHA-256 + Ed25519` 能保证分发完整性，但离线研究已指出构建脚本不自动签名、不可复现、无逐代元数据，这属于“工程供应链”的缺口而非密码学缺口。[EVO]

---

## 6. 攻防生态：执法、sinkhole 与检测/规避

### 6.1 执法与 disrupt 案例对照

| 时间 | 对象 | 行动/结果 | 长期效果与教训 |
|---|---|---|---|
| 2022-06 | **RSOCKS** | 美、德、荷、英联合 dismantle 其基础设施；被用于代理/恶意流量。[S41] | 代理 botnet 与 DDoS botnet 的边界本就模糊；拆基础设施能在短期中断租售，但设备侧未被清理 |
| 2023-08/09 | **Mozi** | 不是公开执法；网络内一条用原运营者私钥签名的 kill switch 消息停用部分节点并替换为无害版本。[S24] | 只能触达在线并收到消息的节点；2025 年仍有约 12,500/日感染、长期节点互持；P2P 无中心可打 |
| 2024-05-29 | **911 S5** | FBI/司法部等宣布 dismantle；超过 1,900 万被入侵 IP、190+ 国家；管理员王某被捕/起诉；受害者损失数十亿美元。[S40] | 最大住宅代理 botnet 之一；说明“预装/恶意 SDK + 代理转售”是可与 DDoS 并列的变现层；需求端不会消失，之后仍出现新代理网络 |
| 2025-06 | **BADBOX 2.0** | HUMAN/FBI/Google/Trend Micro/Shadowserver 等协作；Shadowserver sinkhole 后 >100 万台转向己方基础设施。[S33][S45] | 对预装供应链类 botnet，sinkhole/更新通道控制比找单个 C2 更有效；但设备仍可能被其他团伙再次利用 |
| 2025-06/08 | **RapperBot** | NICT 2025-06 对 C2 域 sinkhole；2025-08-06 DOJ 指控运营者 Ethan Foltz；C2 通信 2025-08-07 停止。[S11][S42] | 人被抓 + 基础设施被压制；节点池被 Aisuru 接手，总 DDoS 能力未长期下降 |
| 2025-11 | **Elysium botnet** | Operation Endgame 第三轮（11-10 至 11-13）处置 Rhadamanthys、VenomRAT、Elysium 基础设施；Europol/Eurojust 协调。[S46] | Elysium 公开资料少，可能做代理/反向代理基础设施；提醒 botnet 与信息窃取/RAT 的交付链高度耦合 |
| 2026-03-19 | **Aisuru / Kimwolf / Jackskid / Mossad** | 法院授权行动 disrupt C2；DOJ/Alaska 公告；Akamai 等厂商协助；Becker 等报道称德国 BKA、加拿大 RCMP 参与。[S10] | 一次打击四个品牌，但 Kimwolf v7 已加 ENS+Tor+本地代理；Jackskid 快速切 C2 和 ADB；P2P/ENS 令“查抄 C2”不再等于“杀死 botnet” |

**结论**：执法与 sinkhole 是**降低租用可用性、提高运营成本**的手段，不是根除；衡量效果应看“新变种出现时间、C2 迁移周期、节点池再利用率、攻击峰值恢复时间”，而不是公告当日是否离线。

### 6.2 检测面 × 信号 × 规避趋势

| 检测面 | 可观测信号 | 对应家族示例 | 运营者规避/迁移 | Atomic 可验证点 |
|---|---|---|---|---|
| 扫描/入口 | 源主机短时向大量目的地址的 23/2323/80/8080/8443/81/52869/37215/5555 发 SYN；每目标少量尝试；SYN 后不完成握手；HTTP/SOAP 注入路径重复 | Mirai、Gorilla、Satori、Condi、Aisuru loader、RondoDox | 降低速率/分时、用代理/loader 外部化、换端口（HTTPS/自定义）、只用 1day 不落指令特征 | Mirai lab 的 160 pps raw SYN；auto worker 的端口→插件顺序；可导出扫描速率/扇出做检测回归 |
| 投递/loader | shell → wget/tftp/curl → chmod → exec → rm；多架构文件短时依次试跑；URL 命名含 arch/设备类型；SMB 挂载 | Murdoc、Zergeca、RondoDox、Zerobot、AGoent | 改用 DoH/自定义协议、内存执行、去掉命令行痕迹；把下载放在独立服务器并频繁换域 | packer/loader 的文件流、memfd、更新 staging；可记录进程树与文件事件（需 EDR/审计，不在主 Agent） |
| 主机驻留 | systemd 新建/异常 `Restart=always`；cron 每小时恢复；`/etc/passwd`/`shadow` 改 UID 0；authorized_keys 被整体替换；OOM score 改 -1000；系统二进制被删/改名；多个恶意进程互杀 | Zergeca、RapperBot、Jackskid、CondiBot、MossadProxy、Kimwolf | 用系统进程名/路径；用 APK 系统服务伪装；只改内存/配置；avoid disk | `persist`、`evasion`、`linux_privesc_*` 的行为可作 purple-team 事件源 |
| 网络 C2 | 固定间隔小流量心跳；长连接；TLS 无 SNI/异常 SNI；JA3/JA4 与声称客户端不符；DNS TXT 高频；DoH 端点；OpenNIC 53 端口；ENS JSON-RPC；本地代理→onion | Aisuru、Jackskid、Kimwolf、Cecilio、Zergeca、MossadProxy | 改变心跳抖动；DoH/Tor；随机端口池；把 C2 放在 CDN/云托管；C2 加密/隧道；HTTPS 伪装 | 30s 心跳、jitter、TLS1.3+pin、rendezvous；目前没有 JA4/flow 导出和 DoH/ENS/Tor 实验通道 |
| 域名/DNS | 新注册域、`.su/.xyz/.top/.click` 等；TXT 记录承载二进数据；同一域多 A/快速轮换；非标准 OpenNIC 解析；DGA 短 N-gram 分布 | Aisuru、Cecilio、Zergeca、Jackskid | 不用 DGA，改用 TXT/DoH/ENS；硬编码多个备用域；fast-flux；用合法公共 RPC 流量掩护 | 无 DGA/DoH/ENS；rendezvous 文件是静态签名端点，适合做“合法基线”对照 |
| 代理/住宅网络 | Android TV 无观看时段持续上行；本机 5555/23075 连接；预装未知系统包；设备向公共 Ethereum RPC/DNS-over-TLS；同一出口异常多协议 | Kimwolf、MossadProxy、Pandora、BADBOX 2.0、Aisuru 代理模块 | 伪装系统服务；把代理嵌入正常 SDK；不以 DDoS 为主要流量；分布式低速 | Atomic 目前无代理 relay，因此无法提供此类流量样本；这是“检测研究缺口”而非必须实现的攻击能力 |
| DDoS 出站 | 短时多向量、随机目的端口、混合标志（SYN/ACK/RST/FIN）、UDP/GRE/ICMP、HTTP/2 流复用、浏览器指纹与流量行为不一致；单一 CPE 出站 >1 Tbps 的“住宅侧大流量” | Aisuru、Eleven11、Kimwolf v7、Gorilla、CondiBot | 地毯式轰炸、随机化端口/TCP flags、源地址伪造（部分）、HTTP/2 浏览器指纹伪装、复用住宅代理出口 | 现有 12 向量缺 ACK/RST/GRE/ICMP、HTTP/2/3、TLS 洪水、carpet 调度；无代理测试面 |

### 6.3 JA3/JA4、心跳与检测规则的设计要点

**TLS 指纹（JA3/JA4）。** JA3 是 2017 年 Salesforce 开源的 TLS ClientHello 指纹化方法；FoxIO 的 JA4+ 是其后续套件，扩展至 TLS/QUIC/SSH/HTTP2 等；Suricata 已原生支持 JA3/JA4 规则关键字（需在配置中启用指纹）。[S47][S48][S49] 对 Atomic/Mirai 生态的用法：

- **客户端维度**：同一恶意家族的不同版本常复用同一 Go/Android TLS 栈，JA4 可辅助把“看起来像浏览器的 HTTPS”与正常流量分开；但云托管 C2、CDN 前端、公共 RPC 会稀释差异。
- **服务端维度**：自签/短命证书 + 固定 pin + 非标准 ALPN 是 Atomic 现有特征；JA4S/JA4X 需与 JA3 一样按基线做“新出现/稀有性”评分，不应单特征定恶。
- **局限**：TLS 1.3 ECH、代理/CDN 终止、库版本升级、浏览器指数级多样性会削弱；JA3/JA4 只能作为网络侧一维信号，必须结合目的域、心跳节律、进程/设备资产。

**心跳/时序。** Atomic 默认 30s 心跳、空闲 90s；Mirai 原始 CNC 心跳较短而频繁；Aisuru 有独立的 netspeed/proxy 消息，Mozi 每天在 DHT 上找 config，Hajime 每日取配置。检测上，固定间隔的“小包来回 + 长连接保活”在家庭 IoT 中相对稀有；但运营者可用 jitter/随机化/业务流量混合。**有效做法**：对每个资产建“目的集合、周期、字节/包数、并发连接数”基线，异常评分而非单条静态阈值。

**NIDS 思路（示例，未在本实验环境编译验证）：**

```text
# 目的：发现被控 IoT 设备对 Telnet 端口的横向扫描扇出；阈值需按资产基线调。
alert tcp $HOME_NET any -> $HOME_NET [23,2323] (msg:"LAB Possible IoT Telnet fan-out"; flags:S; threshold: type both, track by_src, count 20, seconds 60; sid:9000001; rev:1;)
```

- DNS 侧：统计单位时间内同一客户端的 TXT 查询数、陌生域比例、DoH 端点连接、对 OpenNIC 服务器的 53/UDP 查询；对 `.su/.dyn/.oss/.geek` 等并非天然恶意，但可作为上下文加权。
- 代理/住宅侧：`localhost:23075`、`5555`、异常 SOCKS5 协商、设备在睡眠时段持续上行、公共 Ethereum RPC 的 JSON-RPC 主体（如 `eth_call` 读 ENS）在电视盒上出现，都是比“恶意 IP 列表”更耐轮换的线索。
- 进程/EDR：`/proc/<pid>/exe → /memfd:*`、对 `/proc/self/oom_score_adj` 写负值、删 `reboot`/`shutdown`、替换 `authorized_keys`、新建 `suhelper`/UID 0、异常 systemd/cron、`X-Hooked`/`X-Hacked-By` 头。注意不少是合法管理工具也会做的动作，需结合资产角色与进程树。
- 蜜罐：Telnet/SSH 中交互、假 ADB（5555）、假 HG532/Realtek SOAP、假 TBK `/device.rsp`、假 n8n 表达式端点、伪装的 ENS/RPC 和 DHT 节点可分别观察不同层级；部署位置决定能看到的是“扫描”还是“loader/ADB/控制”。
- sinkhole：拿到 C2 域后监控心跳与 IP 分布，但 DoH/ENS/Tor/P2P 会出现“域被接管但 bot 仍能找回 C2”的情况；需要联合 DNS、TLS、链上数据和边缘接管。

### 6.4 规避趋势（针对防守方）

1. **从“域名/单 C2”到“多通道、多解析器”**：DoH、TXT、ENS、Tor、peer discovery、fast-flux 分层备份；单点封禁失效。
2. **从“大而全 bot”到“外置传播 + 精简 bot”**：Aisuru、Kimwolf v7、Jackskid 最新构建都把扫描/利用/暴力破解移出主二进制，减少被检测面并提高可替换性；防守方必须同时看 loader/投递链，不能只抓 bot 样本。
3. **从“明显扫描”到“合法服务/代理/供应链”**：预装 SDK、固件更新、Docker API、n8n、ADB 都是合法服务的滥用，纯漏洞签名会错过初始入口。
4. **加密与协议伪装升级**：自定义 RC4/XTEA/ChaCha20 叠加，DoH/HTTPS/TLS，端口池伪装成游戏/数据库服务；L7 洪水（Kimwolf v7）用浏览器指纹降低流量侧识别率。
5. **反分析与反取证**：VM/调试器/抓包工具检测后退出；OOM 保护；`.so` 伪装、系统服务名、APK 系统包名；删 reboot/watchdog；互杀竞争家族；清日志/时间戳。
6. **变现多元化**：代理租售、P2P CDN、广告欺诈、挖矿与 DDoS 并行；只盯 DDoS 流量会漏掉 Kimwolf/BADBOX/Pandora/NoAba 这类“非峰值”滥用。

---

## 7. Atomic-Lab 当前实现对照

### 7.1 证据来源与口径

本节只静态读取了 `README.md`、`ANALYSIS.md` 及 `research/` 下五份报告，未重新运行 Go 测试或二进制。状态标记：✅ 已具备且文档/源码静态证据充分；🟡 部分具备或只覆盖窄场景；❌ 缺失/未在库内发现。对“已具备”的声明，仍以表中“验证范围”限定为准；本报告不把“曾编译通过”当作“运行已验证”。

### 7.2 能力矩阵（对照 2024–2026 前沿）

| 能力 | 状态 | 仓库事实（静态） | 前沿差距/对研究的影响 |
|---|---|---|---|
| 多架构 Agent/构建矩阵 | ✅/🟡 | README 与构建脚本声明 Windows x64、Linux 386/amd64/arm64/armv5/armv7、MIPS/MIPSle(core) 共 8 类目标、35 个产物；已有构建报告只对 Linux amd64 做了 VM 运行验证，其他架构未逐项运行。[README][EVO][ANALYSIS] | 覆盖面接近原始 Mirai，但 MIPS 仅 core；无 ARC/ARMv4/PPC/SH4/m68k；Go 体积大，不等于可在低闪存 IoT 落地 |
| 轻量 IoT 载荷/ABI 适配 | ❌ | 文档未发现独立 C 载荷或 DLR 接入主 C2；`agent-core-linux-amd64` 约 7.8 MB，全量约 12–13 MB；Mirai 实验栈仅作独立对照。[IOT][EVO] | Aisuru 6 架构、Zergeca Go、Kimwolf ARM ELF + APK 均说明需要按内存/ABI 选择；当前 Go agent 不适合老摄像头/路由器 |
| 主 C2 加密与认证 | ✅ | TLS 1.3、SPKI pin、ATM2 二进制帧（21 字节头）、HMAC challenge、enrollment、rate limit；Admin SSH 仅公钥 + RBAC/审计。[README] | 比多数野生产品强；但与“逐代 pin/证书轮换/每命令签名”仍有距离，且 pin 是手工注入配置 |
| 多 C2/failover | ✅ | Ed25519 签名的 expiring rendezvous bundle，最多 32 个 endpoint，每个自带 SPKI pin/priority；Agent 自动 failover + jitter。[README][EVO] | 覆盖“多个中心化 endpoint”；不含 DGA/DoH/TXT/ENS/Tor/P2P；bundle 更新非在线自动 |
| 签名制品/更新 | ✅/🟡 | `manifest.json` + SHA-256 + Ed25519；一次性短时下载 token；agent `update` 下载→验签→staging，不热替换。[README][EVO] | 完整性强；manifest 只签固定身份字段，不含 generation/parent/genotype；同 ID 覆盖；无自动轮换/吊销 CLI；无 SBOM/可复现构建 |
| 任务可靠性与租约 | ✅ | `task_assignments` + `task_lease_v1`，TASK_POLL/ACCEPT，离线重投，lease fencing、幂等去重、TTL/cancel、能力协商、Idempotency-Key。[README] | 工程质量高，是研究“行为可控节点”的底座；但任务历史不等于实验结果历史，需补结构化 outcome ledger |
| 自动传播 worker/作业 | ✅/🟡 | mTLS JSON-RPC、worker 租约/心跳、auto 模式 TCP 探活→协议推断→插件→可选 SSH/Telnet 投递；自动发现子网 `/24`。[README] | 端口→协议为静态映射；worker 未设置 OnlineCheck，成功口径止于 delivered；无全局自适应预算 |
| Autopilot 调度 | ✅/🟡 | 可选；若没有活跃 auto job 则按固定配置造一个；默认关闭、check_only=true；端口/插件/并发/CIDR 固定。[EVO] | 是“固定节拍调度器”，不是进化；同一时刻最多一个 auto job，无法并行比较多个 variant 臂 |
| 代际/谱系/适应度/bandit | ❌ | Go 源码检索无运行时代码命中 `generation/fitness/variant/bandit/thompson/ucb`；`botnet/families.go` 只是静态文本。[EVO] | 用户“自我变种/优化传播”核心缺口：没有可计算 fitness、没有代际归因、没有探索/利用 |
| 结果遥测与归因 | 🟡 | `/metrics` 仅按状态聚合；worker 结果最终落到 asset 当前状态/findings；Error 不长期保存；delivered→online 依赖 source_ip，在 QEMU user-mode NAT 下会全为回环，不能区分变种。[EVO] | 需逐次尝试记录、代际/变种标签、NAT 安全的回连关联、在线保持/存活时长；否则优化器学到的是测量噪声 |
| 全局限速/拥塞反馈 | ❌ | 仅每目标凭据 backoff/lockout，内存态、同 Engine 共享、默认零值不启用；API token bucket 只保护 C2 入站；worker 无全局 pacer。[EVO] | 需跨 job/worker 的 AIMD/预算/冷却与持久目标记忆；否则“优化传播”可能变成无约束放大 |
| 默认凭据与协议适配 | 🟡 | `default_pack.json` 68 条（Telnet 26、SSH 16、HTTP 22、FTP 4）；worker `-cred-pack` 只加载 SSH+Telnet 42 条并混在同一列表，不按目标协议过滤；零值策略=按序全试、无延迟/退避。[IOT][EVO] | 容易无效尝试/锁定；需按服务/厂商标识筛选，默认有上限、退避、jitter；HTTP 凭据目前没有 HTTP connector 承接 |
| SSH/Telnet 登录与投递 | ✅/🟡 | SSH 密码（TOFU host key）、Telnet 全 IAC 登录状态机；上传→远端 SHA-256 校验→nohup 启动→失败清理；有范围白名单。[README] | 是强项；但没有 Telnet/SSH 之外会话（如 HTTP 管理面），且 worker 默认策略不安全；未见运行时架构校验 |
| IoT HTTP/SOAP 漏洞面 | ❌/🟡 | 17 个插件中仅 2 个 IoT：TBK DVR CVE-2024-3721、D-Link DIR-823X CVE-2025-29635；二者 `Check` 永远 `Vulnerable=false`，`Exploit` 返回 `check_only` 且不投递；无 HTTP/SOAP/HNAP/TR-064 基元与 HTTP connector。[IOT][LINUX] | 2024–2026 增量最大的 IoT 面（HG532、Realtek、GPON、MVPower、TBK、AX21、DVR 等）几乎空白；应复用现有插件/Executor 架构补 |
| Linux/Web 远程 RCE | 🟡 | 17 个注册插件中 9 个有真实网络执行路径（+1 虚构 fixture）：Shellshock、Apache 2.4.49/50、Struts2 S2-045、Drupalgeddon2、Redis 未授权、Docker API、Redis Lua CVE-2022-0543、Webmin CVE-2019-15107、vsftpd 2.3.4；Log4Shell 仅 callback、Ghostcat 仅读、regreSSHion 仅 banner、React2Shell/XWiki check-only。[LINUX] | 入口偏旧；2024–2026 在野的 n8n CVE-2025-68613、Tomcat CVE-2025-24813、React2Shell CVE-2025-55182、rsync CVE-2024-12084 等未覆盖/未利用；Gafgyt/Mirai/RondoDox/Zerobot 正用这些入口 |
| Linux 本地提权 | 🟡 | catalog 14 条：3 个内置真实 harness（Dirty Pipe、PwnKit、sudo -u#-1），6 个仅元数据/eligibility 门控，4 个远程服务+1 个供应链仅检测；额外候选提示 Dirty COW/CVE-2019-13272/CVE-2021-3156；2025–2026 11 项全部缺失。[LINUX] | 有良好门控骨架；缺 Baron Samedit 正式 harness、2025–2026 page-cache/USerns/nf_tables 新项；适合作为“拿 shell 后”的纵深验证 |
| 持久化/规避/自更新 | 🟡 | `persist` 有 Windows 启动项/Linux shell init/systemd user unit；`evasion` 有探测、进程名/argv 伪装、时间戳、日志清理；`update` 只 staging。全部 opt-in/默认关闭或显式使能。[README][EVO] | 与 Zergeca/RapperBot/Kimwolf/MossadProxy 的“自动恢复/互补/反竞争/热更新”差距大；但这些能力应保持隔离、可清理、可观测，不进自动奖励闭环 |
| 竞争清除/反再感染 | 🟡 | 主 C2 未见；独立 Mirai 实验版有 `killer`、可编译 `KILLER_REBIND_SSH`，默认回环/隔离；与主栈未接通。[IOT] | 可作独立检测夹具；不应把杀进程/占端口并入主 Agent 自动演化 |
| DDoS/L7 能力 | 🟡/✅ | `stress.RunVector` 12 规范向量 + 2 别名：http、udp、tcp、slowloris、slowpost、syn、dnsq、teamspeak、raknet、raknet-handshake、openvpn、vse；HTTTP 仅 HTTP/1.1，无 h2/h3、无 TLS 握手洪水；Linux raw SYN 用真实源、非伪造；不反射。[DDOSV][DDOSA] | 对照 Kimwolf v7（HTTP/2+浏览器指纹）、Aisuru（GRE/ACK/TFO/carpet）、CondiBot 32 handler：缺 L2/L3 标志组合、GRE/ICMP、QUIC/h2、应用层登录协议、地毯式/端口喷淋；RateLimit 默认 0 |
| SOCKS5/住宅代理/挖矿变现 | ❌ | 主框架未发现通用 SOCKS5 relay、代理租售或矿池模块；Tox 为运营通信，不是受害者节点变现。[ANALYSIS][README] | Kimwolf/Aisuru/Pandora/NoaBot 的相当部分“价值”在 DDoS 之外；若要研究完整节点经济，需要独立、隔离的仿真模块，而非把真实设备变代理 |
| 观测/检测联动 | 🟡 | `scripts/detect-bench.ps1` 是离线检测基准（外部 capa/yara 可选）；`evasion` 有环境探测；无 JA3/JA4、流量基线、honeypot 反馈、端到端实验导出。[README][EVO] | 缺“从攻击模拟生成可验证检测信号”的闭环；这是让实验室产出对防御有用的关键，也是避免只优化攻击成功率的约束 |
| 范围/安全治理 | 🟡 | 有 fail-closed `lab.allowed_cidrs`、protected IPs、opt-in 开关、审批/审计、API 限流；但 worker 默认零值凭据策略可无限尝试；`attack` task 用 payload 的 allowed_cidrs 自证，C2 创建路径未强制与 `cfg.Lab` 对齐；stress RateLimit 默认 0。[EVO][DDOSV][DDOSA] | 对真实运行/自我优化而言是首要硬化项：服务端策略必须覆盖所有任务类型（尤其 DDoS/传播），默认值应安全，目标范围/速率/并发应有硬预算 |
| 供应链/构建完整性 | 🟡 | 制品 Ed25519/SHA-256、下载一次性 token、worker mTLS、vault AES-GCM 属强项；但构建脚本是通用交叉编译包装器，不自动重签/写 manifest/白名单/缓存键；enrollment token 内嵌在 bootstrapped 制品；不可复现、无 SBOM。[EVO][ANALYSIS] | 对照 xz 与 Aisuru 固件更新链：应把“可复现构建 + SBOM + 每代短 TTL 凭据 + 吊销/轮换”作为实验平台自身的安全基线 |
| 检测/验证基准 | 🟡 | `detect-bench.ps1`、Go 单测/mock 等已有；文档承认真实漏洞 VM 运行验证仍在进行；Mirai/loader 测试默认回环；`ANALYSIS.md` 说运行由主代理在隔离 VM 验证。[README][ANALYSIS][IOT] | 缺跨架构的运行验收矩阵和“攻防双签”用例：每个新变种除成功率外，还记录被检测时间、信号类型、误报率 |

### 7.3 三个“强项”值得保留

1. **工程可信度**：任务租约、幂等、能力协商、fail-closed Scope、Ed25519 制品、mTLS worker、Admin SSH 公钥 + RBAC/audit，这些在公开野生 botnet 里通常反而是弱项；它们可以成为“可重复、可审计实验”的差异化底座。[README][EVO]
2. **较宽的基础向量**：已具备 SSH/Telnet、HTTP/多协议压测、Redis/Docker 等真实执行面，覆盖了多数 2014–2023 的服务器入口；不需要从零写传播框架。[README][LINUX][DDOSA]
3. **已有清晰的差距地图**：五份研究已分别指出插件覆盖、Linux LPE、IoT 传播面、进化控制器、DDoS 向量缺口；本报告的作用是把它们与 2024–2026 外部证据重新对齐，而不是重复造轮子。

### 7.4 三个“结构性短板”

- **数据面**：没有以“尝试”粒度保存传播实验的结果、成本、被检测情况，也没有把 online 持久性接入奖励；所以即使编了 variant，也无法进行可信比较。[EVO]
- **场景面**：IoT 漏洞利用停留在两个只读占位插件；主流野生入口（HTTP/SOAP 注入、DVR/CCTV、GPON、Realtek、AX21、n8n）没有可执行 harness 与投递 Executor。[IOT][LINUX]
- **安全边界**：现有白名单保护对“正常作业”有效，但对“新扩展的 DDoS/自适应 loop”未形成服务端统一硬约束；`attackTask` 的 Scope 自证和 RateLimit 默认 0 是两个被已有调研点名的风险。[DDOSV][DDOSA]

---

## 8. 下一步：Top 10 最值得补齐的能力（按价值 × 难度 × 依赖）

价值/难度均为 1–5（5 最高/最难）；工日是基于已有调研的**粗估**，用于排序，不是承诺。P0 = 不做就会让自我变种/扩展失真或越界；P1 = 直接提升实验价值；P2 = 研究性。

| 排名 | 能力 | 价值 | 难度 | 依赖 | 粗估 | 级别 |
|---:|---|---:|---:|---|---:|---|
| 1 | 服务端统一策略 + 跨 job/worker 全局传播 Governor | 5 | 2 | 现有 Scope/CredentialPolicy/Worker | 3–5 人日 | P0 |
| 2 | 不可变代际制品、谱系 manifest 与 NAT 安全的变种归因 | 5 | 3 | 现有 artifacts/rendezvous/agent labels | 5–8 人日 | P0 |
| 3 | 结果账本 + 受约束的 Thompson/UCB 闭环（dry-run 先行） | 5 | 4 | #1 #2 | 7–12 人日 | P0/P1 |
| 4 | IoT HTTP/SOAP/SOAP-over-HTTP 基元 + 6 个高价值命令注入插件与 HTTP Executor | 5 | 3 | 现有 ExploitPlugin/Executor | 8–15 人日 | P0 |
| 5 | 2024–2026 在野 Web/Linux RCE 升级批次（React2Shell、XWiki、n8n、Tomcat、rsync） | 5 | 3 | #4 的 HTTP 基元/新协议 Executor | 8–15 人日 | P0/P1 |
| 6 | 轻量 C/静态 ELF 实验载荷与架构/ABI 选择（含 MIPS/ARMv5 优先） | 4 | 5 | 交叉工具链、制品/验证矩阵 | 15–30 人日 | P1 |
| 7 | 观测与检测双胞胎：结果时间线、流特征、JA4、NIDS/honeypot 基线 | 4 | 3 | #2、抓包/流量传感器 | 5–10 人日 | P1 |
| 8 | 多通道解析实验室：DNS TXT/DoH/ENS/Tor/peer discovery 的隔离仿真与降级测试 | 4 | 4 | #1 #7、独立测试网 | 7–12 人日 | P1/P2 |
| 9 | 构建/制品供应链硬化：可复现构建、SBOM、逐代凭据、吊销与轮换 CLI | 4 | 2 | 现有 Ed25519/mTLS/vault | 4–8 人日 | P0/P1 |
| 10 | IoT 持久化/自愈/反竞争行为的可观测实验夹具（默认隔离、强制清理） | 3 | 3 | #4、VM 快照/自动回滚 | 5–10 人日 | P2 |

### 8.1 Top 1–3：先把“进化”做成可信测量，而不是更多随机化

**#1 服务端统一策略 + 全局 Governor（P0）**

- 现状证据：`attackTask` 用任务 payload 自带的 `allowed_cidrs/protected_ips` 构造 Scope，C2 创建路径未强制与 `cfg.Lab` 对齐；stress `RateLimit=0` 表示不限；worker 凭据策略零值=按序全试、无延迟/退避。[DDOSV][DDOSA][EVO]
- 建议：C2 在持久化 job 之前，对所有 `propagation/credential/exploit/attack/auto` 任务统一校验服务端 Scope；引入跨 worker 的预算服务（令牌桶/AIMD/并发/pps/尝试数/时长/目的数量），默认安全值；按目标角色/协议限速、持久化 lockout/cooldown；把命中蜜罐/异常锁定/高错误率作为控制信号。
- 验收：无 Scope 或缺字段必须拒绝；worker 无法用 payload 扩大授权；任意 job 消耗的预算可在 C2 审计；默认配置下单目标尝试数/速率有硬上限；取消 job 后 5 秒内 worker 停止新尝试。

**#2 不可变代际制品、谱系 manifest 与归因（P0）**

- 现状证据：artifacts 只签 ID/Version/GOOS/GOARCH/Filename/SHA256/Size/Signature；同 ID 覆盖；无 generation/parent/config；labels 未写入/未在 API 返回；online 归因靠 source_ip，在 NAT 下失效。[EVO]
- 建议：新建独立的 variant manifest（域分离签名），至少含 variant_id、generation、parent_id、source commit/toolchain、GOOS/GOARCH/ABI/tags、endpoint_bundle_digest、enrollment_id（不含明文 token）、build_time、content_sha256、packer 参数摘要；制品不可变追加；每次构建自动 SHA-256+Ed25519+入库；Agent 上线携带由签名 enrollment/变种绑定的随机 label，C2 记录 registration nonce；在线判定用“签名 token 回连”而非来源 IP。
- 验收：同一 ID 二次写入拒绝；篡改任一字段验签失败；一个变种失败/泄露可吊销对应 enrollment，不影响其他代；NAT 下仍能把 online 事件归到唯一 variant；保留至少 3 代可回滚。

**#3 结果账本 + 受约束的闭环优化（P0/P1）**

- 现状证据：Autopilot 固定配置、无历史/成功率读取；`delivered` 不等 `online`；旧 Error 不长期保存，无法算每臂延迟/失败分布。[EVO]
- 建议：独立 SQLite/append-only ledger 记录 attempt、target_class、plugin、port、cred_class、variant、时间、结果、失败类型、是否在线、首连延迟、保持时长、被检测/封禁信号；明确 fitness（分层：交付→上线→留存，另加约束项）；先 dry-run/shadow，验证归因与样本量后再控制 1 个参数（插件子集或端口），Thompson/UCB + 固定 baseline + 滑动窗口；不要先动源码/二进制 patch。
- 验收：每个 reward 可追溯到原始 attempt；同一 variant 的 online 数可重算；至少 30 次/臂才参与选择或只输出置信区间；baseline 永不归零；控制器停用后所有参数回到配置默认。

### 8.2 Top 4–5：补 2024–2026 最值得的攻击面

**#4 IoT HTTP/SOAP 基元 + 六个高价值命令注入插件（P0）**

已有调研列出的 P0 顺序与本报告外部证据一致：[IOT][LINUX]

1. 通用 `HTTPRequest/HTTPSOAP/HNAP` 基元、同源限制/超时/限长/重定向策略、`HTTPCommandExecutor`（解析 marker 输出）与上传/投递接入。
2. 华为 HG532 `CVE-2017-17215`：Satori、Aisuru、HailBot、Murdoc、Zerobot 等跨多年反复使用，是最高复用价值。
3. Realtek SDK miniigd `CVE-2014-8361`：Satori/Mozi/Gafgyt 长尾，SOAP 参数注入，同一基元。
4. GPON `CVE-2018-10561/10562`：认证绕过 + 命令注入两阶段，Satori/Omni/Mozi 已武器化。
5. MVPower/JAWS DVR `CVE-2016-20016`：`/shell` 未认证 root 执行，实现成本低。
6. TBK DVR `CVE-2024-3721`：把已有只读候选探测升级为受控 Exploit + HTTP Executor；2024–2026 至少被 Murdoc 邻近活动、RondoDox、Nexcorium 等继续利用。
7. D-Link DSL-2750B `CVE-2016-20017`（或 D-Link DIR-823X `CVE-2025-29635` 在补齐认证会话后）：长尾/近期 KEV 与 Mirai 活动；先选 DSL-2750B 因为未认证、易 mock。

验收：每个插件必须有 mock 正常/漏洞/补丁三态；Check 非破坏、默认不 Exploit；Exploit 仅在 Check 命中且 job 允许时运行；返回可用 Executor；投递经现有 SHA-256 校验；所有测试在 loopback/隔离 VM，不触真实设备。

**#5 Linux/Web RCE 升级批次（P0/P1）**

外部证据驱动的优先级：
- `V-27 React2Shell (CVE-2025-55182)` 从 check-only 升级为受控 harness：CVSS 10 级 RCE，VulnCheck 2026 报告称 Gafgyt、Mirai、RondoDox 与未归属活动均利用；仓库已有安全侧信道，只差执行链与 HTTP Executor。[LINUX]
- 新增 `n8n CVE-2025-68613`：Zerobot 在 2026-01 蜜罐观测中利用（Tenda AC1206 + n8n 双入口）；这代表“CI/自动化平台作为 IoT 邻接面”，且检测/实验都在 HTTP/JSON 层。[S34]
- `V-28 XWiki CVE-2025-24893` 从 check-only 升级：未认证 guest RCE，Java/Linux 部署常见。
- 新增 Tomcat `CVE-2025-24813`（Partial PUT → session 反序列化，需条件与实验室确认）、rsync `CVE-2024-12084`（daemon 堆溢出，需二进制协议 Executor；投入较大，可后置）。
- 保持 `regreSSHion CVE-2024-6387` 为只读检测/版本门控：竞态、低可靠性、自动利用收益低；这与已有调研一致。[LINUX]

验收：每条至少有版本/配置门控、只读 Check、受控 Exploit、隔离 VM 镜像与回放记录；不得在非授权网络做指纹/利用。

### 8.3 Top 6–10：架构、观测与长期研究

**#6 轻量 C/静态 ELF 实验载荷与 ABI 选择（P1）**

- 不把 Go 全量 agent 硬塞进 8–64 MB 闪存的设备。可设计一个**仅用于 lab/检测夹具**的 C99 参考载荷：只做注册、心跳、接收压测/文件投递命令，编译为静态 musl/uClibc，多架构构建；与主 C2 的 TLS/ATM2 协议通过独立网关兼容，或先只在 Mirai 实验栈中验证。
- 目标：先 ARMv5、MIPS/MIPSle、ARMv7、AArch64；再评估 ARC/PPC/SH4。加入 ELF header/ABI 探测（e_machine、端序、硬浮/软浮、glibc/musl/uClibc、内核版本），修掉 Mirai loader 把 AArch64→arm、x86_64→x86 的旧映射错误。[IOT]
- 这是最高难度项：交叉工具链、不同 libc、内核/ABI 兼容性、体积/稳定性都要逐架构运行验证；不要先纳入自动奖励，先做“可构建+可检测+可清理”的验证矩阵。

**#7 观测与检测双胞胎（P1）**

- 给每个实验 job 导出：每目标时间线（attempt→login→deliver→online）、每 variant 的流量/心跳/JA4/ALPN/SNI/包长分布、扫描扇出、持久化事件、被阻断/被检测信号；独立于 C2 的只读采集（pcap/flow/host audit）。
- 建立离线规则/模型基线：Suricata JA3/JA4 与 flow 阈值、DNS 新域/TXT/DoH 统计、蜜罐命中、EDR 规则（memfd、systemd/cron、authorized_keys、OOM 负值、reboot 二进制缺失、异常 APK/系统服务）；记录误报/检测时间。
- 用这些特征作为进化优化的**约束**（检测暴露度/噪声不能无限上升），而不是教运营者规避。

**#8 多通道解析实验室（P1/P2）**

- 为 DNS TXT、DoH、ENS 文本、Tor onion、peer UDP 发现各写一个**隔离 mock 解析器/服务**，不在默认配置连接公网；用本地链/测试网 IP 模拟“主通道被切→备用通道接管→延迟/失败”，验证检测与降级行为。
- 仍保留现有签名 rendezvous 作为主路径；每代 endpoint/pin 可改，并提供 `revoke-enrollment`/`rotate-endpoint` 的审计 CLI；不要为了仿真把真实公共 RPC/ENS 写入实验节点。

**#9 构建/制品供应链硬化（P0/P1）**

- 可复现构建（固定工具链/依赖/时间戳/路径），SBOM（Go modules + C 依赖 + 交叉库），构建产物自动签名+不可变入库+发布记录；每代 enrollment token 短 TTL、低 max_uses、不在日志/文档出现；增加吊销/轮换命令；pin 与证书轮换的兼容性测试。
- 检查第三方依赖（Tox/toxcore、Mirai 快照、C 工具链）来源与可复现性；xz 说明“上游源码可信”不覆盖构建过程。

**#10 IoT 持久化/自愈/反竞争实验夹具（P2）**

- 在一次性 VM/镜像中建立可观测的 systemd/cron/init/watchdog/authorized_keys/suhelper/互补 APK+ELF 行为夹具，验证 EDR/主机审计规则、清理手册与自动回滚；默认绝不并入主 C2、绝不自动重装、绝不杀真实进程之外的宿主进程。
- 重点不是增加攻击力，而是让防御方能复现 Zergeca 式 `Restart=always`、RapperBot 式 SSH 后门、Kimwolf/Mossad 式互持久化、CondiBot 式禁用重启等行为的检测与清除。

### 8.4 不建议现在做的事

- **不要先做源码级多态/LLM 生成变种**：Atomic 的 packer 已有随机 salt/pad/tail，但 Go 源码/指令级变异会破坏签名校验、跨架构和 ABI；且无可靠 ground truth 评估“免杀”，容易制造虚假自信。[EVO]
- **不要把真实公共 ENS/Tor/RPC 接入正在运行的实验节点**；这会引入不可控外联与取证污染。只做隔离仿真。
- **不要用“总交付数”做 fitness**：它混淆登录成功、上传成功、上线成功与长期存活；现有 worker 未设 OnlineCheck，这个指标会系统性误导。[EVO]
- **不要把 regreSSHion 这类不可靠竞态漏洞作为自动传播优先项**；把时间花在 HTTP/SOAP 与高置信 Nday 上。[LINUX]
- **不要把 LockBit、PyLoose、c0ldmove 等混入 botnet 计数**；报告口径一乱，生态对比与优先级就失真。

---

## 9. 面向检测/防守方的优先观察清单

1. **住宅代理出口上的 Android TV 异常**：本机 5555/23075、未知系统包、Ethereum RPC、`.onion`、DoT；优先于只看公网扫描。
2. **IoT 旧接口的“2024+ 仍在用”**：HG532 37215、Realtek 52869、GPON 8080、TBK DVR、TP-Link AX21；把这些加入 NIDS/蜜罐，而不是只等新 CVE。
3. **HTTP/SOAP 注入参数的命令回显/下载链**：`wget|curl|tftp` + `chmod` + `exec` + 清理；ELD/EDR 关联 shell 子进程。
4. **持久化痕迹**：新 systemd unit（尤其 `Restart=always`）、异常 cron、authorized_keys 整体替换、UID 0 新用户、`oom_score_adj=-1000`、reboot/shutdown 二进制消失、watchdog 操纵。
5. **DNS/控制面**：新注册 `.su/.xyz/.top/.click`、TXT 查询、OpenNIC 非标准解析、DoH 端点集中、公共 ENS RPC 出现在非 Web3 设备上。
6. **出站 DDoS 形态**：直接型多协议（UDP/TCP/GRE/ACK/RST/ICMP）、多端口喷淋、TCP 标志随机化、HTTP/2 浏览器指纹却不具备正常浏览行为；不要只等反射型放大。
7. **供应链**：未认证 AOSP 设备预装 SDK、固件更新域名/签名异常、到货设备默认开 ADB、设备出厂即主动外联代理；采购与准入检测比终端杀软更早。

---

## 10. 结论（给 Atomic-Lab 的一页话）

2024–2026 的领先家族已经不再是“拿 Mirai 源码改几个 CVE 的 DDoS 脚本”：Aisuru/Kimwolf/Jackskid/Mossad 把**外置 loader、供应链/代理入口、多通道加密 C2、代理变现与自愈/反竞争**组合成了可持续运营的平台。[S02][S05][S07] 与此同时，Gorilla 的论文提醒：长期的商业成功来自**两阶段工程迭代、对旧版本的复盘、稳定的 C2/客户运营**，而不是玄学风味的自动变异。[S15]

Atomic-Lab 的静态底座（签名制品、TLS pin、任务租约、多架构 Go、17 个插件、12 个压测向量）足以支撑更高级的实验，但当前更接近“强力的自动化传播/压测工具”，还不是“可度量、可约束、可审计的进化研究平台”。[README][EVO] 下一步的杠杆顺序是：**先把服务端范围/速率/结果归因做硬（#1/#2），再做受约束的闭环优化（#3）；同时用两个高价值波次补场景（#4 IoT 命令注入、#5 2024–2026 在野 Linux/Web RCE）；随后用轻量跨 ABI 载荷（#6）和观测双胞胎（#7）把实验做成能产出防御洞察的公共品。**

如果只能做五件事：**① 服务端统一 Scope + 全局 Governor；② 代际谱系 + 结果账本 + NAT 安全归因；③ IoT HTTP/SOAP + HG532/Realtek/GPON/MVPower/TBK/AX21；④ React2Shell/XWiki/n8n/Tomcat/rsync 的受控升级；⑤ 轻量跨 ABI 实验载荷 + 架构选择。** 这五项直接对应用户最关心的“自我变种/优化传播、Linux 主流漏洞、IoT 方向”，且都能在前述隔离 VM/mock 环境中逐步验收。

---

## 11. 公开来源（按编号）

> 下列链接为调研时访问或检索到的公开 URL；部分站点对抓取有 403/超时，正文已按证据等级标注。未列出任何实验室 token、口令或私有证书。

- **[S01]** Antonakakis et al., *Understanding the Mirai Botnet*, USENIX Security 2017. https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis
- **[S02]** QiAnXin XLab, *The Most Powerful Ever? Inside the 11.5Tbps-Scale Mega Botnet AISURU*, 2025-09-15. https://blog.xlab.qianxin.com/super-large-scale-botnet-aisuru-en/
- **[S03]** Cloudflare, *DDoS threat report for 2025 Q3 — including Aisuru, the apex of botnets*, 2025-12. https://blog.cloudflare.com/ddos-threat-report-2025-q3/
- **[S04]** Cloudflare, *2025 Q4 DDoS threat report: A record-setting 31.4 Tbps attack caps a year of massive DDoS assaults*. https://blog.cloudflare.com/ddos-threat-report-2025-q4/
- **[S05]** Nokia Deepfield ERT, *Shared code, shared secrets: tracing four DDoS botnets to one ecosystem*, 2026-03-20. https://raw.githubusercontent.com/deepfield/public-research/2b508f3980b0e5acfa2bb7594f0f580107ade149/reports/2026-03-20-aisuru-ecosystem.md
- **[S06]** Nokia Deepfield ERT & Comcast CTRL, *Reverse-engineering Jackskid: from bare-bones Mirai fork to persistent TV box botnet*, 2026-03-24. https://github.com/deepfield/public-research/tree/main/jackskid （README/`report.md`）；首报 Foresiet, 2025-11: https://foresiet.com/blog/mirai-botnet-jackskid-resurgence-nov-2025-iot-threats/
- **[S07]** Palo Alto Unit 42, *Kimwolf v7: An Evolution of the Kimwolf Botnet*, 2026-08-11. https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/
- **[S08]** ThaiCERT（转述 QiAnXin XLab/The Hacker News）, *New “Kimwolf” Botnet Enslaves Over 1.8 Million Android TVs...*, 2025-12-19. https://www.thaicert.or.th/en/2025/12/19/new-kimwolf-botnet-enslaves-over-1-8-million-android-tvs-launching-massive-global-ddos-attacks/
- **[S09]** ThaiCERT, *Kimwolf Botnet Emerges as a Major Threat, Infecting Over 2 Million Android TV Boxes*, 2026-01-16. https://www.thaicert.or.th/en/2026/01/16/kimwolf-botnet-emerges-as-a-major-threat-infecting-over-2-million-android-tv-boxes/
- **[S10]** U.S. DOJ/USAO Alaska, *Authorities disrupt world’s largest IoT DDoS botnets responsible for record breaking attacks targeting victims worldwide*, updated 2026-03-19. https://www.justice.gov/usao-ak/pr/authorities-disrupt-worlds-largest-iot-ddos-botnets-responsible-record-breaking-attacks
- **[S11]** U.S. DOJ/USAO Alaska, *Oregon man charged with administering “Rapper Bot” DDoS-for-hire botnet*, 2025-08. https://www.justice.gov/usao-ak/pr/oregon-man-charged-administering-rapper-bot-ddos-hire-botnet
- **[S12]** Fortinet FortiGuard Labs, *So RapperBot, What Ya Bruting For?*, 2022-08-03. https://www.fortinet.com/blog/threat-research/rapperbot-malware-discovery
- **[S13]** 安天 CERT, *攻击 DeepSeek 的相关僵尸网络样本分析*, 2025-02-05. https://www.antiy.cn/research/notice&report/research_report/RapperBotandHailBot_Analysis_202502.html
- **[S14]** 安天 CERT, *攻击 DeepSeek 的僵尸网络 HailBot 的三个变种分析*, 2025-02-08. https://www.antiy.cn/research/notice&report/research_report/HailBot_Analysis_202502.html
- **[S15]** Weyns et al., *From Mirai to Gorilla: Deep Dive into a Long-Lasting DDoS-for-Hire Botnet*, USENIX Security 2026. https://www.usenix.org/conference/usenixsecurity26/presentation/weyns
- **[S16]** NJCCIC, *GorillaBot Pounds Its Chest After Unleashing Over 300,000 DDoS Attacks*, 2024-10. https://www.cyber.nj.gov/Home/Components/News/News/1476/214
- **[S17]** QiAnXin XLab, *New Threat: A Deep Dive Into the Zergeca Botnet*, 2024-06-19. https://blog.xlab.qianxin.com/a-deep-dive-into-the-zergeca-botnet/
- **[S18]** Qualys Threat Research Unit, *Mass Campaign of Murdoc Botnet Mirai: A New Variant of Corona Mirai*, 2025-01-21/22. https://blog.qualys.com/vulnerabilities-threat-research/2025/01/21/mass-campaign-of-murdoc-botnet-mirai-a-new-variant-of-corona-mirai
- **[S19]** Fortinet FortiGuard Labs, *Botnets Continue Exploiting CVE-2023-1389 for Wide-Scale Spread*, 2024-04-16（含 Condi、Gafgyt、Moobot、Miori、AGoent、Mirai）. https://www.fortinet.com/blog/threat-research/botnets-continue-exploiting-cve-2023-1389-for-wide-scale-spread
- **[S20]** Eclypsium, *New Malware Highlights Increased Systematic Targeting of Network Infrastructure*, 2026-03（CondiBot + Monaco）. https://eclypsium.com/blog/condibot-monaco-malware-network-infrastructure/ ；同名月度威胁情报 PDF: https://eclypsium.com/wp-content/uploads/Eclypsium-Device-Threat-Intel-March-2026.pdf
- **[S21]** Fortinet FortiGuard Labs（经 ThaiCERT 转述）, *Nexcorium Mirai Variant Exploits TBK DVR Vulnerability to Spread and Launch DDoS Attacks*, 2026-04-20. https://www.thaicert.or.th/en/2026/04/20/nexcorium-mirai-variant-exploits-tbk-dvr-vulnerability-to-spread-and-launch-ddos-attacks/
- **[S22]** Fortinet FortiGuard Labs, *The Resurgence of IoT Malware: Inside the Mirai-Based Botnet Campaign*（Gayfemboy）, 2025-08. https://www.fortinet.com/blog/threat-research/iot-malware-gayfemboy-mirai-based-botnet-campaign
- **[S23]** QiAnXin XLab, *Gayfemboy: A Botnet Deliver Through a Four-Faith Industrial Router 0-day Exploit*, 2025-01. https://blog.xlab.qianxin.com/gayfemboy-en/
- **[S24]** LACNIC CSIRT（Guillermo Pereyra）, *Mozi: The Botnet That Was Shut Down in 2023 but Continues to Infect Devices*, 2026-12-02. https://blog.lacnic.net/en/mozi-botnet/
- **[S25]** 360 Netlab, *P2P Botnet: Mozi Analysis Report*. https://blog.netlab.360.com/p2p-botnet-mozi/
- **[S26]** Kaspersky Lab, *Hajime: Analysis of a decentralized internet worm for IoT devices*, 2017. https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2017/04/20080346/hajime.pdf
- **[S27]** Herwig et al., *Hajime: Analysis of a decentralized internet worm for IoT devices* / NDSS 2019 相关资料. https://www.cs.umd.edu/~ricro/research/publications/ndss19_hajime.pdf
- **[S28]** Akamai, *NoaBot: Mirai-based botnet with crypto-mining and SSH spreading*, 2024（及 2024-12 活动更新）. https://www.akamai.com/blog/security-research/mirai-based-noabot-crypto-mining
- **[S29]** AT&T Alien Labs/LevelBlue, *Rapidly evolving IoT malware EnemyBot now targeting Content Management System servers and Android*, 2022-05-26. https://www.levelblue.com/blogs/spiderlabs-blog/rapidly-evolving-iot-malware-enemybot-now-targeting-content-management-system-servers
- **[S30]** Wiz Threat Research, *PyLoose: Python-based fileless malware targets cloud workloads to deliver cryptominer*, 2023-07-11. https://www.wiz.io/blog/pyloose-first-python-based-fileless-attack-on-cloud-workloads
- **[S31]** Doctor Web, *Pandora’s box is now open: the well-known Mirai trojan arrives in a new disguise to Android-based TV sets and TV boxes*, 2023-09-06. https://news.drweb.com/show/?i=14743&lng=en&c=5
- **[S32]** QiAnXin XLab, *Bigpanzi Exposed: The Hidden Cyber Threat Behind Your Set-Top Box* / *笼罩在机顶盒上空的阴影*. https://blog.xlab.qianxin.com/bigpanzi-exposed-hidden-cyber-threat-behind-your-stb/ ；中文版 https://blog.xlab.qianxin.com/unveiling-the-mystery-of-bigpanzi/
- **[S33]** HUMAN Security, *Satori Perspectives: BADBOX 2.0 Ups the Sophistication with a New Reverse Engineering Challenge*, 2025-03-05. https://www.humansecurity.com/learn/blog/satori-reverse-engineering-badbox-2/ ；后续 https://www.humansecurity.com/learn/blog/badbox-2-fbi-psa/
- **[S34]** Akamai SIRT, *Zerobot Malware Targets n8n Automation Platform*, 2026-02. https://www.akamai.com/blog/security-research/2026/feb/zerobot-malware-targets-n8n-automation-platform
- **[S35]** ThaiCERT（转述 Pulsedive/Spamhaus 与 Hackread）, *Hundreds of Mirai Variants Drive 24% Surge in Botnet Activity, Expanding IoT Attack Risks Globally*, 2026-03-27. https://www.thaicert.or.th/en/2026/03/27/hundreds-of-mirai-variants-drive-24-surge-in-botnet-activity-expanding-iot-attack-risks-globally/
- **[S36]** NETSCOUT ASERT, *ASERT Threat Summary: Aisuru and Related TurboMirai Botnet DDoS Attack Mitigation and Suppression—October 2025*. https://www.netscout.com/blog/asert/asert-threat-summary-aisuru-and-related-turbomirai-botnet-ddos
- **[S37]** NETSCOUT, *How Botnet-Driven DDoS Attacks Evolved in 2H 2025*. https://www.netscout.com/blog/how-botnet-driven-ddos-attacks-evolved-2h-2025
- **[S38]** Fortinet FortiGuard Labs, *A Wicked Family of Bots*, 2018-05-17. https://www.fortinet.com/blog/threat-research/a-wicked-family-of-bots
- **[S39]** CVE Program, *CVE-2024-3094 Detail*, 2024. https://www.cve.org/CVERecord?id=CVE-2024-3094
- **[S40]** FBI, *Guidance on the 911 S5 Residential Proxy Service*, 2024-05-29. https://www.fbi.gov/investigate/cyber/alerts/2024/guidance-on-the-911-s5-residential-proxy-service
- **[S41]** U.S. DOJ/USAO Southern District of California, *Russian Botnet Disrupted in International Cyber Operation*（RSOCKS）, 2022-06-16. https://www.justice.gov/usao-sdca/pr/russian-botnet-disrupted-international-cyber-operation
- **[S42]** NICT, *NICTER Observation Report 2025*（RapperBot sinkhole 与 2025 活动）. https://csl.nict.go.jp/report/NICTER_report_2025.pdf
- **[S43]** Trend Micro, *ELF_KAITEN.SME* / *ELF_KAITEN.SM*, 2025-02-17/18. https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/ELF_KAITEN.SME
- **[S44]** Wiz Threat Research, *Gafgyt Malware Targeting Misconfigured Docker Servers*, 2024-12-03. https://threats.wiz.io/all-incidents/gafgyt-malware-targeting-misconfigured-docker-servers
- **[S45]** FBI/IC3, *FBI Public Service Announcement I-060525-PSA: BADBOX 2.0 botnet*, 2025-06-05. https://www.ic3.gov/PSA/2025/PSA250605
- **[S46]** RCMP, *Criminal infrastructure dismantled ... during Operation Endgame*, 2025-11-13. https://rcmp.ca/en/news/2025/11/4347534
- **[S47]** FoxIO, *JA4+ Network Fingerprinting*. https://github.com/FoxIO-LLC/ja4
- **[S48]** Salesforce, *JA3: A method for profiling SSL/TLS Clients*. https://github.com/salesforce/ja3
- **[S49]** Suricata documentation, *JA3/JA4 Keywords*. https://docs.suricata.io/en/latest/rules/ja-keywords.html
- **[S50]** Famera et al., *Analyzing The Mirai IoT Botnet and Its Recent Variants: Satori, Mukashi, Moobot, and Sonic*, arXiv:2508.01909, 2025. https://arxiv.org/abs/2508.01909
- **[S51]** *MoZombie: A Case Study of the Self-Sustaining ...*, DIMVA 2026. https://gsmaragd.github.io/publications/DIMVA2026/DIMVA2026.pdf

---

## 12. 仓库内证据索引（静态，不含运行态凭据）

- `../README.md`：§1 控制中心/签名/多端点；§3 任务租约；§4 Agent 矩阵；§5 传播；§6 mTLS worker/autopilot；§7 后渗透；§8 Linux 提权；§10 Mirai 实验栈。
- `../ANALYSIS.md`：§2 目录与预编译产物、§3 默认配置、§6 Agent 参数、§8 后渗透与静态结论（用于交叉核对 README 声明）。
- [RESEARCH-EVOLUTION.md](./RESEARCH-EVOLUTION.md)：§1 现有能力核实；§2 公开手法与适配度；§3 Evolution Controller 设计；§4 文件级实施计划；§5 MVP 验收。
- [RESEARCH-IOT-VULNS.md](./RESEARCH-IOT-VULNS.md)：§1 Mirai 实验栈；§2 现有能力；§4 IoT 漏洞表；§5 架构矩阵；§6 缺口与 P0/P1/P2。
- [RESEARCH-LINUX-VULNS.md](./RESEARCH-LINUX-VULNS.md)：§1 摘要；§3 仓库覆盖；§6 覆盖矩阵；§7 路线图与集成事实。
- [RESEARCH-DDOS-VOLUMETRIC.md](./RESEARCH-DDOS-VOLUMETRIC.md)：§1 摘要；§3 当前实现与实现观察；§6 覆盖矩阵。
- [RESEARCH-DDOS-APPLICATION.md](./RESEARCH-DDOS-APPLICATION.md)：§0 摘要；§1 现有实现；§1.8 护栏；§3 缺口优先级。

### 复核清单（交付给主代理）

- [x] 报告已写入 `Y:\do\atomic-lab\research\RESEARCH-BOTNET-LANDSCAPE.md`，中文，300+ 行。
- [x] 家族对比：30 个家族/簇/标签；Alias 合并规则、3 个不计入名称、2 个同名歧义均说明。
- [x] 覆盖用户点名的：Mirai、Satori、Okiru、Owari/Wicked/Omni/SORA、Mozi、Hajime、Aisuru/TurboMirai、Kimwolf、Rainbow？（见下）、JDK？（见下）、Gafgyt/Bashlite、Tsunami/Kaiten、GorillaBot、Zergeca、HailBot、RapperBot、EnemyBot、NoaBot、PyLoose、Condi、Pandora、c0ldmove 等。
- [x] 对 “Rainbow”“JDK” 的说明：本次检索未找到把二者作为独立、可核验 2024–2026 僵尸网络家族的一手材料；未强行编入 30，避免把恶意软件构建标签、运营商代号或误记当成家族。若后续拿到样本/报告，可按本表模板补行。
- [x] 每行覆盖：首见/活跃、架构/设备、传播、C2、持久化/加密/反分析（在关键能力列或正文）、DDoS/规模（有则写，无则—）、IOC 类型。
- [x] 攻防：执法/sinkhole 7 个案例；检测面/信号/规避矩阵；JA3/JA4、心跳、扫描扇出、DGA（说明非当前主流）、蜜罐、EDR、NIDS 示例。
- [x] Atomic 矩阵：已具备/部分/缺失；自我变种、Linux、IoT 分别给路线图；Top 10 按价值×难度排序，Top 5 明示。
- [x] 未泄露或写入任何实验室 token。
