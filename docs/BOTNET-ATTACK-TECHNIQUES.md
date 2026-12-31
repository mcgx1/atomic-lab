# 僵尸网络攻击手法与漏洞利用研究报告

> 面向 Atomic-Lab 的隔离实验室与授权研究  
> 日期：2026-12-31  
> 方法：公开一手资料检索（CISA、NVD、MITRE ATT&CK、厂商与机构研究、学术论文）＋ 本地源码静态阅读。本次未构建或运行任何恶意样本与攻击代码，本地 Mirai 部分均为代码阅读。  
> 相关文档：[TOXNET-V2-RESEARCH.md](TOXNET-V2-RESEARCH.md)、[ATTACK-COVERAGE.md](ATTACK-COVERAGE.md)、[BOTNET-MARKET-INTELLIGENCE.md](BOTNET-MARKET-INTELLIGENCE.md)、[TOXNET-V2-INTEGRATION.md](TOXNET-V2-INTEGRATION.md)

## 0. 摘要

- **弱口令与已知 IoT 漏洞仍是两条最主要入口**。Mirai 最初用 62 组默认用户名/口令扫描 Telnet，2016 年 Krebs 攻击峰值超过 620 Gbps；2026 年仍在传播的 Nexcorium 变种则把“命令注入漏洞 + Telnet 暴力破解 + 多架构下载器”组合成完整感染链。见 [CISA TA16-288A](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets)、[Fortinet 2026-04-17](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign)。
- **“N-day 长期化”比“0-day”更符合 IoT 僵尸网络的经济学**。Nexcorium 在 2026 年仍使用 2017 年的 CVE-2017-17215；Akamai 在 2026 年观测到利用 2025 年 CVE-2025-29635 的 tuxnokill。被利用的常是停产、无补丁、管理面暴露的设备。
- **许多标题省略了利用前提**：CVE-2023-33538 需要路由器 Web 认证（默认口令使“认证后 RCE”退化）；CVE-2023-1389 的 CVSS 向量是相邻网络；CVE-2025-29635 需要高权限。把 CVSS 分数当“可无脑远程利用”会误判暴露面。
- **Mirai 系的主体 DDoS 能力是直接洪泛，不是反射放大**。本地 `attack.h` 的向量为 UDP、VSE、DNS、SYN、ACK、STOMP、GRE-IP、GRE-Ethernet、UDP-plain、HTTP；没有 DNS/NTP/Memcached 反射向量。反射放大依赖源地址伪造和开放的第三方反射器，BAF 可从 DNS 的 28–54 倍到 Memcached 的 10,000–51,000 倍。见 [CISA TA14-017A](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)、[MITRE T1498.002](https://attack.mitre.org/versions/v19/techniques/T1498/002/)。
- **持久化因家族而异**：原始 Mirai 主要驻留内存、删除自身、关闭 watchdog，并杀死 Telnet/SSH 以独占设备，重启即消失；Nexcorium 则复制到 `/usr/local/bin/sysd`，通过 inittab、`rc.local`、systemd、cron 四路持久化。Mozi 同时具备自启动脚本持久化（ESET 的 kill switch 分析指出其会创建 `/etc/rc.d/rc.local` 一类脚本），并以 P2P/DHT 网络维持残余传播。见 [Fortinet](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign)、[CISA](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets)、[ESET](https://www.eset.com/blog/en/research/who-killed-mozi-finally-putting-the-iot-zombie-botnet-in-its-grave/)、[360 Netlab](https://blog.netlab.360.com/mozi-another-botnet-using-dht/)。
- **C2 形态正在分化**：中心化自定义 TCP（Mirai）、IRC 风格文本协议（Gafgyt/Bashlite）、HTTP(S)、Mainline DHT 的 P2P（Mozi、Hajime）、Tox（ToxNetV2）、Tor 隐藏服务（2019 年 Mirai 变种）、区块链 ENS dead-drop（Kimwolf，2026）。去中心化提高的是“接管/查封成本”，并不自动等于“认证与加密更好”。
- **变现从 DDoS 租赁扩展到住宅代理**：Kimwolf 的研究样本中约 96.5% 的活动是住宅代理流量，DDoS 只是次要功能；C2 地址从 ENS 文本记录读取，并保留硬编码 IP 与 Tor 回退。见 [deepfield Kimwolf](https://raw.githubusercontent.com/deepfield/public-research/refs/heads/main/kimwolf/README.md)。
- **本地仓库的定位清楚**：`mirai/` 实验室版保留了原始攻击原语（含源地址伪造、raw socket、killer、自删除），但把 CNC 默认监听、数据库凭据、扫描目标、攻击时长/并发、命令校验都收紧了；Atomic-Lab 的 `stress` 引擎则明确不伪造源地址、不做反射放大。ToxNetV2 只作为 C2 侧管理入口，不进入 Agent 数据面。

## 1. 范围与方法

本报告覆盖：

1. 僵尸网络生命周期：侦察 → 初始访问 → Loader 投递 → 执行/持久化 → C2 → 任务执行 → 变现/再传播。
2. 初始访问与漏洞类型：默认/弱口令、管理面暴露、IoT/路由器 CVE 家族、UPnP/TR-064/HNAP、固件更新、硬编码密钥，以及更广生态中的 Shellshock、Log4Shell、Redis/Docker 未授权、Webmin、vsftpd。
3. 持久化与对抗、C2 架构、DDoS/扫描/凭据/变现/横向移动等攻击手法。
4. 漏洞根因、防御与检测、ATT&CK 映射。
5. 与本仓 `mirai/`、`internal/stress`、ToxNetV2 集成、Atomic-Lab 能力的对照。

事实来源分为三类：

- **一手漏洞数据**：NVD CVE 条目、厂商公告、CISA KEV/Alert；
- **威胁研究**：Fortinet、Unit 42、Akamai（经 The Hacker News 转述）、360 Netlab、LACNIC、CloudSEK、deepfield、Security Affairs；
- **本地代码**：`mirai/mirai/bot/*.c`、`mirai/loader/src/*`、`mirai/mirai/cnc/*.go`、`internal/stress/*`、`docs/*.md`。

CVSS 分数以 2026-12-31 从 NVD 读取的值为准。CVSS 是评分，不是某个部署中的实际可利用性；本报告会在表中注明利用前提。

## 2. 僵尸网络生命周期

### 2.1 通用阶段划分

```text
侦察/发现 ──▶ 初始访问 ──▶ 投递/Loader ──▶ 执行与驻留 ──▶ C2 注册 ──▶ 任务执行 ──▶ 变现/再传播
（扫描、指纹）  （弱口令/CVE）  （wget/tftp/echo/HTTP）  （内存/磁盘、watchdog） （注册、心跳）  （DDoS/代理/挖矿/命令） （租赁、再感染）
```

| 阶段 | Mirai（2016/实验室版） | Nexcorium（2026） | Mozi（2019–2026） |
|---|---|---|---|
| 侦察 | 盲扫随机 IPv4 的 TCP 23/2323，读提示符，无独立指纹阶段 | 利用 CVE-2024-3721；Telnet 爆破前同样有提示符状态机 | Telnet 弱口令＋漏洞利用；DHT 节点互发现 |
| 初始访问 | 62 组默认凭据（本地扫描器为编码后的凭据表） | 命令注入拿到 shell＋硬编码口令表 | 弱口令＋多类漏洞（Eir D1000、CVE-2014-8361、CVE-2017-17215、GPON 等） |
| 投递 | 扫描成功结果上报采集端（原版 48101），独立 loader 登录后投递对应架构的二进制 | `dvr` 下载脚本按架构取 `nexuscorp.*`（ARM、MIPS R3000、x86-64） | 新节点向已感染节点下载样本；节点在随机端口起 HTTP 服务 |
| 驻留 | 内存驻留；自删除；关闭 watchdog；无持久化 | inittab、rc.local、systemd、cron；复制到 `/usr/local/bin/sysd`；自完整性校验 | 自启动脚本（`/etc/rc.d/rc.local` 等）；进程名伪装（sshd/dropbear）、iptables 封锁 22/23、端口单实例 |
| C2 | 集中式自定义 TCP；管理口与 bot 口分离 | 集中式 C2 域名 | 扩展版 Mainline DHT，配置由 ECDSA384 签名 |
| 任务 | 原版 DDoS 向量（UDP/VSE/DNS/SYN/ACK/STOMP/GRE/HTTP） | UDP/TCP/ACK/SYN/SMTP/PSH/URG/“UDP blast”/VSE | DDoS、执行 URL payload、系统命令、更新、上报 bot 信息 |

这里有两个重要的架构观察：

1. **扫描与投递分离**。Mirai 把感染动作放到独立的 loader：bot 只负责发现和上报可用凭据，loader 负责登录、架构探测、下载。这样 bot 体积小、资源占用低，适合资源受限设备，也让 loader 可以独立演化。[USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) 与 [arXiv:2211.14790](https://arxiv.org/abs/2211.14790) 都把它视为 Mirai 体系的关键设计。
2. **“侦察”常常只是协议状态机**。Mirai 不做 Web 指纹，也不做 CVE 探测；它用原始 socket 发 SYN，建立连接后消费 Telnet IAC 与 `login:`/`Password:` 提示符，再试凭据。Nexcorium 则把“漏洞利用 + Telnet 爆破”放在同一个 bot 中，属于更“全能”的现代变种。

### 2.2 感染链实例：Nexcorium（2026）

1. 攻击者向 TBK DVR 的 `/device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___` 发送 `mdb`/`mdc` 参数注入的请求（CVE-2024-3721），下载 `dvr` 脚本。
2. 脚本按架构下载 `nexuscorp.arm` / `.mips` / `.x86` 等样本并执行。
3. 样本从 XOR 编码的配置表中解出 C2 域名/端口、持久化命令、口令表、DDoS 命令与 CVE-2017-17215 利用代码。
4. 样本做自完整性检查（FNV-1a 哈希自身；不匹配时复制到新文件名并设 0700），随后写 `/usr/local/bin/sysd`，安装四路持久化，删除原文件。
5. 向内网主机的 Telnet 发起暴力破解；成功后探测架构、下载并运行对应样本。
6. 连接 C2，等待 `udp/ack/syn/stmp/psh/urg/udb/vse/...` 等命令；也支持 `killattk`、`botkill`。

以上来自 [Fortinet 2026-04-17](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign)；THN 的更新又补充了 CVE-2025-29635 的 tuxnokill 活动。[THN 2026-04-18](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html)

## 3. 初始访问与漏洞利用

### 3.1 弱口令、默认凭据与暴露的管理面

Mirai 的原始扫描器自带 **62 组默认用户名/口令**，CISA 明确说明“这个短字典足以拿下数十万台设备”；作者声称 Krebs 攻击中奴役了超过 38 万台 IoT 设备。[CISA TA16-288A](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets) 本地 Mirai 扫描器同样内置了编码后的凭据表（如 `root/xc3511`、`root/vizxv`、`admin/admin`、`root/888888` 等），[scanner.c](../mirai/mirai/bot/scanner.c#L283-L310)。

同一份 CISA 通报还点名了与 Mirai 并行的 **Bashlite**（又称 Gafgyt/Lizkebab/Torlus）：它同样通过默认用户名/口令感染设备；Level 3 与 Flashpoint 的研究被 Security Affairs 转述为“感染规模一度约 100 万台”。[CISA](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets)；[Security Affairs](https://securityaffairs.com/50824/iot/bashlite-botnets.html)

常见暴露面：

| 端口/协议 | 用途 | 在野滥用 |
|---|---|---|
| TCP 23、2323 | Telnet | Mirai 扫描与爆破；TELNET 变体改扫 2323 以躲避简单封禁 |
| TCP 22 | SSH | 通用暴力破解/凭据复用；IoT 变种相对少 |
| TCP 80/443/8080/81 | 路由器/DVR/NVR Web 管理 | 认证绕过、命令注入、默认口令登录 |
| UDP 1900 / TCP 5000 等 | UPnP/SSDP、UPnP IGD | 发现设备、开放端口映射、部分命令执行面 |
| TCP 7547 | TR-069/CWMP（ISP 管理） | 2016-11 Mirai 衍生样本扫描 7547 的 SOAP 漏洞；CISA 通报 |
| TCP 37215 | Huawei HG532 的 UPnP/TR 类服务 | CVE-2017-17215 的 RCE 入口 |
| TCP 48101 | Mirai 扫描结果回传（原始版本） | 受感染设备的出站信标；CISA 建议监测 |

默认凭据之外，还有两类凭据攻击：

- **口令喷洒/撞库**：在大量设备上用少量常见口令轮试，避免对单一账号触发锁定。ATT&CK 将其归为 [T1110.001 Password Guessing](https://attack.mitre.org/versions/v19/techniques/T1110/001/)。
- **凭据复用**：路由器管理口令与 SSH/Telnet 相同，或设备出厂口令在多个型号间通用。Mozi 的内置弱口令列表和 Mirai 的 62 组字典都利用了这一点。

**工程含义**：Telnet 暴露等于把 root shell 暴露给互联网；即使没有 CVE，62 组口令也足够形成规模化感染。设备侧应关闭 WAN 侧 Telnet/TR-069，LAN 侧管理面启用唯一口令和访问控制。

### 3.2 IoT/路由器 CVE 家族

下表汇总本报告重点核验的 CVE；CVSS 为 NVD 3.x 基线。

| CVE / 设备 | 漏洞类型与根因 | CVSS 与利用前提 | 在野利用/备注 |
|---|---|---|---|
| **CVE-2024-3721** — TBK DVR-4104 / DVR-4216 | `/device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___` 的 `mdb`/`mdc` 参数未净化，进入 OS 命令（CWE-78） | 6.3；`AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L`，NVD 评分给出低权限前提 | Nexcorium 用它投递 `dvr` 下载脚本；此前 RondoDox 也利用它。[NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3721)；[Fortinet](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign)；[THN](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html) |
| **CVE-2017-17215** — Huawei HG532（部分定制版本） | 向 37215 端口发送构造报文触发 RCE（CWE-20，输入校验不足） | 8.8；`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`；NVD 描述为“已认证攻击者” | 长期被 Mirai 衍生家族利用：Mozi 的漏洞清单、Nexcorium 的扫描器都包含它。[NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-17215)；[360 Netlab](https://blog.netlab.360.com/mozi-another-botnet-using-dht/)；[Fortinet](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign) |
| **CVE-2023-33538** — TP-Link TL-WR940N v2/v4、TL-WR740N v1/v2、TL-WR841N v8/v10 | `/userRpm/WlanNetworkRpm` 的 `ssid1` 参数未净化，注入 `iwconfig` 命令（CWE-77） | 8.8；`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`；**需要路由器 Web 认证** | CISA KEV（2025-06-16）；在野扫描多为失败的利用尝试，成功利用依赖默认口令 `root:sohoadmin` 等。[Unit 42](https://unit42.paloaltonetworks.com/exploitation-of-cve-2023-33538/)；[NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33538) |
| **CVE-2023-1389** — TP-Link Archer AX21（AX1800），固件 < 1.1.4 Build 20230219 | `/cgi-bin/luci;stok=/locale` 的 `country` 参数经 `popen()` 进入 shell；未净化，以 root 执行（CWE-77） | 8.8；`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`；**相邻网络**向量、无需认证 | CISA KEV（2023-05-01）；Condi Mirai 变种利用它传播。[NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-1389)；[Fortinet Condi](https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389) |
| **CVE-2025-29635** — D-Link DIR-823X 240126 / 240802 | `POST /goform/set_prohibiting` 命令注入（CWE-77） | 7.2；`AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`；**高权限**前提 | CISA KEV（2026-04-24）；Akamai 观测到 tuxnokill Mirai 变种通过 shell 脚本投递。[NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-29635)；[THN](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html)；[D-Link SAP10469](https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10469)（EoL 公告） |
| **ZTE ZXV10 H108L RCE**（报告未给 CVE） | 未在 THN 转述中说明 | 未知 | tuxnokill 同时尝试的第三个利用；Akamai 的蜜罐观测。[THN](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html) |

**按漏洞类别归纳：**

- **命令注入**：CVE-2024-3721、CVE-2023-33538、CVE-2023-1389、CVE-2025-29635。根因是 Web 参数经 `system()`/`popen()` 进入 shell，常见于 `iwconfig`、`locale`、`set_prohibiting` 等厂商 CGI。
- **鉴权后 RCE / 认证绕过**：CVE-2023-33538 需要 Web 登录；CVE-2025-29635 需要高权限；CVE-2017-17215 在 NVD 中描述为已认证攻击者。**默认口令会把“认证后”变成“人人可用”**，这是 IoT 设备上两类弱点叠加的典型。
- **UPnP/TR-064/HNAP**：CISA 记录的 7547 SOAP 入口；Mozi 漏洞清单中的 HNAP SoapAction 命令执行、UPnP SOAP TelnetD 命令执行、Eir D1000 TR-064 注入；Nexcorium 携带的 CVE-2017-17215 同属设备管理/UPnP 接口上的利用。360 Netlab 的 Mozi 清单见 [此处](https://blog.netlab.360.com/mozi-another-botnet-using-dht/)。
- **固件更新/未签名更新**：Cisco Talos 的 TALOS-2026-2440 / CVE-2026-10141 指出 TOTOLINK X2000R 的 boa 固件更新功能存在“未签名固件”问题，特制固件包可导致任意固件更新（CWE-347，签名校验不当）。[Talos](https://eu.talosintelligence.com/vulnerability_reports/TALOS-2026-2440)。这类问题通常不直接作为 Mirai 初始入口，但一旦入口成立即可用于持久化。
- **硬编码密钥/证书**：SEC Consult 对 4,000 多台、70 多家厂商的嵌入式固件分析发现 580 多个唯一私钥，其中至少 230 个在实际使用；同一私钥/证书被大量设备共享，削弱了管理面的信任基础。[SEC Consult "House of Keys"](https://sec-consult.com/blog/detail/house-of-keys-industry-wide-https/)。
- **内存破坏**：Ripple20（Treck TCP/IP 协议栈）与 Amnesia:33（多种开源 TCP/IP 栈）表明 IoT 协议栈中存在大量缓冲区溢出、UAF 类缺陷。[JSOF Ripple20](https://www.jsof-tech.com/ripple20/)；[Forescout Amnesia:33](https://www.forescout.com/blog/amnesia33-analyzing-critical-vulnerabilities-in-iot-and-ot-devices/)。但本报告**没有检索到 Mirai 系主流变种在 2025–2026 年大规模利用内存破坏漏洞的公开证据**；公开在野活动集中在命令注入、弱口令和认证缺陷。对攻击者而言，内存破坏需要按固件版本适配、ASLR/栈保护/编译差异会降低稳定性，因此在“广撒网”的 IoT 场景中优先级低于命令注入。

**一个容易被忽略的观察**：这些 CVE 的“可利用性”与 CVSS 并不完全一致。CVE-2023-33538 的 CVSS 8.8 但需登录，CVE-2023-1389 的 CVSS 8.8 但向量是 `AV:A`；真正让它们在野生效的，往往是“默认口令使认证失效”或“管理界面被错误暴露到 WAN”。在资产梳理中，应把“管理面暴露”与“CVE 存在”分开统计。

### 3.3 更广生态中的经典入口

IoT 僵尸网络并不只用路由器 CVE。Loader 生态和“能拿到 shell 的一切服务”都在射程内：

| 漏洞/配置 | 类型与根因 | 事实要点 | 在僵尸网络生态中的角色 |
|---|---|---|---|
| **CVE-2014-6271（Shellshock）** | GNU Bash ≤ 4.3 在解析环境变量中的函数定义后继续执行尾随字符串；CGI、sshd ForceCommand、DHCP 等跨信任边界场景可 RCE（CWE-78） | CVSS 9.8；CISA KEV | 早期 IoT/路由器与 Web 服务器攻击的经典入口；本仓 `V-01-shellshock` 插件将其作为 Check-only 目标。[NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2014-6271) |
| **CVE-2021-44228（Log4Shell）** | Log4j2 的 JNDI 查找未限制攻击者控制的 LDAP 等端点；可加载远程代码（CWE-20/400/502/917） | CVSS 10.0；CISA KEV | 不针对典型 IoT 固件（很少跑 Java），但被 Loader 生态用于企业应用/管理后台；CloudSEK 的 Loader-as-a-Service 明确提到企业应用。[NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228)；[THN](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html) |
| **Redis 未授权访问** | 非 CVE，配置问题：Redis 设计为“可信网络内使用”，暴露公网且无 `requirepass`/ACL；`CONFIG` 可改写 `dir`、`dbfilename`，写 RDB 到任意路径进而落地代码 | 官方文档明确要求只对可信客户端开放；3.2.0 起默认配置启用 protected mode | 常见于被 Loader 生态扫描的服务器；本仓 `V-20-redis-unauthorized` 为 Check-only 插件。[Redis Security](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) |
| **CVE-2022-0543（Redis Lua sandbox escape）** | Debian 打包的 Redis 中 Lua 沙箱可逃逸（CWE-862，权限控制不当） | CVSS 10.0；CISA KEV（2022-03-28） | 服务器侧 Loader 生态的 “拿 shell” 补充路径。[NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-0543) |
| **Docker API 未授权（TCP 2375）** | 非 CVE：把 Docker daemon 暴露在明文 TCP 上等于把 root 交给对方；可创建 privileged 容器并挂载宿主目录 | Docker 官方文档要求对 daemon socket 做 TLS/网络隔离 | 服务器侧传播；本仓 `V-21-docker-api-unauthorized` 为 Check-only 插件。[Docker Docs](https://docs.docker.com/engine/security/protect-access/) |
| **CVE-2019-15107（Webmin）** | Webmin ≤ 1.920 的 `password_change.cgi` 中 `old` 参数命令注入（CWE-78） | CVSS 9.8；CISA KEV（2022-03-25） | 管理面板类目标；本仓 `V-23-webmin-15107` 插件。[NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-15107) |
| **CVE-2011-2523（vsftpd 2.3.4 后门）** | 2011-06-30 至 2011-07-03 下载的 2.3.4 源码包含后门：特定用户名触发，在 6200/tcp 开 shell（CWE-78） | CVSS 9.8 | 老旧 FTP 服务与渗透工具链；本仓 `V-24-vsftpd-234-backdoor` 插件。[NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2011-2523) |

这些入口共同说明：僵尸网络的“初始访问面”不是 CVE 列表，而是**所有能被自动化登录/利用的暴露服务**。在实验室里把它们全部作为 Check-only 指纹与漏洞检测插件，比把它们做成真实 exploit 更有价值。

### 3.4 N-day、0-day、Loader-as-a-Service 与多架构投递

- **N-day 是常态**。CISA KEV 中的 CVE-2023-1389（2023 年）、CVE-2023-33538（2025-06 入 KEV）、CVE-2025-29635（2026-04 入 KEV）在入 KEV 前后都出现了 Mirai 类载荷的探测；Nexcorium 至今仍用 CVE-2017-17215。原因不复杂：IoT 补丁周期长、停产设备多、攻击成本低。
- **0-day 不是这类活动的主流**。在本次引用的 2025–2026 年案例中，公开报道的初始访问均来自已知 CVE 或弱口令；没有公开证据表明这些家族使用了 0-day。0-day 更常见于针对高价值目标的 APT/勒索行动。这是基于案例的判断，不是“IoT 永不出现 0-day”的断言。
- **Loader-as-a-Service**：CloudSEK 在 2025-09 披露了一套大规模 Loader-as-a-Service 基础设施，向 RondoDox、Mirai、Morte 等载荷分发流量，入口包括 SOHO 路由器、IoT 设备和企业应用的弱口令与旧漏洞；THN 将这一披露与 Nexcorium/RondoDox 活动关联起来。[THN](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html)；[CloudSEK](https://www.cloudsek.com/blog/botnet-loader-as-a-service-infrastructure-distributing-rondodox-and-mirai-payloads)。这说明“感染”本身可以外包：一个团队维护漏洞与投递，另一个团队维护 C2 与变现。
- **架构探测**：Telnet loader 通过打印 `/bin/echo`、`/bin/busybox` 或任意可执行文件的内容，解析 ELF 头里的 `e_machine`，再选择 `mips`/`mpsl`/`arm`/`x86`/`spc` 等载荷；还会测试 `cp`、`wget`、`tftp`，必要时用 `echo -e` 写入二进制。见 [arXiv:2211.14790](https://arxiv.org/abs/2211.14790) 与本地 [connection.c](../mirai/loader/src/connection.c)（`detect_elf_arch` 在第 511 行附近）。Nexcorium 的 `dvr` 脚本同样覆盖 ARM、MIPS R3000、x86-64。[Fortinet](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign)
- **多架构载荷矩阵**：本地 Mirai loader 的 `bins/` 目录含 `dlr.arm/arm7/m68k/mips/mpsl/ppc/sh4/spc/x86` 等 9 个架构下载器；这与 Atomic 自己提供的 21 个多架构制品（Windows/Linux/ARM/MIPS）在工程上同构，但用途与约束不同。
- **2025 年的另一条线**：新加坡 IMDA 2025-08 的通报（转引 FortiGuard Labs）称 Mirai 衍生家族 **Gayfemboy** 于 2025-07 重新活跃，利用 DrayTek 等厂商的路由器/IoT 漏洞，具备 DDoS、挖矿与后门/C2 能力。[IMDA 通报](https://www.imda.gov.sg/-/media/imda/files/regulations-and-licensing/regulations/advisories/infocomm-media-cyber-security/mirai-based-botnet-resurges-to-target-media-industry.pdf)

## 4. 持久化、驻留与对抗

### 4.1 各家族的驻留策略

| 家族 | 驻留方式 | 对抗/自保护 |
|---|---|---|
| **Mirai（2016/实验室版）** | 不写磁盘持久化；运行在内存。重启会清除（CISA 2016 的处置建议即“断网、重启”）。[CISA](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets) | 启动时 `unlink(argv[0])` 删除自身；打开 `/dev/watchdog`、`/dev/misc/watchdog` 并 ioctl 关闭 watchdog 复位；随机化 `argv[0]` 与 `PR_SET_NAME`；`SIGTRAP` 处理器（anti-gdb）；`killer` 进程扫描 `/proc` 杀死竞争恶意进程与 Telnet/SSH；本地单实例端口 48102。[main.c](../mirai/mirai/bot/main.c#L68-L162)；[killer.c](../mirai/mirai/bot/killer.c#L30) |
| **Nexcorium（2026）** | 复制到 `/usr/local/bin/sysd`；写 `/etc/inittab` 重启项；写 `/etc/rc.local`；创建 `/etc/systemd/system/persist.service`；写 crontab。原二进制删除。[Fortinet](https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign) | FNV-1a 自完整性校验；文件缺失/哈希不符时复制到新文件名并设 700；watchdog 子进程用 `NXS_WD_CHILD` 标记；删除原始下载文件 |
| **Mozi（2019–2026）** | P2P/DHT 网络＋自启动脚本持久化：每个被感染设备保留并分发自己的副本；节点在随机端口起 HTTP 服务供新设备下载（[LACNIC 2026-12-08](https://blog.lacnic.net/en/mozi-malware-zombi/)）。ESET 对 2023 年 kill switch 的分析显示，Mozi 会创建 `/etc/rc.d/rc.local` 等脚本维持持久化，被削弱后的 bot 仍保留该能力（[ESET 2023-11-01](https://www.eset.com/blog/en/research/who-killed-mozi-finally-putting-the-iot-zombie-botnet-in-its-grave/)）。CERT-In 2020-11 的公告同样指出其利用暴露 Telnet 的弱/默认凭据并通过 DHT 组成 P2P 网络（[CERT-In](https://www.cert-in.org.in/s2cMainServlet?VACODE=CIVA-2020-1833&pageid=PUBVA01)）。 | 进程名改为 `sshd`/`dropbear`；iptables 放行自身端口并阻断 SSH/Telnet 防止被其他僵尸网络重感染；端口绑定实现单实例；UPX 变体擦除 UPX 头字段。[360 Netlab](https://blog.netlab.360.com/mozi-another-botnet-using-dht/) |

### 4.2 对抗技术的有效性边界

- **自删除与 watchdog 关闭**只对“基于文件/重启清除”的响应有效；对已经装上 systemd/cron 的 Nexcorium，删除原始文件不等于清除。
- **进程名伪装与 `argv[0]` 混淆**能绕过简单的 `ps | grep`，但 `/proc/*/exe` 与内存签名仍能识别；Mirai 的 killer 自己就用 `/proc/$pid/exe` 的 realpath、内存扫描和 UPX 检测来杀别的恶意进程，说明这些痕迹是可枚举的。
- **杀死 Telnet/SSH**是“独占设备”的竞争手段，同时也会让设备失去远程管理，增加运维发现难度；Mirai 的 killer 会在编译开关 `KILLER_REBIND_TELNET/SSH/HTTP` 下监听对应端口，阻止真正的服务重新绑定。
- **Anti-debug/anti-VM**：Mirai 只有很弱的 `SIGTRAP` 处理与 `unlock_tbl_if_nodebug`（要求 `argv[0]` 为 `./dvrHelper`，否则触发 `SIGTRAP`）；公开分析的 Mozi/Nexcorium 样本没有系统化的虚拟机检测。更常见的是环境相关的条件执行、进程名伪装、调试器探测等用户态技巧（ATT&CK [T1497](https://attack.mitre.org/versions/v19/techniques/T1497/) 的范畴）。
- **Rootkit**：本次引用的 Mirai、Mozi、Nexcorium 都是用户态恶意代码，未见内核态 rootkit（如 syscall hook、隐藏文件/进程的 LKM）。它们的“隐藏”依赖进程名/argv 混淆与杀掉竞争对手，而不是内核级隐藏；检测只找 rootkit 特征会漏报这类样本。
- **根因层面的限制**：IoT 设备通常没有 EDR、没有完整审计，cron/systemd 的改动很难被设备自身发现；因此**网络侧与出口侧的检测**（异常出站、C2 域名、扫描速率）比主机侧更可行。

## 5. C2 架构

| 形态 | 代表 | 寻址与传输 | 认证/加密 | 优点 | 弱点与检测点 |
|---|---|---|---|---|---|
| **中心化自定义 TCP** | Mirai、Nexcorium | 硬编码/编译期域名或 IP；bot 建立长连接；管理口与 bot 口分离 | 原始 Mirai 无 TLS/证书校验；配置表用固定 XOR key `0xdeadbeef` 混淆（不是密码学保护）[table.c](../mirai/mirai/bot/table.c#L46) | 实现简单、延迟低、易于批量下发 | 单点可被查封；明文协议可被劫持/伪造；固定 XOR 可被静态还原 |
| **IRC 风格文本协议** | Gafgyt/Bashlite | 轻量 IRC 风格命令；实际多为定制的 client-server，不依赖公共 IRC 服务器 | 明文、无强认证 | 命令语义简单、易扩展 | 流量特征明显；C2 可被接管 |
| **HTTP(S)** | 通用 botnet/loader 生态 | 域名 + Web 路径；TLS 隐藏内容 | 依赖 TLS 与域名信誉；应用层常无认证 | 混入正常 Web 流量，穿越代理 | 需要域名/证书基础设施；JA3/JA4、被动 DNS、证书透明度可关联 |
| **P2P DHT** | Mozi、Hajime | 扩展 Mainline DHT；节点互发现、配置同步 | Mozi 用 ECDSA384 验证配置签名，节点间仅“不可信”传输 | 无中心 C2，抗查封；节点自传播 | DHT 流量与 UDP 6666/6881 等特征；节点可被测量；配置公钥内嵌可被提取 |
| **Tox（P2P + 好友消息）** | ToxNetV2 | Tox DHT bootstrap + TCP relay；好友消息 | 端到端加密、身份公钥；但原版自动接受好友请求，管理判断仅用公钥前缀 | 管理入口隐于 P2P 网络 | DHT 只解决寻址，C2 仍中心；1372 字节消息上限；实现缺陷多（见 [TOXNET-V2-RESEARCH.md](TOXNET-V2-RESEARCH.md)） |
| **Tor 隐藏服务** | 2019 年 Mirai 变种；Kimwolf 回退 | `.onion` 地址；bot 经 SOCKS5 连接 | Tor 链路加密/隐藏服务认证 | 隐藏 C2 真实 IP；抗查封 | 延迟高、依赖 Tor 引导；出口/入口监测、Tor 流量识别；样本仍可被逆向出 .onion |
| **区块链 dead-drop** | Kimwolf（ENS） | 以太坊 ENS 文本记录存 XOR 混淆的 C2 地址；回退硬编码 IP/Tor | 链上数据不可篡改，但内容是混淆而非加密 | 传统 DNS 查封无效；更新灵活 | 需要访问以太坊 RPC/ENS；链上记录可被读取与追踪；回退 IP/.onion 暴露 |
| **DNS dead-drop / DGA / fast flux** | 传统 botnet 生态 | 通过 DNS 查询/域名生成算法获取 C2；fast flux 轮换解析 | 无内建认证 | 抗封禁、易迁移 | DGA 域名熵高、NXDOMAIN 多；被动 DNS 与解析日志可聚类；ATT&CK [T1568.001](https://attack.mitre.org/versions/v19/techniques/T1568/001/)、[T1568.002](https://attack.mitre.org/versions/v19/techniques/T1568/002/) |

补充：

- **Mirai 的“加密”是混淆**：`table.c` 用固定 `0xdeadbeef` 逐字节 XOR 字符串表，密钥就在二进制里；它只能对抗 `strings`，不提供认证、完整性或保密。这也是本仓 [TOXNET-V2-RESEARCH.md](TOXNET-V2-RESEARCH.md) 明确不把它当安全机制的原因。
- **Mozi 的签名设计值得注意**：它用 ECDSA384 对配置/指令签名，两个 XOR 加密的公钥内嵌在样本中，节点收到配置先验签再执行。这使“伪造 Mozi 节点注入指令”变难，但并不阻止研究者提取公钥、跟踪 DHT 节点。[360 Netlab](https://blog.netlab.360.com/mozi-another-botnet-using-dht/)
- **P2P 不等于去中心化运营**：Mozi 仍有控制者下发 Config；ToxNetV2 的 C2 仍是所有 bot 的汇聚点，DHT 只是降低 bootstrap 单点依赖。见 [TOXNET-V2-RESEARCH.md](TOXNET-V2-RESEARCH.md) 的“拓扑”结论。
- **Tor 案例**：Trend Micro 在 2019 年发现一个 Mirai 变种把 C&C 放在 Tor 隐藏服务中，样本通过 SOCKS5 连接；目标端口 9527/34567，指向 IP 摄像头/DVR。[Security Affairs 2019-08-01](https://securityaffairs.com/89237/malware/mirai-botnet-tor-c2.html)
- **ENS 案例**：deepfield 对 Kimwolf 的跟踪显示，C2 地址存于 ENS 文本记录并用每个变体不同的 XOR 混淆，回退为硬编码 IP 或 `.onion`；其在 2026 年 3 月的分析估计 300 万+ 活跃设备，96.5% 的活动是住宅代理。[deepfield](https://raw.githubusercontent.com/deepfield/public-research/refs/heads/main/kimwolf/README.md)
- **故障切换**：Kimwolf 的 C2 解析有“ENS → 硬编码 IP → `.onion`”的多级回退；Atomic-Lab 的 Agent 使用 Ed25519 签名的 rendezvous 端点束按优先级切换（每个端点独立 SPKI pin，失败即换下一个），并且明确不降级到明文/无 pin 通道（见 [ATTACK-COVERAGE.md](ATTACK-COVERAGE.md) 与 [CHANGELOG.md](../CHANGELOG.md) 的 2026-12-26 条目）。原始 Mirai 则只有单一硬编码/编译期端点；本地实验室版在解析失败时停在 loopback，这是 fail-closed 设计而非高可用设计。

## 6. 攻击手法分类

### 6.1 DDoS 与反射放大

#### 6.1.1 直接洪泛（Mirai 主体）

| 向量 | 机制（以本地代码为准） | 前置条件 | 检测信号 | 局限 |
|---|---|---|---|---|
| **UDP（generic）** | raw socket + `IP_HDRINCL`；随机源端口/目的端口（默认 65535 表示随机）；随机 payload；可选 `source` 伪造源 IP（`255.255.255.255` 表示随机） | root/raw socket；出口允许伪造源 | 出口大量 UDP 随机端口、TTL 异常、源 IP 与本网不符（BCP38 可拦） | 需要较大总带宽；被运营商/上游清洗时效果下降 |
| **UDP plain** | 普通 `SOCK_DGRAM` connect 后 `send()`；无伪造、无 IP 头构造；默认 512 字节 | 无需 raw socket，适合高 PPS | 单一目标的高包速率 UDP | 源可追溯；更容易被限速 |
| **VSE** | raw UDP，Valve A2S_INFO 查询（`TSource Engine Query`），默认目的 27015 | raw socket；目标为游戏服务器 | 游戏端口异常查询；小包高 PPS | 仅对游戏服务有效 |
| **DNS** | 向设备配置的 DNS 解析器发查询；随机前缀 + 目标域名，随机事务 ID、源端口；“DNS water torture” | raw socket；需要一个被查询的域名 | 解析器侧随机子域 NXDOMAIN 激增；UDP/53 | 本实现的 `saddr=LOCAL_ADDR`，**不是伪造源 IP 的反射**；放大倍数有限 |
| **SYN** | raw TCP，构造可配置标志/seq/ack；随机源端口/目的端口；可伪造源 IP | root/raw socket | SYN 半开连接堆积；SYN cookies 生效 | 目标可用 SYN cookies/中间设备缓解 |
| **ACK** | raw TCP，ACK/PSH/URG 等标志可配；随机 payload；可伪造源 | root/raw socket | 无状态 ACK 泛洪；防火墙会话表压力 | 对正确配置的中间设备效果差 |
| **STOMP** | 先建立 TCP 连接并用 raw socket 抓到 SYN+ACK 的 seq/ack，再构造带有效 seq、ACK+PSH、随机数据的包持续发送 | root/raw socket；需先连到目标 | 连接状态与后续大量带数据的 ACK 包；中间设备状态表异常 | 依赖目标可连接；对现代缓解设备效果有限 |
| **GRE IP / GRE Ethernet** | raw IPPROTO_TCP 发 GRE 封装；内层 IP/UDP 或以太网；内层源 IP 随机；`gcip` 可让内层目的等于外层目标 | root/raw socket | 协议 47 异常流量；非业务 GRE | 很多网络直接丢弃 GRE；配置不当可能放大自身风险 |
| **HTTP（L7）** | 非阻塞 socket；GET/POST；keep-alive、Cookie、分块、随机 UA；识别 Cloudflare/DOSarrest 并切换状态机；连接数上限 256（DEBUG 下 1000），`conns` 缺省为 1 | 普通 TCP socket；无需 root | 同一 UA/路径的慢速长连接、请求不完整、Cookie/Referer 异常 | 需要维护状态机；本地代码未发现 HTTPS/TLS 发送实现（`ATK_OPT_HTTPS` 常量存在但未被使用） |
| **slowloris / 连接耗尽** | 非 Mirai 原有向量；Atomic 的 `slowloris` 与 TCP 连接耗尽类实现 | 普通 socket | 大量半开 HTTP 连接、工作线程/连接槽耗尽 | 对超时/连接上限敏感的服务器有效；CDN 可缓解 |

**DDoS 的“有效性”本质**：用大量低带宽 IoT 设备的出站流量叠加，压跨目标的入口/出口或连接状态。IoT 设备在 NAT 后不影响出站攻击；但设备 CPU/内存有限，单机能维持的包速率低，所以规模依赖僵尸网络大小。

#### 6.1.2 反射/放大

反射/放大需要三个条件：

1. **源地址伪造**（受害者地址作为源），且运营商/网络不丢弃伪造包；
2. **开放的反射器**（DNS 递归解析器、NTP、Memcached、CLDAP、SSDP 等）；
3. 响应明显大于请求（BAF）。

CISA TA14-017A 给出的带宽放大因子（BAF）示例：[CISA TA14-017A](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)

| 协议 | BAF | 说明 |
|---|---|---|
| DNS | 28–54 | 递归查询/EDNS 大响应 |
| NTP | 556.9 | `monlist`（CVE-2013-5211 历史问题） |
| SSDP | 30.8 | `SEARCH` |
| CLDAP | 56–70 | 目录服务 |
| LDAP | 46–55 | 畸形请求 |
| Memcached | 10,000–51,000 | UDP/11211；MITRE 记录最高约 51,200 倍 |
| WS-Discovery | 10–500 | 2019 年 Akamai 观测到 35 Gbps 级攻击 |

MITRE ATT&CK 将反射放大归为 [T1498.002](https://attack.mitre.org/versions/v19/techniques/T1498/002/)，并指出 memcache 是“放大能力异常强”的协议；CISA 的建议包括 BCP38 入站过滤、关闭/限速开放反射器、响应速率限制（RRL）和上游清洗。[MITRE](https://attack.mitre.org/versions/v19/techniques/T1498/002/)；[CISA](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks)

**与 Mirai 的关系**：Mirai 的公开源码与本地 `attack_*.c` 没有 DNS/NTP/Memcached 反射攻击向量；它的 UDP 泛洪是“直接洪泛”，DNS 向量是“DNS water torture”（直接向解析器发查询），不是“伪造受害者源、让反射器打受害者”的反射放大。把 Mirai 描述成“靠反射放大打 Tbps”不准确。CISA 对 Krebs、OVH 两次破纪录攻击的归因是 Mirai，并未把它们描述为反射放大；本报告按“直接/协议洪泛”记录。

**记录案例（有来源）**：

- 2016-09-20，Krebs 博客遭受超过 **620 Gbps** 的攻击，CISA 称由 Mirai 发动。[CISA TA16-288A](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets)
- 2016-09 下旬，法国主机商 OVH 遭受至少 **1.1 Tbps**、可能高达 **1.5 Tbps** 的攻击。[CISA TA16-288A](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets)
- 2024-10-29，Cloudflare 记录 **5.6 Tbps** UDP 攻击，持续 80 秒，来自 13,000+ IoT 设备，由 Mirai 变种发起。[Cloudflare 2024 Q4](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)
- 2025 Q4，Cloudflare 记录 Aisuru 僵尸网络的 **31.4 Tbps**、35 秒攻击。[Cloudflare 2025 Q4](https://blog.cloudflare.com/ddos-threat-report-2025-q4/)

**检测/缓解要点**：BCP38 入站过滤与出口过滤、关闭开放递归/开放 Memcached、RRL、Anycast/CDN/清洗中心、连接状态与 SYN cookies、对异常 UDP/53/123/11211/389/1900 的监测。对 L7，速率限制、挑战、缓存和连接超时比“加大带宽”更有效。

### 6.2 扫描与大规模利用

- Mirai 扫描器对每个 bot 以约 **160 包/秒**的速率发 SYN，最多 **128 个并发连接**（本地 `scanner.h`），只扫 **23/2323**。它先发 SYN，再走完整 Telnet 登录状态机；没有独立的 Web 指纹/CVE 探测。
- 本地实验室版用 `MIRAI_SCAN_CIDRS` 限制扫描范围：最多 8 个 IPv4 CIDR，前缀 1–32，未设置时默认仅 `127.0.0.0/8`，格式错误则扫描子进程不发送任何探测（fail closed）。[scanner.c](../mirai/mirai/bot/scanner.c#L53-L173)。这把“全互联网随机扫描”收缩为“实验室可授权范围”，但**不改变扫描器本身的行为逻辑**。
- 扫描结果的回传端口（原始版本 48101）是检测线索：受感染设备会出站连接采集端并发送长度前缀的 `ip:port user:pass` 记录。CISA 明确建议监测 48101。[CISA](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets)
- 大规模漏洞利用（CVE-2023-1389 Condi、CVE-2024-3721 Nexcorium、CVE-2025-29635 tuxnokill）通常和扫描在同一 bot 中：拿到 shell 后下载脚本、按架构取载荷、写持久化。
- **检测**：WAN 侧入站到 23/2323/7547/37215 的 SYN 速率；内网 IoT 网段到互联网 23/2323 的出站连接；设备侧 `wget`/`tftp` 拉取 404 或 `dvr` 脚本；同一 ASN 内大量设备的相同 UA/相同下载路径。

### 6.3 凭据攻击

- **默认凭据**：Mirai 62 组、Nexcorium 的硬编码表（含 `root`、`admin`、`hikvision` 等厂商口令）、Mozi 的弱口令列表。默认口令是最便宜、最可靠的入口。
- **喷洒/撞库**：少量常见口令 × 大量设备；或泄露凭据重放。ATT&CK [T1110.001](https://attack.mitre.org/versions/v19/techniques/T1110/001/)。
- **规避锁定**：按设备/账号分散尝试、慢速、失败后退避。Atomic 的 `CredentialPolicy` 正是把这类行为建模为有界尝试、延迟、退避与锁定规避，用于授权测试；[ATTACK-COVERAGE.md](ATTACK-COVERAGE.md) 将其映射到 T1110.001/T1078。
- **检测**：分布式来源对同一组默认口令的失败登录；单一来源对多个账号的喷洒；登录成功后立刻出现 `wget`/`chmod`/`nohup` 命令。蜜罐凭据（honey credentials）对默认口令扫描器很有效。

### 6.4 变现：从 DDoS 租赁到住宅代理

| 变现方式 | 机制 | 公开例证/数据 | 备注 |
|---|---|---|---|
| **DDoS-for-hire** | 出租带宽/时长/面板；按天/周/月或按次 | Aisuru 2024-08 广告 150 美元/天–600 美元/周；DDoSaaS 挂牌中位约 20 美元/月（2024–2025 样本） | 价格和样本口径见 [BOTNET-MARKET-INTELLIGENCE.md](BOTNET-MARKET-INTELLIGENCE.md)；此处只作机制说明 |
| **住宅代理/代理劫持** | 把受感染设备的 IP/带宽转售为 SOCKS5/HTTP 代理；SDK 集成（ByteConnect、PacketStream） | Kimwolf 分析称 300 万+ 活跃设备、约 96.5% 活动为住宅代理；Aisuru/Kimwolf 被 Cloudflare 估计为百万级主机 | [deepfield](https://raw.githubusercontent.com/deepfield/public-research/refs/heads/main/kimwolf/README.md)；[Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/) |
| **点击/广告欺诈** | 受控设备或电视盒子模拟观看、展示广告、刷量 | BitSight TRACE 报告 H96 安卓电视盒子在“开机做代理、关机做广告欺诈”之间切换（与某 IoT 厂商关联） | 搜索见 [Mallory 摘要](https://mallory.ai/stories/019fb400-9486-728d-8070-144ea06cfbc3)；原始报告为 BitSight TRACE |
| **加密挖矿** | 在受控设备/服务器上跑矿机；Loader 分发挖矿载荷 | Mozi 的 FTP/SSH 节点被 360 认定为挖矿木马并使用同一钱包；CloudSEK 的 Loader-as-a-Service 也分发 cryptomining payload | [360 Netlab 2021](https://blog.netlab.360.com/the-mostly-dead-mozi-and-its-lingering-bots/)；[THN](https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html) |
| **垃圾邮件** | 群发邮件/钓鱼投递 | 传统邮件僵尸网络（Grum、Cutwail 等）的经典模式；本次检索到的 2026 年 Mirai 系样本中，Nexcorium 的 `stmp` 是 SMTP 端口的 DDoS 向量，不是群发模块 | 不要把协议泛洪命令名误读为 spam 功能；历史案例见 [Spamhaus 对 Grum 的记述](https://submit.spamhaus.org/resources/spam-botnets-the-fall-of-grum-and-the-rise-of-festi/) |
| **勒索软件/访问代理** | 把受控主机作为初始访问/跳板，向勒索团伙出售访问或投放勒索 | 公开研究中 IoT 僵尸网络本身很少直接加密勒索；勒索生态依赖 loader/银行木马/访问代理（IAB）市场 | 机制与市场价格见 [BOTNET-MARKET-INTELLIGENCE.md](BOTNET-MARKET-INTELLIGENCE.md) |
| **数据窃取/外传** | 窃密器采集浏览器/凭据/钱包，日志按批出售；或从被控服务器外传数据 | 与 Loader/RAT 生态重叠；IoT 设备本身数据价值低，但作为跳板/代理可进入高价值网络 | 同上；ATT&CK T1005/T1041 类行为 |

**要点**：对 IoT 僵尸网络而言，“卖带宽”（DDoS、代理）通常比“偷数据”更直接，因为设备本身没有多少有价值的用户数据；但一旦进入企业网络，价值重心就转向横向移动与访问出售。Kimwolf 的 ENS C2 与代理 SDK 说明“变现”已经产品化、SDK 化。

**前提与限制（检测视角）**：

- **住宅代理/点击欺诈**：设备需稳定在线、可出站，且代理 SDK 不依赖用户交互；检测点是设备对代理厂商域名/端口的长连接、异常上行流量、以及“多台同型号设备呈现不同手机型号/分辨率”的指纹异常。
- **挖矿**：需要可用的 CPU 余量、匹配的二进制架构和可达矿池；检测点是持续高 CPU、矿池域名/端口与 stratum 协议特征。
- **垃圾邮件**：需要清洁 IP、发信基础设施与可送达的域名；检测点是 25/465/587 的异常出站和批量 RCPT。2026 年 Mirai 系样本的 `stmp` 是 SMTP 端口 DDoS，不是群发。
- **勒索/数据外传**：需要高价值目标、可用的访问与变现渠道；IoT 设备本身价值低，更多作为进入企业网络的跳板或住宅代理节点。

### 6.5 横向移动与传播

- **Telnet/SSH 凭据复用**：Mirai/Mozi 在设备间横向的主要方式；拿到一个 shell 后，用同一组默认口令继续试内网其他设备。
- **漏洞链式利用**：Nexcorium 在 bot 内同时带 CVE-2017-17215 利用与口令表，感染一台后继续扫描邻居。
- **bot-to-bot 投递**：Mozi 的新节点从已感染节点下载样本（随机端口 HTTP），无需中心分发服务器；这是 P2P 传播与变现结合的典型。[LACNIC](https://blog.lacnic.net/en/mozi-malware-zombi/)
- **内网暴露面**：路由器/DVR 被拿下后，攻击者可利用其所在 LAN 的高信任位置访问其他设备（管理面板、UPnP、共享服务）。这类行为取决于具体样本，本报告不展开未观测到的 LAN 攻击面。
- **ATT&CK**：横向移动对应 [T1210 Exploitation of Remote Services](https://attack.mitre.org/versions/v19/techniques/T1210/)、[T1021.004 SSH](https://attack.mitre.org/versions/v19/techniques/T1021/004/)、[T1570 Lateral Tool Transfer](https://attack.mitre.org/versions/v19/techniques/T1570/)。Atomic 的传播工作器以 mTLS RPC、租约、CIDR Scope、`CredentialPolicy` 约束这类行为（见 [ATTACK-COVERAGE.md](ATTACK-COVERAGE.md)）。

## 7. 漏洞根因清单与防御/检测

### 7.1 根因清单

| 根因 | 例子 | 主要修复 |
|---|---|---|
| 默认/弱口令 | Mirai 62 组；TP-Link 默认 `root:sohoadmin` | 出厂强制唯一口令；首次登录改密；禁用默认账号 |
| 管理面暴露到 WAN | Telnet 23/2323、TR-069 7547、Web 管理 | 只在 LAN/管理 VLAN 开放；关闭 WAN 管理；防火墙默认拒绝 |
| 未授权/弱认证服务 | Redis 无口令、Docker 2375、Memcached 11211 | 绑定 loopback/内网；启用认证/TLS；防火墙 |
| 命令注入（未净化输入进 shell） | CVE-2024-3721、CVE-2023-33538、CVE-2023-1389、CVE-2025-29635 | 避免 `system()`/`popen()`；参数白名单；补丁/替换设备 |
| EoL/停更设备 | TP-Link WR940N 等 EoL；D-Link DIR-823X EoL | 资产清单、生命周期管理、替换 |
| 未签名固件/校验缺失 | CVE-2026-10141 | 签名校验、安全启动、A/B 分区与回滚 |
| 硬编码密钥/证书 | 多厂商共享私钥 | 每设备唯一密钥、安全元件、可轮换 |
| 内存破坏 | Ripple20、Amnesia:33 | 补丁、编译器加固、最小化暴露 |
| 出口不受控 | 扫描、C2、代理 | 出口 ACL/默认拒绝、DNS 白名单、BCP38 |
| C2 协议弱认证/固定密钥 | Mirai XOR `0xdeadbeef` | 不是入口根因，但会导致 C2 可被接管/伪造 |

### 7.2 防御与检测清单

- **资产与暴露面**：清点路由器、DVR/NVR、摄像头、TV 盒子；识别 EoL；扫描 WAN 侧 23/2323/7547/37215/80/443/8080；关闭 WAN 侧管理。
- **凭据**：出厂默认口令强制修改；使用唯一强口令；禁用/重命名默认账号；在 IoT 与管理网之间做凭据隔离。
- **补丁与生命周期**：优先处理 CISA KEV 中的设备漏洞；EoL 设备替换；不可替换的设备放入隔离 VLAN + 出口 ACL。
- **网络**：IoT VLAN 分段；默认拒绝入站/出站；仅允许必要的目的地（NTP、更新服务器）；BCP38；DNS 解析器不对外开放；关闭 UPnP/TR-069（不需要时）。
- **DDoS**：Anycast/CDN/清洗；SYN cookies；连接/速率限制；关闭开放递归、Memcached UDP、CLDAP；RRL；上游协调。
- **检测**：设备出站 23/2323/7547/48101；新出现的 `wget`/`tftp`/`/bin/busybox` 命令；`/etc/rc.local`、`/etc/inittab`、`/etc/systemd/system/*.service`、crontab 的非授权修改；进程名与 `/proc/$pid/exe` 不一致；大量相同 UA/相同下载路径；DHT UDP 流量与异常 .onion/ENS 查询（在支持的网络监测中）。
- **C2 sinkhole / 蜜罐**：在授权范围内把已知 C2 域名解析到受控 sinkhole，记录连接；部署 Telnet/HTTP 蜜罐观察 loader 行为（`cat /bin/busybox`、`wget`、`tftp`、echo 写文件）。
- **凭据轮换**：设备管理口令、ISP TR-069 ACS 凭据、SSH 主机密钥（若被硬编码共享）。

### 7.3 ATT&CK 映射（静态）

| 阶段 | 技术（示例） | 本报告证据/说明 |
|---|---|---|
| 侦察 | T1046、T1082、T1018 | Mirai Telnet 扫描；`/proc`、系统信息收集 |
| 初始访问 | T1190、T1078、T1110.001 | CVE-2024-3721/CVE-2023-1389 等；默认凭据；口令猜测 |
| 执行 | T1059.008（Network Device CLI）、T1059.004（Unix Shell） | Telnet/SSH 拿到 shell 后执行下载/持久化命令 |
| 持久化 | T1053.003（Cron）、T1543.002（Systemd Service）、T1037.004（RC Scripts）、T1547.001（Run Keys，Windows 类设备） | Nexcorium 的 crontab/systemd/rc.local/inittab |
| 权限提升 | T1068 | 命令注入通常以 root 执行；后续本地提权（如有） |
| 防御规避 | T1027、T1036、T1070.004、T1070.006、T1497、T1014 | XOR 混淆、进程名伪装、自删除、时间戳/日志清除、反调试/反 VM；rootkit 在 Mirai/Mozi 中未见内核态实现 |
| 凭据访问 | T1110.001、T1552.001 | 默认口令表、配置/脚本中的凭据 |
| 发现 | T1046、T1082、T1016、T1018 | 端口/邻居/网络配置发现 |
| 横向移动 | T1210、T1021.004、T1570 | 漏洞再利用、SSH、工具传输 |
| 命令与控制 | T1071.001、T1071.004、T1090、T1090.003、T1573、T1568.001/.002、T1105 | HTTP(S)/DNS/Tor/多跳代理/加密通道/fast flux/DGA/下载 |
| 影响 | T1498、T1498.001、T1498.002、T1499.002/.003、T1496 | 直接洪泛、反射放大、应用层耗尽、资源劫持（挖矿/代理） |
| 收集/外传 | T1005、T1041 | 与 Loader/RAT 生态重叠 |

## 8. 对照本地代码

### 8.1 Mirai 实验室版攻击向量

注册表在 [attack.c](../mirai/mirai/bot/attack.c#L25-L45)，向量编号在 [attack.h](../mirai/mirai/bot/attack.h#L34-L44)。

| 向量 | ID | 实现文件/函数 | 机制要点 | 本地实测/加固相关 |
|---|---|---|---|---|
| UDP（generic） | 0 | [attack_udp.c](../mirai/mirai/bot/attack_udp.c#L25) `attack_udp_generic` | raw socket、随机端口/载荷；`source` 可伪造（0xffffffff=随机） | 保留原始伪造能力；需 root |
| VSE | 1 | [attack_udp.c](../mirai/mirai/bot/attack_udp.c#L129) `attack_udp_vse` | Valve A2S_INFO 查询，默认 27015 | 固定报文形状 |
| DNS | 2 | [attack_udp.c](../mirai/mirai/bot/attack_udp.c#L230) `attack_udp_dns` | 向本机配置的解析器发随机子域查询；`saddr=LOCAL_ADDR` | 非反射；需要 `domain` 参数 |
| SYN | 3 | [attack_tcp.c](../mirai/mirai/bot/attack_tcp.c#L18) `attack_tcp_syn` | raw TCP、可配标志、随机 seq/ack、可伪造源 | 保留伪造能力 |
| ACK | 4 | [attack_tcp.c](../mirai/mirai/bot/attack_tcp.c#L161) `attack_tcp_ack` | raw TCP ACK/PSH/URG 等；随机载荷 | — |
| STOMP | 5 | [attack_tcp.c](../mirai/mirai/bot/attack_tcp.c#L293) `attack_tcp_stomp` | 握手后取 seq/ack，再发带数据的 ACK+PSH | 源为 `LOCAL_ADDR`；依赖连接成功 |
| GRE IP | 6 | [attack_gre.c](../mirai/mirai/bot/attack_gre.c#L20) `attack_gre_ip` | GRE 内封装 IP/UDP；内层源随机 | raw socket；`gcip` 选项 |
| GRE Ethernet | 7 | [attack_gre.c](../mirai/mirai/bot/attack_gre.c#L162) `attack_gre_eth` | GRE 内封装以太网帧 | 同上 |
| UDP plain | 9 | [attack_udp.c](../mirai/mirai/bot/attack_udp.c#L375) `attack_udp_plain` | 普通 UDP socket connect + send；无伪造 | 高 PPS；无需 raw |
| HTTP | 10 | [attack_app.c](../mirai/mirai/bot/attack_app.c#L26) `attack_app_http` | GET/POST、keep-alive、Cookie、随机 UA、Cloudflare/DOSarrest 状态机 | 连接数上限 256（CNC 可设 1–1024，bot 截断到 256；`conns` 缺省 1）；未见 HTTPS/TLS 发送实现，`ATK_OPT_HTTPS` 未使用 |
| Proxy | 8 | — | 注册被注释（`//add_attack(...PROXY...)`） | 不编译进向量表 |

其他相关实现：

- `attack_parse` 先读 4 字节时长、1 字节向量、1 字节目标数、目标列表（IPv4+掩码）、选项数、选项（key/len/val）；每次 `attack_start` fork 两个进程，子进程 `sleep(duration)` 后杀父进程。见 [attack.c](../mirai/mirai/bot/attack.c#L67-L194)。`ATTACK_CONCURRENT_MAX = 8` 只定义了 `attack_ongoing` 数组（[attack.h](../mirai/mirai/bot/attack.h#L12)），当前 `attack_start` 并未写入该数组，因此 8 不是实际生效的并发上限——这是一个代码事实，不应把常量名当作已实现配额。
- 扫描器：[scanner.c](../mirai/mirai/bot/scanner.c#L53-L173) 的 CIDR allowlist（默认 127.0.0.0/8、最多 8 段、格式错误 fail closed）；[scanner.c](../mirai/mirai/bot/scanner.c#L283-L310) 的编码凭据表；[scanner.h](../mirai/mirai/bot/scanner.h#L9-L13) 的 128 并发/160 pps；只扫 23/2323（[scanner.c](../mirai/mirai/bot/scanner.c#L276)、[scanner.c](../mirai/mirai/bot/scanner.c#L380)）。
- Loader：[loader/src/connection.c](../mirai/loader/src/connection.c) 的 Telnet 状态机与 `detect_elf_arch`；[loader/src/headers/config.h](../mirai/loader/src/headers/config.h) 的编译期默认值（`MIRAI_LOADER_ADDR=127.0.0.1`、端口 8080、最大并发 1024、workers ≤32、超时 10–600 秒）。
- CNC：[cnc/config.go](../mirai/mirai/cnc/config.go#L17-L30) 的默认值（admin `127.0.0.1:23`、API `127.0.0.1:101`、最大攻击时长 300 秒、并发 4、最大 bot 100000、管理连接 32、API 连接 128）；[cnc/attack.go](../mirai/mirai/cnc/attack.go#L81-L92) 的向量表与参数白名单；[cnc/database.go](../mirai/mirai/cnc/database.go#L271-L315) 的时长/冷却/历史事务；[cnc/admin.go](../mirai/mirai/cnc/admin.go#L232-L244) 与 [cnc/api.go](../mirai/mirai/cnc/api.go#L103-L113) 的白名单检查。
- Bot 侧：[main.c](../mirai/mirai/bot/main.c#L68-L89) 自删除与 watchdog 关闭；[main.c](../mirai/mirai/bot/main.c#L140-L162) 的 argv/PR_SET_NAME 随机化；[main.c](../mirai/mirai/bot/main.c#L326-L329) 的 SIGTRAP 处理；[main.c](../mirai/mirai/bot/main.c#L549-L609) 的单实例端口；[killer.c](../mirai/mirai/bot/killer.c#L30) 的 killer 主循环；[table.c](../mirai/mirai/bot/table.c#L46) 的固定 XOR key。

### 8.2 能力矩阵：Mirai 实验室版 / ToxNetV2 / Atomic-Lab

| 能力 | Mirai 实验室版 | ToxNetV2（原版，仅参考） | Atomic-Lab 现状 |
|---|---|---|---|
| 扫描 | Telnet 23/2323；CIDR allowlist（默认 127/8）；凭据表 | 随机公网 IPv4 扫描 + 硬编码 IoT 漏洞 | `propagator-worker`：SSH/Telnet 凭据 + exploit 插件（Check-only 默认）；CIDR Scope、租约 |
| 初始访问 | 默认口令；无 CVE 载荷（本地） | 13 个路由器/IoT 利用分支 + 默认口令 | 插件化：Shellshock、Apache、Struts2、Drupal、Redis、Docker、Log4Shell、Ghostcat、regreSSHion、Webmin、vsftpd 等（见 [ATTACK-COVERAGE.md](ATTACK-COVERAGE.md)） |
| Loader/投递 | 独立 loader（本仓 `mirai/loader`）；架构探测 | 硬编码 dropper URL；wget/tftp/echo | `cmd/loader`、`cmd/packer`；Ed25519+SHA-256 签名制品；memfd 执行 |
| 持久化 | 原版无；Nexcorium 型有（非本地 Mirai 代码） | cron/rc.local/systemd（粗糙、无回滚） | `internal/persist`：cron/systemd/rclocal/profile/userunit/xdg/sshkey + Windows runkey/schtask/startup，install/uninstall/status |
| C2 | 自定义 TCP；明文；固定 XOR 表 | Tox DHT + 好友消息；中心 C2 | TLS 1.3 + SPKI pin + ATM2；Ed25519 签名 rendezvous；Tox 仅 C2 侧管理入口 |
| 管理面 | telnet 风格 admin；本地默认 loopback | Tox 公钥前缀判管理员；自动接受好友 | SSH 公钥、API Bearer（SHA-256 存储）、RBAC、审计、Argon2id |
| 攻击向量 | 10 个向量（UDP/VSE/DNS/UDP-plain/SYN/ACK/STOMP/GRE-IP/GRE-ETH/HTTP） | 20+ 原始 flood（含 raw/线程数/秒数） | `stress`：http/udp/tcp/slowloris/syn/dnsq + teamspeak/raknet/openvpn/vse；Scope 强制、无伪造/无反射、时长/尝试/并发上限 |
| 源地址伪造 | 保留（UDP/SYN/ACK/GRE 可设 `source`） | 部分向量支持 | **不做**（`protocol_floods.go` 用普通 UDP socket） |
| 反射放大 | 无（DNS 向量是直接查询） | 未见（以直接 flood 为主） | **不做**；`ATTACK-COVERAGE.md` 明确“无源伪造、反射或响应等待” |
| 挖矿 | 无 | 无 | **有意缺席**（descriptor only，[ATTACK-COVERAGE.md](ATTACK-COVERAGE.md)） |
| 凭据策略 | 内置字典，随机尝试 | 内置字典 | `CredentialPolicy`：尝试上限/延迟/退避/锁定规避；68 条默认凭据包 |
| 反分析 | 自删除/argv 混淆/SIGTRAP/killer | 单实例锁（不可靠）、Tor 脚本 | `internal/evasion`：三态检查、清理、时间戳、伪装；opt-in |
| 范围约束 | 编译期端点 + 扫描 CIDR allowlist | 无（公网随机） | fail-closed Scope、受保护 IP、Scope 检查在发包前 |

### 8.3 本仓已做的加固（与仍有意的保留）

**已加固（依据代码阅读）**

- CNC 默认只监听 loopback；数据库不再有默认凭据，必须显式提供 DSN 或 db-user/db-password/db-name。[cnc/config.go](../mirai/mirai/cnc/config.go#L17-L30)、[cnc/config.go](../mirai/mirai/cnc/config.go#L112-L114)
- 攻击参数校验：目标数 ≤255（`MaxTargets`）、时长 1..`MaxDuration`（默认 300 秒）、每种向量允许的标志白名单、标志值类型/范围/长度校验；`MaxDuration` 可配置但上限 3600。[cnc/attack.go](../mirai/mirai/cnc/attack.go#L160-L270)
- 白名单在写入攻击历史之前检查，避免被封禁的攻击仍消耗冷却；攻击历史/冷却/时长限制在事务中检查。[cnc/admin.go](../mirai/mirai/cnc/admin.go#L232-L244)、[cnc/database.go](../mirai/mirai/cnc/database.go#L271-L315)
- 扫描器 CIDR allowlist：默认 127/8，最多 8 段，前缀 1..32，非法配置 fail closed；探测发包与 TCP connect 都检查 allowlist。[scanner.c](../mirai/mirai/bot/scanner.c#L53-L173)
- 编译期端点配置默认 loopback（`MIRAI_CNC_HOST`、`MIRAI_SCAN_CALLBACK_HOST` 等）；字符串长度/端口范围编译期校验。[config.h](../mirai/mirai/bot/config.h#L22-L66)
- CNC 读帧有长度上限和 peek 校验，避免半包导致流错位；`handle_cnc_read` 只把完整帧交给 `attack_parse`。[main.c](../mirai/mirai/bot/main.c#L331-L370)
- 单实例使用独立端口（默认 48102），避免与扫描回传 48101 冲突；`ensure_single_instance` 仅在 loopback 上绑定。[config.h](../mirai/mirai/bot/config.h#L35-L39)、[main.c](../mirai/mirai/bot/main.c#L549-L609)
- Tox 集成：C2 侧 `tox-transport` + `internal/toxnet`；只允许 64-hex 管理员公钥、默认拒绝；有界命令/载荷/回复、重放与重复抑制、现有任务账本；Agent 不变。[TOXNET-V2-INTEGRATION.md](TOXNET-V2-INTEGRATION.md)、[CHANGELOG.md](../CHANGELOG.md)

**有意保留（仅限隔离实验）**

- Mirai 的源地址伪造能力（UDP/SYN/ACK/GRE 的 `source` 选项）仍在；raw socket 需要 root。
- killer（杀竞争进程/服务）、自删除、watchdog 关闭、argv/进程名混淆仍在；这与“作者级样本”的行为分析价值有关。
- Mirai 扫描器仍使用 Telnet 凭据表；只是目标被 allowlist 限制在实验网。
- Mirai 仍没有持久化（原版设计）；Nexcorium 型持久化不在本地 Mirai 代码中。

**有意缺席**

- 反射/放大向量（DNS/NTP/Memcached/CLDAP/SSDP 等）；Atomic 的 stress 引擎不做源伪造和反射。
- 挖矿（仅 descriptor，未实现）[ATTACK-COVERAGE.md](ATTACK-COVERAGE.md)。
- ToxNetV2 的破坏模块（`brick`/`killer`/`locker`）、随机公网扫描、硬编码 dropper、原始 20+ flood 模板、Tox 文本命令直通 `popen` 等，均未移植（见 [TOXNET-V2-RESEARCH.md](TOXNET-V2-RESEARCH.md)）。
- 黑产租赁、支付、代理市场等商业功能不在本仓库范围。
- 对真实公网目标的扫描/攻击：Atomic 通过 Scope 和授权策略禁止；Mirai 实验室版通过 CIDR allowlist 与 loopback 默认值收缩。

**风险提示（操作层面）**：本仓 Mirai 实验室版保留了 raw socket、源地址伪造、killer 与自删除，因此**不要把运行了该 bot 的虚拟机接到桥接/公网网卡**；CNC 默认 loopback 与扫描 allowlist 只降低误伤范围，不把“原始攻击能力”变成安全。所有实验应在无出站的隔离虚拟网络中运行。

## 9. 结论与实验建议

1. **入口仍是“默认口令 + 已知漏洞”**。IoT 设备的补丁滞后和停产是根因；CISA KEV 与厂商公告是优先级列表。CVE-2023-1389、CVE-2023-33538、CVE-2025-29635 的案例说明，管理面暴露与默认口令会把“认证后/相邻网络”的漏洞变成规模化入口。
2. **DDoS 图像要分开画**：Mirai 系源码是直接洪泛/协议泛洪；反射放大是另一类依赖第三方反射器的攻击。二者常在同一个僵尸网络服务里同时出售，但技术机制、检测信号和缓解手段不同。
3. **持久化不是 Mirai 的原始特征**，而是现代变种（Nexcorium）和 P2P 家族（Mozi）为了抗清除加入的。检测时不能只找“Mirai 不持久化”的旧结论。
4. **C2 的“去中心化”不等于安全**：Tox/DHT/ENS 隐藏的是地址，不是命令语义；ToxNetV2 原版还有自动加好友、公钥前缀判管理员、文本命令直通 shell 等设计缺陷。本仓的 Tox 集成把入口限制在 C2 侧、走现有任务账本，避免复制这些缺陷。
5. **实验室能力建议**：
   - 增加 Check-only 的 IoT CVE 指纹/检测插件（CVE-2017-17215、CVE-2023-1389、CVE-2023-33538、CVE-2025-29635、CVE-2024-3721 等），只做版本/指纹确认，不投递载荷；
   - 增加 Telnet/HTTP 蜜罐，采集 loader 命令序列（`cat /bin/busybox`、`wget`、`tftp`、`echo -e` 写文件）用于检测规则；
   - 对 stress 引擎补充“反射放大”的**模拟**研究时，应独立建模，不与现有 Scope 内直接洪泛混在一起；当前“不做反射、不做伪造”是优点，应保持。
6. **检测优先级**：WAN 侧 23/2323/7547/37215/80/443/8080 的扫描与登录失败；IoT 网段出站 23/2323；设备出站 `wget/tftp` 与 `/bin/busybox` 读取；`/etc/rc.local`、`/etc/inittab`、systemd、crontab 的非授权变更；出站 48101、DHT UDP、.onion/ENS 解析；同一 ASN 内大量相同 UA/路径的 L7 请求。

## 10. 来源

以下均为本报告实际检索/使用的公开资料（检索日期 2026-12-31）。标注“经转述”的条目表示原始报告未能直接抓取，但内容经 The Hacker News 等二手来源引用；用于事实的细节以 NVD/厂商公告为准。

1. CISA, "Heightened DDoS Threat Posed by Mirai and Other Botnets" (TA16-288A), 2016-10-14（2017-10-17 修订）. https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets
2. CISA, "UDP-Based Amplification Attacks" (TA14-017A), 2014-01-17（2019-12-18 修订）. https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks
3. MITRE ATT&CK, "Network Denial of Service: Reflection Amplification" (T1498.002), v19. https://attack.mitre.org/versions/v19/techniques/T1498/002/
4. M. Antonakakis et al., "Understanding the Mirai Botnet", USENIX Security 2017. https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis
5. Y. Zhu et al., "Devils in the Clouds: An Evolutionary Study of Telnet Bot Loaders", arXiv:2211.14790, 2022. https://arxiv.org/abs/2211.14790
6. FortiGuard Labs（Vincent Li）, "Tracking Mirai Variant Nexcorium: A Vulnerability-Driven IoT Botnet Campaign", 2026-04-17. https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign
7. The Hacker News（Ravie Lakshmanan）, "Mirai Variant Nexcorium Exploits CVE-2024-3721 to Hijack TBK DVRs for DDoS Botnet", 2026-04-18（2026-04-22 更新）. https://thehackernews.com/2026/04/mirai-variant-nexcorium-exploits-cve.html
8. NVD, CVE-2024-3721. https://nvd.nist.gov/vuln/detail/CVE-2024-3721
9. NVD, CVE-2017-17215. https://nvd.nist.gov/vuln/detail/CVE-2017-17215
10. NVD, CVE-2023-33538. https://nvd.nist.gov/vuln/detail/CVE-2023-33538
11. NVD, CVE-2023-1389. https://nvd.nist.gov/vuln/detail/CVE-2023-1389
12. NVD, CVE-2025-29635. https://nvd.nist.gov/vuln/detail/CVE-2025-29635
13. Palo Alto Networks Unit 42（Asher Davila, Malav Vyas, Chris Navarrete）, "A Deep Dive Into Attempted Exploitation of CVE-2023-33538", 2026-04-16. https://unit42.paloaltonetworks.com/exploitation-of-cve-2023-33538/
14. D-Link, "SAP10469: DIR-823X End-of-Life", 2025-09-29（2026-04-23 更新）. https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10469
15. 360 Netlab（Alex.Turing, Hui Wang）, "Mozi, Another Botnet Using DHT", 2019-12-23. https://blog.netlab.360.com/mozi-another-botnet-using-dht/
16. LACNIC（Guillermo Pereyra）, "Mozi: The Botnet That Was Shut Down in 2023 but Continues to Infect Devices", 2026-12-02. https://blog.lacnic.net/en/mozi-botnet/
17. LACNIC（Guillermo Pereyra）, "Mozi, a 'Zombie' Malware that Continues to Infect Devices in the LACNIC Region", 2026-12-08. https://blog.lacnic.net/en/mozi-malware-zombi/
18. CERT-In, "Mozi IoT Botnet", 2020-11-12. https://www.cert-in.org.in/s2cMainServlet?VACODE=CIVA-2020-1833&pageid=PUBVA01（本次抓取连接超时；内容要点经检索引擎摘要核对）
19. IMDA（转引 FortiGuard Labs, 2025-08）, "Mirai-based botnet resurges to target Media industry". https://www.imda.gov.sg/-/media/imda/files/regulations-and-licensing/regulations/advisories/infocomm-media-cyber-security/mirai-based-botnet-resurges-to-target-media-industry.pdf（本次因 PDF 内容类型未能直接抓取；仅使用标题/摘要级信息）
20. Security Affairs（Pierluigi Paganini）, "New Mirai botnet hides C2 server in the Tor network to prevent takedowns", 2019-08-01. https://securityaffairs.com/89237/malware/mirai-botnet-tor-c2.html
21. deepfield public research, "Kimwolf" README, updated 2026-03-15. https://raw.githubusercontent.com/deepfield/public-research/refs/heads/main/kimwolf/README.md
22. CloudSEK, "Botnet Loader-as-a-Service Infrastructure Distributing RondoDoX and Mirai Payloads", 2025-09-25. https://www.cloudsek.com/blog/botnet-loader-as-a-service-infrastructure-distributing-rondodox-and-mirai-payloads（本次抓取被 403 拦截；内容经 THN 转述）
23. Cloudflare（Marek Majkowski）, "Memcrashed - Major amplification attacks from UDP port 11211", 2018-02-27. https://blog.cloudflare.com/memcrashed-major-amplification-attacks-from-port-11211/
24. Cloudflare, "DDoS threat report for 2024 Q4", 2025-01-21. https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/
25. Cloudflare, "DDoS threat report for 2025 Q4", 2026-02-05. https://blog.cloudflare.com/ddos-threat-report-2025-q4/
26. Redis, "Redis security", n.d.（2026-12-31 访问）. https://redis.io/docs/latest/operate/oss_and_stack/management/security/
27. Docker, "Protect the Docker daemon socket", n.d.（2026-12-31 访问）. https://docs.docker.com/engine/security/protect-access/
28. NVD, CVE-2014-6271（Shellshock）. https://nvd.nist.gov/vuln/detail/CVE-2014-6271
29. NVD, CVE-2021-44228（Log4Shell）. https://nvd.nist.gov/vuln/detail/CVE-2021-44228
30. NVD, CVE-2022-0543（Redis Lua sandbox escape）. https://nvd.nist.gov/vuln/detail/CVE-2022-0543
31. NVD, CVE-2019-15107（Webmin）. https://nvd.nist.gov/vuln/detail/CVE-2019-15107
32. NVD, CVE-2011-2523（vsftpd 2.3.4 后门）. https://nvd.nist.gov/vuln/detail/CVE-2011-2523
33. Cisco Talos, "TALOS-2026-2440: TOTOLINK X2000R boa Firmware Update Unsigned Firmware vulnerability" (CVE-2026-10141), 2026. https://eu.talosintelligence.com/vulnerability_reports/TALOS-2026-2440
34. SEC Consult, "House Of Keys: Industry-wide HTTPS Certificate And SSH Key Reuse Endangers Millions Of Devices Worldwide", 2015-11. https://sec-consult.com/blog/detail/house-of-keys-industry-wide-https/
35. JSOF, "Ripple20", 2020-06. https://www.jsof-tech.com/ripple20/
36. Forescout, "Amnesia:33: Analyzing Critical Vulnerabilities in IoT and OT Devices", 2020-12. https://www.forescout.com/blog/amnesia33-analyzing-critical-vulnerabilities-in-iot-and-ot-devices/
37. MITRE ATT&CK, "Dynamic Resolution: Fast Flux DNS" (T1568.001), v19（2026-12-31 访问）. https://attack.mitre.org/versions/v19/techniques/T1568/001/
38. MITRE ATT&CK, "Dynamic Resolution: Domain Generation Algorithms" (T1568.002), v19（2026-12-31 访问）. https://attack.mitre.org/versions/v19/techniques/T1568/002/
39. MITRE ATT&CK, "Password Guessing" (T1110.001), v19（2026-12-31 访问）. https://attack.mitre.org/versions/v19/techniques/T1110/001/
40. 360 Netlab, "The Mostly Dead Mozi and Its Lingering Bots", 2021. https://blog.netlab.360.com/the-mostly-dead-mozi-and-its-lingering-bots/
41. Fortinet, "Condi DDoS Botnet Spreads via TP-Link's CVE-2023-1389", 2023-06-20. https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389
42. BitSight TRACE 相关摘要（H96 Android TV boxes 广告欺诈/住宅代理）: https://mallory.ai/stories/019fb400-9486-728d-8070-144ea06cfbc3
43. ESET Research（Miloš Čermák, Ivan Bešina, Michal Škuta）, "Who killed Mozi? Finally putting the IoT zombie botnet in its grave", 2023-11-01. https://www.eset.com/blog/en/research/who-killed-mozi-finally-putting-the-iot-zombie-botnet-in-its-grave/
44. Security Affairs, "BASHLITE Botnets peaked 1 Million Internet of Thing Devices". https://securityaffairs.com/50824/iot/bashlite-botnets.html
45. Spamhaus, "Spam botnets: The fall of Grum and the rise of Festi", 2012-08-16. https://submit.spamhaus.org/resources/spam-botnets-the-fall-of-grum-and-the-rise-of-festi/

> 说明：来源 18/19/22 本次未能直接取得原文，仅用于背景/家族级描述，未用于 CVSS、版本号等精确断言；精确事实均来自 NVD、厂商公告或可直接抓取的研究文章。
