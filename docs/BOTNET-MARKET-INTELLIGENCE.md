# 互联网僵尸网络与相关黑产市场：公开来源研究综述

> 用途：Atomic-Lab 隔离实验室研究的外部市场侧认知  
> 检索截止：2026-12-26；所有数字均标注发布机构、年份/数据期与链接  
> 边界：仅基于公开威胁情报、新闻报道、学术论文与执法公告；不访问、不购买、不联系任何犯罪市场，不提供卖家联系方式、入群/访问/购买路径或规避执法的方法。

## 0. 执行摘要

- **这是一个分层、分工且高度竞争的服务市场，不是单一的“僵尸网络商店”。** 底层是 IoT 设备/代理带宽与恶意软件，中层是 DDoS 租赁、窃密器、Loader、RAT、钓鱼套件，上层是 IAB、RaaS 与勒索谈判；同一批基础设施常被多个环节复用。[Positive Technologies 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
- **DDoS 是最标准化、最低价的入口产品。** 2024–2025 年挂牌样本中，DDoS-as-a-Service 报价 **10–600 美元/月、中位数 20 美元/月**；经纪撮合的 DDoS 攻击为 **30–2,000 美元/案**，工具订阅最低宣传到 **1 美元**。两组口径不同，不能混用。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)；[Kaspersky 2026](https://www.kaspersky.it/about/press-releases/kaspersky-rileva-offerte-di-attacchi-ddos-sul-darknet-a-partire-da-30-dollari-con-servizi-ddos-as-a-service-disponibili-a-partire-da-1-dollaro)
- **IoT 僵尸网络正从“只打 DDoS”转向“多用途资产”。** Aisuru/Kimwolf 同时被用于 DDoS 与住宅代理；Cloudflare 估计其规模 **100 万–400 万主机**，2025 年峰值达 **31.4 Tbps、持续 35 秒**。[Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/)；[Cloudflare 2025 Q4](https://blog.cloudflare.com/ddos-threat-report-2025-q4/)
- **公开的唯一较具体 IoT 租价来自 Aisuru：2024 年 8 月广告为 150 美元/天–600 美元/周，宣称最高 2 Tbps。** 其余多数 IoT 家族只有技术/规模报告，没有可验证的公开价目表。[KrebsOnSecurity 2025-05-20](https://krebsonsecurity.com/2025/05/krebsonsecurity-hit-with-near-record-6-3-tbps-ddos/)
- **RaaS 的分成没有统一比例。** 公开研究常见“affiliate 70–90%”或个案 80/20；同时存在固定月费、一次性授权、收入分成和押金+信誉门槛。[PT 2025](https://global.ptsecurity.com/en/about/news/positive-technologies-study-reveals-successful-cyberattacks-nett-5x-profits/)；[Chainalysis 2024](https://www.chainalysis.com/blog/NCA-OFAC-sanctions-Dmitry-Khoroshev-LockBit-ransomware-2024/)
- **执法有效但效果短暂。** 对美国 2022 年 12 月起两波 booter 查封的量化评估显示：首波被查封站点过半在**中位 1 天**内重现，第二波全部在**中位 2 天**内重现；首波使全球 DDoS 流量下降 **20–40%**，但总体效果最长约 **6 周**。[USENIX Security 2025 / arXiv:2502.04753](https://arxiv.org/abs/2502.04753)
- **对 Atomic-Lab 的启示不是“补齐黑产功能”，而是补齐可测量、可隔离、可审计的实验能力。** 优先项：统一策略与隔离、项目/租户边界、配额与冷却、按项目计量与观测；真实支付、托管、代理出口、信誉市场等只应作为研究/防御对象，不应进入产品能力。

## 1. 市场地图与商业模式

| 层级/市场 | 卖出什么 | 常见收费方式 | 主要买家/衔接 | 公开例证 |
|---|---|---|---|---|
| DDoS-for-hire（booter/stresser） | 攻击流量、控制面板、按目标/时长/强度配置 | 月订阅、按次/按天/按周、套餐 | 攻击者、游戏/黑产竞争者、勒索者 | PT 2026；Kaspersky 2026；Cloudflare 2025 |
| IoT 僵尸网络租赁/出售 | 受感染设备、“botnet chunk”、面板访问 | 按天/周、月租、分销、整体出售 | DDoS 分销商、代理服务商、其他黑产 | Aisuru；KimWolf；Condi；Gafgyt |
| MaaS（窃密器/Loader/RAT） | 恶意软件、构建器、C2、更新、面板 | 月费、终身授权、一次性源码 | affiliates、初入行者、RaaS affiliate | RedLine；AMOS；PT 2025/2026 |
| PhaaS（钓鱼即服务） | 钓鱼套件、托管、反检测、模板 | 订阅/一次性；低价套餐为主 | 诈骗者、凭据窃取者 | PT 2026；Europol IOCTA 2025 |
| RaaS（勒索软件即服务） | 勒索软件、泄露站点、谈判/收款支持 | 分成、月订阅、一次性授权、合作项目 | affiliates、IAB | PT 2025/2026；Chainalysis 2026 |
| IAB（初始访问代理） | 已攻陷的企业网络/主机访问 | 一次性出售、利润分成 | RaaS affiliates、APT、其他犯罪者 | PT 2026；Chainalysis 2026 |
| 住宅代理/ORB/流量变现 | 受感染设备 IP、带宽、转售代理池 | 按节点/天、按 GB、批量折扣 | 爬虫、撞库、垃圾邮件、点击欺诈、数据抓取 | 911 S5；Aisuru/Kimwolf；PolarEdge |

**结构性判断（公开证据支持）：**

1. **分工细化，但边界可重叠。** 2023 年 Fortinet 观察到名为 Condi 的 Mirai 衍生 DDoS 机器人同时通过 Telegram 宣传“DDoS 即服务”和出售恶意软件源码。[Fortinet 2023-06-20](https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389)
2. **同一感染集可多次变现。** 2026 年美国司法部新闻稿称 KimWolf 采用“cybercrime as a service”模式，将受感染设备访问权出售给其他网络犯罪者，并被用于 DDoS；该 botnet 被指发出超过 **25,000 条攻击指令**。[DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos)
3. **标准化产品打价格战，高价值环节赚溢价。** DDoS 与 logs 的中位挂牌价低至 **20 美元**，而漏洞利用中位价 **27,500 美元**、35% 的 exploit 挂牌超过 **100,000 美元**；市场同时存在超低价标准化服务和高价定制能力。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)

## 2. DDoS-for-hire：订阅、按次与勒索

### 2.1 产品形态与定价分层

公开广告普遍把 DDoS 包装成可自助下单的“云服务”：购买后获得面板/机器人入口，选择目标、时长、强度与并发。PT 对 2024–2025 年挂牌的归纳显示，套餐差异点包括：**最大攻击时长、产生流量、并发攻击数、两次攻击间的等待/冷却时间、附加管理功能**；部分卖家提供免费短时测试或“失败退款”以建立信任。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)

| 报价口径 | 公开数字 | 数据时间/发布 | 来源 | 解读限制 |
|---|---|---|---|---|
| 历史月订阅 | 最低约 **15 欧元/月** | 2018 | [Europol IOCTA 2018](https://www.europol.europa.eu/sites/default/files/documents/iocta2018.pdf) | 以当时被查封的大型平台为例，不能代表 2026 年 |
| 学术样本典型价 | **10–20 美元/月** | IMC 2019 论文 | [Collier et al. 2019](https://dl.acm.org/doi/10.1145/3355369.3355592) | 反映更早期样本，用于说明“低价大众化”长期存在 |
| DDoSaaS 挂牌月价 | **10–600 美元/月，中位 20 美元/月** | 2024–2025 挂牌；2026-08 发布 | [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) | 只统计明码标价的挂牌；不含私下议价 |
| 经纪/定制 DDoS | **30–2,000 美元/案**；工具订阅最低宣传 **1 美元** | 2026-09 发布 | [Kaspersky 2026](https://www.kaspersky.it/about/press-releases/kaspersky-rileva-offerte-di-attacchi-ddos-sul-darknet-a-partire-da-30-dollari-con-servizi-ddos-as-a-service-disponibili-a-partire-da-1-dollaro) | 按目标、时长、限额、功能逐案报价；未说明 1 美元的计费周期 |
| Aisuru 早期租价 | **150 美元/天–600 美元/周**，宣称最高 **2 Tbps** | 2024-08 广告；2025-05 报道 | [KrebsOnSecurity 2025](https://krebsonsecurity.com/2025/05/krebsonsecurity-hit-with-near-record-6-3-tbps-ddos/) | 单一 botnet 的公开频道广告，未经独立成交验证 |
| Aisuru 转售 | 部分容量以“botnet-for-hire”出售，**几百至几千美元** | 2025 Q3 | [Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/) | Cloudflare 未说明对应时长/容量单位 |
| Aisuru/Kimwolf 零售 | 通过 Discord/Telegram，**低至几十美元，最高数千美元**，取决于攻击规模与时长 | 2026 术语页 | [Cloudflare Glossary](https://www.cloudflare.com/learning/ddos/glossary/aisuru-kimwolf-botnet/) | 是分发商零售区间，非统一价目表 |

**结论：** 低价不是异常，而是成熟市场的竞争结果；但“10–20 美元/月”与“几百–几千美元”往往对应不同容量、时长、稳定性和转售层级，不能直接比较，也不应把卖家宣传当作真实成交价。

### 2.2 被公开点名/查处的平台与执法节奏

以下只引用已被执法公告或公开报道点名的历史名称，不提供任何现行访问入口。

- **2018：Webstresser。** 欧洲刑警组织 IOCTA 记述其拥有超过 **136,000 名注册用户**、截至 2018 年 4 月被测量到 **400 万次攻击**；用户最低约 **15 欧元/月**即可租用 stresser/booter。[Europol IOCTA 2018](https://www.europol.europa.eu/sites/default/files/documents/iocta2018.pdf)
- **2022-12：Operation PowerOFF 首轮大规模查封。** 英国 NCA 称，FBI、荷兰警方与 Europol 协作查封 **48 个**热门 booter 站点。[NCA 2022-12-15](https://nca-newsroom.prgloo.com/news/ddos-for-hire-services-taken-out-in-international-operation)
- **2024-12：第二波大型 PowerOFF。** 波兰 CBZC 称，15 国参与，关停 **27 个** booter/stresser 平台，并确认法国、德国 **3 名管理员**；公告点名 `zdstresser.net`、`orbitalstress.net`、`starkstresser.net` 等。[CBZC 2024-12-11](https://cbzc.policja.gov.pl/bzc/aktualnosci/460,CBZC-w-miedzynarodowej-operacji-PowerOFF.html) 美国司法部同日宣布查封 **27 个域名**并起诉 **2 名被告**。[DOJ 2024-12-11](https://www.justice.gov/usao-ak/pr/2-defendants-charged-us-courts-part-global-crackdown-booter-services-offering)
- **2025-05：PowerOFF 继续。** Europol 协调波兰抓获 **4 名管理员**，涉及 `Cfxapi`、`Cfxsecurity`、`neostress`、`jetstress`、`quickdown`、`zapcut` 六个平台（据称 2022–2025 年运营）；美国查封 **9 个域名**。[Europol 2025-05-07](https://www.europol.europa.eu/media-press/newsroom/news/ddos-for-hire-empire-brought-down-poland-arrests-4-administrators-us-seizes-9-domains)
- **执法效果评估。** arXiv/USENIX Security 2025 对 2022 年 12 月以来两波查封的量化研究显示：首波后过半被查封站点在中位 **1 天**内重现，第二波全部在中位 **2 天**内重现；重现域名访问量下降 **80–90%**；首波使全球 DDoS 流量下降 **20–40%**（UDP 攻击显著），第二波影响很小；总体效果最长约 **6 周**，地下讨论显示对用户风险感知和部分运营者退出有累积影响。[USENIX Security 2025](https://arxiv.org/abs/2502.04753)

### 2.3 常见攻击向量与时长

- **2024 Q4 的 L3/4 观测：** Cloudflare 列出的前三大向量为 **SYN flood 38%、DNS flood 16%、UDP flood 14%**；Mirai 相关攻击占当季网络层 DDoS 的 **6%**，环比增长 **131%**。[Cloudflare 2025-01-21](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)
- **破纪录攻击通常很短：** 2024-10-29 的 **5.6 Tbps UDP** 攻击持续 **80 秒**，来自 **13,000+ 台 IoT 设备**，由 Mirai 变种发起；2025 年 Aisuru 的 **31.4 Tbps** 攻击仅持续 **35 秒**。[Cloudflare 2025-01-21](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)；[Cloudflare 2026-02-05](https://blog.cloudflare.com/ddos-threat-report-2025-q4/)
- **2025 Q3：** Aisuru 先后打出 **29.7 Tbps** 与 **14.1 Bpps** 的峰值；Cloudflare 当季拦截 **1,304 次** Aisuru 超大流量攻击，环比增长 **54%**。[Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/)
- **广告中的向量：** Kaspersky 对 2026 年样本的统计称，**92%** 的 DDoS 服务广告提及 L7，**74%** 提及 L4（TCP/UDP/DNS flood），仅 **9%** 明确提及自主 L3 方法；这些是营销描述，不等于实际能力或成功率。[Kaspersky 2026](https://www.kaspersky.it/about/press-releases/kaspersky-rileva-offerte-di-attacchi-ddos-sul-darknet-a-partire-da-30-dollari-con-servizi-ddos-as-a-service-disponibili-a-partire-da-1-dollaro)

### 2.4 DDoS 勒索（Ransom DDoS / RDDoS）

- **模式：** 先发勒索信，威胁不付款就发动/继续 DDoS；可能先做一次短时“示范攻击”证明能力；给出付款期限（常为比特币等加密资产），并威胁加价或升级；也有大量“只威胁不攻击”的空洞勒索。[Cloudflare：What is a ransom DDoS attack?](https://www.cloudflare.com/learning/ddos/ransom-ddos-attack/)
- **公开比例（仅指被 Cloudflare 防护、且遭 DDoS 的客户自报）：**
  - 2024 Q4：**12%** 的受攻击客户报告被威胁或勒索，较 Q3 **+78%**、较 2023 Q4 **+25%**；10/11/12 月分别为 10%/13%/14%。[Cloudflare 2025-01-21](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)
  - 2025 Q2：报告被威胁或勒索的比例较 Q1 **+68%**、较 2024 Q2 **+6%**；**2025 年 6 月约三分之一**受访者称遭威胁或勒索。[Cloudflare 2025 Q2](https://blog.cloudflare.com/ddos-threat-report-for-2025-q2/)
- **限制：** 这是客户自报的“被威胁/被勒索”比例，不是支付比例，也不是全互联网发生率；RDDoS 与加密勒索软件应分开统计。公开资料不足以给出可信的全球 RDDoS 收入或平均赎金。

## 3. IoT 僵尸网络：家族、租赁与规模

> 关键纠偏：**Mozi 不是 Mirai 变种**；它是 2019 年出现、融合多种 IoT 恶意代码的 P2P 僵尸网络，只因引擎误标而常与 Mirai 混在一起。**PolarEdge 也不是 DDoS 租赁品牌**，公开研究把它归为面向高级犯罪/APT 的 ORB（运营中继盒）/代理中继网络。将它们与 Aisuru、Condi 等一并视为“可租 DDoS 商品”会误导市场判断。[LACNIC 2026-12-02](https://blog.lacnic.net/en/mozi-botnet/)；[XLab 2025-10-29](https://blog.xlab.qianxin.com/smoking-gun-uncovered-rpx-relay-at-polaredges-core-exposed/)

| 家族/项目 | 与 Mirai 的关系 | 公开规模/活动（年份） | 变现证据与价格 | 来源 |
|---|---|---|---|---|
| **Mirai 及其源码生态** | 2016 年源码泄露后的架构基座；大量变种沿用其传播/攻击代码 | 2024 Q4 占 Cloudflare 网络层 DDoS 的 6%；5.6 Tbps 纪录攻击由 Mirai 变种发起 | 大量克隆被用于 DDoS-for-hire；无统一“Mirai 官方租金” | [Cloudflare 2025-01](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)；[Krebs 2025-05](https://krebsonsecurity.com/2025/05/krebsonsecurity-hit-with-near-record-6-3-tbps-ddos/) |
| **Mozi** | **不是 Mirai**；2019 年出现的 P2P/DHT 混合家族 | 2023-08 活动在印度、中国骤降；ESET 发现 kill switch 剥夺其大部分功能；残余节点仍在传播（LACNIC 2026） | 360 发现 bot、ftp、ssh 多类节点；ftp/ssh 节点为挖矿木马并使用同一钱包；bot 节点具备 Mirai 协议 DDoS 子任务。**无公开租赁价** | [ESET 2023-11-01](https://www.eset.com/blog/en/research/who-killed-mozi-finally-putting-the-iot-zombie-botnet-in-its-grave/)；[360 Netlab 2021](https://blog.netlab.360.com/the-mostly-dead-mozi-and-its-lingering-bots/)；[LACNIC 2026](https://blog.lacnic.net/en/mozi-botnet/) |
| **Gafgyt / Bashlite** | 与 Mirai 并行的老牌 IoT/Linux DDoS 家族（2014 起） | 2025-01 发现的 `x86` 变种感染 **100 万+** IoT 设备；该变种无传播功能、仅 6 条硬编码命令 | 历史上被视为最早以 botnet-as-a-service 方式出售的 IoT 家族之一；该变种无公开租价 | [Virus Bulletin 2025](https://www.virusbulletin.com/uploads/pdf/conference/vb2025/papers/Tracking-the-IoT-botnets-bloodline-code-footprints-dont-lie.pdf)；[NSFOCUS](https://nsfocusglobal.com/botnet-trend-report-9/) |
| **Hajime** | 独立的 P2P IoT 僵尸网络，非 Mirai 派生 | IEEE Access 2024 网络望远镜研究估计其 2016–2023 年累计涉及约 **3,340 万个唯一源 IP**（不是同时在线数） | 本次检索未见可信的公开租赁报价或成熟 DDoS 商品化证据；研究价值在 P2P 持久性与测量 | [IEEE Access 2024](https://ieeexplore.ieee.org/document/10613408) |
| **Condi** | Mirai 衍生 | 2023 年中活跃；利用 TP-Link Archer AX21 的 CVE-2023-1389（2023-03 中披露）扩散；样本自 5 月底增多 | Fortinet 发现其 Telegram 频道同时宣传 **DDoS-as-a-service** 与出售恶意软件源码；**未公开价格** | [Fortinet 2023-06-20](https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389) |
| **Hail Cock** | Mirai 变种 | 2024 年末至 2025 年初被披露；攻击 DigiEver DVR、TP-Link 等暴露设备，含未分配 CVE 的 RCE | 具备 DDoS 能力；公开报告未给出价格/租赁模式 | [TWCERT/CC 2025-01-24](https://www.twcert.org.tw/newepaper/cp-146-8403-14fda-3.html) |
| **ShadowV2** | Mirai 衍生（LZRD 架构） | 2025-10 下旬 AWS 中断期间扩散至 7 个行业、多国；利用 D-Link、TP-Link、DD-WRT、DigiEver、TBK 等 **8 个已知漏洞** | 具备 UDP/TCP/HTTP DDoS；研究者判断可能是测试性活动；**无公开租金/售价** | [Fortinet 2025-11-26](https://www.fortinet.com/blog/threat-research/shadowv2-casts-a-shadow-over-iot-devices) |
| **Aisuru / Kimwolf** | Mirai 类 IoT/Android TV 僵尸网络 | Cloudflare 估计 **100 万–400 万主机**；2025 年峰值 **31.4 Tbps/35 秒**；2026-01 Krebs 称 Kimwolf 感染 **200 万+** 非认证 Android TV 盒子 | **DDoS-for-hire + 住宅代理**：2024-08 广告 $150/天–$600/周；2025 年分销商报价数百至数千美元；2026 DOJ 称超 25,000 条攻击指令、出售设备访问权 | [Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/)；[Cloudflare 2025 Q4](https://blog.cloudflare.com/ddos-threat-report-2025-q4/)；[Krebs 2025-05](https://krebsonsecurity.com/2025/05/krebsonsecurity-hit-with-near-record-6-3-tbps-ddos/)；[Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/)；[DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos) |
| **PolarEdge** | 非 Mirai、非 DDoS 租赁；ORB/代理中继 | XLab 2025-10：确认 **140 个** RPX 服务器、**25,000+** 受感染设备 IP（自 2024-07 起）、**40 个**国家和地区 | 将受感染 IoT/边缘设备纳入代理池并提供远程命令执行；定性为 infrastructure-as-a-service malware，主要服务于隐蔽中继；**无公开零售价** | [XLab 2025-10-29](https://blog.xlab.qianxin.com/smoking-gun-uncovered-rpx-relay-at-polaredges-core-exposed/) |

**IoT 侧的经济学要点：**

- **“卖攻击”与“卖设备访问”是两种不同商品。** 前者按攻击时长/带宽出售；后者按设备/流量供代理、抓取、撞库或其他下游利用。Aisuru/Kimwolf 同时覆盖两者；KimWolf 案中 DOJ 的表述明确指向“出售受感染设备访问权给其他网络犯罪者”。[DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos)
- **多数家族没有公开价目表。** 研究论文和厂商报告通常只给规模、感染机制、攻击功能；公开价格信息集中在少数被执法的平台和 Aisuru 广告。不能用 Aisuru 的单一价格外推整个 IoT 市场。
- **botnet 收入估计高度依赖假设。** Smirnova & Holt 对 2019 年执法后采集的 **42 个** booter/stresser 站点的估算认为，运营者潜在收入可达“数万美元或更多”，依据包括订阅层价格和部分卖家自报的约 **1,000 名**客户；这不是审计收入，且客户数和付费层级多为卖家自述。[Smirnova & Holt 2024](https://www.tandfonline.com/doi/full/10.1080/01639625.2024.2373346)
- **执法后的“残余生命力”是常态。** Mozi 即使被 kill switch 削弱，2026 年仍有研究人员观测到残余传播；Aisuru/Kimwolf 在 2026 年 3 月被 disruption、5 月其管理员又被刑事指控，说明治理是持续过程；其生态是否被完全清除，公开信息仍不足以判断。[LACNIC 2026](https://blog.lacnic.net/en/mozi-botnet/)；[DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos)；[USENIX Security 2025](https://arxiv.org/abs/2502.04753)

## 4. MaaS、PhaaS、RaaS 与 IAB

### 4.1 相邻服务的公开价格与商业条款

| 服务/产品 | 公开价格或分成 | 时间/样本 | 来源 | 备注 |
|---|---|---|---|---|
| RedLine Stealer 许可 | **150 美元/月** 或 **900 美元/终身** | ESET 2024-11 发布 | [ESET 2024](https://www.eset.com/blog/en/research/life-crooked-redline-analyzing-infamous-infostealers-backend/) | 含面板、生成样本、C2、Telegram 外传配置；2024-10 Operation Magnus 查封 |
| Atomic macOS Stealer（AMOS） | **3,000 美元/月**（2023-05 为 1,000 美元/月） | 2024-05 观察 | [Sophos 2024](https://www.sophos.com/en-us/blog/atomic-macos-stealer-leads-sensitive-data-theft-on-macos) | macOS 窃密器，公开频道广告；反映高端 MaaS 溢价 |
| 恶意软件挂牌中位价 | 窃密器 **400 美元**；Loader **500 美元**；Crypter **70 美元**；勒索软件 **7,500 美元**（最高 320,000 美元） | 2023–2024 Q3，2025-03 发布 | [PT 2025](https://global.ptsecurity.com/en/about/news/positive-technologies-study-reveals-successful-cyberattacks-nett-5x-profits/) | 挂牌中位价，非成交价；与 RedLine 月费不是同一口径 |
| RAT 中位价 | **1,000 美元**；46% 的 RAT 挂牌在 100–1,000 美元 | 2024–2025 挂牌，2026-08 发布 | [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) | RAT 功能范围极广，价格差异大 |
| 窃取日志（stealer logs） | 中位 **20 美元**；订阅 **20–100 美元/月**；单条记录可低至几美分 | 2024–2025 挂牌，2026-08 发布 | [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) | 新鲜度、唯一性、私密日志、地区/服务专精度影响定价 |
| 企业访问（IAB） | 中位 **600 美元**；常见 100–1,000 美元；30% 含管理员权限 | 2024–2025 挂牌，2026-08 发布 | [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) | 一次性出售为主；权限、行业、地域造成巨大差异 |
| RaaS 分成 | **70–90%** 归参与者；LockBit 典型 **80% affiliate / 20% 运营者** | PT 2025-03；Chainalysis 2024-05 | [PT 2025](https://global.ptsecurity.com/en/about/news/positive-technologies-study-reveals-successful-cyberattacks-nett-5x-profits/)；[Chainalysis 2024](https://www.chainalysis.com/blog/NCA-OFAC-sanctions-Dmitry-Khoroshev-LockBit-ransomware-2024/) | 因团伙、时期和角色而异；也有月费、一次性授权和押金模式 |
| RaaS 入伙门槛 | 押金 **0.05 BTC（约 5,000 美元）** + 地下信誉 | 2023–2024 Q3 | [PT 2025](https://global.ptsecurity.com/en/about/news/positive-technologies-study-reveals-successful-cyberattacks-nett-5x-profits/) | 是部分团伙要求，不是行业统一标准 |
| 勒索软件链上支付 | 2024 初估 **8.1355 亿美元**，后修正为 **8.92 亿美元**；2025 年 **>8.2 亿美元**，预计最终可能 >9 亿美元 | Chainalysis 2025-02；2026-02 | [Chainalysis 2025](https://www.chainalysis.com/blog/crypto-crime-ransomware-victim-extortion-2025/)；[Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/) | 链上已识别支付，不等于总损失/总收入；会随归因修订 |
| IAB 链上收入 | 2025 年至少 **1,400 万美元**，同比大致持平 | Chainalysis 2026-02 | [Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/) | 同期勒索支付约为其 **58 倍**；IAB 流入常领先勒索支付/泄露约 30 天 |

### 4.2 商业模式的共同点

- **“即服务”= 把门槛打包。** RedLine 的面板允许 affiliate 配置采集内容、生成样本、查看数据并接入 Telegram 机器人；ESET 在 2023 年样本中定位到 **1,000+ 个**托管 RedLine 面板的唯一 IP。[ESET 2024](https://www.eset.com/blog/en/research/life-crooked-redline-analyzing-infamous-infostealers-backend/)
- **RaaS 是合作制而非单一订阅制。** PT 将 RaaS 商业模型列为月订阅、合作分成、一次性授权、联合运营等； affiliates 不必具备深度技术能力，但需依赖运营者的工具、泄露站点和收款/谈判支持。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
- **IAB 与企业访问市场是“非标品”市场。** 每份访问的权限、行业、地理、安全态势都不同，因此以一次性出售/利润分成而非订阅为主；PT 的 2026 报告给出中位 **600 美元**，但同时强调高价值访问远高于此，不能将中位数当作所有企业访问的价格。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
- **PhaaS 与 AI 增值服务在向低门槛发展。** PT 2026 的钓鱼服务挂牌中，**45%** 低于 100 美元、**42%** 在 101–1,000 美元；Deepfake-as-a-Service 订阅最高约 **50 美元/月**，提供换脸、图像/视频生成和语音合成。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
- **IAB 与 RaaS 的水位关系。** Chainalysis 2026 观察到 IAB 链上流入的峰值通常领先勒索支付和受害者泄露约 **30 天**，并将 IAB 视为勒索生态的领先指标；但这只是相关性，且 IAB 并非只服务勒索软件。[Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/)

## 5. 变现方式：不仅是“打 DDoS”

| 变现方式 | 机制 | 公开价格/规模例证 | 典型公开案例与注意事项 |
|---|---|---|---|
| DDoS 租赁/攻击服务 | 出租带宽/时长/面板 | DDoSaaS 中位 **20 美元/月**；Aisuru **150 美元/天–600 美元/周** | 低价、标准化、复购依赖稳定性；多数收入不公开 |
| DDoS 敲诈 | 以攻击或持续攻击威胁索取赎金 | Cloudflare 受害客户自报：2024 Q4 **12%**；2025-06 约三分之一 | 常与真实攻击混合；支付数据不透明，勿把“被威胁”当“已付款” |
| 加密挖矿 | 在受控主机/服务器挖矿 | Mozi 的 ftp/ssh 节点为挖矿木马，并使用同一钱包 | 与 DDoS 常并存；收益随币价/难度波动，公开收益数据少 [360 Netlab 2021](https://blog.netlab.360.com/the-mostly-dead-mozi-and-its-lingering-bots/) |
| 住宅代理/ORB/流量转售 | 把受感染 IP/带宽转售给代理池或下游 | PT：住宅代理节点 **0.10 美元/节点/天**起；Krebs/Synthient：Maskify 对 Kimwolf 代理流量报价 **0.30 美元/GB** | 911 S5 曾涉及 **1,900 万+** 唯一 IP、约 **190 个**国家；Aisuru/Kimwolf 通过代理服务分流 [FBI 2024](https://www.fbi.gov/investigate/cyber/alerts/2024/guidance-on-the-911-s5-residential-proxy-service)；[Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/) |
| 垃圾邮件/群发 | 出售群发能力、邮箱库、绕过反垃圾基础设施 | PT：**3.50 美元/天** 或 **1 美元/1 万条邮箱地址** | 也用于钓鱼投递和恶意软件分发 [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) |
| 撞库/凭据验证/账号接管 | 用代理池隐藏来源、验证窃取凭据、自动登录 | PT：验证/检查工具 **100–1,000 美元/月**；Aisuru 代理被用于撞库等 | Krebs 称 Synthient 在 ByteConnect/Plainproxies 相关代理流量中观察到针对邮箱和热门网站的大规模撞库 [Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/)；[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) |
| 窃取日志/Cookie/凭据/钱包 | 窃密器采集后按批/按订阅出售 | 日志中位 **20 美元**；RedLine 采集浏览器 Cookie、保存的密码、加密钱包等 | 数据新鲜度、唯一性、企业访问权限决定溢价；原始日志到高价值访问之间还有验证/加工层 [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)；[ESET 2024](https://www.eset.com/blog/en/research/life-crooked-redline-analyzing-infamous-infostealers-backend/) |
| 点击欺诈/恶意流量 | 浏览器扩展、受控节点制造虚假流量/重定向 | PT：完整恶意流量套件报价 **25,000 美元**；单个受感染流量节点 **0.50–2 美元** | 属于“流量变现”而非典型 botnet 租赁，但与住宅代理生态共享资产 [PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/) |
| 勒索软件 | 加密+窃取数据+双重/三重勒索，RaaS 分工 | 2025 年链上支付 **>8.2 亿美元**；中位支付 **59,556 美元** | 与 DDoS 勒索是不同产品；RaaS 通过 IAB/affiliate 接入，部分基础设施与僵尸网络/代理生态重叠 [Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/) |

**关于“占比”：** 本次检索未找到可信、可复现的“全球僵尸网络收入按变现方式分布”数据。厂商报告中的百分比多是其遥测样本中的攻击活动/指令份额（例如特定观测期内 Mirai 家族占指令数 68%），不是收入份额，不能当作市场占比。[NSFOCUS 2025 报告摘要](https://nti.nsfocus.com/api/v2/report/pdf/?file=2025_Botnet_Trends_Report_20250409.pdf)

## 6. 市场基础设施与生态

### 6.1 渠道类型、支付、托管与信任机制（只描述类型，不提供访问路径）

- **渠道类型：** 公开网络论坛、Telegram 频道/机器人、Discord 服务器、暗网市场/论坛、私密群组与直接私聊。Kaspersky 对 2026 年样本的统计是：经纪型 DDoS 参与者 **65%** 在犯罪论坛推广、**35%** 用 Telegram/Discord；PT 的 4,300 条挂牌来自 **38 个**论坛、市场和 Telegram 频道；Aisuru 的分销商在 Discord/Telegram 向买家出售容量。[Kaspersky 2026](https://www.kaspersky.it/about/press-releases/kaspersky-rileva-offerte-di-attacchi-ddos-sul-darknet-a-partire-da-30-dollari-con-servizi-ddos-as-a-service-disponibili-a-partire-da-1-dollaro)；[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)；[Cloudflare Glossary](https://www.cloudflare.com/learning/ddos/glossary/aisuru-kimwolf-botnet/)
- **支付：** 加密资产是勒索、暗网托管与部分服务交易的主要结算层；Chainalysis 以链上数据估计勒索支付和 IAB 收入；PT 也把加密货币列为 CaaS 全球化的促成因素。并非所有交易都上链，链上数据只覆盖可归因部分。[Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/)；[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
- **托管/防弹主机：** Chainalysis 2026 指出，金融动机犯罪者与国家关联行为者共用防弹托管和住宅代理网络；Aisuru/Kimwolf 生态中，代理服务商、住宅代理主机与攻击基础设施出现重叠；Krebs 报道 Kimwolf 相关聊天成员在 Discord 关闭后抱怨难以找到可靠“bulletproof”托管。[Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/)；[Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/)
- **中介/托管（escrow）与信誉：** PT 2025 描述，平台托管服务暂时扣留买家资金，待商品/服务确认交付后放款；通常由管理员或高信誉用户运营，收取**至少 4%** 的交易金额作为费用，费率由论坛设定。RaaS 入伙则要求押金和地下信誉；DDoS 卖家以免费测试、失败退款、公开频道口碑争夺客户。[PT 2025](https://global.ptsecurity.com/en/about/news/positive-technologies-study-reveals-successful-cyberattacks-nett-5x-profits/)；[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
- **退出骗局与不可靠性：** 犯罪市场没有可执行的合同救济，退出骗局是结构性风险。2024 年 ALPHV/BlackCat 被指在收取大额赎金后卷走 affiliate 资金并消失，成为当年勒索支付下降的因素之一；更广义的暗网市场（如 2024 年 Incognito Market）也出现管理员宣布退出并卷走资金的事件。[CyberScoop 2025](https://cyberscoop.com/ransomware-payments-drop-35-percent-2024-chainalysis/)；[TRM Labs 2026](https://www.trmlabs.com/resources/blog/operator-of-incognito-market-sentenced-to-30-years-for-global-darknet-drug-trafficking)
- **执法钓鱼/诱饵：** 公开执法行动会使用查封域名、替换页面和欺骗性域名影响供需与信任；研究显示这类“数字影响”对部分用户的风险感知有累积作用，但单次查封很快被替代。[USENIX Security 2025](https://arxiv.org/abs/2502.04753)

### 6.2 近年主要执法与 disruption 时间线

| 时间 | 行动/对象 | 公开结果（按公告口径） | 来源 |
|---|---|---|---|
| 2018-04 | Webstresser（booter） | 当时最大 DDoS 租赁市场之一；136,000+ 注册用户、截至 2018-04 记录 400 万次攻击；低价约 €15/月 | [Europol IOCTA 2018](https://www.europol.europa.eu/sites/default/files/documents/iocta2018.pdf) |
| 2022-12 | Operation PowerOFF 首轮 | 查封 **48** 个热门 booter 站点 | [NCA 2022-12-15](https://nca-newsroom.prgloo.com/news/ddos-for-hire-services-taken-out-in-international-operation) |
| 2024-05 | Operation Endgame 第一阶段 | 全球 **100+** 服务器被查、**2,000+** 恶意域名被处置、**4 人**被捕（亚美尼亚 1、乌克兰 3）、资产冻结 **6,900 万欧元** | [BKA 2024-05-30](https://www.bka.de/DE/Presse/Listenseite_Pressemitteilungen/2024/Presse2024/240530_PM_Endgame.html)；[Swissinfo 2024](https://www.swissinfo.ch/eng/four-arrested-in-major-european-cybercrime-sting/79092708) |
| 2024-05 | 911 S5 住宅代理僵尸网络 | 涉及 **1,900 万+** 唯一 IP、约 **190** 个国家、**613,841** 个美国 IP；创始人/管理员被捕 | [FBI 2024-05-29](https://www.fbi.gov/investigate/cyber/alerts/2024/guidance-on-the-911-s5-residential-proxy-service)；[DOJ 2024-05](https://www.justice.gov/archives/opa/pr/911-s5-botnet-dismantled-and-its-administrator-arrested-coordinated-international-operation) |
| 2024-10 | Operation Magnus（RedLine/META） | 荷兰 **3** 台服务器被查、**2** 个域名被扣、比利时羁押 **2 人**、美国解封对 1 名嫌疑人的指控；两家族共享运营者 | [DOJ 2024-10-29](https://www.justice.gov/usao-wdtx/pr/us-joins-international-action-against-redline-and-meta-infostealers)；[ESET 2024](https://www.eset.com/blog/en/research/life-crooked-redline-analyzing-infamous-infostealers-backend/) |
| 2024-12 | Operation PowerOFF | **27** 个平台被关停、15 国参与；**3** 名管理员在法/德被确认；美国起诉 **2** 人 | [CBZC 2024-12-11](https://cbzc.policja.gov.pl/bzc/aktualnosci/460,CBZC-w-miedzynarodowej-operacji-PowerOFF.html)；[DOJ 2024-12-11](https://www.justice.gov/usao-ak/pr/2-defendants-charged-us-courts-part-global-crackdown-booter-services-offering) |
| 2025-05 | Operation PowerOFF | 波兰逮捕 **4** 名管理员，涉及 **6** 个平台；美国查封 **9** 个域名 | [Europol 2025-05-07](https://www.europol.europa.eu/media-press/newsroom/news/ddos-for-hire-empire-brought-down-poland-arrests-4-administrators-us-seizes-9-domains) |
| 2025-05 | Operation Endgame 第二阶段 | **300+** 服务器被关停/处置、**650+** 域名被控制、发出 **20** 份国际逮捕令 | [Spamhaus 2025-05-23](https://www.spamhaus.org/resource-hub/malware/botnets-disrupted-worldwide-operation-endgame-is-back/) |
| 2026-03 | Aisuru、KimWolf、JackSkid、Mossad 的 C2 基础设施 | 美国 DOJ 宣布法院授权行动；四网络合计被指感染“数百万”设备、发动约 **30 Tbps** 攻击；合作方 Team Cymru 称 **300 万+** 设备 | [DOJ 2026-03-19](https://www.justice.gov/usao-ak/pr/authorities-disrupt-worlds-largest-iot-ddos-botnets-responsible-record-breaking-attacks)；[Team Cymru 2026-03-19](https://www.team-cymru.com/post/team-cymru-doj-iot-ddos-botnet-disruption) |
| 2026-05 | KimWolf 管理员刑事指控 | 加拿大籍嫌疑人被控运营 KimWolf；DOJ 称其采用“cybercrime as a service”模式，botnet 发出 **25,000+** 条攻击指令 | [DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos) |

## 7. 趋势与规模：2024–2026 公开报告中的信号

### 7.1 DDoS 规模：数量与峰值同时上升（Cloudflare 遥测口径）

| 指标 | 2024 | 2025 | 来源 |
|---|---|---|---|
| Cloudflare 拦截的 DDoS 攻击总数 | **2,130 万**（同比 +53%） | **4,710 万**（同比 +121%） | [Cloudflare 2025-01](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)；[Cloudflare 2026-02](https://blog.cloudflare.com/ddos-threat-report-2025-q4/) |
| 网络层（L3/4）攻击 | **1,140 万** | **3,440 万**（同比增两倍以上） | [Cloudflare 2026-02](https://blog.cloudflare.com/ddos-threat-report-2025-q4/) |
| 已披露最大单次攻击 | **5.6 Tbps**，80 秒，13,000+ IoT 设备，Mirai 变种 | Q3 **29.7 Tbps / 14.1 Bpps**；Q4 **31.4 Tbps / 35 秒**，Aisuru-Kimwolf | [Cloudflare 2025-01](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)；[Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/)；[Cloudflare 2026-02](https://blog.cloudflare.com/ddos-threat-report-2025-q4/) |
| Aisuru 相关拦截 | — | 2025 年初至 Q3 累计 **2,867** 次；Q3 单季 **1,304** 次超大流量攻击（环比 +54%） | [Cloudflare 2025 Q3](https://blog.cloudflare.com/ddos-threat-report-2025-q3/) |
| Ransom DDoS 客户自报 | Q4 受攻击客户 **12%** 报告被威胁/勒索 | Q2 较 Q1 **+68%**；6 月约三分之一受访者 | [Cloudflare 2025-01](https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/)；[Cloudflare 2025 Q2](https://blog.cloudflare.com/ddos-threat-report-for-2025-q2/) |

**解读：** 2025 年的数量跃升与 Aisuru/Kimwolf 的大规模、超短时攻击密切相关；Cloudflare 只覆盖其自身网络，不能直接外推为“全网攻击总量”。但“数量翻倍、峰值从 5.6 Tbps 到 31.4 Tbps、攻击时长以秒计”这一组同源观测足以说明：**瞬时带宽密度比持续时长更能描述当前超大规模 DDoS 的形态。**

### 7.2 六个结构性趋势

1. **从“单一 DDoS 工具”到“多用途资产”。** Aisuru/Kimwolf 同时做 DDoS 与住宅代理；其代理流量被用于数据抓取、撞库、垃圾邮件、钓鱼等；Kimwolf 与 Aisuru 共享代码/基础设施，显示运营者以同一感染集开发多条收入线。[Cloudflare Glossary](https://www.cloudflare.com/learning/ddos/glossary/aisuru-kimwolf-botnet/)；[Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/)；[DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos)
2. **边缘/IoT 设备仍是最大供给池，且消费级设备成为主战场。** 受影响对象包括路由器、DVR、摄像头、Android TV 盒子、电子相框；Kimwolf 专门利用出厂预装代理软件的未认证 Android TV 设备；PolarEdge 利用 IoT/边缘设备与 VPS 构建 ORB。[Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/)；[XLab 2025-10](https://blog.xlab.qianxin.com/smoking-gun-uncovered-rpx-relay-at-polaredges-core-exposed/)
3. **零日与 n-day 并存：前者用于快速扩张，后者用于低成本长尾。** Aisuru 在 2025 年 1 月被指纳入了 Cambium Networks cnPilot 路由器的未知零日；Condi 在 CVE-2023-1389 披露约两个月后即大规模利用；ShadowV2 在 2025 年仍利用可追溯至 2009 年的旧漏洞。[Krebs 2025-05](https://krebsonsecurity.com/2025/05/krebsonsecurity-hit-with-near-record-6-3-tbps-ddos/)；[Fortinet 2023-06](https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389)；[Fortinet 2025-11](https://www.fortinet.com/blog/threat-research/shadowv2-casts-a-shadow-over-iot-devices)
4. **RaaS/IAB 继续产业化，信任与分成是竞争核心。** 2025 年勒索攻击声称量增长约 **50%**，链上支付却下降约 **8%**；中位支付升至 **59,556 美元**（+368%）；全部被勒索组织中仅约 **28%** 支付（可能为历史低位）。这说明“更多攻击、更少支付、单笔更高”的分化，而不是犯罪收入线性增长。[Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/)
5. **AI 目前更像“提效层”，不是已证实的自主运营层。** Europol IOCTA 2025 称生成式 AI 正被用于提高社会工程效果、自动化犯罪流程；PT 2026 观察到 AI 用于个性化钓鱼、代码生成、受害者沟通，RaaS 面板出现 AI 谈判助手，Deepfake-as-a-Service 订阅最高约 50 美元/月。但 ENISA 2026 评估认为，2025 年攻击者主要使用消费级 AI **增强既有技能**，而非取得突破性能力。本次检索未见经独立验证的“AI 自主运营大规模 DDoS 僵尸网络”公开案例；对“AI 驱动 botnet”的营销应保持审慎。[Europol IOCTA 2025](https://www.europol.europa.eu/cms/sites/default/files/documents/Steal-deal-repeat-IOCTA_2025.pdf)；[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)；[ENISA TL 2026](https://www.enisa.europa.eu/sites/default/files/2026-09/ENISA%20Threat%20Landscape%202026_Final.pdf)
6. **执法持续加压，但市场通过“重现、迁移、去中心化”吸收冲击。** PowerOFF 查封站点迅速重现；Mozi 的残余节点延续多年；Kimwolf 被指使用以太坊 ENS 文本记录更新 C2 地址，以降低查封影响；Aisuru/Kimwolf 在 2026 年 3 月被 disruption 后，5 月又出现管理员刑事指控，说明执法是持续拉锯而非一次清零。[USENIX Security 2025](https://arxiv.org/abs/2502.04753)；[Krebs 2026-01](https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/)；[LACNIC 2026](https://blog.lacnic.net/en/mozi-botnet/)；[DOJ 2026-05](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos)

## 8. 对 Atomic-Lab 的对照启示

> 前提：Atomic-Lab 是隔离实验室研究项目，不是黑产服务平台。以下对照用于识别“黑产服务为何能规模化”的组织能力，并转化为**实验隔离、计量与防御研究**需求；不把真实交易、真实代理出口或真实客户运营作为目标。

| 专业僵尸网络/黑产服务的公开能力 | Atomic-Lab 现状（据仓库文档） | 应补齐的实验/防御能力（不含真实交易） | 优先级 |
|---|---|---|---|
| **多租户/客户隔离、角色与权限**：affiliate 面板、分销商、运营者分权；RedLine 面板有独立账号/许可/构建标识 | 已有用户、API token scope、Admin SSH 公钥映射、RBAC；但无明确“项目/租户”边界；同一 C2 上的 jobs/assets/artifacts 未按项目隔离。[README](../README.md)；[架构](ARCHITECTURE.md) | 在用户/RBAC 之上增加 `project/tenant` 维度：jobs、assets、findings、artifacts、credentials、audit 均带项目归属；跨项目访问默认拒绝；只允许本地管理员创建项目，无公开注册 | P0 |
| **套餐、配额、并发与冷却**：DDoSaaS 按攻击时长、流量、并发数、冷却时间分档；Aisuru 按天/周出售；RedLine 按月/终身许可 | 有任务/Job 并发与 stress 模块上限、token bucket 限速，但没有“项目配额账本”、按套餐的时间窗/冷却/预算控制；autopilot 只有一个活跃 job 的粗粒度限制 | 统一配额/预算引擎：每项目每日/每周的任务数、目标数、总时长、并发、字节、存储、冷却时间；所有入口（API/CLI/autopilot/Worker）强制同一策略；超限 fail-closed | P0/P1 |
| **计费与订阅生命周期**：月费、按天/周、终身授权、到期与续费 | 无计费模块；token/enrollment 有 expiry/max_uses，但不是套餐 | **只做离线实验**：合成“配额点/时间窗口”而非金钱；用虚拟租户/虚拟套餐研究不同配额与惩罚对行为的影响；禁止接入真实支付、加密货币或真实用户 | P2（研究） |
| **客户面板与支持**：GUI 面板、模板、状态页、退款承诺、客服/教程 | 已有 HTTPS API、`c2-tool`、Admin SSH、`/metrics` 快照；无自助面板/帮助台 | 只读研究仪表盘（项目配额消耗、任务队列、失败原因、租约/心跳）；实验用“工单”仅面向实验室操作者；不建设对外客服/销售体系 | P2 |
| **多 C2/高可用**：多控制端、P2P、ENS 重指向、域名快速切换、抗查封 | 单 C2、SQLite 单写者、Worker mTLS 租约；已知策略/租约/一致性缺口；internal review 明确“不是可无人值守运行平台” | 不复制抗打击能力；只在一次性 Host-only/内网 VM 中做故障注入与恢复测试（C2 重启、Worker 被杀、租约过期、制品下载失败）；生产部署保持单 C2、隔离、可销毁 | P1（仅隔离测试） |
| **代理网络/住宅代理出口**：Aisuru/Kimwolf、PolarEdge、911 S5 把受感染 IP 变成代理 | 无代理池；有 scope 限定的 stress 模块和 IRC 模块，但不应扩展为真实代理出口 | 不建设真实代理网络；防御研究只用离线/合成代理日志，研究流量相关性、出口信誉、住宅代理滥用检测；确保实验环境无公网出口 | 仅研究/防御 |
| **凭据/日志/钱包变现**：窃密器采集后批量出售、验证、撞库 | 仓库有受显式开关和根目录白名单限制的 post-exploit 模块（凭据采集、勒索模拟、键盘记录等）；仅应在一次性 VM、合成数据下运行 | 将“数据卫生”列为 P0：默认禁用、合成 canary 数据、禁止真实凭据/钱包/个人数据进入实验；对任何采集输出做最小化与自动销毁；不建立日志市场 | P0（防滥用） |
| **信誉、托管、联盟与退出骗局**：论坛信誉、escrow ≥4%、押金、退款承诺 | 无市场/托管/信誉系统 | 只做模型/仿真：agent-based 信任与退出骗局实验、规则审计；不实现真实 escrow、评价、押金或招募 | 仅研究/防御 |

### 8.1 优先补齐顺序（与内部评审对齐）

1. **P0：把“实验边界”变成可执行策略，而不是配置文件。** 内部评审已指出 C2 策略未真正接线、HTTP 重定向可绕过 scope、租约无 fencing、autopilot 可扩越范围等 P0/P1 问题；在增加任何“市场式”功能前，应先修复这些边界，并确保 Agent/Worker 本地策略与服务端策略取交集、默认拒绝。[内部架构评审](ARCHITECTURE-OPTIMIZATION-REPORT.md)
2. **P0：项目/租户隔离与数据卫生。** 这是黑产平台“多客户”能力在防御实验室中的对应物：不是招揽客户，而是保证不同实验、不同快照、不同工件互不污染；凭据/受害数据只允许合成数据，并在实验后自动清理。
3. **P1：统一配额、冷却与计量。** 将“套餐/配额/冷却”抽象为实验调度参数，输出每项目的任务数、目标数、时长、并发、失败率、资源消耗；这能支持对“配额与激励如何影响行为”的可重复研究，也防止单个实验拖垮/污染整台 C2。
4. **P1：观测与审计。** 记录 enrollment、心跳、任务生命周期、租约、制品签名验证、失败分类、跨项目访问拒绝；把日志与指标作为实验一等产物；现有报告已指出日志字段/审计关联/指标不足，应先补齐。
5. **P2：仅离线/仿真的市场机制研究。** 用虚拟租户、虚拟配额点、合成价格表做“套餐设计—配额—滥用/公平性”模拟；不接入真实支付、加密货币、真实用户或外部市场。
6. **P2：只读仪表盘与实验运营工具。** 面向实验室管理员的配额/健康和审计视图即可；不建设对外销售、客服、退款、联盟或评价体系。

### 8.2 明确只应停留在研究/防御视角的内容

- **真实交易与金融化：** 加密货币支付、escrow/托管、订阅扣费、押金、退款、分销佣金、RaaS 分成；即使仅用于“仿真”，也应使用合成账本且不接入外部网络。
- **住宅代理/ORB 运营：** 不把实验资产、受控 VM 或任何真实设备变成代理出口；代理生态只作为检测、测量和取证对象。
- **客户获取与黑产式运营：** 公开注册、Telegram/Discord 店铺、客服 SLA、联盟招募、信誉排行、退出骗局“玩法”。
- **真实凭据/数据变现：** 窃取日志/ Cookie/钱包出售、撞库、账号接管、勒索软件联盟或实际勒索谈判；这些只能以合成数据、仿真流程或纯防御检测研究的形式出现。
- **抗打击/规避执法能力：** 域名快速轮换、分散式/区块链 C2、防弹托管、执法规避、反取证；不把 Mozi/Kimwolf 的“抗删除”经验转成产品特性。对这类现象的研究应服务于**检测与治理评估**。
- **将“市场领先功能”当作产品路线图。** 黑产平台的多租户、面板、套餐、客服、分销，本质是降低违法门槛；Atomic-Lab 的对应物应是**更强的边界、更少的真实数据、更可复现的观测**，而不是更像一个商业僵尸网络平台。

## 9. 公开资料的局限性与读数注意事项

1. **挂牌价 ≠ 成交价。** 地下市场普遍议价，广告可能虚标、掺假或以低价吸引后行骗；PT 只统计“明码标价”的挂牌计算中位数，已排除大量私下交易。[PT 2026](https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/)
2. **样本偏差与可见性偏差。** 论坛/Telegram 帖子、执法查获数据、蜜罐/沙箱数据都只覆盖可见部分；被查处/被曝光的平台更可能进入样本。Kaspersky 的 25.6 万条帖子、PT 的 4,300 条挂牌、Smirnova & Holt 的 42 个站点，样本框和统计口径各不相同。
3. **厂商遥测不是全网普查。** Cloudflare 的数字只覆盖其网络与客户；不同厂商对攻击、bot、客户自报的定义不同；2025 年数量激增可能被单一 botnet/大型活动放大，不能简单外推为全网同比。
4. **执法数据受诉讼与策略影响。** 起诉书、新闻稿中的规模/归属属于指控或调查结论，可能随案件更新；执法机构也会使用诱饵、替换页面和欺骗性域名，地下论坛的“被封”叙事不一定等于真实退出。
5. **估算会修订。** Chainalysis 对 2024 年勒索支付的初估为 **8.1355 亿美元**，2026 年报告修正为 **8.92 亿美元**；2025 年的 **>8.2 亿美元** 也被预计随归因改善升至 >9 亿美元。把任何单年数字当作最终值都不稳妥。[Chainalysis 2025](https://www.chainalysis.com/blog/crypto-crime-ransomware-victim-extortion-2025/)；[Chainalysis 2026](https://www.chainalysis.com/blog/crypto-ransomware-2026/)
6. **bot 数量定义混乱。** “感染设备”“活跃主机”“累计唯一 IP”“botnet chunk”不是同一概念：Aisuru/Kimwolf 的 **100 万–400 万**是区间估计；Hajime 的约 **3,340 万**是 2016–2023 年累计唯一源 IP；四网络 **300 万+** 是特定执法口径。不能把这些数直接相加或互相替代。
7. **价格单位不可通约。** 月费、日费、周费、按案、按 GB、按节点/天、按日志条数、一次性授权各不相同；本报告已并列展示各口径，拒绝强行换算成一个“行业均价”。
8. **历史价格不可直接用于当前决策。** 2018 年 €15/月、2019 年 $10–20/月说明长期低价竞争，但基础设施、防护水平、执法压力和币值均已变化；评估 2026 年市场应以 2024–2026 样本为主。
9. **AI 叙事需降噪。** 厂商/卖家对“AI 驱动攻击”“自主代理”的宣传缺乏统一基准；公开材料更多证明的是文本/代码/语音生成等提效用途，而不是自治 botnet 或自动化勒索谈判的规模化盈利证据。
10. **本报告未进行任何市场接触。** 所有结论均来自可公开访问的页面/PDF；没有购买、询价、注册、加入频道或验证卖家；对 2026 年数据的检索截止为 2026-12-26。

## 10. 引用清单（按一手/二手分组）

### A. 一手：执法、司法、政府间与标准机构

1. DOJ/USAO Alaska（2024-12-11），2 Defendants Charged…27 domains seized：https://www.justice.gov/usao-ak/pr/2-defendants-charged-us-courts-part-global-crackdown-booter-services-offering
2. DOJ/USAO Alaska（2026-03-19），Authorities disrupt world’s largest IoT DDoS botnets：https://www.justice.gov/usao-ak/pr/authorities-disrupt-worlds-largest-iot-ddos-botnets-responsible-record-breaking-attacks
3. DOJ/USAO Alaska（2026-05），Canadian man arrested…KimWolf DDoS botnet：https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos
4. DOJ/USAO WDTX（2024-10-29），U.S. Joins International Action Against RedLine and META Infostealers：https://www.justice.gov/usao-wdtx/pr/us-joins-international-action-against-redline-and-meta-infostealers
5. DOJ（2024-05-29；2025-02-06 更新），911 S5 Botnet Dismantled：https://www.justice.gov/archives/opa/pr/911-s5-botnet-dismantled-and-its-administrator-arrested-coordinated-international-operation
6. FBI（2024-05-29），Guidance on the 911 S5 Residential Proxy Service：https://www.fbi.gov/investigate/cyber/alerts/2024/guidance-on-the-911-s5-residential-proxy-service
7. Europol（2018），IOCTA 2018：https://www.europol.europa.eu/sites/default/files/documents/iocta2018.pdf
8. Europol（2025-05-07），DDoS-for-hire empire brought down…：https://www.europol.europa.eu/media-press/newsroom/news/ddos-for-hire-empire-brought-down-poland-arrests-4-administrators-us-seizes-9-domains
9. Europol（2025），IOCTA 2025 — Steal, deal, repeat：https://www.europol.europa.eu/cms/sites/default/files/documents/Steal-deal-repeat-IOCTA_2025.pdf
10. CBZC（2024-12-11），CBZC w międzynarodowej operacji PowerOFF：https://cbzc.policja.gov.pl/bzc/aktualnosci/460,CBZC-w-miedzynarodowej-operacji-PowerOFF.html
11. UK NCA（2022-12-15），DDoS-for-hire services taken out in international operation：https://nca-newsroom.prgloo.com/news/ddos-for-hire-services-taken-out-in-international-operation
12. BKA（2024-05-30），Operation Endgame 第一阶段：https://www.bka.de/DE/Presse/Listenseite_Pressemitteilungen/2024/Presse2024/240530_PM_Endgame.html
13. ENISA（2026-09），Threat Landscape 2026：https://www.enisa.europa.eu/sites/default/files/2026-09/ENISA%20Threat%20Landscape%202026_Final.pdf

### B. 一手：厂商/学术原始研究

14. Cloudflare（2025-01-21），DDoS threat report for 2024 Q4：https://blog.cloudflare.com/ddos-threat-report-for-2024-q4/
15. Cloudflare（2025），DDoS threat report for 2025 Q2：https://blog.cloudflare.com/ddos-threat-report-for-2025-q2/
16. Cloudflare（2025），DDoS threat report for 2025 Q3 — Aisuru, the apex of botnets：https://blog.cloudflare.com/ddos-threat-report-2025-q3/
17. Cloudflare（2026-02-05），DDoS threat report for 2025 Q4：https://blog.cloudflare.com/ddos-threat-report-2025-q4/
18. Cloudflare（2026），What is the Aisuru-Kimwolf botnet?：https://www.cloudflare.com/learning/ddos/glossary/aisuru-kimwolf-botnet/
19. Cloudflare，What is a ransom DDoS attack?：https://www.cloudflare.com/learning/ddos/ransom-ddos-attack/
20. Kaspersky（2026-09-30，意大利语官网稿），DDoS 报价/工具订阅研究：https://www.kaspersky.it/about/press-releases/kaspersky-rileva-offerte-di-attacchi-ddos-sul-darknet-a-partire-da-30-dollari-con-servizi-ddos-as-a-service-disponibili-a-partire-da-1-dollaro
21. Positive Technologies（2026-08-11），Cybercrime as a Service（2024–2025 数据）：https://global.ptsecurity.com/en/research/analytics/cybercrime-as-a-service/
22. Positive Technologies（2025-03-12），Cyberattacks Nett 5x Profits（2023–2024 Q3 数据）：https://global.ptsecurity.com/en/about/news/positive-technologies-study-reveals-successful-cyberattacks-nett-5x-profits/
23. Chainalysis（2026-02-26），Crypto Ransomware: 2026 Crypto Crime Report：https://www.chainalysis.com/blog/crypto-ransomware-2026/
24. Chainalysis（2024-05），Sanctions on Dmitry Khoroshev / LockBit：https://www.chainalysis.com/blog/NCA-OFAC-sanctions-Dmitry-Khoroshev-LockBit-ransomware-2024/
25. Chainalysis（2025-02-05），Crypto Ransomware 2025：https://www.chainalysis.com/blog/crypto-crime-ransomware-victim-extortion-2025/
26. Anh V. Vu et al.（2025），Assessing the Aftermath，USENIX Security 2025：https://arxiv.org/abs/2502.04753
27. Ben Collier, Daniel R. Thomas, Richard Clayton, Alice Hutchings（2019），Booting the Booters，IMC 2019：https://dl.acm.org/doi/10.1145/3355369.3355592
28. Olga Smirnova, Thomas J. Holt（2024-06-28），Exploring and Estimating the Revenues of Cybercrime-As-Service Providers，Deviant Behavior：https://www.tandfonline.com/doi/full/10.1080/01639625.2024.2373346
29. Fortinet（2023-06-20），Condi DDoS Botnet Spreads via TP-Link CVE-2023-1389：https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389
30. Fortinet（2025-11-26），ShadowV2 Casts a Shadow Over IoT Devices：https://www.fortinet.com/blog/threat-research/shadowv2-casts-a-shadow-over-iot-devices
31. ESET（2023-11-01），Who killed Mozi?：https://www.eset.com/blog/en/research/who-killed-mozi-finally-putting-the-iot-zombie-botnet-in-its-grave/
32. ESET（2024-11-08），Life on a crooked RedLine：https://www.eset.com/blog/en/research/life-crooked-redline-analyzing-infamous-infostealers-backend/
33. 360 Netlab（2021-08-30），The Mostly Dead Mozi and Its’ Lingering Bots：https://blog.netlab.360.com/the-mostly-dead-mozi-and-its-lingering-bots/
34. LACNIC（2026-12-02），Mozi: The Botnet That Was Shut Down in 2023 but Continues to Infect Devices：https://blog.lacnic.net/en/mozi-botnet/
35. QiAnXin XLab（2025-10-29），Smoking Gun Uncovered: RPX Relay at PolarEdge’s Core Exposed：https://blog.xlab.qianxin.com/smoking-gun-uncovered-rpx-relay-at-polaredges-core-exposed/
36. Virus Bulletin（2025-09），Tracking the IoT botnet’s bloodline（Gafgyt x86）：https://www.virusbulletin.com/uploads/pdf/conference/vb2025/papers/Tracking-the-IoT-botnets-bloodline-code-footprints-dont-lie.pdf
37. TWCERT/CC（2025-01-24），Hail Cock：新型 Mirai 變種殭屍網路：https://www.twcert.org.tw/newepaper/cp-146-8403-14fda-3.html
38. NSFOCUS，Botnet Trend Report-9（2018 年度回顾）：https://nsfocusglobal.com/botnet-trend-report-9/
39. S. P. Anh, Y. Nakamura（2024），A Baseline Investigation Into the Evolution and Prevalence of Mirai and Hajime Utilizing a Network Telescope，IEEE Access：https://ieeexplore.ieee.org/document/10613408
40. Sophos（2024），Atomic macOS Stealer leads sensitive data theft on macOS：https://www.sophos.com/en-us/blog/atomic-macos-stealer-leads-sensitive-data-theft-on-macos

### C. 二手：调查报道与行业分析（含原始采访/文件）

41. KrebsOnSecurity（2025-05-20），KrebsOnSecurity Hit With Near-Record 6.3 Tbps DDoS：https://krebsonsecurity.com/2025/05/krebsonsecurity-hit-with-near-record-6-3-tbps-ddos/
42. KrebsOnSecurity（2026-01-08），Who Benefited from the Aisuru and Kimwolf Botnets?：https://krebsonsecurity.com/2026/01/who-benefited-from-the-aisuru-and-kimwolf-botnets/
43. ZDNet（2026-02-02），Massive 31.4 Tbps DDoS attack breaks records：https://www.zdnet.com/article/what-is-aisuru-botnet-ddos-assault/
44. CyberScoop（2025），Ransomware payments dropped 35% in 2024：https://cyberscoop.com/ransomware-payments-drop-35-percent-2024-chainalysis/
45. TRM Labs（2026-02-06），Operator of Incognito Market Sentenced…：https://www.trmlabs.com/resources/blog/operator-of-incognito-market-sentenced-to-30-years-for-global-darknet-drug-trafficking
46. Spamhaus（2025-05-23），Operation Endgame is BACK：https://www.spamhaus.org/resource-hub/malware/botnets-disrupted-worldwide-operation-endgame-is-back/
47. Swissinfo（2024），Four arrested in major European cybercrime sting：https://www.swissinfo.ch/eng/four-arrested-in-major-european-cybercrime-sting/79092708
48. NSFOCUS（2025），2025 Botnet Trends Report 摘要：https://nti.nsfocus.com/api/v2/report/pdf/?file=2025_Botnet_Trends_Report_20250409.pdf

### D. Atomic-Lab 内部文档（用于第 8 节对照）

49. [README](../README.md)
50. [docs/ARCHITECTURE.md](ARCHITECTURE.md)
51. [docs/ARCHITECTURE-OPTIMIZATION-REPORT.md](ARCHITECTURE-OPTIMIZATION-REPORT.md)

> 说明：部分官方页面（如 DOJ、FBI、Europol）对自动化抓取有访问限制，本报告依据可检索到的官方标题、日期与公开摘要引用；关键数字优先以可直接读取的 Cloudflare、Kaspersky、PT、Chainalysis、arXiv、ESET、Fortinet、XLab、Krebs 原始页面核对。对无法直接打开全文的来源，已在正文注明其公告/自报/二手口径。
