# Atomic-Lab 研究备忘：2024–2026 Windows 僵尸网络、加载器与远控生态

> 文档性质：公开威胁情报综述 + 仓库静态阅读 + 防御视角的迭代设计。仅用于隔离实验室、检测规则验证与授权防御研究；本文不包含可执行的恶意代码、真实 C2、凭据或实验室 token。所有“现状”均为公开来源的时点快照，不是连续遥测结论。
>
> 阅读基线：`Y:\do\atomic-lab\README.md`、`ANALYSIS.md`、`research/RESEARCH-EVOLUTION.md`，以及 `internal/agent/postexploit.go`、`internal/persist`、`internal/stealer`、`internal/keylog`、`internal/evasion`、`internal/pack`、`cmd/loader`、`internal/propagation`。未运行样本、未发包、未连接任何 C2。

## 0. 执行摘要

2024–2026 年的 Windows 犯罪软件生态不再是“一个家族包办银行木马、下载器、蠕虫和垃圾邮件”的单体结构，而是围绕**初始访问、加载、窃密、远控和变现**分工的服务链。Emotet、QakBot、TrickBot 等旧命名仍有残余样本或执法档案价值，但新增感染的主要叙事已经转向 Latrodectus、Hijack Loader、Amadey、DarkGate、GuLoader、Raspberry Robin、SocGholish 等加载/投递环节，以及 Lumma、StealC、Rhadamanthys、RedLine/Meta 等信息窃取器。公开报告中的家族名称频繁重叠：同一载荷可被不同厂商命名为 loader、dropper、downloader 或 RAT；因此本文把“家族名”当作追踪标签，而不是稳定的软件边界。

**Top 5 判断：**

1. **模块化服务化继续加深。** 加载器/窃密器以 MaaS、IAB（初始访问经纪）和联盟方式拆分；执法打击会一次性压低某些家族，但需求会流向替代品。Pikabot 在 Operation Endgame 后长期未回归，而 Lumma 在 2025-05 被 Microsoft 协调打击后数周内重建，说明“被打掉”与“灭绝”必须分开评估。
2. **初始访问越来越依赖用户主动执行，而非漏洞利用或宏。** 宏限制、OneNote 拦截后，攻击链迁移到 LNK/ISO/IMG、HTML smuggling、MSI、CHM 等容器；2024–2025 最显著的变化是 ClickFix/假 CAPTCHA、假浏览器更新和语音社工，把“复制粘贴并运行命令”变成主流入口。
3. **身份与会话数据成为核心可变现资产。** 浏览器保存的密码、Cookie/会话令牌、DPAPI 保护密钥、凭据管理器和剪贴板内容比单一银行口令更有价值；窃密器日志可被用于后续 SaaS 接管、VPN/VDI 入侵、横向移动和勒索。MFA 并不能阻止被盗会话 Cookie 的直接重放。
4. **商品化 RAT 与开源 C2 降低了能力门槛。** AsyncRAT/Quasar/DCRat/VenomRAT 等 .NET RAT 和 Havoc/Sliver 等开源 C2 被犯罪与 APT 同时滥用；它们不是传统意义的“僵尸网络”，但与加载器组合后形成可租赁的远控能力。检测应从家族哈希转向行为链：脚本加载、反射执行、进程注入、异常父子关系、服务/任务持久化和外连。
5. **执法行动规模化、生态恢复快速化并存。** 2024 Operation Endgame 与 Magnus、2025 Endgame 后续行动和 Lumma 打击均显示跨境基础设施清除有效；但残余感染、历史 bot 数据、源代码/构建泄露和快速换基础设施使“一次性清零”不可期待。防御方需要按“感染—驻留—窃密—横向—变现”分层布控，而不是只依赖家族黑名单。

**对 Atomic-Lab 的直接结论：** 当前 Windows 侧强在单机任务、三入口持久化、Chromium 旧版窃密、轮询键盘记录、加密容器/落地加载和 DDoS 模拟；明显缺的是 Windows 远程横向统一抽象、SMB/WinRM/WMI 等协议能力、现代浏览器 App-Bound 数据、LSASS/DPAPI 域内秘密、服务/WMI/COM 等高级持久化，以及持久化自愈。最高性价比的前两项应为：**① Windows 横向认证 MVP（先只读分类与 check-only，再在隔离域内启用 SMB/WinRM）**；**② 持久化审计与自愈状态机（多锚点、可观测、带回滚和熔断）**。

## 1. 范围、方法与分类口径

- **检索窗口**：2024-01 至可检索到的 2026 年公开资料；执法事件回溯到必要背景（如 2021 Emotet、2023 QakBot）。产品遥测与季度排名只代表来源方样本，不代表全球感染量。
- **证据等级**：执法通报、CERT 公告、厂商一线研究优先；“威胁情报聚合/二次转述”仅用于补充活跃迹象；单个沙箱记录只能证明“存在该标签样本”，不能证明大规模爆发。
- **活跃度口径**：`活跃`＝2024 后仍有多个独立来源的持续活动；`受挫/沉寂`＝执法或基础设施打击后公开活动显著下降；`历史基线`＝2024–2026 无独立重大新活动，仅作为技术谱系参考。标注“截至 2025/2026 可检索资料”，避免把短暂空窗写成灭绝。
- **名称校正**：题目中的 “DC RAT” 按公开常见写法 **DCRat / Dark Crystal RAT** 处理，MITRE 软件条目为 S9017；不要把 DCRat 与另一俄罗斯系 RAT “DCRAT/DC Rat”商业产品混淆。**FakeBrowserUpdate** 不是单一 PE 家族，而是假更新投递簇（SocGholish、ClearFake、FakeApp 等），不与 SocGholish 重复计为独立家族。**AsyncLoader** 未检索到足够一致的一手权威命名，公开样本中该词常泛指异步/脚本加载器或 AsyncRAT 前置链，本文保留条目但明确不计为已证实独立家族。Havoc、Sliver 是 C2 框架而非僵尸网络，PlugX 更接近定向 APT 工具，因题目点名而纳入并标注属性。

## 2. 家族与组件图谱（37 行，含 31 个点名对象）

| # | 家族/组件 | 类型与谱系 | 公开活跃期与 2024–2026 现状 | 常见投递/执行与观察点 | 主要来源 |
|---:|---|---|---|---|---|
| 1 | Emotet | 银行木马出身，后为模块化加载器/邮件蠕虫 | 2014 起；2021-01 执法接管，2021-11 复苏；2024–2025 仍见零星沙箱标签样本，但无可靠证据恢复 2019–2021 头部规模；按间歇性、低可见度追踪 | malspam、线程劫持、压缩包/Office/链接；宏受限后更多依赖快捷方式或脚本链；曾通过 SMB 横向和邮件地址收割放大 | S1,S2 |
| 2 | QakBot | 银行木马/加载器，曾为最大邮件僵尸网络之一 | 2008 起；2023-08 FBI 主导取缔，2023-12 至 2024-01 出现 MSI 新型；2025-03 DarkAtlas 观察到借助 LinkedIn 等社交平台的 ClickFix 再投递，属于再起而非全面复辟 | 线程劫持邮件、ISO/IMG、MSI→CAB→DLL；后续用假验证码诱导用户运行命令 | S3,S5,S6,S7 |
| 3 | TrickBot | 模块化银行木马/加载器，Emotet/IcedID 后继生态 | 2016 起；2020 多国行动后逐步退化；2024 Operation Endgame 所列打击对象/关联生态含 TrickBot，2025-05 德国 BKA 仍通缉 18 名涉 TrickBot/QakBot 嫌疑人；核心感染链基本被替代 | 垃圾邮件、漏洞利用工具包、SMB 传播历史；当前更多用于理解模块化与横向遗产 | S3,S4,S8 |
| 4 | BazarLoader / BazarCall | 后门/加载器；TrickBot 衍生，Bumblebee 前身之一 | 2020–2022 高峰；BazarCall 用电话回拨伪造订阅续费诱导远程协助；2024–2026 无独立大规模活动证据，作为历史基线；电话社工模式被后续假客服/远程协助攻击继承 | 初始邮件几乎不含恶意附件，以品牌仿冒账单驱动电话；人工指导安装合法远程工具后投毒 | S9,S10 |
| 5 | IcedID | 银行木马→加载器/后门 | 2017 起；2024-05 Endgame 重创；2025 Shadowserver 仍发布历史感染救治数据；其运营关系延续到 Latrodectus，但 IcedID 本身不再是头部新感染加载器 | malspam、漏洞利用、MSI/LNK 等；曾与勒索软件团伙协作；后期更多作为下载器 | S3,S11,S12 |
| 6 | Pikabot | 加载器/下载器 | 2023 初现，2023 下半年上升；2024-05 Endgame 后未见成规模回归；Sekoia 后续评估倾向于“已结束而非休眠”，但结论受可见性限制 | malspam 压缩包、LNK、混淆与反分析、多阶段下载；接替 QakBot 生态的短暂尝试 | S3,S13 |
| 7 | Latrodectus | 后门/加载器，IcedID 谱系继承者 | 2023 下半年试运营，2024-02/03 活动上升；2025-06 印度 CERT 仍称活跃；2025-05 Endgame 2.0 的历史感染通报涵盖 IcedID/Latrodectus | malspam、压缩包/快捷方式/脚本；与 IcedID 基础设施重叠；长周期后门与下载模块 | S11,S12 |
| 8 | DarkGate | 商品化 RAT/加载器，含隐藏 VNC、窃密与下载模块 | 2018 左右出现，2023 起广泛滥用；2024-03/04 通过 Excel 外链 SMB 共享；2024-12 语音社工；2025-12 仍有 ClickFix→HTA 区域预警，显示持续分裂式活跃 | 恶意广告/SEO、Teams 语音诱导远程工具、Excel 外部对象、MSI/HTA/PowerShell；版本迭代快 | S14,S15 |
| 9 | SmokeLoader | 模块化下载器/加载器 | 2011 起；2024-05 Endgame 打击后活动大降；2025 年末区域 CERT 再发活跃预警并提到 CVE-2025-0411 7-Zip MotW 绕过，显示残余/区域性复发，全球规模难量化 | malspam、漏洞利用、压缩包、DLL 侧载；常投递窃密器/勒索前置 | S3,S16 |
| 10 | Amadey | 商品化加载器/机器人，下载信息窃取器与 RAT | 2018 起；2024–2025 持续活跃；2025 公开分析见假 GitHub 仓库、Emmenhtal 及自建 GitLab 分发 StealC | 假软件/破解站、压缩包、脚本下载器、进程注入与注册表/计划任务持久化 | S17 |
| 11 | GuLoader | 高度混淆的 shellcode 下载器（CloudEye） | 2019-12 起；2024–2025 持续被 Zscaler 等技术分析，仍为常见第一阶段下载器；不直接以自身变现，以下载 RAT/窃密器为主 | malspam 压缩包/ISO/IMG/VHD、NSIS、多层加密、反虚拟机、异常处理控制流 | S18 |
| 12 | AsyncLoader（名称待核实） | 可能指异步脚本/反射加载链，而非稳定独立家族 | 公开权威报告未形成一致命名；不应据此建立哈希/规则集。实际可见能力被 AsyncRAT 相关 PowerShell/JavaScript/VBS/HTA 加载链覆盖 | 多阶段脚本、云端托管、反射加载到合法进程；建议作为“加载行为簇”而不是家族入库 | S19 |
| 13 | Hijack Loader | 多阶段加载器，别名 IDAT Loader/DOILoader | 2023 首现，2024 技术演进，2025-08 仍见新样本（Trend Micro 归类 HIJACKLOADER.AA）；活跃的犯罪加载器 | malspam、假软件、压缩包、DLL 侧载、进程注入/模块踩踏、反分析；下游 Lumma/StealC/Remus 等 | S20 |
| 14 | Bumblebee | 下载器/加载器，接替 BazarLoader 的犯罪工具 | 2022 起；2024-02 以 MSI 等手法回归；2024-05 Endgame 重创后 CERT-FR 称活动大降但仍有零星行动；2025 有零星复现报道 | 邮件附件、ISO/VHD、MSI、LNK、快捷方式→脚本；与 Conti/TrickBot 生态有历史关联 | S21,S22 |
| 15 | SocGholish | JavaScript 投递框架/假浏览器更新，常被归为初始访问工具 | 2017 起，长期活跃；2025 Q3 CIS 恶意软件排名第一；2025-11 首次观察到通过其投递 RomCom 载荷 | 被入侵网站注入 JS、SEO/广告、假 Chrome/Firefox 更新弹窗、ZIP/JS 多阶段；可引导执行、窃密、持久化与后续 RAT | S23,S24 |
| 16 | FakeBrowserUpdate（投递簇） | 社会工程投递技术簇，不是单一恶意软件 | 2024–2025 持续演化；ClearFake 等自 2024-05 采用 ClickFix，2025-03 研究称约 9,300 个网站受影响；SocGholish 为最知名实现之一 | 被入侵 Web、虚假更新页、假验证码/Cloudflare Turnstile、剪贴板注入 PowerShell；也可投递 Lumma、DarkGate、AsyncRAT | S23,S25,S26 |
| 17 | Raspberry Robin | USB 蠕虫→下载器/初始访问经纪生态（Storm-0856） | 2021 发现；2024 Silent Push 称其从 USB 蠕虫进化为 IAB，向多个勒索/犯罪团伙供访问；2024 仍有较高流行度，2025 样本持续出现；具体 2026 规模待更多数据 | 可移动介质、LNK、CMD/PowerShell、MSI、Tor 历史基础设施、云托管下载；持久化与横向探针 | S27 |
| 18 | PlugX | 远控/后门，APT 工具（Mustang Panda 等） | 长期存在；2020 起 USB 自动传播变种造成大规模历史感染，2024-04 Sekoia“Unplugging PlugX”与 Ars 报道数百万 IP 仍被波及；属于 APT 工具而非商品僵尸网络，2025 新活动需按定向报告跟进 | DLL 侧载、签名文件、USB 感染、服务/注册表持久化、模块化插件；清除需同时治理 U 盘与隔离网 | S28,S29 |
| 19 | Gh0st RAT 变种 |  leaked 源码衍生的远控家族群 | 原始 Gh0st 年代久远，变种极多（Gh0stCringe、CinaRAT、Gh0st RAT 商用改版等）；作为单一“家族”已无统计意义，但 2024–2026 仍以各类变种出现在定向钓鱼和犯罪远控中，按具体变种评估 | DLL/EXE 投放、进程注入、服务持久化、屏幕/键盘/文件功能；检测依赖协议与行为而非名称 | S30 |
| 20 | Remcos | 商业 RAT，被违规滥用 | 2016 起被广泛滥用；2024–2025 持续出现钓鱼投递（2025-04 阿尔巴尼亚 CERT 技术分析、CERT-UA 相关活动）；活跃商品 RAT，合法销售与犯罪滥用双轨 | 带密码压缩包、PDF/文档诱饵、媒体下载、LNK/JS/HTA/MSI、注册表/启动持久化；功能齐全 | S31,S32 |
| 21 | AsyncRAT | 开源 .NET RAT | 2019 起；2024–2026 长期活跃；2024 MirrorFace 将其深度定制并放入 Windows Sandbox；2025–2026 假 GitHub 仓库/安全工具诱饵与正规化攻击链仍见 | VBS/JS/PowerShell/HTA/SVG/ISO 多阶段、反射加载到 RegAsm/MSBuild 等合法进程、C2 多变体 | S33,S34,S35 |
| 22 | Quasar RAT | 开源 .NET RAT | 2014 起，持续被犯罪与定向团伙使用；VenomRAT 等直接衍生；公开遥测可见但低于 AsyncRAT/Remcos 头部热度，属长尾活跃 | 钓鱼附件、假安装器、DLL 侧载/注入、计划任务/注册表；源码可得导致变种众多 | S36,S37 |
| 23 | NJRat | 老牌 .NET RAT | 2012 起；中东等地长尾活跃，泄露/破解版本众多；2024–2026 无统一大规模爆发数据，但仍是商品 RAT 基础设施的一部分 | 垃圾邮件、即时通讯/社交媒体、恶意压缩包、注册表持久化、插件化窃密/远控 | S38 |
| 24 | DCRat（题目“DC RAT”） | 俄罗斯系商品化 .NET RAT；MITRE 将 S9017 描述为 AsyncRAT 衍生/变体 | 2018 年起；2024 Kaspersky 报道借 YouTube 游戏外挂活动回归；模块化插件、加密配置、AMSI 规避；2024–2026 持续长尾活跃 | 假冒游戏外挂/破解软件、YouTube/Telegram 引流、压缩包、JS/PS 加载链；按插件计费 | S39,S40 |
| 25 | VenomRAT | 基于 Quasar RAT 的改造远控 | 2020 前后出现；Proofpoint 数据 2022 首见，2024 年中至 2025 夏流行度上升，主要针对拉美酒店/餐饮并由多个未归因团伙使用；属活跃商品 RAT | 钓鱼邮件/压缩包、脚本加载、混淆与反分析；反射加载、模块化窃密与远控 | S41 |
| 26 | Havoc | 开源后渗透 C2 框架（Demon agent） | 2022 发布；2024–2026 被犯罪与国家级团伙使用，常与 Sliver、Brute Ratel 同列；降低 C2 开发门槛，但不是自传播僵尸网络 | 钓鱼 LNK/ISO/压缩包→加载器→Havoc Demon；灵活 profile、睡眠/注入/代理模块；重点是检测 C2 配置与 shellcode 加载 | S42,S43 |
| 27 | Sliver | BishopFox 开源跨平台 C2/植入框架 | 2019 起开源；长期被 APT 和红队滥用，implant 支持 mTLS/WireGuard/HTTP(S)/DNS 等；2024–2026 仍为常见“离地”C2，商品僵尸网络属性弱 | 钓鱼/供应链/漏洞后部署，合法工具与系统服务滥用；检测看重进程行为、命名管道、证书与 beacon 特征，不能仅凭默认字串 | S44,S45 |
| 28 | Lumma Stealer（LummaC2） | 商品化信息窃密器 MaaS | 2022 起；2024 成为头部窃密器之一；2025-05-21 Microsoft 宣布协调行动，3/16–5/16 识别逾 394,000 台 Windows 主机受影响并切断约 2,300 个域名；多家二次来源称数周内重建，按“受挫但活跃”评估 | 假破解站、恶意广告、SEO、ClickFix/假 CAPTCHA、假更新、GitHub/社交平台；浏览器凭据/Cookie、加密钱包、会话数据 | S46,S47 |
| 29 | Raccoon Stealer | 信息窃密器 MaaS | 2019 起；2022-03 运营者被捕、基础设施被拆；随后曾出现 Raccoon v2 回归；2024-12 司法通报称运营者被判刑，品牌不再是头部，但同类 MaaS 填补空缺 | 恶意广告/假更新、钓鱼、破解软件；浏览器、邮件、钱包数据；服务端租用模式 | S48 |
| 30 | RedLine Stealer | 头部信息窃密器 MaaS | 2020 起，2023 达到高峰；2024-10 Operation Magnus 多国查封服务器/域名/Telegram 并逮捕，之后残余与仿冒仍需监控；按“遭重大打击、残余存在”评估 | 假安装器、恶意广告、游戏外挂、Telegram 频道；Chrome/Edge/Firefox 凭据、Cookie、VPN、钱包等；曾为初始访问主要来源 | S49,S50 |
| 31 | Meta Stealer | 信息窃密器 MaaS，与 RedLine 关联 | 2021–2022 出现，后与 RedLine 同被 Operation Magnus 打击（2024-10）；残余样本/变种可能存在，但独立大规模活动显著下降 | 针对企业邮箱与钓鱼；浏览器凭据、Keychain 等；GO 语言变体 | S49 |
| 32 | AgentTesla | .NET 信息窃密器/键盘记录器/下载器 | 2014 起，常青树；2024–2026 仍经常出现在邮件附件与钓鱼遥测中，品牌分散、低于 Lumma 头部热度但稳定 | Office/PDF 诱饵、压缩包、SFX/RAR、MSI/NSIS、脚本；邮件凭据、浏览器、FTP/VPN、键盘记录；SMTP/Telegram/FTP 外传 | S51 |
| 33 | FormBook / XLoader | FormBook 为 Windows 窃密器，XLoader 为其商业衍生产物（跨 Windows/macOS） | FormBook 2016 起，长期商品化；XLoader 2020–2021 起向 macOS 扩展；2024–2026 仍见 malspam 与破解软件链，但热度被 Lumma/StealC 等压制 | 钓鱼附件、恶意广告/破解站、加载器投递；浏览器、邮件客户端、剪贴板、键击；模块化高版本迭代 | S52 |
| 34 | StealC | 信息窃密器 MaaS，Amadey 下游常见载荷 | 2023 起，2024 快速增长；2025 StealC v2 引入更结构化加密 C2、MSI/PowerShell 载荷支持；2026-01 摩洛哥 DGSSI 仍发预警，按活跃评估 | 假软件/GitHub/GitLab、Amadey/Emmenhtal 下游；浏览器凭据/Cookie、钱包、系统数据；以轻量、易集成著称 | S17,S53 |
| 35 | Rhadamanthys | 模块化信息窃密器 MaaS | 2022-08/09 出现，频繁更新；2025-10 DGSSI 预警与 NCSC 2025-03 至 11 月历史感染通报表明仍活跃；2025 后期活动受执法关注 | 假安装器/更新、钓鱼、邮件、恶意广告；浏览器/Cookie/钱包、截图、文件收集；多语言地区化 | S54,S55 |
| 36 | SystemBC | 代理/后门/加载组件（常称 Social Network? 公开研究中为匿名代理与 C2 中间层） | 2018 左右起，常作为勒索团伙的代理和下载通道；2024-05 Endgame 打击对象之一，爱尔兰 NCSC 2024-06 发布历史感染通报，按“受挫但残余”评估 | 常由其他加载器或漏洞投递；SOCKS 代理、持久化服务、辅助横向和投递；以流量代理为主不等于独立窃密器 | S3,S56 |
| 37 | DeepLoad（2026 观察项） | 新兴无文件加载器，ClickFix 投递 | 2026-04-30 尼日利亚 ngCERT 预警：AI 生成混淆、内存执行、mshta.exe、持久化；属于早期预警，独立一线厂商长文与全球规模尚待补证 | 假浏览器错误→Windows Run 对话框粘贴 PowerShell→mshta 内存加载；应加入监测而非直接给出高置信归因 | S57 |

**读表说明：**

- “仍见样本”不等于“头部活跃”。Emotet、QakBot、SmokeLoader 的残余样本与执法后的区域性回流，不能外推为 2019–2021 规模的僵尸网络。
- Raccoon、RedLine、Meta 的执法结局不同：被捕/判决、基础设施扣押和品牌退场不是同一时点，公开来源中的“回归”可能由相同源码的不同运营者实现。
- 2025–2026 年的 Lumma 重建、DarkGate ClickFix、StealC v2 与 DeepLoad 来源质量不均；后文路线图不依赖这些单一报告推动武器化，而用于检测面优先级。

## 3. 初始投递与用户执行（2024–2026）

宏被默认拦截后，攻击者并未发明全新漏洞，而是把“用户主动打开/执行”包装得更自然。下表按投递面归纳；ATT&CK 编号用于检测映射。

| 投递面 | 典型形态 | 2024–2026 观察 | 防御与检测要点 |
|---|---|---|---|
| 钓鱼附件：LNK/ISO/IMG/VHD | 邮件或压缩包内快捷方式，指向脚本/远程载荷；ISO/IMG 内嵌 LNK/EXE 以绕 Mark-of-the-Web 继承 | QakBot、Bumblebee、IcedID 等在宏禁用后大量采用；Raspberry Robin 长期使用 LNK/文件容器 | 监控挂载镜像/卷、从镜像执行、`explorer.exe` 子进程链；限制普通用户挂载；SmartScreen/ASR；T1553.005 检测 MotW 绕过 |
| OneNote `.one` | 恶意 `.one` 中嵌入脚本/可执行对象，双击诱饵触发 | 2023 爆发式增长，随 Microsoft 加强拦截和企业阻止名单在 2024 后占比下降，但未消失 | 阻止未知 OneNote 附件/外部对象；监控 OneNote 启动脚本宿主；T1204.002 |
| HTML smuggling | HTML 附件或页面用 JS/Blob 在浏览器内重建压缩包/EXE/DLL，避开邮件网关静态扫描 | 2024–2026 持续；与假验证码、假安装页、ClearFake 链结合 | 检测浏览器写大文件、HTML 附件、下载后立即执行；沙箱渲染页面；T1027.006 |
| MSI / MSIX / AppInstaller | 合法安装器被用作下载/释放阶段；MSI 调 `msiexec` 执行自定义动作或释放 CAB/DLL | QakBot 2023-12 起 MSI→CAB→DLL；Bumblebee 2024-02 回归也用 MSI；RAT 常伪装 MSI 安装包 | 监控 `msiexec` 网络拉取、父进程为浏览器/邮件客户端、非企业签名、安装后立即子进程；T1218.007 |
| CHM / 其他帮助文件 | 编译 HTML 帮助内含脚本/嵌入载荷，`hh.exe` 执行 | 长期存在、较 LNK/ISO 低频；仍适用于邮件附件/下载诱饵，不能从检测面删除 | 监控 `hh.exe` 启动与子进程、下载的 `.chm`；限制普通用户执行帮助文件 |
| PowerShell/.NET 脚本链 | JS/VBS/HTA/PS1 混淆，多阶段下载后 `Assembly.Load`/反射执行 .NET RAT | 2024–2026 商品 RAT（AsyncRAT、VenomRAT、DCRat）和 DarkGate/Rhadamanthys 的标准形态 | AMSI + Script Block Logging + 事件 4104；异常编码命令、隐藏窗口、浏览器子 PowerShell；T1059.001/T1620 |
| 恶意广告与 SEO 投毒 | 搜索“软件名+下载/驱动/破解”出现仿冒站、GitHub 假仓库、被入侵 WordPress；诱导下载假安装器/更新 | Lumma、Rhadamanthys、StealC、DCRat 等大量利用；2024–2025 公开报告强调假浏览器更新与假验证码；2026 假 GitHub 仓库/安全工具诱饵仍见 | DNS/代理日志新注册域、下载即执行、签名异常；品牌监测；浏览器扩展/EDR 关联；不把“HTTPS/大站托管”当信誉白名单 |
| 假浏览器更新 / FakeBrowserUpdate | 被入侵站点注入 JS 显示 Chrome/Firefox 更新弹窗或“浏览器异常”，下载 ZIP/JS/EXE | SocGholish 长期主导，2025 Q3 CIS 排名第一；ClearFake 自 2024 起使用 ClickFix，约 9,300 网站；与 RomCom 载荷结合 | Web 内容分类、脚本行为、下载文件类型；监控 `wscript`/`mshta` 子进程、浏览器→脚本宿主链；T1189/T1204 |
| ClickFix / 假 CAPTCHA | 页面伪装 Cloudflare Turnstile、Booking 错误页等，声称“修复/验证”，把命令写入剪贴板并诱导 Win+R 或终端粘贴 | 2024 下半年爆发；2025 QakBot、Lumma、DarkGate、ClearFake、IClickFix 等持续；2026 DeepLoad 预警仍以此为主 | 检测 `explorer.exe` 子进程 PowerShell/mshta、剪贴板写入后紧接着 Run 对话框/终端执行、短时高强度脚本；用户教育不要只写“别点链接”，要写“别粘贴命令”；S17,S18,S25,S57 |
| Teams/语音回拨/远程支持社工 | 冒充客户/供应商/IT，电话或 Teams 呼叫诱导安装 Quick Assist、AnyDesk 等合法远程工具，再投毒 | DarkGate 2024-12 语音 Teams；Storm-1811 类假技术支持滥用 Quick Assist 投递勒索前置；BazarCall 的历史模板延续 | 审计会议软件外联、远程工具安装与首次运行、远程工具启动 PowerShell/脚本；限制普通用户安装远控；培训回拨验证；S15 |
| Telegram/即时通讯与地下频道 | 假外挂/破解软件频道、机器人分发、被盗日志交易、部分样本用 Bot API 外传 | 不是最大邮件入口，但在 DCRat 游戏外挂、窃密器分发和运营沟通中反复出现；公开数据难量化，需当作独立渠道监控 | 企业允许列表、终端外联 Telegram API/频道、用户上报；不要将“即时通讯=非恶意”作为规则；DCRat/RedLine 报告可见此模式 |
| 可移动介质/USB | 恶意 LNK/EXE、autorun 历史技术、通过合法进程执行；感染后横向到新主机 | Raspberry Robin 为最典型；PlugX USB 变种仍有存量影响；在隔离网、工业/医疗/酒店场景风险高于纯钓鱼 | 设备控制、USB 执行限制、监控卷挂载后 `wscript`/`cmd`/`powershell` 和跨主机相同文件名；T1091/T1204.002 |
| 供应链与合法更新通道 | 被攻陷软件供应商、恶意依赖/安装器、被劫持的 CDN 脚本、伪造更新包 | Windows 生态 2024–2026 仍以“假更新”及软件仿冒为主；第三方安装器/开源项目仓库投毒与中小供应商被入侵是持续风险，不能仅看代码签名 | 软件物料清单、签名与发布者校验、下载来源固定、异常更新通道外联；T1195.002；对此类事件核验一手通报后再归因 |

**投递面结论：** ClickFix 的关键不是某个脚本技巧，而是**把用户变成执行代理**：邮件网关、附件沙箱和宏拦截看不到剪贴板里的命令，浏览器也未必把后续 `explorer.exe`→`powershell` 视为同一攻击链。检测需要端到端关联浏览器/会议软件、剪贴板、Run 对话框、脚本宿主和网络外联；单一进程树告警容易漏。投递面之外的共同前置是**假更新与搜索劫持**，说明品牌/域名治理与浏览器侧可见性仍重要。

## 4. Windows 执行与免杀：概念、公开研究脉络与检测

本节只描述机制与公开来源，不提供绕过代码。免杀不是单一“花指令/加壳”问题，而是从文件到达、代码完整性、进程生命周期到遥测链的多层对抗。Atomic-Lab 当前的主要差距不在某个专门 0day，而在阶段性加载的工程化程度和对主机遥测的对抗能力。

| 技术簇 | 概念与公开代表（仅概念） | 2024–2026 相关性 | 防御/检测重点 | ATT&CK / 公开来源 |
|---|---|---|---|---|
| PowerShell/.NET 内存加载 | 编码/压缩命令、`-enc`/`-w hidden` 衍生变种、下载后反射 `Assembly.Load`、无盘 DLC/模块 | RAT 与窃密器绝对主流；AsyncRAT/VenomRAT/DCRat/AgentTesla 等以 .NET 反射加载降低落地文件数 | 4104/400/403/800（如开启）、AMSI 结果、PowerShell 3xx/4xx，父进程为浏览器/Office/邮件客户端；脚本块与网络关联；仅开 4104 不记录所有版本需额外日志策略 | T1059.001、T1620、T1027 |
| LOLBins / 系统签名二进制 | `rundll32`、`regsvr32`（Squiblydoo 历史）、`mshta`、`wmic`、`installutil`、`msbuild`、`regasm`、`certutil`、`bitsadmin` 等 | 加载器用其代理执行、下载、解码、持久化；不是漏洞而是合法功能滥用；部分工具已弃用/默认移除（如新系统 WMIC 状态变化），攻击者随系统环境切换 | 签名进程异常网络/子进程、命令行模式、DLL 路径与注册/代理用途；LOLBAS 与基线；进程完整性/父子关系；ASR 规则；不能仅凭 `certutil` 出现即判恶意 | T1218、T1047、T1105、T1197；LOLBAS S58 |
| DLL 侧载 / 搜索顺序劫持 | 合法签名 EXE 从可写目录/当前目录加载同名恶意 DLL；常配合法安装器、安全/办公软件 | 高度常见于 GuLoader/Hijack Loader/PlugX/Remcos 投递；签名仅证明宿主可信，不证明加载链 | 模块加载事件 7、签名/路径异常、应用目录写权限、非系统目录 DLL 被合法 EXE 加载；AppLocker/WDAC 影响 | T1574.002、T1574.001 |
| 经典进程注入与 Hollowing | 远程分配/写内存/创建线程、APC、线程劫持；Hollowing 创建挂起进程后替换镜像 | 商品 RAT、加载器仍大量使用；AMSI 与扫描器对内存扫描推动向更隐蔽变种迁移 | 跨进程内存访问（Sysmon 8/10）、线程创建远程（8）、镜像不匹配/未签名可执行内存、合法进程异常外联；T1055 | T1055、T1055.012 |
| Process Ghosting | 先创建待删除文件映像段，删除后从已删除文件映射并执行，磁盘上不留可扫描镜像（公开：Elastic Security Labs，2021） | 2024–2026 作为较高级加载器设计思想被变种借鉴；不如经典注入普遍，但可绕过部分文件扫描 | 内核事件/映像加载与文件删除竞态、无对应磁盘文件的可执行映像、EDR 对进程映像来源的内核遥测；仅用户态扫描不足 | T1055、T1027；S59 |
| Process Herpaderping / Transacted Hollowing | Herpaderping 修改已映射文件内容使磁盘镜像与运行节不一致；Transacted Hollowing 用事务性 NTFS 临时视图执行后回滚 | 公开 PoC 自 2020–2021 起可查，商品加载器选择性吸收；重点在“扫描内容≠执行内容”的竞态 | 内核回调/文件与节对象不一致检测、EDR 内核可见性；静态杀毒与文件哈希局限；仅作检测研究，不实施 | T1055；S60,S61 |
| AMSI 规避 | 内存中 patch `amsi.dll`/上下文、注册虚假 provider、COM 劫持 AMSI 路径、硬件断点等公开研究 | 商品 .NET 加载器/窃密器常见；DCRat 等被公开描述含 AMSI 绕过；Microsoft 持续更新且绕过具版本性 | 记录 AMSI 初始化与扫描结果缺失、异常 provider/注册表、脚本宿主空结果；Defender ASR、云保护、反恶意篡改；不要只依赖 AMSI 作为唯一防线 | T1562.001；S67 |
| ETW 盲化/EDR 用户态脱钩 | Patch `EtwEventWrite`、禁用 provider、篡改用户态 EDR/NTDLL hooks；原始系统调用直接发请求 | 高级加载器/红队工具常用；公开工具如 SysWhispers 系列使直接/间接 syscall 更易得，但内核遥测与调用栈仍可暴露 | 比较用户态与内核/传感器事件缺口、ETW sessions 异常、ntdll 与磁盘备份一致性（谨慎避免误报）、敏感 API 调用栈不自然；EDR 防篡改 | T1562.006、T1562.001；S62 |
| 直接/间接 Syscall 与调用栈伪造 | 绕过用户态 hook 直接进入内核；通过 gadget 链伪造返回地址使调用栈看似合法 | 2024–2026 Havoc/Cobalt Strike 类后渗透与高端加载器常见；不是普通窃密器必需 | 内核 ETW-TI、调用栈来源与线程起始、API 参数异常、内存页权限变化；基于单一用户态 API hook 的策略不可靠 | T1106、T1027；S62,S63,S64 |
| 加壳/加密/混淆/多态 | 自定义 crypter、资源加密、花指令、控制流平坦化、异常驱动、按次重打包改哈希；真多态需代码/配置变换而非仅随机填充 | GuLoader 高度混淆、Hijack Loader 模块踩踏、Rhadamanthys/Lumma 高频更新；商品化 packer 服务存在。外层哈希随机化不等于绕过行为检测 | 内存/行为遥测、熵+签名组合不是唯一；对解包后代码/网络/C2 配置聚类；沙箱反分析检测；供应链构建出处 | T1027.002、T1027.007、T1620；S18,S20 |
| BYOVD/易受攻击驱动（相关面） | 攻击者自带合法签名但存在漏洞的驱动以终止安全进程或获取内核原语 | 勒索与高端后渗透中持续出现；普通商品加载器相对少；Windows 驱动阻止列表与易受攻击驱动清单重要 | 驱动加载 6/11/13、可疑服务创建、驱动与系统版本/签名时间异常；Microsoft Vulnerable Driver Blocklist、WDAC、HVCI；应作为独立防御层 | T1068、T1215、T1562.001 |
| 反分析/沙箱逃逸 | 调试器/VM 指纹、延时、交互检测、地区/语言过滤、父进程异常、异常处理 | Atomic-Lab 已做基础调试器/VM/沙箱探针；真实商品家族更重环境交互与云沙箱规避；但过度反分析也会误杀导致送达率下降 | 沙箱加强交互、伪装真实企业环境、记录反分析探测；EDR 看探测行为本身；实验室只做检测评估，不运行公网样本 | T1497、T1622；S52（仓库 evasion） |
| 签名、盗签、时间戳 | 盗用/伪造代码签名证书、合法签名二进制侧载；时间戳篡改 | 驱动与加载器常依赖信任链；Atomic-Lab 仅对攻击者制品做 timestomp，不改签名 | 签名链与证书吊销、签名时间与文件时间不一致、已知易受攻击驱动；应用控制策略 | T1553、T1036；S65（仓库 evasion） |

**公开研究索引说明：** Process Ghosting 原始公开文章来自 Elastic（S59）；Herpaderping 与 Transacted Hollowing 为公开 PoC/研究项目（S60/S61）；SysWhispers2 与 SilentMoonwalk 为公开的 syscall/调用栈研究（S62/S63）；TartarusGate 等为后续公开变体（S64）。这些引用只用于理解检测面，不提供实现步骤。MITRE ATT&CK Enterprise 矩阵（S66）与 LOLBAS（S58）是持续更新的技法基线。

**对攻防双方的含义：**

- 商品家族的主流仍是较低成本的 PowerShell/脚本加载、.NET 反射、DLL 侧载和常见持久化；Process Ghosting/高级 syscall 并非 Lumma 类大规模窃密器的必要门槛。过度关注“最强免杀”会误配检测资源。
- 真正提高存活率的是**降低单点特征**：每个阶段使用不同载体、减少落地文件、让合法签名进程发起网络、随机化配置、快速轮换 C2。对应防御是多源关联与行为基线，不是只追一个哈希。
- Atomic-Lab 的 `evasion` 是运行后动作（时间戳、日志清除、反分析探测），与编译期/加载期规避不同；`pack` 是真实 AES-GCM 加密但不是代码多态；Windows `loader` 会把解密后的 PE 写到 `%TEMP%\svchost-<pid>-<ns>.exe` 再同步启动并删除，属于短暂落地而非无文件执行。这些定位在矩阵中必须如实标注，避免把“加密容器”误称为“免杀”。

## 5. 持久化、提权与横向移动

### 5.1 持久化技术面与 Atomic-Lab 覆盖

| 机制 | 原理/常见位置 | 检测与取证要点 | Atomic-Lab 现状 |
|---|---|---|---|
| Run/RunOnce | `HKCU\...\Run`、`HKLM\...\Run`、`RunOnce` 等在登录时启动；无服务权限也可 HKCU | 注册表遥测（Sysmon 13/14）、Autoruns、值指向用户可写目录/脚本/LOLBin；签名与路径 | **已有**：仅 HKCU Run 当前用户；`persist_windows.go` 写入/查询/删除；安装输出 command line，默认方法含 runkey/schtask |
| Startup 文件夹 | 用户/公共启动目录放 `.lnk/.cmd/.exe` | 文件创建于 Startup 目录、随登录执行；Sysmon 11/文件审计 | **已有**：向用户 Startup 写 `.cmd`，非默认方法但可显式调用；测试模拟 HomeDir |
| 计划任务 | `schtasks`/Task Scheduler COM，支持登录、时间、事件触发，可 Highest | 事件 106/140/141/200/201、任务 XML/命令/触发器/运行账户、异常路径；Sysmon 1 中 `schtasks.exe` | **部分**：仅 `/SC ONLOGON /TR <cmd> /RL HIGHEST`，名称 `AtomicLab-<name>`；无触发器多样性、隐藏/伪装、健康检查；`/RL HIGHEST` 只给当前账户最高可用权限，不等于提权 |
| Windows 服务 | 创建/修改服务二进制路径，LocalSystem 权限、开机自启 | 事件 7045、Sysmon 13、服务二进制异常路径/无签名、SCM 变更 | **缺失**：仅 Linux systemd；无 Windows 服务持久化 |
| WMI 事件订阅 | `__EventFilter` + `CommandLineEventConsumer` + `__FilterToConsumerBinding`，文件/时间/进程触发 | WMI-Activity 日志、Sysmon 19/20/21、mofcomp/`wmic process call create` 链 | **缺失** |
| COM 劫持 | 当前用户 CLSID InprocServer 指向恶意 DLL，合法程序加载时触发（T1546.015） | 注册表 CLSID 变化、DLL 加载事件 7、用户可写路径；Sysmon 12/13/14 | **缺失** |
| Winlogon / AppInit / Accessibility | Winlogon Shell/UserInit/Notify、AppInit_DLLs、`sethc.exe` 等替换（后两者较老且受保护） | 敏感注册表键、系统文件哈希、登录界面异常进程、SafeDllSearchMode | **缺失** |
| BITS Jobs | 借系统传输服务下载/执行、代理持久化（T1197） | 事件 59/60/61（BITS-Client）、`bitsadmin`/PowerShell BITS 调用、异常远程任务 | **缺失**；当前 `evasion` 也不做 BITS 操控 |
| 其他：IFEO、快捷方式、Active Setup、Winlogon Notify | 调试器劫持、启动快捷方式修改、登录前脚本等 | 注册表/文件完整性、登录链监控；不是首选但用于冗余驻留 | **缺失** |
| 自愈/看门狗 | 多锚点互相修复、定时审计、对被删除项重装、从配置恢复 | 防御方看重复创建、异常计划任务/服务再现；攻击方工程看版本、退避、熔断与熵 | **缺失**：`persist_install/uninstall/status` 仅一次性动作，无监督循环、修复或变更通知 |

**结论：** 当前覆盖的是“登录后当前用户可写位置”的最低成本三件套，适合作为实验基础，不足以代表商品化远控的冗余持久化。Run/HKCU 与 Startup 不需管理员，但会被 Autoruns/EDR 直接看到；计划任务可被组策略限制。高价值高级位置（服务/WMI/COM）需要管理员或用户上下文特定条件，且遥测更强，不能靠数量堆叠，正确路线是**可观测、可回滚、按权限分层的冗余**。

### 5.2 权限提升与凭据/令牌原语

| 技术/原语 | 适用前提与公开背景 | 现代防御要点 | Atomic-Lab 现状 |
|---|---|---|---|
| UAC 绕过（T1548.002） | 管理员组但非高完整性进程；历史上 `fodhelper`、`computerdefaults`、COM/ICMLuaUtil 等绕过；可在未打补丁/配置弱点上有效。并非漏洞链必需，取决于当前权限与版本 | UAC 不是安全边界（Microsoft 长期定位）；启用 Admin Approval Mode、ASR/UAC 相关规则、监控高完整性进程由非预期低完整性进程启动；行为检测异常自动提升 | **缺失**；Windows agent 没有提权模块，README 的 UAC 相关能力为无 |
| 令牌窃取/模拟（T1134） | SeImpersonatePrivilege/SeAssignPrimaryTokenPrivilege，服务账户常见；Potato 家族（Rotten/Juicy/GodPotato 等）利用本地 RPC/命名管道模拟 | 限制服务账户不必要的模拟权限；服务账户最低权限；监控令牌/句柄操作（需内核/EDR）、异常命名管道和系统服务账号网络登录 | **缺失**；无命名管道/Windows token 模拟代码 |
| SeDebugPrivilege（T1134.??，通用特权） | 管理员可取得对高权限进程的调试/内存访问，常作为 LSASS 读取前提 | 审计特权分配，限制管理员令牌；Sysmon 10 跨进程访问与 LSASS 保护；最小化交互式管理员账号 | **缺失**：没有提权或传递令牌链路；仅有进程注入缺失的静态证据 |
| PrintNightmare（CVE-2021-34527）等打印/服务历史漏洞 | 未打补丁或错误配置的 Print Spooler 可被远控/本地利用；微软已修复并有禁用/限制策略，不是 2024–2026 默认通用路径 | 打补丁、限制 Print Spooler 暴露、网络出口 445/RPC；资产台账核对环境例外 | **缺失**；不应把已修复旧漏洞作为默认自动化路径，仅可纳入只读版本/补丁检查 |
| 服务/计划任务/注册表写权限错误 | 低权限用户可写服务路径、始终以高权限运行的服务、未引用路径；配置错误可导致本地提权 | 服务 ACL、路径引号、特权账户最小化；攻击面扫描而非盲打 | **缺失**；需要只读 posture check 先识别，不做自动利用 |
| 其他现代面：内核驱动、已装软件本地提权、Windows Installer 修复 | 2024–2026 仍有本地提权 CVE 与配置风险；公开 PoC 周期缩短 | 补丁与驱动块列表、减少本地管理员、Credential Guard/HVCI；以实际补丁级别为门控 | **缺失**；Linux 的 Dirty Pipe/PwnKit/sudo 检查不能复用于 Windows |

**建议定位：** 先实现只读的 `windows_posture_check`（OS build、补丁/已启用防护、当前权限、UAC 模式、服务 ACL 可写性、未引用路径、特权持有、Print Spooler 状态），再决定是否增加实验性动作。这样既能降低盲打噪声与不可控风险，也能为提权劫持检测提供可验证基线。

### 5.3 横向移动与 AD 攻击面

| 路径 | 前提与机制 | 典型检测信号 | Atomic-Lab 现状与建议 |
|---|---|---|---|
| SMB 口令尝试 / 凭据登录 | 445/tcp，用户名/口令、本地或域账户；弱口令/复用是商品蠕虫与勒索首选之一；无需远程漏洞 | 4625（失败类型/源工作站）、4776、Windows 防火墙/IDS 横向 SMB 突发、单源多账户失败；锁定时触发 4740；网络登录 4624 Type 3 | **缺失**：仅有 SSH/Telnet 弱口令；建议先协议分类，再加 SMB 认证连接器、域/本地账户识别与严格策略 |
| SMB Admin Shares / PsExec 式执行 | 管理员凭据通过 `ADMIN$`/`C$` 写文件并借助服务控制执行；Sysinternals PsExec 也可能被合法管理员使用，服务名/管道可识别 | 4624 Type 3、4648、5140/5145 共享访问、7045 新服务、文件落盘到管理共享、命名管道 `PSEXESVC`；Sysmon 1 中 `services.exe`→可执行文件 | **缺失**；应归为 Windows 远程执行适配器的高风险能力，需管理员凭据、隔离域和审计；先做模拟 Executor 测试 |
| WMI 远程执行 | 135 + 动态 RPC；管理员凭据调用 `Win32_Process.Create` 等；无落盘执行可转向 PowerShell 等 | 4624 Type 3、Sysmon 1 `WmiPrvSE.exe`→子进程、4688、WMI-Activity 操作日志、DCOM/RPC 流量；合法管理工具也产生 | **缺失**；需与只读 WMI 查询区分，建议后续在 lab 设计 `Executor`，不要在 check 阶段 `Create` |
| WinRM/PowerShell Remoting | 5985(HTTP)/5986(HTTPS)；合法管理协议、域凭据/凭证加密细节；WinRM 服务默认未必开启 | 4624 Type 3/网络登录、PowerShell/WSMan Operational、5140/5145、`wsmprovhost.exe` 子进程、异常长会话与压缩脚本 | **缺失**；建议作为与 SMB 并列的第二连接器；5985 明文风险，5986 证书校验；测试用 mock transport/loopback lab |
| RDP | 3389；弱口令/被盗凭据/远程桌面服务；常为人工横向而非蠕虫首选 | 4624 Type 10、1149、RDP 客户端/服务事件、网络层 3389 扫描；MFA/NLA | **缺失**；建议先只读端口/服务识别和配置检查，不自动交互登录，防账号锁定与会话干扰 |
| NTLM Relay（含 Exchange/ADCS 等诱导） | 在未强制 SMB/LDAP 签名/EPA 时中继认证；PetitPotam/PrinterBug 等诱导；2024 Exchange CVE-2024-21410 涉及 NTLM 凭据中继/提权并被 CISA 列入 KEV | 事件 4624 Type 3/9、匿名/机器账户认证异常、SMB signing 变更、LDAP 签名、445/80/135 诱导流量；ADCS 证书请求异常 | **缺失且不建议首批实现**；防御优先强制 SMB/LDAP signing、EPA、禁用已弃用协议、及时修 Exchange/ADCS；仅在授权 lab 做检测复现 |
| Kerberoasting | 域用户可请求服务票据，离线破解低强度服务账户口令；无需管理员即可枚举 SPN（T1558.003） | 4769 异常 RC4 加密类型/大量 SPN 请求、单账户短时多服务票据；服务账户弱口令与过度 SPN | **缺失**；可先做“域暴露面只读评估”（SPN 与加密类型统计），不做票据破解 |
| AS-REP Roasting | 关闭预认证的域账户可被直接请求加密 AS-REP 离线破解（T1558.004） | 4768 预认证未启用/异常票据请求、审计 `DONT_REQ_PREAUTH` 账户 | **缺失**；纳入 AD 配置审计，不作为口令喷洒替代 |
| DCSync | 复制目录服务权限（域管/复制权限）通过 DRSUAPI 拉取哈希（T1003.006） | 4662 复制权限访问、DS-Replication-Get-Changes、域控异常 RPC；攻击者需高权限，通常在后渗透后期 | **缺失且高门槛高风险**；不属于首批传播能力，检测语义比实现更重要 |
| Pass-the-Hash / Pass-the-Ticket / Overpass-the-Hash | 使用 NT 哈希或 Kerberos 票据/派生会话，绕过明文口令（T1550.002/.001） | 4624 Type 3 NTLM 的异常工作站/账户组合、4768/4769 加密降级、票据异常；Credential Guard 可提高 PTH 门槛 | **缺失**；当前 `Credential` 仅用户名/口令且 vault 无哈希/票据类型；设计应先扩展类型与来源，不默认启用 |
| GPO / SYSVOL 滥用 | 可写 GPO/SYSVOL 脚本让域内主机执行；SYSVOL 读权限可能泄露历史密码 | 4662/5136 GPO 修改、SYSVOL 文件变更、计划任务/服务随 GPO 下发；高风险需域管权限 | **缺失**；应先只读审计 GPO 权限/登录脚本与 SMB 共享暴露，不自动修改 |
| Exchange/SharePoint 等 Windows 边界服务 | 互联网暴露面漏洞可直接导致 RCE/凭据泄露。例：Exchange CVE-2024-21410（2024，NTLM relay/提权在野）；SharePoint ToolShell CVE-2025-53770（2025，RCE 在野利用） | 补丁级别、Exchange ESU/SU、SharePoint 版本、IIS 日志与异常 `/_layouts/15/ToolPane.aspx` 等请求、NETLOGON/机器账户异常 | **缺失**：现有 web RCE 插件面向 Linux/通用组件，无 Exchange/SharePoint 专项；不建议凭版本单点盲打。先做安全版本/配置检测和隔离靶场，补丁后验证，不把默认配置当“必然可打” |
| 旧蠕虫端口（SMBv1/EternalBlue、RDP BlueKeep 等） | 未打补丁遗留系统仍可能成为实验室对照，但现代互联网扫描早已收敛；蠕虫传播依赖可达性与凭据，不依赖单一漏洞 | 445/139/3389 暴露、SMBv1 启用、MS17-010 检测；网络隔离 | **缺失且不建议作为现代主线**；可保留只读靶场验证但不应优先于凭据/身份路径 |

**横向结论：** Windows 内网最常见的现实路径不是“每个目标找一个 RCE”，而是**有效身份 + 可达管理协议 + 权限配置**。Atomic-Lab 现有传播栈的抽象（`Connector`、`Credential`、`CredentialPolicy`、`ExploitPlugin`、`Executor`）可复用一部分，但 `internal/propagation/artifact.go` 的交付硬编码了 Unix 语义：远端路径必须以 `/` 开头、用 `sha256sum` 校验、`rm -f --` 清理、`nohup ... &` 启动。这意味着 Windows 远程插件不能只加一个“SMB 扫描器”就结束，必须有独立的目标分类、路径/校验/启动适配层，否则送达无法验收。

### 5.4 传播与横向的检测优先级（防御）

1. **身份层**：4625/4776/4740 的失败-锁定关联，4624 Type 3/10、4648 的异常源与账户；服务账户交互登录；同一主机短时多目标登录。
2. **管理面**：7045 新服务及二进制路径、计划任务创建、WMI 活动、`WmiPrvSE.exe`/`wsmprovhost.exe`/`services.exe` 的异常子进程、Sysmon 1/3/7/8/10/11/17/18/19/20/21 综合关联。
3. **网络层**：445/135/139/5985/5986/3389 的横向扫描和认证尝试、SMB 管理共享写入、RPC 动态端口；域控与 Exchange/SharePoint 的异常会话。
4. **配置层**：SMB 签名未强制、LDAP signing/channel binding 未强制、NTLM 未限制、ADCS 模板 ESC 配置、过度 SPN、无预认证账户、GPO/SYSVOL 可写、服务 ACL 过宽。配置审计通常比网络扫描更早降低风险。
5. **策略**：分层管理员、Credential Guard/LSA 保护、禁用不必要旧协议、网络分段、对管理端口做跳板机集中化和 MFA；这些措施同时降低 SMB 弱口令、PTH、NTLM relay 和远程执行的成功率。

## 6. 凭据窃取：技术面、检测面与 Atomic-Lab 差距

| 目标/技术 | 机制与 2024–2026 观察 | 检测面 | Atomic-Lab 现状 |
|---|---|---|---|
| LSASS 内存转储（T1003.001） | 合法 `comsvcs.dll` MiniDump 等 LOLBin、直接 API 读取、EDR 绕过；Microsoft 的 Credential Guard/PPL（RunAsPPL）提高门槛，但高权限下仍有攻击空间 | Sysmon 10 对 `lsass.exe` 的异常打开/读取；进程创建 `rundll32 comsvcs` 等；内核回调/EDR；LSA 保护事件；dump 文件落地与删除；应同时检测凭据访问而非只查文件名 | **缺失**：仓库无 LSASS、minidump、comsvcs、PPL 相关代码 |
| SAM / SECURITY / SYSTEM 注册表 hive（T1003.002/T1003.004） | 离线导出本地账户哈希、LSA secrets、DPAPI 机器/服务密钥；需要管理员/SYSTEM 或备份操作权限 | 注册表 hive 文件访问/复制、`reg save`、卷影复制滥用、备份服务异常；SAM 文件访问审计 | **缺失** |
| DPAPI | 用户/机器主密钥保护浏览器密钥、凭据、应用 secret；当前用户上下文可解密本用户数据；域备份密钥/域管可离线解密 | DPAPI 调用异常、Master Keys 文件访问、从 LSASS 获取 DPAPI 密钥；用户上下文异常进程读取 Chrome `Local State`；Credential Guard 与域分离 | **部分**：仅用 `CryptUnprotectData` 解 Chromium `Local State` 的 `os_crypt.encrypted_key`；不是通用 DPAPI 浏览器/凭据库；不处理域备份/机器 DPAPI |
| Chromium 浏览器保存密码（T1555.003） | Chrome/Edge/Brave/Chromium `Login Data`；旧版 DPAPI/v10/v11→AES-GCM，Chrome 127+ App-Bound Encryption 以 v20 增加保护，需更高权限/系统级手段，厂商绕过研究持续 | EDR 对浏览器 SQLite 复制、`Local State` 读取、进程访问浏览器数据目录；Sysmon 11/文件审计；异常批量解锁/导出 | **部分**：仅 4 个 Windows Chromium 系、`Login Data` 的 v10/v11 与旧 DPAPI；**明确不支持 v20 app-bound**；无 Firefox/其他浏览器；复制 SQLite+WAL/SHM 到临时目录再读，会留下文件痕迹 |
| 浏览器 Cookie / 会话令牌（T1539/T1555.003） | 窃密器重点从密码转向 Cookie、刷新令牌、SaaS 会话；App-Bound 后 v20 限制提高，但部分家族通过高权限/注入获得；信息窃取日志在黑市用于会话劫持 | 浏览器 Cookie DB 访问、将 `v20` 写入/复制行为、异常登录新 IP/设备但 MFA 已过（会话重放）、OAuth token 异常使用、应用审计日志；优先撤销会话而非只改密码 | **部分**：可解旧版 v10 Cookie、去 host hash 前缀、支持 `Network/Cookies`；v20 不支持；无 token/refresh token/OAuth 专门处理 |
| Credential Manager（T1555.004） | Windows Credential Manager 通用/域凭据，当前用户可枚举、已有解密 blob；凭据类型与持久化级别可区别 | `CredEnumerateW` 异常调用、进程访问凭据管理器、企业凭据异常使用；合法管理工具调用需基线 | **部分**：`CredEnumerateW` 枚举 generic/domain_password，读取当前用户 credentials；不覆盖证书/其他类型；测试有 mock round-trip |
| 文件/配置/环境变量秘密 | SSH 私钥、云凭据、`known_hosts`、shell 历史、环境变量关键词、浏览器 profile 加密文件等；商品窃密器扩展到游戏、VPN、聊天、云和配置 | 异常敏感文件读取/打包/外传；Secret Scanning、环境变量注入审计、最小权限；对导出编码/大小异常 | **已有（通用文件猎取）**：环境变量敏感名正则、SSH/known files/history/extra dirs；不是专门云凭据协议窃取；输出 `Finding.Secret` 为明文 JSON，需严格限制日志/结果展示与访问 |
| 键盘记录（T1056.001） | 商品 RAT/窃密器常带全局/轮询键盘记录，按窗口标题归档、结合剪贴板；现代家族更常用轮询 `GetAsyncKeyState` 降低驱动门槛 | 进程打开/轮询键盘状态、窗口标题读取、可疑输入法/钩子；EDR 对 `GetAsyncKeyState` 循环与窗口枚举；隐私合规审计 | **已有**：Windows 端轮询 `GetAsyncKeyState`、`GetForegroundWindow`、窗口标题、布局翻译、剪贴板文本监控；不是驱动级、无截图；仅 post-exploit 显式开启时运行，输出可能含敏感明文 |
| 剪贴板（T1115） | 窃取口令、验证码、钱包地址；同时被 ClickFix 反向利用（攻击者写剪贴板，引导用户粘贴），对防御是双向信号 | 剪贴板序列变化、异常进程读取；浏览器下载/C2 后紧接着脚本执行；剪贴板劫持替换钱包地址的完整性告警 | **已有**：keylog Windows 端 `GetClipboardSequenceNumber` + 读取 Unicode 文本并记录；无写入/替换；与 ClickFix 的“网页写剪贴板→用户运行”不同，防御上要区分异常写入源 |
| 屏幕/窗口捕获（T1113） | 窃密器截图、RAT 持续屏幕、VNC 隐藏桌面（如 DarkGate）用于二次窃密/诈骗；2024–2026 商品化常见 | 屏幕采集 API、图形捕获句柄、异常视频/图像编码外传、桌面会话工具 | **缺失**：仓库无 screenshot 命中；现有 keylog 只取窗口标题，不采屏 |
| Kerberos 票据/令牌（T1550.003、T1558） | 票据导出/伪造、Pass-the-Ticket、令牌窃取；需要内存或高权限；与域内横向强关联 | 4768/4769 异常、票据加密降级、LSA 访问、Kerberos 事件与异常工作站；Credential Guard/Protected Users | **缺失**：无票据导出/注入/伪造，无 token 窃取；`Credential` 结构仅 username/password |
| 浏览器会话/Stealer 日志变现 | Lumma、RedLine、StealC、Rhadamanthys 等把主机信息、凭据、Cookie、钱包、截图打包；泄露日志被 IAB 用于选择入口，形成“窃密→初始访问→勒索”闭环 | 出站异常压缩包/Telegram/SMTP/HTTP POST、新设备/新地理登录、凭据填充失败、VPN 异常；外部暴露监控（HIBP/凭证监测）、会话撤销、强制重认证 | **部分基础**：能收集部分本机秘密，但无日志新鲜度/来源可信度/会话令牌变现链；从防御出发应聚焦检测自身被窃而不扩张打包能力 |

**关键防御认知：**

- **改密码不足以止损。** Cookie、OAuth 刷新令牌、Kerberos 票据、应用专用口令和持久化令牌可在改密后存活；事件响应应先撤销会话/刷新令牌、隔离终端、轮换高价值 secret，再重置口令。
- **检测读 LSASS 不能只看 `mimikatz` 名称。** 需关注访问主体、请求权限（读内存/查询虚拟机等）、父子关系、卷影/注册表导出和后续外传。合法备份/诊断软件会造成误报，需要资产与任务基线。
- **浏览器加密在升级。** Chrome App-Bound Encryption（v20）和 Credential Guard 使“复制数据库+简单 DPAPI 解密”这类实验室演示与真实 2024–2026 环境差距拉大。Atomic-Lab 的 v20 明确报错是诚实边界，应作为路线图而非隐性缺陷。

## 7. 变现方式与租赁生态（只作概述）

| 变现路径 | 角色与联系 | 2024–2026 观察 | 防御落点 |
|---|---|---|---|
| 勒索软件/RaaS | 加载器/窃密器提供初始访问，IAB 将入口卖给勒索联盟；双重勒索、数据窃取后加密 | LockBit、BlackCat/ALPHV 等在 2023–2024 遭执法重创后，附属团伙转向多平台（如 RansomHub、Akira、Play、Qilin 等此消彼长）；勒索仍是泄露日志的主要下游需求之一 | 备份离线/不可变、分段、管理面 MFA、EDR 行为检测、IAB 日志监控、演练恢复；不要以某一家勒索品牌消退判断风险下降 |
| 信息窃密器 MaaS | 开发者出售订阅/构建器，附属通过恶意广告、假更新、YouTube/Telegram 分发；按日志价值/订阅变现 | Lumma 规模大但被 2025 打击且快速重建；RedLine/Meta 2024 被 Operation Magnus 重创；Raccoon 运营者被判刑；Rhadamanthys、StealC 持续更新 | 终端防信息窃取、浏览器策略、会话撤销、企业凭据泄露监测、阻止未授权远控/浏览器数据库复制 |
| 加载器/访问即服务（IAB） | 加载器开发者出租分发能力，或 IAB 把已控主机按地域/行业/权限出售；初始访问更专业化 | Raspberry Robin 从 USB 蠕虫转向 IAB；Pikabot/QakBot 类“单一买家依赖”在打击后可能不回归，而多客户平台更易恢复 | 跟踪“入口质量”而不是只盯载荷；邮件网关+浏览器+终端+身份联合检测；重点阻断验证后的外联和横向 |
| 加密矿工 | 通过加载器、漏洞、弱口令投递 XMRig 等；Windows 商品木马也会按配置下载矿工；长期低噪声占用 CPU/GPU、挖矿池外联 | 2024–2026 勒索/窃密更吸睛，但挖矿仍是低成本持续变现；与僵尸网络重叠（下载器按收益切换载荷） | 异常 CPU/GPU、矿池协议/端口、计划任务/服务重复项；云预算与性能基线；矿工检测不是“低危可忽略” |
| 代理/中转服务 | SystemBC 等代理/后门把受害主机变成 C2/流量中转；商品化住宅代理/带宽共享 SDK 也可能被滥用 | 代理组件服务于勒索/远控的隐蔽通道；合法代理软件与恶意代理在流量上难分，需要进程/安装来源/订阅关系 | 出站代理协议与长连接基线、进程数字签名/安装来源、禁止终端随意安装代理；网络目的信誉与流量体积 |
| DDoS 租赁/booter | Mirai 衍生僵尸网络、DDoS-for-hire 平台按订阅售卖；Windows 主机可被加载器纳入或作为压力源，但 Mirai 主体仍是 Linux/IoT | 执法持续进行，DDoS 租赁仍低门槛；Atomic-Lab 已有 `stress` 压力模拟，不应将其误认为 Windows 僵尸网络传播/变现闭环的研究成果 | 入口限速/Anycast/scrubbing、被控端识别、温控式 UDP 反射载荷检测；研究实验室严格流量上限与本地靶标，不出公网 |

## 8. Atomic-Lab 当前 Windows 能力矩阵

**证据口径：** 以下“已有/部分/缺失”来自对当前仓库源码与文档的静态阅读；未执行样本或发送网络流量。`postexploit.go` 中所有后渗透任务在 `EnablePostExploit=false` 时返回 `ERR_POST_EXPLOIT_DISABLED`，须显式 `-enable-post-exploit`/环境变量启用。README 自述测试在 Windows 环境有一项 HKCU 注册表访问受沙箱限制，不等于功能缺陷，但说明不能仅凭“编译通过”宣称 Windows 端到端全部实测。

| 能力域 | 具体能力 | 状态 | 源码/文档依据与准确边界 | 缺口/备注 |
|---|---|---|---|---|
| Agent/任务基础 | Windows x64 `agent.exe`、TLS C2、心跳、幂等、取消、输出上限、update 验签 staging | 已有 | README、`cmd/agent/main.go`、`internal/agent`；update 仅 staging 不热替换 | 运行在隔离 VM；未在本报告中运行 |
| 后渗透总开关 | 显式 opt-in | 已有 | `dispatchPostExploit` 首先检查 `EnablePostExploit`；任务集中于 `postexploit.go` | 默认关闭正确；矩阵所有“已有”以开启为前提 |
| 单机执行/控制 | `attack`/基础任务、文件/命令类能力（按角色） | 已有 | `postexploit.go` 任务分发；README 描述完整 agent | 不属于 Windows 特有传播；本文不重复评估 Linux 部分 |
| 持久化：HKCU Run | 用户登录启动当前账户 | 已有 | `persist_windows.go:14-66`，写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<name>`，默认方法之一 | 仅 HKCU，无 HKLM；值可为带参命令行，路径/签名可见；无自愈 |
| 持久化：计划任务 | 登录触发、Highest、`/F` 覆盖，状态查询/删除 | 部分 | `persist_windows.go:68-98`，调用系统 `schtasks.exe`，任务名 `AtomicLab-<name>` | 仅 ONLOGON；无启动延迟/重复/多触发器、无 XML 导入、无错误分类/权限自检；未在报告阶段实测 |
| 持久化：Startup | 用户 Startup 目录 `.cmd` | 部分/可用 | `startup_windows.go` 写 `.cmd`；非默认方法，但 `Methods()`/payload 可调用；测试模拟 HomeDir | 用户级、可见；不默认启用；公共 Startup 未覆盖 |
| 持久化：服务/WMI/COM/Winlogon/AppInit/Accessibility/BITS | 高级或冗余锚点 | 缺失 | 全仓无对应实现；Windows 分支仅上述三件套 | 高价值但高权限/高噪声；需测试夹具与回滚设计 |
| 持久化自愈/审计循环 | 周期检查、修复、熔断、变更上报 | 缺失 | `persist_install/uninstall/status` 为一次性请求；无 watchdog、on-startup repair、状态事件 | Top 优先项；比再堆一个隐藏键更有防御/研究价值 |
| 反分析探测 | Windows 调试器、VM、沙箱痕迹检测 | 已有（基础） | `evasion/probes_windows.go`：IsDebuggerPresent、CheckRemoteDebuggerPresent、ProcessDebugPort/DebugFlags/DebugObjectHandle、注册表 BIOS/磁盘/服务、MAC OUI、沙箱用户名/主机名/路径/环境变量 | 不是绕过；检测可被定制环境规避；无 ETW/AMSI/EDR 对抗 |
| 时间戳篡改 | 修改 Windows 文件创建/访问/修改时间 | 已有 | `evasion/evasion.go`、`timestomp_windows.go` | 不会改变代码签名/哈希；检测看时间不一致 |
| 进程伪装 | Linux `prctl` 改 argv，Windows 空实现 | 缺失（Windows） | `masquerade_linux.go` 有实现；`masquerade_other.go` 为 no-op；README 笼统表述易高估 | Windows 无有效的进程名伪装 |
| 痕迹清理 | 清除指定日志/历史，Windows 可 `wevtutil cl` 多个通道 | 已有（高风险动作） | `clean_windows.go` 对 Application/Security/System/Setup/Sysmon/PowerShell/TaskScheduler/Defender 等通道发清除命令 | 通常需管理员；会产生 1102/104 等自身日志；不是隐身，检测价值高；只在实验 VM |
| 加密打包 | AES-256-GCM + scrypt、随机 padding/tail、可选 stub 哈希绑定 | 已有（密码学容器） | `internal/pack/pack.go`：v2 header 含 salt/nonce/stubHash，AAD 认证；无压缩 | 不是多态/代码变形；外层随机化改变哈希但机器码与 stub 不变；密钥管理是关键 |
| Windows 加载 | 解密后写 `%TEMP%\svchost-<pid>-<ns>.exe`，同步执行，defer 删除，清 `ALPK_*` 环境变量并改 argv[0] | 已有（落地型） | `cmd/loader/run_windows.go`、`loader_common.go`；无 memfd，必须落盘 | 文件短暂明文落盘、命名可预测、进程树/EDR 可见；非内存/无文件；argv[0] 伪装有暴露；清理非安全擦除 |
| AMSI/ETW/EDR unhook/直接 syscall/调用栈伪造 | 高级对抗 | 缺失 | 全仓 Go 无对应实现；`evasion` 仅为探测与清理 | 不建议作为首批“可落地”重点；检测与评估优先 |
| 窃密：Chromium 密码/Cookie | 旧版 v10/v11 DPAPI/GCM、SQLite 复制 | 部分 | `stealer/browser.go`、`crypto_windows.go`：Chrome/Edge/Brave/Chromium 四个安装；读取 Login Data、Cookies、Network/Cookies；v20 明确不支持 | 现代 App-Bound v20 失败；Firefox 等未覆盖；为当前用户上下文；临时副本留痕 |
| 窃密：Windows Credential Manager | 当前用户通用/域口令凭据 | 部分 | `credman_windows.go:90-146` 枚举 generic/domain_password，解 blob；`CredEnumerateW` | 非全部凭据类型；无 DPAPI 通用导出/域内；明文 Finding 暴露面需控制 |
| 窃密：文件/环境/历史/SSH | 常见文件、env 关键词、历史、额外目录预算控制 | 已有 | `stealer.go` Harvest 顺序、MaxFileSize 512 KiB、总 8 MiB、最多 2000 条等默认值 | 通用猎取，不是协议级云/VPN 窃密；预算防止自伤但可能漏大文件；测试充分但仍需隔离 |
| LSASS/SAM/LSA secrets/域 DPAPI/Kerberos tickets | 高权限凭据转储 | 缺失 | 全仓无 lsass/minidump/reg save/票据 API | 高价值但需高权限与强检测；不建议首轮 |
| 键盘记录 | 轮询异步键状态、窗口标题/布局、Caps/Shift 处理 | 已有 | `keylog_windows.go`：`GetAsyncKeyState` 循环、`GetForegroundWindow`、剪贴板监控、按窗口记录 | 非驱动级，轮询可能漏键；高敏输出；仅 opt-in；无截图 |
| 剪贴板 | 文本快照监控/转储 | 已有 | 同上 `GetClipboardSequenceNumber`、`GetClipboardData(CF_UNICODETEXT)` | 仅 Unicode 文本；不能窃取图片/文件列表；不替换内容 |
| 屏幕/截图 | 桌面或窗口截图 | 缺失 | 无 screenshot/BitBlt 等命中 | 商品窃密器/RAT 常见，可评估检测需求；从防御角度不是必须扩张 |
| 本地提权 | Windows 只读检查或利用 | 缺失 | 现有 privesc 仅 Linux；`postexploit.go` 无 Windows privesc 任务 | 先只读 posture check；UAC/SeImpersonate/错误配置按条件 |
| 传播连接器 | SSH/Telnet 口令认证、凭据策略、上传执行 | 已有（Linux/Unix 为主） | `internal/propagation` engine 注册 `NewSSHConnector`/`NewTelnetConnector`；`CredentialPolicy` 退避/锁定规避 | 无 SMB/WinRM/WMI/PsExec/RDP；SSH 可到 Windows OpenSSH 但非原生管理面 |
| 传播 artifact 交付 | 路径、校验、启动、清理 | 部分（仅 Unix 语义） | `artifact.go` 绝对路径 `/`、`sha256sum`、`rm -f --`、`nohup ... & echo $!` | Windows 盘符/反斜杠/PowerShell/服务启动不兼容；不能直接投递 `agent.exe` |
| 协议/端口识别 | 静态端口映射推断 ssh/telnet | 部分 | `InferProtocol` 仅 22/2222、23/2323/23231；worker `auto.go` 固定端口/插件流水线 | 需 Windows 服务指纹与版本/签名/认证协商能力，不能把 445 当任意服务 |
| 自动调度/worker | 固定 JobSpec、mTLS worker、autopilot 固定周期，默认 check-only | 已有（非自适应） | `RESEARCH-EVOLUTION.md` 已详细核实：无 bandit/fitness、无持久 per-target error、无全局限速 | Windows 插件接入时须继承 scope/凭据策略；避免爆炸半径 |
| 凭据复用 | `Credential` username/password、vault 加密 profile、SSH/Telnet 使用 | 部分 | `propagation/credentials.go`；worker 只在启动加载 profile，RPC 不把 CredentialProfile 传入执行，profile 目前多为标签；`Credential` 无 domain/hash/ticket 来源 | 窃密结果与传播凭据未打通；无来源/时效/置信度/目标绑定；需防将浏览器 origin 凭据误当域口令 |
| 勒索模拟 | `ransom.exe`、`ransom_encrypt/decrypt` | 已有（模拟器） | README；`postexploit.go` 有任务分支；仓库 `internal/ransom` | 仅实验；不提供真实勒索生态能力；防误伤需硬编码仅 lab 根目录 |
| 压力测试/DDoS | `stress.exe` 限速 HTTP/UDP/TCP/DNS/SYN；ToxNetV2 向量 | 已有（Linux 特性更多） | README；`cmd/stress`、`internal/stress`；限制为实验 | Windows 侧支持范围需单独核对；不连接公网测试；不等于 Windows 蠕虫传播 |
| IRC/自动化/Tox 运营 | 可选命令通道、外部工具包装、Tox sidecar | 已有（外围） | README、`internal/ircbot`、`internal/automation`、`internal/toxnet` | 与 Windows 僵尸网络技术矩阵非直接对应，不展开 |

**矩阵一句话：** Atomic-Lab 的 Windows 能力是“有基本盘的实验型单机远控”，不是“现代商品化 Windows 机器人”；它最缺的不是再多一个窃密器字段，而是**Windows 原生的传播、持久化韧性和身份复用闭环**。任何扩展都应在当前 scope/policy、认证、制品验签、审计与显式 opt-in 框架内完成，并保留 fail-closed 与实验室硬边界。

## 9. 下一迭代路线图：Top 10 可落地项（仅设计）

**排序原则**：先补“能验证的闭环基础”，再提高能力上限；优先可单元测试、可回滚、对宿主机风险低者。成本 `S`≈1–2 人日、`M`≈3–5 人日、`L`≈1–3 周或需跨包重构（粗估，不含安全评审/测试基础设施）；风险按误用、被检测、对真实环境破坏排序。下列均为防御研究/实验室工程建议，不提供武器化实现。

| 排名 | 可落地项 | 收益 | 成本 | 风险 | 最小交付/验收（仅设计） |
|---:|---|---|---|---|---|
| 1 | **Windows 横向认证 MVP：协议分类 + SMB/WinRM 凭据验证（先 check-only）** | 最高：填补所有 Windows 原生传播空白；直接对应弱口令/凭据复用现实路径 | L | 高（账号锁定、横向噪声、未授权风险） | 新 `internal/propagation/smb.go`、`winrm.go` 实现 `Connector`/能力查询；端口包含 445/5985/5986；默认只做 TCP/协商/强制的只读能力探测，不提交凭据；显式 job 开关后才在隔离域尝试认证；复用 `CredentialPolicy`（失败退避/锁定冷却/次数上限），增加全局目标 QPS 与禁止公网 fail-closed；输出仅 `TargetProfile`/`Outcome`，密码不入日志。验收：mock transport 单测覆盖成功/失败/锁定/超时/范围外；真实验证只在自建域或独立 Windows VM 快照 |
| 2 | **持久化审计与自愈（多锚点、可回滚、带熔断）** | 高：把一次性安装变为可观测的生命周期；验证冗余持久化检测与恢复 | M | 中（反复创建会放大主机痕迹；需避免无限重装） | 新增 `internal/persist/health.go`、`repair.go` 与平台 `Backend` 抽象；`Health(opts) []Result` 对比预期/实际锚点（状态、指向、权限、可执行性），`Repair(opts, policy)` 仅恢复允许的方法；配置签名/版本化，启动时一次审计+周期定时+事件触发；状态机 `desired→observed→drifted→repairing→healthy/degraded`，指数退避、最大尝试、熔断、变更日志回传；先覆盖 runkey/startup/schtask，服务/WMI 后置且单列门控。测试用假注册表/假任务计划文件系统，不写真实 HKLM/HKCU；Windows VM 快照做集成验证 |
| 3 | **制品适用性验证与 Windows 交付适配层** | 高：现有 `Deliver` 对 Windows 必败；没有它，任何 Windows 传播结果都不可信 | M | 中（路径/权限/UAC/杀软；实施需谨慎） | `internal/artifacts/applicability.go` 校验 PE magic/架构/OS/大小/哈希/签名清单元数据；`internal/propagation/delivery.go` 抽出 `DeliveryStrategy`（路径校验、摘要校验、启动、清理），Unix 保持现状，Windows 增加逻辑盘路径规范、SHA-256 校验与结果探测；不要用 `nohup`/`sha256sum` 假设；先以本地 mock filesystem/进程启动器测试，再做隔离 VM。验收：错误架构制品被拒；失败清理只删自己上传文件；凭据/令牌不进 URL |
| 4 | **凭据仓库统一与复用管线（provenance-aware credential reuse）** | 高：把 stealer/人工输入/配置的凭据规范化，支撑后续 SMB/WinRM 与审计；避免盲试与误用 | M | 中高（明文秘密治理；浏览器凭据≠域凭据） | `internal/propagation/credentials.go` 扩展 `CredentialRecord`（主体、域/本地、秘密引用、来源、采集时间、置信度、允许目标、过期时间、一次性标记）；秘密仍由 vault 加密，日志仅 ID；新增 `normalize`/`ImportValidated` 不做自动全量扩散；浏览器密码按 origin 仅用于对应 Web 目标，必须显式提升为网络身份才可用于 SMB/WinRM；默认 TTL/最大尝试/每目标锁规避，支持撤销与审计。测试合成数据与临时 vault，不读取真实浏览器；验收：无明文日志、过期/越界拒绝、策略计数准确 |
| 5 | **Windows 只读本地安全态势检查（`windows_posture_check`）** | 中高：为提权/横向优先级提供证据，替代盲打；降低对旧 CVE 的依赖 | S–M | 低（只读） | 新任务类型在 `postexploit.go` 注册，内部 `internal/winposture` 只读采集：OS build/补丁标识、是否管理员/UAC 模式、启用 Privilege 列表、Print Spooler 状态、服务 ACL/未引用路径、LOLBin/安全软件存在性（仅信息）；统一结果 schema、超时、错误降级、无写入；mock Windows API/固定 fixture 单测。验收：无网络/无注册表写/无提权动作；结果可解释并映射到检测 ID |
| 6 | **更多 Windows 持久化锚点的可回滚实验：服务 + WMI 事件订阅（分阶段）** | 中高：验证现代远控常用持久化与检测覆盖；但需管理员，噪声大 | M | 高（系统修改、清除不净可破坏镜像） | 先仅在一次性管理员 VM，新增 `persist_windows_service.go`/`persist_wmi.go` 设计为显式实验方法，所有动作记录原始状态与回滚句柄；安装前预检权限，默认拒绝；status 验证语义，uninstall 幂等；WMI 使用标准订阅清理链；实验室快照和差异审计强制。测试用接口 mock，不写系统；验收：安装/查询/卸载/异常回滚四类测试，失败不遗留半成品。COM hijack/Winlogon/AppInit/Accessibility 更后置 |
| 7 | **加载器工程升级：内存阶段、可审计的临时落地策略与反分析评估** | 中高（研究价值）；不是“越隐蔽越好” | L | 很高（杀软/EDR 检测对抗、误伤实验主机） | 先做设计/威胁模型而非实现：将 `cmd/loader/run_windows.go` 的“固定可预测临时名→落盘→同步执行”拆成可测试阶段接口（解密、校验、暂存、启动、清理）；研究受控内存映射/进程属性方案的可行性与检测可见性；禁止在宿主执行，交付物应包含检测日志样例（Sysmon/AV 事件）而非绕过验证；制品签名清单绑定 loader 版本/哈希；清理采用安全删除仅用于实验数据。验收：机制评审+检测覆盖报告，不以“过多少 AV”为唯一指标 |
| 8 | **AMSI/ETW/EDR 遥测一致性与检测质量评估** | 中：以评估驱动防御，不盲目开发新绕过 | M | 中（涉及安全产品交互；仅在隔离 VM） | 新增 `internal/evasion/telemetry_catalog.go` 将现有 probes 映射 ATT&CK/T1027/T1562 与期望日志；在隔离实验室用无害演练载荷记录“哪些传感器看到/漏掉”；输出指标：可观测性覆盖、误报、性能开销；不提供实际 disabling 代码；将结果反馈检测规则。验收：不修改宿主安全产品、无外传；报告可复现实验 ID/快照 |
| 9 | **现代凭据与浏览器覆盖率研究（v20/App-Bound、Firefox、DPAPI 范围）** | 中：明确现有实验室窃密能力与 2024–2026 现实的差距；防御更有针对性 | M–L | 高（凭据高敏；不可在真实用户机器） | 先只做检测/差距矩阵与合成 profile fixtures：为 `internal/stealer` 增加 mock `v20`、Firefox SQLite、无 DPAPI 场景返回明确不支持；不实现系统级绕过；文档记录浏览器版本、加密方案、残留痕迹与检测；若未来扩展，必须仅在合成账户/实验室 VM、最小化采集、预算与显式 opt-in。验收：不读取真实用户数据，结果/日志不泄露 secret |
| 10 | **AD/SMB 暴露面只读评估与 Exchange/SharePoint 防御验证轨道** | 中：高价值边界资产先做版本/配置审计，而非写自动 RCE | M | 中（目录查询会留日志；仅授权 lab/域） | 只读枚举：域/工作组、SMB signing/协议、LDAP signing、匿名/受限会话、SPN 数量、无预认证账户统计（需授权只读凭据）；Exchange/SharePoint 补丁与安全配置基线检查；不做 relay/票据破解/GPO 修改。文件：`internal/propagation/posture_ldap.go`、`docs` 检测规则；mock LDAP/SMB fixture；验收：零写操作、无凭据破解、无公网主动利用。后续 WMI/PsExec/服务执行属于独立高风险阶段门控，不随本项默认交付 |

### 9.1 为什么先做 Top 2

- **#1 Windows 横向认证 MVP** 是能力缺口最大且最能产生可量化实验结果的一项：没有它，Windows 端只能“单机驻留”；有了统一的协议分类/认证/策略框架，后续 SMB 弱口令、WinRM、凭据复用、检测规则验证才有共同的测试面。先做 check-only，将风险关进实验室门控，再逐级解锁。
- **#2 持久化审计与自愈** 成本更低、可立即复用现有三件套，能把当前“一次性写注册表/任务”升级为可观察状态机，直接支持防御方研究冗余持久化的检测，也能暴露 `schtasks /RL HIGHEST` 等实现的真实行为差异。它不需要先解决 Windows 远程执行的高风险面，适合作第一迭代的稳定交付。
- 不建议先做：新的 AMSI/ETW 绕过、LSASS 读取、NTLM relay/Kerberoasting/DCSync 自动化。它们对实验室权限和检测要求更高，且会使仓库风险与维护成本陡增；先把只读评估、凭据来源治理、可回滚持久化和离线测试做扎实，收益更大。

### 9.2 接口与测试夹具建议（不写实现）

**（1）Windows 传播分层接口（概念签名）**

```go
// 仅设计示意，不是实现；实际命名应遵循仓库风格并经评审。
type TargetProfile struct {
    OSClass       string   // windows / unix / unknown
    Services      []string // smb / winrm / rdp / wmi ...
    Signing       string   // required / not_required / unknown
    Evidence      []string // 只含可安全展示的探测结果
}
type Prober interface { Probe(ctx context.Context, t Target) (TargetProfile, error) }
type Authenticator interface { Authenticate(ctx context.Context, t Target, c Credential) (Session, error) }
type WindowsSession interface { Apply(ctx context.Context, a ArtifactAction) (DeliveryResult, error); Close() error }
```

- 落点：`internal/propagation/types.go`（协议常量/可选能力接口）、新增 `internal/propagation/probe_windows.go`、`internal/propagation/smb.go`、`internal/propagation/winrm.go`；`artifact.go` 拆出 `internal/propagation/delivery_*.go`；`cmd/propagator-worker/auto.go` 仅增加显式协议注册与端口表，不把所有 445 主机自动当 SMB。
- `Connector.Dial` 可继续复用，但必须区分“只读探测（无凭据）”和“认证（有凭据）”；`Outcome.Executor` 的 Unix `Run/Upload` 语义不足以安全表达 Windows 动作，应引入 `ArtifactAction`/能力协商或平台分支，避免 shell 字符串注入与路径错误。
- **Mock 测试**：`fakeTransport`/`fakeSMB`/`fakeWinRM` 注入网络层，断言：①默认不发凭据；②范围外/私网未授权立即拒绝；③认证失败分类 `auth_failed/locked_out/unreachable`；④退避计数、锁定冷却、全局并发/QPS 上限；⑤目标返回服务端错误/超时不会无限重试；⑥跨平台 artifact 架构检查；⑦日志中无口令/哈希/token。真实 SMB/WinRM 仅用自建 Windows VM，不连生产域，禁止对互联网扫描。

**（2）持久化后端与自愈**

- 落点：`internal/persist/backend_windows.go`（对 registry/schtasks/Startup 的窄接口封装）、`health.go`、`repair.go`；`postexploit.go` 增加 `persist_audit`/`persist_repair` 任务或让 `persist_status` 返回结构化健康状态；C2 结果 schema 增加 `desired_hash`、`observed`、`last_repair`、`attempts`、`cooldown_until`，避免日志带完整敏感命令时明文外泄。
- 状态不应只存内存；可复用现有受保护配置/加密 vault 保存期望状态与策略版本。自愈执行前必须验证实例身份、范围、权限与方法白名单；若多次修复立即被删除，应退避/停止并上报（避免与 EDR 对抗形成风暴）。
- **Mock 测试**：用 `fstest`/内存 Registry 后端测缺失、指向漂移、权限不足、删除失败、部分成功、重复调用幂等、卸载后自愈不得复活（显式 disable 优先于 desired）。再在 Windows VM 快照用真实 HKCU/Startup 测，避免测试污染宿主。

**（3）凭据来源与制品验证**

- 落点：扩展 `internal/stealer.Report/Finding` 到规范化输出时保持加密；新增 `internal/propagation/credential_import.go` 或在 `internal/vault` 增凭据记录 schema；新增 `internal/artifacts/applicability.go`；`cmd/c2-tool`/API 增加仅管理员可见的审批/审计字段，不做自动扩散。
- **Mock 测试**：合成浏览器数据库/凭据库 round-trip（仓库已有 `stealer_test.go` 的 DPAPI fixture 思路可扩展）、v20 明确 unsupported 不被误判为成功、无 secret 日志；PE fixture 覆盖 x86/x64/非 PE/截断文件；scope/policy 越界拒绝。真实窃密数据永不出现在测试仓库。

**（4）只读态势与遥测评估**

- 落点：`internal/winposture/`（纯采集接口 + Windows build tags）、`internal/evasion/telemetry_catalog.go`、`docs/ATTACK-COVERAGE` 增补映射；测试用固定结构 fixture，不在 CI 访问真实注册表/安全产品。
- **Mock 测试**：权限不足、字段缺失、超时、非中文/非英文系统、旧 Windows build 的降级返回；遥测评估只执行无害 canary，检查结果文件不含凭据。

## 10. 风险、局限与研究空白

1. **公开报告偏差**：厂商可见性偏重自身客户；执法通报常滞后且只覆盖被识别基础设施；沙箱标签可能误归类或来自历史重复提交。本文的“活跃”不应用于估算感染率或收入。
2. **名称与归因不稳定**：同一二进制可由多个团伙使用，同一团伙可切换家族；DCRat 与商业 DCRAT 名称易混；AsyncLoader 缺乏独立一致来源；FakeBrowserUpdate 是技术簇，不是注册表实体。防御应建立在行为而非名称。
3. **执法效果的时点性**：Pikabot 2024 后长期未回归与 Lumma 数周重建形成对照；本文不将任一结论外推到 2026 之后。Endgame 后续行动、2026 新预警（DeepLoad）证据等级较低，应继续观察。
4. **Atomic-Lab 证据局限**：本报告仅静态阅读，未在 Windows 上运行 `agent.exe` 或 `persist/schtasks`；`schtasks` 行为依赖系统版本与权限；`persist.Methods()` 在 Windows 返回列表中还含通用 `xdg/sshkey` 名称，若 payload 未显式方法可能产生与 Windows 无关的错误结果，应在后续测试中澄清/收紧。`stealer` 的 DPAPI 测试有环境条件，真实 v20 不支持和 keylog 明文落盘是已确认边界。
5. **设计不构成授权**：路线图涉及的 SMB/WinRM/服务/WMI/凭据导入等若被实现，应保持在自建隔离 lab、签名制品、可回滚、fail-closed；不得将研究原型指向真实第三方网络、生产域或用户主机。本文只交付设计，不含可直接武器化的代码或命令。

## 11. 来源索引（公开 URL）

> 访问为编写时的公开检索结果；部分媒体/聚合页可能变更或需订阅。CERT/执法/厂商一线优先。MITRE 与 Microsoft 文档长期可查。

**执法、CERT 与官方公告**

- S1 CISA, *Emotet Malware* (AA21-148A): https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-148a
- S2 Group-IB 沙箱样本记录（Emotet，标注 2024–2025；仅单样本遥测）: https://detonation.group-ib.com/report/c2e25c08-db43-4fcc-87e8-9a38d3f60d32
- S3 FBI, *Operation Endgame: Coordinated Worldwide Law Enforcement Action Against Network of Cybercriminals* (2024-05-30): https://www.fbi.gov/news/press-releases/operation-endgame-coordinated-worldwide-law-enforcement-action-against-network-of-cybercriminals
- S4 Europol, *Internet Organised Crime Threat Assessment (IOCTA) 2025*, “Steal, deal, repeat” PDF: https://www.europol.europa.eu/cms/sites/default/files/documents/Steal-deal-repeat-IOCTA_2025.pdf
- S7 FBI, *FBI-Led Multinational Operation Disrupts QakBot Botnet* (2023-08-29): https://www.fbi.gov/news/press-releases/fbi-led-multinational-operation-disrupts-qakbot-botnet
- S8 BKA, Operation Endgame 2.0 通报/通缉页（2025-05）: https://www.bka.de/DE/IhreSicherheit/Fahndungen/Personen/BekanntePersonen/Endgame_2/VI/Sachverhalt.html
- S11 NCSC Ireland, *Latrodectus Historical Bot Infections Special Report*: https://ncsc.gov.ie/emailsfrom/reports/sr/latrodectus/
- S16 Ecuador eCUCERT, Alerta SmokeLoader (2025-11; 区域预警): https://www.ecucert.gob.ec/wp-content/uploads/2025/11/Al-2025-059-Smokeloader.pdf
- S27 Silent Push, *Raspberry Robin: Copy Shop USB Worm Evolves to Initial Access Broker Enabling Other Threat Actor Attacks*: https://www.silentpush.com/blog/raspberry-robin/
- S32 CSIRT Albania, *Technical analysis for the Remcos Rat malicious file – Spear Phishing Attempt* (2025-04): https://aksk.gov.al/wp-content/uploads/2025/04/Technical-analysis-for-the-Remcos-Rat-malicious-file-Spear-Phishing-Attempt.pdf
- S46 Microsoft, *Disrupting Lumma Stealer: Microsoft leads global action against favored cybercrime tool* (2025-05-21): https://blogs.microsoft.com/on-the-issues/2025/05/21/microsoft-leads-global-action-against-favored-cybercrime-tool/
- S48 U.S. DOJ, *Ukrainian National Sentenced to Federal Prison in “Raccoon Infostealer” Cybercrime Case* (2024-12): https://www.justice.gov/usao-wdtx/pr/ukrainian-national-sentenced-federal-prison-raccoon-infostealer-cybercrime-case
- S49 U.S. DOJ, *U.S. Joins International Action Against RedLine and META Infostealers* (2024-10-29): https://www.justice.gov/usao-wdtx/pr/us-joins-international-action-against-redline-and-meta-infostealers
- S54 DGSSI Morocco, *Rhadamanthys infostealer* (2025-10): https://www.dgssi.gov.ma/sites/default/files/bulletin/2025-10/Rhadamanthys%20infostealer.pdf
- S55 NCSC Ireland, *Rhadamanthys Historical Bot Infections Special Report*: https://www.ncsc.gov.ie/emailsfrom/reports/sr/rhadamanthys/
- S56 NCSC Ireland, *SystemBC Historical Bot Infections Special Report* (含 2024-06 通报): https://www.ncsc.gov.ie/emailsfrom/reports/sr/systembc/
- S57 ngCERT Nigeria, *DeepLoad Malware Targeting Windows Systems Through ClickFix Social Engineering* (2026-04-30): https://cert.gov.ng/index.php/advisories/deepload-malware-targeting-windows-systems-through-clickfix-social-engineering
- S53 DGSSI Morocco, *Malware “StealC”* (2026-01): https://www.dgssi.gov.ma/sites/default/files/bulletin/2026-01/Malware%20%E2%80%9C%20StealC%20%E2%80%9D.pdf

**厂商与威胁研究**

- S5 SC Media, *Updated QBot malware variants discovered*（引 Sophos X-Ops，2024）: https://www.scworld.com/brief/updated-qbot-malware-variants-discovered
- S6 heise online, *Malware: Qakbot distributed with false captchas*（引 DarkAtlas，2025-03）: https://www.heise.de/en/news/Malware-Qakbot-distributed-with-false-captchas-10336064.html
- S9 MITRE ATT&CK, BazarLoader: https://attack.mitre.org/software/S0534/
- S10 Proofpoint, *BazarCall* 相关历史研究可从 MITRE/Proofpoint 检索（背景基线；活跃判断为无公开重大新活动）: https://www.proofpoint.com/us/blog/threat-insight
- S12 Proofpoint, *Latrodectus: This Spider Bytes Like Ice* (2024): https://www.proofpoint.com/us/blog/threat-insight/latrodectus-spider-bytes-ice
- S13 CybelAngel, *PikaBot Is Dead. But the Loader Market It Left Behind Is Not.*（综合 Sekoia 评估；二次来源）: https://cybelangel.com/blog/stealth-malware-the-rise-of-pikabot/
- S14 Unit 42, *DarkGate: Dancing the Samba With Alluring Excel Files* (2024): https://unit42.paloaltonetworks.com/darkgate-malware-uses-excel-files/
- S15 CSIRT-ASOBANCARIA, *Campaña activa asociada a DarkGate mediante ingeniería social ClickFix* (2025-12-17): https://csirtasobancaria.com/alertas-de-seguridad/campana-activa-asociada-a-darkgate-mediante-ingenieria-social-clickfix
- S17 Trellix, *Amadey Exploiting Self-Hosted GitLab to Distribute StealC*: https://www.trellix.com/blogs/research/amadey-exploiting-self-hosted-gitlab-to-distribute-stealc/
- S18 Zscaler ThreatLabz, *GuLoader Obfuscation Analysis*: https://www.zscaler.com/blogs/security-research/technical-analysis-guloader-obfuscation-techniques
- S19 Microsoft Security Intelligence, AsyncRAT 相关脚本加载器词条（示例；“AsyncLoader” 非独立命名依据）: https://www.microsoft.com/en-us/wdsi/threats
- S20 Trend Micro, Trojan.Win64.HIJACKLOADER.AA 分析（2025-08-15）: https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/trojan.win64.hijackloader.aa
- S21 NJCCIC, *Bumblebee Resurrects After Losing its Stinger*（2024）: https://www.cyber.nj.gov/Home/Components/News/News/1490/214
- S22 CERT-FR, *Rapport menaces et incidents du CERT-FR* CTI-2025-008（Bumblebee 活动下降但零星）: https://cert.cyber.gouv.fr/cti/CERTFR-2025-CTI-008/
- S23 CIS CTI, *Top 10 Malware Q3 2025*（2025-11-14，SocGholish 第一）: https://www.cisecurity.org/insights/blog/top-10-malware-q3-2025
- S24 Security Affairs, *For the first time, a RomCom payload has been observed being distributed via SocGholish* (2025-11-26): https://securityaffairs.com/185084/security/for-the-first-time-a-romcom-payload-has-been-observed-being-distributed-via-socgholish.html
- S25 Proofpoint, *ClickFix: Social Engineering Technique Floods Threat Landscape*: https://www.proofpoint.com/us/blog/threat-insight/security-brief-clickfix-social-engineering-technique-floods-threat-landscape
- S26 Sekoia, *ClickFix tactic: Revenge of detection – Detect Fake CAPTCHA*: https://www.sekoia.com/blog/clickfix-tactic-revenge-of-detection
- S28 Sekoia, *Unplugging PlugX*（2024-04，亦见 Ars Technica 2024-04 二次报道）: https://blog.sekoia.io/unplugging-plugx/
- S29 Ars Technica, *Millions of IPs remain infected by USB worm years after its creators left it for dead* (2024-04): https://arstechnica.com/security/2024/04/zombie-worm-continues-to-infect-millions-of-ips-years-after-it-was-left-for-dead/
- S33 ESET, *Operation AkaiRyū: MirrorFace invites Europe to Expo 2025 and revives ANEL backdoor*（含 2024 AsyncRAT 深度定制）: https://www.eset.com/blog/en/research/operation-akairyu-mirrorface-invites-europe-expo-2025-revives-anel-backdoor/
- S34 Seqrite, *Judicial Notification Phish in Colombia — .SVG Delivers AsyncRAT*（多阶段脚本加载示例）: https://www.seqrite.com/blog/judicial-notification-phish-colombia-svg-asyncrat/
- S41 Proofpoint, *Security brief: VenomRAT is defanged*（2024 中—2025 夏活动增加，基于 Quasar）：https://www.proofpoint.com/us/blog/threat-insight/security-brief-venomrat-defanged
- S43 BI.ZONE, *Wreaking havoc in cyberspace: threat actors experiment with pentest tools*: https://bi.zone/eng/expertise/blog/khaos-v-kiberprostranstve-gruppirovki-eksperimentiruyut-s-instrumentami/
- S47 CybelAngel, *Lumma Stealer: insights into the malware-as-a-service threat*（二次来源，含打击后数周重建说法）: https://cybelangel.com/de/blog/lumma-stealer-einblick-in-die-malware-als-service-bedrohung-integriert/ （注：若链接失效，以 S46 一手通报为准）
- S50 Europol/比利时警方 Operation Magnus 新闻材料（2024-10-29）: https://www.om-mp.be/sites/default/files/persbericht-communique-29-10-2024_0.pdf
- S51 MITRE ATT&CK, AgentTesla: https://attack.mitre.org/software/S0331/
- S52 MITRE ATT&CK, FormBook: https://attack.mitre.org/software/S0274/
- S59 Elastic Security Labs, *Process Ghosting – A new executable image tampering attack*: https://www.elastic.co/blog/process-ghosting-a-new-executable-image-tampering-attack
- S60 jxy-s, *Process Herpaderping* 公开研究/PoC 仓库（仅概念引用）: https://github.com/jxy-s/herpaderping
- S61 hasherezade, *Transacted Hollowing* 公开研究/PoC 仓库（仅概念引用）: https://github.com/hasherezade/transacted_hollowing
- S62 jthuraisamy, *SysWhispers2* 公开研究仓库（仅概念引用）: https://github.com/jthuraisamy/SysWhispers2
- S63 klezvirus, *SilentMoonwalk* 公开调用栈研究仓库（仅概念引用）: https://github.com/klezvirus/SilentMoonwalk
- S64 trickster0, *TartarusGate* 公开研究仓库（仅概念引用）: https://github.com/trickster0/TartarusGate

**MITRE ATT&CK、Microsoft 与工具基线**

- S30 Gh0st RAT: https://attack.mitre.org/software/S0032/
- S31 Remcos: https://attack.mitre.org/software/S0332/
- S35 AsyncRAT: https://attack.mitre.org/software/S1087/
- S36 QuasarRAT（MITRE）: https://attack.mitre.org/software/S0262/ ；Quasar 项目: https://github.com/quasar/Quasar
- S37 MITRE ATT&CK, QuasarRAT 衍生谱系说明（同 S36 条目，供 RAT 对比）
- S38 NJRat: https://attack.mitre.org/software/S0385/
- S39 DCRAT（MITRE S9017）: https://attack.mitre.org/software/S9017/
- S40 Kaspersky Securelist, *DCRat backdoor returns*（2024，YouTube 游戏外挂诱饵；标题见 Securelist 列表）: https://securelist.com/
- S42 Havoc 项目: https://github.com/HavocFramework/Havoc
- S44 Sliver 项目: https://github.com/BishopFox/sliver ；MITRE Sliver: https://attack.mitre.org/software/S0637/
- S45 MITRE ATT&CK, Sliver 使用与检测背景（同 S44）
- S58 LOLBAS Project: https://lolbas-project.github.io/
- S62（同前）; S63（同前）; S64（同前）
- S65 MITRE ATT&CK, *Timestomp* T1070.006: https://attack.mitre.org/techniques/T1070/006/
- S66 MITRE ATT&CK Enterprise: https://attack.mitre.org/matrices/enterprise/
- S67 MITRE ATT&CK, *Impair Defenses: Disable or Modify Tools* T1562.001: https://attack.mitre.org/techniques/T1562/001/
- S68 Microsoft, *Attack surface reduction rules reference*: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- S69 Microsoft Learn, *Credential Guard* / *LSA protection* 概述（https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/ 与 https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection）
- S70 Sysinternals Sysmon 文档（事件 ID 与配置）: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

**ATT&CK 技法快速索引（正文使用）**

- 用户执行/钓鱼：T1204.002 https://attack.mitre.org/techniques/T1204/002/ ；T1553.005 https://attack.mitre.org/techniques/T1553/005/ ；T1027.006（HTML Smuggling）https://attack.mitre.org/techniques/T1027/006/ ；T1091 https://attack.mitre.org/techniques/T1091/ ；T1195.002 https://attack.mitre.org/techniques/T1195/002/
- 执行/加载：T1059.001 https://attack.mitre.org/techniques/T1059/001/ ；T1218 https://attack.mitre.org/techniques/T1218/ ；T1218.007（Msiexec）https://attack.mitre.org/techniques/T1218/007/ ；T1047 https://attack.mitre.org/techniques/T1047/ ；T1105 https://attack.mitre.org/techniques/T1105/ ；T1197 https://attack.mitre.org/techniques/T1197/ ；T1620 https://attack.mitre.org/techniques/T1620/
- 注入/伪造：T1055 https://attack.mitre.org/techniques/T1055/ ；T1574.002 https://attack.mitre.org/techniques/T1574/002/ ；T1068 https://attack.mitre.org/techniques/T1068/ ；T1215 https://attack.mitre.org/techniques/T1215/ ；T1497 https://attack.mitre.org/techniques/T1497/
- 持久化：T1547.001 https://attack.mitre.org/techniques/T1547/001/ ；T1053.005 https://attack.mitre.org/techniques/T1053/005/ ；T1543.003 https://attack.mitre.org/techniques/T1543/003/ ；T1546.003 https://attack.mitre.org/techniques/T1546/003/ ；T1546.015 https://attack.mitre.org/techniques/T1546/015/ ；T1197 https://attack.mitre.org/techniques/T1197/
- 提权/凭据：T1548.002 https://attack.mitre.org/techniques/T1548/002/ ；T1134 https://attack.mitre.org/techniques/T1134/ ；T1003.001 https://attack.mitre.org/techniques/T1003/001/ ；T1003.002 https://attack.mitre.org/techniques/T1003/002/ ；T1003.004 https://attack.mitre.org/techniques/T1003/004/ ；T1555.003 https://attack.mitre.org/techniques/T1555/003/ ；T1555.004 https://attack.mitre.org/techniques/T1555/004/ ；T1539 https://attack.mitre.org/techniques/T1539/ ；T1056.001 https://attack.mitre.org/techniques/T1056/001/ ；T1115 https://attack.mitre.org/techniques/T1115/ ；T1113 https://attack.mitre.org/techniques/T1113/
- 横向/AD：T1021.002 https://attack.mitre.org/techniques/T1021/002/ ；T1047（WMI）https://attack.mitre.org/techniques/T1047/ ；T1021.006 https://attack.mitre.org/techniques/T1021/006/ ；T1021.001 https://attack.mitre.org/techniques/T1021/001/ ；T1557.001 https://attack.mitre.org/techniques/T1557/001/ ；T1558.003 https://attack.mitre.org/techniques/T1558/003/ ；T1558.004 https://attack.mitre.org/techniques/T1558/004/ ；T1003.006 https://attack.mitre.org/techniques/T1003/006/ ；T1550.002 https://attack.mitre.org/techniques/T1550/002/ ；T1550.001 https://attack.mitre.org/techniques/T1550/001/ ；T1550.003 https://attack.mitre.org/techniques/T1550/003/
- 边界服务漏洞（MSRC 公告）：CVE-2024-21410 https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21410 ；CVE-2025-53770 https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770 ；CVE-2021-34527（PrintNightmare）https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527
- CVE-2025-0411（7-Zip MotW 绕过，SmokeLoader 区域预警提及）：https://nvd.nist.gov/vuln/detail/CVE-2025-0411

> 说明：S19、S40、S47 等条目为检索入口或二次来源，非全部一手原文；编写报告时优先采信 S1/S3/S4/S46/S48/S49 等官方来源。任何未来补齐应对 S47 的具体路径、S13 的 Pikabot 评估与 2026 DeepLoad 预警做一手页面复核。本文不提供实验室 token、真实 C2 地址、IOC 列表或攻击命令。

## 12. 结语

Windows 生态的攻防焦点已从“某个家族是否还活着”转向“哪条链把用户点击变成凭据泄露，再把凭据泄露变成远程访问与勒索”。Atomic-Lab 作为隔离实验框架，其研究价值应体现在可重复的检测/韧性实验与可审计的工程能力，而不是把更多高风险原语塞进默认路径。先补 Windows 横向的只读/受控基础和持久化自愈，再扩展凭据复用与现代凭据覆盖，是当前收益最高、也最容易形成可验证闭环的迭代方向。
