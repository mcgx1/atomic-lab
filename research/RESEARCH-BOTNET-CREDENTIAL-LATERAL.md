# RESEARCH-BOTNET-CREDENTIAL-LATERAL — 僵尸网络传播中的凭据面与横向移动

> 角色：credential-lateral-research（子代理，只做公开资料调研、仓库静态阅读与中文报告）
> 工作目录：`Y:\do`；仓库：`Y:\do\atomic-lab`
> 调研基线：沿用仓库 research 语料的 2027-01-01 口径；公开链接以各来源页面为准
> 证据边界：**本报告没有编译或运行攻击代码，没有连接真实主机，没有进行任何爆破、登录尝试或凭据测试，没有读取实验室口令/token 文件**。网络动作只有抓取公开文档；仓库侧只有只读文本检查与对公开默认值表的本地聚合。所有攻击技术只做分类、能力对照、防御与检测讨论，不提供可运行的爆破工具、针对真实目标的字典生成器或窃取到的秘密。

## 0. 执行摘要（Top 5 发现）

1. **僵尸网络凭据面不是“更大的字典”，而是“默认口令 × 设备指纹 × 漏洞利用”的收敛。** 原版 Mirai 的 `scanner.c` 是 **62 条静态用户名/密码对、权重合计 152、最高权重 10、每目标至多约 10 次尝试**，按权重随机选一条，登录后还发送 `enable/system/shell/sh` 引导命令，再由 loader 做架构识别和投递（[P1]；[RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md) §1–3）。Nexcorium 等现代变种仍复用这张表的思想，但改为“硬编码扩充词表 + 设备/厂商词 + CVE 利用 + 持久化”，Mozi 则是“弱 Telnet 口令 + 多类 N-day + DHT 自分发”（[P3][P4]）。因此，单纯扩充 credpack 的边际收益低于把“按协议/指纹选择 + 确认闭环 + 可观测失败”做对。
2. **Atomic-Lab 的凭据数据是受控的，但消费路径有确定性缺陷。** `internal/credpack/default_pack.json` 共 **68 条**（Telnet 26、HTTP 22、SSH 16、FTP 4），权重 3–10、合计 370、均值 5.44；worker 的 `-cred-pack` 只加载 SSH+Telnet 共 **42 条**，并把 42 条合并为同一列表喂给每个目标，**没有按服务过滤**（`cmd/propagator-worker/main.go:108-124`、`internal/credpack/credpack.go:389-418`）。结果是 SSH 目标也会试 Telnet 条目，反之亦然；HTTP/FTP 的 26 条从未进入密码连接器。这是最低成本、最高确定性的首个修复点。
3. **每 Job 的 CredentialPolicy 已存在，但默认值仍是“无上限/无延迟/无退避/无冷却”，且缺少全局速率、抖动和持久化冷却。** `CredentialPolicy` 支持 max attempts、固定延迟、指数退避、锁定期冷却、未知错误预算和按 Job 覆盖（`internal/propagation/credentials.go:117-216`、`cmd/propagator-worker/main.go:242-286`）；但 worker 启动 flag 默认全部为 0，`TryCredentialsWithPolicy` 只在 `LockoutCooldownSec>0` 时才识别锁定文本，冷却表是 Engine 进程内 map（`engine.go:130-208`），重启即丢。SSH 库把账户锁定折叠为通用认证失败，检测是 best-effort，不能当作可靠锁定感知。
4. **“已投递”不等于“已感染”，当前在线确认在 Job 内无法可靠归因。** `Deliver` 只完成上传、远端 SHA-256 比对和 `nohup ... & echo $!`；成功后不保留 PID、不检查进程存活、不回滚（`internal/propagation/artifact.go:90-150`）。`JobSpec.OnlineCheck` 是可选回调，但 worker 构造 `JobSpec` 时从未设置它，所以 Job 结果最多到 `delivered`；随后 gateway 收到 Agent 注册时按 TCP 对端 IP 调 `MarkAssetsOnlineByIP`（`internal/gateway/gateway.go:233-247`、`internal/store/jobs.go:414-427`）。NAT、共享代理或 QEMU SLIRP 会让多个靶机共享源 IP，造成误归因/串台；手册也承认“在线确认按源 IP 匹配，不适用于 NAT/多目标共源 IP”（`docs/LAB-VM.md:202-208`）。代码事实与 SLIRP 场景相互印证，但本报告未启动 VM 实测。
5. **企业横向能力仍是空白，但已有可复用底座。** `Engine` 默认只注册 SSH、Telnet（`engine.go:27-35`）；SSH 只支持密码，无密钥、证书、键盘交互或 agent forwarding；Telnet 无 `enable/system/sh` 提权交互。worker **没有** SMB、WinRM、RDP、DCOM/WMI、Kerberos/NTLM、MySQL/PostgreSQL/MSSQL/MongoDB 密码连接器；已有的是 Redis 未授权/Lua 与 Docker API 插件（`internal/propagation/exploit/`）。与此同时，Agent 已具备本地窃密、持久化和反取证任务（`internal/stealer`、`internal/persist`、`internal/evasion`），但未与传播 worker 的凭据循环形成“采集→规范化→加密保险库→按 Job 复用”的闭环。

**最值得先做的两个改进：**

- **先做 #1：协议感知的凭据选择 + 正确排序。** 成本 S、风险低：让 SSH 只拿 16 条 SSH、Telnet 只拿 26 条 Telnet；把 service/vendor/weight/tags 随 Credential 元数据保留；加“禁止跨协议”单测。这项修复立即消除一半以上无效尝试，并降低无谓锁定风险。
- **紧接着做 #2：把安全默认策略变成硬默认（限次、延迟、退避+抖动、全局令牌桶、持久冷却）。** 成本 M、风险中：默认拒绝“无限尝试”；保留显式 `legacy` 开关用于旧测试；对每个目标/服务/凭据类别限流，锁定信号触发目标+账号类别冷却并持久化。没有这一层，后续扩 HTTP/SMB 只会把风险面放大。

---

## 1. 范围、方法与术语

### 1.1 方法与证据等级

| 等级 | 含义 | 本报告用法 |
|---|---|---|
| A：仓库事实（静态） | 直接读到源码、测试、配置或文档行号；本报告未执行 | 所有“已有/部分/缺失”矩阵主依据 |
| B：公开报告事实 | 厂商/项目/标准页面的明确表述；链接见 §8 | 威胁情报、协议默认行为、防御建议 |
| C：工程推断 | 由 A/B 推导的设计建议，明确标“建议/预期” | 路线图、验收条件、评分公式 |
| D：未实测/待确认 | 需要隔离 VM 才能验证的运行时行为 | SLIRP 实际源 IP 表现、真实设备提示符、锁定响应 |

限制：未运行 `go test`、未启动 VM、未调用任何 C2/worker、未查询 Shodan/FOFA/Censys、未下载任何新的攻击样本。公开资料的检索日期和页面内容以链接为准；仓库事实以本文行号为准。已有 [RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md)、[RESEARCH-EVOLUTION.md](RESEARCH-EVOLUTION.md)、[RESEARCH-LINUX-VULNS.md](RESEARCH-LINUX-VULNS.md) 的结论在引用处标注，不把旧报告当作运行时验证。

### 1.2 六个容易混用的概念

| 术语 | 凭据来源 | 通常目标 | 关键区别 / 检测含义 |
|---|---|---|---|
| 默认口令（default credential） | 厂商出厂/文档公开的少量固定对 | 路由器、摄像头、DVR、打印/存储、IoT | 单目标命中率取决于型号；不依赖演练大字典；CWE-1392 [P6] |
| 弱口令猜测（weak-password guessing） | 通用弱口令、组织习惯、少量组合 | 管理面、SSH、数据库 | 不是穷举；常结合用户名枚举/指纹；本质是 T1110.001 |
| 暴力破解（brute force） | 大搜索空间 | 任意认证服务 | 噪声/锁定/延迟最明显；现代僵尸网络多不以此为主 |
| 字典攻击（dictionary） | 预置密码表或用户名×密码表 | 多协议 | 可包含默认值与常见弱口令；Mirai 属“加权默认组合”而非完整字典 |
| 密码喷洒（password spraying） | 一个/少数常见密码 × 许多账号 | 域、SSO、邮件、VPN | 避开单账号阈值；T1110.003 [P9]；检测应按“密码多样性低、账号面宽” |
| 撞库（credential stuffing） | 其他站点泄露的用户名/密码重用对 | 面向用户的 Web/SSO/应用 | T1110.004 [P10]；僵尸网络/代理池常见；检测看失败分布、设备指纹、复用对 |
| Pass-the-Hash / Pass-the-Ticket | 已窃取的 NTLM 哈希 / Kerberos 票据 | SMB、WinRM、RDP、域服务 | 不是“猜密码”；属 T1550 替代认证材料 [P14] |

**报告口径：** 对 IoT 僵尸网络，“默认口令/弱口令 guess”比“暴力破解”准确；对企业 SSO/域，“密码喷洒/撞库/令牌复用”比“爆破”更贴近实战。把三者都叫“弱口令”会掩盖检测与治理差异。

---

## 2. 默认/弱口令与凭据包

### 2.1 IoT / 路由器 / 摄像头 / DVR / 网络设备的公开默认口令类别

> 下表是**公开默认值与研究测试集分类**，用于资产整改、蜜罐标记和隔离实验，不是对特定在网设备的可用性声明。同一代工厂的口令常被多个 OEM 重贴牌复用；设备是否仍接受该默认值取决于固件、首次配置和运营商策略。

| 类别 | 典型设备/界面 | 公开默认样本（用户名/口令） | 协议/端口 | 主要风险点 |
|---|---|---|---|---|
| ISP CPE / ONT / 家用路由 Telnet | ZTE、华为 ONT/路由、D-Link、Netgear、TP-Link 等 | `root/xc3511`、`root/Zte521`、`admin/admin`、`admin/password`、`user/user` | Telnet 23/2323；SSH 22/2222 | 出厂默认永不变；Telnet 明文；ISP 定制口令按批次不同 |
| ZTE / 运营商定制 Telnet | ZTE 系列、白牌 CPE | `root/xc3511`、`root/Zte521`、`root/default` | Telnet | Mirai 高权重项；设备型号/固件差异大 |
| 摄像头 / DVR / NVR Telnet | Hikvision、Dahua、HiSilicon/Ralink 方案、Vacron、MVPower、DVR 白牌 | `root/vizxv`、`root/hi3518`、`root/ipcam_rt5350`、`root/888888`、`root/juantech`、`admin/admin1234` | Telnet；HTTP 管理页 | 大量 OEM 共用 SoC SDK 默认值；Mirai/Mozi/Gafgyt 的主战场 |
| 通用网络设备管理页 | Cisco、Ubiquiti、华为、D-Link、Netgear | `cisco/cisco`、`ubnt/ubnt`、`telecomadmin/nE7jA%5m`、`admin/admin`、`admin/password` | HTTP/HTTPS 80/443/8080 | 用户口与设备口常共享；表单/Digest/CSRF 差异 |
| 嵌入式 Linux / SSH 设备 | 树莓派、网关、开发板、Ubiquiti | `pi/raspberry`、`root/root`、`root/toor`、`root/123456`、`admin/admin` | SSH | 默认账户 + 弱口令；镜像批量复制导致同口令/同密钥 |
| FTP / 匿名文件服务 | 摄像头、DVR、老式嵌入式、NAS | `anonymous/anonymous`、`admin/admin`、`root/root`、`user/user` | FTP 21 | FTP 明文；匿名可读/可写；credpack 有数据但无连接器 |
| Web 管理页的“同口令变体” | 路由器/DVR/NVR/IPCam HTTP | `admin/1234`、`admin/12345`、`admin/123456`、`admin/888888`、`root/admin`、`admin/admin888` | HTTP | 22 条 HTTP 项中 20 条以 `admin` 或 `root` 开头；缺少表单/CSRF 语义时数据无用 |
| 空口令/仅用户名 | 老式 Telnet 设备、嵌入式串口转网口 | Mirai 表含 `root/(none)`、`admin/(none)` 两对 | Telnet | **当前 credpack 校验禁止空密码**（`credpack.go:364-369`），因此未覆盖 |
| 硬编码/派生的设备密钥 | 摄像头云 API、厂商 SDK、二维码配对码 | 设备 UID/序列号派生、固定 API token；具体值不在此展开 | HTTP/云 API | 非普通口令；需固件/云侧专项，不属于 credpack 主表 |

**治理/检测要点：** 默认口令是产品级弱点（CWE-1392），单靠“用户不改密码”无法根治；产品应强制首次改密、每台唯一出厂密钥、禁用 Telnet 或仅 LAN 管理。对蓝队，可把“默认口令哈希/承诺”做成只读资产核查规则、把默认管理面暴露列入 KEV/资产风险，而不是主动拿它登录生产设备。

### 2.2 Mirai 62 组默认口令的构成与演进

**原版构成（对仓库内 `mirai/mirai/bot/scanner.c:174-235` 的静态聚合，并与公开源码 [P1] 对齐）：**

| 维度 | 结果 | 说明 |
|---|---:|---|
| `add_auth_entry` 条数 | **62** | 包括 1 条重复的 `guest/12345`；严格去重后为 61 对，但原表按 62 个加权槽计 |
| 权重总和 | **152** | `rand_next() % auth_table_max_weight` 抽一条（[P1] `random_auth_entry`） |
| 权重分布 | w1=36、w2=4、w3=6、w4=5、w5=6、w6–w10 各 1 | 长尾明显；前 5 条权重和 = 10+9+8+7+6 = 40，占 26.3% |
| 用户名集中度 | 按注释聚合：`root` 32 条、`admin` 15 条，两者约 76% | 其余包括 `support`、`guest`、`ubnt`、`service`、`supervisor`、`user`、`tech`、`mother`、`system` 等 |
| 最高权重代表 | `root/xc3511`(10)、`root/vizxv`(9)、`root/admin`(8)、`admin/admin`(7)、`root/888888`(6) | 这张顺序表与 credpack 独立编译，不能逐项对账 |
| 每目标尝试上限 | 约 **10 次** | 源码 `++(conn->tries) == 10` / `>= 10` 重置连接；不同状态机分支略有差异，报告按“最多约 10 次”表述 |
| 认证后动作 | 发送 `enable`、`system`、`shell`、`sh` 类引导串并检查响应 | 适配需要进入 CLI/shell 的 ISP 设备；Atomic Telnet 连接器目前没有这一步 |
| 上报 | 把目标 IP/端口/成功用户名/口令通过 `scanListen` 报给 loader | loader 再做架构探测和下载；原版 bot 不做 HTTP/SOAP CVE 利用 |

**这张表说明的三件事：**

1. **它是“默认组合先验”，不是用户名/密码独立枚举。** 只抽整对，不做 `admin × 密码表` 的笛卡尔积，也不按厂商指纹切换；优势是廉价、可无交互、适合海量扫描，局限是对自定义弱口令和运营商个性口令几乎无效。
2. **权重是频率先验，不等于真实命中率。** 原表把 `root/xc3511` 放最高，是因为作者观测到该类设备/口令被大量使用；对本实验室的设备池，应按设备/固件资产画像重新校准，而不是继承互联网全局权重。
3. **Mirai 的“传播工程”不只在凭据表。** SYN 扫 23/2323、raw socket 过滤 SYN+ACK、只对开放端口建连、Telnet IAC 处理、登录后引导 shell、上报 loader、按架构下载多架构 ELF，构成完整漏斗；只抄 62 条口令无法复现其传播效率（[P1][P2]）。

**现代变种如何扩充：**

| 变种/活动 | 凭据面变化 | 传播/投递变化 | 对 Atomic-Lab 的启示 |
|---|---|---|---|
| 原版 Mirai（2016） | 62 组静态加权默认口令，仅 Telnet；最多约 10 次 | scanner 扫 23/2323 → loader 登录/识别架构 → DLR/bot | 先把“默认组合权重 + 限次 + 提示符状态机”抽象好，而不是堆字典 |
| Mozi（2019 起） | 弱 Telnet 口令 + 约 11 类 N-day/命令注入；各变种入口差异 | DHT P2P 同步签名配置；每个 bot 本地起 HTTP 分发；iptables 封其他竞争者 | 凭据与漏洞是互补入口；去中心化分发减少中心单点 |
| Nexcorium（2026 报告） | 硬编码词表明显扩充：新增 `ubuntu/ubuntu`、`guest/guest`、`support/support`、`admin/admin123`、`hikvision`、`D-Link`、`root/vizxv`、`xc3511`、`xmhdipc`、`meinsm`、`Zte521`、`dreambox` 等类别；仍以默认/常见弱值为核心 | 用 CVE-2024-3721 TBK DVR 作为初始入口，内嵌 CVE-2017-17215；Telnet 登录后执行 `system/shell/sh` 等确认 shell；读取架构；多路径持久化（inittab、rc.local、systemd、cron） | 词表需带 vendor/device 标签；Telnet 连接器必须能识别 CLI/shell 引导；传播成功后要能确认“真 shell”而不仅是看到 `#` |
| RondoDox / Gayfemboy 等现代活动 | 在野报告仍以 IoT 漏洞 + 默认口令混合；凭据表变成“配置项”，可按活动更换 | 多架构下载器、漏洞链（TBK、DVR、GPON 等） | 凭据包应是可版本化、可签名、按 campaign 选择的配置，而不是写死在二进制里 |
| 企业 Linux 僵尸网络/SSH 蠕虫（如 Tsunami/Kaiten 类） | 不再只靠设备默认值；常见 `root/root`、`admin/admin`、`ubuntu/ubuntu`、`guest/guest`、测试账户、共享运维口令；部分尝试复用泄露凭据 | SSH 扫描/弱口令、下载脚本、DDoS/挖矿；与 IoT 设备混合 | SSH 面要区分“默认设备口令”“组织弱口令”“泄露复用”；策略应分别建模，避免互试 |

**小结：** 现代扩表不是单纯“62 → 10000”，而是三条线同时增强：① 增加厂商/设备/语言/区域默认与常见弱值；② 用指纹和 CVE 提高候选精度；③ 登录后做 shell 确认、架构选择和持久化。Atomic-Lab 目前只具备第 ① 条的数据雏形，缺 ②③ 的工程闭环。

### 2.3 企业 Linux 服务器常见弱口令模式

| 模式 | 典型表现 | 为什么会被僵尸网络/入侵者利用 | 防御要点 |
|---|---|---|---|
| 设备/镜像默认值延伸到服务器 | `root/root`、`admin/admin`、`ubuntu/ubuntu`、`pi/raspberry`、`support/support` | 云镜像、容器、开发板、CI runner 批量克隆，默认值未被配置管理覆盖 | 云初始化强制唯一口令/仅 SSH key；镜像扫描；禁止 root 密码登录 |
| 组织内共享口令 | 运维共用 `ops`/`admin` 口令、项目环境共用 `deploy` 账户 | 一次泄露可横向到多台；无法追责；口令难以单点轮换 | 每人唯一账户、短期证书、服务账号集中托管与自动轮换 |
| 口令复用/泄露撞库 | 同一密码用于 Git、VPN、Jira、SSH、数据库 | 员工在外部站点泄露后自动被填入 SSH/管理页；不依赖猜测 | 检查泄露密码（企业侧）、SSO+MFA、禁止 SSH 口令、硬件密钥 |
| 测试/演示/临时账户 | `test/test`、`guest/guest`、`demo/demo`、`oracle/oracle`、安装后未删账户 | 资产盘点遗漏；过期账号长期有效；不受 MFA | 账号生命周期管理；定期孤儿账号清理；登录审计 |
| 服务账户弱口令与过度权限 | `mysql/123456`、`postgres/postgres`、`tomcat/tomcat`、`redis` 无密码 | 服务绑定管理网但被跳板或 SSRF 触达；数据库超级用户可写文件/执行 | 服务账户最小权限、仅本机/内网 socket、禁止口令登录或使用短期令牌 |
| SSH 口令认证暴露 | 22 对公网或大内网开放、`PasswordAuthentication yes`、`PermitRootLogin yes` | 僵尸网络长期扫描 22/2222；一次成功即可下载 dropper | 只允许密钥/证书、禁用 root 直接密码、网络 ACL/堡垒机、fail2ban 仅作补充 |
| 默认管理端口/口令组合 | 宝塔/Webmin/Jenkins/Tomcat Manager/Redis Commander 等 | 管理面板弱口令 + 文件上传/计划任务 = 快速 RCE | 不暴露公网、SSO、MFA、默认账户禁用 |

补充：`root` 空口令在现代发行版通常被 PAM/sshd 阻止，但老设备、容器镜像、自编译系统仍可能出现；测试应把“空口令”建模为独立类别，而不是假定所有服务都拒绝。

### 2.4 SSH 密钥复用、agent forwarding 与 known_hosts

| 现象 | 机制 | 风险 | 防御/检测 |
|---|---|---|---|
| 同一个私钥写入多台主机 `authorized_keys` | 配置管理/镜像/脚本复制 `.ssh/id_*` 或同一公钥到多台，甚至跨环境 | 一台失陷即多台横向；离职人员仍持有旧私钥；无法按人吊销 | 一人/一机一密钥；短期 SSH CA 证书；`authorized_keys` 加 `from=`/`command=`/`restrict`；集中撤销（KRL） |
| 脚本用无口令私钥做自动化 | `id_rsa` 未加密、权限 0600、常驻 `~/.ssh` | Agent 或窃密模块可直接读取；备份/制品库泄露 | 硬件密钥/TPM、短生命周期证书、凭证代理；私钥尽量不落盘 |
| agent forwarding | 跳板机上的 `SSH_AUTH_SOCK` 被转发到不可信主机/容器；对端可借用转发的 agent 认证回其他主机 | 失陷跳板/容器可窃取认证能力；不在目标磁盘留下私钥也能横向 | 默认关闭 `ForwardAgent`；用 `ProxyJump` + 目标端独立密钥；不要在共享/不可信主机开 `-A`；限制 agent 生命周期 |
| known_hosts 复用与信任例外 | `StrictHostKeyChecking no`、`UserKnownHostsFile=/dev/null`、接受变更主机键 | 中间人/伪造服务；暴露曾连接的内网主机清单 | 管理 known_hosts、证书主机 CA、StrictHostKeyChecking=accept-new；审计主机键变更 |
| authorized_keys 被追加/替换 | 写入攻击者公钥，持久化或横向 | 重启后仍可访问；绕过口令/MFA | 文件完整性监控、inotify/auditd、配置管理强制基线、限制谁可写 `.ssh` |

**仓库现状（A 级）：** `internal/stealer/stealer.go:224-259` 只读 `~/.ssh`（及非 Windows 的 `/root/.ssh`）中名称像私钥的文件（`id_*`、`.pem`、`.key`、`.ppk`、`.p12`、`.pfx`，排除 `.pub`、`authorized_keys`、`known_hosts`、`config`）。因此它**已能收集私钥**，但**不收集 SSH config、known_hosts、authorized_keys、agent socket 或 agent 进程信息**，也不把密钥与“可访问的内网主机/用户”关联。`internal/persist` 支持 `sshkey` 方法写 `authorized_keys`，但那是 Agent 后渗透持久化，不是传播层的密钥复用。

### 2.5 云 metadata 凭据（仅概念）

- AWS EC2 的实例元数据服务可通过链路本地地址 `169.254.169.254` 访问；**默认情况下 IMDSv1 与 IMDSv2 可同时使用**。IMDSv2 使用需先 `PUT` 获取会话 token，再携带 token 访问元数据，且 PUT 的响应 hop limit 默认为 1（[P17]）。如果应用存在 SSRF、开放重定向加代理、或者攻击者已在实例内执行代码，IMDSv1 的无令牌 GET 模型会放大风险；AWS 的纵深防御文章专门讨论了开放防火墙/反向代理/SSRF 与 IMDS 的关系（[P18]）。
- GCP/Azure 等云也有链路本地 metadata 服务，通常要求特定请求头或会话机制；**不能假设“拿到 SSRF 就自动拿到凭据”**，但也不能依赖 header 作为唯一防线。关键风险仍是“从实例内可访问、且实例角色权限过大”。
- 元数据本身通常返回角色名、实例 ID 等；真正有价值的是实例配置文件/托管身份可兑换的临时访问密钥。防御优先级：强制 IMDSv2（`HttpTokens=required`）、hop limit=1、禁止不受信任代理转发元数据请求、在容器/Pod 网络层限制 metadata 出口（必要时用代理白名单）、最小化实例角色权限、尽量用 workload identity federation 取代长期静态密钥、检测异常 metadata 访问与云审计中的首次调用（[P17][P18]）。
- **本报告不提供 metadata 查询命令或利用步骤**；仓库 `internal/stealer` 只读取本地云凭据文件（如 `.aws/credentials`、`.azure/accessTokens.json`、gcloud 数据库、`.kube/config`），未实现 metadata HTTP 客户端。

### 2.6 配置/备份/历史泄露文件

| 类别 | 常见路径/文件（研究与检测用） | 可能包含 | 备注 |
|---|---|---|---|
| 云/集群凭据 | `~/.aws/credentials`、`~/.aws/config`、`~/.azure/accessTokens.json`、`~/.config/gcloud/application_default_credentials.json`、`~/.kube/config` | 长期 AK/SK、refresh token、kubeconfig 客户端证书/令牌 | 仓库 `harvestKnownFiles` 已覆盖（`stealer.go:261-287`） |
| 包管理器/版本库凭据 | `~/.npmrc`、`~/.pypirc`、`~/.netrc`、`~/.git-credentials`、`~/.config/gh/hosts.yml` | registry token、Basic 凭据、GitHub token | 常被 CI 日志/仓库泄露放大 |
| 数据库客户端凭据 | `~/.pgpass`、`~/.my.cnf`、`~/.rediscli/history`、`.psql_history`、`.mysql_history` | DB 用户名/口令、连接串 | 历史文件可能包含密码；仓库部分覆盖 |
| 容器/镜像仓库 | `~/.docker/config.json`、`~/.config/containers/auth.json` | registry auth、credential helper 配置 | 可导致供应链横向；仓库收集但不解析 helper |
| Shell/REPL 历史 | `.bash_history`、`.zsh_history`、PowerShell `ConsoleHost_history.txt`、`.python_history` 等 | 命令行里的密码、token、内网地址 | 仓库 `historyFiles` 覆盖多种 Linux 与 PowerShell（`stealer.go:289-310`） |
| 应用配置/备份 | `.env`、`secrets.json`、`application.properties`、`web.config`、`.bak`、`.old`、`.zip`、IDE 工作区配置 | 明文口令、连接串、私钥 | 仓库仅在 `ExtraDirs` 中按文件名启发式扫描，不主动遍历整个文件系统 |
| 浏览器/钱包 | `Login Data`、`Cookies`、`Local State`、`wallet.dat`、`*.wallet`、`UTC--*`、`keystore`、`*.kdbx` | 保存的站点口令、会话 cookie、钱包/密钥库文件 | 仓库浏览器解析仅 Chromium 系；钱包只收集文件，不解析/不破解 |

**防御：** 秘密扫描（pre-commit/CI/镜像/备份）、文件权限与最小暴露、禁止把秘密写进命令历史/环境变量、密钥轮换和吊销、备份加密与访问审计、开发环境与生产身份隔离。检测价值：文件访问型凭据窃取通常表现为短时间读取多个高价值路径、异常的进程访问模式；仅靠文件名告警不够，需结合 EDR/文件审计。

### 2.7 仓库 credpack 68 条的结构、缺口与评分/权重设计

**实测聚合（只读 JSON + Go 校验逻辑）：**

| 指标 | 值 |
|---|---:|
| 总条数 | 68 |
| 服务分布 | Telnet 26 / HTTP 22 / SSH 16 / FTP 4 |
| 权重范围 / 总和 / 均值 | 3–10 / 370 / 5.44 |
| 分服务均值 | Telnet 5.69、HTTP 5.27、SSH 5.44、FTP 4.75 |
| 带 vendor 的条目 | 13 条：Cisco 2、Hikvision 2、ZTE 2；Ubiquiti/Raspberry Pi/Huawei/Ralink/HiSilicon/Juantech/Dreambox 各 1 |
| 标签 | generic 42、router 14、web-ui 7、linux 7、camera 7、iot 6、appliance 4、dvr 4、ftp 4、isp-cpe 3、embedded 3、soc 2、nvr 2 等（一条可多标签） |
| 空用户名/空口令条目 | 0（`validateEntry` 拒绝空用户名/口令） |
| 完整性 | `metadata.sha256 = e593b95d98372fbcf863e536df85fefda70b9476f7ecdf86b2d0dfd15d96a38f`；`Load` 会对规范化后的条目重算并比对（`credpack.go:141-154`） |

**结构：** `Entry{ID, Service, Vendor, Username, Password, Weight, Tags}`；`NormalizeEntries` 去重键为 `(Service, Username, Password)`，重复合并时取高权重、union 标签（`credpack.go:209-279`）；`EntriesForService` 按 weight 降序、ID/username 排序返回（389-418）。这意味着数据层本来是可做协议过滤与排序的，**缺口在 worker 消费层**。

**缺口（按修复价值排序）：**

1. **协议过滤失效：** worker 把 `["ssh","telnet"]` 两个服务的结果 append 进一个 `[]Credential`；`Credential` 结构只有 ID/Profile/Username/Password，**Service/Vendor/Weight/Tags 在转换时全部丢失**（`main.go:114-117`、`types.go:39-44`）。因此后续无法按服务过滤、按厂商加权或做指标归因。
2. **覆盖服务窄：** 无 RDP、SMB、WinRM、MySQL、MSSQL、PostgreSQL、MongoDB、Elasticsearch、SPMP/SNMP community、Docker/K8s token、云 AK、SSH 密钥/证书。HTTP/FTP 数据存在但没有连接器，等于死数据。
3. **空口令/仅用户名被排除：** 与 Mirai 原表两对空密码形成覆盖差；若未来支持 HTTP 匿名/FTP 匿名/Telnet 仅用户名，应在类型系统里显式建模，而不是放松校验误伤。
4. **无设备型号/固件维度：** `Vendor` 只有 13 条有值，且无 model/firmware/region/ISP 定制字段；“ZTE 某型号专用口令”与“泛指 root/admin”无法区分。`Tags` 是自由标签，没有受控词表。
5. **权重缺少证据：** 3–10 的静态值没有逐条来源、发布日期、最后验证时间、样本量或置信区间；且 36/68 的权重低于或等于 4，分布可能不足以区分优先级。没有按目标类别统计的成功/失败反馈。
6. **无凭据类别：** 分不出“出厂默认”“常见弱口令”“匿名”“键/令牌”“泄露复用”；不同类别应走不同策略、不同合规与检测处理。
7. **无策略字段：** 没有 `disabled`、`expires_at`、`max_target_risk`、`requires_vendor_match`、`allowed_protocols`；不能在保持数据不变的情况下快速下线一条错误/过期默认值。
8. **内存/日志卫生有限：** `Credential` 以普通 string 存口令，转换/队列/日志产生多份拷贝；`String()` 会脱敏（`types.go:46-49`），但 Go string 不能可靠清零。虽未发现明文口令日志（既有策略测试覆盖），仍建议最小化拷贝、避免把整个结构 `%v` 打印。

**建议的协议过滤与评分（仅隔离实验调度）：**

```
硬门控（不通过则根本不生成尝试）：
  1) target/service 在 Scope 内且任务显式允许
  2) credential.service == connector.protocol（SSH 只取 ssh，Telnet 只取 telnet）
  3) connector 支持该认证机制（password / key / anonymous / token）
  4) 目标未处于冷却、未标记 online/已确认、未超过 job/资产/凭据类别的配额

候选先验（0..1）：
  p0 = clamp(weight / 10, 0, 1)
  p1 = p0 × vendor_model_mult × credential_class_mult × freshness_mult × failure_penalty

排序与学习：
  score = p1 / expected_cost(协议握手+认证+锁定风险)
  p_hat = (successes + α) / (attempts + α + β)    # α=1, β=9 为示意先验
  score_blend = λ·p1 + (1-λ)·p_hat                # 仅用本实验室同类设备统计
```

**建议初始权重（需用实验数据校准，不是事实）：**

| 因子 | 建议 | 说明 |
|---|---|---|
| 出厂默认且 vendor/model 有证据匹配 | ×1.5 | 指纹来自 title/Server/cert/OUI/SNMP sysObjectID/ONVIF 等，至少两项一致 |
| 出厂默认但厂商未知 | ×1.0 | 用全局先验，不冒充设备特定 |
| 通用弱口令（root/root、admin/admin） | ×0.8 | 高普遍性但低特异性；与默认表有重叠时去重 |
| 设备类/语言/ISP 定制默认 | ×1.2–1.5 | 需要资产地域/运营商线索；在 lab 中按设备型号显式标注 |
| 匿名/空口令 | ×0.6–0.9 | 成功即可用但暴露面窄；单独类别统计 |
| vendor 指纹不匹配 | ×0.2 | 仍可保留长尾，但排在最后并受低尝试上限约束 |
| 已出现锁定/429/连接拒绝 | ×0 | 进入冷却，不计分、不重试 |
| 仅泄露复用、未在本环境验证 | ×0.3–0.6 | 不在 credpack 默认表内；需单独来源与授权，不能混同出厂默认 |

**指标采集最小集：** 按 `(job_id, asset_id, protocol, credential_id, outcome)` 记录尝试次数与耗时；不记录口令；凭据权重/成功率只按实验室资产类别聚合，不跨目标泄露。

---

## 3. 在线口令攻击技术（分类、防御与检测视角）

> 本节只描述技术类别、协议机制、默认配置风险和防御/检测，不提供任何面向真实目标的字典生成脚本、爆破命令或绕过锁定的操作步骤。所有“攻击可能如何做”的表述用于解释日志特征与防御盲点。

### 3.1 技术分类对比

| 技术 | 候选空间 | 典型协议 | 主要噪声/信号 | 有效防御 | 检测重点 |
|---|---|---|---|---|---|
| 默认口令猜测 | 每设备/每协议 1–数十对 | Telnet、SSH、HTTP、FTP | 固定用户/密码分布；失败后可能成功 | 禁用默认/强制改密、设备唯一密钥、关管理面 | 来源分散、目标集中、成功前失败很少 |
| 弱口令猜测 | 数十到数千常见组合 | SSH、RDP、DB、管理页 | 每目标多次失败；易触发锁定 | 唯一强口令、MFA、禁用口令认证、限速 | 单目标失败率、失败后成功 |
| 密码喷洒 | 1–少数密码 × 大量账号 | AD/Kerberos、SSO、VPN、OWA | 每账号失败少、账号面宽；低频长时 | 智能锁定/条件访问、MFA、泄露密码禁用、异常地理/设备 | 跨账号失败聚合、同密码多账号尝试 |
| 撞库 | 已泄露的 user:pass 对 | Web/SSO/应用 | 多源 IP、真实设备指纹分散、成功率取决于复用 | MFA、Passkey、风险引擎、泄露凭据筛查、会话绑定 | 失败/成功比、IP/ASN 多样性、不可能旅行、同一凭据跨站点 |
| 纯暴力破解 | 很大 | 任意 | 请求量大、重复模式明显 | 限速、锁定、CAPTCHA、强口令、禁用密码 | 速率、熵/多样性、连接时长 |
| 凭据填充后的横向 | 已窃取的有效凭据/哈希/票据 | SMB、WinRM、RDP、SSH、DB | 登录成功但来源异常、特权访问、后续横移 | 分层管理员、LAPS、Credential Guard、最小权限、签名/EPA | 新源登录、特权账号、类型 3/10 登录、服务安装 |
| 认证绕过/未授权 | 无需口令 | Redis/Docker API/DB 配置错误 | 非认证协议命令、直接数据操作 | 启用认证、绑定 localhost、防火墙、TLS/ACL | 协议命令异常、非业务源访问、配置写入 |

### 3.2 常见服务认证面、默认口令/未授权风险与防御

| 服务/端口 | 认证机制 | 默认口令/弱配置风险 | 主要入口后果 | 防御/检测 |
|---|---|---|---|---|
| Telnet 23/2323 | 明文登录、提示符状态机、IAC 协商 | 厂商默认表；无需加密；空口令/仅用户名；CLI 需 `enable/system/sh` 引导 | 命令执行、下载 bot、持久化 | 禁用 Telnet；管理 VLAN/ACL；串口/SSH 替代；检测明文口令特征、异常登录后命令、设备出网 |
| SSH 22/2222 | 口令、公钥、证书、keyboard-interactive、agent forwarding | root 可用口令登录；无 MFA；同一密钥多机复用；默认端口暴露 | Shell、SFTP/端口转发、横向跳板 | 仅密钥/证书；`PermitRootLogin no`；`PasswordAuthentication no`；AllowUsers/AllowGroups；限源；CA+短期证书；fail2ban 仅纵深；审计 SSH_AUTH_SOCK |
| FTP 21 | 明文 USER/PASS；匿名 | `anonymous` 可读写；默认管理员口令；FTP bounce | 文件窃取/上传、读取备份配置 | 禁用匿名/改用 SFTP/FTPS；仅内网；口令/密钥托管；检测匿名登录与异常上传 |
| HTTP Basic/Digest | Authorization 头/质询 | 默认路由器口令；无 MFA；明文 HTTP；Basic 仅 Base64 | 管理面 RCE、配置修改、CVE 桥接 | HTTPS 强制；MFA/SSO；管理面隔离；禁用默认账户；WAF/限速；检测 401 后认证头暴力尝试 |
| HTTP 表单登录 | Cookie/Session、CSRF、可能验证码 | 弱口令、撞库、默认口令；CSRF 缺失；无锁定/CAPTCHA | 会话接管、后台功能 RCE | MFA、Passkey、登录速率限制与验证码、会话绑定、CSRF token、密码哈希 Argon2/bcrypt；监控同 IP 多账号/多来源同账号 |
| RDP 3389 | NLA、CredSSP、TLS；可能 NTLM/Kerberos | 默认 admin 弱口令；开放公网；无 MFA/网关 | 交互式控制台、抓取明文/令牌 | NLA 强制、MFA/条件访问、RD Gateway、限源/VPN、账户锁定；检测 4625/4624 类型 10、异常时段/源 |
| SMB 445/139 | NTLM/Kerberos；匿名/来宾；签名 | 空口令/来宾；弱本地管理员复用；NTLM relay | 文件、服务控制、PsExec、凭据中继 | 禁用 SMBv1；强制 SMB signing；禁匿名/来宾；LAPS；Credential Guard；出站 SMB 限制；EPA |
| WinRM 5985/5986 | HTTP/HTTPS、Negotiate（NTLM/Kerberos）、证书 | 默认 HTTP 5985；弱管理员口令；广泛 WinRM 信任 | 远程命令、脚本执行 | 仅 HTTPS/内网；JEA 限制命令；MFA/条件访问；WinRM 源 IP 白名单；检测 5985 登录与 PowerShell 远程命令 |
| WMI/DCOM（135 + 动态 RPC） | RPC、DCOM、NTLM/Kerberos | 管理员凭据复用；DCOM 权限过宽；NTLM relay | 远程进程创建/横向执行 | 主机防火墙限制 RPC 动态端口；最小管理权限；禁用不必要 DCOM/WMI 远程；监控 WMI 持久化 |
| Redis 6379 | 无认证/ACL/requirepass | 未授权访问；保护模式被关闭或绑定全网卡；弱密；Redis 可写文件 | 写 cron/authorized_keys/webshell、读缓存数据、RCE（Lua/模块等） | 绑定 loopback/Unix socket/PUT；ACL 最小命令；防火墙；禁止 CONFIG/EVAL 对不可信客户端；TLS；运行低权限 |
| MySQL 3306 | 用户名/口令；socket/插件 | 历史空 root；弱 app 用户；`root@%`；FILE/SUPER 过大 | 数据窃取、写 webroot/计划任务（取决于 FILE/权限与配置） | `mysql_secure_installation` 类基线；禁用远程 root；强口令；最小授权；TLS；审计 general/slow/连接日志 |
| MSSQL 1433（+ UDP 1434） | SQL 登录/Windows 集成 | sa 弱口令/共享口令；混合认证；过高权限；旧版本 | xp_cmdshell（若已启用且有权限）、链式服务、数据窃取 | 限制 sa/禁用或强随机；Windows 认证优先；最小权限；禁用 xp_cmdshell 等扩展存储过程；网络 ACL；审计登录 |
| PostgreSQL 5432 | pg_hba.conf（peer/trust/md5/scram）、口令 | `trust` 规则误配=免密；弱 postgres 口令；`listen_addresses='*'` | 数据库数据、COPY PROGRAM（若 superuser） | pg_hba 精确到用户/库/源；trust 仅本机/受控；scram-sha-256；TLS；禁止默认 postgres 远程；审计连接 |
| MongoDB 27017 | SCRAM、x.509、LDAP/Kerberos；旧版默认无 auth | 未启用 authorization、绑定 0.0.0.0、弱管理员口令 | 数据窃取/删库、配置/脚本执行 | 启用 access control；bindIp 仅必要网卡；强管理员；最小角色；TLS；网络隔离 |
| Elasticsearch 9200/9300 | Basic/TLS/API key/角色；旧版 X-Pack 未启用 | 旧部署无认证；`elastic` 默认口令/共享口令；公网暴露 | 数据读取/删除、脚本/快照/索引注入 | 启用安全功能与 TLS；强口令/证书；禁公网；最小角色；审计 REST 访问 |
| Docker API 2375/2376 | 无 TLS/无认证（2375）或 mTLS | 2375 明文暴露；daemon socket 权限过宽 | 创建特权容器挂载宿主、宿主文件/命令执行 | 不暴露 TCP；必须 TLS+客户端证书；Unix socket 仅 root/docker 组；审计容器创建/挂载/特权 |
| Kubernetes API 6443/10250 等 | 客户端证书、Bearer token、ServiceAccount、匿名（可由配置控制） | 匿名/RBAC 过宽；kubeconfig 泄露；特权 Pod；节点 kubelet 认证关闭 | 集群管理、Secret 读取、容器/节点 RCE | 最小 RBAC、关闭匿名、启用 Node authorizer/准入控制、kubeconfig/SA token 轮换、审计日志、网络策略 |
| 云 metadata | 实例元数据/临时角色凭据 | IMDSv1 可被 SSRF/本地代码利用；实例角色过权 | 临时云凭据、横向到对象存储/控制面 | 强制 IMDSv2、hop limit=1、Pod 网络隔离、最小角色、云审计与异常调用检测 |

> 默认值要按版本和发行版核实：例如 Redis 3.2+ 默认配置无密码时有 protected mode，只回应 loopback；MongoDB/Elasticsearch 新版本默认安全能力已增强；MSSQL 的 `xp_cmdshell` 默认禁用。把它们笼统写成“默认就能 RCE”是不准确的。对实验室，应使用固定版本快照和明确配置来复现，不把旧版本结论外推到所有部署。

### 3.3 速率限制、锁定与“锁定规避”（防御分类）

**服务端常见的账户保护机制：**

- **每源/每目标连接限速**（sshd `MaxStartups`、`MaxAuthTries`、fail2ban、Nginx `limit_req`、DB `max_connect_errors`/登录失败延迟）。
- **账户锁定/智能锁定**（AD 账户锁定策略、Entra ID Smart Lockout、Linux `pam_faillock`、Web 管理页失败计数）。锁定会误伤正常用户，因此现代策略更偏向“熟识 IP 放宽、陌生来源更强验证”，但会带来分布式攻击盲区。
- **MFA/条件访问/设备合规**：即使口令正确，陌生设备/位置/高风险登录仍需第二因子；对 SSH，MFA 可由 PAM/硬件密钥实现。
- **连接与协议层**：仅内网/VPN、源 IP 白名单、mTLS、禁用明文 Telnet/FTP、限制管理面到堡垒机。
- **检测层**：账号维度 + 源维度 + ASN/代理维度 + 设备指纹联合；单看每 IP 阈值会被低慢速与分布式绕过，单看账号锁定会被喷洒/撞库规避。

**攻击侧常见模式（仅分类，供检测设计）：**

| 模式 | 行为特征 | 为什么可能规避单一控制 | 对应检测/防御 |
|---|---|---|---|
| 低慢速/固定节拍 | 每目标间隔长、并发低 | 低于速率阈值 | 长窗口基线、跨天统计、按目标累计失败率；蜜罐/哨兵账户 |
| 抖动/指数退避 | 失败后间隔随机或递增，避开明显机器节拍 | 降低规则匹配 | 不依赖精确节拍；用登录失败次数、源多样化、凭据模式、成功前历史 |
| 密码喷洒 | 一个密码试许多账号 | 每账号失败次数少 | 账号面宽度、同密码跨账号聚类、异常时间/ASN；条件访问+MFA |
| 分布式源 | 多 bot/代理分摊尝试 | 每源 IP 低于阈值 | 全局账号风险评分、设备指纹、网络情报、MFA；不能只封 IP |
| 凭据轮换/重放 | 成功一次后换源/换协议/换账号 | 规避 IP 封禁 | 会话异常、横向登录、UEBA、资产级 EDR + 身份日志关联 |
| 协议指纹适配 | 先识别 SSH banner/Web 标题/摄像头型号，再选少量默认对 | 减少失败次数、避开通用字典告警 | 去掉不必要 banner/型号暴露；每设备唯一口令；监控“探针→特定默认对”序列（需网络+身份日志） |

**工程建议：** 本项目的传播模拟器不应提供“绕过锁定”的实现；而应把锁定/限速当作一等反馈：**收到锁定/429/失败异常即停止该目标并冷却，记录原因，不重试、不换源绕过**。这既保护隔离靶场，也使实验数据更接近“可防御的自动化”。

### 3.4 指纹识别后选字典：原则

- **可观测信号：** 服务 banner（SSH 版本/KEX、FTP 欢迎语、Telnet 登录提示/欢迎语、HTTP `Server`/`WWW-Authenticate`、页面 title/favicon、TLS 证书主体、UPnP/SSDP 描述、SNMP sysObjectID、ONVIF 设备信息、OUI/型号）。
- **证据强度：** 单看开放端口只能选协议，不能选厂商；banner 可伪造；页面 title 可能被重定向/统一登录页覆盖；证书自签名 CN 可能只是默认值。至少两类独立证据才提高 vendor/model 权重。
- **决策：** 先硬过滤协议/认证机制，再按“厂商默认类别”排序；没有指纹就只用通用默认先验，不假装精确；对高权重厂商项设置更低尝试上限。
- **防御：** 最小化 banner、去掉调试页/默认证书/型号泄露、升级固件、管理面隔离、默认禁用/改密、每设备唯一密钥；检测“指纹请求后紧接认证请求”的组合虽然难度高，但可结合蜜罐与资产暴露面管理（ASM）降低被精准挑选的概率。

---

## 4. 横向移动技术（Linux / Windows / 混合）

### 4.1 技术地图与仓库现有能力对照

| 平台/技术 | 典型认证/协议 | 失陷前提 | Atomic-Lab 现有能力（A 级） | 缺口/风险 |
|---|---|---|---|---|
| Linux SSH 口令 | SSH 密码 22/2222 | 用户名/口令、网络可达 | ✅ SSHConnector 仅 `ssh.Password`；Engine 注册 SSH/Telnet（`ssh.go:123-129`、`engine.go:27-35`） | 无 keyboard-interactive、无密钥、无证书、无 ProxyJump、无 per-host 策略 |
| Linux SSH 密钥/证书 | 公钥/证书、agent | 读取私钥/agent 或 authorized_keys | ⚠️ stealer 收集私钥；persist 支持 `sshkey` 写 authorized_keys；worker 不消费 | 未把窃取到的主机/用户与私钥关联；无密钥登录连接器；无 agent forward 滥用/防护模型；无私钥口令处理 |
| SSH 主机信任 | known_hosts、TOFU、host CA | 首次连接或导入 known_hosts | ⚠️ `TOFUStore` 内存 map，首次信任、之后变更报错；重启丢失（`ssh.go:23-54`） | 非持久 known_hosts；不能导入资产已有 known_hosts 做发现；无 host CA/主机证书校验策略；SLIRP/NAT 下地址键不唯一 |
| Telnet 跳板 | Telnet 口令、厂商 CLI | 默认/弱口令、提示符 | ✅ TelnetConnector；IAC/提示符；Run/Upload（`telnet.go`） | 无 `enable/system/sh` 引导；无串口/console；无多厂商登录流程；上传仅 4 MiB；提示符匹配可能被伪造 |
| Linux cron/systemd/rc.local | 本地文件写入 | shell 或任意文件写 | ⚠️ Agent `internal/persist` 支持 cron/systemd/rclocal/profile/userunit/xdg/sshkey/usercron；传播 worker 不装持久化 | 这是后渗透能力，不是 worker 横向；缺少基线/回滚清单；生产化风险高 |
| Linux 容器/宿主机 | Docker API | 暴露 2375 或 socket 权限 | ✅ `V-21-docker-api-unauthorized`：未授权创建特权容器（宿主根挂载、host 网络），`docker-exec` 在白名单，Close 删容器 | 仅检测未授权；不处理 TLS/证书/弱 API 凭据；高侵入、仅限 lab 快照 |
| Redis → 写文件/命令 | Redis 未授权/Lua/CONFIG | 6379 可达、无 ACL | ⚠️ `V-20` 未授权只做无害 SET/GET/DEL，`redis` 不在投递白名单；`V-22` Redis Lua CVE-2022-0543 返回 `redis-lua-rce` 且在投递白名单 | 无 Redis AUTH/ACL 密码连接器；写文件/主从等利用面未实现/不建议在真实环境用 |
| Kubernetes | API token/kubeconfig、SA token、kubectl exec | 6443/10250、RBAC/Secret、节点可达 | ❌ 无 K8s 插件/连接器；stealer 读取 `~/.kube/config` | RBAC 枚举、ServiceAccount token、node authorizer、Pod 逃逸均未覆盖 |
| 云凭据横向 | 云 AK/SK、实例角色、STS、控制面 API | 本地凭据文件或 metadata/实例身份 | ⚠️ stealer 收集本地云文件和 kubeconfig；无 metadata 查询、无 STS/云 API 枚举、无 token 刷新 | lab 阶段可只做离线凭据文件盘点与“禁止访问真实云”规则；绝不在研究 VM 绑定真实云角色 |
| Windows SMB/管理共享 | SMB 445、NTLM/Kerberos、admin shares | 管理员哈希/口令、SMB 可达、签名宽松 | ❌ 无 SMB 连接器/插件；无 PsExec/服务创建/WMI/DCOM 横向 | T1021.002/T1021.003 [P12]；NTLM relay 防护、签名/EPA、LAPS 不在当前模型 |
| Windows WinRM | 5985/5986、WSMan、NTLM/Kerberos | 管理员凭据、WinRM 开启 | ❌ 无 WinRM 连接器 | 需与 SMB 分开设计：PowerShell 远程、JEA、MFA/条件访问检测 |
| Windows RDP | 3389、NLA/CredSSP、RDP 会话 | 口令/哈希、RDP 开放 | ❌ 无 RDP 连接器 | 交互式桌面难自动化；检测 4624 类型 10、会话劫持；仅 lab 隔离网关 |
| Windows WMI/DCOM | 135 + 动态 RPC、DCOM | 管理员凭据、RPC 可达 | ❌ 无 | 远程进程创建、事件订阅持久化；防火墙动态端口、最小权限 |
| Kerberos/NTLM 中继与重用 | 479?/445/389/LDAP、LLMNR/NBT-NS | 未签名 NTLM、可强制认证、可中毒 | ❌ 无 relay/PtH/PtT 模块 | 研究上属高噪声/高破坏；防御优先：SMB/LDAP 签名+channel binding、EPA、禁 NTLM、Credential Guard、Protected Users |
| Linux/Windows 本地提权到横向 | 内核/SUID/服务/配置 | 初始 shell | ⚠️ 已有 Linux 本地提权研究栈与 Windows agent 后渗透任务；与传播 worker 分离 | 不应在凭据研究报告中提供 exploit；仅记录“初始访问≠管理员”，需提权后再横向 |
| 数据库横向 | MySQL/MSSQL/PG/Mongo/ES | 弱口令、未授权、应用配置泄露 | ❌ 无密码 connector；现有 Redis/Docker 属未授权/脚本执行路径 | 从数据库到主机（写文件、xp_cmdshell、COPY PROGRAM、UDF）风险高；P2 仅做 lab 适配器与权限边界 |
| 信任关系/服务发现 | DNS、AD、ARP、路由、云 VPC、known_hosts、K8s Service | 初始 shell 或网络立足点 | ⚠️ Agent 有内网扫描/后渗透模块，但不属于 credential propagation worker | 无凭据→资产→权限图谱；源码只有 stealer 文件和 worker 目标列表 |

### 4.2 worker 传播面的精确行为（静态阅读）

- **Engine 与协议：** `NewEngine` 只 `Register(NewSSHConnector)`、`Register(NewTelnetConnector)`；`InferProtocol` 只识别 22/2222→ssh、23/2323/23231→telnet（`types.go:79-103`）；其他端口即使 `protocolForPort` 映射成 http/ftp，也找不到 connector，返回 `ErrUnsupportedProtocol`（`engine.go:69-76`）。
- **SSH：** 仅密码；`ClientVersion="SSH-2.0-AtomicLab"`；超时默认 5s；`Run` 每次新 session，stdout+stderr 合并上限 1 MiB；`Upload` 经 stdin base64，上限 64 MiB，远端路径须 `/`、`./`、`~/` 开头；`TOFUStore` 为内存 map，首次见即信任、变更报 `ErrHostKeyMismatch`（`ssh.go:23-69, 103-138, 186-251`）。**TOFU 只能防“同一进程内主机键变化”，不能替代资产身份/凭据回连确认，也不会在重启后保留。**
- **Telnet：** 默认 5s；IAC 处理 `DO/WILL ECHO/SGA`，其余拒绝；提示符识别 `login:/username:/user name:/user:` 与 `password:/passwd:`；仅当看到 `# `、`$ `、`> `、`~ #`、`/ #` 等才视为成功；`Run` 追加随机 marker+`$?`，输出上限 1 MiB；`Upload` 仅 4 MiB，base64 拼命令（`telnet.go:25-49, 112-275, 329-384`）。**缺 `enable/system/shell/sh` 和常见 CLI 提示符/分页/回车确认；可能把路由器 `>` 配置模式误当 shell；提示符是弱证据，不能证明可执行命令。**
- **重试/策略：** `TryCredentialsWithPolicy` 逐条顺序尝试；同一目标串行（一个 worker 一个 target），多目标由 `RunJob` 的 goroutine 池并行（默认 4，受 target 数限制）。认证失败继续；传输/超时/范围/协议错误立即结束；未知错误默认第一次即停；锁定文本命中仅当 `LockoutCooldownSec>0` 时停止并写 cooldown（`engine.go:240-310`、`job.go:162-220, 222-290`）。**无每目标并发锁（同一目标可能被多个 job/worker 同时打），无全局速率上限，无 jitter，无跨进程冷却，无每凭据级退避/禁用，无分协议计数。**
- **上传/投递：** SSH Connector 直接返回 `SSHExecutor`；Telnet 返回 `TelnetExecutor`；`Deliver` 上传→远端 `sha256sum`→`nohup ... & echo $!`；失败时 `rm -f --` 自己上传的路径。成功不保留 PID，不验证进程存活，无服务注册/自启动，不会在“agent 不回连”时自动清理（`artifact.go:90-150`）。`RemotePath` 为空时随机 `/tmp/.atomic-<hex>`；同一目标重复投递可能覆盖/并存多个文件。
- **worker 的目标展开：** `RunJob` 仅在 `Targets` 为空时用 `CIDRs` 展开；`ExpandTargets` 默认最多 4096 targets，CIDR 网络/广播跳过，Scope 过滤，Scope 为空全部拒绝（`job.go:54-115`）；`scope.go` 要求 IP 字面量。`auto` 模式最多 8192，先 TCP connect 探测，再枚举全部 exploit 插件，最后仅在 `CheckOnly=false` 且 creds 非空时把 live 中 SSH/Telnet 目标交凭据流程（`auto.go:16-35, 43-111, 117-176`）。注意：`autoDefaultPorts` 包含 21/80 等，但 `runAutoJob` 的凭据阶段只收 ssh/telnet（148-156）；FTP/HTTP 凭据即使加载也不被使用。
- **凭据 policy 的现状：** worker 有 `-cred-max-attempts`、`-cred-delay-ms`、`-cred-backoff-base-ms`、`-cred-backoff-max-ms`、`-cred-stop-on-success`、`-cred-lockout-sec`、`-cred-max-unknown-errors`；这些 flag 默认均为 0/false（`main.go:54-62`）。`resolveCredentialPolicy` 支持 worker defaults < flat `spec_json` < `spec_json.credential_policy` < `job.CredentialPolicy` 的覆盖链（`main.go:212-287`），且 worker 对 `auto` 模式也把 policy 写入 `prop.Propagator`（`auto.go:158-161` 未显式传字段，因此依赖 `job.go:182-185` 的默认回落）。**结论：可配置但默认“历史行为”；没有硬上限强制，策略错误/省略时回到危险默认。**
- **凭据 profile：** worker 启动时 `-profile` 载入**一个** AES-256-GCM profile；`-username/-password` 或 `-cred-pack` 作为替代/追加；job RPC `Job` DTO 没有 `CredentialProfile` 字段，worker 不按 job 选择 profile（`main.go:90-125`、`propagatorrpc/types.go:32-59`）。API 的 `createPropagationJobRequest.CredentialProfile` 与 SQLite `credential_profile` 列确实存在并持久化（`api_ext.go:157-179, 310-314`；`store/schema.go:93`），手册明确写“job 的 credential_profile 仅用于标注”（`docs/LAB-VM.md:108-115`）；`jobFromStore` 也没把该列传给 worker（`propagatorrpc/server.go:163-201`）。这就是“多 profile 不能按 job 下发”的精确代码依据。

### 4.3 worker 与 Agent 后渗透能力边界

- **worker 传播面：** 只负责“找到可登录服务 → 登录 → （可选）上传并启动制品 → 上报结果”。当前可投递 Executor 白名单：`ssh`、`telnet`、`shellshock-http`、`apache-cgi-http`、`struts2-ognl-http`、`drupalgeddon2-http`、`docker-exec`、`conn-shell`、`redis-lua-rce`、`webmin-cve-2019-15107`、`vsftpd-backdoor`（`cmd/propagator-worker/main.go:470-477`）。其中只有前两类属于凭据传播；其余是漏洞利用插件。
- **Agent 后渗透面（不在传播循环内）：** `internal/stealer` 可在目标上采集系统账户/哈希、SSH 私钥、云/数据库/包管理凭据文件、历史、敏感环境变量（需 `IncludeEnv=true`）、Chromium 系浏览器登录与 Cookie（Windows 经 DPAPI/OSCrypt），以及 `ExtraDirs` 中钱包/密钥库文件；`internal/persist` 提供 Linux cron/systemd/rclocal/profile/userunit/xdg/sshkey/usercron 与 Windows runkey/schtask/startup；`internal/evasion` 提供反调试/反虚拟机/沙箱检测探针、日志/历史清除（`evasion_clean`）、时间戳修改、进程名伪装（`evasion_masquerade`）。**这些模块不与 worker 的 SSH/Telnet 凭据表自动交换数据；它们也不会把窃取到的 SSH 密钥交给 `SSHConnector` 做横向。**
- **重要安全区分：** `evasion_clean` 会删除/覆盖 auth.log、secure、wtmp、btmp、shell 历史等（`evasion.go:75-93, 116-172`），这对取证和实验可复现性破坏极大；本报告不建议在传播测试链路中启用，rollback 应依赖干净快照和显式清理清单，而不是日志擦除。

---

## 5. 传播工程：发现、分层、调度、确认、去重、回滚

### 5.1 目标发现（架构层，不接真实互联网）

| 手段 | 类型 | 特点 | 本项目定位/现状 |
|---|---|---|---|
| `masscan` / `zmap` | 主动、无状态高速端口扫描（需 raw socket/特权/隔离网卡） | 速度快、状态少；误报/漏报、噪声与权限高；masscan 支持自定义端口/速率（[P34][P35]） | 目前 ❌ 未接入；lab 如需大规模网段可作前置探测，但应固定 scope/速率并在隔离网桥内 |
| `nmap` 服务版本探测 | 主动、有状态 | 更适合少量目标的协议/版本识别，可脚本化（NSE） | 目前 ❌ 未直接调用；auto 仅 `net.Dial` TCP 连接，不读 banner |
| Shodan / Censys / FOFA | 被动/准被动互联网测绘 API | 结果有时延、快照不保证当前可达；受配额/授权/条款约束；适合资产发现线索而非漏洞确认（[P36][P37][P38]） | 目前 ❌ 无 API 集成；若未来接入，应只做候选资产导入，再由授权范围内的主动验证确认 |
| 证书透明度/被动 DNS/备案 | 被动线索 | 子域/证书关联强，服务状态未知 | 无内建；属于资产发现上游，不能直接当凭据目标 |
| 内网发现（ARP/邻居/路由/AD/SMB/SNMP/SSDP） | 主动/被动混合 | 内网横向核心；需要已控跳板与授权 | Agent 有后渗透命令集/内网工具，但传播 worker 无内网发现；`auto` 仅显式 targets/CIDRs |
| 已有资产库/任务队列 | 内部状态 | 去重、范围可控 | ✅ Scope/CIDR 展开、资产库 upsert；但无“已感染跳过”的查询 |

**当前自动发现的事实：** `auto` 模式先对 targets/CIDRs×ports 做 TCP connect（默认超时 400ms，并发默认 16）→ 得到 live → 用全部 exploit 插件做枚举（Fingerprint→Check→可选 Exploit）→ 再把 live 中 SSH/Telnet 目标交给凭据流程（`auto.go:41-176`）。这不是“先指纹再选字典”：端口开放只映射一个粗协议；`protocolForPort` 对 9999/6379 返回 tcp、对未列端口返回 http，属于端口猜测而非真实协议识别。

### 5.2 建议的分层流水线（目标态）

```
Scope/资产库 → 候选目标（显式/被动线索/CIDR）
  → L1 存活/端口（masscan/zmap/connect，可限速）
  → L2 协议/指纹（banner、TLS cert、HTTP title/headers、SSH KEX、Telnet prompt、UPnP、OUI/SNMP，缓存带证据）
  → L3 攻击面排序（默认口令先验 × 指纹证据 × 资产价值 × 锁定风险；漏洞插件仅 Check，不先打）
  → L4 认证策略（按协议选 connector/凭据服务；安全默认限次/退避/冷却；仅 lab 授权）
  → L5 成功确认（提示符/命令 marker/真实 shell 能力验证；不把 delivered 当 online）
  → L6 投递（签名 artifact + 远端 hash；需要目标架构匹配）
  → L7 回连确认（target-bound token；C2 把 online 写入精确资产）
  → L8 去重/回滚（已 online 跳过；失败清理；实验后快照恢复）
```

每层都应输出可持久化证据：目标、协议、原始响应摘要、时间、置信度；凭据只输出 `credential_id` 及是否成功，不写明文。

### 5.3 并发、速率与退避（工程约束）

| 控制维度 | 现有实现（A） | 风险 | 建议（C） |
|---|---|---|---|
| 目标并行度 | 每 job worker 池，默认 4；上限受 target 数/API 100 约束；`auto` probe 默认 16 | 多 job 并发叠加无全局限流；同一目标可被多个 worker 同时登录 | 全局令牌桶按协议/worker/目标三类；target 级单飞锁（job_id+lease）；默认低并发，可显式提高 |
| 每目标尝试 | `MaxAttemptsPerTarget`，0=不限 | 42 条全试；锁定/封禁/设备变砖 | 强制硬上限（如 lab 默认 8–10；SSH 16 条也要截断）；达到上限即停止并记录 |
| 间隔 | `PerTargetDelayMs`，默认 0 | 连续请求形成明显爆破，触发锁定 | 固定最小间隔 + 指数退避 + 抖动；抖动建议 10%–30% 均匀/截断正态；不能靠抖动规避真实目标防护，仅用于 lab 行为模拟 |
| 退避 | Base 翻倍、Max 封顶；无 jitter | 失败后节拍固定；冷却只在该目标循环内 | 按“目标+账号类别/服务”维护连续失败计数；成功清零；429/锁定/异常分别处理；上限/下限与取消上下文 |
| 锁定冷却 | 命中文本后 Engine 内 map；仅在 `LockoutCooldownSec>0`；重启丢失；仅 target 键 | 分布式 worker/重启后重打；漏检 SSH 归一化错误 | 持久化 `cooldown_until` 表（target/protocol/account_class/reason）；跨 worker 共享；保守 TTL；未知错误也计数 |
| 全局速率 | 无 | 多 job 叠加打爆目标/出口；无公平性 | 令牌桶（per-worker、per-target-CIDR、per-protocol），队列背压；取消/租约失效应立即停 |
| 租约/幂等 | lease_id fencing 已存在（`propagatorrpc/server.go:293-299`）；报告重复写资产 | 执行重复/结果覆盖；没有“领取目标”级别的去重 | 目标级 claim/lease；完成结果幂等；在线确认不改写终态为 delivered |
| 预算与公平 | 无 job 总尝试预算/时间权重 | 慢目标拖垮整个 job；大 CIDR 饥饿 | 每 job 总尝试上限、最大时长、每目标时间预算；分层抽样/优先级队列 |

### 5.4 失败分类与冷却语义（建议统一状态机）

现有 `TargetResult.Status` 仅有：`login_ok, delivered, online, auth_failed, locked_out, unreachable, timeout, out_of_scope, unsupported, delivery_failed, delivered_no_callback, error`（`job.go:33-42, 139-160, 208-218`）。建议在**不改变对外兼容字段**的前提下增加内部 `failure_code`/`retry_after`/`cooldown_until`/`honeypot_score`：

| 类别 | 例子 | 是否可重试 | 建议冷却 |
|---|---|---|---|
| 传输层 | `unreachable`、`connect_refused`、`reset`、`tls_handshake_failed` | 有限重试（不同目标） | 短退避；连续 N 次失败降级目标 |
| 超时 | TCP/登录/命令 marker 超时 | 谨慎重试 | 短退避；高延迟/分片设备单独标记 |
| 认证失败 | 明确 `auth_failed`、密码错误 | 同目标继续但受上限/间隔 | 失败计数递增；无锁定信号也限制上限 |
| 锁定/限流 | `locked_out`、`rate_limited`、`too_many_attempts`、HTTP 429/423 | **本目标停止** | 长冷却（例如 ≥15 分钟，按原因和资产策略）；跨 worker 共享 |
| MFA/额外挑战 | `mfa_required`、`keyboard_interactive`、OTP 提示 | 不尝试其他口令；标记不支持 | 视为成功阻断，不计失败但不重试 |
| 协议/交互不支持 | `unsupported_protocol`、`no_shell_prompt`、`cli_only` | 不重试同 connector | 记录能力缺口，交人工/其他插件 |
| 凭据耗尽/预算 | `attempt_budget_exhausted` | 本轮不重试 | 到下次 job 重新评估，除非资产被标记受限 |
| 不确定/异常 | 空响应、非标准提示符、连接立即关闭、超高“成功率” | 默认停止 | 标记 `unknown/possible_honeypot`，人工复核 |
| 投递失败 | `delivery_failed`（upload/verify/start） | 可重试但先去重/清理 | 清理自身文件；核对 hash/路径/进程；不要重复上传覆盖 |
| 成功 | `auth_ok`、`shell_verified`、`delivered`、`artifact_started`、`online_confirmed` | 不再尝试凭据 | 进入成功终态；online 后跳过未来凭据 job |

**注意：** 当前 `statusForError` 把 `ErrAuthFailed` 统一成 `auth_failed`，无法区分密码错/账户锁定；`isLockoutError` 是字符串子串启发式，且 SSH 库常把服务端锁定 banner 折叠/隐藏。建议在 connector 层保留原始、脱敏错误码/服务器消息摘要（不记录口令），并为 SSH 使用可观察到 `Permission denied`/`Too many authentication failures` 的协议事件或服务端日志（需 lab 配置），而不是只靠字符串。

### 5.5 蜜罐识别与“规避”的研究口径

> 本报告面向防御与隔离仿真。所谓“规避”只应落实为：低速率、单次成功即停、对异常响应停止并标记、不要在真实蜜罐上做破坏性/持久化动作；不提供针对真实蜜罐的绕过步骤。

**防御方（蜜罐/欺骗）常见信号：**

| 类别 | 观测点 | 说明 |
|---|---|---|
| 网络/时序 | 响应延迟异常稳定或极低；TTL/TCP 指纹与声称 OS 不符；服务端口组合不合常理；主机名/证书与实际网络不一致 | 只能作为风险评分，不能单独判死；云/容器也会出现低延迟 |
| 协议一致性 | banner 与 `uname`/文件系统/命令输出不一致；SSH KEX/版本缺失/过旧组合；Telnet 提示符与 BusyBox 行为不符 | 低交互蜜罐常只模拟有限命令；要求复杂输出时暴露 |
| 认证行为 | 对任意用户名都返回精心统一的错误；从不锁定；登录成功即给 root；允许不可能的命令/文件系统 | 真实设备也可能锁定关闭/默认密码；需组合判断 |
| 文件系统/执行 | `/proc`、`/sys` 缺失/矛盾；`busybox` 子命令不全；写文件重启后消失；挂载/进程列表刻意简化 | 高交互蜜罐可更逼真，但成本高；不要依赖单一命令 |
| 资产上下文 | 资产画像标注 honeypot/canary；同一 IP 上服务数量/版本突变；DNS 反查/证书与托管不符 | 资产库应有 `deception=true` 字段，调度直接跳过，不“测试”蜜罐 |

**传播模拟器的安全行为（也可减少误报）：**

1. 登录成功后先执行**最小、无副作用的 shell 能力探针**（如 `printf` 随机 marker、读取 `uname -s`、检查 `$?`），仅当输出与预期一致才标记 `shell_verified`；仅看到提示符不计成功。
2. 设置每次尝试硬上限、每目标失败上限、连接/读取字节上限（现有 SSH/Telnet 有 1 MiB 输出与超时，保留并加登录上限）。
3. 对“异常高成功率/所有口令均成功/响应完全一致/固定延迟”标记 `possible_honeypot` 并停止，不做artifact 投递。
4. 传播 job 的目标应来自授权的隔离网段；资产库中标记为蜜罐/ deceptive 的资产应在 Scope 或调度层排除；不允许通过更换源 IP、伪造浏览器指纹等去规避防御。
5. 对防守方：部署 Cowrie 等高交互 Telnet/SSH 蜜罐（[P33]）记录口令尝试/命令，结合 canary accounts 与资产暴露面；蜜罐日志只用于检测/研究，不将明文口令回灌到生产字典或复用流程。

### 5.6 感染确认与归因（必须从“delivered”升级为“artifact_online”）

**现状证据链：**

1. `RunJob.processTarget` 成功后 `Deliver`；若 `spec.OnlineCheck == nil` 则 `status="delivered"`；只有回调返回 true 才 `online`，否则 `delivered_no_callback`（`job.go:196-218`）。
2. `cmd/propagator-worker/main.go:397-401` 构造 `JobSpec` 时只传 Targets/CIDRs/Ports/Profile/Artifact/Policy 等，**没有 OnlineCheck**；exploit 路径 `runExploitJob` 也没有在线确认。因此凭据 job 的 `TargetResult.Status` 在实践中是 `delivered`（带 artifact 且成功）或 `login_ok`（无 artifact）；`online` 状态主要来自 gateway 后续异步事件。
3. `propagatorrpc/server.go:303-317` 收到 `delivered` 结果会 `UpsertAsset`；`store/jobs.go:414-427` 的 `MarkAssetsOnlineByIP` 把 `address=? AND status IN ('delivered','delivered_no_callback')` 的资产置为 `online, agent_id=?`，没有端口/凭据/job 的交叉验证，只按 IP 字符串。
4. Gateway 在 Agent `hello` 认证后取 `raw.RemoteAddr()` 的 host（`gateway.go:233-236`），写入 agent.SourceIP，再 `MarkAssetsOnlineByIP(sourceIP, hello.AgentID, now)`（`gateway.go:237-247`）。C2 并不验证该 Agent 是由哪次 SSH/Telnet 登录、哪个 job、哪台资产投递的。
5. 手册承认 NPAT/多目标共源 IP 限制（`docs/LAB-VM.md:202-208`）。QEMU user-mode networking（SLIRP）通常把 guest 出站流量 SNAT 成宿主/网关侧地址；本报告**未启动 VM 验证**，但从“remote TCP peer = SLIRP 外部地址”的架构可推断：多个 guest 的 Agent 回连会呈现相同/共享源 IP，`MarkAssetsOnlineByIP` 会把该 IP 下所有 `delivered` 资产都标成同一 AgentID 在线，构成串台。即使是普通 NAT/容器网络也同理。

**建议的 target-bound 确认设计（C，非实施）：**

```
C2/API 在 job 创建时为每个目标生成一次性 target_token（随机 128–256 bit）
  → 绑定 (job_id, asset_id, worker_id, protocol, expires_at, used_at)
  → 通过已认证的上传通道下发（worker 内存/受控临时文件，尽量不落命令行）
  → Worker 投递 artifact 后，在目标侧以受控方式提供给 Agent（如受限文件/ stdin/环境，按实验平台选择）
  → Agent 注册/hello 时携带 target_token（只此一次，服务器哈希存储/校验）
  → Gateway 验签/查库：token 未过期、未使用、绑定 job/worker 与当前连接证书相匹配
  → 精确更新 asset(job_id, asset_id, port) 状态 online；写 agent_id 与证据
  → 其他 IP 相同但无 token 的资产保持 delivered；token 复用/错绑拒绝并告警
```

- **兼容迁移：** 新 Agent 协议字段可选；旧 Agent 仍可仅按 IP 匹配，但结果标记 `attribution_confidence=low/ip_only`，不覆盖已有精确绑定；SLIRP lab 要么每台 guest 用 hostfwd/独立监听地址并保留 token 绑定，要么明确禁用 IP-only 自动上线，避免误报。
- **验收测试（无需真实 VM）：** 模拟两个 Agent 从同一 `127.0.0.1` 源地址注册，分别携带 A/B target token → 只有对应资产变为 online；无 token/伪造 token/重复 token → 拒绝；已 online 的 A 不被 B 覆盖；job lease 过期后 worker 的迟到 online 报告不能改写；审计记录 job_id/asset_id/token_hash/agent_id/evidence。
- **指标：** `login_ok`、`shell_verified`、`artifact_delivered`、`artifact_started`、`online_confirmed` 各自独立计数；`online_rate = online_confirmed / artifact_started`；`delivered_no_callback` 必须人工/超时处理，不合并进“成功”。

### 5.7 去重与避免重复感染

**现状：** 仅 `runExploitJob` 在当前 job 的 `assets` map 中设置 `agg.Delivered`/`RemotePath`，同一 job 内对同一目标的多个 finding 只投递一次（`main.go:625-651`）；该 map 仅进程内、仅 exploit 模式。凭据 `RunJob` 没有“该目标已 `online`/`delivered` 则跳过”的逻辑；C2 也没有目标级 claim；`runAutoJob` 直接对 live 目标全部投递。因此重复 job、重试、多 worker 或同一 CIDR 重叠会再次登录/上传，带来重复进程、覆盖/残留文件、锁定和噪声。

**建议：**

1. **持久化感染台账** `infection_ledger(asset_key, service, protocol, status, agent_id, artifact_hash, remote_path, job_id, worker_id, first_seen, last_confirmed, cooldown_until)`；密钥用 `asset_id`/`(address,port,protocol)`，不以 IP 单独作唯一键。
2. **投递前 claim：** worker 对每个目标发 `ClaimTarget(job_id, target, credential_id_hash)`，C2 原子返回 `claim`/`already_online`/`already_delivered`/`cooldown`/`retry_later`；在线或最近成功投递（TTL 内）直接返回跳过；多 worker 竞争由数据库唯一约束/锁保证。
3. **Job 级别幂等：** `job_id + asset_id + artifact_sha256` 幂等；重复报告不重复增加计数；在线状态不被 `delivered` 覆盖（现有 asset upsert 已在部分情况保护 online，应在新状态机中明确）。
4. **目标端幂等：** 上传前检查唯一 marker 文件/路径；artifact 启动参数携带 `target_token`/`job_id`，Agent 已有实例则拒绝双开；利用前在 lab 快照中清理旧路径。
5. **重叠 CIDR/多 job 调度：** API 创建时检测重叠范围并给 warning/拒绝或排队；以资产为粒度而不是以网段为粒度做锁。

### 5.8 回滚与清除

- **失败回滚（已有部分）：** `Deliver` 在 upload/verify/start 失败时只删自己上传的 `remotePath`；不删 Agent 已拉起的子进程/写入的持久化/下载缓存。若 `sha256sum`/`nohup` 命令被中间人篡改或远端 shell 不支持，错误分类需要更明确。
- **成功后的受控清除（建议）：** 为每个 artifact 生成 `cleanup_manifest`：目标 asset、job_id、remote_path、PID/进程标识（若可捕获）、sha256、创建的文件（Agent 支持范围）、持久化项（若实验启用）；由 C2 下发**签名清理任务**（或在 lab 宿主机用快照恢复）。清理需幂等：先停止自身进程（按唯一 marker/路径，不杀无关进程），再删自身文件/配置；验证残留；失败则告警并回退到 VM 快照。
- **实验卫生：** 最可靠的回滚是干净快照（`docs/LAB-VM.md` 要求每台靶机保留 clean snapshot、实验后恢复）；日志擦除/时间戳伪装等反取证任务不应与“清理”混用，且会破坏研究与取证证据。
- **验证：** 检查目标进程列表、启动项（cron/systemd/registry）、`authorized_keys`、监听端口、上传路径哈希；C2 侧删除/失效 target token、job 记录标记 rolled_back；报告保留证据但不含明文口令。

---

## 6. 凭据收集与复用

### 6.1 本地凭据存储与仓库 stealer 能力

| 来源 | Linux | Windows | 仓库能力（A） | 缺口/注意 |
|---|---|---|---|---|
| 本地账户数据库 | `/etc/passwd`（可读枚举）、`/etc/shadow`（通常仅 root） | SAM/域缓存/本地账户数据库（非普通文件） | ✅ `harvestSystemAccounts` 读 passwd/shadow（`stealer.go:170-203`） | shadow 哈希需离线破解，不等价口令；不采集 `/etc/gshadow`/PAM/ sudoers；Windows 不读 SAM/LSASS/NTDS |
| SSH | `~/.ssh`、`/root/.ssh` 私钥；config/known_hosts/authorized_keys | Windows 用户 `.ssh` 同样 | ⚠️ 仅私钥文件（按文件名）；不采集 config/known_hosts/authorized_keys/agent socket；不解析密钥口令 | `known_hosts` 可做横向目标线索但非认证材料；agent forwarding 不在采集范围 |
| Shell/数据库历史 | bash/zsh/fish/python/mysql/psql/redis 历史等 | PowerShell `ConsoleHost_history.txt` | ✅ `harvestHistories` 多路径（`stealer.go:289-310`） | 需在文件权限可读时；历史可能被清理；解析质量/误报没有建模 |
| 环境变量 | 进程环境 | 进程/用户环境 | ⚠️ `IncludeEnv` 默认 false；需显式开启；只按敏感名称 regex（`stealer.go:143, 312-330`） | 默认不采；不读 systemd unit/EnvironmentFile/注册表持久环境；值可能截断/泄露日志 |
| 云/集群/容器/包管理凭据 | 如上 §2.6 | 同上；DPAPI/credential helper 可能另存 | ✅ 文件存在则收集（不解析）；`knownCredentialFiles` 仅用户 home 相对路径 | 不解析 `.aws` 角色/短期 token；不枚举云 API；不读取 credential helper 内部存储；`~` 与 root 家目录有限 |
| 浏览器 | Chrome/Chromium/Edge/Brave 的 Linux `v10/v11`（历史固定 key 路径） | 同四种 Chromium，DPAPI 解 Local State OSCrypt key、Login Data/Cookies 解密 | ⚠️ `harvestBrowsers` 仅 Chromium 系、仅 Default/Profile*/Guest Profile，解 Login Data 与 Cookies（`browser.go`）；Firefox/Safari 等未覆盖 | 依赖运行用户上下文（DPAPI）、版本/加密格式；不解 cookie 的 host hash 之外复杂字段；不会自动同步到凭据库 |
| Windows Credential Manager | N/A | 当前用户 generic + domain-password 类型，`CredEnumerateW` | ✅ `goCredentialManager`（`credman_windows.go:90-155`） | 不含 LSASS 内存、SAM、NTDS.dit、LSA Secrets、Kerberos 票据、GPP、DPAPI 域备份密钥；无法读取其他用户 vault |
| 钱包/密钥库 | `wallet.dat`、`*.wallet`、`UTC--*`、keystore 等 | 同类；浏览器扩展钱包文件可能不在扫描范围 | ⚠️ 仅 `ExtraDirs` 按名字收集为 `wallet_file`（`stealer.go:335-394`）；不解析/不解密；不主动扫整个磁盘 | 不是“已窃取可用资金”；可能是加密文件；研究范围应只限 lab 合成钱包夹具 |
| 日志/截屏/键盘记录 | `internal/keylog` 等 Agent 模块 | 同 | ⚠️ 不在 stealer.Harvest 主流程；可能由独立任务提供 | 属不同能力边界；涉及隐私/合规，只在隔离 lab |
| 云 metadata | 链路本地 HTTP | 同 | ❌ 未实现 | 按 §2.5 只做防御与隔离；不把真实云凭据引入 lab |

### 6.2 复用的数据结构与策略（建议）

现有 `Finding{Category, Source, Name, Username, URL, Secret, Data, Note}` 与 `Report` 是“采集结果”，不是“可调度凭据”。缺少 `CredentialRecord`：

```
CredentialRecord {
  id, kind(default|weak|key|token|cookie|hash|anonymous),
  protocol/service, host_scope, username,
  secret_ref (指向加密 vault，不在事件/日志中携带明文),
  source, collected_at, last_verified_at, confidence, privilege,
  metadata: vendor/model/fingerprint_evidence, expires_at, disabled, tags
}
```

**复用规则（隔离 lab）：**

1. **来源分级与授权：** 默认出厂凭据、lab 合成弱口令、受控 vault 凭据分开；不把真实泄露语料导入 lab；不从生产浏览器/云凭据生成测试集。
2. **规范化：** 把 stealer 的私钥、credential_file、credential manager 项转换为带来源/类型的记录；哈希（shadow/NTLM）只用于离线授权研究与检测，不能当明文密码注入 SSH/Telnet。
3. **服务适配：** SSH 记录仅匹配 SSH connector；HTTP cookie 不等于 Basic 口令；API token 仅匹配明确 token 认证插件；kubeconfig 不是普通用户名/密码。
4. **验证即证据：** 凭据“可用”必须有隔离 lab 的实际登录/会话证据；仅采集到文件不算有效凭据；失败/失效要写回 vault 并降权。
5. **横向复用边界：** 同一私钥可尝试的主机来自 known_hosts/config/资产图；但在没有证据时不要用单个密码在大量主机上“撞库式复用”。防护侧依赖唯一口令/LAPS/短期证书，因此跨主机复用本就不应作为常态假设。
6. **禁止/审慎项：** 不在报告中回显口令；不在 C2 API/日志/指标里写 secret；不把浏览器/钱包文件上传到公网；lab 之外不执行自动复用。

### 6.3 凭据保险库加密策略（仓库现状与改进）

| 项 | 仓库现状（A） | 评价/建议（C） |
|---|---|---|
| 算法 | AES-256-GCM；每次随机 12-byte nonce；密文 `nonce||ciphertext+tag`；无 AAD（`internal/vault/vault.go`） | 算法选择正确；建议增加 AAD 绑定 profile/ID/version，防密文跨条目替换；使用成熟密钥包装（KMS/HSM/KEK）而非只靠裸文件 |
| 密钥 | 32-byte raw key；`ATOMIC_VAULT_KEY` 64 hex 或 `secrets/vault.key`；文件 0600；首次自动生成 | 裸密钥与密文同机时防护有限；用 OS 密钥环/TPM/KMS；限制进程权限；密钥轮换/重加密；不在命令行/日志中显示 |
| 口令派生 | 无 KDF（master key 直接作为 AES key） | 若密钥来自人类口令，应使用 Argon2id/scrypt 派生；当前是随机 256-bit key，可接受但需保护密钥文件 |
| 文件/权限 | profile JSON 以 0600 写；目录 0700；条目只有 ID/username_enc/password_enc（`credentials.go:30-72`） | 未加密 profile/version/ID 元数据；无 AAD/重放保护；建议加完整性/版本/用途；不要只靠文件权限 |
| 内存卫生 | Go string/[]byte 多份拷贝；`String()` 脱敏；没有 zeroize | 最小化拷贝、限制生命周期；对高敏值使用 `[]byte` 并尽量清零（Go 无法保证所有 copy）；避免 panic/格式化打印整个对象 |
| 元数据 | `SaveCredentialProfile` 只保存 ID/username/password；**Service/Vendor/Weight/Tags 丢失** | 见 §2.7；增加 profile 版本 v2：保存 service/vendor/weight/tags/kind/expiry；加载后重建带协议的 Credential，才可能按 job 过滤 |
| 访问控制/审计 | 能解密即可用；无 per-job 解密/使用审计；worker 启动时全量载入 | 按 job 按需解密、仅内存持有；记录 credential_id/profile/job_id 使用审计；限制 profile 文件只读、最小权限；支持撤销/轮换 |
| 多 profile | 单 worker 启动参数只能指定一个 `-profile`；job DTO 不传 profile | 增加 `ProfileRegistry`（只加载元数据/按需解密）或 worker 绑定允许的 profile 名列表；job 只传 profile_ref，不传明文；找不到/未授权拒绝 |
| 失败安全 | `LoadCredentialProfile` 版本/解密失败报错；`LoadDefault` 校验 SHA | 保留 fail-closed；新增 profile 时校验 schema/大小；绝不把错误信息包含解密后的口令 |

### 6.4 防御检测与日志

**身份/主机日志（检测凭据滥用与横向）：**

- Linux：`/var/log/auth.log` 或 `/var/log/secure`（sshd 失败/成功、无效用户、认证方法）、`/var/log/audit/audit.log`（execve、文件访问）、systemd journal、`last`/`lastb`、PAM/faillock 日志、cron/systemd 变更。建议 auditd 规则监控 `/etc/shadow`、`/etc/passwd`、`/etc/sudoers*`、`/etc/ssh/sshd_config`、`~/.ssh/authorized_keys`、`/etc/cron*`、`/etc/systemd/system`；文件完整性监控（AIDE/OSSEC/Wazuh 类）。
- Windows：Security 事件 4624（登录成功，重点类型 3 网络、10 RDP、9 新凭据/其他）、4625（失败）、4648（显式凭据登录）、4672（特权分配）、4688（进程创建，需开启命令行审计 [P31]）、4698/4702（计划任务创建/更新）、4768/4769/4771（Kerberos TGT/服务票据/预认证失败）、5140/5145（网络共享访问）、7045（服务安装）；以及 Sysmon Event ID 1（进程创建）、3（网络连接）、10（进程访问，LSASS 读取异常）、11（文件创建）、13（注册表值设置）等（[P44]）。
- 网络：Zeek `conn.log`/`ssh.log`（`auth_success`、`auth_attempts`、客户端/服务器版本、地理/ASN）、`http.log`（401/403 失败与 User-Agent 异常）、Suricata/IDS（Telnet 明文、SMB/DCERPC 异常、Redis 未授权命令、Docker API 暴露）、NetFlow/防火墙日志。
- 数据库/云：MySQL general/slow/error log、PostgreSQL `log_connections`/`log_disconnections`/`log_failed_connections`（按版本配置）、MSSQL 登录审计、Redis ACL 日志/慢日志、MongoDB audit log（企业版/启用审计）、云 trail/audit 日志中的 GetCallerIdentity/AssumeRole/对象访问异常。
- 检测规则设计：以“账号 + 源 + 时间窗口”的失败率/成功率、失败后成功、跨协议同一凭据使用、特权账号异地/新设备、异常进程/服务/计划任务创建、LSASS 读取、SSH authorized_keys 变更为主；蜜罐/canary token 作为高置信诱饵。不要只按单一 IP 阈值或只看成功登录。

---

## 7. Atomic-Lab 能力矩阵、Top 10 路线图与验收

### 7.1 现有能力矩阵（已有 / 部分 / 缺失）

| 能力域 | 能力项 | 状态 | 证据/说明 |
|---|---|---|---|
| 凭据数据 | 68 条公开默认凭据、完整性校验、去重/规范化 | ✅ 已有 | `internal/credpack`、`default_pack.json`；metadata SHA-256 校验 |
| 凭据数据 | 按服务查询/排序 API | ✅ 已有 | `EntriesForService` |
| 凭据数据 | 按协议喂给 connector | ❌ 缺失 | worker 把 ssh+telnet 合并为同一列表，Credential 丢 service |
| 凭据数据 | HTTP/FTP 凭据可用 | ⚠️ 部分 | 数据存在 22+4；无 HTTP/FTP connector；HTTP 不进入凭据流程 |
| 凭据数据 | 空口令、匿名、RDP/SMB/WinRM/DB/密钥/token/云凭据 | ❌ 缺失 | 校验拒绝空口令；类型只账号密码 |
| 凭据数据 | 厂商/型号/固件条件化与逐条来源/过期 | ⚠️ 部分 | 13 条有 vendor、自由 tags、无 model/firmware/source/date/disabled |
| 凭据数据 | 凭据评分/权重 | ⚠️ 部分 | 静态 3–10 权重仅转为顺序；无指纹×类别×历史成功率融合、无指标反馈 |
| 凭据认证 | SSH 口令登录 | ✅ 已有 | `SSHConnector`；仅 `ssh.Password` |
| 凭据认证 | Telnet 口令登录 | ✅ 已有 | IAC/提示符状态机；仅部分厂商提示符 |
| 凭据认证 | SSH 密钥/证书、keyboard-interactive、agent forwarding 复用 | ❌ 缺失 | 无 AuthMethod；TOFU 仅内存主机信任 |
| 凭据认证 | Telnet enable/system/sh/CLI 引导 | ❌ 缺失 | 只找 shell 提示符；Mirai 原版/MS 变种有引导步骤 |
| 凭据认证 | HTTP Basic/Digest/表单/Cookie/CSRF/验证码/MFA 处理 | ❌ 缺失 | HTTP 数据无 consumer；IoT HTTP 插件只有 check-only 的两枚 |
| 凭据认证 | FTP、SMB、WinRM、RDP、WMI/DCOM、Kerberos/NTLM relay、PtH/PtT | ❌ 缺失 | `Engine` 仅 SSH/Telnet；仓库无相关 connector/插件 |
| 凭据认证 | Redis/MySQL/MSSQL/PostgreSQL/MongoDB/Elasticsearch 密码认证 | ❌ 缺失/部分 | Redis 未授权/Lua、Docker API 为 exploit 插件，不是通用密码 connector |
| 工程框架 | Scope fail-closed、IP 字面量、protected IP、CIDR 展开/上限 | ✅ 已有 | `scope.go`、`job.go:54-115`；上限 4096（auto 8192） |
| 工程框架 | 连接器接口、Executor Run/Upload、签名制品、远端 hash 校验、失败清理自身文件 | ✅ 已有 | `artifact.go`、SSH/Telnet Executor；上传上限 64/4 MiB |
| 工程框架 | 并发池/上下文取消/租约 fencing/heartbeat | ✅ 已有 | `RunJob`、`propagatorrpc`；默认并发低但可配置 |
| 工程策略 | 每目标 attempts/delay/backoff/cooldown/unknown 策略 | ⚠️ 部分 | 机制存在（`credentials.go`），worker 默认全 0；无硬上限、无 jitter、无全局桶 |
| 工程策略 | 锁定识别与冷却 | ⚠️ 部分 | 仅错误文本、仅在 cooldown>0 时启用；SSH 常归一化；内存 map、不跨进程 |
| 工程策略 | 统一失败分类/尝试级遥测/按凭据成功率 | ❌ 缺失 | TargetResult 只有粗状态；无每尝试事件、无 retry_after/原因码 |
| 工程策略 | 按 Job 下发凭据 profile | ❌ 缺失 | API/store 有列但仅标注；Job DTO 无字段；worker 只启动加载一个 profile |
| 发现与指纹 | 范围化 TCP connect 探测（auto） | ⚠️ 部分 | 16 并发、400ms 超时、固定端口表；非真正服务指纹 |
| 发现与指纹 | masscan/zmap/nmap/被动资产 API/内网发现集成 | ❌ 缺失 | 无外部扫描器/API；D 盘研究可参考已有 gogo/fscan 技能，但不在 worker |
| 发现与指纹 | 先指纹后选字典、vendor/model 证据链 | ❌ 缺失 | auto 先全插件枚举再对 ssh/telnet 用同一 creds；无缓存证据字段 |
| 确认归因 | delivered/online 区分 | ⚠️ 部分 | `delivered_no_callback` 字段存在；worker 不传 OnlineCheck；主要靠 gateway 异步 IP 匹配 |
| 确认归因 | IP 独立（token/凭据/job 绑定）在线确认 | ❌ 缺失 | `MarkAssetsOnlineByIP` 仅按源 IP 字符串；NAT/SLIRP 串台；无 token 绑定 |
| 去重 | 同 job 多发现只投递一次（exploit） | ✅ 部分 | `runExploitJob` 内 `agg.Delivered`；凭据路径无去重、跨 job 无 |
| 去重 | 已 online/delivered 不再感染、跨 worker 去重 | ❌ 缺失 | 无感染台账/目标 claim；可重复登录上传 |
| 回滚 | 失败清理自身上传文件 | ✅ 部分 | `Deliver` 失败 `rm -f` 自身路径；无成功后的停止/卸载/PID/持久化清理清单 |
| 后渗透采集 | Linux/Windows 本地凭据、浏览器、钱包文件、环境变量（可选） | ⚠️ 部分 | `internal/stealer`；不自动接入传播/vault；Windows 仅 Credential Manager，不读 LSASS/SAM/NTDS/Kerberos；无 Firefox；不解析钱包 |
| 持久化 | Linux cron/systemd/rc.local/profile/xdg/sshkey；Windows Run/Schtask/Startup | ✅ 已有（Agent 任务） | `internal/persist`；与传播 worker 分离，未做清理清单/实验开关强制 |
| 反取证/规避 | 反调试/反VM/沙箱探针、日志/历史清除、时间戳、进程伪装 | ⚠️ 已有（研究） | `internal/evasion` + Agent 任务；不适合与传播重复感染确认混用；本报告不建议启用擦日志 |
| 可观测性 | worker 日志脱敏、指标、审计 | ⚠️ 部分 | `String()`/Redacted、job stats 有；无 Prometheus/OTel 每尝试指标、无 per-protocol 成功率；日志多为 fmt.Printf |
| 保险库 | AES-256-GCM、随机 nonce、0600、默认包 SHA | ✅ 已有 | `internal/vault`、`credentials.go`；无 AAD、KDF/轮换、profile 元数据丢失 |
| 文档/研究 | IoT/evolution/Linux 研究、VM 手册、P1-6 建议 | ✅ 已有 | 已有报告提出协议过滤/安全默认；本报告补充工程细节与验收 |
| 语义诚实性 | CheckOnly 默认只读；部分插件诚实返回 check_only/harness_required | ✅ 已有 | 见 `RESEARCH-IOT-VULNS.md` §2.3；不要将 candidate 当 RCE |

### 7.2 Top 10 可落地改进（收益/成本/风险/落点）

> 成本：S ≈ 1–2 天、M ≈ 3–5 天、L ≈ 1–2 周以上（单人）。收益按“对凭据传播正确性/安全性/可观测性”排序。风险指引入误伤/回归/研究风险。所有改动先在 lab mock 验证，默认不接真实目标。

| # | 改进项 | 收益 | 成本 | 风险 | 建议文件落点 | 核心验收测试（mock/隔离） |
|---:|---|---|---|---|---|---|
| 1 | **协议感知凭据选择 + 元数据保留**：`Credential` 增加 Service/Vendor/Weight/Tags/Kind；worker 按 target 协议分别取包；禁止跨服务；按权重排序 | 立即消除 SSH/Telnet 互相试；HTTP/FTP 不再“死数据”；为后续过滤/评分打基础 | S | 低（行为改变，旧测试需显式 legacy） | `internal/propagation/types.go`、`cmd/propagator-worker/main.go:90-125`、`internal/propagation/job.go/engine.go`、`internal/credpack/credpack.go` | mock SSH/Telnet 服务记录认证次数：SSH 目标只出现 16 条 `ssh-*` ID，Telnet 只出现 26 条 `telnet-*`；HTTP/FTP 条目永不进入 SSH/Telnet dial；同权重排序确定；空/未知协议返回 unsupported 且不出网点 |
| 2 | **安全默认策略 + jitter + 全局速率/持久冷却**：默认设置合理上限、固定延迟、指数退避+抖动、per-target/worker 令牌桶；锁定/429 持久化冷却；保留 `LegacyInsecure` 显式开关 | 防锁定/噪声/重复请求；给所有新 connector 统一护栏；使实验可重复 | M | 中（阈值/延迟可能影响功能测试时长；旧默认回归） | `internal/propagation/credentials.go`、`engine.go`、`job.go`、`cmd/propagator-worker/main.go`、`internal/propagatorrpc/types.go`、`internal/store/schema.go`（cooldown 表） | 用 fake clock 不真实 sleep：100 条候选默认最多 N 次；每次间隔 ∈ [base+jitter_min, base+jitter_max]；上下文取消即时返回；两 worker 共享冷却后第二者零 dial；429/`too many attempts` 后 target 进入冷却且冷却过期前不重连；显式 legacy=true 测试恢复旧行为 |
| 3 | **尝试级遥测与失败分类**：per-attempt 事件（job/asset/protocol/credential_id/outcome/elapsed/retry_after，绝不含口令）、状态码扩展、指标聚合 | 可定位误配置/锁定/协议错配；为凭据评分与安全审计提供数据；报告可复现 | M | 低（日志/存储增加；注意用户名字段脱敏） | `internal/propagation/engine.go`、`job.go`、`types.go`、`cmd/propagator-worker/main.go`、`internal/store`（events/metrics）、`propagatorrpc/types.go` | 表驱动错误分类：auth_failed/locked/rate_limited/timeout/unsupported/unknown；事件 JSON 不含 password 字段/值；HTTP mock 429 映射 `rate_limited` 且不重试；stats 按状态/协议准确；日志注入/超长错误截断 |
| 4 | **target-bound 在线确认与 IP 独立归因**：一次性 target token 绑定 job/asset/worker/协议/过期；Agent hello 携带并校验；精确更新 asset；保留旧 IP 匹配为低置信度 | 消除 NAT/SLIRP 串台；真正区分 delivered 与 online；报告可信 | M | 中（协议/DB/迁移、token 泄露面；旧 Agent 兼容） | `internal/protocol`（hello 字段/版本）、`internal/gateway/gateway.go`、`internal/store/jobs.go`/`schema.go`（token 哈希/used_at）、`internal/api`（签发/撤销）、`cmd/agent` 或 Agent 配置注入、`propagation/artifact.go`/worker 传 token | Go 测试：同源 127.0.0.1 模拟 A/B 两个 agent，仅各自 token 对应 asset 变 online；伪造/复用/过期 token 拒绝；无 token 仍 IP 匹配但标 low-confidence 且不覆盖精确绑定；lease 过期后迟到确认拒绝；SLIRP 双 guest 场景（若可）不串台 |
| 5 | **持久感染台账与目标级去重**：`infection_ledger` + claim/skip 状态；job/worker 重启、重叠 CIDR 不重复打；online 终态保护 | 避免重复感染/覆盖/双开；减少噪声与锁定；可审计“只感染一次” | M | 中（多 worker 并发一致性和清理） | `internal/store/schema.go`/新 `infection.go`、`internal/api` job 创建重叠检测、`propagatorrpc/server.go` 新增 claim/lease、`cmd/propagator-worker/main.go`/`auto.go` 投递前查询、`job.go` | 同一目标连续两 job：第二 job 在 claim 阶段跳过，dial 计数不增加；并发两 worker 只有一个 claim 成功；online 后 delivered 报告不覆盖；重复 report 幂等；TTL 过期后允许人工重试且写审计 |
| 6 | **按 Job 下发凭据 profile + vault v2 元数据**：ProfileRegistry（按名/按需解密）、job 只传 `profile_ref`；v2 保存 service/vendor/weight/tags/kind/expiry；访问审计 | 不同资产类用不同凭据集；不把全部密钥加载到所有 worker；可按 job 撤销/审计；协议过滤真正可用 | M | 中（密钥管理/兼容 v1；避免把 secret 放入 RPC spec） | `internal/propagation/credentials.go`、`internal/vault/vault.go`、`internal/propagatorrpc/types.go`、`server.go/jobFromStore`、`cmd/propagator-worker/main.go`、`internal/credpack`、`internal/api/api_ext.go` | 两个 profile（如 `lab-telnet`/`lab-windows`）分别只允许对应服务；job 指定不存在/未授权 profile 拒绝；v2 round-trip 保留 metadata；错误密钥/篡改 AAD 解密失败且错误无明文；v1 仍可读；审计含 profile_ref/job_id 不含 secret |
| 7 | **HTTP 认证会话连接器**：Basic/Digest、表单登录、Cookie/CSRF、同源重定向、429/锁定/验证码/ MFA 检测；仅成功返回 HTTP Executor（上传/命令需显式白名单） | 解锁 22 条 HTTP 数据和大量 IoT 管理面；把“默认口令桥接认证后 CVE”做成可控闭环 | L | 高（CSRF/验证码/MFA/误报；不要绕过 captcha/MFA；会话失效处理） | 新 `internal/propagation/http.go`（或 `internal/propagation/http/`）、`engine.go` 注册、`types.go`（认证机制）、`cmd/propagator-worker/main.go` delivery 白名单、`propagation/exploit` 复用 HTTP 基元 | `httptest` mock：Basic 200/401；表单带 hidden CSRF、Cookie、同源 redirect 成功；跨源 redirect 拒绝；429/423 标记 rate/lock；验证码/MFA 返回不支持并停止；请求不等同爆破（无字典生成器）；凭据只在认证请求体/头，不在 URL/日志；HTTP 无认证专用请求不当作成功 |
| 8 | **Windows 管理面最小闭环（SMB 优先、WinRM 后续）**：SMB 认证+只读枚举（先不写服务/不执行）；WinRM 认证+受控 Run（视 lab 进度）；强制签名/Kerberos 优先，不实现 relay/PtH | 打开企业 Windows 横向面；为检测/防御研究提供合法 lab 对照；高价值 | L | 高（协议复杂、凭据滥用/误伤；只能在隔离 lab 快照） | 新 `internal/propagation/smb.go`、`winrm.go`、`types.go`（认证方式/域）、`engine.go` 注册、worker 白名单、lab mock Samba/WSMan fixture、明确 `lab-only` 标志 | Go 接口 fake Connector 合同测试 + 隔离 lab 集成：SMB 认证失败/成功/签名要求/禁用来宾；成功只读列共享，不创建服务；WinRM HTTP 5985 默认拒绝/显式允许、HTTPS 验证、命令回显受控 marker；无 NTLM relay/PtH 代码；scope/超时/输出上限/取消；审计不记录明文口令/哈希 |
| 9 | **窃取结果规范化→加密 Vault→受控复用**：stealer `Finding` 转 `CredentialRecord`，分离 key/hash/cookie/token/密码；SSH config/known_hosts/authorized_keys、环境变量（显式开关）、更多浏览器/Windows 存储按阶段补充；按需解密给白名单 connector | 把已有 stealer 从“文件收集器”变成可审计凭据资产；减少重复采集；支持横向研究和检测 | M–L | 中–高（隐私/真实性/误用；哈希/钱包不可当口令；避免日志泄密） | `internal/stealer/stealer.go`、`browser.go`、`credman_windows.go`（扩展点）、新 `internal/credvault`/`records.go`、`internal/propagation/credentials.go`、`internal/api` 导入/审计、策略测试 | fixture 合成文件与浏览器 DB/DPAPI 测试（不读真实用户数据）：分类正确、secret_ref 不落明文日志、SSH config/known_hosts 生成资产线索、authorized_keys 识别为持久化线索、未授权类型不交给 connector；wallet 只记录文件不破解；重复采集去重；隔离环境卸载/清理可验证 |
| 10 | **清理清单与实验回滚**：成功投递记录 remote_path/PID/hash/持久化项；显式 cleanup job/快照恢复；只删自身文件/进程；失败可幂等重试 | 可重复实验、避免残留感染；缓解 artifact 成功后的清理缺口；报告可追溯 | M | 低–中（误删/残留/权限；不得擦日志） | `internal/propagation/artifact.go`（返回 PID/记录 manifest）、`internal/store`（cleanup 表）、`cmd/propagator-worker/main.go`、`internal/persist`（按 install ID 精确卸载）、`docs/LAB-VM.md`、lab 清理脚本/快照流程 | mock executor 记录命令：上传/verify/start 失败只删自身路径；成功后清理只移除本次 manifest 的路径/进程/持久化项；不同时误删预置文件；重复清理幂等；无 `rm -rf` 宽路径；clean snapshot 恢复后状态断言；事件日志不含 secret |

**说明：** 数据库密码连接器（MySQL/PostgreSQL/MSSQL/MongoDB/Elasticsearch）未进 Top 10，是因为：① 当前 lab 的 Redis/Docker 已覆盖部分“未授权→主机”路径；② DB 认证失败的风控/锁定/数据破坏风险更高，且需要证书/TLS/驱动等大量协议工作；③ 应先完成 #1–#6 的通用护栏，再按 P2 以“只读认证/最小查询”实验插件方式逐个引入（MySQL/PG 优先，Mongo/ES 视版本）。同样，Kubernetes、云 metadata、Kerberos relay/PtH 属更高噪声/高风险/高依赖模块，列为 P3 研究，不应在未解决归因与去重前实现。

### 7.3 分阶段路线图

#### 阶段 P0（先做，建议 1–2 个迭代）
- **#1 协议过滤 + 凭据元数据保留**：改 `Credential`/worker 装载/测试；作为所有后续 connector 的前置。
- **#2 安全默认策略 + jitter/全局桶/持久冷却**：先把默认从“历史无限”切到安全；保留显式 legacy；加 fake-clock 测试，不让测试变慢。
- **#3 尝试级遥测/错误分类**：最小事件与计数器先上，供 #2 与后续评分使用。
- **#4 target-bound 在线确认**：可与 #3 并行，但涉及协议/DB 迁移；先做兼容字段与双写，再切默认。
- **#5 感染台账/claim**：在 #4 的 asset/job 语义稳定后落地；先做单 worker 幂等与跨 job，再做多 worker 并发。

#### 阶段 P1（护栏完成后扩展）
- **#6 per-job profile + vault v2**：实现 ProfileRegistry、按需解密、元数据保留、审计；在小 lab 资产类上试点。
- **#7 HTTP 认证会话 connector**：先 Basic/Digest + 最小表单/Cookie/CSRF mock，再做 captcha/MFA 作为“检测并拒绝”；解锁 IoT 认证后漏洞。
- **#8 Windows 管理面最小闭环**：SMB 只读认证/枚举 → WinRM 受控命令；每步用隔离 Samba/WSMan fixture；不实现 relay/PtH。
- **#9 stealer 规范化→vault**：先把 SSH/云/DB 配置文件与私钥类型化；扩展 Windows/Linux 存储逐项评审；只用于隔离 lab。
- **#10 清理清单/回滚**：与 #7/#8 同步推进；所有新增 connector 必须返回可清理 manifest。

#### 阶段 P2（研究/增强，不阻塞主线）
- 数据库认证适配器（MySQL/PostgreSQL→MSSQL/MongoDB/Elasticsearch）：只读认证 + 最小查询，不写文件、不执行系统命令；每个独立插件 + lab 版本镜像 + 回滚。
- SSH 证书/短期密钥、`known_hosts`/`config` 解析成横向图、agent forwarding 检测/禁用的安全模型；把 `authorized_keys` 变更纳入审计。
- 内网发现与信任关系（AD/SMB/DNS/VLAN）：仅在已控 lab 跳板内，产出资产/服务线索，不直接凭据喷洒。
- 更多 Windows 遥测（Sysmon/ETW）与 MITRE 映射；检测规则/基线化。
- Kubernetes/云 metadata 仅做防御与隔离研究；不在研究 VM 挂真实云角色/真实集群。

### 7.4 关键验收补充（跨项）

| 验收主题 | 测试要求 |
|---|---|
| 范围/授权 | Scope 为空拒绝；IPv6/主机名拒绝或显式策略；CIDR 展开上限/重叠提示；protected IP 永不 dial；`auto` 只对 Scope 内地址探测 |
| 凭据保密 | 任何日志/错误/指标/测试输出不含口令；`Credential.String()`、`Outcome.Redacted()` 保持脱敏；新增事件只带 credential_id |
| Mock 协议 | SSH/Telnet 使用仓库现有 loopback mock 测试模式；HTTP/Redis/Docker 用 `httptest`/本地 mock；SMB/WinRM 用隔离 fixture 或 fake Connector 合同测试；不向公网/真实设备发包 |
| 取消/超时/租约 | 慢响应 mock 上取消即时返回；Job lease 丢失后不再上报/不写终态；heartbeat 暂停/恢复；超时被归类且不重试传输错误 |
| 幂等/并发 | `-race`/并发单测（在有 gcc 环境）；两 worker 同目标只一个 claim；重复 report 不重复计数；资产 online 不被 delivered 覆盖 |
| 回归开关 | 旧默认行为仅通过显式 `legacy_insecure=true`/测试专用构造保留；生产/lab 默认安全；文档写明迁移 |
| 无破坏 | CheckOnly 默认只读；Exploit 不因候选/测试自动执行；artifact 仅 lab 隔离网段；新增 connector 不得默认启用写操作；不启用日志擦除作为清理 |

---

## 8. 来源与证据索引

### 8.1 仓库本地证据（A 级，静态阅读；路径相对 `atomic-lab/research`）

- 凭据/传播核心：[internal/propagation/engine.go](../internal/propagation/engine.go)、[credentials.go](../internal/propagation/credentials.go)、[ssh.go](../internal/propagation/ssh.go)、[telnet.go](../internal/propagation/telnet.go)、[job.go](../internal/propagation/job.go)、[types.go](../internal/propagation/types.go)、[artifact.go](../internal/propagation/artifact.go)、[scope.go](../internal/propagation/scope.go)
- 凭据包：[internal/credpack/credpack.go](../internal/credpack/credpack.go)、[default_pack.json](../internal/credpack/default_pack.json)、[credpack_test.go](../internal/credpack/credpack_test.go)
- worker：[cmd/propagator-worker/main.go](../cmd/propagator-worker/main.go)、[auto.go](../cmd/propagator-worker/auto.go)、[main_test.go](../cmd/propagator-worker/main_test.go)、[policy_test.go](../cmd/propagator-worker/policy_test.go)
- RPC/storage/gateway：[internal/propagatorrpc/types.go](../internal/propagatorrpc/types.go)、[server.go](../internal/propagatorrpc/server.go)、[client.go](../internal/propagatorrpc/client.go)、[internal/store/jobs.go](../internal/store/jobs.go)、[internal/store/schema.go](../internal/store/schema.go)、[internal/gateway/gateway.go](../internal/gateway/gateway.go)、[internal/api/api_ext.go](../internal/api/api_ext.go)
- 测试覆盖：[internal/propagation/credential_policy_test.go](../internal/propagation/credential_policy_test.go)（zero policy、max attempts、delay、backoff、lockout、password 不落日志、RunJob 应用策略、loopback SSH）；[ssh_test.go](../internal/propagation/ssh_test.go)、[telnet_test.go](../internal/propagation/telnet_test.go)
- 后渗透/窃密/持久化/反取证：[internal/stealer/stealer.go](../internal/stealer/stealer.go)、[browser.go](../internal/stealer/browser.go)、[credman_windows.go](../internal/stealer/credman_windows.go)、[crypto_linux.go](../internal/stealer/crypto_linux.go)、[crypto_windows.go](../internal/stealer/crypto_windows.go)；[internal/persist/persist.go](../internal/persist/persist.go) 及 `persist_windows.go`、`userunit.go`、`shellinit.go`；[internal/evasion/evasion.go](../internal/evasion/evasion.go)、[probes_linux.go](../internal/evasion/probes_linux.go)
- 保险库/实验手册：[internal/vault/vault.go](../internal/vault/vault.go)、[docs/LAB-VM.md](../docs/LAB-VM.md)（在线确认限制、隔离拓扑、命令示例）；[cmd/c2-tool/main.go](../cmd/c2-tool/main.go)（profile-create 仅写账号口令）
- Mirai 实验栈（未运行）：[mirai/mirai/bot/scanner.c](../mirai/mirai/bot/scanner.c)、[mirai/mirai/bot/scanner.h](../mirai/mirai/bot/scanner.h)、[mirai/mirai/bot/main.c](../mirai/mirai/bot/main.c)
- 既有研究：[RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md)（§2.4 凭据/退避、§3 公开传播面、§6 矩阵/路线图）；[RESEARCH-EVOLUTION.md](RESEARCH-EVOLUTION.md)（传播引擎/变异/并发/反馈）；[RESEARCH-LINUX-VULNS.md](RESEARCH-LINUX-VULNS.md)（Linux 远程插件/权限边界/仓库事实）

### 8.2 外部公开来源（B 级；仅链接，不代表本报告执行过其步骤）

| 编号 | 来源 |
|---|---|
| P1 | Mirai 公开源码 `scanner.c`（62 条 `add_auth_entry`、权重、约 10 次尝试、Telnet 状态机）：https://raw.githubusercontent.com/jgamblin/Mirai-Source-Code/master/mirai/bot/scanner.c |
| P2 | Antonakakis et al., “Understanding the Mirai Botnet”, USENIX Security 2017：https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis |
| P3 | Fortinet FortiGuard Labs, “Tracking Mirai Variant Nexcorium: A Vulnerability-Driven IoT Botnet Campaign”, 2026-04-17：https://www.fortinet.com/blog/threat-research/tracking-mirai-variant-nexcorium-a-vulnerability-driven-iot-botnet-campaign |
| P4 | 360 NetLab, “Mozi, Another Botnet Using DHT”, 2019-12-23：https://blog.netlab.360.com/mozi-another-botnet-using-dht/ |
| P5 | CISA, “Heightened DDoS Threat Posed by Mirai and Other Botnets” (TA16-288A)：https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets |
| P6 | MITRE CWE-1392: Use of Default Credentials：https://cwe.mitre.org/data/definitions/1392.html |
| P7 | MITRE CWE-521: Weak Password Requirements：https://cwe.mitre.org/data/definitions/521.html |
| P8 | MITRE ATT&CK T1110 Brute Force：https://attack.mitre.org/techniques/T1110/ |
| P9 | MITRE ATT&CK T1110.003 Password Spraying：https://attack.mitre.org/techniques/T1110/003/ |
| P10 | MITRE ATT&CK T1110.004 Credential Stuffing：https://attack.mitre.org/techniques/T1110/004/ |
| P11 | MITRE ATT&CK T1078 Valid Accounts：https://attack.mitre.org/techniques/T1078/ |
| P12 | MITRE ATT&CK T1021 Remote Services（子技术 RDP/SMB/DCOM/SSH/VNC/WinRM/Cloud）：https://attack.mitre.org/techniques/T1021/ |
| P13 | MITRE ATT&CK T1552 Unsecured Credentials：https://attack.mitre.org/techniques/T1552/ |
| P14 | MITRE ATT&CK T1550 Use Alternate Authentication Material（PtH/PtT/令牌/会话）：https://attack.mitre.org/techniques/T1550/ |
| P15 | MITRE ATT&CK T1557 Adversary-in-the-Middle：https://attack.mitre.org/techniques/T1557/ |
| P16 | MITRE ATT&CK T1003 OS Credential Dumping：https://attack.mitre.org/techniques/T1003/ |
| P17 | AWS EC2 User Guide, Use the Instance Metadata Service（IMDSv1/v2、PUT token、默认 hop limit 1）：https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html |
| P18 | AWS Security Blog, “Add defense in depth against open firewalls, reverse proxies, and SSRF vulnerabilities with enhancements to the EC2 Instance Metadata Service”：https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/ |
| P19 | Redis 官方文档 Redis security（trusted clients、protected mode、requirepass、CONFIG 写文件风险）：https://redis.io/docs/latest/operate/oss_and_stack/management/security/ |
| P20 | PostgreSQL 文档 pg_hba.conf（peer/trust/md5/scram 认证规则）：https://www.postgresql.org/docs/current/auth-pg-hba-conf.html |
| P21 | MySQL 8.4 Reference Manual, Security Guidelines：https://dev.mysql.com/doc/refman/8.4/en/security-guidelines.html |
| P22 | Microsoft Learn, xp_cmdshell Server Configuration Option：https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option |
| P23 | MongoDB Manual, Security Checklist：https://www.mongodb.com/docs/manual/administration/security-checklist/ |
| P24 | Elastic Docs, Minimal security setup / security：https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html |
| P25 | Docker Docs, Protect the daemon socket / protect access：https://docs.docker.com/engine/security/protect-access/ |
| P26 | NSA/CISA, Kubernetes Hardening Guidance v1.2：https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF |
| P27 | OpenBSD man, ssh(1)（含 agent forwarding 安全说明）：https://man.openbsd.org/ssh.1 |
| P28 | OpenBSD man, sshd_config(5)（PasswordAuthentication/PermitRootLogin/AllowUsers/MaxAuthTries）：https://man.openbsd.org/sshd_config.5 |
| P29 | Microsoft Learn, Windows LAPS overview：https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview |
| P30 | Microsoft Learn, Credential Guard overview：https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/ |
| P31 | Microsoft Learn, Command line process auditing（4688 命令行审计）：https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing |
| P32 | NIST SP 800-63B-4, Digital Identity Guidelines（认证/限速/MFA/口令建议）：https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63-4.pdf |
| P33 | OWASP Credential Stuffing：https://owasp.org/www-community/attacks/Credential_stuffing |
| P34 | Cowrie SSH/Telnet honeypot（防御研究与日志）：https://github.com/cowrie/cowrie |
| P35 | masscan 项目（高速端口扫描，实验室网络才发现）：https://github.com/robertdavidgraham/masscan |
| P36 | ZMap 项目（互联网尺度测量/扫描）：https://github.com/zmap/zmap |
| P37 | Shodan API 文档（被动测绘）：https://developer.shodan.io/api |
| P38 | Censys 文档（互联网资产搜索）：https://docs.censys.com/ |
| P39 | FOFA API 文档（仅作候选资产线索）：https://fofa.info/api |
| P40 | SecLists Default-Credentials 列表（公开默认值研究语料；不用于真实目标）：https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials |
| P41 | MITRE ATT&CK T1098.004 SSH Authorized Keys：https://attack.mitre.org/techniques/T1098/004/ |
| P42 | MITRE ATT&CK T1053 Scheduled Task/Job：https://attack.mitre.org/techniques/T1053/ |
| P43 | MITRE ATT&CK T1543 Create or Modify System Process：https://attack.mitre.org/techniques/T1543/ |
| P44 | Microsoft Sysmon（进程/网络/文件/注册表遥测）：https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon |
| P45 | Microsoft Learn, Windows security auditing overview：https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/security-auditing-overview |

> 说明：P21–P26 的默认行为以具体产品版本和发行版配置为准；公开文档用于建立基线，不等于实验室 VM 已复现。Mirai 本地实验栈是参考实现，带有实验室默认回环/范围安全阀；源码注释/明文默认值只用于静态研究，不应复制到真实设备运营环境。FOFA/Shodan/Censys/扫描器只应在授权资产范围内使用；本报告没有调用它们。

---

## 9. 最终结论（给决策者的五句话）

1. **Mirai 62 组是“加权默认组合先验 + 约 10 次上限 + Telnet shell 引导”的系统工程，不是单纯口令表；** 现代 Nexcorium/Mozi 用“扩表 + 漏洞 + 持久化”继续演化，但默认/弱口令仍是核心面。
2. **Atomic-Lab 的凭据数据质量基础不差（68 条、SHA 校验、去重、AES-GCM profile），主要问题在消费和闭环：** 协议混用、HTTP/FTP 死数据、无厂商/型号条件、profile 不按 job 下发、权重反馈缺失。
3. **策略机制已有但默认危险且冷却不可靠：** 必须把“限次/延迟/退避+抖动/全局桶/持久冷却”变成默认硬约束；不能只靠 SSH/Telnet 错误文本猜锁定。
4. **企业横向能力与 IoT 凭据能力是两套工程：** worker 只有 SSH/Telnet 密码；Windows SMB/WinRM/RDP/域认证、数据库密码 connector、SSH 密钥/证书与 agent forwarding、HTTP 表单认证均缺失；已有的 stealer/persist/evasion 是可复用组件，不等于传播能力。
5. **先做 #1 协议过滤、紧接着做 #2 安全默认限速（并尽快补 #4 target-bound 确认与 #5 去重）。** 这两步成本最低、对正确性和安全收益最高；之后再做 HTTP、SMB/WinRM、profile/vault、凭据采集规范化和回滚清单，避免在归因与限流都不成立时扩展攻击面。
