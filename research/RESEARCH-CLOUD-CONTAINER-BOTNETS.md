# RESEARCH-CLOUD-CONTAINER-BOTNETS — 2024–2026 云原生/容器僵尸网络、传播与持久化技术调研

- 调研角色：cloud-container-research（子代理）
- 调研对象：Atomic-Lab 仓库 `Y:\do\atomic-lab` 的静态源码与既有研究文档，以及公开威胁情报/官方文档
- 时间窗口：重点 2024–2026；Scarleteel（2023）、Hildegard（2021）、Doki（2020）等作为技术谱系回看
- 证据截止：本轮可见的公开资料；2026 年条目集中在 2026-06，属于仍在演化的情报，归因与细节需持续复核
- 范围约束：**只读静态阅读 + 公开资料整理 + 写这一份文档**。未启动任何容器/Kubernetes/云 API，未向任何主机发包，未执行利用或测试，未读取实验室 token/凭据
- 读者：Atomic-Lab 维护者、隔离靶场设计者、蓝队检测规则作者
- 配套文档：[RESEARCH-LINUX-VULNS.md](RESEARCH-LINUX-VULNS.md)、[RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md)、[../ANALYSIS.md](../ANALYSIS.md)

> 口径说明：本文把「已由一级厂商/官方文档证实」「由二手综述或仓库静态推断」分开写。家族名存在营销化混用（Kinsing/H2Miner、TeamTNT/Hildegard 等），表中按“活动/工具簇”而非司法意义上的组织归因处理。文中不复制活跃恶意域名、钱包、攻击命令或逐条 IOC；只保留防御所需的**技术类型**和**观测点**。

---

## 1. 执行摘要

### 1.1 十条结论

1. **最稳定的入口不是 0day，而是“本来就不该暴露的运维接口”**：无认证 Docker Engine API、无认证 Redis、匿名可达的 Kubernetes API、kubelet、YARN 等。2024-09 Datadog 记录的战役从暴露 Docker API 进入，再横向到 Docker Swarm、Kubernetes kubelet 与 SSH；2024-10 TeamTNT 的 “Docker Gatling Gun” 用恶意镜像、Swarm 与 Sliver 取代旧后门；2026-06 Wiz 记录的 Realm C2 战役则直接以托管 Kubernetes、Argo Workflows 与 Gogs 为中心。
2. **Docker API 滥用的核心不是某个 CVE，而是合法管理能力被当成攻击原语**：启动容器、绑定宿主根文件系统、host network、加入攻击者控制的 Swarm。容器只是“进入宿主的跳板”，真正的目标是宿主 root、云凭据与可租售算力。
3. **Kubernetes 侧的主线从“匿名 API + 挖矿”演进到“工作负载身份 + 节点逃逸 + 规模化横向”**：2024-06 Wiz 的 DERO 活动滥用匿名认证和非默认角色，用 Docker Hub 上的恶意镜像在多 namespace 部署；2026-06 Wiz 的战役窃取 ServiceAccount token，再经特权容器逃逸扩散到 300 多个节点。初始访问来源也从“配置错误”扩展到 Argo Workflows/Gogs 的一日漏洞。
4. **持久化越来越依赖编排器自身的“自愈”**：Deployment/ReplicaSet/DaemonSet/CronJob 会重建被删容器；镜像可重新拉取；账本（ledger）/控制器对象不删，只杀进程没有意义。传统宿主持久化仍然重要：cron、systemd、`authorized_keys`、`ld.so.preload` 在 2024 年 Datadog 样本里全部出现。
5. **真正决定逃逸成败的通常是配置与能力，不是内核 0day**：privileged、`hostPath: /`、挂载 `docker.sock`、host PID/network、`CAP_SYS_ADMIN`/`CAP_SYS_PTRACE` 足以让一个“普通”容器等价于宿主管理员。runc/内核漏洞是在这些边界收紧之后的补充路径。
6. **PwnKit、Dirty Pipe 不应被直接称为“容器逃逸”**：它们在容器内先拿到 root/改写受保护文件；只有再结合宿主挂载、共享运行时文件或后续内核原语，才跨越 namespace/cgroup 边界。把它们说成“一键逃逸”会误导检测与门控设计。CVE-2024-1086 这类需要 unprivileged user namespace + 特定内核配置的漏洞才更接近可由容器工作负载触发的宿主 LPE/逃逸面。
7. **供应链是云凭据进入攻击者手中的“旁路入口”**：2024-12 Ultralytics PyPI 被投毒版本部署 XMRig；2025-03 `tj-actions/changed-files` 标签被改写导致 CI 日志泄露密钥（CVE-2025-30066）；2025 年的 Shai-Hulud npm 蠕虫以窃取 token、自动发布包的方式自复制。它们主要感染开发者/CI 环境，不是 Docker/K8s 蠕虫，但可直接换来云控制面权限。
8. **云元数据 SSRF 仍是“从工作负载到云账号”的最短路径**：IMDSv1 只靠 GET 就返回临时凭据；ECS Task Metadata 端点位于链路本地地址，容器内 root 或被攻陷应用可读取任务角色凭据。防御必须把 IMDSv2 强制、hop limit、网络出站策略、工作负载最小权限和应用层 SSRF 防护叠起来，单点都不够。
9. **Aisuru/Kimwolf 与容器型挖矿蠕虫不是同一类威胁**：公开证据显示它们是超大规模 IoT/Android TV DDoS 僵尸网络，利用住宅代理/消费级设备与云上的 C2/中继基础设施；没有可靠一级报告称它们以 Docker API、kubelet 或容器逃逸作为主要感染链。云主机更多是**被滥用的基础设施与攻击目标**，不应硬塞进“云原生容器僵尸网络”家族表的主线。
10. **Atomic-Lab 的机会与风险都在 Docker/Redis 两个现有插件上**：Docker 插件已经能创建特权容器并接上 agent 投递白名单，但静态阅读发现一个关键生命周期问题——worker 投递后立即 `Executor.Close()` 强制删除容器，容器内 `nohup` 起来的 agent 也会随容器 cgroup 消失；要变成“宿主接管”，必须补宿主交接（`/host` 写入 + host namespace 启动 + 清理）而不仅是再加一个 CVE 插件。Kubernetes/kubelet/etcd/云元数据相关实现目前**完全缺失**。

### 1.2 对 Atomic-Lab 的三句话

- **已有**：`V-21-docker-api-unauthorized`（2375 明文 /version 识别 → 建特权容器 → docker exec → 上传/启动 agent）、`V-20-redis-unauthorized`（只做无害 SET/GET/DEL）、`V-22-redis-lua-sandbox`（CVE-2022-0543 → io.popen RCE）、宿主级 `internal/persist` 与云凭据文件采集（只读文件系统可见范围）。
- **缺失**：Kubernetes API/kubelet/etcd、Docker TLS 2376、Docker Swarm 滥用、Redis 通用持久化原语（cron/SSH key/写文件/主从复制）、云元数据 SSRF、容器/节点身份与架构探测、DaemonSet/CronJob 持久化、容器运行时检测规则。
- **优先**：先把 Docker 路径做成“可验证、可清理、能真正在宿主存活”的闭环（M 成本、高收益）；再补 kubelet 10250 的分层只读识别与显式受控 exec（M 成本、高收益、高风险），而不是先铺一堆低成熟度 CVE 插件。

---

## 2. 方法与证据等级

### 2.1 仓库静态阅读范围

- `internal/propagation/exploit/docker_api.go`、`docker_api_test.go`
- `internal/propagation/exploit/redis_unauth.go`、`redis_lua.go`、`types.go`、`registry.go`
- `cmd/propagator-worker/main.go`（投递白名单、`Close()` 调用）、`internal/propagation/artifact.go`（上传、sha256 校验、`nohup` 启动）
- `internal/persist/persist.go`、`shellinit.go`、`userunit.go`；`internal/agent/postexploit.go`
- `internal/stealer/stealer.go`；`internal/linuxvuln/catalog.go`
- `internal/evasion/probes_linux.go`；`internal/autopilot`、`cmd/propagator-worker/auto.go` 的默认端口
- 既有研究：[RESEARCH-LINUX-VULNS.md](RESEARCH-LINUX-VULNS.md) 的覆盖盘点、LPE/远程传播缺口；[RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md) 的插件框架与投递白名单；[../ANALYSIS.md](../ANALYSIS.md) 的组件总览

### 2.2 公开资料证据等级

| 等级 | 含义 | 本文例子 |
|---|---|---|
| A | 厂商一级威胁研究、事件报告，含时间、样本/遥测或可复核技术细节 | Wiz Threat Landscape 事件页；Datadog Security Labs；Aqua Nautilus；Sysdig TRT；Unit 42；Cloudflare Threat Intelligence |
| B | 官方产品/项目文档、CVE/NVD、CERT/CC、政府通告 | Kubernetes/AWS/Docker/Redis 文档；NVD；MITRE ATT&CK；DOJ 公告 |
| C | 二手媒体、安全厂商新闻稿转述、行业综述 | 媒体对 Aqua 报告的摘要；二手年度盘点；仅用于交叉印证，不单独支撑强归因 |

### 2.3 局限

1. 未对任何云账号、集群、容器运行时或镜像仓库做主动探测；所有“暴露规模/活跃度”均为引用公开报告，不是本环境测量。
2. 2026-06 的 Wiz 事件页只给出高层摘要（初始访问、工具、影响、横向规模），未逐条列出 CVE 编号；本文不复原其利用细节，也不把未点名的漏洞猜成确定事实。
3. “TeamPCP”“Aisuru/Keksec 关系”“Kinsing 的具体工具归属”等属于快速演化、厂商命名可能重叠的领域，本文显式标注低置信。
4. 仓库能力基于当前落盘源码；未运行动态测试，Docker 生命周期缺陷为静态推断，必须在隔离实验环境验证。

---

## 3. 威胁家族与活动谱系（2024–2026 视角）

### 3.1 总表

| 家族/活动 | 首次或主要活跃期 | 初始访问与传播 | 持久化/驻留 | 变现或目的 | 2024–2026 相关性（证据） |
|---|---|---|---|---|---|
| **TeamTNT** | 2019 起；2021 Kubernetes 高峰；2024 回归 | 暴露 Docker daemon、Docker Hub 恶意镜像、被控 Docker Swarm、云凭据；2021 曾扫 kubelet 10250 | 恶意容器、Swarm service、凭据采集、挖矿进程 | 门罗币挖矿、出租算力；2024 用 Sliver 增强 C2 | 高。Wiz/Aqua 2024-10-25 “Docker Gatling Gun”；Datadog 2024-09 样本与 TeamTNT 技术重叠但未最终归因 |
| **Kinsing / H2Miner 工具簇** | 2019 起，持续 | 暴露 Docker API、Redis、Kubernetes、Web 应用 RCE、云原生应用配置错误；2024 Aqua 记录 75+ 应用被利用 | 守护进程、rootkit/进程隐藏、竞争性清理、cron/服务；容器与宿主 | XMRig 挖矿为主，兼作初始访问载荷 | 高。Aqua 2024-05-06 报告称蜜罐日均被 Kinsing 命中 8 次（3–50 次/日）；2024 Datadog 样本采用同类技术 |
| **XMRig 挖矿团伙（伞形）** | 2017 起持续 | 并非单一组织；XMRig 是开源矿工，被 TeamTNT、Kinsing、Datadog 2024 战役等复用 | 二进制改名（如 `/var/tmp/dockerd`、`/usr/sbin/ps`）、`ld.so.preload` 隐藏、cron 守护 | 门罗币挖矿 | 高，但“XMRig 团伙”不是可归因家族；应按矿工/基础设施聚类 |
| **DERO 挖矿活动（未知团伙）** | 2023-03 起；2024-06 新变种 | 公网 Kubernetes API 开启匿名认证；`system:anonymous` 被授予非默认权限；Docker Hub 恶意镜像 | 多 namespace 部署伪装的 Deployment/Pod；挖矿进程；清理竞争者、篡改日志 | DERO 挖矿 | 高。Wiz 2024-06-07；镜像名伪装 `pause`、`k8s-device-plugin`、`pytorch-container` |
| **Scarleteel / Scarleteel 2.0** | 2023-02 披露；2.0 于 2023-07 | 面向互联网的容器应用（JupyterLab 等）→ AWS；ECS/Fargate、Kubernetes、Terraform | 创建后门用户/密钥、IAM 持久化、S3 数据窃取、挖矿 | 数据窃取 + 挖矿 | 中。虽非 2024 新活动，但为“从不安全容器到云账号接管”的经典蓝本（Sysdig 2023） |
| **Hildegard（TeamTNT 工具）** | 2021 | 暴露 kubelet 10250、Weave Scope 等；在集群内扩散 | 恶意 DaemonSet/容器、CronJob 反复拉起矿工、利用合法 API 维持 | 挖矿 | 技术谱系高，2024–2026 未单独确认新版本；Wiz 2026 的 “SA token + 特权逃逸 + 多节点”是其演进形态 |
| **WatchDog（中国企业相关挖矿僵尸网络）** | 2018–2019 起 | 历史报告：Redis、Hadoop YARN 等暴露服务与弱口令；Go 编写 | cron、替换/守护进程、竞争性清理 | 门罗币挖矿 | 低–中。2024–2026 未取得新的一级报告；“历史 Redis/Hadoop 利用模式”仍被 Outlaw/Kinsing 继承 |
| **Outlaw（Dota3/Shellbot）** | 2018 起，后续持续变种 | SSH 弱口令爆破、Redis 未授权、部分 Web RCE；下载器脚本 | SSH `authorized_keys`、cron、IRC/Perl 后门 | 门罗币挖矿 | 中。Antiy 2023 年度活跃挖矿盘点仍有；2024–2026 仅每年持续活跃迹象，无本文级新战役证据 |
| **Rocke（8220 团伙相关）** | 2018–2019 高峰 | Redis、Hadoop YARN、Web 应用/RCE 等；Linux 服务器 | rootkit、定时任务、进程/文件隐藏、守护 | 挖矿、植入后门 | 低。主要历史活动；2024–2026 未见新一级报告，但 8220 工具簇仍被提及；不作为当前主线 |
| **Keksec** | 2018 起 | DDoS/IRC/Go 恶意软件，Tsunami 变种，弱口令/IoT 路由器 | 后门进程、IRC/C2、持久化脚本 | DDoS-for-hire、挖矿等 | 中低（云原生）。历史上有云相关 DDoS 工具；2024–2026 无本文级 K8s/Docker 蠕虫证据。与 Aisuru 的关系仅二手线索，标为假设 |
| **BotenaGo** | 2021-11 披露，2022 变种 | Go 编写，面向路由器/NVR/DVR 等 IoT，30+ 漏洞利用链 | 设备内后门进程、下载执行 | 组建 IoT 僵尸网络 | 低（容器）。无可靠证据把它归类为 Docker/K8s 蠕虫；应归 IoT，与 [RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md) 相邻 |
| **Doki** | 2020-07 起 | 通过 ngrok 挖矿僵尸网络活动；面向云上 Docker 服务器 | Dogecoin 区块链 DGA 解析 C2；受控容器/进程 | 后门接入、构建/维持僵尸网络 | 低–中。MITRE ATT&CK S0600 记录平台含 Linux/Containers；是恶意镜像与 DGA 的早期代表，2024–2026 无新一级活动 |
| **“Samos”** | — | 未找到可靠云原生/容器僵尸网络报告 | — | — | **不成立/待澄清**。公开命中为 Windows 样本名、macOS “Shamos” 信息窃取器或 SamSam 勒索软件的误写；不应写入 Active 家族表 |
| **TeamPCP（PCPcat/ShellForce/DeadCatx3）** | 2025-12 起 | Flare/CSIRT.SK 称其蠕虫化滥用暴露 Docker API、Kubernetes、Redis 与 React2Shell 漏洞 | 分布式代理节点、扫描基础设施；容器/主机 | 代理出租、DDoS、数据窃取、勒索/挖矿 | 中–高（新且归因快速变化）。二级/行业博客，细节需持续复核；Wiz 2026-06 的 Realm 活动是否与其同源**未证实** |
| **Realm C2 关联活动（未知）** | 2026-06-13 至 06-23 | Argo Workflows 与 Gogs 漏洞拿初始访问；进入大型托管 K8s | 恶意工作负载；窃取 SA token；特权容器逃逸；横向 300+ 节点 | 挖矿 + 数据外泄 | 高。Wiz 2026-06-25 事件页；细节未全公开 |
| **Aisuru** | 2024 起，2025 高峰 | IoT 摄像头/路由器等消费设备；后续与住宅代理、Android TV 生态关联 | 设备侧 bot；C2/中继位于云基础设施 | 超大流量 DDoS、代理出租 | 高热度但**非容器蠕虫**。Cloudflare 2025 记录 29.7 Tbps、后续 31.4 Tbps 级 UDP 洪泛；DOJ 2026 公告称联合 disruption |
| **Kimwolf** | 2025–2026 | 非认证 Android TV 盒子，经住宅代理/loopback ADB 等暴露面招募（RIPE 研究） | 设备侧 bot；云上 C2/中继 | DDoS-for-hire + 住宅代理 | 高热度但**非容器蠕虫**。ThaiCERT 2026-01 称超 200 万台；与 Aisuru 共用基础设施生态 |
| **软件供应链活动（Shai-Hulud、tj-actions、Ultralytics PyPI）** | 2024-12、2025-03、2025-09/11 | 投毒包 `postinstall`、GitHub Actions 标签劫持、凭据回传 | 自动发布新恶意版本、窃取 npm/GitHub/云 token | 凭据窃取、进一步发布蠕虫、挖矿 | 高（相邻风险）。不是容器运行时蠕虫，但可直接获得集群/云管理凭据，形成“CI/CD → 云 → 容器”的链 |

### 3.2 家族之间的关键区别

- **TeamTNT 与 Hildegard**：Hildegard 是 TeamTNT 的工具/活动名，不是独立并列的“两大团伙”。2024 年的样本继承其 kubelet 扫描、进程隐藏、cron 守护等思路，但 Datadog 明确说没有发现与过去基础设施重叠，不能把所有相似样本都归给 TeamTNT。
- **Kinsing 与 H2Miner**：长期被厂商混用/并称；其特点是“机会主义 + 快速集成新漏洞 + 多应用面”，不是一个只攻 Kubernetes 的单点工具。2024 Aqua 报告的价值在于说明其应用面达 75+，并保持极高的蜜罐命中频率。
- **XMRig、Dero**：XMRig 是商品矿工，几乎每个挖矿战役都可替换使用；DERO 是另一种注重隐私的加密货币/矿工生态。把“XMRig 团伙”当作单一组织会破坏归因和检测。
- **Keksec、BotenaGo、Aisuru、Kimwolf**：都属于更宽的 DDoS/IoT 生态。它们的设备招募、住宅代理、反射/洪泛技术与容器逃逸是不同知识域；可共享云基础设施和 C2，但不应混写成同一入侵链。
- **“Samos”**：本轮没有可信公开报告支持其为云原生家族。建议后续遇到该词时要求提供原始样本哈希/报告，否则从家族统计中剔除。

### 3.3 时间线（只列可定位的公开节点）

| 时间 | 事件 | 意义 |
|---|---|---|
| 2023-02 | Sysdig 披露 Scarleteel | 容器应用 → AWS 凭据 → ECS/Fargate/K8s → 数据窃取与挖矿 |
| 2023-07 | Scarleteel 2.0 | Fargate、Kubernetes、Terraform、S3 的组合战法成熟 |
| 2024-01-31 | Wiz 披露 LeakyVessels：runc CVE-2024-21626 等 | 恶意镜像/可创建容器者可在 `runc run`/`exec` 场景触碰宿主文件系统 |
| 2024-05-06 | Aqua 发布 Kinsing 大报告 | 75+ 应用面；蜜罐日均 8 次命中；持续演化 |
| 2024-06-07 | Wiz 披露 DERO 2024 变种 | 匿名 K8s API + 非默认角色 + Docker Hub 恶意镜像，多 namespace 挖矿 |
| 2024-09-23 | Datadog 披露 Docker API → Swarm/K8s/SSH 挖矿战役 | 暴露 Docker API 成为“蠕虫式”云横向分发器；恶意 Swarm 作 C2；`ld.so.preload`、`authorized_keys` 加固后门 |
| 2024-10-25 | Aqua/Wiz 记录 TeamTNT Docker Gatling Gun | 恶意镜像 + Swarm + Sliver；从 Tsunami 升级 C2；被控算力对外出租 |
| 2024-12 | Ultralytics PyPI 8.3.41/42/45/46 被投毒 | 安装即执行 XMRig；供应链直达开发者主机/CI |
| 2025-03-14/15 | `tj-actions/changed-files` 标签被改写 | 泄露 CI secrets（CVE-2025-30066）；下游仓库的信任链风险 |
| 2025-03 | Wiz 披露 IngressNightmare（CVE-2025-1974 等） | ingress-nginx 控制面 RCE → 全集群 secrets；本文未验证其被大规模挖矿利用，但属于高价值暴露面 |
| 2025-09 起 | Shai-Hulud npm 蠕虫；11 月第二波 | 窃取 token、自动发布恶意版本；供应链蠕虫化 |
| 2025-12 | TeamPCP 活动被记录 | 暴露 Docker API/K8s/Redis/React2Shell；从挖矿扩展到代理、勒索与数据外泄（证据等级 C/B） |
| 2026-01-16 | ThaiCERT 转发 Kimwolf 超 200 万 Android TV 感染 | IoT DDoS 生态持续放大；与容器攻击面不同 |
| 2026-06-25 | Wiz 披露 Realm C2 关联 K8s 挖矿战役 | Argo Workflows + Gogs 初始访问；SA token；特权容器逃逸；300+ 节点；数千 Linux 主机受影响 |

---

## 4. 初始访问与传播技术矩阵

### 4.1 暴露服务面

| 技术/入口 | 典型端口/协议 | 需要的错误配置或前提 | 实际能力 | 2024–2026 证据 | 防御要点 |
|---|---|---|---|---|---|
| Docker Engine API 明文未认证 | 2375/tcp HTTP | `dockerd -H tcp://...:2375` 无 TLS/认证，对不可信网络开放 | 列容器/镜像、创建特权容器、挂宿主根、exec、拉镜像、管网络/卷 | Datadog 2024-09；Wiz/Aqua TeamTNT 2024-10；2025-12 TeamPCP 报道 | 永不裸露 2375；需要远程管理时走 mTLS（2376）+ 客户端证书校验 + 网络白名单；审计 daemon 配置 |
| Docker API TLS 但无客户端认证 | 2376/tcp HTTPS | 仅服务器证书，未 `--tlsverify` 或客户端 cert 泄露 | 同上的管理能力 | 常见误配；Datadog 样本将 2376 与 2375 一并扫描 | 强制双向 TLS；证书短周期；禁用默认 `docker` group 等价 root 的授权；API 前加认证代理 |
| Docker Swarm 管理面 | 2377/tcp、7946/udp、4789/udp | join token 泄露；节点误加入攻击者 Swarm；管理端口暴露 | 把受害节点加入攻击者 Swarm；用 service 全集群调度容器、做 C2 | Wiz TeamTNT 2024-10；Datadog 2024-09（强制离群后加入攻击者 Swarm） | 保护/轮换 join token；限制 2377/7946/4789 仅集群节点；监控 `swarm leave/join` 与未知 manager；不要将管理面暴露到公网 |
| Docker Hub/Registry 恶意镜像 | HTTPS/443 | 使用可变 tag、来路不明镜像、无签名校验；daemon 可出网 | 拉取即执行恶意 entrypoint；镜像内凭证/后门；隐蔽命名伪装合法组件 | Wiz DERO 2024（`pause` 等）；Datadog 2024（`nmlmweb3/upspin`、`xululol/unminerxmr`）；TeamTNT 2024 | 仅允许可信 registry；digest 固定；签名验证与准入；扫描历史层；禁止 `latest`；限制 daemon 出网；监控新出现的外部镜像拉取 |
| Redis 未授权/弱口令 | 6379/tcp RESP | `protected-mode no`、无 `requirepass`、ACL 弱、错误绑定 0.0.0.0、无防火墙 | 任意读写 key、配置修改、写文件（按权限/路径）、主从复制、模块加载、Lua 沙箱（旧包） | 长期主流挖矿入口；Kinsing/Outlaw/WatchDog 历史；2024 Aqua 75+ 应用统计的基座之一 | 强 ACL/ACL 选择器；禁止公网；`protected-mode yes`；重命名/禁用 `CONFIG`、`MODULE`、`SLAVEOF/REPLICAOF`、`EVAL` 等高风险命令；低权限用户运行；只读文件系统/最小挂载 |
| Kubernetes API Server 匿名访问 | 6443/tcp HTTPS（个别旧部署 8080 非安全端口） | `--anonymous-auth=true` 且 `system:anonymous`/`system:unauthenticated` 绑定非默认角色，或错误 RBAC | 列举/创建 Pod、Deployment、DaemonSet、Secret 等；取决于 RBAC | Wiz DERO 2024-06；RBAC 错误配置是 2026 战役重要背景 | 关闭匿名认证（或确保仅健康检查路径）；`system:authenticated` 之外无绑定；审计 ClusterRoleBinding；最小权限；API 不暴露公网，必要时经 VPN/jump host |
| kubelet API（写/读） | 10250/tcp HTTPS；旧只读端口 10255/tcp HTTP（已弃用） | 匿名认证/AlwaysAllow 授权；kubelet 被错误暴露到高风险网段；持有可访问 kubelet 的网络位置 | `/runningpods/` 枚举；`/run/`、`/exec/`、`/logs/` 等对容器/Pod 操作；可能接管节点上工作负载 | Datadog 2024-09 的 `kube.lateral.sh` 扫描 10250，枚举 `/runningpods/` 并 POST `/run/...`；Wiz 2026 的节点横向 | `authentication.anonymous.enabled=false`；`authorization.mode=Webhook`；防火墙禁止工作负载网段访问节点 10250；关闭 10255；审计 `nodes/proxy`、`nodes/exec` 等 RBAC |
| etcd 客户端/对等端口 | 2379/tcp、2380/tcp | 无认证或无 mTLS；证书/密钥泄露；被允许访问节点内网 | 读写全部集群状态：Secrets、SA token、RBAC、工作负载；绕过 API Server 审计/准入 | 长期高危暴露面；2024–2026 未见统一的大规模“纯 etcd 挖矿”一级报告，但它是 RBAC 绕过与凭据窃取的高价值面 | 仅 API Server/备份系统可连；mTLS + 短周期证书；etcd 独立网络/主机；加密 Secrets；禁止公网与 Pod 网段直连；监控对 2379 的非 API Server 访问 |
| Kubernetes Dashboard | 通常 443/8443；`kubectl proxy` 8001 本地 | 匿名/跳过登录、弱 token、暴露到公网、给 SA 过高权限 | 通过 UI 的同等 API 权限操作集群/读取日志 | 历史攻击面；本轮 2024–2026 新活动未以 Dashboard 为主线（不虚报为热点） | 禁用匿名/skip-login；前置 SSO/OIDC + 网络访问控制；最小 SA；不用时关闭；升级 |
| Argo CD / Argo Workflows | 443/HTTPS；Workflows UI 常见 2746；gRPC/HTTP 端口依部署 | 默认/弱口令、匿名访问、未修补漏洞、CI 凭据泄漏、工作流模板可被低权用户实例化 | 集群内创建 Pod/工作流；挂载 SA token/Secret；执行任意镜像 → 集群权限 | Wiz 2026-06：Argo Workflows 与 Gogs 被用于初始访问（未公开逐条 CVE） | 只经 SSO 与私有网络；升级到修复版本；限制 WorkflowTemplate 创建/执行；工作流 ServiceAccount 最小权限；隔离构建命名空间；审计创建工作流/Secret 读取 |
| Gogs/自建 Git 服务 | 3000/tcp 常见（可反代 443） | 未修补的命令注入（Rapid7 2025 指出 Gogs 参数注入未修复分支）、弱口令、公开注册 | 在 Git 宿主执行命令 → 窃取部署密钥/CI 凭据/集群 token | Wiz 2026-06 引用了 Rapid7 的 Gogs 研究作为背景 | 不暴露公网/要求 VPN；最小化仓库 runner 权限；隔离 Secrets；升级/迁移到受支持版本；审计异常仓库/脚本改动 |
| Hadoop YARN ResourceManager REST | 8088/HTTP UI、8030/8032 等 RPC；NodeManager 8042 等 | 未启用 Kerberos/认证，Rest API 可提交应用，或误信内网 | 提交自定义 ApplicationMaster/命令 → 集群节点任意代码执行 | 历史挖矿主力（WatchDog/Outlaw/Rocke 等）；Kinsing 2024 被行业摘要列为覆盖 Hadoop；本轮未独立验证新样本 | 启用 Kerberos/Ranger；禁止公网；REST 前置认证代理；限制哪些用户可提交应用；网络隔离；监控异常应用提交 |
| Apache Spark Master/Worker | 7077/tcp RPC、8080/8081 UI 常见 | 未认证集群、ACL 未开启、旧版本 RCE（如 CVE-2022-33891） | 提交任务/执行代码；读环境变量与凭据 | 长期被挖矿利用的类 Hadoop 面；2024–2026 重大新战役未单独核实 | 开启 Spark ACL/认证、网络隔离、不使用 root 运行、升级；应用提交权限最小化 |
| SaltStack Master | 4505/tcp（pub）、4506/tcp（ret） | 旧版 Salt 认证绕过/任意文件读（CVE-2020-11651/11652 等） | 向 minion 下发命令 → 大范围主机控制 | 2020 年以来经典云运维控制面 RCE；本轮未见 2024–2026 新大规模活动证据 | 升级 Salt；限制 4505/4506 到管理网；minion 密钥保护；最小权限执行模块；审计命令下发 |
| Log4Shell / Spring4Shell 等 Java Web RCE | 80/443/8080/8443 等 | 旧 Log4j2（CVE-2021-44228）、Spring/Spring Framework 特定版本（CVE-2022-22965）暴露 | 容器化 Java 应用内 RCE → 窃取云凭据/横向 → 挖矿 | Log4Shell 是 Kinsing 等挖矿家族的已知入口之一；Spring4Shell 有公开链但本轮未核实其被哪个云挖矿家族规模化使用 | 版本/补丁与 WAF 规则；应用容器降权；禁止工作负载访问 IMDSv1；secrets 不注入环境变量；出网白名单 |
| 容器/工作负载 SSRF → 云元数据 | 应用 HTTP 端口；目标为链路本地 169.254.169.254 等 | 应用可发起任意 URL 请求、无出站白名单；IMDSv1/未限制 hop limit；ECS 任务角色可读 | 窃取实例/任务角色临时凭据 → 云 API 持久化/数据窃取/挖矿 | TeamTNT、Scarleteel 等战役的共性手法；云厂商文档与 2025 AWS 安全通告持续强调 | 强制 IMDSv2；hop limit=1；工作负载网络策略禁止访问元数据；应用层 allowlist/禁用重定向；短时角色与最小权限；GuardDuty/云审计告警 |

### 4.2 为什么这些入口在 2024–2026 仍然有效

- **运维便利性冲突**：CI、监控、备份、本地开发都可能需要 Docker/K8s API；一旦临时开放忘记关闭，扫描器在数分钟内就能发现。Datadog 明确描述了攻击者在被控节点上安装 masscan/zgrab 后再扫描其他节点，形成“被控主机自己找下一个目标”的蠕虫式循环。
- **错误配置不等于低危**：Docker API 的管理能力天然等价于宿主 root；kubelet `run/exec` 是设计上的容器管理能力；etcd 是集群的“明文账本”。这些不是需要 0day 的漏洞，而是身份认证与网络边界缺失。
- **编排器把一次成功放大为 N 次**：拿到一个 kubelet/API/节点后，攻击者可通过 DaemonSet 或 kubelet `/run` 在所有节点执行同一镜像；2026 Wiz 的 300+ 节点就是“工作负载身份 + 特权逃逸”的规模化版本。

---

## 5. 容器逃逸与宿主接管

### 5.1 机制总表

| 机制 | 最小前提 | 逃逸/接管效果 | 是否 0day | 主要检测信号 | 主要缓解 |
|---|---|---|---|---|---|
| privileged 容器 | 创建容器时 `--privileged` 或 K8s `securityContext.privileged=true`；恶意镜像/被控编排权限 | 获得全部 capability、可访问宿主设备/内核接口；配合挂载或 `nsenter` 直接接管宿主 | 否 | Pod Security/准入拒绝 privileged；审计谁可创建；运行时观察新增特权容器 | 禁止特权容器；Pod Security Admission `restricted`；Kyverno/Gatekeeper 策略；将特权工作负载隔离到专用节点/集群 |
| `hostPath` 挂载宿主根/敏感目录 | Pod/容器可挂 `/`、`/etc`、`/var/run/docker.sock`、`/proc` 等 | 读写宿主文件、写 cron/systemd/`authorized_keys`、创建/删除文件；挂 runc/容器运行时二进制可变 root | 否 | 准入策略阻断 hostPath；审计 Pod spec；运行时 mount 事件 | 禁止 hostPath（至少禁止 `/`、`/etc`、`/var`、`/proc`、`/sys`、`/dev`、socket）；必要时只读 + 细粒度路径；Pod Security |
| 挂载 `docker.sock` | 容器内可访问 `/var/run/docker.sock` 或 TCP Docker API | 通过 Docker API 创建挂载宿主根的特权容器，等同宿主 root | 否 | 运行时检测打开/连接 docker.sock；准入扫描 volume；Daemon 配置审计 | 不要把 socket 挂进业务容器；需要时用受控代理（只暴露受限操作）；dind 隔离；Docker rootless；API 鉴权 |
| host PID / host IPC / host network | `hostPID`、`hostIPC`、`hostNetwork`；或对应 `nsenter` 能力 | hostPID + `CAP_SYS_PTRACE` 可注入/读取宿主进程；hostNetwork 可访问节点本地服务/元数据；hostIPC 共享敏感 IPC | 否 | 准入阻断 host namespaces；运行时观察 `setns`；审计 Pod spec | 默认禁止 host namespaces；确需时专用节点+最小化；禁 `CAP_SYS_PTRACE`；网络策略 |
| `CAP_SYS_ADMIN` / `CAP_SYS_PTRACE` 等 capability | 容器被授予额外 capabilities；root 用户 | `CAP_SYS_ADMIN` 可挂载 cgroup、访问大量内核接口；`CAP_SYS_PTRACE` 可追踪宿主进程（配合 hostPID/user ns）；`CAP_NET_ADMIN` 可改网络 | 否 | 运行时 capability 清单、`capset`/`prctl` 事件；准入 drop all | `drop: ALL`，只加必需项；`allowPrivilegeEscalation=false`；禁 hostPID；seccomp/AppArmor/SELinux |
| cgroup v1 `release_agent` 逃逸 | cgroup v1 可写 + `CAP_SYS_ADMIN`（部分场景 userns 也可触发旧变体）；常见于旧内核/旧 Docker | 修改 release_agent 指向宿主可执行路径并触发，内核以 root 执行 → 宿主命令执行 | 依赖配置/旧 CVE（如 CVE-2022-0492 场景） | 检测 `/sys/fs/cgroup/.../release_agent` 写入、挂载 cgroup；内核/运行时版本审计 | 使用 cgroup v2；禁用 unprivileged userns；不打 `CAP_SYS_ADMIN`；升级内核/容器运行时；seccomp 限制 |
| `core_pattern` / `/proc/sys/kernel/core_pattern` | 能写宿主 `/proc/sys/kernel/core_pattern`（通常要特权/宿主 proc 挂载） | 指定管道处理程序，在进程 core dump 时以宿主 root 执行命令 | 否 | 检测对 `/proc/sys/kernel/core_pattern` 写入、`core_pattern` 变更 | 容器不挂载宿主 `/proc/sys`；只读；限制特权；host 审计规则 |
| `/proc/sysrq-trigger` | 能写宿主 `/proc/sysrq-trigger` | 触发内核 SysRq 动作：崩溃、重启、杀进程、同步等；可造成拒绝服务/重启后持久化生效 | 否 | 写 `sysrq-trigger` 审计/监控 | 禁宿主 proc 写挂载；只读；限制特权；内核 `kernel.sysrq` 最小化 |
| runc / BuildKit 容器逃逸 CVE | 可控容器镜像/能触发 `runc run`、`exec`；或构建即运行场景 | **CVE-2024-21626**：内部文件描述符泄漏，新建容器/exec 的工作目录可能落到宿主文件系统；BuildKit 系列可导致宿主文件读/写、构建权限逃逸 | 是（已知 CVE） | 运行时版本；检测容器进程 cwd/打开文件位于宿主路径；镜像构建异常 | 升级 runc（修复版 1.1.12+）、Docker（如 25.0.2+）与 BuildKit；准入只允许签名/可信镜像；构建与运行隔离；不要用不可信 Dockerfile |
| 内核 LPE：Dirty Pipe（CVE-2022-0847） | Linux 5.8+ 受影响内核；可 `splice` 写 page cache；有 setuid/可写目标 | **容器内 root 或文件改写**；可改只读 SUID 二进制，但跨 namespace 仍需额外条件（宿主共享文件/共享运行时） | 是 | 内核版本；检测 SUID 文件内容/缓存异常、进程提权 | 升级内核；最小权限；只读根文件系统；seccomp；勿把宿主运行时文件暴露给容器 |
| 用户态 LPE：PwnKit（CVE-2021-4034） | 容器镜像内有 setuid `pkexec`（polkit）且版本未修复；以普通用户在容器内执行 | 在**容器内**拿到 root；若容器本就 root/有宿主挂载，则进一步提升为宿主风险；单独不穿越 namespace | 是 | 镜像内有 pkexec 且版本脆弱；检测 `GCONV_PATH` 环境变量、gconv 模块加载异常 | 更新 polkit；镜像最小化（不需要 polkit 就不安装）；非 root 运行；seccomp；镜像扫描 |
| 内核 LPE：CVE-2024-1086 | nf_tables double-free/UAF；需要 unprivileged user namespace + vulnerable kernel（仓库记录内核范围） | 本地提权到 root；在允许 unprivileged userns 的容器运行时里可由工作负载触发，进而可逃逸/接管宿主 | 是 | 内核版本与 userns 配置；检测 netfilter 异常/利用特征 | 升级内核；禁用 unprivileged userns（若业务允许）；seccomp/AppArmor；节点隔离；仓库 metadata 已覆盖但缺少 harness |
| Kubernetes RBAC 过宽 | 用户可以 `create pods/daemonsets`、`escalate/bind/impersonate`、读 Secrets、`nodes/proxy`、`pods/exec`、创建 SA token | 创建特权 Pod/DaemonSet → 节点 root；读取 secrets/token → 集群管理；模拟 cluster-admin | 否 | K8s 审计日志：create pods/daemonsets、rolebinding、token、secrets list/get、exec | 最小权限；禁止 cluster-admin 给应用 SA；限制 `create pods`/`daemonsets`；准入拦截危险挂载；审计 RBAC 变更；`automountServiceAccountToken=false` 默认 |
| ServiceAccount token 泄露 | 长生命周期 SA token Secret、Pod 内 `/var/run/secrets/.../token` 被读、环境变量 token、CI 日志泄漏 | 用工作负载身份访问 API；若 SA 权限高则创建更多工作负载/读 secrets/横向 | 否 | 审计 token 使用来源 IP/UA、异常 `TokenRequest`、Secret 列表访问 | 使用 projected bound tokens（短时、受众限定）；禁用不可变长 token；K8s 1.30+ 相关旧行为调整；SA 最小权限；读取 token 的进程告警 |
| 节点 kubelet exec/run | kubelet 10250 可达且匿名/AlwaysAllow；或持有高权 RBAC `nodes/proxy` | 在目标节点任意容器/Pod 执行命令；投放矿工/后门；横向节点 | 否 | kubelet audit 日志（需开启）；检测 `/run/`、`/exec/` 非正常来源；审计 RBAC | kubelet authn/authz 关闭匿名、Webhook；网络隔离；关闭只读 10255；移除 `nodes/proxy` 给非系统组件 |

### 5.2 三条典型接管链（防御分析，不是利用步骤）

**链 A — Docker API 到宿主 root（配置型）**
1. 公网 2375 无认证 → `/version` 指纹（也可能是 2376 但无客户端 cert）。
2. 创建恶意容器：挂宿主根到容器内、host network、privileged、指定镜像（Docker Hub 恶意或本地已有）。
3. 用 exec 或容器启动入口执行；可写宿主 cron/systemd/`authorized_keys`/`/etc/ld.so.preload`，或 `chroot /host`/`nsenter`。
4. 持久化不依赖脆弱容器本身：宿主层 cron/systemd/SSH key 或再次通过 Docker API 创建新容器；被控节点加入攻击者 Swarm 形成 C2/调度面。
5. 观测点：Docker daemon 审计、异常 `POST /containers/create`（Binds `/`、Privileged、NetworkMode host）、新容器来源镜像、exec 来源、宿主 `/etc/ld.so.preload`/cron/authorized_keys 变更、Swarm join/leave。

**链 B — 暴露 kubelet 到集群横向（配置型）**
1. 攻击者在被控容器/节点内运行 masscan/zgrab 找内网 10250；访问 `/runningpods/` 或 `/pods` 获取 namespace/pod/container。
2. 对 `/run/<ns>/<pod>/<container>` 或 `/exec/...` 发送命令，投递下载器/矿工，或替换工作负载行为。
3. 在容器内读取 SA token、环境变量、云凭据文件；按 RBAC 权限调用 API 创建 DaemonSet/CronJob/Secret。
4. 节点间横向：节点 IP、Service DNS、kubelet、etcd、10250/2379 等；2026 Wiz 的战役用 SA token + 特权容器逃逸在 300+ 节点扩散。
5. 观测点：kubelet 审计、`/runningpods` 高频访问、`/run`/`/exec` POST、容器内 masscan、异常出站到矿池、API 创建特权工作负载/读 Secret、SA token 被非预期来源使用。

**链 C — 恶意镜像/供应链到云账号（配置 + 漏洞混合）**
1. 投毒 PyPI/npm/Docker Hub 或劫持 CI 标签；开发机/CI 安装即执行；窃取云/registry/GitHub token。
2. 用 token 推恶意镜像或在目标集群创建工作负载；利用 CVE-2024-21626 类运行时漏洞或 privileged/hostPath 从 Pod 逃逸。
3. 读 IMDS/ECS 任务凭据（或利用过宽 node role）→ 列举 S3/Secrets/IAM → 创建后门用户/密钥、挖矿、数据外泄。
4. 持久化：在 CI/CD 中重新发布恶意版本、在集群中保留 DaemonSet/CronJob、在云账号中保留 IAM 用户/角色信任。
5. 观测点：依赖安装脚本外联、CI 日志中的 masked secret 失效、异常包版本/发布者、云端 CreateUser/CreateAccessKey/AttachRolePolicy、IMDS 访问、异常 S3 读取。

### 5.3 对几个常见误解的纠正

- **“privileged 才能逃逸”**：错。挂载 `docker.sock`、`hostPath: /` 的普通容器同样可以；内核漏洞有时不需要 privileged，只需 userns/特定配置。防御要覆盖多个边界。
- **“PwnKit 是容器逃逸 CVE”**：不准确。PwnKit 是本地提权（容器内普通用户 → 容器内 root）；它不会自动改变 mount/pid/cgroup namespace。把它和宿主挂载/特权配置组合时风险更高，但检测/修复的重点是**镜像内 pkexec**，不是把它当作 kernel escape。
- **“Dirty Pipe 可直接逃逸”**：Dirty Pipe 是内核页缓存写；典型利用是覆盖只读文件/提权。是否变成宿主逃逸取决于目标文件是否属于宿主共享路径、运行时是否在随后以 root 执行，以及是否还有其他原语。配套 [RESEARCH-LINUX-VULNS.md](RESEARCH-LINUX-VULNS.md) 已把 exploit 成熟度与适用内核单列。
- **“看到 10250 就 vulnerable”**：10250 常返回 401/403 给匿名请求；必须区分“端口开放”“匿名可列/可 exec”“持有合法 token 但权限过大”。原子实验室的插件也必须按同样分层，避免把 401 误报为可接管。
- **“CVE-2024-1086 所有容器都能逃逸”**：需要 vulnerable kernel 与 unprivileged user namespace 等条件；受管 Kubernetes 的节点内核与运行时配置差异很大，应按节点实际内核/配置门控，不能以镜像版本推断。

---

## 6. 容器内持久化、自愈与横向

### 6.1 持久化层级

| 层级 | 手法 | 是否随容器重建消失 | 观测/清除要点 |
|---|---|---|---|
| 容器进程 | 恶意 entrypoint/CMD、init 脚本、`nohup`、守护进程 | 是（容器删除/重建即失） | 看实际启动命令与镜像 entrypoint；不能只杀进程，需删除控制器或替换镜像 |
| 容器文件系统 | 写 `/tmp`、`/var/tmp`、`/dev/shm`、修改二进制/SO、`/etc/ld.so.preload` | 是（除非临时卷） | 只读 rootfs、noexec `/tmp`；检测 preload 写入；镜像重拉 |
| Pod/工作负载对象 | 恶意 Deployment/StatefulSet/Job/CronJob/DaemonSet；sidecar/initContainer | 对象存在时由控制器自愈 | 先删控制器（暂停/缩容/删除 ownerReferences），再清 Pod/镜像；审计谁创建 |
| 节点层 | 写宿主 `/etc/cron*`、systemd unit、`authorized_keys`、`/etc/ld.so.preload`、`chattr +ai` 锁定 | 不随 Pod 重建；节点重装或快照恢复才清 | 文件完整性监控、eBPF 写事件、`chattr` 异常、SSH key/cron 审计、节点重建 |
| 镜像/Registry | 篡改 tag、推送带后门层、覆盖入口、依赖投毒 | 每次拉取/重建都回来 | digest 固定、签名、Registry 审计、CI 最小权限、软件供应链证明 |
| 云控制面 | 后门 IAM 用户/密钥、角色信任策略、SA token、Webhook | 不随工作负载删除消失 | 云审计（CloudTrail 等）、IAM 定期盘点、禁用日志/修改信任的策略告警 |
| Docker Swarm | 被控节点加入攻击者 Swarm；恶意 service 持续调度 | 节点恢复前持续 | 监控 `swarm join/leave`、未知 manager、异常 service；重置节点并轮换 token |
| CI/CD | 恶意包版本自动发布；Actions workflow 被改写；runner 常驻 | 除非撤包/改锁文件/清理 runner | 依赖锁定、发布者/版本审计、OIDC 短时凭据、runner 隔离重建 |

### 6.2 自愈为何有利于攻击者

- **Kubernetes 的期望状态模型**：Deployment/ReplicaSet/DaemonSet 会不断把实际状态拉回期望状态；只删恶意 Pod，控制器会重建；只禁止某镜像 tag，旧缓存可能继续运行。清除顺序应是：隔离节点/暂停调度 → 删除恶意控制器与相关对象（含 CronJob 的 Job 历史）→ 替换镜像/工作负载 → 轮换凭据 → 再恢复。
- **DaemonSet 是最强形态**：每个节点一个 Pod，天然扩散到新加入节点；若攻击者拥有创建 DaemonSet 的权限（或能通过 kubelet/云 API 修改节点），可以在数分钟内覆盖全集群。2026 Wiz 的战役用特权容器逃逸 + SA token 扩散到 300+ 节点，说明节点级根权限与集群级身份可以互相放大。
- **CronJob 是隐蔽形态**：周期性重新下载/启动矿工，任务名可伪装备份/监控；删除当前恶意进程后仍会回来。检查 `lastScheduleTime`、Job 历史、镜像来源、挂载与 SA 权限。
- **Docker Swarm 的调度便利**：被控节点加入攻击者 Swarm 后，攻击者不需要在每台机器上人工操作，service 重建/滚动更新即完成再次投递。Datadog 记录攻击者先 `swarm leave --force` 再 `swarm join` 到其管理节点；Wiz 记录 TeamTNT 把受害节点 append 到恶意 Swarm 并出租算力。

### 6.3 集群内横向的可见面

- **节点内消费的元数据/凭据**：SA token、Projected volume、环境变量 secrets、云实例角色（IMDS）、ECS Task Metadata、镜像 pull secrets、Docker config、npm/PyPI token、SSH 私钥、kubeconfig。2024 Datadog 样本明确枚举 `.kube`、`.aws`、`.docker`、`.ssh` 及 Codespaces 路径（见 §8 仓库对照，stealer 只读文件逻辑与之相似）。
- **网络服务**：kubelet 10250、etcd 2379、Kube API 6443、节点暴露的 Docker 2375/2376、Docker Swarm 2377、Service DNS、Redis 6379、监控/日志/CI 服务。内部服务常误以为“内网可信”，但被控 Pod 正在内网里。
- **身份链**：工作负载 SA token → 读 secrets → 拿到云角色/其他服务凭据 → 跨集群/跨云账号。只查 Pod 不查 IAM/SA 权限会漏后半段。

---

## 7. 软件供应链、云凭据与元数据

### 7.1 恶意包与 CI/CD 滥用

- **Ultralytics PyPI（2024-12）**：8.3.41、8.3.42、8.3.45、8.3.46 等版本被投毒，安装时部署 XMRig。公开记录显示是 GitHub Actions 发布流程被滥用/利用，后发布修复版。对容器团队的启示：基础镜像/构建阶段 `pip install` 同样会执行恶意 setup，构建机与 CI 凭据是高价值目标。
- **tj-actions/changed-files（2025-03）**：CVE-2025-30066，标签 v1–v45.0.7 在 2025-03-14/15 被改写指向恶意提交，攻击者可读取 Actions 日志中的 secrets。即使自己的仓库没有恶意代码，也可能因引用可变 tag 而泄露云/GitHub token。防御：所有第三方 Action 固定完整 commit SHA；不把敏感 secrets 放入 PR 可触发的 workflow；最小 `GITHUB_TOKEN` 权限；OIDC 替代长期云密钥。
- **Shai-Hulud（2025-09 起；11 月第二波）**：MITRE 将其列为通过代码仓库/npm 包传播的供应链蠕虫，利用 CI/CD 依赖与自动发布扩散，窃取云/npm/GitHub 凭据。防御重点不是单个包黑名单，而是：npm `postinstall` 执行面、token 最小权限与短周期、发布需要人工/受保护环境审批、lockfile 与 integrity、私有 registry 代理、构建与生产凭据隔离、异常发布自动暂停。
- **和容器的关系**：这些活动的主要受害面是开发工作站、CI runner、包发布系统；但它们窃取的凭据可直接推送镜像、修改 K8s RBAC/工作负载或创建云资源。因此报告把其列为“容器/云僵尸网络的相邻初始访问”，而不是把它们误称为容器逃逸。

### 7.2 IMDS/ECS metadata 风险与防御

| 平台/端点（防御背景） | 访问机制 | 典型滥用 | 推荐防御 |
|---|---|---|---|
| AWS EC2 IMDS：`169.254.169.254` | IMDSv1 GET 直接返回角色凭据；IMDSv2 需 PUT 获取 hop-limited token | SSRF/容器内读取 → 获取实例角色 STS 凭据 → 枚举/创建 IAM、S3 等 | 账户/实例默认强制 IMDSv2（`HttpTokens=required`）；`HttpPutResponseHopLimit=1`（容器通常需额外网络路径，应实测业务）；最小化实例角色；GuardDuty 告警；工作负载禁止出站到链路本地 |
| AWS ECS Task Metadata / Task IAM role：通常 `169.254.170.2`，由 `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`/`FULL_URI` 指示 | 任务内网络命名空间可 GET 元数据/凭据；任务角色临时凭据 | 被攻陷应用/容器 root 读任务凭据 → 访问 S3/ECS 等 | 任务角色最小权限、按任务隔离角色；限制容器出站；不要把高权角色给不可信任务；应用层 SSRF 防护；监控异常凭据使用。注意 Fargate 端点无法简单用安全组阻断，需靠任务边界与应用最小权限 |
| GCP metadata：`metadata.google.internal` / `169.254.169.254` | 需 `Metadata-Flavor: Google` 头；服务帐号 token/属性 | SSRF 若可控头/重定向可能读 token；应用内直读 | 关闭/限制服务帐号 scope；Workload Identity Federation 短时 token；metadata concealment/网络策略；应用 allowlist |
| Azure IMDS：`169.254.169.254` | 需 `Metadata: true` 头；托管身份 token | 应用 SSRF/容器读取 → 托管身份权限 | 托管身份最小 RBAC；网络出站限制；Azure Defender for Cloud/Defender for Containers 告警；应用 SSRF 防护 |
| 通用 SSRF 入口 | 任意 URL 抓取、图片/文件导入、Webhook、模板渲染、PDF 生成、代理功能 | 访问链路本地/内网管理端口/云元数据；读文件或内部 API | 协议限 http/https；解析后 IP allowlist/denylist（含 IPv6、重定向、DNS rebinding）；禁止跟随重定向或逐跳重校验；专用 egress 代理；元数据网络隔离；不使用可被用户控制的 Host 头 |

**对 Atomic-Lab 的启示**：仓库的 cloud credential 采集是基于本地文件/环境变量（例如 `.aws/credentials`、`.docker/config.json`、`.kube/config`），没有主动访问 IMDS/ECS 端点。这不是“缺少一个 exploit”，而是缺少一种**受限、可观测、可 mock 的探测能力**；实现时应默认只读且不落盘真实凭据，测试用回环 mock，真实云端点仅在明确授权的实验 VPC/VM 中验证。检测侧则应对任何从容器到 `169.254.169.254`/`169.254.170.2` 的非预期请求告警。

---

## 8. Atomic-Lab 现有能力矩阵（静态阅读结果）

### 8.1 相关实现逐项盘点

| 能力/文件 | 现有行为（源码事实） | 覆盖评价 | 局限/缺口 |
|---|---|---|---|
| [docker_api.go](../internal/propagation/exploit/docker_api.go) `V-21-docker-api-unauthorized` | 仅 `http://host:2375`；GET `/version` 解析 `Version/ApiVersion`；401/403 视为需认证；Check 需置信度 ≥0.8；Exploit 创建并启动容器：`Image` 可配（默认 `alpine:3.19`）、`Binds:["/:/host"]`、`Privileged:true`、`NetworkMode:"host"`；返回 `DockerExecutor` | **已有真实执行原语**；框架、Executor、mock 测试完整；是当前云容器方向最成熟资产 | 不支持 2376/TLS、客户端证书、API 版本前缀/自定义 socket；只认 `/version` 200，易被其他服务/代理误报；不检查本地镜像是否存在；不检查容器内 `/bin/sh`/`base64`/`chmod`/`sha256sum`/`nohup`；不校验出口/目标是否 Docker；`Tty:true` + 单次 inspect 有竞态；`Cleanup()` no-op；**未实现宿主持久化交接** |
| [redis_unauth.go](../internal/propagation/exploit/redis_unauth.go) `V-20-redis-unauthorized` | PING + INFO(server)，无 NOAUTH 才 vulnerable；Exploit 只做随机 key 的 SET/GET/DEL；返回 `RedisExecutor` 可发送空白分隔的 Redis 命令；`Upload` 不支持；`Kind()=="redis"` 不在投递白名单 | 合格的**未授权发现器 + 安全写原语验证**；元数据/测试清楚 | 不能写文件/SSH key/cron/webshell；不支持复制/模块加载/Lua 通用 RCE；不能投递 agent；只能单行命令、无二进制安全参数；不覆盖 ACL/弱口令/Redis 6+ 场景的认证面 |
| [redis_lua.go](../internal/propagation/exploit/redis_lua.go) `V-22-redis-lua-sandbox` | CVE-2022-0543：Check EVAL 检查 `package.loadlib`；Exploit 尝试多个 liblua5.1 路径，加载 `luaopen_io` 后 `io.popen`；`RedisLuaExecutor` 支持 Run/Upload（4 MiB）；`Kind()=="redis-lua-rce"` 在白名单 | 有明确 CVE 链的 Redis RCE；mock 测试；投递支持 | 仅影响 Debian/Ubuntu 旧包特定构建；依赖 `base64`/`printf`/`sh`；命令经 shell 拼接（有引号处理但环境依赖多）；不适用于主流 Redis 7/加固发行版；非容器专属 |
| [redis_lua.go](../internal/propagation/exploit/redis_lua.go) 的运行/上传实现 | `io.popen(cmd,"r")`；`Upload` 用 Lua 执行 shell 管道（把 base64 文本经 `base64 -d` 写入 path 并 chmod）；4 MiB 上限 | 在命中环境下可落地小 agent；但 | 不能保证远端有 `base64`/`printf`/`sha256sum`（worker 交付还会校验 sha256）；大二进制需分片或下载器；未对 library 路径/系统安全基线做白名单 |
| [main.go](../cmd/propagator-worker/main.go) 投递 | Artifact 必须先在 worker 侧验签（若从 artifact store 下载），再 `Deliver`：上传 → 远端 `sha256sum` 比对 → `nohup <path> >/dev/null 2>&1 & echo $!`；失败时 `rm -f` 自己上传的文件；允许 kind：ssh、telnet、shellshock-http、apache-cgi-http、struts2-ognl-http、drupalgeddon2-http、docker-exec、conn-shell、redis-lua-rce、webmin、vsftpd | 投递链有哈希校验与失败清理，设计正确；`docker-exec`、`redis-lua-rce` 已允许 | Artifact 是**job 级单一二进制**，不按目标容器/节点的 CPU 架构、libc、Linux 能力选择；无下载器/分片协议；`docker-exec` 交付后立即 `Close()`；`Deliver` 依赖远端 `sha256sum`、`nohup`、`base64`；不验证 agent 是否真的注册上线（只验证进程启动） |
| [artifact.go](../internal/propagation/artifact.go) | Upload 后运行 `sha256sum -- path`，常量时间比较；`nohup path & echo $!`；路径必须绝对；失败仅清理本文件 | 完整性校验与最小清理清晰 | 只看到进程已启动，不等于 agent 在容器/宿主可持续运行；无进程存活探测；无临时目录/权限细节；在只读 rootfs/无 `sha256sum` 的镜像中失败 |
| [postexploit.go](../internal/agent/postexploit.go)、[persist.go](../internal/persist/persist.go) | Agent `persist_install` 分发到 `internal/persist`；方法含 cron、systemd、rclocal、profile、userunit、xdg、sshkey、usercron；另有 Windows runkey/schtask/startup；`Options.Root` 可指定根前缀（测试用），`Binary`、`Args`、`CronSpec`、`User`、`HomeDir`、`PublicKey` 可配 | 宿主上安装/查询/卸载的持久化基础较全；支持测试 root 前缀 | 只在 agent 能看到的文件系统内生效；无容器感知（不知道自己在 Pod/container、没有自动发现 `/host` 挂载）；没有 K8s DaemonSet/CronJob/Deployment 对象；没有 `/etc/ld.so.preload`、`chattr`、容器镜像层修改；systemd 操作依赖宿主可用 |
| [stealer.go](../internal/stealer/stealer.go) | 采集敏感 env（正则含 `aws_`、`token`、`kube`、`docker_`、`vault` 等）、已知凭据文件（`.aws/credentials`、`.azure/...`、gcloud、`.kube/config`、`.docker/config.json`、`.npmrc`、`.pypirc`、`.git-credentials`、`.config/containers/auth.json` 等）、shell history、SSH key 等 | 与 2024 Datadog 样本的云凭据狩猎面高度重合；可以拿到容器内可见的 kubeconfig/Docker config/云凭据 | 没有主动查询 IMDS/ECS metadata；没有专门读取 `/var/run/secrets/kubernetes.io/serviceaccount/token`（虽可被通用文件猎人发现，需看配置）；不解析 cloud token 权限/有效期；高噪声，应只在授权实验使用 |
| [linuxvuln/catalog.go](../internal/linuxvuln/catalog.go) | 14 条 CVE：PwnKit、Dirty Pipe、sudo uid、CVE-2024-1086、2023-32233、2023-0386、2023-4911、2025-32463、2024-0582、regreSSHion 等；PwnKit/Dirty Pipe/sudo 有内置本地 harness；其余门控/外部 harness | 具备 Linux 提权元数据与部分 harness；CVE-2024-1086 有 kernel 门控与上游修复版本 | **不容器感知**：未判断 user namespace、capability、hostPath、cgroup 版本、是否在容器内；不会自动尝试从容器逃逸；把 PwnKit/Dirty Pipe 当容器逃逸会误导；catalog 的 2025–2026 新条目未在本报告重复核验 |
| [probes_linux.go](../internal/evasion/probes_linux.go) | 检测 `/.dockerenv`、`/run/.containerenv`、`/proc/1/cgroup` 中 docker/kubepods/containerd/lxc 等、VM hypervisor 痕迹，归类为 VM/sandbox 指标 | 能识别“可能处于容器中”，对反分析有用 | 只是 evasion 启发式，不用于资产/逃逸决策；不解析 cgroup v2、K8s namespace、SA、capability、挂载表；可能将普通容器误判为“分析环境” |
| [registry.go](../internal/propagation/exploit/registry.go) | 默认 17 个插件；包含 V-20、V-21、V-22；无 Kubernetes/Docker Swarm/云元数据/YARN/Spark 专用插件 | 插件注册与 mock 模式可扩展 | 云容器覆盖面 = Docker 明文 API 1 个 + Redis 2 个；K8s/kubelet/etcd/Serverless/元数据空白 |
| [auto.go](../cmd/propagator-worker/auto.go)、[config.go](../internal/config/config.go)、[scheduler.go](../internal/autopilot/scheduler.go) | 自动端口列表含 6379、2375；另含 8080/8443 等通用 Web；不含 10250、2379、6443、8088、2746、2376、2377 等 | 能覆盖 Docker 明文与 Redis | 云原生自动发现/调度目标端口缺口大；2376 的 TLS 误判为关闭或连接失败；无 K8s/Gogs/Argo/YARN 端口 |
| 全仓库 grep | 对 `kubernetes`、`kubelet`、`etcd`、`169.254.169.254`/IMDS、10250/2379/6443、cloud metadata 的 Go 源码检索**无匹配** | — | 明确说明：当前不存在 Kubernetes/kubelet/etcd/云元数据主动探测实现；不是“隐藏在某插件里” |

### 8.2 Docker 插件的关键生命周期发现（静态推断）

阅读 [main.go](../cmd/propagator-worker/main.go) 与 [artifact.go](../internal/propagation/artifact.go)：

1. Exploit 成功后返回 `DockerExecutor`，worker 在 artifact 非空且未 CheckOnly 时调用 `Deliver`，上传 agent、校验 sha256、`nohup` 启动。
2. `Deliver` 返回后 worker 无条件 `_ = f.Exploit.Executor.Close()`（见 main.go:653）。`DockerExecutor.Close()` 对容器 `DELETE ...?force=1`。
3. `noop` 启动的 agent 仍是该容器 cgroup 内的进程；force remove 会杀容器内所有进程。因此**默认投递路径下，agent 无法在 Docker API 战役中存活**；更不可能自动变成宿主 root。该结论为源码+容器语义推断，尚未在隔离 Docker 环境动态验证；应列为第一个需验证的 P0 缺陷。
4. 即使不调用 Close，DockerExecutor 的 `Upload` 写的是**容器内**路径（除非显式用 `/host/...`）；宿主的 `/etc/cron.d`、`/root/.ssh/authorized_keys` 对容器内 agent 不可见，除非经 `/host` 映射或宿主 namespace 启动。`persist` 的 `Root` 前缀可写 `/host`，但目前没有自动把 DockerExecutor 的挂载点、host 进程入口与 agent 持久化串起来的适配层。
5. 这表明 Atomic-Lab 的 Docker 能力目前是“**一次性宿主机命令执行/探测**”（若调用方不 Close 则可临时 exec），而不是“交付可复用的宿主机 agent”。改进重点应该是生命周期和宿主交接，而不是再写一个完全独立的 Docker 插件。

### 8.3 测试与验收现状

- Docker 插件有 `httptest` mock：`/version`、容器 create/start/exec/start/inspect/delete、401 分支、枚举器 check-only/exploit/cleanup（见 [docker_api_test.go](../internal/propagation/exploit/docker_api_test.go)）。mock 能验证 HTTP 形状，不能验证真实 Docker 的 API 版本、流式输出、TTY 复用、重启策略、容器删除对进程的影响。
- Redis 插件为 mock RESP；Redis Lua 为 mock RESP；无真实 Redis/Debian liblua 验证记录（配套研究已标“真实 VM 验证待完成”）。
- `internal/linuxvuln` 的内置 harness 为真实提权尝试路径，但真实 VM 验收也标注待完成；云原生场景没有测试。
- 结论：**不要把 mock 通过写成“云容器利用已验证”**。报告中的 Top10 均应配套“mock 单测 + 隔离 kind/minikube 或 Docker 实验”的两级验收。

---

## 9. 暴露面测绘与风险评估（防御视角）

### 9.1 应关注的端口/服务（资产清单用途）

| 端口 | 服务 | 风险判断要点 | 常见误报/假阳性 |
|---:|---|---|---|
| 2375 | Docker Engine API 明文 | 任意 `/version` 响应 + 后续只读 `/info`、`/containers/json` 可区分恶意外围；暴露即高危 | 其他 JSON 服务、反向代理伪造；限定 Docker 字段，检查响应头/API 结构 |
| 2376 | Docker TLS | 监听了 TLS 不等于安全；需验证是否**真正拒绝无客户端证书**的请求、是否信任任意客户端 cert | 仅服务器证书、自签 cert 被错误信任；不要把“开放端口”等同未授权 |
| 2377/7946/4789 | Swarm 管理/节点通信 | join token 泄露、管理面公网暴露、异常 manager 加入；非认证“可列容器”不典型 | 仅开放端口不等于可接管；需区分 manager 认证与 gossip |
| 6379 | Redis | 需判断 NOAUTH、保护模式、绑定地址、ACL；即使可 PING 也不等于可写文件（受权限/路径/配置限制） | 受保护模式返回 NOAUTH；只读副本；托管 Redis 仅内网 |
| 6443 | Kubernetes API | 看匿名认证是否被绑定角色；看 `/version` 可匿名返回并不等于可操作资源；需要区分 401/403 与可列资源 | 未认证 `/version` 是常见正常行为；不要把版本泄露当权限 |
| 10250 | kubelet HTTPS | 匿名请求可能 401/403；需看是否可 `/runningpods/`、`/pods`、`/run/...`；没有认证失败≠漏洞 | 仅端口开放、kubelet 正常拒绝匿名；证书校验错误 |
| 10255 | kubelet 旧只读 HTTP | 现代集群通常禁用；老版本可能暴露 Pods/日志；只读也可泄露敏感信息/为横向提供清单 | 已关闭；返回 404/证书错误 |
| 2379/2380 | etcd | 2379 客户端 API；需要判断是否需要 mTLS、是否只暴露 `/health`/`/metrics` 或可读写 v3 API；2380 peer 只应节点间 | 只开放健康检查/metrics 不等于读写；mTLS 证书校验严格 |
| 2746/443 | Argo Workflows UI/Argo CD | 是否匿名/默认口令、是否暴露管理 API、是否旧版本；Workflows 能创建 Pod 即高价值 | 仅登录页；SSO 后普通只读用户 |
| 3000/443 | Gogs | 版本、公开注册、已知参数注入分支；不等于所有 Gogs 都 RCE | 仅 HTTP 指纹或登录页 |
| 8088/8032/8030/8042 | Hadoop YARN | REST 未授权可提交应用；有 Kerberos 时可能只暴露 UI | 仅有 UI 且提交被拒；只读代理 |
| 7077/8080/8081 | Spark | Master/Worker 未认证；版本 RCE 需具体条件 | 仅 UI；启用 ACL/认证 |
| 4505/4506 | Salt | 旧版 CVE-2020-11651/11652；新版本/网络限制下风险下降 | 端口开放但认证/补丁已修复 |
| 169.254.169.254 / 169.254.170.2 | 云/任务元数据（链路本地，不应公网路由） | 从外部不可直接扫；风险在工作负载内 SSRF/被控容器访问；要查应用出站与 IMDS 配置 | 扫描器从公网“无结果”不能证明安全；元数据端点天生仅在实例/任务内 |

### 9.2 Shodan/Censys/ZoomEye 等 internet-wide scanner 的防御含义

- 公开研究常用全互联网扫描+指纹识别来估算暴露规模（Aqua 2024 引用 Shodan 观察 Kinsing 的潜在日攻击规模；Wiz 2019 起多次分析 Docker/K8s 暴露）。防御方应假设**任何公网监听端口都会在数小时内被扫描**，不要依赖“没人知道我的 IP”。
- 资产测绘的正确用法是**持续发现自己的外部暴露**：云账号 IP/CIDR、ASN、证书 SAN、云资产 API（EC2/EKS/GKE/AKS）、CSPM 与 ASM，而不是扫描第三方。对 Docker/K8s/etcd/Redis 类管理端口，任何公网命中都应按高危事件处理：先验证认证与权限边界，再封禁/迁移到私网。
- 防御性指纹要点：Docker `/version` 返回 `Version` 与 `ApiVersion`；kubelet `/healthz`、`/pods` 的身份响应；etcd `/health`、`/metrics`、v3 API 的证书行为；Redis `PONG`/`NOAUTH`；YARN ResourceManager UI/REST 结构。**只读、限速、经授权**是资产测绘的基本要求；不要把“版本暴露”误写成“已失陷”。
- 云上优先修复顺序：公网 2375 Docker > 公网 kubelet 10250（匿名/AlwaysAllow）> etcd 公网/无 mTLS > 匿名 K8s API > 公网 Redis/YARN/Spark > 仅管理 UI 暴露。实际优先级还要按 asset criticality 与是否承载集群管理权限调整。

### 9.3 SSRF 与元数据的防御清单

1. **身份层**：强制 IMDSv2（`HttpTokens=required`）；`HttpPutResponseHopLimit=1` 并验证容器网络需求；ECS 任务角色按任务最小权限；避免 EC2 instance profile 权限给所有 Pod 共用；EKS Pod Identity/IRSA 等按工作负载发放短时凭据。
2. **网络层**：工作负载 egress 默认拒绝；只允许必要外部域名/IP；阻断到 `169.254.169.254`、`169.254.170.2`、云内网元数据服务与集群控制面；注意 IPv6 映射、重定向、DNS rebinding；Fargate 元数据端点不能简单依赖安全组阻断，必须限制任务角色与应用 SSRF。
3. **应用层**：禁止用户控制 URL 的请求功能；如必须，使用 allowlist + 解析后校验 + 固定出口代理 + 不跟随重定向；不要把“禁止 169.254.169.254 字符串”当唯一规则（十进制/十六进制/IPv6/重定向绕过）；SSRF 测试使用隔离 mock，不读取真实凭据。
4. **检测层**：GuardDuty `CredentialAccess:InstanceCredentialExfiltration` 类发现、CloudTrail 异常 STS/IAM/S3 调用、容器到 metadata 的网络流、ECS 任务凭据从异常进程读取、K8s SA token 被异常来源使用。对挖矿类事件，云审计中的 IAM 后门创建/角色信任修改往往比矿池流量更早或更关键。

---

## 10. 检测、响应与取证

### 10.1 容器运行时与主机检测

| 数据源/工具 | 重点看什么 | 适合覆盖的 ATT&CK for Containers 技术 |
|---|---|---|
| Falco（eBPF/kmod） | 特权容器启动、宿主目录/敏感路径挂载、`docker.sock` 打开、宿主 namespace、异常 exec、写 `/etc/cron*`/`authorized_keys`/`ld.so.preload`、`nsenter`/`unshare`/`mount`、异常 shell/矿工进程、访问 metadata | T1610 Deploy Container；T1611 Escape to Host；T1068 Exploitation for Privilege Escalation；T1059 Command and Scripting Interpreter；T1496 Resource Hijacking |
| Tetragon（eBPF） | 进程执行/网络/文件写入策略；`process_exec`、`process_connect`、`process_kprobe`；观察 `runc`/容器运行时、写核心系统文件、连接矿池 | T1611、T1613 Container and Resource Discovery、T1046 Network Service Discovery、T1496 |
| Sysdig / 商业 CNAPP 运行时 | 容器漂移、镜像来源与行为、文件/进程/网络关联；Kinsing 的 rootkit 进程隐藏提示需内核级遥测 | T1610/T1611/T1496/T1562 Impair Defenses |
| 主机 EDR/HIDS | `/etc/ld.so.preload`、cron/systemd、SSH key 变更、`chattr +ai`、异常进程/CPU、masscan/zgrab 安装、内核 LPE 迹象 | T1543 Create/Modify System Process；T1053 Scheduled Task/Job；T1098 Account Manipulation；T1562 |
| Docker daemon 审计/日志 | 创建带 `Privileged`、`Binds /`、`NetworkMode host` 的容器；未知镜像；exec；Swarm join/leave；2375 监听配置 | T1610、T1611、T1562.001 Disable or Modify Tools（如关防护/日志） |
| Kubernetes 审计日志 | 匿名请求、`create pods/daemonsets/cronjobs`、`get/list secrets`、`create serviceaccounts/token`、`patch rolebindings/clusterrolebindings`、`exec/attach/portforward`、`nodes/proxy`；异常 User-Agent/来源 IP | T1610、T1613、T1552 Unsecured Credentials、T1078 Valid Accounts、T1098 |
| kubelet/etcd 审计与访问日志 | 10250 `/run`、`/exec`、`/runningpods` 的异常来源；2379 非 API Server 客户端；证书主体不符 | T1609 Container Administration Command（可结合矩阵）；T1613；T1552 |
| 云控制面 | CloudTrail/GuardDuty/Azure Defender/GCP SCC：异常 CreateUser/CreateAccessKey/AttachUserPolicy、角色信任修改、实例角色被外部 IP 使用、S3 批量读取、CloudTrail 被停用、异常 RunInstances | T1078、T1098、T1530 Data from Cloud Storage、T1562.008 Disable Cloud Logs、T1496 |
| 镜像/Registry 扫描 | 旧包 CVE（Log4j/Spring/polkit/runc）、镜像内矿工/WebShell/恶意脚本、可疑 entrypoint、敏感凭据 baked-in、未签名/来路不明 registry、可变 tag | T1525 Implant Internal Image；T1195 Supply Chain Compromise；T1610 |

> 说明：ATT&CK 编号仅作检测映射的起点，具体规则需按环境调优，不要把上面任何一行当作“产品开箱即用规则”。Kinsing 等样本会尝试 hook `ps`/`ls`/`netstat` 或隐藏进程，用户态 `ps` 不可信，优先内核/eBPF/控制面审计与云侧信号。

### 10.2 高价值告警场景（防御规则设计输入）

1. **工作负载/服务账号权限突变**：非平台团队用户创建 privileged Pod、hostPath `/`、hostPID/hostNetwork、或绑定 cluster-admin。
2. **Docker daemon 异常**：来自非 CI/运维网段的容器创建请求；参数含 `/:/host`、`/var/run/docker.sock`、`--privileged`、`--network host`；未知镜像名/短生命周期容器；`swarm leave/join`。
3. **kubelet 异常**：同一源在短时间内枚举 `/runningpods` 后紧接 `/run`/`/exec`；来自 Pod CIDR 的 10250 连接；kubelet 匿名模式/AlwaysAllow 配置漂移。
4. **集群审计模式**：匿名对 API 的资源请求；非预期 `system:anonymous` 成功；服务账号 token 在集群外使用；`create daemonsets` 指向可疑镜像/挂载 SA token。
5. **宿主持久化**：任何容器进程写 `/etc/ld.so.preload`、`/etc/cron*`、`/root/.ssh/authorized_keys`、`/etc/systemd/system`；`chattr` 修改；新 systemd unit 指向 `/tmp`/`/var/tmp`。
6. **挖矿行为**：XMRig/DERO 等矿工已知特征（文件名/进程名可改，不能只靠字符串）；矿池 DNS/SNI/长连接；CPU 持续满载且出站到未知池；容器内下载 `xmrig`、`masscan`、`zgrab`。
7. **凭据外流**：容器读取 `/var/run/secrets/kubernetes.io/serviceaccount/token` 后立即调用云 API；读取 `AWS_CONTAINER_CREDENTIALS_*` 后异常 STS；应用进程访问链路本地元数据。
8. **供应链**：CI 中依赖安装脚本发起外联/下载矿工；workflow 引用可变 Action tag；新发布版本与源码 diff 不符；registry 镜像 digest 与已知签名不一致。

### 10.3 响应与清除顺序（建议写入演练手册）

1. **隔离与证据保全并行**：对节点 cordon/drain 或隔离网络；不要直接 `docker rm`/删 Pod 前丢失现场；保存容器配置、镜像 digest、进程/网络/审计日志快照。云主机可先隔离安全组，保留内存/磁盘证据，轮换凭证前确认影响面。
2. **断掉自愈源**：删除恶意 Deployment/ReplicaSet/DaemonSet/CronJob/Job 及其 ownerReferences；暂停相关 admission webhook 之外的合法变更？先确认哪些是恶意对象；搜索所有 namespace 的同类镜像/挂载/SA/节点选择器；Docker 环境检查攻击者 Swarm manager/service 与未知容器。
3. **轮换所有节点可见凭据**：SA token（删除/轮换相关 Secret；对 bound token 取消旧 token 需按版本机制处理）、云实例/任务角色凭据（STS 临时凭据短时但应撤销会话/禁用角色信任）、kubeconfig、Docker registry 凭据、SSH key、CI secrets；不要仅杀矿工进程。
4. **检查云控制面持久化**：IAM 用户/访问密钥/角色信任、EC2 key pair、安全组/入站规则、S3 策略、Lambda/CloudFormation 后门、日志配置（CloudTrail/GuardDuty 是否被停用）；跨云账号信任。
5. **重建而非“修好”**：被 root 或 node 级接管的节点不可信；用可信镜像重建节点，重新加入集群并轮换 bootstrap/SA 凭据。Wiz 对 TeamTNT 的建议也是从已知干净状态重新部署工作负载。
6. **复盘与紫色验证**：用 Atomic-Lab 的 mock/隔离 lab 复现检测规则是否触发；对 Docker/Kubelet/etcd 暴露面做全量 re-scan/CSPM 复查；更新准入策略与出站策略。

### 10.4 IOC 类型与使用注意

- **镜像/制品**：恶意 Docker Hub namespace/仓库名、镜像 digest、层哈希、创建时间与拉取来源、异常 entrypoint/CMD；优先以 digest 而非易变 tag 布防。
- **进程/文件**：矿工文件名与参数模式、`/etc/ld.so.preload` 及新增 `.so`、`/etc/rig.so`、`/var/tmp/dockerd`、`/usr/sbin/ps` 被替换、cron 中隐藏 `libgc++.so`、`chattr +ai` 的 authorized_keys、`ftp` 等异常账号（这些为公开报告中的技术类型示例；实际部署请由威胁情报源维护具体 IOC，不应写死）。
- **网络**：矿池域名/IP、Docker/K8s 节点间异常 10250/2375/2377 扫描、云元数据访问、masscan 特征流量、异常出站 DNS/SNI。
- **身份**：新 SA、异常 RoleBinding、token 来源异常、新云 IAM 用户/密钥、角色信任修改、非预期 registry push。
- **审计**：容器创建 API 参数、Swarm join 事件、K8s create pods/daemonsets/secrets/token、kubelet `/run` 访问、云 `CreateAccessKey`/`PutRolePolicy` 等。
- **注意**：公开 IOC 会快速失效；本文不复述报告中的 IP/域名/钱包或密钥指纹，避免过期与误伤。防御应以 TTP、权限边界与行为检测为主。

---

## 11. 对 Atomic-Lab 的 Top10 可落地改进（收益/成本/风险）

> 成本：S ≈ 1–3 人日；M ≈ 1–2 周；L ≈ 3 周以上（含真实隔离环境验收与文档）。  
> 风险：指对授权实验靶标的影响、误报/破坏性与被误用后的放大效应；所有项都应保持 `CheckOnly` 默认、`EnableExploit` 显式开启、`LabOnly` 与范围门控。  
> 原则：先做能把已有原语闭环、可验收、可清理的改进，再做新的高噪声利用链。

| # | 改进项 | 收益 | 成本 | 风险 | 文件落点/接口 | 隔离 mock 与验收建议 |
|---:|---|---|:---:|:---:|---|---|
| 1 | **P0：Docker API（V-21）生产化 + 宿主交接**。增加 2376/TLS 探测（区分服务器证书与客户端认证，不把 2376 默认当未授权）、API 版本/前缀、只读 `/info` 与容器/镜像清单、镜像存在性与 entrypoint/架构探测；将默认“投递后删除容器”改为显式模式：`ephemeral-exec`（临时命令，仍清理）与 `host-handoff`（经 `/host` 写宿主路径、在宿主 namespace/unit 启动 agent，验证注册后再清理容器）；完善 upload 前工具探测与失败回滚 | 直接解决 §8.2 的“agent 随容器消失”；把 Docker 从一次性 shell 变成可复用的宿主入口；检测更少误报 | M | 高（等价宿主 root；必须在一次性 VM/kind 验证） | `docker_api.go` 拆分 `Fingerprint/Check/Exploit`；新增 `DockerHandoffPlan`（挂载点、宿主根前缀、启动方式、回滚）；`artifact.go` 增加可选启动适配/存活校验；worker `docker-exec` 分支按模式区分，禁止默认自动 handoff | mock：扩展 `httptest` 覆盖 TLS/401/403/无 cert/2376 证书、容器已在运行、镜像不存在、exec 竞态；真实：仅 host-only 一次性 VM（非办公主机），验证容器删除后 agent 是否仍存活、宿主干净回滚、无残留容器/文件；静态检查 `Close()` 时序 |
| 2 | **P0：Kubelet 10250 分层插件（V-29）**。只读层：TLS 握手/证书、`/healthz`、`/version`、匿名 `/pods` 或 `/runningpods` 是否成功（401/403 不报漏洞）；受控层：仅在显式 lab 模式、明确 namespace/pod/container 白名单、只投递经授权小 agent 的条件下，评估 `/run` 或 `/exec` 的可达性；不自动全量枚举/执行所有 Pod | 命中 2024 Datadog、2026 Wiz 都出现的真实横向面；与已有 Docker/Redis 并列成云入口“三件套” | M | 高（节点级命令执行；匿名 AlwaysAllow 极敏感） | 新 `internal/propagation/exploit/kubelet.go` + `_test.go`；`registry.go` 注册 `V-29-kubelet-unauth`；`auto.go`/配置默认端口加入 10250（扫描发现与利用分层）；可先只实现 `CheckOnly` 的版本 | mock：`httptest.NewTLSServer` 覆盖 401/403、匿名 200、证书非法、只读 pods JSON、`/run` 路径；真实：kind/minikube 单节点（仅 lab）测试 kubelet 认证模式切换（匿名关闭为阴性、匿名 AlwaysAllow 为阳性），验证不误伤普通 403；记录 kubelet 审计中的访问而非只看端口 |
| 3 | **P1：etcd 2379 只读风险评估插件（V-30）**。识别 TLS/证书要求；只读请求 `/health`、`/version`、`/metrics`；无认证条件可用**只读** v3 range 做小范围 key 计数/租户前缀探测（不 dump 全量 Secrets、不写）；输出“仅健康端点暴露/疑似可匿名读取/需客户端证书”三态 | 发现可绕过 API Server 的最高价值集群数据面；为 Top5 RBAC 误配提供证据 | M | 高（Secrets/凭据暴露；严禁写入与全量导出） | 新 `etcd.go` + 测试；`V-30-etcd-unauth`；元数据 `RequiredAccess/Noise/DestructiveRisk`；只读凭据不落盘/日志脱敏 | mock gRPC-gateway `/v3/kv/range` 与 `/health` 响应；真实：kind 启用 etcd 仅内网 + host-only 端口映射，分别测 mTLS/无 mTLS，断言默认不会发送写/删除/大量 key 读取；不要对真实生产 etcd 运行 |
| 4 | **P1：Redis 通用主机持久化链（V-20 扩展，单独 lab 模式）**。在现有无害写验证之后，提供显式的 `persistence_probe`：探测 `CONFIG GET dir/dbfilename`、`INFO`（只读）及写权限/目录可写性；在 lab 中验证受限写文件（webshell/authorized_keys/cron）或主从复制/模块加载的可行性；默认拒绝不可逆目标，写入前备份并可回滚 | 覆盖 Outlaw/Kinsing/历史 Redis 挖矿的真实主流路径；把 V-20 从“可写验证”提升到“可利用面判断” | M | 高（写宿主文件/覆盖 authorized_keys；模块加载影响进程） | `redis_unauth.go` 扩展接口但保持 `RedisExecutor` 只读默认；新 `redis_persist.go` 仅 lab 模式；`Kind()` 新名才加入白名单；严格路径/文件大小/回滚；不要默认替换 SSH key | mock RESP 覆盖 CONFIG/写文件/复制拒绝；Docker/VM 上跑一次性 Redis 容器（rootless、挂 `/tmp` 临时目录）验证写入与卸载；验证审计日志与回滚；禁止对共享 Redis 执行 |
| 5 | **P1：Kubernetes API / RBAC / Token 只读审计（V-31）**。匿名 `/version` 只作指纹；对无认证或受控 token 探测 `/api`、`/apis`、`/api/v1/namespaces` 可列性；检查是否可读 secrets、能否创建 pods/daemonsets/cronjobs、token review/selfsubjectrules 类只读接口；报告“最小权限/越权路径”而非直接利用 | 把 2024 DERO 匿名 API、2026 战役的 RBAC/SA 横向转成可检测项；为 K8s 后续利用提供只读排序 | M | 高（敏感列举；只读也可能触发审计/告警） | 新 `kube_api.go` + `_test.go`；不把所有 K8s 路径硬编码到通用 HTTP 插件；显式只读 HTTP 方法/路径白名单；输出脱敏后的权限矩阵 | mock K8s API（401/403/匿名可列/可读 secrets/不可 create）；kind 上配置匿名角色、最小 SA、高权 SA 三种情形；断言 CheckOnly 不发 POST/DELETE（只读探测）；核对审计日志 |
| 6 | **P1：容器内目标侦察与 agent 架构适配（V-21/V-22 共用）**。投递前只读探测 `uname -m`、`/etc/os-release`、`ldd`/musl/静态、`id`、可用工具（`sh/base64/sha256sum/nohup`）、`/.dockerenv`、cgroup、是否只读根、capability/挂载点；Artifact 元数据增加 `goarch/goos/libc/最小内核`，worker 按目标选择正确二进制；Docker 插件传镜像默认 tag 不假设 alpine | 直接提升投递成功率；避免 x86 二进制投到 arm64 或 Alpine 缺 `sha256sum`/glibc 的失败；解释为什么现有 agent 可能收不到 | S–M | 中（只读探测噪声低；误判架构会导致投递失败） | 新 `internal/propagation/exploit/container_probe.go` 或 `internal/propagation/targetinfo.go`；`Artifact` 增字段并在 worker 选择；`docker_api.go` 在 Exploit 前读取 image inspect/arch；`artifact.go` 的校验/启动降级策略（无 sha256sum 时用替代但不放松校验） | mock 返回不同 `uname`/OS/无工具；在 amd64 kind + arm64 节点（或 QEMU）验证产物选择；检查 `nohup` 失败时清理；无需外联 |
| 7 | **P1：云元数据 SSRF 探测（仅授权实验，默认不启用）**。实现安全的回环/mock 测试提供器：在实验 VM/容器内只读访问元数据并校验响应类型（不打印/不保存真实凭据）；区分 IMDSv1 可达、IMDSv2 需要 token、ECS 任务元数据；真正把“已拿到的 SSRF”与“探测到的本地可达性”分开 | 补齐从工作负载到云账号的关键一跳；可用于验证 IMDSv2/hop limit/egress 策略是否有效 | M | 高（可能泄露真实云凭据；必须脱敏且限实验账号） | 新 `internal/cloudmeta/`（探测库）+ `exploit/cloud_metadata.go` 可选插件；只返回布尔/状态/响应头；凭据内容不进入日志、不写入 artifact；默认 `LabOnly`、需显式 `EnableCloudMetadataProbe` | mock HTTP 服务器模拟 169.254 端点（绝不在宿主机直接打真实地址）；在隔离 VPC 的测试实例上验证 IMDSv2 required vs optional；ECS Fargate 小任务验证任务角色边界；CI 断言输出不含 token；与本地 stealer 区分 |
| 8 | **P2：K8s 持久化设计 `k8s_persist`（仅设计/隔离验证）**。将 `internal/persist` 的思想迁移到编排层：生成/安装/删除受控 DaemonSet、CronJob、Deployment（镜像 digest、SA、最小权限、nodeSelector、清理 ownerReferences），并支持“检测→清理→确认”流程；默认不自动部署，必须 lab namespace + kubeconfig 显式授权 | 对照 Hildegard/2026 战役的“自愈持久化”；为紫色演练提供可复现对象，而非只写脚本 | L | 高（DaemonSet 扩散；RBAC 滥用） | 新 `internal/persistk8s/` 或在 `internal/agent` 新任务（需 K8s client）；manifest 模板与 API 接口、CSR；`docs` 威胁模型；不在默认 agent 启用；限制 namespace/node | 用 kind/minikube 独立 lab namespace；测试创建→删除恶意 Deployment 后 Pod 不再重建、删 DaemonSet 后清理、CronJob 历史清理；dry-run 与 RBAC 最小权限断言；禁止用真实集群默认真实 kubeconfig |
| 9 | **P2：Purple-team 检测包与遥测夹具（成本最低、建议并行）**。为 V-21/V-22/V-29/V-30 的每个行为编写 mock/隔离环境预期遥测：Falco/Tetragon 规则样例、K8s audit 样例事件、云审计样例；把“实验行为→应触发的检测”做成回归测试；发布防御指引 | 让 Atomic-Lab 产出不只停在“能打”，还可验证蓝队是否能看见；对报告与训练价值高 | S | 低（仅规则/夹具） | `research/detection/` 或 `docs/detection/`；规则 YAML/说明；测试脚本只读；不捆绑真实 payload；与 `labmodules` 状态表关联 | 用固定 JSON/日志事件做单测；kind/minikube 实验中对 V-29 只读探测验证审计字段；不依赖真实云；与现有 mock 测试同一 CI 路径 |
| 10 | **P2：镜像/供应链与暴露面资产盘点（防御侧）**。只读检查：运行中容器镜像是否使用可变 tag/未知 registry/未签名 digest、基础镜像旧包（Log4j/Spring/polkit/runc）、Docker Hub 元数据可信度（仓库年龄、拉取/publisher 信号仅作辅助、不可单靠）、CI 依赖安装脚本外联；对比已知 K8s 端口暴露 | 与 2024–2026 真实趋势（恶意镜像、供应链）对齐；为组织提供可落地修复清单 | M | 中（外部 registry 查询隐私/速率限制；不要把启发式当恶意判定） | 新 `internal/cloudinventory/` 只读检查器或 `research` 检查清单；不在 exploit registry 注册为利用插件；输出可脱敏 | mock registry/registry HTTP；用公开干净镜像与本地构建测试镜像验证启发式；CI 不访问生产 registry；evaluate 误报率 |

### 11.1 最值得先做的两项（结论）

**第 1 项（最高优先）：Top1 — Docker API 生产化 + 宿主交接与生命周期修复。**

原因：
- 现有插件已经有创建特权容器、exec、上传、校验、投递的完整骨架，是仓库里离“云/容器宿主接管”最近的能力；增量收益最大。
- §8.2 的生命周期缺陷使当前投递在常规路径下无法留下可用 agent；不修这个，扩展 K8s/Redis 等只是增加“看起来能打”的模块，实际宿主成果仍可能为零。
- 修复必须同时覆盖 2375/2376 分层识别、真实镜像/工具/架构探测、宿主交接、可回滚清理和 mock/一次性 VM 验收；这些工作也为其他容器入口提供通用基础（目标信息、artifact 适配、存活校验）。
- 风险控制：保留 `CheckOnly` 默认，`ephemeral-exec` 与 `host-handoff` 分离；只在无外网、快照可回滚的专用 VM/kind 中开启 handoff；每次结束做容器/文件/unit 全量清理核验。

**第 2 项：Top2 — Kubelet 10250 分层检测（先只读，后受控 exec），即 `V-29-kubelet-unauth`。**

原因：
- 2024-09 Datadog 的样本已经自动扫描 10250、用 `/runningpods/` + `/run` 在容器内执行；2026-06 Wiz 的 Realm 战役进一步展示 Kubernetes 节点横向的规模化；这是当前最明确、可复用的云原生传播面之一。
- 仓库对 Kubernetes 的实现是**零**：没有 kubelet、etcd、K8s API，自动端口也没有 10250；先做只读层（TLS/匿名/只读枚举）风险可控、在一周多内可交付，并能立即用于发现资产；受控 exec 必须独立门控。
- 与 Top1 共用容器/目标探测与 agent 架构适配；完成后可与 etcd/RBAC 审计（Top3/5）组成 Kubernetes 检测序列。

> 如果只能先落一个可运行检查器而不改利用路径：优先交付 Top2 的 **CheckOnly（TLS 指纹 + 匿名 `/pods`/`/runningpods` 的 401/403/200 分类）**，它比新增执行链更快形成可见资产；但从 Atomic-Lab 现有代码复用最大化看，Top1 的宿主交接修复仍是第一位。

---

## 12. 路线图

### 12.1 P0（先做，1–2 个迭代）

- [ ] **Docker V-21 修复**：补 2376/TLS 分类与只读清单；修 exec 竞态与输出读取；显式区分 `ephemeral-exec`/`host-handoff`；验证宿主 agent 存活与清理回滚。
- [ ] **Kubelet V-29 CheckOnly**：TLS/版本/匿名状态三态；只读 `/pods`/`/runningpods` 的成功/拒绝分类；输出证据但不执行。
- [ ] **测试基线**：为上述两者写 mock 单测；搭建 host-only 一次性 VM + kind/minikube 的验收清单（仅设计，不在本文执行）；把“mock pass ≠ 真实可用”写入测试报告模板。
- [ ] **清理不残留**：每个插件的 `Close`/`Cleanup` 在成功、失败、超时、进程被杀后都能核查；Docker 额外检查容器、镜像、volume、network、宿主挂载路径。

### 12.2 P1（下一阶段）

- [ ] **etcd V-30 CheckOnly**（只读 health/version/小范围 range）；mTLS 与匿名三态；默认禁止全量 key dump。
- [ ] **Kubernetes API/RBAC 审计 V-31**：匿名、低权 token、高权 token 的只读权限矩阵；输出“能读 secrets/能建 workload/能 exec”结论。
- [ ] **Redis 通用持久化探测**：与 V-20 安全验证分离，显式 lab 模式；优先小文件可逆测试，完成回滚验证后再评估主从/模块加载。
- [ ] **目标探测/agent 适配**：uname/架构/libc/工具/只读根检测；artifact 按目标选择；Docker 镜像 inspect + 动态命令探测。
- [ ] **检测规则包**：Falco/Tetragon/K8s audit/云审计样例 + 回归夹具（可与 P0 并行，成本 S）。

### 12.3 P2（研究/长线）

- [ ] **云元数据探测库**：先 mock/回环与隔离 VPC 验证；凭据永不落日志；评估 IMDSv2/ECS 行为差异与误报。
- [ ] **K8s 持久化 `k8s_persist`**：manifest 生成、dry-run、创建/清理/确认；仅 lab namespace；先做设计评审与威胁模型，不在默认 agent 启用。
- [ ] **供应链/镜像盘点**：镜像 provenance、tag/digest、CI hooks 与 registry 行为只读检查；与检测包联动。
- [ ] **Linux 新内核 LPE 与容器逃逸面**：沿用 `RESEARCH-LINUX-VULNS.md` 的门控扩展（userns/CONFIG/capabilities/cgroup v2），先在一次性节点验证，不要直接把“全部内核 CVE”倒入容器插件。
- [ ] **情报追踪**：2026 Realm C2/Argo+Gogs、TeamPCP 的后续归因与 CVE 细节；IngressNightmare 的野利用；Kinsing/TeamTNT 的新镜像与 TTP；每季度复核 Aisuru/Kimwolf 是否出现向云主机/容器扩展的可靠证据。

### 12.4 每个插件共通验收门（Definition of Done）

1. **只读优先**：`Fingerprint/Check` 无副作用、可重复；401/403 不产生“可利用”结论；有明确的 `Vulnerable/Confidence/Evidence`。
2. **范围与门控**：只能对授权 IP/CIDR/集群；`LabOnly`、`EnableExploit`、`CheckOnly` 与范围门控全部遵守；敏感操作额外开关/白名单。
3. **可回滚**：写入前备份/记录原始值；失败或超时回滚；`Cleanup/Close` 幂等；对容器/宿主/集群对象做清单核验。
4. **证据不泄密**：日志/报告中不以明文保存真实云凭据、token、钱包、生产 Secret；使用布尔/长度/脱敏片段；测试用 mock。
5. **两级验证**：mock 单测（形状/边界/阴性） + 一次性隔离环境（真实语义/清理）；真实验证前不得在文档中写成“已可用”。
6. **检测可观测**：每项行为至少有一个审计/运行时观测点，纳入检测包回归（目标而非事后补）。

---

## 13. 来源清单（按主题）

> 标注“一级”指厂商研究报告/事件页/官方文档；“二级”为新闻稿/媒体摘要/行业综述。URL 只用于溯源，未在本环境实际访问所有链接；引用事实以正文中的时间、报告名称和摘要为准。2026 年条目请复核最新更新。

### 13.1 威胁家族与活动

| 编号 | 来源 | 类型 | 用于本文的内容 |
|---|---|---|---|
| S1 | [Wiz — TeamTNT’s Docker Gatling Gun Campaign（2024-10-25）](https://threats.wiz.io/all-incidents/teamtnts-docker-gatling-gun-campaign) | 一级 | 暴露 Docker daemon；Docker Hub 恶意镜像；Swarm append；Sliver 替代 Tsunami；挖矿/出租算力 |
| S2 | [Aqua — Threat Alert: TeamTNT’s Docker Gatling Gun Campaign](https://www.aquasec.com/blog/threat-alert-teamtnts-docker-gatling-gun-campaign/) | 一级 | 同上原始研究；2024-10 回归背景 |
| S3 | [Datadog Security Labs — Threat Actors leverage Docker Swarm and Kubernetes to mine cryptocurrency at scale（2024-09-23）](https://securitylabs.datadoghq.com/articles/threat-actors-leveraging-docker-swarm-kubernetes-mine-cryptocurrency/) | 一级 | Docker API → 特权容器/宿主根 → XMRig；`ld.so.preload`；kubelet 10250 `/runningpods` `/run`；Docker 2375/2376/2377/4243/4244；Swarm 强制转移；SSH/凭据路径；`chattr +ai`；cron 守护 |
| S4 | [Wiz — DERO cryptojacking campaign (2024)（2024-06-07）](https://threats.wiz.io/all-incidents/dero-cryptojacking-campaign-2024) | 一级 | Kubernetes 匿名认证 + 非默认角色；Docker Hub 恶意 `pause`/伪装 Deployment；多 namespace；清理竞争挖矿/日志 |
| S5 | [Wiz Blog — DERO cryptojacking campaign adapts to evade detection](https://www.wiz.io/blog/dero-cryptojacking-campaign-adapts-to-evade-detection) | 一级 | DERO 变种、镜像与匿名 K8s 技术细节 |
| S6 | [Aqua — Aqua Nautilus Reveals Millions of Potential Kinsing Attacks Daily（2024-05-06）](https://www.aquasec.com/news/nautilus-reveals-kinsing-attacks/) | 一级（新闻稿） | Kinsing 75+ 应用；蜜罐日均 8 次（3–50）；快速集成新漏洞；rootkit/矿工/多脚本 |
| S7 | [Aqua — Kinsing Exposed: From Myth to Architecture（报告入口）](https://info.aquasec.com/kinsing-report) | 一级（报告） | Aqua 2024 报告入口（正文未逐页下载） |
| S8 | [CSO Online — Kinsing crypto mining campaign targets 75 cloud-native applications](https://www.csoonline.com/article/2099039/kinsing-crypto-mining-campaign-targets-75-cloud-native-applications.html) | 二级 | 对 Aqua 报告的列表摘要（提到 Apache Hadoop 等），仅交叉印证 |
| S9 | [Sysdig — SCARLETEEL 2.0: Fargate, Kubernetes, and Crypto（2023-07-11）](https://www.sysdig.com/blog/scarleteel-2-0) | 一级 | JupyterLab 容器 → AWS；Terraform/Kubernetes/Fargate；数据窃取与挖矿 |
| S10 | [Sysdig — Cloud Defense in Depth: Lessons from the Kinsing Malware（2023-07-04）](https://www.sysdig.com/blog/cloud-defense-in-depth) | 一级 | 暴露 PostgreSQL 容器 → K8s 集群；Kinsing 容器挖矿横向 |
| S11 | [Unit 42 — Hildegard: New TeamTNT Cryptojacking Malware Targeting Kubernetes](https://unit42.paloaltonetworks.com/hildegard-malware-teamtnt/) | 一级 | 2021 kubelet/容器/CronJob/Weave Scope 历史背景 |
| S12 | [Unit 42 — TeamTNT’s Cloud Operations](https://unit42.paloaltonetworks.com/teamtnt-operations-cloud-environments/) | 一级 | TeamTNT 云凭据、容器与基础设施历史 |
| S13 | [Trend Micro — TeamTNT Targets Kubernetes, Nearly 50,000 IPs Compromised](https://www.trendmicro.com/en_us/research/21/e/teamtnt-targets-kubernetes--nearly-50-000-ips-compromised.html) | 一级 | 2021 kubelet 10250 大规模扫描与 `/runningpods` 技术先例 |
| S14 | [MITRE ATT&CK — Doki（S0600）](https://attack.mitre.org/software/S0600/) | 一级/知识库 | Doki 2020 年出现、Dogecoin DGA、ngrok mining botnet、Docker 服务器、Linux/Containers |
| S15 | [Antiy — 2023 年活跃挖矿木马盘点（2024-01-29）](https://www.antiy.com/response/MiningInventory.html) | 二级（安全厂商年度盘点） | Outlaw/WatchDog/Rocke 等历史活跃与 Redis/SSH 传播 |
| S16 | [Antiy — 2023 Active Mining Trojan Review（PDF）](https://www.antiy.net/Download/2023-active-mining-trojan-review.pdf) | 二级 | 同上英文版 |
| S17 | [Wiz — Cryptojacking Campaign Targeting K8s Clusters（2026-06-25）](https://threats.wiz.io/all-incidents/cryptojacking-campaign-targeting-k8s-clusters) | 一级（事件页摘要） | Realm C2；2026-06-13~23；数千 Linux 主机；Argo Workflows/Gogs；SA token；特权容器逃逸；300+ 节点 |
| S18 | [Flare — Threat Alert: TeamPCP, An Emerging Force in the Cloud Native and Ransomware Landscape](https://flare.io/learn/resources/blog/teampcp-cloud-native-ransomware) | 二级（厂商博客，检索片段受限） | 2025-12 TeamPCP 利用 Docker API/K8s/Redis/React2Shell；代理/勒索/挖矿；仅作待复核线索 |
| S19 | [CSIRT.SK — Skupina TeamPCP kompromituje populárne softvérové balíky a produkty](https://csirt.sk/posts/3304) | 二级（国家级 CSIRT 转述） | 与 S18 交叉印证 TeamPCP 活动时间与范围，细节仍应查原始报告 |
| S20 | [MITRE ATT&CK — Shai-Hulud（S9008）](https://attack.mitre.org/versions/v20/software/S9008/) | 一级/知识库 | 2025-09 起 npm/GitHub 供应链蠕虫、token 窃取与自动发布 |
| S21 | [CERT/CC — VU#534320 Shai-Hulud](https://kb.cert.org/vuls/id/534320) | 一级（CERT） | 自复制 npm 恶意包、postinstall、CI/CD secrets 窃取 |
| S22 | [NVD — CVE-2025-30066（tj-actions/changed-files）](https://nvd.nist.gov/vuln/detail/CVE-2025-30066) | 一级（漏洞库） | 标签 v1–v45.0.7 被改写；CI secrets 泄露风险 |
| S23 | [Mend — Ultralytics PyPI 供应链事件（WS-2024-0006）](https://mend.io/vulnerability-database/WS-2024-0006/) | 二级（漏洞库） | 8.3.41/42/45/46 被投毒、XMRig、GitHub Actions 注入；修复 8.3.47 |

### 13.2 容器运行时、逃逸与 Kubernetes/云安全

| 编号 | 来源 | 类型 | 用于本文的内容 |
|---|---|---|---|
| S24 | [Wiz — Leaky Vessels: Deep Dive on Container Escape Vulnerabilities](https://www.wiz.io/blog/leaky-vessels-container-escape-vulnerabilities) | 一级 | runc CVE-2024-21626 等 4 个漏洞，宿主文件系统访问与构建逃逸 |
| S25 | [NVD — CVE-2024-21626](https://nvd.nist.gov/vuln/detail/CVE-2024-21626) | 一级 | runc 修复版本/描述核查入口 |
| S26 | [Wiz — CVE-2025-1974: The IngressNightmare in Kubernetes](https://www.wiz.io/blog/ingress-nginx-kubernetes-vulnerabilities) | 一级 | ingress-nginx 准入控制器 RCE → 全集群 secrets；高价值暴露面 |
| S27 | [NVD — CVE-2025-1974](https://nvd.nist.gov/vuln/detail/CVE-2025-1974) | 一级 | 漏洞评分/受影响版本核查入口 |
| S28 | [NVD — CVE-2021-4034（PwnKit）](https://nvd.nist.gov/vuln/detail/CVE-2021-4034) | 一级 | polkit pkexec 本地提权；容器内 root 语义 |
| S29 | [Qualys — PwnKit advisory](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt) | 一级 | PwnKit 根因、影响与修复 |
| S30 | [NVD — CVE-2022-0847（Dirty Pipe）](https://nvd.nist.gov/vuln/detail/CVE-2022-0847) | 一级 | 内核页缓存写；容器内/宿主逃逸需额外条件 |
| S31 | [NVD — CVE-2024-1086](https://nvd.nist.gov/vuln/detail/CVE-2024-1086) | 一级 | nf_tables UAF/double-free、LPE、内核修复信息核查入口 |
| S32 | [Kubernetes Docs — kubelet authentication/authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/) | 一级（官方） | kubelet 匿名认证、Webhook/AlwaysAllow、默认与加固 |
| S33 | [Kubernetes Docs — kubelet command-line reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet/) | 一级（官方） | `--anonymous-auth` 默认、`--authorization-mode` 默认 |
| S34 | [Kubernetes Docs — Kubernetes API Server Bypass Risks](https://kubernetes.io/docs/concepts/security/api-server-bypass-risks/) | 一级（官方） | etcd 2379、证书访问、kubelet/控制面绕过面 |
| S35 | [Kubernetes Docs — RBAC Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) | 一级（官方） | 最小权限、危险权限（secrets、pods/exec、escalate 等） |
| S36 | [Kubernetes Docs — Admission Controllers Reference](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/) | 一级（官方） | Pod Security/admission 控制；防止特权/hostPath 工作负载 |
| S37 | [Kubernetes Docs — Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | 一级（官方） | 工作负载网络隔离/出站策略 |
| S38 | [NIST SP 800-190 — Application Container Security Guide](https://csrc.nist.gov/pubs/sp/800/190/final) | 一级（标准） | 容器威胁模型与加固基线 |
| S39 | [CISA/NSA — Kubernetes Hardening Guidance](https://www.cisa.gov/resources-tools/resources/kubernetes-hardening-guidance) | 一级（政府指南） | K8s 加固、审计、网络隔离、secrets 管理 |
| S40 | [Microsoft — Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/) | 一级（厂商知识库） | 容器生命周期攻击技术分类（与 MITRE ATT&CK for Containers 配合） |
| S41 | [MITRE ATT&CK — Containers Matrix](https://attack.mitre.org/matrices/enterprise/containers/) | 一级（知识库） | T1610/T1611 等检测映射 |

### 13.3 Docker、Redis、分布式框架与云元数据

| 编号 | 来源 | 类型 | 用于本文的内容 |
|---|---|---|---|
| S42 | [Docker Docs — Protect the Docker daemon socket](https://docs.docker.com/engine/security/protect-access/) | 一级（官方） | 2375 无认证风险；TLS/2376 与 `--tlsverify`；socket 保护 |
| S43 | [Docker Docs — Docker daemon attack surface](https://docs.docker.com/engine/security/) | 一级（官方） | Docker daemon 等价 root；不要暴露到不可信网络 |
| S44 | [Docker Docs — Swarm join/nodes](https://docs.docker.com/engine/swarm/join-nodes/) | 一级（官方） | Swarm join token 与 manager/worker 加入机制 |
| S45 | [Redis Docs — Redis security](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) | 一级（官方） | 绑定、protected-mode、requirepass、ACL、危险命令与网络隔离 |
| S46 | [NVD — CVE-2022-0543（Redis Lua sandbox escape）](https://nvd.nist.gov/vuln/detail/CVE-2022-0543) | 一级 | Debian/Ubuntu Lua 沙箱逃逸；与仓库 V-22 对应 |
| S47 | [Apache Hadoop — ResourceManager REST APIs](https://hadoop.apache.org/docs/stable/hadoop-yarn/hadoop-yarn-site/ResourceManagerRest.html) | 一级（官方） | YARN REST 提交/管理接口的合法功能面；防御需 Kerberos/网络隔离 |
| S48 | [Apache Spark — Security](https://spark.apache.org/security.html) | 一级（官方） | Spark 安全模型/补丁公告入口 |
| S49 | [NVD — CVE-2020-11651（SaltStack）](https://nvd.nist.gov/vuln/detail/CVE-2020-11651) | 一级 | Salt master 认证绕过历史高危；旧控制面风险 |
| S50 | [NVD — CVE-2021-44228（Log4Shell）](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) | 一级 | Log4j2 JNDI RCE；Kinsing 等挖矿入口的 historical 背景 |
| S51 | [NVD — CVE-2022-22965（Spring4Shell）](https://nvd.nist.gov/vuln/detail/CVE-2022-22965) | 一级 | Spring4Shell 公开利用条件核查入口 |
| S52 | [AWS Docs — Instance metadata service v2 (IMDSv2) how it works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html) | 一级（官方） | PUT token、会话、SSRF 防护设计 |
| S53 | [AWS Docs — Configure the instance metadata service](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html) | 一级（官方） | `HttpTokens=required`、hop limit 等设置 |
| S54 | [AWS Docs — Amazon ECS task metadata endpoint v4](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4.html) | 一级（官方） | 169.254.170.2、任务元数据/凭据端点行为 |
| S55 | [AWS Docs — Amazon ECS task IAM role](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html) | 一级（官方） | 任务角色凭据与最小权限/隔离建议 |
| S56 | [Google Cloud — Metadata service overview](https://cloud.google.com/compute/docs/metadata/overview) | 一级（官方） | GCP metadata 访问头、服务帐号/属性、限制 |
| S57 | [Microsoft Learn — Azure Instance Metadata Service](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service) | 一级（官方） | Azure IMDS 请求头、托管身份令牌与使用 |
| S58 | [Cloudflare — Aisuru botnet: record-setting DDoS activity](https://www.cloudflare.com/en-au/threat-intelligence/research/report/aisuru-botnet/) | 一级 | Aisuru 与 29.7 Tbps / 超大规模 UDP DDoS、IoT 设备背景 |
| S59 | [US DOJ — Authorities disrupt world’s largest IoT DDoS botnets（Aisuru/Kimwolf）](https://www.justice.gov/usao-ak/pr/authorities-disrupt-worlds-largest-iot-ddos-botnets-responsible-record-breaking-attacks) | 一级（政府） | Aisuru/KimWolf 等 IoT DDoS 基础设施 disruption；性质是 DDoS，不是容器蠕虫 |
| S60 | [ThaiCERT — Kimwolf Botnet Emerges as a Major Threat, Infecting Over 2 Million Android TV Boxes（2026-01-16）](https://www.thaicert.or.th/en/2026/01/16/kimwolf-botnet-emerges-as-a-major-threat-infecting-over-2-million-android-tv-boxes/) | 一级（CERT 转引） | Kimwolf 规模、住宅代理、Android TV 设备背景 |

### 13.4 检测工具文档

| 编号 | 来源 | 类型 | 用途 |
|---|---|---|---|
| S61 | [Falco Documentation](https://falco.org/docs/) | 一级（官方） | 容器运行时规则、eBPF/kmod、K8s audit 插件 |
| S62 | [Tetragon Documentation](https://tetragon.io/docs/) | 一级（官方） | eBPF 可观测/执行/网络策略与事件 |
| S63 | [Sigstore](https://www.sigstore.dev/) | 一级（项目） | 镜像签名/透明日志/供应链完整性 |
| S64 | [SLSA](https://slsa.dev/) | 一级（项目） | 构建来源与供应链等级 |
| S65 | [Kyverno Documentation](https://kyverno.io/docs/) | 一级（项目） | K8s 策略即代码、准入校验/变更 |
| S66 | [Open Policy Agent Gatekeeper](https://open-policy-agent.github.io/gatekeeper/website/docs/) | 一级（项目） | K8s 准入策略、约束模板 |
| S67 | [Sysdig Threat Research](https://www.sysdig.com/blog/tag/threat-research) | 一级（研究入口） | 容器/云威胁与运行时检测的持续来源 |
| S68 | [Wiz Cloud Threat Landscape](https://threats.wiz.io/) | 一级（研究入口） | 云威胁事件、技术与防御映射的持续来源 |

### 13.5 仓库本地证据（全部只读静态）

- [docker_api.go](../internal/propagation/exploit/docker_api.go)、[docker_api_test.go](../internal/propagation/exploit/docker_api_test.go)
- [redis_unauth.go](../internal/propagation/exploit/redis_unauth.go)、[redis_lua.go](../internal/propagation/exploit/redis_lua.go)
- [types.go](../internal/propagation/exploit/types.go)、[registry.go](../internal/propagation/exploit/registry.go)
- [cmd/propagator-worker/main.go](../cmd/propagator-worker/main.go)、[auto.go](../cmd/propagator-worker/auto.go)、[artifact.go](../internal/propagation/artifact.go)
- [internal/persist/persist.go](../internal/persist/persist.go)、[internal/persist/shellinit.go](../internal/persist/shellinit.go)、[internal/persist/userunit.go](../internal/persist/userunit.go)、[internal/agent/postexploit.go](../internal/agent/postexploit.go)
- [internal/stealer/stealer.go](../internal/stealer/stealer.go)
- [internal/linuxvuln/catalog.go](../internal/linuxvuln/catalog.go)、[internal/evasion/probes_linux.go](../internal/evasion/probes_linux.go)
- [RESEARCH-LINUX-VULNS.md](RESEARCH-LINUX-VULNS.md)、[RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md)、[../ANALYSIS.md](../ANALYSIS.md)

---

## 14. 最终回报摘要（给主代理）

**报告路径**：`Y:\do\atomic-lab\research\RESEARCH-CLOUD-CONTAINER-BOTNETS.md`（仅写文档；未运行利用、未连接真实云/容器、未读取或外泄实验室 token）。

**Top 5 趋势**：

1. **暴露的运维控制面仍是主入口**：Docker Engine API（2375/2376）、匿名 Kubernetes API、kubelet 10250、Redis、YARN 等“合法管理能力”持续被挖矿/DDoS 生态利用；不依赖 0day。
2. **Docker 生态被当作分发器与编排器**：恶意 Docker Hub 镜像、宿主根绑定、Docker Swarm 加入攻击者控制面、Sliver/矿工；2024 TeamTNT 与 Datadog 样本是代表。
3. **Kubernetes 攻击从“匿名 API 挖矿”升级为“工作负载身份 + 节点逃逸 + 规模化横向”**：2024 DERO 的匿名角色/Docker Hub 镜像 → 2026 Realm C2 的 Argo Workflows/Gogs、SA token、特权容器逃逸、300+ 节点。
4. **持久化依赖编排器自愈与传统宿主机制的组合**：DaemonSet/CronJob/Deployment + cron/systemd/authorized_keys/`ld.so.preload`/immutable 锁定；清进程不等于清除。
5. **供应链与云元数据是绕开容器边界的两条侧路**：PyPI/npm 投毒、Actions 标签劫持/Shai-Hulud；IMDSv1/ECS 任务凭据窃取。Aisuru/Kimwolf 是 IoT DDoS 生态，不应误并入容器蠕虫。

**最值得先做两项**：

1. **Docker API 插件生产化 + 宿主交接/生命周期修复（V-21）**：现有插件已能建特权容器、exec、投递，但 worker 投递后立即 `Executor.Close()` 强制删容器，`nohup` 的 agent 会随容器消亡；必须先补 `ephemeral-exec` 与 `host-handoff` 分流、宿主挂载/namespace 启动、存活与回滚验证，并增加 2376/TLS、镜像/工具/架构探测。成本 M、收益最高、风险高（仅一次性隔离环境）。
2. **Kubelet 10250 分层插件（V-29，先 CheckOnly 后受控 exec）**：仓库当前完全没有 K8s/kubelet/etcd 实现；2024 Datadog 与 2026 Wiz 均证实 kubelet/节点横向是核心面。先只读 TLS/匿名 `/pods`/`/runningpods` 三态识别（401/403 不算漏洞），再独立门控受控执行；成本 M、收益高、风险高。

**仓库静态结论要点**：`V-21` 仅支持 `http://…:2375`；`V-20` 仅无害 SET/GET/DEL；`V-22` 是旧的 CVE-2022-0543 专用链；投递白名单含 `docker-exec`/`redis-lua-rce`；`internal/stealer` 只能读文件系统可见的云凭据，无主动 IMDS/ECS 探测；`internal/persist` 宿主持久化基础较全但非容器感知；Kubernetes/kubelet/etcd/IMDS 相关 Go 代码 grep 零匹配。以上均为静态结论，mock 通过不等于真实环境已验证。
