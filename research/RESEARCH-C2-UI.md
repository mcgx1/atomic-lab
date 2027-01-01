# Atomic-Lab C2 控制台 UI/UX 竞品调研与改进方案

> 调研角色：c2-ui-research（只做公开资料调研与设计分析）  
> 审阅对象：[dashboard/index.html](../dashboard/index.html)、[dashboard/server.mjs](../dashboard/server.mjs)、[c2-dashboard.png](../evidence/c2-dashboard.png)  
> 资料时间：2027-01-01（主机时钟）；GitHub / 官网页面会继续变化，以下为检索时快照。  
> 约束：未启动、未访问任何真实 C2 服务；未改动 dashboard 任何文件；未读取或输出实验室 token。公开截图只下载到系统临时目录做目视核对。

> **并发修改说明（重要）**：本报告的 dashboard 审计基线是 21:05 读取的 `index.html`（43,448 bytes、341 行）及当时的 `server.mjs`（12,371 bytes）。调研期间另一个进程在 21:07 将 `index.html` 更新为 62,729 bytes，新增了 `#view-attack` 攻击/压测表单、任务表与 Worker 状态渲染；这不是本代理的改动。21:08 再次核对：CSS 中 `--dim`、主按钮渐变、`div` 导航/页签、3 秒整页轮询、手写 modal、快捷按钮的 900ms 复位逻辑均仍在，故 P0-1～P0-5 与动作反馈项仍成立；原先的“压测 Stress 死导航”已被并行更新修复，**不再计入差距清单**。下文未特别说明时，行号指初次读取的基线；函数名/CSS 选择器在两版中通用。

---

## 0. 结论先行

**方向判断：不需要重写，也不建议引入 React/Vue。** 现有面板已经有完整、统一的视觉语言和可用的核心工作流，主要差距不在“好不好看”，而在于：

1. **状态是否真实、可追溯**：界面写着 `LIVE / streaming`，实际是每 3 秒 `fetch` 轮询；缺少“最后更新时间 / 正在重连 / 数据已陈旧”的表达。
2. **从“列表大屏”升级为“实体工作台”**：竞品普遍支持点进一个 Agent / Callback 后在同一工作区看任务、结果、文件、进程、时间线和活动；我们目前只有列表和快捷按钮。
3. **异常优先**：Worker 离线、Agent 掉线、任务失败分散在不同页面，顶部只显示 C2 在线；应有一条全局健康条 + 可点击的待处理事项。
4. **细节可达性**：`--dim` 次要文字对比度只有 2.73–3.18:1；主按钮白字在渐变亮端只有 2.43–3.68:1；大量 10–11px 小字和不可聚焦的 `div` 导航/页签。
5. **少量高杠杆交互**：`Ctrl/Cmd+K` 命令面板、任务详情抽屉（生命周期 + 复制 + 取消）、传播拓扑 SVG、可读的命令历史。这些都不需要重依赖。

### 最值得借鉴的 5 个点

| # | 借鉴点 | 标杆来源 | 落到 Atomic-Lab 的做法 |
|---|---|---|---|
| 1 | **态势条 + 异常优先**：状态不只报“在线”，还把需要人处理的事放最显眼处 | Wazuh 的 Active / Disconnected / Pending / Never connected 四态；Cloudflare One 的 Analytics → Logs 下钻；Sliver GUI 的 Overview / Sessions / Beacons | 顶栏下加“C2 / Worker / Agents / 任务失败 / 待处理”健康条；点“2 离线”直接过滤 Agents，点“1 失败”直接过滤 Tasks |
| 2 | **Agent 中心工作台**：选中一个实体后在同一屏看它的状态、任务、输出、活动 | Sliver GUI 的 Overview topology、Sessions & Beacons dashboards、每会话 Files/Processes/Environment/Registry/Activity；Mythic 的 callbacks 上表 + 下方任务标签；Havoc 的会话标签页 | 点 Agent 行打开右侧抽屉或整页详情：概要 → 最近任务 → 活动时间线 → 原始信息；支持从详情直接发 ping/telemetry |
| 3 | **传播 / 会话拓扑图**：连线比卡片更容易看懂“谁从哪来、经过谁” | Havoc SessionGraph；Cobalt Strike 的 Pivot Graph；Sliver GUI Overview topology | Propagation 页用原生 SVG 画 `C2 Gateway → Worker → 目标 → 新上线 Agent`；只画真实存在的边，节点可点开详情 |
| 4 | **任务生命周期与结果阅读器**：不是只有一坨 JSON，而是状态、耗时、尝试次数、结果、可复制 | Mythic 的 callback 任务区；Elastic Security 的 Timeline / 详情 flyout；Cloudflare 的 evidence logs | 任务详情改为右侧抽屉：状态步进条 → 摘要 → 结果/请求标签 → 复制 JSON；活跃任务可直接取消（后端已有接口） |
| 5 | **Ctrl/Cmd+K 命令面板 + 键盘可达 + 克制的深色** | Grafana 的 `Ctrl+K` 全局搜索/切主题；Sliver GUI 可按名称跳 live session/beacon、可配快捷键、主题/终端对比度预览、`prefers-reduced-motion` | 原生 dialog 实现命令面板：跳转页面、搜 Agent、搜任务、发 ping、刷新；同时把导航/页签改成真按钮并加 `:focus-visible` |

**推荐技术与视觉**：保留 `Node http + 原生 HTML/CSS/JS`；用 **SSE（EventSource）** 取代“每个标签页各自轮询”，当前不需要 WebSocket。视觉继续走 **“深空态势 · 冷青指挥中心”**（现有方向的收敛版：少一点装饰性发光、更高的文字对比与信息密度控制），最多把琥珀色借来作为“需注意/非正常”的辅助色；不建议改成纯终端风或全站浅色。

---

## 1. 调研方法与证据口径

- **一手代码/清单**：GitHub API 读取仓库元数据、`package.json`、README/WIKI、源码入口；只读公开内容。
- **一手文档**：厂商/项目官方文档、官方用户手册、维护者 issue 回复。
- **截图目视核对**：下载并查看了 Havoc 的 `SessionGraph.png`、`Teamserver-LoggedIn.png`、`SessionConsoleHelp.png`；Starkiller 的 `ip_filtering.png`；Covenant wiki 的 `covenant-gui-dashboard.png`；CHAOS 的 `devices.png`、`shell.png`；Quasar 的 `remote-shell.png`。这些项目的配色、布局描述来自实际截图。
- **文档推断**：Mythic、Sliver GUI、NimPlant、Cobalt Strike 等未逐张核对截图的，只写文档明确可证的结构/技术栈，不杜撰像素级配色。Cobalt Strike 官网在本环境返回 403，4.12 改版信息来自官方博客的检索摘要与公开用户手册。
- **未能归属的条目**：`CHIPS?` 未找到可信的同名 C2 管理平台；`Venom` 更常见的是 payload 生成器而非 C2 面板。见 §3.1 的说明，不把它们当作 UI 标杆。

---

## 2. 当前界面基线（只读审计）

### 2.1 信息架构

| 页面 | 现有内容 | 数据/动作 |
|---|---|---|
| 总览 Overview | 4 个统计卡（在线 Agent、任务成功、传播作业、受感染资产）；在线节点表；实时活动流；最近任务表 | 全部由 `/api/overview` 快照渲染 |
| 受控节点 Agents | Agents 表：头像、ID、源 IP、OS/Arch、状态、版本、最后心跳、快捷操作 | Ping / Telemetry / Info 三个按钮直接 `POST /api/task` |
| 任务 Tasks | 全部/成功/进行中/失败·取消 页签；任务表；点击行弹 JSON 详情 | 仅客户端过滤 + 弹窗 |
| 传播 Propagation | Worker 状态条（状态/ID/PID/CIDR/投递物/启动停止）；新建传播作业表单；输出与 Worker 日志；传播 job 卡片 | `POST /api/worker/start|stop`、`POST /api/propagation/job`，写入流依赖 refresh |
| 任务控制台 Console | 左侧：目标 Agent、任务类型、Payload 模板与 JSON；右侧：C2 响应；底部提示 | `POST /api/task`；响应只保留最近一次 |
| 压测 Stress | 初次读取时侧栏有导航项但无对应视图；**21:07 的并行更新已补上 `#view-attack`、`TITLES.attack`、向量表单/任务列表/输出** | 当前可用；本报告不对该新页做完整评审，只将其视为已有功能页面，不再列为缺陷 |

### 2.2 视觉语言（目视 + CSS）

- **布局**：228px 固定侧栏 + 74px 顶栏 + 可滚动内容区；4 列统计卡；主区约 `1.75fr : 1fr`（节点表 + 活动流）；下方最近任务。
- **配色**：深海军蓝底（`#050912` / `#080e1a`）＋多层蓝黑表面（`#0c1524`、`#101c2f`）＋青色主强调（`#22d3ee`）＋绿/琥珀/红/紫/蓝语义色；两处低透明度径向渐变光晕。
- **形态**：14px 圆角卡片、细描边、渐变图标底座、激活项青色左竖条 + 光晕、状态胶囊；`Segoe UI / Microsoft YaHei` 正文、`Consolas` 等宽数字。
- **优点**：品牌识别完整；颜色 token 化；状态配色克制且几乎都带文字；信息层次在 1500×1000 下清楚；已有的任务模板、审计提示 callout、可滚动表格和空状态都不是从零开始。

### 2.3 实时与交互实现

- [index.html](../dashboard/index.html) 末尾：`refresh(false)` 后 `setInterval(() => refresh(false), 3000)`；每次取 `/api/overview`。
- 后端 [server.mjs](../dashboard/server.mjs) 的 `overview()` 每个请求都并发调用 C2 的 healthz、metrics、agents、tasks、propagation/jobs、assets、findings，再附带 worker 状态与日志尾；**没有 WebSocket/SSE**。
- 页面上的 `LIVE`、`streaming` 是静态文案，不是真实传输状态。
- 每次刷新用 `innerHTML` 重建统计、节点表、任务表、job 卡、活动流和 Console 的 Agent `<select>`；若用户正聚焦某个 mini-btn、选中文本或操作表单，DOM 会被替换。
- 模态框是普通 `div`，仅支持 `Esc` 与遮罩关闭；无 `role="dialog"`、`aria-modal`、焦点陷阱/焦点归还。
- 侧栏导航与任务页签是 `div` 绑定 `onclick`，无法 Tab 聚焦/Enter 激活。

### 2.4 可量化的可访问性问题

用 WCAG 相对亮度公式对当前 token 计算（普通正文需 **4.5:1**；大字号为 3:1；非文本控件边界 3:1）：

| 前景 / 背景 | 当前对比度 | 结论 |
|---|---:|---|
| 正文 `--text #e8f0fb` / `--panel #0c1524` | 15.93:1 | 通过 |
| 次要 `--muted #7f91ad` / `--panel2 #101c2f` | 5.33:1 | 通过（但字号常只有 11px） |
| 三级 `--dim #52617a` / `--bg #050912` | 3.18:1 | **不通过** |
| `--dim` / `--panel #0c1524` | 2.92:1 | **不通过** |
| `--dim` / `--panel2 #101c2f` | 2.73:1 | **不通过** |
| `--dim` / 输入底 `#07101d` | 3.04:1 | **不通过** |
| 白字 / 主按钮渐变亮端 `#0891b2` | 3.68:1 | **不通过** |
| 白字 / 主按钮 hover `#06b6d4` | 2.43:1 | **不通过** |
| 白字 / 主按钮渐变暗端 `#0e7490` | 5.36:1 | 通过 |
| 白字 / 建议 hover `#0b7285` | 5.59:1 | 通过 |

`--dim` 被用于表头、Agent 的 `src/os · arch`、日志元信息、卡片底部说明、模态框键名等 **10–12px 关键信息**，不是纯装饰。主按钮是 12–13px 白字，渐变的部分区域不达标。

**建议 token**：`--dim: #7d90aa`（对 bg/panel/panel2/shell 分别约 6.11 / 5.61 / 5.24 / 5.85:1）；主按钮用 `linear-gradient(135deg,#0e7490,#155e75)`，hover `#0b7285`，白字均 ≥ 5.36:1。`--muted` 保持；最小元信息字号提到 11.5–12px，mono 数字可用 12px。

---

## 3. C2 / 后渗透 / 红队管理平台竞品

### 3.1 竞品对比表

> 形态说明：CLI = 终端 REPL；Desktop = 原生桌面；Web = 浏览器；Electron = 桌壳装 Web 前端。  
> “实时”只写可证实的机制；未写表示公开资料不足以确认或主要靠手动刷新。

| 项目 | 形态 / 技术栈 | 核心页面与布局 | 亮点 / 可借鉴点 | 实时更新 | 主要来源 |
|---|---|---|---|---|---|
| **Mythic** | Web SPA；`MythicReactUI`：React 18.3、MUI v7、Apollo Client 3、`graphql-ws`、MUI X DataGrid/Charts、react-router；后端为 Docker 多服务（Hasura、Postgres、RabbitMQ 等） | 顶部图标栏；Active Callbacks 顶部表格列出回调；点击键盘图标在下方打开任务/进程/文件浏览器标签；payload、credentials、artifacts、browser scripts 等操作页；有浅/深主题 | 回调上表 + 下工作区的“主从”布局；表格虚拟化（react-virtualized/react-window）；浏览器脚本可自定义结果渲染；通知 snackbar | GraphQL subscription 走独立 WebSocket（`GraphQLWsLink` + `split` 区分 query/subscription）；JWT 自动刷新 | [仓库](https://github.com/its-a-feature/Mythic)、[package.json](https://github.com/its-a-feature/Mythic/blob/master/MythicReactUI/package.json)、[index.js](https://github.com/its-a-feature/Mythic/blob/master/MythicReactUI/src/index.js)、[Active Callbacks 文档](https://docs.mythic-c2.net/operational-pieces/active-callbacks)、[DeepWiki](https://deepwiki.com/its-a-feature/Mythic/1-mythic-overview) |
| **Havoc** | 原生桌面 + 团队服务器；Client 为 **C++/Qt**，Teamserver 为 **Go**（WIKI 明示）；非 Web | 顶部菜单 `Havoc / View / Attack / Scripts / Help`；上区 Sessions 表或拓扑图 + 右侧 Event Viewer；下区 Teamserver Chat、会话控制台、File Explorer 标签；Listener/Payload 独立子弹窗 | **Session Graph**：计算机/跳板节点 + 有向箭头，边和事件着色；会话标签页同时容纳终端、文件、聊天；命令 `help` 以表格内联在控制台；高度紧凑的 IDE 式布局 | 原生客户端与 teamserver 长连接；非浏览器 SSE/WS SPA | [仓库](https://github.com/HavocFramework/Havoc)、[WIKI](https://github.com/HavocFramework/Havoc/blob/main/WIKI.MD)、[SessionGraph 截图](https://raw.githubusercontent.com/HavocFramework/Havoc/main/assets/Screenshots/SessionGraph.png)、[LoggedIn 截图](https://raw.githubusercontent.com/HavocFramework/Havoc/main/assets/Screenshots/Teamserver-LoggedIn.png) |
| **Sliver**（核心 + 官方 GUI） | 核心是 Go server/client **CLI REPL**；官方 README 现指向 **Sliver GUI**：Electron 桌面，TypeScript + React + HeroUI/HeroUI Pro + Font Awesome；仍经原生 gRPC/mTLS 连接 | GUI：Overview 拓扑；Sessions 与 Beacons 两个 dashboard；独立互动工作区含 Files、Processes、Environment、Registry、Activity；Armory、Network、Deployments、Cloud Manager DNS、Loot、Credentials、Crack、hosted websites；Operator chat / sIRC；多窗口、多 operator 配置 | 现代产品化程度最高的一组：**Ctrl+K 按名称跳 session/beacon**，可配快捷键、多主题、`prefers-reduced-motion`、ANSI 颜色相对亮度预览；默认 **Eva UI** 为琥珀色调 + Monacoo 暗色 + 暗色 Ghostty；Classic 风格可切换；破坏性操作有主进程校验/审核流程 | GUI 经 gRPC/mTLS；状态流为原生 RPC，不是浏览器 SPA | [Sliver 仓库](https://github.com/BishopFox/sliver)、[sliver-gui](https://github.com/sliverarmory/sliver-gui)、[topology 文档](https://github.com/sliverarmory/sliver-gui/blob/main/docs/overview-topology.md) |
| **Empire + Starkiller** | Empire server：Python 3，CLI client；GUI **Starkiller**：现为 Vue 3 + Vite + Vuetify 4 + Pinia + vue-router + socket.io-client + Chart.js + Graphly-D3 的 Web 应用，作为子模块由 Empire API 提供；早期是 Electron 应用 | Dashboard；Agents、Listeners、Modules、Tasks、Process Browser、File Browser、Credentials、Chat、IP Filtering、Graph View；图标化窄侧栏 + 顶部标题/开关/聊天/铃铛；卡片和可分页表格 | 深炭灰底 + **暖琥珀主强调**（Add、toggle、active）非常克制；红=删除、 amber=可操作；Allowed/Denied 两卡并列形成天然对比；D3 图谱与 Chat/通知提示“操作台”属性 | 前端依赖含 `socket.io-client`，用于实时事件通道；无 Electron 运行依赖的当前 Web 形态 | [Empire](https://github.com/BC-SECURITY/Empire)、[Starkiller](https://github.com/BC-SECURITY/Starkiller)、[README](https://github.com/BC-SECURITY/Starkiller/blob/main/README.md)、[package.json](https://github.com/BC-SECURITY/Starkiller/blob/main/package.json) |
| **Covenant** | ASP.NET Core / C#，跨平台 Web；v0.5 起前端从 Angular 迁到 **Blazor Server**，后端用 **SignalR** hub；支持多操作员 | 左侧导航：Dashboard、Listeners、Launchers、Grunts、Tasks、Taskings、Graph、Data、Users；Dashboard 是白底多段表格：Grunts 表（可排序、分页）、Listeners 表、Taskings 表 | 老截图为白底浅色，蓝色链接+深色顶栏，朴素但信息直接；v0.5 后强调**无需刷新页面，LastCheckIn 等自动更新**；协作是产品核心 | Blazor Server + SignalR WebSocket 实时推送 | [仓库](https://github.com/cobbr/Covenant)、[v0.5 官方博客](https://specterops.io/blog/2020/06/04/covenant-v0-5/)、[截图](https://github.com/cobbr/Covenant/wiki/images/covenant-gui-dashboard.png) |
| **Metasploit / msfvenom** | 开源 Framework：Ruby；**CLI** `msfconsole` 交互 REPL，`msfvenom` 仅 payload 生成 CLI；商业 **Metasploit Pro** 提供浏览器 Web 界面，默认 `https://localhost:3790` | Pro 侧栏：Projects、Analysis（主机视图）、Sessions、Campaign、Modules、Tasks、Administration；流程覆盖 discovery → exploit → session → report | 以“项目 workspace”为容器组织多个任务与报告；分析页按主机提供 vulnerabilities、credentials、captured data、notes、tags、exploit attempts 多视图；msfvenom 本身无 GUI | 商业 Web 界面；具体传输机制非本次核查范围 | [Pro Web 界面](https://docs.rapid7.com/metasploit/metasploit-web-interface-overview/)、[Analysis Page](https://docs.rapid7.com/metasploit/touring-the-analysis-page/)、[msfvenom 文档](https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-msfvenom.html) |
| **Villain** | Python 3，**CLI** 伪 shell；管理多个 reverse TCP 与 HoaxShell sessions；支持兄弟节点协同 | 终端内 payload 模板、动态 prompt 在多个会话间切换、file upload、内存执行、ConPTY 升级、会话防御、多人模式 | 无官方 Web GUI；“上下文 prompt + 会话切换”本身就是 CLI 的导航体系；文档展示的是终端演示，不是管理面板 | 原生 socket/WebSocket 会话；无浏览器 UI | [仓库](https://github.com/t3l3machus/Villain)、[README](https://github.com/t3l3machus/Villain/blob/main/README.md) |
| **Merlin** | Go server/agent；独立 `merlin-cli` 经 **gRPC** 连接 server，多用户 | 终端菜单式 CLI：listeners、agents、modules 等；另有 `merlin-cli` 独立仓库 | 官方无第一方 GUI；可把 Merlin 作为 agent 接入 **Mythic**，从而复用 Mythic 的 React UI——插件化 UI 的典型例子 | gRPC；Mythic 集成时沿用 Mythic 的 WS subscription | [仓库](https://github.com/Ne0nd0g/merlin)、[README](https://github.com/Ne0nd0g/merlin/blob/main/README.MD)、[merlin-cli](https://github.com/Ne0nd0g/merlin-cli) |
| **CHIPS?** | 未找到可信、知名的同名 C2 管理面板 | — | 检索结果多指向国防部 CHIPS 杂志、ESP32-C2 芯片、Kawari 对话模板等无关内容。**本轮不采信、不将其纳入对比结论**；若指某个内部/小众项目，需要给出 repo 链接 | — | 本次检索无有效来源 |
| **NimPlant** | 轻量 C2；Nim（另有 Rust）implant + Python teamserver；**Next.js** 管理前端 + SQLite；Web 管理面默认 `http://localhost:31337` | Web GUI：Session 列表/选择、任务与输出、带 `(GUI)` 的命令表单（文件上传、inline-execute、upload 等）；README 自称 “Pretty web GUI”；支持 Telegram push hook | 单二进制轻量产品的 Web 管理面；不少命令“无参数调用”会弹出图形表单，降低记参数负担；记录所有交互与文件操作；默认**无认证**（README 明确警告不要暴露） | Python teamserver 原生 Web 会话；未确认使用 WS/SSE | [仓库](https://github.com/chvancooten/NimPlant)、[README](https://github.com/chvancooten/NimPlant/blob/main/README.md) |
| **PoshC2** | Python 3；模块化 server；PowerShell/C#/Python implant；项目根是 CLI | 无官方 GUI。`posh-server` + `posh` 交互终端；维护者在 issue #232 明确回复“不打算做 GUI，曾维护两个界面很困难” | GUI 之外的可借鉴交互：**上下文帮助、智能自动补全、历史与建议**；每次动作/响应带时间戳写入数据库并单独日志；Pushover/Slack 通知新 implant | CLI + 通知集成；数据库审计 | [仓库](https://github.com/nettitude/PoshC2)、[README](https://github.com/nettitude/PoshC2/blob/master/README.md)、[维护者 issue #232](https://github.com/nettitude/PoshC2/issues/232) |
| **AsyncRAT** | RAT；C# / .NET Framework 4.6+；Windows 桌面 GUI（server + builder），非 Web | 传统多窗口：Server 主窗口 + 客户端缩略图、客户端列表与右键动作；远程桌面、文件管理、Keylogger、Chat、密码恢复、插件系统、构建器与混淆配置 | 传统 RAT 的“列表 + 右键 + 子窗口”范式：以客户端为中心，操作从选中对象出发；功能多但视觉陈旧。对我们：适合借鉴**单对象详情/动作组织**，不适合照搬像素密度与视觉 | 原生 socket/长连接，非浏览器 | [仓库](https://github.com/NYAN-x-CAT/AsyncRAT-C-Sharp)、[CTID 镜像说明与截图](https://github.com/center-for-threat-informed-defense/adversary_emulation_library/tree/master/blind_eagle/Resources/AsyncRAT-C%23/Server) |
| **Quasar RAT** | RAT；C# / .NET Framework 4.5.2+（WinForms 风格）；Windows 桌面；仓库已归档 | 主窗顶栏客户端表（IP、Tag、User@PC、Version、Status、User Status、Country、OS、Account Type），选中行浅蓝；双击/菜单弹出独立 **Remote Shell** 黑色控制台窗口，另有 Remote Desktop、File Manager 等子窗 | **表格总览 + 单对象子窗口** 的典型；连接状态与账户类型在一行内；视觉是 Win2000/XP 时代亮色工具风。对我们：提示“客户端健康摘要可列化”，但不应复制其多层弹窗 | 原生 TCP/TLS；非浏览器 | [仓库（已归档）](https://github.com/quasar/Quasar)、[Remote Shell 截图](https://raw.githubusercontent.com/quasar/Quasar/master/Images/remote-shell.png) |
| **Venom** | 常见所指 `r00t-3xp10it/venom` 是 **Metasploit shellcode 生成/编译封装器**，不是 C2 管理面板；终端菜单，部分分支/衍生版本用 Zenity 对话框 | 生成 payload、起 multi-handler；无 Agents/任务/拓扑管理页面 | **不纳入 C2 UI 标杆**。同名 “Venom C2” 有个人 fork（如 Electron GUI 的小项目），但无广泛公信力，不建议当设计参照 | — | [r00t-3xp10it/venom releases](https://github.com/r00t-3xp10it/venom/releases)、[README 镜像](https://raw.githubusercontent.com/suriya73/venom/refs/heads/master/README.md) |
| **CHAOS** | RAT；Go 后端 + **Web 前端**；SQLite/PostgreSQL；默认 `http://localhost:8080` 登录；非 Web 桌面 | `Generate` 构建页面、`Connected Devices` 表格、`Remote Shell`、`File Explorer`；顶部深灰导航（CHAOS / Manage / About / 用户菜单）+ 居中白色卡片 | 截图显示的是**经典 Bootstrap 管理后台**：浅灰底、白卡、蓝色主按钮、深色顶栏、OS 蓝标签、Action 下拉；简洁清楚但品牌/态势感弱；连接列表可切页面到 shell | 页面 “Refresh” 手动刷新；未见公开的实时推送证据 | [仓库](https://github.com/tiagorlampert/CHAOS)、[README](https://github.com/tiagorlampert/CHAOS/blob/main/README.md)、[devices 截图](https://raw.githubusercontent.com/tiagorlampert/CHAOS/main/public/devices.png) |
| **Cobalt Strike** | 商业 C2（Fortra）；**Java 桌面客户端 + team server**；非开源、非浏览器 SPA | 顶部菜单；Sessions 表（ID/Internal/User/Computer/OS/Process/PID/Arch/Last 等）；Event Viewer 侧栏；会话控制台/文件浏览/聊天标签；可视化可在 **Pivot Graph / Session Table / Target Table** 间切换；Data Browser 汇总 screenshots、keystrokes 等 | 桌面时代的交互基准：极密集的表格式控制台、右键菜单、长连接 Event Log；4.12 官方博客称引入新 look & feel，更新全部可视化，Pivot Graph 显示 egress listener 名与 ingress pivot 类型（SMB/TCP）；Graph 和 Table 是同一批数据的两种视图 | 团队服务器长连接实时推送；无 Web UI | [MITRE ATT&CK S0154](https://attack.mitre.org/software/S0154/)、[官方用户手册](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/cobalt-4-8-user-guide.pdf)、[4.12 GUI 博客](https://www.cobaltstrike.com/blog/cobalt-strike-412-fix-up-look-sharp) |

**Sliver 生态补充**：除官方主推的 `sliverarmory/sliver-gui`，还有社区项目如 `9Insomnie/sliver_ui`（Web/桌面图形控制台，后端作为 Sliver client 经 gRPC 暴露 HTTP API）。这说明核心 CLI 通过稳定 RPC 接口可以被不同 UI 包装，但官方 GUI 才是一个项目对“桌面 Web 技术栈 + 运维体验”的完整答案。

### 3.2 截图目视结论（确证观察）

| 项目 | 实际看到的内容 | 对我们的意义 |
|---|---|---|
| **Havoc SessionGraph** | 2081×1224 深石板灰底；上方左侧是简单的拓扑：砖墙/火焰图标 → 3 个电脑图标，绿/紫两种有向连线，节点下两行小字（ID @ process/pid、用户）；右上 Event Viewer 黑底，日志行按绿/红/紫着色；下方 Teamserver Chat + 多个会话标签 + 大 File Explorer，左文件夹树、右文件表 | 拓扑不需要漂亮底图或 3D；节点 + 有向边 + 标签 + 颜色就够。图、事件流、细节工作区可以在一屏共存，但只适合宽屏；我们要分屏/抽屉化避免 1500px 下拥挤 |
| **Havoc LoggedIn / Console** | 极紧凑的平铺 UI：几乎无圆角、无卡片阴影、无装饰；灰蓝细边框；等宽文本；控制台用红/青高亮 ID/协议；每会话多标签；状态栏显示操作员 | “专业感”来自对齐、稳定的标签位置、终端可读性，而不只来自光晕。可借鉴其标签工作区与命令内联帮助；不照搬其小字号与密拥挤 |
| **Starkiller IP Filtering** | 深炭灰（近黑）画布 + 细灰边框；左侧只有图标的窄栏；标题小号灰白；琥珀色 Add/toggle；右侧聊天/铃铛；两张等宽卡片 Allow/Deny，红色圆形垃圾桶按钮，底部分页控件 | **单一暖色强调**比多色霓虹更高级；语义红只留给删除/危险；图标栏可大幅节省水平空间；但它的圆红按钮过大、视觉权重过强，我们的行内动作不应照搬尺寸 |
| **Covenant（wiki 旧截图）** | 白底；深灰顶栏；左栏线性图标 + 蓝字；Dashboard 是三张连续表格（Grunts、Listeners、Taskings）；表头带排序箭头，第一列蓝色链接，底部分页；几乎没有卡片 | 即使零装饰，只要表格排序/链接/分页清楚也专业。我们不需要为了“像 C2”而变丑；浅色方向可以走这种清爽但需现代化留白 |
| **CHAOS devices / shell** | 浅灰白底，深灰顶栏，居中白色圆角卡；大号标题 Connected Devices + 蓝色 Refresh；表格内 OS 用蓝色胶囊；右侧 Action 下拉；Remote Shell 页是白卡内等宽文本块 + 输入框 + 蓝色 Send | 经典 admin 模板：可读、低门槛；但缺少全局态势与实时语义。可作为“功能不多时不要过度设计”的提醒：我们的深色方向已经更强 |
| **Quasar Remote Shell** | WinForms 风浅色：主窗口是连接表，选中行浅蓝；独立 Remote Shell 子窗口纯黑控制台、等宽白字；标题里带 `[127.0.0.1:50158]` | 每个远端会话一个清晰的上下文窗口很重要；我们可用“抽屉标题里固定显示 Agent + task id”实现同样心智，不必开 OS 子窗 |

### 3.3 横向规律

**形态三派**

1. **CLI 派**（Sliver 核心、Merlin、PoshC2、Villain、Empire CLI、Metasploit 开源）：快、可脚本化、审计留在终端/数据库里。它们的 UI 经验不在视觉，而在**上下文帮助、自动补全、会话 prompt、通知钩子**。
2. **原生桌面派**（Havoc、Cobalt Strike、AsyncRAT、Quasar）：适合高频键盘操作、多窗口、低延迟；共同布局是“对象表 + 事件/终端面板 + 子窗口/标签”。
3. **Web 派**（Mythic、Starkiller、Covenant、NimPlant、CHAOS、Sliver GUI 的 Electron+React）：部署与协作更易；现代项目明显向 **图标栏/侧栏、全局搜索、命令面板、主题、可访问性、通知** 收敛。

**反复出现的核心对象与关系**

- 对象：Listener、Payload/Builder、Implant/Agent/Callback/Grunt、Task/Job、Credential/Loot、Event/Log。
- 关系：Listener/Payload → Agent → Task → Result；Worker/Job → 目标 → 新 Agent（传播/横向）。**所有这些平台都在让“对象之间的关系”可操作，而不是只展示计数。** 我们的 Propagation 页目前只到 job 卡片，是最大结构性缺口。

**实时机制谱系**

| 强度 | 机制 | 例子 | 适用 |
|---|---|---|---|
| 强实时、双向 | 原生 gRPC/长连接、WebSocket、SignalR | Sliver GUI、Havoc、Cobalt Strike、Covenant、Mythic（subscriptions）、Starkiller（Socket.IO） | 高频事件推送、终端的双向流、聊天 |
| 服务端单向推送 | SSE | （常见于可观测面板；Grafana Live 用 WS） | 我们此刻最合适：状态快照单向到浏览器，动作仍走 POST |
| 定时轮询 | `setInterval(fetch)` | 我们当前 3 秒轮询；CHAOS 手动 Refresh | 小数据、低交互成本，但延迟、重复请求、状态语义弱 |
| 外部通知 | Pushover / Slack / Telegram hook | PoshC2、NimPlant | 人不在屏幕前时告知“新 Agent / 新 shell” |

---

## 4. 现代安全运营 / SOC 仪表盘可借鉴实践

| 产品 | 类型 / 技术栈 | 界面组织与值得学的点 | 对 Atomic-Lab 的迁移建议 | 来源 |
|---|---|---|---|---|
| **Grafana** | 开源可观测平台；Go 后端 + React/TypeScript 前端 | 可视化类型完整：**Stat（大数字 + 可选 sparkline）**、状态时间线、状态历史、时间序列、表格、日志、**Node graph**、Geomap 等；`Ctrl/Cmd+K` 命令面板能搜 dashboard/folder、创建 dashboard/alert rule、定位页面、切深浅主题、返回上一层；Live 通过单个 WebSocket 每标签页多路复用 Pub/Sub | 借：Stat 卡（现在只有数字，可加最近 N 次心跳/任务成功率的迷你趋势）；**State timeline** 展示 Agent 在线区间；Logs 面板；Node graph 思路；`Ctrl+K`。不必：Geomap、复杂变量/插件体系 | [Visualizations](https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/visualizations/)、[Command palette](https://grafana.com/docs/grafana/next/administration/search/)、[Grafana Live](https://grafana.com/docs/grafana/v13.3/setup-grafana/set-up-grafana-live/)、[仓库](https://github.com/grafana/grafana) |
| **Wazuh** | 开源 XDR/SIEM；Wazuh Dashboard 是 OpenSearch Dashboards 的 fork（package 显示 React 18、EUI、TypeScript；Wazuh 4→5 插件）；Manager 收集 agents 事件 | Dashboard 模块化（Overview、Agents、Security events、FIM、SCA、MITRE ATT&CK 等）；Agents 管理里明确统计 **Active / Disconnected / Pending / Never connected**；README/文档解释 heartbeat keep-alive 超时后转 Disconnected；有 Agent groups、inventory | 四态 Agent 比二元 online/offline 更诚实：用 `last_seen + 阈值` 显示 `在线 / 超时未心跳 / 从未连接 / 待处理`；目前只有 API 返回 online 布尔时，至少把“离线多久”写出来。Overview 的“按状态汇总 + 分组”直接可借 | [Agent connection](https://documentation.wazuh.com/5.0/user-manual/agent/agent-management/agent-connection.html)、[wazuh-dashboard](https://github.com/wazuh/wazuh-dashboard)、[package.json](https://github.com/wazuh/wazuh-dashboard/blob/main/package.json)、[Dashboard 文档](https://documentation.wazuh.com/5.0/user-manual/wazuh-dashboard/navigating-the-wazuh-dashboard.html) |
| **TheHive** | 事件响应 / CIRM；旧开源仓库为 Scala/Play + 前端资产，现已归档、商业分发；当前官方文档为 TheHive 6 | 对象：Case / Alert / Task / Observable / TTP；**Preview vs Detail View**：预览在离开当前页的情况下看摘要；详情给完整字段、关联项与动作；支持标签、任务、可观测值和 TTP 目录；有主题设置 | 用**详情抽屉**实现“不离开任务列表就能看结果”；实体之间可关联（Task ↔ Agent ↔ Job ↔ Target）；TTP 映射对我们可简化为 `task type` 标签，不必上完整矩阵 | [Preview vs Detail](https://docs.strangebee.com/thehive/user-guides/analyst-corner/preview-vs-detail-view/)、[TheHive 仓库（已归档）](https://github.com/TheHive-Project/TheHive) |
| **Shuffle** | 开源 SOAR；React 18 + MUI（含 DataGrid）+ **Cytoscape** + CodeMirror 6 + Vite；AGPL；有工作流编辑器与执行历史 | Workflow editor 以节点图编排；每条执行有状态/结果；集成目录、app builder、文件与密钥管理；主界面深色主题 | 借：Propagation 用**无边拖拽的自动布局节点图** + 运行历史；任务结果用代码视图/复制。勿照搬：整套拖拽式 SOAR 编辑器、数千 app 集成，超出本地实验面板范围 | [仓库](https://github.com/Shuffle/Shuffle)、[frontend package.json](https://github.com/Shuffle/Shuffle/blob/main/frontend/package.json)、[shuffler.io](https://shuffler.io/) |
| **Elastic Security** | Kibana SIEM；TypeScript/React + Elastic EUI | Alerts 是分诊中心：KQL 搜索、时间选择器、Status/Severity/User/Host 下拉、字段内联过滤/复制、分组（最多三层）、批量操作、可定制列、Grid/Event Rendered 双视图、详情 flyout、状态 Open/Acknowledged/Closed、分关闭原因、标签、负责人、加入 Timeline/Case、关联进程树 | 借：失败任务“分诊”思路——筛选、inline 复制、`Open / Investigating / Resolved` 仅当后端支持状态后做；**不要**为了三个 Agent 引入完整 Case 管理。可先做任务搜索、失败优先分组、多选批量取消（后端支持时） | [Manage detection alerts](https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-alerts)、[kibana](https://github.com/elastic/kibana)、[EUI](https://github.com/elastic/eui) |
| **Tailscale Admin Console** | SaaS 管理台；闭源，具体前端栈未核实 | Machines 页可按 **Last seen** 过滤：是否 connected、not connected、在某时间之前/最近分钟/小时/天/周/年出现；可筛选设备、用户、OS 等；条目有设备名、用户、OS 图标、状态/最后出现 | 直接把 “Last seen” 当作一等筛选维度：`全部 / 在线 / 最近 5 分钟 / 超过 1 小时 / 从未`。我们的 `last_seen` 已有，只差表现层。也提示顶部用相对时间 + hover 绝对时间 | [Filter devices](https://tailscale.com/docs/features/access-control/device-management/how-to/filter)（检索摘要可得；抓取时官网曾超时） |
| **Cloudflare One / Zero Trust** | SaaS 安全访问平台；闭源 | Insights 把入口分成 **Analytics Overview**（全局使用）、**Analytics Dashboards**（时间序列趋势）、**Logs**（事件级调查）、**DEX**（设备/网络性能）；日志覆盖管理员活动、Access 认证、Gateway 活动、SSH 命令、posture、tunnel 审计；排障路径是 Overview → Logs → DEX 逐层下钻 | 我们的层级应是 **态势（数字）→ 活动趋势（短 sparkline）→ 事件/原始日志**；每次从 Overview 卡片点击都应能跳到对应筛选后的列表。保留原始日志证据，不只给聚合数 | [Cloudflare One Insights](https://developers.cloudflare.com/cloudflare-one/insights/) |

### 4.1 可迁移的组件清单

| 组件 | 标杆 | 对我们是否值得做 | 备注 |
|---|---|---|---|
| 态势总览卡（主数字 + 变化/占比） | Grafana Stat、Wazuh、Cloudflare | 已有，值得增强 P1 | 加迷你趋势/分母口径 tooltip；不要做 3D 或仪表盘速度表 |
| Agent 健康与心跳 | Wazuh 四态、Tailscale Last seen、Quasar 表 | **P0** | 在线/离线文字 + 最后心跳相对时间；超时阈值明确；陈旧数据醒目标记 |
| 任务时间线/状态步进 | Mythic tasks、Elastic Timeline、Sliver Activity | **P0（保守推导）/ P1（真实事件）** | 后端若无逐状态事件，只展示已知 `created_at/updated_at/attempts`，标明不是逐阶段实测 |
| 传播/会话拓扑 | Havoc Graph、Cobalt Pivot Graph、Sliver topology | **P1** | 原生 SVG 分层图；节点数少，不用力导向物理引擎 |
| 地理地图 | Grafana Geomap、Cloudflare 地图类视图 | **不建议** | 本实验全是 `127.0.0.1` 回环，地图没有信息量 |
| 日志流 | Grafana Logs、Cloudflare Logs、PoshC2 审计 | **P0/P1** | 当前有活动流；加级别过滤、关键字搜索、暂停跟随、复制原始行、完整日期；SSE 后改为推送 |
| 命令历史 | PoshC2 历史/自动补全、Sliver 命令面板 | **P1** | localStorage 保存最近 ~50 次 `{type,target,payload,time,task_id}`；支持重放与再次发送 |
| 键盘快捷键 | Grafana Ctrl+K、Sliver GUI 可配快捷键 | **P1** | Ctrl/Cmd+K、`g` 序列导航、`/` 聚焦搜索、`?` 帮助；输入框内不触发 |
| 通知 | Mythic snackbar、Starkiller 铃铛、PoshC2 Pushover | **P1** | 页内通知中心（铃铛 + 未读）；仅状态跃迁时弹 toast；不刷屏、不自动外发到第三方 |
| 主题切换 | Grafana、TheHive、Sliver GUI | **P2** | 深色是主场景；可做“高对比”或可选浅色，先用 CSS variables，不要多主题配色分裂 |
| 响应式布局 | Grafana、Tailscale | **P2** | 桌面优先；<1100 收起侧栏为图标；<720 卡片单列、表格横向滚动。手机不是当前主战场 |
| 颜色可访问性 | Wazuh/Elastic 语义化、Sliver ANSI 亮度预览 | **P0** | 颜色永远配文字/图标；修 `--dim` 与主按钮；状态不能只靠色相区分；尊重 reduced motion |

---

## 5. Atomic-Lab 差距清单与优先级

### 5.1 必须保留的好东西

- 深色冷青品牌、侧栏/顶栏骨架、卡片和胶囊的整体统一性。
- 总览 → Agents / Tasks / Propagation / Console 的心智模型；对本地实验够用，不要学 Mythic/Havoc 加一大堆菜单。
- 表单里的模板 chips、`check_only` 默认勾选、明确的范围提示、Token 留在后端不暴露给浏览器的设计。
- 任务行的请求/结果可回看、活动流把原始 msg 映射为可读标题、错误有红/琥珀/绿语义。
- 单文件低门槛部署、零前端依赖；这是当前产品优势，不应为了“像竞品”换栈。

### 5.2 P0 —— 信任、可用性、可访问性（优先做，改动小、收益高）

| ID | 差距 / 问题 | 证据 | 改进建议 | 参考 | 工作量 |
|---|---|---|---|---|---:|
| **P0-1** | 实时状态不真实：`LIVE/streaming` 实际每 3 秒轮询；无“数据新鲜度/重连/陈旧” | index.html 220、327、338；server 无流式端点 | 先改用真实文案 **`每 3 秒轮询`**；顶栏显示 `最后更新 hh:mm:ss` 与延迟；请求失败时保留上次数据但标 **“数据已陈旧 · 重连中”**，不要只把 C2 圆点变红；P1 再换 SSE | Wazuh 连接状态、Tailscale Last seen、Grafana Live 对实时/软实时的界定 | S |
| **P0-2** | 没有全局健康/待处理视图：Worker 离线、离线 Agent、失败任务被埋在页面里 | 顶栏只 `C2 ONLINE/OFFLINE`；worker 只在 Propagation 页；`worker` 数据其实已在 `/api/overview` 返回 | 在顶栏/统计卡上方加 **Health Strip**：C2、Worker、Agents online/offline、Tasks 活跃/失败、Jobs 失败；异常项用琥珀/红并做成按钮，点后进入对应筛选视图 | Cloudflare 的 Overview→Logs；Wazuh 多状态汇总；Sliver GUI Overview | S |
| **P0-3** | `--dim` 对比度不达标，关键元信息 10–11px；主按钮渐变亮端白字不达标 | CSS 8、40–42、46–49、80–81、105–113、147–148；对比度计算见 §2.4 | 采用 §2.4 建议 token；元信息 min 11.5px；去掉过度字距；主按钮改深青渐变；图标/按钮至少 28px 高点击区 | WCAG 1.4.3 / 1.4.11 / 2.5.8；Sliver GUI 的 ANSI 对比度预览意识 | S |
| **P0-4** | 键盘/读屏可达性：导航和页签是 `div`；toast 无状态语义；自定义 modal 不管理焦点 | index.html 23–28、190–196、330–331；CSS 无 `:focus-visible` | 导航/页签改 `<button>` 或 `<a>`，提供 `aria-current`、`role=tablist/tab/aria-selected`；全局加 `:focus-visible` 环；toast 容器 `aria-live=polite`；用原生 `<dialog>` 替代手写 modal | WAI-ARIA APG；TheHive Preview/Detail 的“浮动摘要不离开当前页”思路 | M |
| **P0-5** | 任务详情只是 JSON，不是可行动的工作面；**后端有取消接口但 UI 未接**；无复制/耗时/结果摘要 | index.html `showTask()` 只 `JSON.stringify`；HTML 无 cancel 按钮；server.mjs 227–231 已有 `/api/task/:id/cancel` | 改右侧抽屉：标题 + 状态 + Agent + 时间 + 尝试次数；Result 摘要卡 + 可折叠 Raw JSON + Copy 按钮；`pending/assigned/running` 显示 **取消任务**（确认 + 禁用态 + 结果反馈）；如无 per-state 时间戳，不伪造时间线 | Mythic callback 任务区；Elastic 详情 flyout / Timeline；Havoc 会话标签上下文 | M |
| **P0-6** | 快捷按钮缺少与请求绑定的反馈：Ping/Telemetry/Info 都是只读低风险动作，但按钮在 900ms 后机械恢复，和请求是否完成无关；成功只弹一次 toast，不带 task_id/查看入口 | index.html 基线 307–310、330；并行更新后见 360、365 附近 | 三个只读动作保留一键，不必每次确认；请求期间禁用直到 Promise settle；成功 toast 带 `task_id` + “查看任务”按钮，失败保持可重试并显示原因；真正有副作用的动作（启动/停止 Worker、创建 exploit/auto 作业、任意 custom 任务）才加影响摘要 + 二次确认，并采用危险按钮层级 | Havoc/Sliver 对破坏性操作的确认边界；Elastic 行内动作作用于明确选中对象 | S/M |

### 5.3 P1 —— 从“列表”升级到“操作台”（中等工作量）

| ID | 改进 | 具体布局/行为 | 参考 |
|---|---|---|---|
| **P1-1** | **SSE 状态流** | 后端单例 poller 每 2–3 秒拉一次 `overview()`，向所有同源标签广播 `snapshot`；连接后立即推一帧，15s 心跳；前端 `EventSource` + 轮询降级；POST 成功后立即刷新 | Grafana Live 的 Pub/Sub 思路，但用更轻的 SSE；实现见 §6.2 |
| **P1-2** | **Ctrl/Cmd+K 命令面板** | 原生 `<dialog>` + 输入框 + 结果列表：跳转全部页面（含 21:07 新增的 Attack）；搜索 Agents（名称/IP/OS）；搜索 Tasks（ID/type/状态）；动作 “刷新数据 / 下发任务 / 创建传播作业”；↑↓ 选择，Enter 执行，Esc 关闭；底部显示快捷键提示 | Grafana command palette、Sliver GUI |
| **P1-3** | **Agent 详情抽屉 / 工作台** | 点击 Agent 名称或行 → 从右侧滑出 560px 抽屉（或宽屏右栏）：头部固定（名称、ONLINE/OFFLINE、OS/arch、source_ip、version、last_seen）；正文标签：概览（版本、首次/最后心跳、所属 worker/来源）、任务（该 Agent 的 task 列表+状态）、活动（agent_id 过滤的日志）、原始 JSON；底部固定动作条 Ping/Telemetry | Sliver GUI 的 overview + sessions workspace；Mythic callbacks + 下方面板；TheHive detail view |
| **P1-4** | **传播拓扑 SVG** | Propagation 顶部：三列分层 `C2 Gateway / Worker` → `Jobs（按状态）` → `Targets / new Agents`；仅当 job 有 worker、target 或 delivered 统计时才画边；节点内显示 label + 状态点 + 数字；悬停/聚焦高亮邻接；点击节点过滤下方 job 卡片；右侧小图例；小数据集不做缩放/拖拽 | Havoc SessionGraph、Cobalt Strike Pivot Graph、Sliver GUI Overview topology、Shuffle（仅自动布局思路） |
| **P1-5** | **活动流升级为可筛选审计栏** | 标题 “活动” 旁：全部 / 连接 / 任务 / 错误 过滤；按 agent_id 或关键字搜索；`暂停跟随` 开关（悬停时自动暂停/手动）；每行 `<time>` 带完整 date+time 与 tooltip；`复制行`、`复制原始 JSON`；新事件插入时显示 “N 条新事件” 而非跳顶抢滚动 | Grafana Logs、Cloudflare event logs、PoshC2 全量审计 |
| **P1-6** | **任务分诊：搜索 + 排序 + 多选** | Tasks 页：一个搜索框（ID/type/agent）、时间范围（1h/24h/all）、状态 chips（保留现有全部/成功/进行中/失败）、排序（最新/最旧/耗时）；表头可排序；多选后 `Selected N` 批量取消（仅支持取消的活跃任务），失败任务“复制错误”；每页 20/50 或“显示更多” | Elastic Security Alerts：KQL 简化为普通包含搜索（不要上查询语言）；分组/批量动作 |
| **P1-7** | **增量渲染与焦点保护** | 每次 snapshot 后用稳定 key（agent_id/task id/log fingerprint）做按行 diff；未变化的表格不重建；抽屉/对话框打开时冻结后台列表更新，只更新底部 “有 N 条更新”；保留用户选中的 tab、滚动位置、表单输入；toast 仅在状态跃迁（新失败/掉线/上线）时触发 | Sliver GUI 的 workspace 状态持久化；主流 SPA 的 keyed render；我们的 3 秒整页 `innerHTML` 是目前最大的隐性体验债 |
| **P1-8** | **URL 深链与浏览器历史** | `#/overview`、`#/agents`、`#/tasks?agent=...&state=failed`、`#/tasks/<id>`；`hashchange` 可前进后退；刷新保留当前页与筛选；任务详情可复制链接 | Tailscale/Elastic 的过滤条件可分享；Grafana 的 dashboard 链接 |
| **P1-9** | **下发任务表单体验** | Agent 选择显示在线状态点；Payload JSON 编辑器加行号、简单语法着色/括号匹配（可手写，也可选 CodeMirror 6 单模块）；解析失败在字段下方显示行列；`预览请求` 折叠区展示将提交的 JSON；下发成功后右侧结果卡加入“历史记录”而非被下一次覆盖；危险类型二次确认 | Shuffle 用 CodeMirror 的代码编辑；PoshC2 的上下文帮助；NimPlant 的 GUI 参数表单 |
| **P1-10** | **通知中心** | 铃铛 + 未读数：新失败任务、Worker 停止、离线 Agent、新 Agent 上线、job 失败；条目可跳详情/标记已读；桌面通知可选；toasts 最多同时 3 条、可手动关闭、错误停留更久；不使用声音（实验场无需惊扰） | Starkiller 铃铛、Mythic snackbar、PoshC2 的 Pushover/Slack（我们可以 P2 再接外部通知） |

### 5.4 P2 —— 锦上添花，不影响本地实验核心

- 主题切换 / 高对比主题；若做，用 `data-theme` + CSS 变量，先保证深色完美。
- 移动端专用布局（底部 tab / 卡片式任务、虚拟终端键盘）；当前本地 Windows 桌面使用，优先级低。
- 导出任务/日志为 JSON/CSV、生成实验复盘 Markdown；有价值但可在 P1 后按需。
- 命令历史持久化与搜索（localStorage/IndexedDB）；如果 P1 已记录，P2 加全文搜索。
- Hash 路由的参数同步与“最近访问”快捷方式。
- 轻量 sparkline（用内联 SVG，不引 Chart.js）展示 1h 内 online agents / task throughput；3 个 Agent 的实验可能几乎没有趋势，先确认有历史数据再画。
- 多操作员/评论/聊天、RBAC 角色、审批流：只有出现第二个操作者才需要，当前单本地 admin 是过度设计。
- 国际化（i18n）：当前中英混排已可读，不是优先项。

### 5.5 明确不做 / 暂不做（“花哨但对本地实验无必要”）

| 不做项 | 原因 |
|---|---|
| 地理地图、世界攻击态势大屏、3D 地球、粒子/扫描线背景 | 目标全是 `127.0.0.1`/隔离网段；无地理数据，纯装饰还会降对比、耗 GPU、分散注意 |
| 物理引擎力导向图、自由拖拽画布 | 3–20 个节点用固定分层布局更稳定，力导向会漂移、重叠、需要保存坐标；Cytoscape 若未来节点很多再考虑 |
| 为“实时”上 WebSocket/GraphQL subscriptions | 单向快照 SSE 足够；WebSocket 增加心跳、重连、代理、状态同步复杂度，等有交互终端/聊天再做 |
| 完整 SOAR 工作流编辑器（Shuffle 式） | 传播表单/Job 是固定流水线，不需要用户拖拽节点编程 |
| 全量 Case/Alert/RBAC/合规框架 | 本地实验不是 SOC 值班台；保留轻量即可 |
| 多套主题、音效报警、桌面宠物/游戏化积分、运营头像/天气 | 不提升判断或操作效率 |
| 原生桌面/Electron/Qt 重写 | 浏览器可达、零安装是当前优势；Sliver GUI/Starkiller 用 Electron 是因为它们要复用 Web 技术并接 RPC，我们无需 |
| 每 3 秒整页重建的美化动画 | 先解决真实性与焦点保持；入场 `fade` 已经足够；尊重 `prefers-reduced-motion` |

---

## 6. 整体视觉方向建议

| 方向 | 关键词与视觉规范 | 适合场景 | 对我们的评价 |
|---|---|---|---|
| **A. 深空态势 · 冷青指挥中心（推荐，延续并收敛现有）** | 底 `#050912`；表面 3 级 `#0c1524 / #101c2f / #132238`；边框低亮蓝灰；主强调青 `#22d3ee` 仅用于 active、关键数字、链接焦点；绿=正常、琥珀=注意、红=失败、紫只用于 propagation 类目；阴影/光晕减少约一半，卡片半径 12px；标题 20px/650，正文 13px，元信息 11.5–12px；数字等宽 tabular；所有状态配文本+点/图标；主按钮深青渐变，danger 才有红描边/红底 | 长时间盯盘、夜间本地实验、截图交付 | **最佳**：保留品牌资产，改动 CSS token + 组件；竞品中 Sliver GUI（琥珀暗色）、Starkiller（炭黑+暖色）、Havoc（石墨灰+语义色）共同证明“暗色 + 低彩度底 + 单一强调”比多色霓虹更耐看 |
| **B. 终端琥珀 · 石墨工具风** | 近黑石墨 `#15161a`/深灰表面；琥珀 `#f5a524` 主强调；绿色/红色终端语义；边角 4–6px；更细的描边；正文/标签偏等宽（JetBrains Mono / Cascadia Mono）；顶部图、下方纯文本终端；可选扫描线关闭 | 红队个人操作员、偏好 IDE/终端审美、演示“黑客风” | 可作为**可选主题或局部风格**（琥珀只用于需注意项、Console 面板），不建议整站默认：中文等宽小字密度大时比 Segoe UI 更难读；Havoc 的紧凑 + Sliver Eva amber 可参考，不要复制其拥挤与极低对比 |
| **C. 企业 SOC 清爽风（浅色）** | 白/极浅灰底 `#f6f8fb`；白卡 + 1px `#dbe3ee`；深石板文字；蓝青主按钮 `#0b7285`；红色仅错误；更充裕留白；表格斑马纹与 hover；状态徽章浅底深字；浅色地图/拓扑 | 投影、打印报告、白天办公/管理层查看 | 适合另做**浅色主题**，但不建议推翻现有深色默认；Covenant 旧截图/CHAOS/Elastic 表明浅色表格能很清晰，但让“实时指挥中心”的品牌感减弱，还需要重新校色全部语义色，投入/收益不如先做 P0 |

**最终建议**：以 **A** 为唯一默认方向；把 B 的 **琥珀注意力色、等宽数字、终端面板可读性** 融入 A；C 留作未来可选的 CSS variables 主题。不要三套同时上，导致组件、对比度、截图标准分裂。

---

## 7. P0 原型方案（布局线框 + 可直接改造的片段）

### 7.1 全局健康条 + 可行动异常（P0-1/P0-2）

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│  总览 Overview                              最后更新 21:04:05 · 每 3 秒轮询         │
│  Atomic-Lab 控制中心 · 实时态势             [C2 ● 正常] [Worker ● 离线] [3/3 在线]  │
│                                             ⚠ 待处理  2 offline ›   1 failed ›     │
├───────────┬────────────────────────────────────────────────────────────────────────┤
│ 侧栏      │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐                 │
│ 总览      │  │ 在线 Agent│ │ 任务成功  │ │ 传播作业  │ │ 目标资产  │                 │
│ Agents    │  │ 1 / 3    │ │ 7 / 18   │ │ 2 / 2    │ │ 0 / 1    │                 │
│ ...       │  └──────────┘ └──────────┘ └──────────┘ └──────────┘                 │
└───────────┴────────────────────────────────────────────────────────────────────────┘
```

规则：

- `C2` 看 `state.c2.status === 'ok'`；`Worker` 看 `state.worker`（后端 `overview()` 已返回，不必新增 API）；`Agents` 从 `state.agents` 计算；`Tasks` 从 `state.tasks` 或 `metrics.tasks.by_state`；`Jobs` 从 `state.jobs`。
- **数据新鲜度**用 `state.collected_at` 本地时钟换算：`刚刚 / 3 秒前 / >15 秒·陈旧`；失败时保留最后成功画面，但加醒目“重连中/数据已陈旧”，而不是整页清空。
- 异常 chip 必须是 `<button>`：`2 offline` → `go('agents')` 后自动筛离线；`1 failed` → `go('tasks')` 后自动 `taskFilter='failed'`。没有异常时显示安静的 `全部正常`，不要闪绿光。
- 文案例子：轮询阶段写 **“每 3 秒轮询”**；接 SSE 后写 **“实时推送 · 上次事件 2 秒前”**。绝不静态写 `streaming`。

语义化结构示意：

```html
<!-- 顶栏下、统计卡上方；每个状态都是可聚焦的真实按钮 -->
<section id="health-strip" class="health-strip" aria-label="系统健康摘要">
  <span class="health-item" data-health="c2">
    <span class="dot"></span><span class="health-label">C2</span><strong id="health-c2">连接中…</strong>
  </span>
  <button class="health-item" type="button" data-goto="propagation">
    <span class="dot"></span><span class="health-label">Worker</span><strong id="health-worker">—</strong>
  </button>
  <button class="health-item" type="button" data-goto="agents">
    <span class="dot"></span><span class="health-label">Agents</span><strong id="health-agents">—</strong>
  </button>
  <button class="health-item" type="button" data-goto="tasks">
    <span class="dot"></span><span class="health-label">任务</span><strong id="health-tasks">—</strong>
  </button>
  <span class="health-spacer"></span>
  <span class="health-freshness" id="freshness">等待首次更新…</span>
</section>
```

```css
.health-strip{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 16px;
  padding:10px 14px;border:1px solid var(--line);border-radius:12px;background:rgba(12,21,36,.72)}
.health-item{display:inline-flex;align-items:center;gap:7px;min-height:30px;padding:4px 10px;
  border:1px solid transparent;border-radius:8px;background:transparent;color:var(--muted);
  font:inherit;font-size:12px;cursor:default}
button.health-item{cursor:pointer}
button.health-item:hover{border-color:var(--line2);color:var(--text);background:rgba(34,211,238,.05)}
.health-item .dot{width:7px;height:7px;border-radius:50%;background:#64748b}
.health-item[data-tone="ok"] .dot{background:var(--green);box-shadow:0 0 6px rgba(52,211,153,.6)}
.health-item[data-tone="warn"] .dot{background:var(--amber)}
.health-item[data-tone="bad"] .dot{background:var(--red)}
.health-item[data-tone="warn"] strong{color:#fcd34d}.health-item[data-tone="bad"] strong{color:#fda4af}
.health-freshness{margin-left:auto;font:12px Consolas,monospace;color:var(--muted)}
.health-freshness.stale{color:#fcd34d}
```

> 可访问性：颜色是增强，`strong` 文本本身表达状态；`aria-live` 只用于 `freshness` 或 toast，不要每 3 秒把整个健康条设为 live region 反复朗读。

### 7.2 任务详情右侧抽屉 + 生命周期（P0-5）

```
┌──────────────────────────────── 任务详情 ────────────────────────────────────────┐
│ persist_install · d02ce7df91                              [succeeded]     [×]    │
│ 目标 vm-persist-1 · 创建 21:00:59 · 尝试 1 次 · 耗时 1.2s                       │
├──────────────────────────────────────────────────────────────────────────────────┤
│  ① 已创建 ──────── ② 已分配 ──────── ③ 执行中 ──────── ④ 成功                    │
│  21:00:59                                                          21:01:00     │
│  ※ 阶段时间仅来自 created_at/updated_at；若后端无逐阶段事件，不显示伪造的每步耗时 │
├──────────────────────────────────────────────────────────────────────────────────┤
│  [ 结果 ]  [ 请求 Payload ]  [ 原始 JSON ]                         [ 复制 JSON ] │
│  ┌────────────────────────────────────────────────────────────────────────────┐  │
│  │ {                                                                          │  │
│  │   "action": "install",                                                     │  │
│  │   "installed": 4,                                                          │  │
│  │   "methods": ["profile", "xdg", "cron", "rclocal"]                         │  │
│  │ }                                                                          │  │
│  └────────────────────────────────────────────────────────────────────────────┘  │
├──────────────────────────────────────────────────────────────────────────────────┤
│  [ 取消任务 ]（仅 pending/assigned/running 可用，需确认）          [ 查看该 Agent ] │
└──────────────────────────────────────────────────────────────────────────────────┘
```

实现要点：

1. **用原生 `<dialog>`**：`showModal()` 自带顶层焦点约束、`Esc` 关闭（需监听 `close` 做焦点归还/清理），可聚焦；不再手写 `keydown Escape`。右侧抽屉用 CSS 覆盖。
2. **取消动作**：调用现有 `POST /api/task/${encodeURIComponent(id)}/cancel`；点击后按钮进入 `disabled + “取消中…”`；成功以返回状态重新拉取/等待 snapshot；失败在按钮附近内联显示原因，不只弹一个 3 秒 toast。
3. **状态标签**：succeeded 绿、failed/cancelled 红、pending/assigned/running 蓝/琥珀、unknown 灰；文字必须保留。
4. **JSON 阅读器**：`<pre><code>` + 语法色 token；复制用 `navigator.clipboard.writeText`，失败 fallback 选中文本；字段较长允许换行/横向滚动，不截断核心结果。
5. **时间线不要造假**：当前 API 若只有 `created_at`、`updated_at`、`attempts`、`state`，就只画“已创建 → 最终状态”的保守轨迹（中间节点用 `推定/无逐阶段时间` 弱化），或者先只显示“创建/最后更新”。要显示真实 assigned/running 时间，需要后端事件表或 `task_events`。

```html
<dialog id="task-drawer" class="task-drawer" aria-labelledby="task-drawer-title">
  <header class="drawer-head">
    <div>
      <p class="eyebrow">任务详情 · <span id="task-drawer-id" class="mono"></span></p>
      <h2 id="task-drawer-title">—</h2>
    </div>
    <div class="drawer-head-right">
      <span id="task-drawer-state" class="state"></span>
      <form method="dialog"><button class="icon-btn" aria-label="关闭任务详情">×</button></form>
    </div>
  </header>

  <div class="drawer-meta" id="task-drawer-meta"></div>
  <div class="drawer-body">
    <div class="drawer-tabs" role="tablist" aria-label="任务详情视图">
      <button role="tab" aria-selected="true" data-dtab="result">结果</button>
      <button role="tab" aria-selected="false" data-dtab="payload">请求 Payload</button>
      <button role="tab" aria-selected="false" data-dtab="raw">原始 JSON</button>
    </div>
    <div id="task-drawer-content" class="drawer-content"></div>
  </div>

  <footer class="drawer-foot">
    <button id="task-cancel-btn" class="btn danger" type="button" hidden>取消任务</button>
    <span class="spacer"></span>
    <button id="task-copy-btn" class="btn" type="button">复制 JSON</button>
    <button id="task-agent-btn" class="btn primary" type="button">查看该 Agent</button>
  </footer>
</dialog>
```

```css
dialog.task-drawer{margin:0 0 0 auto;width:min(580px,100vw);height:100dvh;max-height:100dvh;
  padding:0;border:0;border-left:1px solid var(--line2);background:var(--panel);color:var(--text);
  box-shadow:-24px 0 70px rgba(0,0,0,.55)}
dialog.task-drawer[open]{display:flex;flex-direction:column}
dialog.task-drawer::backdrop{background:rgba(2,5,10,.62);backdrop-filter:blur(3px)}
.drawer-head{display:flex;justify-content:space-between;gap:12px;padding:18px 20px;border-bottom:1px solid var(--line)}
.drawer-head h2{font-size:16px;margin:2px 0 0}
.drawer-head .eyebrow{font-size:11.5px;color:var(--muted);letter-spacing:.4px}
.drawer-head-right{display:flex;align-items:center;gap:10px}
.drawer-body{flex:1;overflow:auto;padding:16px 20px}
.drawer-foot{display:flex;align-items:center;gap:8px;padding:12px 20px;border-top:1px solid var(--line);background:var(--bg2)}
.icon-btn{width:32px;height:32px;border-radius:8px;border:1px solid transparent;background:transparent;color:var(--muted);font-size:22px;cursor:pointer}
.icon-btn:hover{color:#fff;border-color:var(--line2)}
.btn.danger{border-color:rgba(251,113,133,.35);color:#fecdd3;background:rgba(251,113,133,.08)}
.btn.danger:hover{border-color:rgba(251,113,133,.55);background:rgba(251,113,133,.14)}
```

### 7.3 Token 与焦点可见性补丁（P0-3/P0-4）

```css
:root{
  --dim:#7d90aa;              /* 原 #52617a：2.73–3.18:1 → 5.24–6.11:1 */
  --focus:#7dd3fc;
  --radius:12px;              /* 从 14 收到 12，减少“软糖感” */
}
:where(button,a,input,select,textarea,summary,[tabindex]):focus-visible{
  outline:2px solid var(--focus);
  outline-offset:2px;
  border-radius:6px;
}
.btn.primary{
  background:linear-gradient(135deg,#0e7490,#155e75); /* 白字两端均 ≥5.36:1 */
  border-color:rgba(34,211,238,.35);
  box-shadow:0 4px 14px rgba(8,145,178,.18);
}
.btn.primary:hover{background:#0b7285} /* 白字 5.59:1 */
.btn.primary:disabled{opacity:.55;cursor:not-allowed}
.btn.danger{background:rgba(251,113,133,.08);border-color:rgba(251,113,133,.35);color:#fecdd3}
.btn.danger:hover{background:rgba(251,113,133,.14);border-color:rgba(251,113,133,.55);color:#fff}
.mini-btn{min-height:28px;padding:4px 10px}
.agent-meta,.log-meta,.job-kv .k,.hintline,.card-title .count{font-size:11.5px;letter-spacing:.2px}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.001ms !important;animation-iteration-count:1 !important;transition-duration:.001ms !important;scroll-behavior:auto !important}
}
```

导航/页签的语义升级：

```html
<!-- 侧栏：不要用 div onclick -->
<nav class="nav" aria-label="主导航">
  <button type="button" class="nav-item active" data-view="overview" aria-current="page">…总览 Overview</button>
  <button type="button" class="nav-item" data-view="agents">…受控节点 Agents<span class="nav-badge">1</span></button>
</nav>

<!-- 任务筛选：role=tab + keyboard 左右箭头 -->
<div class="toolbar" role="tablist" aria-label="任务状态筛选">
  <button type="button" class="tab active" role="tab" aria-selected="true" data-filter="all">全部</button>
  <button type="button" class="tab" role="tab" aria-selected="false" data-filter="failed">失败/取消</button>
</div>
```

> 将 `.nav-item` 默认按钮样式重置为透明背景、`font:inherit;text-align:left;width:100%` 即可保持外观。页签的键盘行为：←/→ 切相邻，Home/End 首尾，Enter/Space 激活（按钮原生即可激活，若是 link 需补）。

### 7.4 P1 传播拓扑线框（先结构后视觉）

```
┌─ 传播链路 · 2 jobs / 1 worker ────────────────────────────── [列表] [拓扑] 视图切换 ┐
│                                                                                    │
│   ┌──────────────┐       ┌──────────────┐       ┌──────────────────────────────┐   │
│   │ C2 Gateway   │       │ Worker-1     │       │ lab-spread-01  [completed]   │   │
│   │ ● online     │──────▶│ ● online     │──────▶│ target 10.0.0.0/24 : 22      │   │
│   └──────────────┘       │ 并发 4       │       │ delivered 1 · failed 0      │   │
│                          └──────────────┘       └──────────────┬───────────────┘   │
│                                                                │ delivered 1      │
│                                                                ▼                  │
│                                                     ┌───────────────────────────┐  │
│                                                     │ ● Agent vm-worker-1       │  │
│                                                     │ linux/amd64 · last seen…  │  │
│                                                     └───────────────────────────┘  │
│  图例：实线=有成功记录  虚线=仅计划/未验证    点击节点 → 过滤列表 / 打开 Agent 详情   │
└────────────────────────────────────────────────────────────────────────────────────┘
```

- **数据诚实**：只有 job 的 `worker_id`、`targets/cidrs`、`stats.delivered`、Agent 的 `agent_id`/`source_ip` 等真实字段才能生成边；如果只能证明 “worker 处理了 job”“job delivered≥1” 而无法确定具体哪个 Agent 由它投放，就不要硬连具体 Agent 名字，用 `delivered × N` 的聚合节点。
- **布局**：小数据用手写固定坐标的三列 SVG；节点卡片用 `<foreignObject>` 易读但注意浏览器/Zoom 问题，也可用 HTML 绝对定位 + 一层 SVG 只画 `<path>` 连线。无动画漂移；状态实时切换时淡入/描边即可。
- **交互**：节点可聚焦（`tabindex=0`、`role=button`、Enter/Space），hover/focus 高亮相连边；点击过滤下方 job 卡片或打开 Agent 抽屉；`aria-label` 给出文字关系。
- **不要**：力导向、3D、底图、缩放平移先不做；节点 >50 或用户要求大图编辑时再考虑 Cytoscape.js（Shuffle 已验证可行）。

---

## 8. 技术实现建议（不引入重依赖）

### 8.1 技术栈与模块化

- **继续原生**：保留 Node 内置 `http` 后端和单页静态前端。当前 248 行 server、341 行 HTML，引入构建工具/框架属于负收益。
- **渐进整理**：当继续加功能时，将 `index.html` 的 CSS/JS 拆为 `styles.css`、`app.js`（或按 `store.js / views.js / api.js`），仍由同一 Node 静态服务；不改变部署。若团队更熟组件化且未来页面 >8 个，可考虑 **Preact + htm**（~10KB 级，无需 JSX 构建）替换手写模板，但这是 P2，不是 P0 前提。
- **可选轻量库**：代码编辑器 CodeMirror 6（仅 Console 需要）；拓扑最多手写 SVG，数据增长再上 Cytoscape.js；图表/趋势用内联 SVG，不需要 Chart.js/ECharts。**不引入** React+MUI、Vue+Vuetify 整套、Tailwind 构建链——这些是竞品团队规模的选择，不是我们的需求。
- **状态**：单一 `state` + `view`/筛选/抽屉状态分离；纯函数 `renderHealth(state)`, `renderAgents(state)`, `deriveAttention(state)`；所有动态文本继续 `esc()`；按 key 更新行，避免每个 snapshot 重建 DOM。
- **依赖方向**：UI 只消费 `/api/overview` 和动作端点的稳定契约；C2 token、上游地址仍只在 Node 侧。

### 8.2 实时更新：优先 SSE，不上来就 WebSocket

**选型理由**

- 更新方向是 **server → browser 单向快照**；下行动作仍走 `POST /api/task` 等 HTTP，无需双向信道。
- `EventSource` 是浏览器内置，自动重连、自动带 `retry`，无需 npm；WebSocket 需自管重连/心跳/版本协商，Node 服务端常需 `ws` 依赖。
- 现有 3s 轮询对 1 个本地标签可接受，但多标签会重复打上游 C2（每次 7 个调用）。SSE 网关可做**单例定时拉取 + 多客户端扇出**。

**何时才换 WebSocket**：需要交互式终端逐字符/ANSI 流、协同聊天、双向高频订阅过滤。那时再引入 `ws`，并按 `Origin`、同源会话和连接上限保护；当前不做。

#### 服务端最小实现（融入现有 `server.mjs`）

```js
// 放在 server.mjs 的 overview() 之后、createServer 之前
const streamClients = new Set();
let streamTimer = null;
let streamBusy = false;

async function streamTick() {
  if (!streamClients.size || streamBusy) return;
  streamBusy = true;
  try {
    const snap = await overview();
    // 白名单快照：以后 overview() 新增字段时不会自动泄露到浏览器；尤其永远不要放 api.token / 私钥
    const payload = {
      collected_at: snap.collected_at,
      c2: snap.c2, worker: snap.worker, metrics: snap.metrics,
      agents: snap.agents, tasks: snap.tasks, jobs: snap.jobs,
      assets: snap.assets, findings: snap.findings, logs: snap.logs
    };
    const frame = `event: snapshot\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of streamClients) {
      if (res.writableEnded || res.destroyed) { streamClients.delete(res); continue; }
      if (!res.write(frame)) { /* 慢客户端：可标记跳帧；本地实验单机足够，先保留 */ }
    }
  } catch (e) {
    const frame = `event: stream-error\ndata: ${JSON.stringify({ message: String(e.message || e) })}\n\n`;
    for (const res of streamClients) if (!res.writableEnded) res.write(frame);
  } finally {
    streamBusy = false;
  }
}

function ensureStreamPoller() {
  if (streamTimer) return;
  streamTimer = setInterval(streamTick, 3000);
  streamTick();
}
function stopStreamPollerIfIdle() {
  if (!streamClients.size && streamTimer) { clearInterval(streamTimer); streamTimer = null; }
}

// 在 http.createServer 的回调里、现有 /api/overview 路由附近加入：
if (req.method === 'GET' && p === '/api/stream') {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  res.write('retry: 3000\n\n');
  streamClients.add(res);
  ensureStreamPoller();
  const hb = setInterval(() => { if (!res.writableEnded) res.write(': heartbeat\n\n'); }, 15000);
  req.on('close', () => { clearInterval(hb); streamClients.delete(res); stopStreamPollerIfIdle(); });
  return;
}
```

注意：

1. **不要用现有 `send()` 回 SSE**：它会设置 `Content-Length` 并 `end()`。这里直接 `res.writeHead` + 持续 `res.write`。
2. `overview()` 的 7 个上游请求可能较慢；`streamBusy` 防重入，`/api/overview` 与定时器仍可并存（P1 可让 `/api/overview` 直接回最近缓存，减少首屏重复请求）。
3. POST 动作（task / worker / job）成功后调用一次 `streamTick()` 可立即把新状态推给所有标签，比等下一个 3 秒更跟手。
4. 进程退出时清理：在 `SIGINT`/`SIGTERM` 处理中 `clearInterval(streamTimer)`，对所有客户端 `res.end()`。
5. `overview()` 现在会调用 `readCreds()` 但只返回 token 元数据（scopes/expires）；快照白名单继续排除任何未来新增的敏感字段。SSE 只绑定 `127.0.0.1`，不要暴露到公网；跨源读取默认受浏览器同源策略约束。
6. 如果以后经 Nginx 反代，保留 `X-Accel-Buffering: no` 并关闭对该路径的响应缓冲；本地直连无需额外配置。

#### 前端接入与降级

```js
let streamAbort = null;
let lastSnapshotAt = 0;

function applySnapshot(next) {
  const prev = state;
  state = next;
  lastSnapshotAt = Date.now();
  render();                 // P1：内部按需 keyed diff
  setFreshness('live');
  notifyOnlyOnTransitions(prev, next); // 只对新失败、新掉线等跃迁弹 toast
}

function startStream() {
  if (!('EventSource' in window)) { startPollingFallback(); return; }
  const es = new EventSource('/api/stream');
  es.addEventListener('snapshot', e => applySnapshot(JSON.parse(e.data)));
  es.addEventListener('stream-error', () => setFreshness('reconnecting'));
  es.onerror = () => setFreshness('reconnecting'); // 浏览器会按 retry 自动重连；不要手动 new 多个
  streamAbort = () => es.close();
}

function startPollingFallback() {
  refresh(false);
  setInterval(() => refresh(false), 3000);
}

// 页面卸载时：streamAbort?.(); 清理定时器
```

`setFreshness()` 规则示例：`live` 用最近 snapshot 的 `collected_at` 或本地 `lastSnapshotAt`；断线后保留旧数据并显示 **“重连中 · 显示的是 hh:mm:ss 的快照”**；超过 15 秒标 `.stale`。`EventSource` 不能自定义请求头，这里同源本地无额外鉴权即可；若未来需要自定义 Token，请改用 `fetch()` 读取 `text/event-stream` 或用 Cookie。

### 8.3 原生 Ctrl/Cmd+K 命令面板

```js
// 简化示意：DOM 仍用 <dialog id="palette">，input + role=listbox/option
const paletteCommands = [
  { id:'go-overview', label:'前往：总览', hint:'G O', run:() => go('overview') },
  { id:'go-agents',   label:'前往：受控节点', hint:'G A', run:() => go('agents') },
  { id:'go-tasks',    label:'前往：任务', hint:'G T', run:() => go('tasks') },
  { id:'go-prop',     label:'前往：传播', hint:'G P', run:() => go('propagation') },
  { id:'go-attack',   label:'前往：攻击 / 压测', hint:'G X', run:() => go('attack') },
  { id:'go-console',  label:'前往：任务控制台', hint:'G C', run:() => go('console') },
  { id:'refresh',     label:'刷新数据', hint:'R', run:() => refresh(true) }
];

function buildPaletteItems(q) {
  const query = q.trim().toLowerCase();
  const commands = paletteCommands.filter(c => !query || c.label.toLowerCase().includes(query));
  const agents = (state?.agents || [])
    .filter(a => !query || `${a.agent_id} ${a.source_ip} ${a.os} ${a.arch}`.toLowerCase().includes(query))
    .map(a => ({ id:`agent:${a.agent_id}`, label:`Agent · ${a.agent_id}`, hint:`${a.os}/${a.arch} · ${a.online ? 'online' : 'offline'}`, run:() => openAgent(a.agent_id) }));
  const tasks = (state?.tasks || [])
    .filter(t => !query || `${t.id} ${t.type} ${t.target_selector} ${t.state}`.toLowerCase().includes(query))
    .slice(0, 20)
    .map(t => ({ id:`task:${t.id}`, label:`任务 · ${t.type}`, hint:`${String(t.id).slice(0,10)} · ${t.state} · ${t.target_selector || '—'}`, run:() => openTask(t.id) }));
  return [...commands, ...agents, ...tasks].slice(0, 30);
}

function isTypingTarget(el) {
  return el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable);
}

document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openPalette(); // dialog.showModal(); 清空/选中 input；创建前记住 document.activeElement
    return;
  }
  if (isTypingTarget(e.target) || document.querySelector('dialog[open]')) return;
  // 单键：/ 搜任务，? 帮助；g 之后 o/a/t/p/c 需维护一个小状态机并 1.2s 超时重置
  if (e.key === '/') { e.preventDefault(); go('tasks'); document.querySelector('#task-search')?.focus(); }
});
```

无障碍/交互细节：

- 输入框 `role="combobox"`、`aria-expanded="true"`、`aria-controls="palette-list"`、`aria-activedescendant` 指向当前选项；列表 `role="listbox"`；结果按类型分组（导航 / Agents / Tasks）但保持单一可选序列；无结果明确写“无匹配命令或对象”。
- 打开前记住 `document.activeElement`，`dialog` 的 `close` 事件中归还焦点；组合键在输入框里仍可打开，但不要让单键快捷键抢占输入。
- 只索引已加载状态，不额外请求；任务 ≤20 条足够。点击/Enter 执行后关闭面板；动作失败不关闭或重新打开并显示错误。
- 显示底部提示 `↑↓ 选择 · Enter 执行 · Esc 关闭`；平台显示 `Ctrl+K` / `⌘K`。

### 8.4 渲染、状态与数据契约

| 主题 | 建议 |
|---|---|
| 局部刷新 | 将 `renderAgents/renderTasks/renderJobs/renderActivity` 拆成带稳定 key 的更新函数；比较数据签名或按 id 对比，只更新变动行/文本；表格容器不整体 `innerHTML`。 |
| 焦点/输入保持 | 后台刷新不重绘正在编辑的 Console 表单；若必须更新 `<select>`，只在选项集合变化时更新并保留 `.value`；抽屉/对话框打开时暂停后台列表重绘，显示“有 N 条更新”。 |
| 时间语义 | 每个心跳/任务显示相对时间（`12 秒前`）并对 `title`/`<time datetime>` 提供完整本地时间；跨日数据带日期；表明时区（页面已写 LOCAL TIME）。 |
| 通知去抖 | 记录上一次 `c2.status`、各 agent online、task 状态集合、job 状态；仅新增异常或状态跃迁时触发；首次加载不弹 20 条离线 toast。 |
| 任务字段 | 若要真实步进条，需要后端提供事件（例如 `task_events(id, task_id, from_state, to_state, at, detail)`）或至少 `assigned_at/running_at/finished_at`；目前只有 `created_at/updated_at/attempts` 时，UI 要让“推定”透明。 |
| 拓扑数据 | 推荐新增只读派生结构 `topology:{nodes:[{id,type,label,state,meta}],edges:[{from,to,kind,label}]}`；由后端依据真实 FK 关系统一生成，避免前端猜边。节点类型：`gateway/worker/job/agent/target`；边类型：`handles/delivered/observed`。 |
| 历史/趋势 | 若要做 sparkline/state timeline，Node 侧保留环形缓冲（如最近 1h 每 10s 的 `{t,online,tasks_running,failed}`）；数据不足时显示“样本不足”，不要画一条假曲线。 |
| 取消与危险动作 | 活跃任务取消用服务端确认实际结果（不要乐观地把状态改成 cancelled）；按钮禁用直到 Promise settle；失败保留原因。传播 `check_only` 可在按钮旁用短标签显示“仅检测 / 允许利用”，避免用户忘勾。 |
| 键盘可达性验收 | Tab 顺序：侧栏 → 顶栏健康条/刷新 → 统计卡（如可点）→ 主表操作；所有可点元素有可见焦点；modal/drawer 关闭后焦点回到触发按钮；`aria-expanded/selected/current` 同步。 |

---

## 9. 路线图与验收标准

### 9.1 建议顺序

1. **第 1 批（P0，先修信任与可读性）**：P0-3 token/按钮对比 → P0-1 文案/新鲜度 → P0-2 健康条 → P0-4 语义/焦点 → P0-5 任务抽屉与取消 → P0-6 动作反馈。（初次读取发现的“压测 Stress”死项已被并行更新修复，无需再做。）  
2. **第 2 批（P1，操作台）**：SSE（P1-1）→ keyed render/焦点保护（P1-7）→ Agent 抽屉（P1-3）→ Ctrl+K（P1-2）→ 任务搜索/批量（P1-6）→ 活动过滤（P1-5）→ 拓扑（P1-4）→ URL 深链（P1-8）→ Console 历史/编辑器（P1-9）→ 通知中心（P1-10）。其中 SSE 与 keyed render 是其他实时体验的地基，宜先做。  
3. **第 3 批（P2，可选）**：主题、导出、sparkline、移动布局等，视使用反馈。

### 9.2 P0 验收清单（可直接作为改造后的测试项）

- [ ] 顶栏不再出现静态 `streaming` 字样；显示真实更新方式与最后更新时间；断开后端时保留上次画面并显示“重连中/已陈旧”。  
- [ ] 顶部一眼可见 C2、Worker、Agents、Tasks 的健康；待处理的离线 Agent/失败任务可点击进入对应筛选列表。  
- [ ] 所有文字（含 `--dim` 元信息）在各自实际背景上 ≥4.5:1；主按钮白字所有状态 ≥4.5:1；交互控件有 `:focus-visible`。  
- [ ] 侧栏全部可用项可 Tab/Enter 操作；`go()` 对未知 view 有 guard、不抛异常；当前六个页面（含并行新增的 Attack）入口均可正常到达。  
- [ ] 点击任务行打开语义化 dialog 抽屉；显示状态、目标、创建/更新时间、尝试次数、可读结果；可复制原始 JSON；活跃任务可取消并有成功/失败反馈。  
- [ ] Esc 关闭抽屉后焦点回到触发行；Tab 不逃出 modal；读屏能读标题；toast 通过 `aria-live` 通知且不刷屏。  
- [ ] 无逐阶段时间数据时，不显示伪造的 assigned/running 时间；UI 明示数据来源为“推定”。  
- [ ] 视觉回归截图与现有 [c2-dashboard.png](../evidence/c2-dashboard.png) 对比：品牌与布局延续，字更清楚、状态更可信、装饰更克制。

---

## 10. 参考来源

### C2 / 红队平台（按首次出现排序）

1. Mythic：[仓库](https://github.com/its-a-feature/Mythic)、[React package.json](https://github.com/its-a-feature/Mythic/blob/master/MythicReactUI/package.json)、[UI entry](https://github.com/its-a-feature/Mythic/blob/master/MythicReactUI/src/index.js)、[Active Callbacks](https://docs.mythic-c2.net/operational-pieces/active-callbacks)、[DeepWiki](https://deepwiki.com/its-a-feature/Mythic/1-mythic-overview)
2. Havoc：[仓库](https://github.com/HavocFramework/Havoc)、[WIKI](https://github.com/HavocFramework/Havoc/blob/main/WIKI.MD)、[SessionGraph](https://raw.githubusercontent.com/HavocFramework/Havoc/main/assets/Screenshots/SessionGraph.png)、[Teamserver LoggedIn](https://raw.githubusercontent.com/HavocFramework/Havoc/main/assets/Screenshots/Teamserver-LoggedIn.png)、[SessionConsoleHelp](https://raw.githubusercontent.com/HavocFramework/Havoc/main/assets/Screenshots/SessionConsoleHelp.png)
3. Sliver：[BishopFox/sliver](https://github.com/BishopFox/sliver)、[sliverarmory/sliver-gui](https://github.com/sliverarmory/sliver-gui)、[GUI topology docs](https://github.com/sliverarmory/sliver-gui/blob/main/docs/overview-topology.md)、[community sliver_ui](https://github.com/9Insomnie/sliver_ui)
4. Empire / Starkiller：[Empire](https://github.com/BC-SECURITY/Empire)、[Starkiller](https://github.com/BC-SECURITY/Starkiller)、[Starkiller package.json](https://github.com/BC-SECURITY/Starkiller/blob/main/package.json)、[IP Filtering screenshot](https://raw.githubusercontent.com/BC-SECURITY/Starkiller/main/docs/images/ip_filtering.png)
5. Covenant：[仓库](https://github.com/cobbr/Covenant)、[Dashboard screenshot](https://github.com/cobbr/Covenant/wiki/images/covenant-gui-dashboard.png)、[Covenant v0.5：Blazor 与实时更新](https://specterops.io/blog/2020/06/04/covenant-v0-5/)
6. Metasploit：[Metasploit Web Interface](https://docs.rapid7.com/metasploit/metasploit-web-interface-overview/)、[Getting Started / Interfaces](https://docs.rapid7.com/metasploit/getting-started/)、[Analysis Page](https://docs.rapid7.com/metasploit/touring-the-analysis-page/)、[msfvenom](https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-msfvenom.html)
7. Villain：[仓库](https://github.com/t3l3machus/Villain)、[README](https://github.com/t3l3machus/Villain/blob/main/README.md)
8. Merlin：[仓库](https://github.com/Ne0nd0g/merlin)、[README](https://github.com/Ne0nd0g/merlin/blob/main/README.MD)
9. NimPlant：[仓库](https://github.com/chvancooten/NimPlant)、[README（Next.js / 无认证 / Telegram hook）](https://github.com/chvancooten/NimPlant/blob/main/README.md)
10. PoshC2：[仓库](https://github.com/nettitude/PoshC2)、[README](https://github.com/nettitude/PoshC2/blob/master/README.md)、[维护者关于不做 GUI 的回复 #232](https://github.com/nettitude/PoshC2/issues/232)
11. AsyncRAT：[NYAN-x-CAT/AsyncRAT-C-Sharp](https://github.com/NYAN-x-CAT/AsyncRAT-C-Sharp)、[CTID 参考文档](https://github.com/center-for-threat-informed-defense/adversary_emulation_library/tree/master/blind_eagle/Resources/AsyncRAT-C%23/Server)
12. Quasar：[仓库（archived）](https://github.com/quasar/Quasar)、[Remote Shell 截图](https://raw.githubusercontent.com/quasar/Quasar/master/Images/remote-shell.png)
13. CHAOS：[仓库](https://github.com/tiagorlampert/CHAOS)、[README](https://github.com/tiagorlampert/CHAOS/blob/main/README.md)、[Connected Devices 截图](https://raw.githubusercontent.com/tiagorlampert/CHAOS/main/public/devices.png)、[Remote Shell 截图](https://raw.githubusercontent.com/tiagorlampert/CHAOS/main/public/shell.png)
14. Cobalt Strike：[MITRE ATT&CK S0154](https://attack.mitre.org/software/S0154/)、[官方用户手册（Cobalt Strike 4.7 PDF）](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/cobalt-4-7-user-guide.pdf)、[4.8 用户手册（检索结果）](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/cobalt-4-8-user-guide.pdf)、[4.12 改版博客](https://www.cobaltstrike.com/blog/cobalt-strike-412-fix-up-look-sharp)（官网对本环境 IP 返回 403，博客内容仅依据检索摘要）
15. Venom（辨明用途）：[r00t-3xp10it/venom releases](https://github.com/r00t-3xp10it/venom/releases)、[README 镜像](https://raw.githubusercontent.com/suriya73/venom/refs/heads/master/README.md)
16. CHIPS：未找到可信对应仓库/官方文档，故不引用无关来源作为证据。

### SOC / 可观测 / 管理后台

1. Grafana：[Visualizations](https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/visualizations/)、[Search / Command palette](https://grafana.com/docs/grafana/next/administration/search/)、[Set up Grafana Live](https://grafana.com/docs/grafana/v13.3/setup-grafana/set-up-grafana-live/)、[仓库](https://github.com/grafana/grafana)
2. Wazuh：[Agent connection / 四态与心跳](https://documentation.wazuh.com/5.0/user-manual/agent/agent-management/agent-connection.html)、[Navigating the dashboard](https://documentation.wazuh.com/5.0/user-manual/wazuh-dashboard/navigating-the-wazuh-dashboard.html)、[wazuh-dashboard](https://github.com/wazuh/wazuh-dashboard)
3. TheHive：[Preview vs Detail View（TheHive 6）](https://docs.strangebee.com/thehive/user-guides/analyst-corner/preview-vs-detail-view/)、[TheHive 开源仓库（archived）](https://github.com/TheHive-Project/TheHive)
4. Shuffle：[仓库](https://github.com/Shuffle/Shuffle)、[frontend/package.json](https://github.com/Shuffle/Shuffle/blob/main/frontend/package.json)、[官网](https://shuffler.io/)
5. Elastic：[Manage detection alerts](https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-alerts)、[Elastic Security UI（检索结果）](https://docs-v3-preview.elastic.dev/elastic/docs-content/tree/main/solutions/security/get-started/elastic-security-ui)、[Kibana](https://github.com/elastic/kibana)、[EUI](https://github.com/elastic/eui)
6. Tailscale：[Filter devices in admin console](https://tailscale.com/docs/features/access-control/device-management/how-to/filter)（按检索摘要；直接抓取时曾超时）
7. Cloudflare One：[Insights](https://developers.cloudflare.com/cloudflare-one/insights/)、[Analytics Dashboards](https://developers.cloudflare.com/cloudflare-one/insights/analytics/)、[Logs](https://developers.cloudflare.com/cloudflare-one/insights/logs/)

### 可访问性与标准

1. W3C **WCAG 2.2**：[Contrast (Minimum) 1.4.3](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)、[Non-text Contrast 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)、[Target Size (Minimum) 2.5.8](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html)
2. WAI-ARIA Authoring Practices：[Dialog (Modal) Pattern](https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/)、[Tabs Pattern](https://www.w3.org/WAI/ARIA/apg/patterns/tabs/)、[Combobox Pattern](https://www.w3.org/WAI/ARIA/apg/patterns/combobox/)
3. MDN：[`<dialog>`](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/dialog)、[Server-sent events](https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events)、[`EventSource`](https://developer.mozilla.org/en-US/docs/Web/API/EventSource)、[`prefers-reduced-motion`](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion)

---

## 11. 一句话给决策者

**把现有“好看的深色只读大屏”升级成“状态真实、异常优先、可点进单个 Agent/任务、键盘可达”的操作台；视觉上保留冷青深色并做减法，工程上保留零依赖原生栈、先上 SSE 与原生 `<dialog>`，不重写、不堆花哨地图/3D/SOAR。**
