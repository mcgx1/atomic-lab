# Atomic-Lab 漏洞插件开发指南

> 仅用于本地隔离 Host-only 实验环境。插件必须默认安全，不得在未授权目标上运行。

## 1. 接口速览

包路径：`atomic-lab/internal/propagation/exploit`

一个插件实现 `ExploitPlugin`：

```go
type ExploitPlugin interface {
    Meta() VulnMeta
    Fingerprint(ctx context.Context, t Target) (*Fingerprint, error) // 必须只读
    Check(ctx context.Context, t Target, fp *Fingerprint) (CheckResult, error) // 只读/可重复
    Exploit(ctx context.Context, t Target, fp *Fingerprint, payload PayloadSpec) (ExploitResult, error)
    Cleanup(ctx context.Context, t Target, evidence string) error
}
```

可选接口 `PayloadConfigurable`：

```go
type PayloadConfigurable interface { SetPayload(spec PayloadSpec) }
```

`Registry.Enumerate` 会在启动 worker goroutine 之前对所有实现了该接口的插件调用一次 `SetPayload(spec.Payload)`，适合回调监听地址、超时、payload options 的配置。不要在每次 Check 中修改共享插件状态。

`Executor`：

```go
type Executor interface {
    Kind() string
    Run(ctx context.Context, cmd string, timeout time.Duration) (stdout string, exitCode int, err error)
    Upload(ctx context.Context, r io.Reader, remotePath string, mode fs.FileMode) error
    Close() error
}
```

支持自动 Artifact 投递的 `Kind()` 白名单见 `cmd/propagator-worker/main.go: deliverySupportedKind`，目前包含：`ssh`, `telnet`, `shellshock-http`, `apache-cgi-http`, `docker-exec`, `conn-shell`。新增可执行 shell 的 Executor 时记得同步白名单。

## 2. 元数据要求

`VulnMeta` 必填：
- `ID`（稳定短 ID，如 `V-10-log4shell`）、`Title`、`Category`、`Component`
- `Ports`、`Protocols`、`AffectedHint`、`References`
- `RequiredAccess`、`Reliability`、`Noise`、`DestructiveRisk`、`ExploitComplexity`
- `NeedsCallback` / `NeedsOutbound` / `LabOnly`

## 3. 阶段约定

| 阶段 | 要求 |
|---|---|
| Fingerprint | 仅 benign GET/协议版本读取；不得发送攻击载荷；目标不可达返回 error |
| Check | 必须非破坏、可重复、默认只读；不得删除/修改目标文件；回调类 Check 仅使用 worker 侧临时监听器并等待限定时间 |
| Exploit | 仅当 Check 返回 Vulnerable 才会被 Enumerator 调用；不得假装成功；没有可靠 RCE 链时返回 `Success:false` 并给出明确 `ErrorClass`（如 `lab_harness_required`） |
| Cleanup | 清理临时文件/容器；没有临时状态返回 nil |

状态由 Enumerator 统一计算：`not_vulnerable`, `vulnerable`, `exploited`, `exploit_failed`, `error`。插件 `ExploitResult.ErrorClass` 会进入 Finding 的 `error_class`。

## 4. 参考实现

- `filedump_142.go`：虚构服务 + 反向回连 + `ConnExecutor` 的最小参考
- `redis_unauth.go`：非 Shell 写原语 + 自定义 Executor（不自动投递）
- `docker_api.go`：REST 指纹 + lab 特权容器 + `DockerExecutor`（Upload/Close 清理）
- `shellshock.go`：HTTP header 命令执行 + stateless Executor
- `apache_rce.go`：raw TCP HTTP 路径穿越（保留 `%2e`/双编码），规避 Go URL 规范化
- `log4shell.go`：`PayloadConfigurable` + 临时 TCP 回调监听 + 诚实报告 `lab_harness_required`

## 5. 测试要求

每个插件新增：
1. mock 漏洞服务器/协议服务（只监听 `127.0.0.1` 临时端口）
2. mock 已修复/不匹配版本（必须返回 `not_vulnerable` 或 `error`）
3. `Check` 命中/不命中与“不触发 Exploit 写操作”的断言
4. `Exploit` 成功时验证 Executor `Run`/`Upload`/`Close`；或明确断言 `Success:false` 的诚实路径
5. `Registry.Enumerate` 集成测试（check-only 与 EnableExploit 两种）
6. 测试结束后关闭 listener/server，临时目录用 `os.MkdirTemp(".", ...)` 并清理

```powershell
Set-Location Y:\新建文件夹\atomic-lab
. .\scripts\goenv.ps1
.\scripts\goenv.ps1 2>$null
go test -v ./internal/propagation/exploit
go test ./...
go vet ./...
go build ./...
```

（若本机 PowerShell 执行策略阻止 dot-source，请按 `scripts/goenv.ps1` 手动设置 `GOROOT/GOPATH/GOMODCACHE/GOCACHE/GOPROXY/GOSUMDB/GOFLAGS`。）

## 6. 常见陷阱

- **URL 规范化**：Go `net/http` 可能规范化 `%2e`；需要原始路径时用 raw TCP（参考 `apache_rce.go` 的 `apacheRawRequest`）
- **共享插件状态竞态**：并发 Check 不要把本次回调 listener 存进共享 struct 字段；使用局部变量
- **超时/取消**：所有网络调用都要带 context/deadline；回调 Accept 必须能被 context 或 listener Close 解除
- **假成功**：回调命中只证明 lookup 发生，不等于拿到 RCE；没有完整利用链时不要返回 `Success:true`
- **投递能力**：没有 Shell 的 Executor（如 Redis 写原语）不要加入 deliverySupportedKind
- **目标范围**：Worker 在调用 Registry 前已经过本地 `Scope` 过滤；插件本身仍应避免访问无关地址
