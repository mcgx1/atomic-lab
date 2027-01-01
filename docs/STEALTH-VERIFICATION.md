# Linux Agent 基础隐身模式（`-stealth`）验证说明

> 适用范围：隔离实验 VM（建议 Alpine Linux、一次性快照）。实现属于**用户态 memfd 无文件 + 进程名/权限/磁盘痕迹处理**，不包含内核 rootkit、eBPF 隐藏、LKM 或内存隐藏；`audit`/`eBPF`/`/proc` 仍可观察该进程。  
> 本机为 Windows，memfd re-exec、`prctl` 与 `/proc` 观察项**未在 Windows 上运行验证**；已完成交叉编译，真实运行须在 Alpine VM 手工完成。本文不自动启动/重启 VM。

## 1. 开关与环境变量

| 名称 | 作用 |
|---|---|
| `-stealth` / `ATOMIC_STEALTH=1` | 开启 Linux 用户态隐身；默认关闭。非 Linux 上显式开启会 fail-closed 退出。 |
| `-stealth-name <name>` / `ATOMIC_STEALTH_NAME` | 传给 `prctl(PR_SET_NAME)` 的 comm 名；超过 15 字节截断，默认 `systemd-network`。 |
| `-stealth-unlink` / `ATOMIC_STEALTH_UNLINK=1` | 可选：仅在新进程确认运行于 memfd 后删除原磁盘可执行文件；破坏性，先做 VM 快照。 |
| `ATOMIC_STEALTH_STAGE=1` | 内部递归保护标记，由第一次 re-exec 设置；用户不要手工设置。 |
| `ATOMIC_STEALTH_ORIGINAL=<path>` | 内部传递的原始磁盘路径，仅用于可选 unlink 的安全校验。 |

## 2. 启动流程

1. `cmd/agent/main.go` 解析参数；开启 `-stealth` 且不是 stage=1 时调用 `stealth.ReexecIfNeeded`。
2. 从 `os.Executable()` 读取当前磁盘二进制，调用 `memfd_create`（`MFD_ALLOW_SEALING`，不设置 `MFD_CLOEXEC`），写入 ELF，`fchmod 0700`，尽力封 `F_SEAL_WRITE|GROW|SHRINK|SEAL`，并显式清 `FD_CLOEXEC`。
3. 保留 `os.Args` 与全部环境变量，加入 `ATOMIC_STEALTH_STAGE=1` 与 `ATOMIC_STEALTH_ORIGINAL=<原路径>`，通过 `unix.Exec("/proc/self/fd/<fd>", argv, env)` 替换为 memfd 映像。
4. 若 exec 失败：关闭 memfd、返回错误、进程退出（exit 2），**不删除原磁盘文件**。因为 stage=1 标记尚未生效，不会递归。
5. stage=1 新进程重新解析原参数；校验 `/proc/self/exe` 指向 `/memfd:`，然后 `flag.String` 等值被 `strings.Clone` 脱离原 argv 内存，再交给 `agent.New` 保存配置。因此命令行传入的 C2/enroll/pin/embedded 默认值不会因之后的 argv 覆盖丢失。
6. `agent.New` 成功后调用 `stealth.ApplyRuntime`：
   - `prctl(PR_SET_NAME)` 设置 comm；
   - `prctl(PR_SET_DUMPABLE, 0)` 关闭 core dump 并限制同 UID 进程的 ptrace/memory 访问（root/CAP_SYS_PTRACE 与内核观测器仍不受限）；
   - 原地用重复的伪名覆盖原始 argv 字节区，并把 `os.Args` 缩为一个伪名，清掉命令行中的 token/flags；
   - 如启用 `-stealth-unlink`，最后才删除原文件。删除前校验：绝对路径、普通文件、可执行位、属主为当前 euid、不是 `/proc`/`/sys`/`/dev`/`/memfd:` 路径，且与 `/proc/self/exe` 不是同一 inode。

> 仅命令行参数会被清理；环境变量（例如 `ATOMIC_ENROLL_TOKEN`）没有在本轮处理。生产化不应把长期 token 通过命令行或环境传递。显式 `-stealth` 时才走以上路径；默认关闭不改变原 Agent 行为。

## 3. 已在 Windows 主机完成的验证

在便携 Go（`GOOS=windows` 默认）上：

```powershell
go test ./internal/stealth -count=1 -v
go test ./internal/stealth ./cmd/agent ./internal/agent -count=1
go vet ./internal/stealth ./cmd/agent ./internal/agent
```

Linux/amd64 交叉编译检查（只编译，不在 Windows 运行）：

```powershell
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go test -c -o <temp>/atomic-stealth-linux-amd64.test ./internal/stealth
go vet ./internal/stealth ./cmd/agent
```

交叉编译测试二进制成功；纯逻辑单测（名称清洗、memfd 名称、环境变量构造、`Active()`）在 Windows 运行通过。Linux 专属的 `RunningFromMemfd`/`ApplyRuntime` 拒绝非 memfd stage 的测试仅完成交叉编译，待在 Alpine VM 执行。

## 4. Alpine VM 手工验证步骤（不自动重启）

先对 VM 做快照。假设已将 `artifacts/agent-stealth-linux-amd64` 复制到 VM 的 `/root/agent-stealth-linux-amd64`；该构建内嵌了当前实验 enrollment，**不要在终端、日志或聊天里回显 token**。

### 4.1 基本 memfd + 参数保留 + 进程名

```sh
cp /root/agent-stealth-linux-amd64 /root/agent-stealth-test
chmod 700 /root/agent-stealth-test
# 该构建已内嵌 C2/enrollment/pin；额外指定独立实验 ID，便于区分
nohup /root/agent-stealth-test -stealth -agent-id vm-stealth-1 -log-level info \
  >/root/stealth.out 2>&1 &
echo $! >/root/stealth.pid
sleep 2
pid=$(cat /root/stealth.pid)
readlink /proc/$pid/exe
cat /proc/$pid/comm
tr '\0' ' ' </proc/$pid/cmdline; echo
grep -E '^(TracerPid|CoreDumping):' /proc/$pid/status
```

预期/记录：

- `readlink /proc/$pid/exe` 显示 `/memfd:... (deleted)`（不是 `/root/agent-stealth-test`）。
- `/proc/$pid/comm` 显示 `systemd-network`（或 `-stealth-name` 指定值，最多 15 字节）。
- `/proc/$pid/cmdline` 不再包含 `-stealth`、`-agent-id`、任何 token 或 flags；只看到伪名重复片段。
- 进程仍能向 C2 上线/心跳；需在 C2 侧确认 `vm-stealth-1` 存在，不能只看 `ps`。
- 可选（一次性 VM）：`gdb -p $pid` 或 `strace -p $pid` 应因 `PR_SET_DUMPABLE=0`/ptrace 权限被拒绝；不要在生产/宿主机测试。

注意：`/proc/$pid/maps`、`/proc/$pid/exe`、内核 audit/eBPF 仍能看到 memfd 执行；**这不是不可检测**。

### 4.2 可选删除原磁盘文件（破坏性，先快照）

仅在一次性 VM 中，把副本作为原文件运行：

```sh
test -x /root/agent-stealth-test && test ! -e /root/agent-stealth-test.deleted
nohup /root/agent-stealth-test -stealth -stealth-unlink -agent-id vm-stealth-unlink-1 \
  >/root/stealth-unlink.out 2>&1 &
echo $! >/root/stealth-unlink.pid
sleep 2
pid=$(cat /root/stealth-unlink.pid)
readlink /proc/$pid/exe
test ! -e /root/agent-stealth-test && echo 'original-unlinked=yes' || echo 'original-unlinked=no'
```

- 预期：`exe` 指向 `/memfd:`，原路径已被删除；进程继续运行。
- 失败场景：如果 exec 失败、路径校验失败、属主不符、不可执行或非 memfd stage，**不得删除原文件**；Agent 应退出或仅记录 warning，原文件仍在。
- 不要对 `/root/agent-stealth-linux-amd64` 本体做该测试，先复制用副本；不要用 `rm` 作为验证替代品。

### 4.3 负向验证

- 在非 Linux 上运行 `-stealth`：应以 `stealth: unsupported on this platform` 失败（exit 2），原文件不动。
- 仅设置 `ATOMIC_STEALTH_STAGE=1` 但在磁盘上启动：`ReexecIfNeeded`/`ApplyRuntime` 应返回 stage mismatch，不读/不删原文件、不清理参数。
- `-stealth-unlink` 但未给 `-stealth`：参数校验应拒绝（exit 2）。
- 普通磁盘启动（不带 `-stealth`）：`/proc/<pid>/exe` 仍是原路径，行为与默认 Agent 一致。

## 5. 当前限制

- 纯用户态；不隐藏 `/proc`、`audit`、`eBPF`、LSM、cgroup、父进程/文件事件；不实现内核 rootkit/eBPF 隐藏。
- 仅 scrubs argv；环境变量、启动脚本、持久化配置、进程内存、核心转储/交换等不在本轮范围。
- `PR_SET_NAME` 只影响调用线程 comm；Go 其他 OS 线程可能保持原名。`PR_SET_DUMPABLE=0` 可被 root/CAP_SYS_PTRACE 或内核级手段恢复/绕过。
- memfd 依赖 `/proc` 挂载与内核允许；受限 seccomp/内核策略下可能失败并退出（fail-closed，不落盘、不删原文件）。
- 通过 `-stealth-unlink` 删除后无法从磁盘重启；持久化/升级不由本模式解决。若需要重启恢复，应另行部署稳定、已验签的镜像，且不要将 `os.Executable()` 指向 memfd/已删路径。
