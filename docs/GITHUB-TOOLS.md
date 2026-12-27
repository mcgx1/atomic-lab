# GitHub Linux 漏洞利用/枚举工具清单（实验室调研）

> 这些是第三方 GitHub 项目，本项目**不捆绑、不自动下载**它们。仅在隔离 Host-only / disposable lab VM 中按各自许可证与目标版本使用。

`c2-tool linux-tools` 可查看同一清单：

```powershell
.\bin\c2-tool.exe linux-tools
.\bin\c2-tool.exe linux-tools -json
```

## 1. Linux Exploit Suggester (LES)

- 仓库：https://github.com/The-Z-Labs/linux-exploit-suggester
- 脚本 raw：https://raw.githubusercontent.com/The-Z-Labs/linux-exploit-suggester/master/linux-exploit-suggester.sh
- 类型：Shell 只读审计/建议
- 用途：根据内核/发行版指纹计算已知 exploit 暴露面，**不执行 exploit**
- 与 Atomic-Lab 配合：在 lab target 上手动运行，与 Agent `local_privesc_check` 候选交叉核对

## 2. Linux Smart Enumeration (LSE)

- 仓库：https://github.com/diego-treitos/linux-smart-enumeration
- 类型：Shell 枚举脚本（`lse.sh -l1` / `-l2`）
- 用途：SUID、capabilities、cron、docker.sock、可写认证文件等本地提权枚举
- 与 Atomic-Lab 配合：只读枚举；不要放进自动 exploit 流水线

## 3. Traitor

- 仓库：https://github.com/liamg/traitor
- 类型：Go 二进制，打包多种 Linux 本地提权/错误配置利用技术
- 与 Atomic-Lab 配合：由操作员自行编译/下载并审查后放入 disposable lab；当前 Agent 只内置 Dirty Pipe harness，不捆绑 Traitor
- 不要把未审查的第三方二进制放进默认 Worker/Agent 构建

## 4. CVE-2024-1086 LPE PoC

- 仓库：https://github.com/Notselwyn/CVE-2024-1086
- Release 示例：https://github.com/Notselwyn/CVE-2024-1086/releases/download/v1.0.0/exploit
- 类型：C 源码/编译二进制，nf_tables UAF 通用 LPE PoC
- 与 Atomic-Lab 配合（仅 lab）：
  1. 在隔离 Linux VM 中按仓库说明编译/获取 binary
  2. 校验目标内核/发行版处于受影响范围且是 disposable 快照
  3. 将 binary 命名为 `PrivescHarnessDir/CVE-2024-1086`
  4. Agent 配置 `-enable-privesc-run -privesc-harness-dir <dir>`
  5. 下发 `{"type":"local_privesc_run","payload":{"cve":"CVE-2024-1086"}}`
  6. Agent 仅执行该外部 harness 并回传退出码/输出；项目不提供其源码/二进制

## 5. CVE-2022-0847 Dirty Pipe PoC（第三方参考）

- 仓库：https://github.com/vudangducminh/CVE-2022-0847
- 类型：C 源码 PoC（Kernels 5.8–5.16 受影响范围）
- Atomic-Lab 已有内置 linux/amd64 SUID ELF lab harness（`builtin_privesc_linux.go`）；外部 harness 也可通过 `PrivescHarnessDir/CVE-2022-0847` 提供
- 内置 harness 优先级高于 `PrivescHarnessDir`（`runBuiltinPrivesc` 先处理 CVE-2022-0847）

## 6. xairy/linux-kernel-exploitation

- 仓库：https://github.com/xairy/linux-kernel-exploitation
- 类型：Linux 内核利用研究/工具链接集合
- 用途：研究索引，不执行

## 安全与许可证注意

- 第三方仓库有各自许可证/免责声明；复制、编译或分发前请核对
- 当前 `lab-modules` 中 miner / persistence / anti-forensics 仅登记描述，不提供实现
- 远程 `mode=auto` 只使用项目内已注册插件；第三方枚举/提权工具应作为操作员显式 harness 或手工步骤，不默认接入 autopilot
