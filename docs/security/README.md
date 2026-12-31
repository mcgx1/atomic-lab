# 后门与未授权行为审计汇总（2026-12-31）

三路独立子代理完成了只读审计：Go 核心、脚本/嵌套模块/构建链、二进制/密钥/下载集合。完整证据见：

- [BACKDOOR-AUDIT-CORE.md](BACKDOOR-AUDIT-CORE.md)
- [BACKDOOR-AUDIT-INFRA.md](BACKDOOR-AUDIT-INFRA.md)
- [BACKDOOR-AUDIT-ARTIFACTS.md](BACKDOOR-AUDIT-ARTIFACTS.md)

## 结论

**第一方源码与 `bin/` 中确认的隐藏后门：0 个。**

- Go 核心：对照原始压缩包，审计 284 个 `cmd/**`+`internal/**` 文件（新增 53、修改 25、删除 0；变更 Go 70 个）。未发现未声明的外联端点、硬编码管理员密钥/Token、凭据回传、隐蔽 Shell、逻辑炸弹、供应链注入或日期触发行为。13 项发现中 **中危 2、低危 2、信息 9**，全部是已声明的 Tox 管理面、配置 sidecar、任务类型、pack/loader/evasion/persist 修复、stress 向量、CVE 插件与目录元数据。
- 脚本/基础设施：审计 142 个文本/脚本文件、165 个文件的 NTFS ADS，未发现隐藏下载执行链、`Invoke-Expression`、`-enc`、`certutil`、`base64 -d | sh`、webhook/Telegram/Discord 通道或恶意 `go:generate`/依赖替换。相对上游的 ToxNetV2 39 个非 vendor 文件逐字节一致，Mirai 改动均为文档化的实验室化改造。17 项发现中 **中危 6、低危 5、信息 6**，没有本仓库植入的后门。
- 二进制/密钥/下载集合：扫描 34 个二进制（13 PE + 21 ELF，208.59 MiB），未发现真实生产凭据、私钥、Discord/Telegram webhook、外部 C2 地址或 enrollment secret；24 个预期字符串已逐项核对来源。`botnet-sources` 的 **120/120 个 ZIP 的 SHA-256 与字节数全部和 manifest 一致**，120 个解压目录、89,561 个文件、2,350.63 MiB 与 `catalog.csv` 一致；ZIP 条目无绝对路径和 `..` 穿越，符号链接均为仓库内相对链接，解压后重解析点为 0。

## 没有后门，为什么还有“风险项”

以下均为**文档化功能或上游恶意样本本身**，不是隐藏植入，因此没有按“后门”删除：

| 类别 | 例子 | 处置 |
|---|---|---|
| 预期的高权限能力 | Tox 管理员可下发 `attack`/`ransom_*`/`harvest_credentials`；`transport_bin` 是配置指定可执行文件；`unsafe` argv 伪装 | 保留功能；默认关闭 Tox、`readonly_admins` 最小权限、`require_envelope_id=true`、配置文件权限 | 
| 上游参考恶意代码 | `third_party/toxnetv2/payloads/selfrep.go` 的 dropper URL、`tor.sh` 清 iptables | 仅作参考，根构建不编译、不运行；不要放到联网主机执行 |
| 合并的第三方样本 | `botnet-sources/` 内 PANIX/DynastyPersist/TL-BOTS 等持久化、挖矿、loader 脚本 | 整个目录被 `.gitignore` 忽略、嵌套 `go.mod` 隔离、根构建不读取；只在隔离 VM 静态分析 |
| 安装期远程代码 | byob `setup.py`、skovenet `Makefile`、Floodles `install.sh`、MHDDoS 的 git 依赖 | 不运行下载仓库的安装脚本；如确需使用，先审计并固定哈希 |
| 不可信归档解压 | `botnet-sources/_tools/download-repo.mjs` 使用系统 `tar` | 下载器只在隔离目录解压，不要自动把未知归档移入构建树 |
| 文档化默认值 | Mirai `admin` / `MiraiLab-ChangeMe!`、68 条实验凭据、`third_party` 自举节点、Tox `tox-transport.data` | 离线实验用；首次登录改密；Tox 私钥已加入 `.gitignore` 忽略规则；生产不启用 |

## 已做的清理与加固

- 删除 `internal/agent/agent-test-*` 遗留测试数据库目录（约 3.26 MB），避免进入发布包。
- `.gitignore` 增加 `tox-transport.data`、`*.data`，降低 Tox 身份私钥误提交风险。
- 审计后重新构建全部 `bin/` 产物并核对与当前源码一致（见根 CHANGELOG 与本轮构建记录）。

## 明确未删除（避免误删核心能力）

Tox 运维通道、TLS/ATM2 gateway、stress 向量、CVE 检查插件、pack/loader/evasion/persist 模块、Mirai 实验室栈、`third_party/toxnetv2` 参考快照、`botnet-sources` 恶意样本集合均保留。它们要么是项目已声明的能力，要么是按用户要求下载并隔离的第三方研究资料。

## 审计边界

- 未执行任何下载的样本/二进制、未做反汇编级去混淆或运行时 C2 解码。
- `botnet-sources` 中 3 个超长路径文件无法取属性；未递归解压嵌套压缩包；未对 `mcgx1/atomic-lab` 历史快照做全量 diff。
- 本次结论只覆盖 2026-12-31 的源码/产物快照；后续改动或新下载仓库应重跑审计。
