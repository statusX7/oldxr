# 内置维护依赖

为确保 `statusX7/oldxr` 是 oldxr 唯一的 GitHub 仓库，并保证 clean checkout 可以独立开发、构建和发布，正式数据路径依赖以源码形式保存在本目录。

| 目录 | 原模块 | 锁定提交 | 许可证 |
|---|---|---|---|
| `xray-core` | `github.com/xtls/xray-core` | 基础 `09b25af1d73d0c0e4d276e759a6312f14ba69e81`，加下列受控补丁 | MPL-2.0 |
| `gnet` | `github.com/panjf2000/gnet/v2` | `a07009fb328efd011c6558cfd384d96b23f5d572` | Apache-2.0 |
| `giouring` | `github.com/pawelgaczynski/giouring` | `ea4211d9fc24fc31ca944514b596939843688331` | MIT |

依赖不包含其 `.git` 元数据。`gnet` 导入时的基础 tree 为 `b7bce2c4937a1d21765de72d6da82b3c7703096c`，本版维护 tree 为 `26e389acaa36e04984ea2383ee19c7b916061c71`；`giouring` tree 为 `20949d8b07ee849de7b50fc9dbde8fcf2a57a349`。本版 `xray-core` tree 为 `882bd1718f5863d9fddec3504bd5bc9a9be73791`；维护变更由本仓库提交记录追踪。

`xray-core` 保留基础实现及本仓库可追踪的稳定性修正，不等同于其他历史实验 core 的完整快照。其工具链与 API 兼容适配来源为 `b621b50ee4b6f7ce9221e557cb4baf426f378d60`（WireGuard）、`70d9622f36caed379b5787145f16b89298f3da6f`（QUIC）、`2009e20e9fd6a1cc2579d48460d8af7461988a82`（UoT 与 SS2022）的11个源文件。root/core module 清单取自本仓库 `d87f5704e86efe4c150bf6ca2dfcf375ec2183af`；本地维护依赖均使用相对 `replace`。

完整差异、许可证和版本身份随本仓库提交记录保留。历史实验、内部验证及旧仓库资料只在本机 `.local/` 归档，不进入源码包。

不得重新创建 `oldxr-xray-core`、`oldxr-gnet`、`oldxr-giouring`、`xray-core-oldxr` 或其他名称包含 `oldxr` 的独立 GitHub 仓库。后续依赖更新必须直接作为 `statusX7/oldxr` 内的版本维护提交完成。
