# singbox-H 中文交互管理

本管理器是 SSH/终端菜单，不提供 Web 面板。它只管理独立的 singbox-H 服务，不修改 Mihomo。

## 支持的操作系统

APT 安装方式支持以下发行版及更新版本：

- Ubuntu 22.04 LTS 及更新版本（例如 24.04 LTS）。
- Debian 12 及更新版本（例如 Debian 13）。

Ubuntu 20.04、Debian 11 及更早版本不在支持范围内。安装前会读取 `/etc/os-release` 检查发行版和版本；不符合最低版本要求时会停止 APT 安装，不会继续修改系统。其他使用 APT 的衍生发行版暂不自动视为兼容系统。

使用 `dnf` 或 `yum` 的发行版仍走原有包管理器分支，但尚未纳入上述 Ubuntu/Debian CI 兼容矩阵。

## 安装与启动

将 `singbox-H-manager.sh` 和 `singbox-H.sh` 放在同一目录：

```bash
chmod 700 singbox-H-manager.sh singbox-H.sh
sudo bash ./singbox-H-manager.sh
```

如果你已经克隆仓库：

```bash
cd /root/wireguard_lite
sudo bash ./singbox-H-manager.sh
```

管理菜单支持配置向导、查看配置、JSON 校验、服务诊断、启动/重启/停止、实时日志、配置备份和卸载。配置变更仍由核心脚本执行，并沿用现有 Apply 事务与回滚流程。

## 安全说明

- 必须以 root 运行；配置和备份文件使用受限权限。
- 查看配置会在当前终端显示 UUID、密码或密钥，请勿在共享终端操作或公开粘贴输出。
- 卸载需要输入 `DELETE` 二次确认；核心脚本还会执行自身的 `YES` 确认。
- 菜单中的“新建 / 修改”会启动完整配置向导并应用新配置，不是逐条增删 inbound 的配置编辑器。
- 菜单不会修改 Mihomo 文件或服务。
