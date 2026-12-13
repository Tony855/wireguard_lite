# WireGuard Lite — 标准路由 + 逐设备 SNAT

**当前工作版本：8.2.2**

- 正式实现入口：`wireguard-subnet-SNAT.sh`
- 兼容入口：`wireguard-subnet-SNAT-v8.1.sh`（仅转交给正式入口执行）
- 防火墙后端：nftables，使用专属表 `ip wg_subnet`

> 当前改造位于集成分支，CI 正在验证；尚未合并到 `main`，不要把该分支误认为已发布版本。

## 流量模型

```text
下游设备
  -> 客户端路由器（保留下游源 IPv4，不做源 NAT）
  -> WireGuard 全隧道
  -> 服务端 Linux 标准路由
  -> 按设备执行 SNAT
  -> Internet / 指定 DNS 上游
```

- 每台下游设备使用独立的 LAN IPv4 → 公网 IPv4 映射。
- 客户端配置使用 `AllowedIPs = 0.0.0.0/0`，普通业务流量和 DNS UDP/TCP 共用 WireGuard 隧道。
- 客户端配置可填写 1–4 个 IPv4 DNS 上游；不安装 DNS 代理、劫持、重定向、缓存或 DNS 专用 NAT。
- WAN → WireGuard 仅允许 Conntrack `ESTABLISHED,RELATED` 回程；其他新建入站转发丢弃。
- 不创建 DNAT、PREROUTING 入站映射或下游端口转发。
- SNAT 公网地址必须是本机实际配置的地址，或由运营商明确路由到本机的地址。外部 IP 查询结果不能单独证明本机拥有该地址或具备回程路由。
- 新规则由 nftables 管理；旧 iptables 仅用于严格识别并清理本脚本拥有的历史规则。

## 资源所有权与卸载

脚本记录自己创建的 WireGuard 接口和资源。完全卸载会先预检 nftables 表及旧版 iptables 规则的所有权，再停止和删除本脚本管理的接口、映射、客户端目录、专属 nftables 表、自愈服务和状态文件。

不会删除整个 `/etc/wireguard`、其他 WireGuard 配置、全局防火墙链、共享系统软件包，或没有本脚本所有权标记的用户公网 IP 池。卸载前仍应备份需要保留的主机配置。

## 验证范围

CI 包含 Bash 语法、关键 ShellCheck、静态/Mock 回归、逐设备 SNAT、Conntrack、DNS 全隧道、nftables 所有权、旧 iptables 清理及失败路径测试。CI 不等于运营商路由、真实 Internet 回程、路由器互通、吞吐量或硬件验证；当前没有声称完成真实网络验收。

## 当前集成分支

```bash
git clone https://github.com/Tony855/wireguard_lite.git
cd wireguard_lite
git checkout audit/wireguard-subnet-snat-v8.1
sudo bash ./wireguard-subnet-SNAT.sh --version
```

- [网络架构说明](docs/网络架构与部署说明.md)
- [部署与运维手册](docs/部署使用手册.md)
- [Network architecture (English)](docs/network-architecture.md)
- [Deployment guide (English)](docs/deployment-guide.md)
