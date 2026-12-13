# WireGuard Lite — v8.2.2 独立集成版本

此文件说明新增的 v8.2.2 独立入口，不替换仓库现有的旧版脚本。

- 新入口：wireguard-subnet-SNAT-v8.2.sh
- 测试：tests/wireguard-subnet-snat-v8.2-static.sh
- CI：.github/workflows/wireguard-subnet-snat-v8.2-ci.yml

## 网络模型

下游设备保留原始 LAN IPv4，经客户端路由器的 WireGuard 全隧道到达服务端；服务端按设备执行独立 SNAT，由 Linux Conntrack 处理回包。DNS UDP/TCP 与普通业务流量共用隧道，不做 DNS 劫持、代理、缓存或专用 NAT。

WAN 到 WireGuard 只允许 ESTABLISHED,RELATED 回程，拒绝新建入站转发。不创建 DNAT 或下游端口映射。

## 地址与资源安全

SNAT 公网地址必须配置在本机或由运营商明确路由到本机；外部 IP 查询不能证明地址可用。新规则由专属 nftables 表管理。旧 iptables 仅用于识别并清理明确属于本脚本的历史资源。卸载前先做所有权预检，不清理整个 /etc/wireguard、全局防火墙链或共享依赖。

## 使用

    sudo bash ./wireguard-subnet-SNAT-v8.2.sh --version
    sudo bash ./wireguard-subnet-SNAT-v8.2.sh

服务器隧道地址只输入 IPv4 主机地址，例如 `10.10.1.1`；脚本自动补充 `/24`，不需要手动输入掩码。

## 首次安装与故障恢复

1. 从仓库 `main` 下载最新脚本后运行，选择菜单 `1) 安装依赖与自愈服务`。
2. 安装流程应先安装依赖、初始化公网 SNAT 地址池和服务器保留地址，再校验映射状态，最后安装自愈服务；首次 reconcile 成功后才启用定时器。
3. 如果首次 reconcile 失败，先检查服务日志和地址池文件：

       systemctl status wg-subnet-reconcile.service --no-pager -l
       journalctl -u wg-subnet-reconcile.service -n 100 --no-pager -o cat
       ip -4 route show default
       ip -4 addr show scope global
       cat /etc/wireguard/public_ips.txt
       cat /var/lib/wireguard-subnet/reserved_ip

4. 如果错误为公网 SNAT 地址池为空，确认地址池文件确实包含可分配地址。服务器保留地址不能同时作为下游可分配地址；不要把唯一的服务器公网 IPv4 同时当作可分配池地址。
5. 如果 nftables 报告专属链类型异常，不要手动 flush、删除整个 nftables table 或清空防火墙。先使用最新脚本重试；若仍失败，收集以下只读信息供诊断：

       nft -a list table ip wg_subnet
       nft -a list chain ip wg_subnet forward
       nft -a list chain ip wg_subnet input
       nft -a list chain ip wg_subnet postrouting

6. 安装成功后检查自愈服务、定时器和健康检查：

       systemctl status wg-subnet-reconcile.service --no-pager -l
       systemctl status wg-subnet-reconcile.timer --no-pager -l

   然后在菜单选择 `11) 健康检查`。服务启动失败时不要把 timer 的 active 状态当作 reconcile 成功的证明。

## 验证范围

CI 覆盖 Bash 语法、关键 ShellCheck 和静态/Mock 回归；不代表真实运营商路由、额外公网 IP 的可达性、回程、硬件或吞吐量验收。单个公网 IPv4 若已保留给服务器自身，就不能满足“每台下游设备独立公网 IPv4”的 SNAT 地址需求；需由上游额外分配或明确路由额外地址。

