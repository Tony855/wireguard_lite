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

CI 覆盖 Bash 语法、关键 ShellCheck 和静态/Mock 回归；不代表真实运营商路由、回程、硬件或吞吐量验收。