# WireGuard downstream routing with per-device public IPv4

## Design

The downstream data path is:

`downstream device -> client/router route -> WireGuard peer -> server forwarding -> conntrack -> per-device SNAT -> WAN -> Internet/DNS`

Each downstream IPv4 host retains its own public IPv4 mapping in
`/etc/wireguard/route_mappings_<interface>.json`:

```json
{
  "192.168.88.2": "203.0.113.10",
  "192.168.88.3": "203.0.113.11"
}
```

The mapping is retained as the source of truth. The generated SNAT rule matches
the downstream host source address and translates it to that host's assigned
public IPv4 address on the WAN egress interface.

## Conntrack and firewall policy

- Invalid conntrack states are dropped.
- New, established, and related sessions may leave the WireGuard interface for
  the WAN.
- WAN-to-WireGuard forwarding is limited to established and related return
  traffic.
- No inbound DNAT or port-forwarding rule is created.
- Reconcile removes the legacy script-owned `WG_DNAT` chain and its direct
  `PREROUTING` jump. It does not flush unrelated NAT chains or rules.

## DNS

DNS is ordinary routed traffic. A downstream device's DNS request follows its
normal route through the WireGuard peer and receives the same per-device SNAT
as other outbound traffic. This design does not add DNS interception, redirect,
or a local DNS proxy. The client-side DNS setting is only the resolver address;
the full-tunnel route determines the packet path.

## Public IPv4 prerequisite

Every mapped public IPv4 must be routed by the hosting provider to this server
or otherwise configured as a usable source address on the server's WAN. A
public address merely appearing in an external IP lookup is not sufficient to
guarantee return routing for a multi-address allocation. Confirm the provider's
routing/virtual-MAC requirements before assigning addresses.

## Scope and limitations

This refactor covers the IPv4 per-device public-address SNAT path. It does not
provide inbound reachability to downstream devices; inbound sessions initiated
from the Internet are intentionally not DNATed. IPv6 routing and leak policy
must be handled separately and must not be inferred from the IPv4 SNAT rules.

---

# 中文说明

## 设计

下游数据路径：

`下游设备 -> 客户端/路由器标准路由 -> WireGuard Peer -> 服务端转发 -> Conntrack -> 每设备 SNAT -> WAN -> Internet/DNS`

每台下游 IPv4 主机仍保留独立公网 IPv4 映射，映射文件继续作为唯一状态源。
出站时按下游源 IP 匹配 SNAT，转换为该设备分配的公网 IPv4。

## Conntrack 与防火墙

- 丢弃 INVALID 状态。
- WireGuard 到 WAN 方向允许 NEW、ESTABLISHED、RELATED。
- WAN 返回 WireGuard 方向只允许 ESTABLISHED、RELATED。
- 不创建任何入站 DNAT 或端口转发规则。
- reconcile 仅清理本脚本旧版的 `WG_DNAT` 链及其 PREROUTING 跳转，不清空其他 NAT 链或规则。

## DNS

DNS 是普通路由流量。下游设备发出的 DNS 请求与其他出站流量一样，经 WireGuard 隧道转发，并使用该设备独立公网 IPv4 做 SNAT。不添加 DNS 劫持、重定向或本地 DNS 代理。

## 公网 IPv4 前提

每个映射的公网 IPv4 必须由服务商路由到本服务器，或按服务商要求配置为 WAN 可用源地址。仅通过外部 IP 查询发现某个地址，并不代表服务商已保证该地址的回程路由。多公网 IP 使用前应确认服务商的路由或虚拟 MAC 要求。

## 范围

本次重构覆盖 IPv4 独立公网地址 SNAT。明确不提供公网主动入站到下游设备的能力。IPv6 路由和防泄漏策略需单独处理，不能从 IPv4 SNAT 规则推断。
