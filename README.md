# WireGuard Lite — Standard Routing + Per-device SNAT

**Working implementation: 8.2.2**

- Primary entry point: `wireguard-subnet-SNAT.sh`
- Compatibility entry point: `wireguard-subnet-SNAT-v8.1.sh` (delegates to the primary entry point)
- Firewall backend: nftables, using the dedicated `ip wg_subnet` table

> This branch is under integration and CI validation. It is not yet merged into `main`.

## Network contract

```text
Downstream device
  -> client router (preserve downstream source IPv4)
  -> WireGuard full tunnel
  -> Linux routing on the server
  -> per-device SNAT to its assigned public IPv4
  -> Internet / configured DNS resolver
```

- Every downstream device has its own LAN IPv4 to public IPv4 mapping.
- Client profiles use `AllowedIPs = 0.0.0.0/0`; ordinary traffic and DNS UDP/TCP use the same tunnel.
- Configure one to four IPv4 DNS upstreams in the generated client profile. No DNS proxy, interception, redirect, or DNS-specific NAT is installed.
- WAN-to-WireGuard forwarding accepts only Conntrack `ESTABLISHED,RELATED` replies; other new inbound forwarding is dropped.
- No inbound DNAT or downstream port-forwarding rules are created.
- A public SNAT address must be assigned locally or explicitly routed by the provider to this server. An external IP lookup result alone is not proof of local ownership or return routing.
- New firewall rules are managed through nftables. Legacy iptables cleanup is limited to recognized script-owned chains and persistence entries.

## Safety and uninstall

The script tracks the WireGuard interfaces and resources it creates. Full uninstall first checks firewall ownership, then stops and removes only managed interfaces, mappings, client directories, its dedicated nftables table, owned service files, and owned state. It does **not** remove the whole `/etc/wireguard` directory, unrelated WireGuard configurations, global firewall chains, shared packages, or a user-owned public IP pool.

Back up host configuration before uninstalling. Do not use global firewall flush commands.

## Validation

CI runs Bash syntax checks, critical ShellCheck diagnostics, and static/mock regression tests for routing, per-device SNAT, Conntrack, DNS full-tunnel behavior, nftables ownership, legacy iptables cleanup, and failure handling. CI does not prove provider routing, live Internet return paths, router interoperability, throughput, or hardware behavior.

## Working branch

To inspect this integration branch:

```bash
git clone https://github.com/Tony855/wireguard_lite.git
cd wireguard_lite
git checkout audit/wireguard-subnet-snat-v8.1
sudo bash ./wireguard-subnet-SNAT.sh --version
```

See [network architecture](docs/network-architecture.md) and [deployment guide](docs/deployment-guide.md).
