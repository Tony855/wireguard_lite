# Deployment and Operations Guide

## Scope

The primary implementation is `wireguard-subnet-SNAT.sh` (version 8.2.2). The historical `wireguard-subnet-SNAT-v8.1.sh` path is a compatibility launcher that delegates to the primary script, so the firewall and ownership implementation cannot drift between two independent copies.

This guide describes the integration branch, not a merged release.

## Requirements

- Debian or Ubuntu with systemd and apt.
- Root privileges.
- WireGuard kernel support and a working IPv4 default route.
- nftables, WireGuard tools, jq, curl, and qrencode (the installer installs its required packages).
- A UDP WireGuard listen port reachable through the host/provider firewall.
- A public IPv4 pool containing only addresses assigned locally or explicitly routed by the provider to this server.

## Install / inspect

Check out the integration branch and inspect the script version before running it:

```bash
git clone https://github.com/Tony855/wireguard_lite.git
cd wireguard_lite
git checkout audit/wireguard-subnet-snat-v8.1
sudo bash ./wireguard-subnet-SNAT.sh --version
sudo bash ./wireguard-subnet-SNAT.sh
```

The interactive menu installs dependencies and the reconcile service/timer, creates WireGuard interfaces, adds client routers, and manages downstream mappings.

## Network configuration

1. Configure a server WireGuard interface and a client router.
2. Include the tunnel address and downstream LAN subnet in the server Peer `AllowedIPs`.
3. Configure the client router to route downstream LAN traffic through WireGuard without source-NATing it before the tunnel.
4. Add a distinct public IPv4 mapping for each downstream device.
5. Configure one to four IPv4 DNS upstreams in the generated client profile. DNS UDP and TCP use the ordinary full-tunnel route.

Do not assume an external IP-check result is a valid SNAT source. Confirm with the provider that every extra public address is routed to this host and that return traffic reaches it.

## Operations and checks

- `sudo bash ./wireguard-subnet-SNAT.sh --health`: check the current nftables and mapping state.
- `sudo bash ./wireguard-subnet-SNAT.sh --reconcile`: rebuild the managed nftables rules from validated configuration.
- `sudo bash ./wireguard-subnet-SNAT.sh --version`: print the script version.
- Use `wg show`, `ip -4 route show default`, and the systemd journal to investigate tunnel and WAN issues.

The reconcile service/timer repairs managed firewall state. It does not prove that a provider has routed each public SNAT address correctly.

## Uninstall safety

Full uninstall requires confirmation. Before stopping managed interfaces, it checks ownership of the dedicated nftables table and legacy iptables resources. It then removes only managed interfaces and mappings, owned client directories, owned state, the dedicated nftables table, and the script's own service/helper files.

It does not delete the entire `/etc/wireguard` directory, unrelated WireGuard configurations, global firewall chains, shared packages, or a public IP pool that lacks the script's ownership marker. If any ownership check fails, uninstall stops rather than guessing.

## Validation limits

CI covers shell syntax, critical ShellCheck diagnostics, static routing policy, mock nftables behavior, per-device SNAT, Conntrack return policy, DNS full-tunnel invariants, resource ownership, and failure paths. It does not verify provider routing, real Internet return paths, live kernel behavior, router-specific setup, throughput, or hardware. No live network acceptance is claimed.
