# WireGuard Lite

**Version 8.2.1 — Standard Routing + Per-device SNAT + Conntrack**

Primary entry point: `wireguard-subnet-SNAT.sh`  
Compatibility entry point: `wireguard-subnet-SNAT-v8.1.sh`

## Documentation

- [English network architecture](docs/network-architecture.md)
- [English deployment and operations guide](docs/deployment-guide.md)
- [中文网络架构说明](docs/网络架构与部署说明.md)
- [中文部署与使用手册](docs/部署使用手册.md)

## Quick start

Run the primary entry point as root on a supported Debian/Ubuntu host:

```bash
curl -fL -o wireguard-subnet-SNAT.sh https://raw.githubusercontent.com/Tony855/wireguard_lite/main/wireguard-subnet-SNAT.sh
chmod 700 wireguard-subnet-SNAT.sh
sudo bash ./wireguard-subnet-SNAT.sh
```

Read the deployment guide first. Confirm that every public SNAT IPv4 is routed by your provider to this server.

## Network contract

- IPv4 full tunnel: `AllowedIPs = 0.0.0.0/0`.
- Preserve downstream LAN source addresses through the client router; do not source-NAT them before WireGuard.
- One public IPv4 mapping per downstream device.
- Conntrack return traffic only; unsolicited WAN-to-WireGuard traffic is dropped.
- No inbound DNAT, downstream port forwarding, DNS proxy/interception, or DNS-specific NAT.
- No global live firewall flush.

## Validation

GitHub Actions covers syntax, critical ShellCheck diagnostics, static policy checks, and mocked regression tests. It does not replace provider-route, real network, router, or hardware verification.
