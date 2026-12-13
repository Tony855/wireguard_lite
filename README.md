# WireGuard Lite

The repository currently keeps two entry points:

- **Existing primary entry point (v8.2.1):** `wireguard-subnet-SNAT.sh`
- **Independent v8.2.2 entry point:** `wireguard-subnet-SNAT-v8.2.sh`

The v8.2.2 script is an independently integrated implementation. It does not replace or overwrite the existing primary entry point.

## Documentation

### Existing entry point

- [English network architecture](docs/network-architecture.md)
- [English deployment and operations guide](docs/deployment-guide.md)
- [中文网络架构说明](docs/网络架构与部署说明.md)
- [中文部署与使用手册](docs/部署使用手册.md)

### Independent v8.2.2 entry point

- [v8.2.2 overview, installation, and recovery](README-v8.2.md)
- [English network architecture](docs/v8.2-network-architecture.md)
- [English deployment guide](docs/v8.2-deployment-guide.md)
- [中文网络架构](docs/v8.2-网络架构.md)
- [中文部署手册](docs/v8.2-部署手册.md)

## Quick start — existing primary entry point

Run the existing primary entry point as root on a supported Debian/Ubuntu host:

```bash
curl -fL -o wireguard-subnet-SNAT.sh https://raw.githubusercontent.com/Tony855/wireguard_lite/main/wireguard-subnet-SNAT.sh
chmod 700 wireguard-subnet-SNAT.sh
sudo bash ./wireguard-subnet-SNAT.sh
```

Read the corresponding deployment guide first. Confirm that every public SNAT IPv4 is routed by your provider to this server.

## Quick start — independent v8.2.2 entry point

Download and run the v8.2.2 script explicitly:

```bash
curl -fL -o wireguard-subnet-SNAT-v8.2.sh https://raw.githubusercontent.com/Tony855/wireguard_lite/main/wireguard-subnet-SNAT-v8.2.sh
chmod 700 wireguard-subnet-SNAT-v8.2.sh
sudo bash ./wireguard-subnet-SNAT-v8.2.sh --version
sudo bash ./wireguard-subnet-SNAT-v8.2.sh
```

Follow [README-v8.2.md](README-v8.2.md) for first-install ordering, address-pool requirements, recovery diagnostics, and the exact validation scope.

## Network contract

- IPv4 full tunnel: `AllowedIPs = 0.0.0.0/0`.
- Preserve downstream LAN source addresses through the client router; do not source-NAT them before WireGuard.
- One public IPv4 mapping per downstream device.
- Conntrack return traffic only; unsolicited WAN-to-WireGuard traffic is dropped.
- No inbound DNAT, downstream port forwarding, DNS proxy/interception, or DNS-specific NAT.
- No global live firewall flush.

## Validation scope

GitHub Actions covers syntax, critical ShellCheck diagnostics, static policy checks, and mocked regression tests. It does not replace provider-route, real network, router, or hardware verification. For v8.2.2, each downstream device requires a distinct public IPv4 that is assigned to the server or explicitly routed to it by the provider; the server's reserved public IPv4 must not also be allocated to a downstream device.
