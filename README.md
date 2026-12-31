# Linux Proxy Server — singbox-H

**Primary product: a self-hosted, multi-protocol proxy server for Linux.**

The primary server implementation in this repository is singbox-H, built on [sing-box](https://github.com/SagerNet/sing-box). It provides proxy inbounds, proxy outbounds, per-listener routing, dual-stack egress protection, and systemd-based service lifecycle management.

## Core proxy capabilities

- **Proxy inbounds:** SOCKS5, HTTP, VMess, VLESS, Shadowsocks, Trojan, Hysteria2, TUIC, and AnyTLS.
- **Multi-user authentication:** one listener can authenticate multiple users with protocol-specific username/password or UUID credentials; legacy single-user JSON remains compatible.
- **Proxy outbounds:** direct, SOCKS, HTTP, Shadowsocks, VMess, VLESS, Trojan, Hysteria2, TUIC, and AnyTLS.
- **Optional tunnel integration:** WireGuard can be used for supported tunnel scenarios; it is an optional protocol capability, not the product's primary purpose.
- **Server operations:** Python configuration model and protocol renderer, Bash/Linux integration, sing-box runtime, systemd service management, validated upgrades with rollback, and Ubuntu/Debian support.

## Supported operating systems

- Ubuntu 22.04 or newer
- Debian 12 or newer

## Install and operate singbox-H

The independent proxy server entry point is singbox-H.sh; the Chinese terminal manager is singbox-H-manager.sh.

```bash
git clone https://github.com/Tony855/wireguard_lite.git
cd wireguard_lite
sudo bash ./singbox-H.sh install
sudo bash ./singbox-H-manager.sh
```

Review the singbox-H documentation before applying a production configuration:

- [Python configuration model and protocol renderer](docs/singbox-H-python-renderer.md)
- [SOCKS5 automatic port allocation and client exports](docs/singbox-H-socks-automation.md)
- [Multi-user proxy authentication](docs/singbox-H-multi-user-auth.md)
- [Chinese terminal manager](docs/singbox-H-中文交互管理.md)
- [Administrator operations runbook](docs/singbox-H-admin-operations.md)
- [Network resource ownership and allocation](docs/singbox-H-network-resources.md)
- [Egress health and fail-closed recovery](docs/singbox-H-egress-health.md)
- [Apply, upgrade, and egress locking](docs/singbox-H-network-locking.md)
- [Linux network namespace integration test](docs/singbox-H-network-namespace-test.md)

## Legacy WireGuard SNAT utilities

The repository also retains the older wireguard-subnet-SNAT.sh and wireguard-subnet-SNAT-v8.2.sh utilities for existing deployments. They are separate legacy tools and are not the singbox-H proxy server.

- [Legacy deployment guide](docs/deployment-guide.md)
- [Legacy network architecture](docs/network-architecture.md)
- [Legacy v8.2.2 guide](README-v8.2.md)

Do not use the legacy WireGuard SNAT scripts to install or manage singbox-H.

## Validation

GitHub Actions validates Bash syntax, ShellCheck, Python model/renderer tests, proxy protocol configuration against the sing-box binary, transactional upgrade/rollback behavior, policy-routing isolation, and supported Ubuntu and Debian releases. Privileged network namespace tests exercise IPv4/IPv6 fail-closed egress recovery.

CI validation does not replace testing on the target provider network or a production deployment. No production server is modified by repository CI.


## sing-box runtime version policy

The primary `singbox-H` proxy server pins its default runtime to **sing-box v1.14.10**. Installation and CI do not silently follow the upstream `latest` release.

Administrators can select a specific release for an upgrade:

```bash
sudo bash ./singbox-H.sh upgrade v1.14.12
```

The Chinese manager also prompts for the target version (default: `v1.14.10`). Release assets must provide the official SHA-256 digest; the candidate binary must validate the active configuration before replacement. If the service fails to restart, the previous binary is restored. Use an explicit version string in the form `vX.Y.Z`.
