# WireGuard Lite — Deployment and Operations

Version 8.2.1. Primary entry point: `wireguard-subnet-SNAT.sh`. Compatibility entry point: `wireguard-subnet-SNAT-v8.1.sh`.

## Architecture

```text
Downstream device -> client router (no LAN source NAT)
 -> WireGuard full tunnel -> server IPv4 routing
 -> per-device SNAT -> Internet / configured DNS upstream
```

Each downstream IPv4 source address maps to its own public IPv4. Conntrack handles return NAT. Client profiles use `AllowedIPs = 0.0.0.0/0`. DNS UDP/53 and TCP/53 use the same tunnel; DNS is sent directly to configured resolvers. There is no DNS proxy, interception, redirect, or DNS-specific NAT. WAN-to-WireGuard allows established/related replies only; other states are dropped. No inbound DNAT or downstream port forwarding is created. IPv6 is outside current scope.

## Requirements

- Debian or Ubuntu with systemd, apt, root/sudo access, and a working IPv4 default route.
- A reachable server public IPv4 and an allowed UDP WireGuard listen port in provider firewalls/security groups.
- Every extra SNAT public IPv4 must be routed by the provider to this server or configured on a local server interface. An external IP lookup is not proof of provider routing.
- Non-overlapping downstream LAN subnets.
- Do not use private, CGNAT, loopback, link-local, documentation, benchmarking, multicast, or reserved addresses in the public pool.

## Install

For the isolated development branch under validation:

```bash
BRANCH="refactor/standard-routing-snat-conntrack-dns-v2"
curl -fL -o wireguard-subnet-SNAT.sh "https://raw.githubusercontent.com/Tony855/wireguard_lite/$BRANCH/wireguard-subnet-SNAT.sh"
chmod 700 wireguard-subnet-SNAT.sh
sudo bash ./wireguard-subnet-SNAT.sh
```

After merge, use `BRANCH="main"`. In the main menu choose **Install dependencies**, then **Create interface**. Enter an interface name such as `wg0`, and a server tunnel address such as `10.11.0.1`. The compatibility entry point uses a numbered menu; item 1 installs dependencies and the reconcile service.

## Public IPv4 pool

The pool is `/etc/wireguard/public_ips.txt`, one public IPv4 per line. Example addresses below are documentation-only and must not be used on a live server:

```text
198.51.100.10
198.51.100.11
198.51.100.12
```

Replace them with provider-routed addresses. The compatibility entry point reserves the server's selected address in its state file. Keep the file aligned with the provider's routing.

## Add a client router

Choose **Add client (router)** in the primary menu, or item 3 in the compatibility menu. Select the server interface, enter a client name and downstream LAN subnet (example `192.168.88.0/24`), then enter 1–4 IPv4 DNS resolvers separated by commas. Press Enter for `8.8.8.8,1.1.1.1`.

Import the generated profile on the client router. The server Peer is configured with the client tunnel /32 and downstream LAN subnet. Route the downstream LAN through WireGuard. **Do not source-NAT the downstream LAN before packets enter WireGuard**; the server needs the original private source address to select the device's public SNAT mapping.

## Add downstream devices

Choose **Add downstream device** in the primary menu, or item 4 in the compatibility menu. Select the client-router interface and its registered downstream /24 subnet, then enter the number of devices/public IPv4 addresses to allocate. The script assigns unique private host addresses and public mappings and applies SNAT on the server's detected WAN interface. Record the mapping for each physical device; update it through the script if a device's LAN address changes.

## DNS and verification

DNS UDP/53 and TCP/53 follow the same full-tunnel path as other IPv4 traffic. No DNS-specific firewall/NAT rules are required.

From a downstream device:

```bash
dig @8.8.8.8 example.com
dig +tcp @8.8.8.8 example.com
curl -4 https://ifconfig.me
```

On the server:

```bash
sudo wg show
ip -4 route show default
sysctl net.ipv4.ip_forward
# Primary entry point:
sudo iptables -S FORWARD
sudo iptables -t nat -S POSTROUTING
# Compatibility entry point:
sudo iptables -S WG_FORWARD
sudo iptables -t nat -S WG_SNAT
```

Expected policy: WireGuard-to-WAN is allowed; established/related WAN replies are allowed; other WAN-to-WireGuard states are dropped even if global FORWARD policy is ACCEPT; each downstream source has its own SNAT address; no downstream DNAT exists. Confirm provider return routing independently—an SNAT rule alone does not prove the public IP is routed to this host.

## Troubleshooting

- **No tunnel:** check UDP listen port, provider firewall, endpoint IPv4, `wg show`, and server interface state.
- **Tunnel up, no LAN Internet:** check Peer AllowedIPs, client-router source NAT (must be disabled for downstream LAN), IPv4 forwarding, and server default route.
- **All devices share one public IP:** verify one mapping per device and preserve source addresses through the client router.
- **One public IP has no return traffic:** ask the provider to verify the route to this server; inspect asymmetric/policy routing.
- **DNS only fails:** test UDP and TCP to the selected resolver and verify it is reachable through the tunnel.

Logs:

```bash
sudo journalctl -u wg-quick@wg0 --no-pager
sudo journalctl -u wg-subnet-reconcile.service --no-pager
sudo tail -n 100 /var/log/wireguard-subnet.log
```

The primary entry point installs restore hooks; the compatibility entry point uses a systemd service/timer. Restore does not automatically start an interface that an administrator stopped.

## Uninstall

Uninstall is destructive and requires uppercase `YES`. It removes the complete `/etc/wireguard` tree, script-owned restore services/helpers, dedicated firewall chains, recorded sysctl settings, explicitly listed iptables persistence files, and WireGuard/persistence packages. It does not flush unrelated live firewall chains, uninstall core `iptables`, or run `apt autoremove`.

This affects any other WireGuard configuration under `/etc/wireguard` and systems relying on `iptables-persistent` / `netfilter-persistent`. Back up host configuration you need before confirming. Never use global `iptables -F` commands.

## Validation limits

CI covers syntax, critical ShellCheck diagnostics, IP/DNS validation, per-device SNAT, Conntrack policy, failure injection, reconcile preflight, and uninstall safety with mocked commands. It does not prove provider routing, real Internet return paths, router-specific configuration, throughput, or hardware behavior. No live server/router test is claimed.
