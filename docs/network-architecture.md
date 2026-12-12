# WireGuard Lite Network Architecture

## Decision

The project uses one unified IPv4 forwarding path:

**Downstream device -> client router -> WireGuard tunnel -> server routing -> per-device SNAT -> Internet / direct DNS upstream.**

Return traffic is handled by Linux conntrack reverse NAT and the normal route back to the matching WireGuard peer.

## Explicit scope

- All downstream IPv4 Internet traffic, including DNS, is routed through WireGuard.
- DNS is direct to the DNS servers configured on downstream devices. No local DNS proxy, DNS cache, DNS interception, or DNS-specific NAT subsystem is introduced.
- Per-device SNAT remains the source of public IPv4 identity.
- UDP/53 and TCP/53 use the same routing, SNAT, forwarding, and conntrack path as other traffic.
- DoH and DoT are ordinary application traffic and follow the same full-tunnel route.
- The client router must not source-NAT downstream LAN addresses before they enter WireGuard.
- The server peer AllowedIPs must include the client's tunnel /32 and its downstream LAN subnet.
- The server must have a valid upstream route for every SNAT public IPv4. A configured SNAT address alone does not prove upstream reachability.

## Forwarding and firewall requirements

1. Enable IPv4 forwarding.
2. Permit authorized WireGuard-to-WAN forwarding.
3. Permit WAN-to-WireGuard packets only when conntrack marks them ESTABLISHED or RELATED.
4. Keep client-to-client forwarding closed by default.
5. Bind per-device SNAT rules to the actual WAN egress interface when the topology is known.
6. Preserve existing administrator firewall policy; do not flush global firewall chains.
7. Validate reverse-path filtering and policy routing for multi-WAN / asymmetric-routing environments rather than globally disabling rp_filter.

## Persistence and lifecycle

- Persist only project-managed rules and mappings.
- Restore SNAT and forwarding rules idempotently.
- Never start or restart an interface merely because it is currently inactive; preserve administrator stop state.
- Use a lock for allocation, mapping updates, and restore operations.
- Do not release a public IP until its rule and mapping cleanup has succeeded.

## Acceptance tests

- Two downstream devices receive distinct public IPv4 egress identities.
- DNS UDP/53 and TCP/53 requests use the same per-device public IPv4 as ordinary traffic.
- Conntrack reverses SNAT and the response returns through the correct WireGuard peer.
- Multiple peers with distinct LAN subnets do not overlap.
- Missing upstream routing, blocked forwarding, or unreachable DNS is reported as a failure, not a success.
- Reboot restoration does not start administratively stopped WireGuard interfaces.

## v8.1 compatibility entry point

The versioned `wireguard-subnet-SNAT-v8.1.sh` entry point follows the same
IPv4 forwarding model: downstream host-to-public-IPv4 mappings remain in the
per-interface JSON mapping file, each host is SNATed to its own public address,
and return traffic is admitted only through conntrack ESTABLISHED/RELATED state.
It creates no inbound DNAT or port-forwarding rules. On reconcile/uninstall it
removes only the legacy script-owned `WG_DNAT` chain and its direct
`PREROUTING` jump, without flushing unrelated NAT chains.

Its dedicated CI guard runs `bash -n` and asserts that no DNAT creation helper,
DNAT chain, or new PREROUTING/DNAT rule remains.

## Public IPv4 pool safety

The v8.1 entry point validates every pool entry before initialization and before
downstream allocation. It rejects malformed, duplicate, private, CGNAT,
documentation, benchmarking, multicast, and reserved addresses.

Automatic discovery includes only globally routable IPv4 addresses assigned
directly to local interfaces. It does not treat an external IP-lookup result or
cloud metadata value as a usable SNAT pool address: those values may be
upstream NAT identities that are not routed back to this host. Additional
provider-routed public IPv4 addresses must be entered into the pool explicitly.
Confirm with the hosting provider that each address has a valid route to this
server and that the server's WAN egress can source it. Pool validation cannot
prove provider-side routing or return-path reachability.

## Configurable client DNS upstreams

When generating a route client, both entry points prompt for one to four IPv4
DNS resolver addresses. The default is `8.8.8.8, 1.1.1.1`; operators may enter
their own reachable resolver addresses, including a private resolver reachable
through the tunnel. The generated client profile writes these addresses to its
`DNS` field. Its `AllowedIPs = 0.0.0.0/0` full-tunnel route carries ordinary
traffic and DNS UDP/TCP traffic alike through WireGuard. No DNS interception,
redirect, proxy, or special DNS NAT rule is added.
