# Network Architecture

## Traffic path

```text
Downstream host
  -> downstream LAN
  -> client router (routes LAN without source NAT)
  -> WireGuard full tunnel
  -> server IPv4 routing
  -> nftables per-device SNAT
  -> WAN
```

Each downstream source IPv4 is mapped to one public IPv4. Linux Conntrack performs reverse NAT for replies and the normal routing table returns packets through the matching WireGuard Peer.

## Routing and firewall policy

- Client profiles use `AllowedIPs = 0.0.0.0/0`.
- The server Peer `AllowedIPs` must contain the client's tunnel address and its downstream LAN subnet.
- Do not source-NAT downstream LAN traffic on the client router before it enters WireGuard; the server needs the original source address to select the device mapping.
- WireGuard-to-WAN forwarding is allowed.
- WAN-to-WireGuard forwarding accepts only `ESTABLISHED,RELATED` Conntrack traffic. New inbound forwarding is dropped.
- No inbound DNAT, PREROUTING port mapping, or downstream port forwarding is created.
- DNS UDP/53 and TCP/53 follow the same full-tunnel path as ordinary traffic. The generated client profile may specify one to four IPv4 DNS resolvers. No DNS proxy, interception, redirect, cache, or DNS-specific NAT is configured.

## Public SNAT IPv4 requirements

A SNAT address must either be configured on a local server interface or explicitly routed by the hosting provider to this server. An address returned by an external IP lookup or cloud metadata endpoint may only identify an upstream NAT gateway; it does not prove that the address is usable as a local SNAT source.

Validate provider-side routing and return-path reachability separately. Static CI cannot establish those facts.

## Firewall ownership and migration

New rules are managed in the dedicated nftables table `ip wg_subnet`. Reconcile builds and validates a complete replacement ruleset before applying it as a single nftables transaction.

Legacy iptables handling exists only to remove recognized rules owned by the previous script. If a legacy chain or persistence entry contains an unrecognized rule, cleanup fails closed and preserves it. The script does not flush global iptables chains or global firewall policy.

## Lifecycle

The script records managed interfaces and owned state. Reconcile rebuilds firewall state from validated mappings. Uninstall performs nftables and legacy iptables ownership preflights before stopping managed interfaces; it removes only resources whose ownership can be established. It leaves unrelated WireGuard configurations, shared system packages, global firewall rules, and user-owned public IP pool files intact.
