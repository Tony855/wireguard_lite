# wireguard-lite.sh — Interface SNAT + Conntrack Architecture

## Scope

This document describes the standalone `wireguard-lite.sh` manager and its separately named entry point `WireGuard-only_wg.sh`. Both entry points share the same `lib/` implementation; the latter writes to its own log file. It is intentionally distinct from the repository's per-device subnet router scripts.

Each managed WireGuard interface receives exactly one public IPv4 address from the global pool. The pool is exclusive: one public IPv4 cannot be assigned to two WireGuard interfaces. All peers on one interface share that interface's public egress identity.

## Packet path

```text
WireGuard peer(s)
  -> interface subnet (for example 10.199.199.0/24)
  -> IPv4 FORWARD state check
  -> interface-scoped SNAT on WAN egress
  -> interface's dedicated public IPv4
  -> Internet

Reply:
Internet
  -> WAN ingress
  -> conntrack ESTABLISHED/RELATED lookup
  -> reverse SNAT to the original peer address
  -> matching WireGuard interface
  -> peer
```

The NAT rule is scoped by the interface subnet and WAN egress device. Linux conntrack records the first packet's NAT mapping and performs reverse NAT for reply packets. No per-client public-IP mapping, manual return-NAT rule, DNAT, or port forwarding is created.

## Isolation and firewall

- One exclusive public IPv4 reservation per managed WireGuard interface.
- One SNAT rule per interface subnet and WAN egress.
- Forwarding rules are scoped to the exact WireGuard interface, WAN interface, and interface subnet.
- WAN-to-WireGuard forwarding permits only `ESTABLISHED,RELATED` conntrack states.
- No broad firewall flush, global NAT flush, or global `iptables-save` overwrite.
- Rule cleanup deletes only exact rules created by this manager.
- Conntrack entries for a client are deleted when that peer is removed; all entries for an interface subnet are deleted before its public IP is released.
- The manager does not remove a public address it did not add itself.

The manager inserts narrow forwarding and SNAT rules at the head of the relevant iptables chains to ensure the explicit WireGuard policy is evaluated before generic catch-all rules. Operators with custom firewall policy should review these narrowly scoped ACCEPT rules as part of deployment.

## Public IP prerequisites

The public IP must be routed by the provider to this server and permitted as a source address on the WAN. If it is not already configured on the selected WAN device, the manager adds it as a `/32` address and records ownership so it can remove only that address during interface deletion. This does not prove provider-side routing or anti-spoofing acceptance; verify reachability with the hosting provider.

## Persistence and recovery

- Interface configuration persists exact `PreUp`, `PostUp`, and `PreDown` hooks.
- Hook commands are idempotent and scoped to the interface.
- The manager also verifies the live SNAT and forwarding rules after create/restart.
- Interface create/delete and client add/delete use per-interface `flock` locks.
- Failed config/runtime rollback preserves backup files and reports the failed recovery stage.
- Existing per-client SNAT marker blocks and legacy interface MASQUERADE rules are migrated to the interface-wide SNAT rule when an interface is selected.
- A legacy shared IP-pool mode migrates automatically only if no public IP is assigned to multiple interfaces. If duplicates exist, allocation fails closed while release operations remain available for recovery.

## Conntrack behavior

Conntrack is the connection-state and NAT mapping database, not a separate per-client ruleset. For an outbound flow, the first packet creates the SNAT mapping. Reply packets match the connection and are reverse-translated to the original WireGuard peer. The firewall admits only `ESTABLISHED,RELATED` traffic from WAN to the exact WireGuard subnet.

Removing a peer flushes conntrack entries whose original source is that peer's tunnel IPv4. Removing an interface flushes entries for its entire subnet before releasing its public IPv4 reservation.

## Validation

CI covers:
- exact/idempotent per-interface SNAT rule creation and removal;
- real network-namespace packet forwarding, source NAT, Conntrack reverse-NAT return path, per-interface egress isolation, and selective Conntrack cleanup;
- stateful forward and return rules;
- exclusive pool allocation and safe migration away from legacy shared mode;
- legacy per-client SNAT lifecycle helpers;
- Bash syntax and ShellCheck diagnostics.

The CI network-namespace test validates Linux forwarding, SNAT, Conntrack reverse NAT, and interface isolation using routed test addresses. Real provider-routed public-IP tests are still required before production deployment; CI cannot prove provider routing, upstream anti-spoofing, or reachability from the public Internet.
