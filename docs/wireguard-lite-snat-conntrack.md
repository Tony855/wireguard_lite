# wireguard-lite.sh — Interface SNAT with native nftables and Conntrack

## Scope

This document covers both wireguard-lite.sh and WireGuard-only_wg.sh. Both entry points share the same lib/ implementation; the standalone entry point uses its own log file.

Each managed WireGuard interface owns exactly one public IPv4 address from the exclusive global pool. All peers on that interface share the interface's public egress identity. The firewall/NAT implementation is native nftables; the scripts do not install or execute iptables.

## Packet path

    WireGuard peer(s)
      -> interface subnet
      -> nftables forward chain (NEW,ESTABLISHED,RELATED outbound)
      -> interface-scoped SNAT on WAN egress
      -> dedicated public IPv4
      -> Internet

    Reply:
    Internet
      -> WAN ingress
      -> Conntrack ESTABLISHED/RELATED lookup
      -> reverse SNAT to original peer address
      -> matching WireGuard interface
      -> peer

The NAT rule matches the exact interface subnet and WAN egress. Linux Conntrack creates the NAT mapping on the first packet and performs reverse NAT for replies. No per-client public-IP mapping, manual return-NAT, DNAT, or port forwarding is created.

## nftables ownership and isolation

- Every WireGuard interface receives its own inet table.
- Table names encode the complete interface name as hexadecimal, avoiding collisions between names such as wg-a and wg_a.
- Each table owns its own forward and postrouting base chains.
- Forwarding rules match the exact WireGuard interface, WAN interface, source/destination subnet, and Conntrack state.
- The SNAT rule matches the interface subnet and WAN egress and translates to that interface's dedicated public IPv4.
- A per-interface flock serializes table/chain bootstrap and teardown; replacing the rules in the owned chains is one atomic nftables batch.
- Removing an interface deletes only its dedicated table. No global ruleset flush or unrelated table deletion is performed.
- Conntrack remains the kernel NAT/state engine. Removing a peer deletes only that peer's source entries; interface deletion clears that interface subnet before releasing its public IP.
- The manager removes only a public /32 address that it recorded as owned.

**Firewall integration caveat:** nftables evaluates all base chains attached to a hook. An accept verdict in this manager's chain does not override a later base chain that drops the packet. Hosts using UFW, firewalld, or another nftables policy with a default-drop forward chain must add an explicit allow rule in that firewall's authoritative policy. The manager deliberately does not rewrite or bypass another firewall's policy.

## Public IP prerequisites

The public IP must be routed by the provider to this server and permitted as a source address on the WAN. If it is not already assigned to the selected WAN device, the manager adds it as a /32 address and records ownership so it can remove only that address during interface deletion. This does not prove provider-side routing, upstream anti-spoofing, or public reachability; verify these with the hosting provider.

## Persistence and migration

- WireGuard config persists PreUp to restore the owned public /32, PostUp to run a generated locked helper that bootstraps the table/chains and applies the nftables batch, and PreDown to remove only its nftables table.
- Hooks use the dedicated table name and are idempotent.
- The manager also applies/verifies the nftables rules after interface creation or restart.
- Interface create/delete and client operations retain their per-interface locking and public-IP ownership records.
- Legacy per-client marker blocks and matching old hook lines can be removed from the WireGuard config without executing iptables.
- **Upgrade requirement:** before migrating an interface that is still active with old iptables hooks, stop it using the old version first. The new script refuses to overlay nftables on an active legacy interface. It does not attempt to discover or flush arbitrary legacy iptables rules. Review old firewall rules and the host's forwarding policy before enabling the nftables interface.
- A legacy shared IP-pool mode migrates only if duplicate ownership is absent; ambiguous allocations fail closed.

## Conntrack behavior

Conntrack is the connection-state and NAT mapping database. For an outbound flow, the first packet creates the SNAT mapping. Reply packets match the connection and are reverse-translated to the original WireGuard peer. The WAN-to-WireGuard rule admits only ESTABLISHED,RELATED traffic for the exact subnet.

## Validation

CI includes:
- nftables batch generation, atomic table ownership, idempotent configuration hooks, and interface-specific deletion tests;
- network-namespace packet forwarding, distinct per-interface SNAT addresses, Conntrack reverse-NAT return path, and selective cleanup;
- a later third-party `forward` base chain with `policy drop`, proving that its drop overrides this manager's accept verdict until explicit allows are added to the authoritative firewall chain;
- public-IP pool allocation and ownership tests;
- legacy client metadata removal tests;
- Bash syntax and ShellCheck diagnostics.

Network-namespace tests use documentation-only test addresses. They validate Linux nftables/Conntrack behavior but cannot prove cloud-provider routing, anti-spoofing acceptance, or public Internet reachability. Real provider-routed IPv4 validation remains required before production deployment.
