#!/usr/bin/env bash
set -euo pipefail
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR

if [[ "$EUID" -ne 0 ]]; then
  echo "run as root" >&2
  exit 77
fi
for command_name in ip nft conntrack ping; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "missing required command: $command_name" >&2
    exit 77
  }
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/interface-snat.sh"

suffix="$$"
ROUTER_NS="wglt-r-$suffix"
CLIENT0_NS="wglt-c0-$suffix"
CLIENT1_NS="wglt-c1-$suffix"
WAN_NS="wglt-w-$suffix"
cleanup() {
  ip netns exec "$ROUTER_NS" nft delete table inet "$(wg_nft_table_name wg0)" 2>/dev/null || true
  ip netns exec "$ROUTER_NS" nft delete table inet "$(wg_nft_table_name wg1)" 2>/dev/null || true
  ip netns exec "$ROUTER_NS" nft delete table inet firewall_test 2>/dev/null || true
  ip netns del "$CLIENT0_NS" 2>/dev/null || true
  ip netns del "$CLIENT1_NS" 2>/dev/null || true
  ip netns del "$ROUTER_NS" 2>/dev/null || true
  ip netns del "$WAN_NS" 2>/dev/null || true
}
trap cleanup EXIT

ip netns add "$ROUTER_NS"
ip netns add "$CLIENT0_NS"
ip netns add "$CLIENT1_NS"
ip netns add "$WAN_NS"
for ns in "$ROUTER_NS" "$CLIENT0_NS" "$CLIENT1_NS" "$WAN_NS"; do
  ip -n "$ns" link set lo up
done

ip link add c0h type veth peer name wg0
ip link set c0h netns "$CLIENT0_NS"
ip link set wg0 netns "$ROUTER_NS"
ip link add c1h type veth peer name wg1
ip link set c1h netns "$CLIENT1_NS"
ip link set wg1 netns "$ROUTER_NS"
ip link add wan0 type veth peer name wpeer
ip link set wan0 netns "$ROUTER_NS"
ip link set wpeer netns "$WAN_NS"

ip -n "$CLIENT0_NS" addr add 10.20.0.2/24 dev c0h
ip -n "$ROUTER_NS" addr add 10.20.0.1/24 dev wg0
ip -n "$CLIENT1_NS" addr add 10.21.0.2/24 dev c1h
ip -n "$ROUTER_NS" addr add 10.21.0.1/24 dev wg1
ip -n "$ROUTER_NS" addr add 198.51.100.2/24 dev wan0
ip -n "$ROUTER_NS" addr add 203.0.113.10/32 dev wan0
ip -n "$ROUTER_NS" addr add 203.0.113.11/32 dev wan0
ip -n "$WAN_NS" addr add 198.51.100.1/24 dev wpeer

for pair in "$CLIENT0_NS c0h" "$CLIENT1_NS c1h" "$ROUTER_NS wg0" "$ROUTER_NS wg1" "$ROUTER_NS wan0" "$WAN_NS wpeer"; do
  read -r ns iface <<< "$pair"
  ip -n "$ns" link set "$iface" up
done
ip -n "$CLIENT0_NS" route add default via 10.20.0.1
ip -n "$CLIENT1_NS" route add default via 10.21.0.1
ip -n "$ROUTER_NS" route add default via 198.51.100.1
ip -n "$WAN_NS" route add 203.0.113.10/32 via 198.51.100.2
ip -n "$WAN_NS" route add 203.0.113.11/32 via 198.51.100.2
ip netns exec "$ROUTER_NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$ROUTER_NS" sysctl -qw net.ipv4.conf.all.rp_filter=0

nft() { ip netns exec "$ROUTER_NS" nft "$@"; }
conntrack() { ip netns exec "$ROUTER_NS" conntrack "$@"; }

wg_iface_snat_apply wg0 10.20.0.0/24 203.0.113.10 wan0
wg_iface_snat_apply wg1 10.21.0.0/24 203.0.113.11 wan0

# A later third-party base chain with policy drop overrides this manager's
# accept verdict. This models UFW/firewalld/custom authoritative firewall policy.
nft add table inet firewall_test
nft add chain inet firewall_test forward '{ type filter hook forward priority filter + 10; policy drop; }'
if ip netns exec "$CLIENT0_NS" ping -c 1 -W 1 198.51.100.1 >/dev/null 2>&1; then
  echo "expected later default-drop base chain to block forwarding" >&2
  exit 1
fi
# Explicitly permit WireGuard flows in the authoritative firewall chain.
nft add rule inet firewall_test forward iifname "wg0" oifname "wan0" ip saddr 10.20.0.0/24 ct state new,established,related accept
nft add rule inet firewall_test forward iifname "wan0" oifname "wg0" ip daddr 10.20.0.0/24 ct state established,related accept
nft add rule inet firewall_test forward iifname "wg1" oifname "wan0" ip saddr 10.21.0.0/24 ct state new,established,related accept
nft add rule inet firewall_test forward iifname "wan0" oifname "wg1" ip daddr 10.21.0.0/24 ct state established,related accept

ip netns exec "$CLIENT0_NS" ping -c 2 -W 2 198.51.100.1 >/dev/null
ip netns exec "$CLIENT1_NS" ping -c 2 -W 2 198.51.100.1 >/dev/null

entries="$(conntrack -L -p icmp 2>/dev/null)"
grep -q 'dst=203.0.113.10' <<< "$entries"
grep -q 'dst=203.0.113.11' <<< "$entries"

# Deleting one peer's state must not flush another interface's active mapping.
wg_iface_snat_flush_conntrack 10.20.0.2/32
entries="$(conntrack -L -p icmp 2>/dev/null)"
! grep -q 'src=10.20.0.2' <<< "$entries"
grep -q 'dst=203.0.113.11' <<< "$entries"

# Removing one interface must preserve the other interface's SNAT table and traffic.
wg_iface_snat_remove wg0
rules="$(nft list ruleset)"
! grep -Eq 'snat( ip)? to 203.0.113.10' <<< "$rules"
grep -Eq 'snat( ip)? to 203.0.113.11' <<< "$rules" || {
  echo "DEBUG nft tables after removing wg0:" >&2
  nft list tables >&2 || true
  echo "DEBUG nft ruleset:" >&2
  printf '%s\\n' "$rules" >&2
  exit 1
}
ip netns exec "$CLIENT1_NS" ping -c 2 -W 2 198.51.100.1 >/dev/null

echo "native nftables interface SNAT + conntrack network namespace tests passed"
