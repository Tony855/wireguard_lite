#!/usr/bin/env bash
set -euo pipefail

script="wireguard-subnet-SNAT-v8.2.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ "${EUID}" -eq 0 ]] || fail "network-namespace test must run as root"
for cmd in ip nft jq python3 ping; do
    command -v "$cmd" >/dev/null 2>&1 || fail "required command missing: $cmd"
done
[[ -s "$script" ]] || fail "canonical server script missing"

# Unique namespace names prevent accidental collisions with a runner's state.
suffix="${BASHPID}"
client_ns="wg-snat-client-$suffix"
server_ns="wg-snat-server-$suffix"
wan_ns="wg-snat-wan-$suffix"
fixture=$(mktemp -d)
mkdir -p "$fixture/state"
batch=$(mktemp)
server_log="$fixture/udp-server.log"
server_pid=""

cleanup() {
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" >/dev/null 2>&1 || true
        wait "$server_pid" >/dev/null 2>&1 || true
    fi
    ip netns del "$client_ns" >/dev/null 2>&1 || true
    ip netns del "$server_ns" >/dev/null 2>&1 || true
    ip netns del "$wan_ns" >/dev/null 2>&1 || true
    rm -rf "$fixture"
    rm -f "$batch"
}
trap cleanup EXIT

for ns in "$client_ns" "$server_ns" "$wan_ns"; do
    ip netns add "$ns" || fail "cannot create namespace: $ns"
    ip -n "$ns" link set lo up
done

# The veth topology emulates the routed WG and WAN interfaces while keeping
# the actual production nftables rule generator and kernel NAT path unchanged.
ip link add c0 type veth peer name wg0
ip link set c0 netns "$client_ns"
ip link set wg0 netns "$server_ns"
ip link add swan0 type veth peer name wan0
ip link set swan0 netns "$server_ns"
ip link set wan0 netns "$wan_ns"
ip -n "$server_ns" link set swan0 name eth0

ip -n "$client_ns" link set c0 up
ip -n "$server_ns" link set wg0 up
ip -n "$server_ns" link set eth0 up
ip -n "$wan_ns" link set wan0 up

ip -n "$client_ns" addr add 10.21.0.2/24 dev c0
ip -n "$client_ns" addr add 192.168.88.2/32 dev c0
ip -n "$client_ns" addr add 192.168.88.3/32 dev c0
ip -n "$client_ns" addr add 192.168.88.4/32 dev c0
ip -n "$server_ns" addr add 10.21.0.1/24 dev wg0
ip -n "$server_ns" addr add 192.0.2.1/24 dev eth0
ip -n "$wan_ns" addr add 192.0.2.2/24 dev wan0

ip -n "$client_ns" route add default via 10.21.0.1 dev c0
ip -n "$server_ns" route add 192.168.88.0/24 dev wg0
ip -n "$wan_ns" route add 198.51.100.20/32 via 192.0.2.1 dev wan0
ip -n "$wan_ns" route add 198.51.100.21/32 via 192.0.2.1 dev wan0

ip netns exec "$server_ns" sysctl -q -w net.ipv4.ip_forward=1
ip netns exec "$server_ns" sysctl -q -w net.ipv4.conf.all.rp_filter=0
ip netns exec "$server_ns" sysctl -q -w net.ipv4.conf.default.rp_filter=0

cat > "$fixture/wg0.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.21.0.1/24
ListenPort = 51830

[Peer]
AllowedIPs = 192.168.88.0/24, 10.21.0.2/32
EOF
printf '%s\n' '{"192.168.88.2":"198.51.100.20","192.168.88.3":"198.51.100.21"}' > "$fixture/route_mappings_wg0.json"

source "$script"
build_nft_batch "$batch" eth0 "$fixture" "$fixture/state" || fail "production nftables batch generation failed"

ip netns exec "$server_ns" nft add table ip wg_subnet
ip netns exec "$server_ns" nft add chain ip wg_subnet forward '{ type filter hook forward priority filter; policy accept; }'
ip netns exec "$server_ns" nft add chain ip wg_subnet input '{ type filter hook input priority filter; policy accept; }'
ip netns exec "$server_ns" nft add chain ip wg_subnet postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
ip netns exec "$server_ns" nft -c -f "$batch" || fail "kernel rejected generated nftables batch"
ip netns exec "$server_ns" nft -f "$batch" || fail "cannot load production nftables batch"

# ICMP request/reply verifies SNAT and established return forwarding.
ip netns exec "$client_ns" ping -n -c 2 -W 2 -I 192.168.88.2 192.0.2.2 >/dev/null ||
    fail "ICMP return traffic did not traverse SNAT/Conntrack"

# UDP echo verifies that two clients retain independent SNAT source addresses
# and that their stateful replies return to the correct downstream IP.
ip netns exec "$wan_ns" python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.2", 33445))
print("READY", flush=True)
for _ in range(2):
    data, peer = s.recvfrom(1024)
    print("SRC=" + peer[0], flush=True)
    s.sendto(data, peer)
' > "$server_log" 2>&1 &
server_pid=$!

ready=0
for _ in $(seq 1 30); do
    if grep -q '^READY$' "$server_log" 2>/dev/null; then ready=1; break; fi
    sleep 0.1
done
[[ "$ready" -eq 1 ]] || fail "UDP echo server did not become ready"

ip netns exec "$client_ns" python3 - <<'PY'
import socket
for source, payload in (("192.168.88.2", b"client-two"), ("192.168.88.3", b"client-three")):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.bind((source, 0))
    s.sendto(payload, ("192.0.2.2", 33445))
    response, _ = s.recvfrom(1024)
    assert response == payload, (source, response)
    s.close()
PY
wait "$server_pid" || fail "UDP echo server failed"
server_pid=""
grep -Fxq 'SRC=198.51.100.20' "$server_log" || fail "first downstream did not use its assigned SNAT IP"
grep -Fxq 'SRC=198.51.100.21' "$server_log" || fail "second downstream did not use its assigned SNAT IP"
pass "ICMP and UDP data-plane tests verify independent SNAT and Conntrack return traffic"

# An unmapped source must not reach the WAN even though it uses the same
# routed interface and downstream subnet.
if ip netns exec "$client_ns" ping -n -c 1 -W 1 -I 192.168.88.4 192.0.2.2 >/dev/null 2>&1; then
    fail "unmapped downstream source unexpectedly reached the WAN"
fi
pass "unmapped downstream source is fail-closed"
