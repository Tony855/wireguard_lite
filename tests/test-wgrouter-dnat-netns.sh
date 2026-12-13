#!/usr/bin/env bash
set -euo pipefail

# Isolated three-namespace integration test for the DNAT + per-connection
# SNAT return path. The wg1 veth pair models the routed WireGuard interface;
# this validates Linux routing/conntrack, not WireGuard cryptography or RouterOS.

SCRIPT="${1:-wgrouter-server.sh}"
[[ -f "$SCRIPT" ]] || { echo "missing script: $SCRIPT" >&2; exit 1; }
eval "$(sed -n '/^dnat_hook_lines() {/,/^}/p' "$SCRIPT")"
FIXED_IFACE="wg1"

for cmd in ip iptables python3; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "missing required command: $cmd" >&2
        exit 1
    }
done
[[ "$EUID" -eq 0 ]] || {
    echo "this integration test must run as root" >&2
    exit 1
}

suffix="wgd$(( $$ % 10000 ))"
ns_ext="${suffix}e"
ns_router="${suffix}r"
ns_lan="${suffix}l"
ext_host="e${suffix}"
ext_ns="x${suffix}"
wg_host="w${suffix}"
wg_ns="g${suffix}"
lan_router="l${suffix}"
lan_host="n${suffix}"
rule_mark="wgrouter-netns-test"
config_root=""

old_forward="$(sysctl -n net.ipv4.ip_forward)"
cleanup() {
    set +e
    iptables -w -t nat -D POSTROUTING -s 10.222.222.0/24 -o "$ext_host" -j SNAT --to-source 198.51.100.25 2>/dev/null
    [[ -z "$config_root" ]] || rm -rf "$config_root"
    iptables -w -t nat -D PREROUTING -i "$ext_host" -p tcp --dport 18081 -m comment --comment "wgrouter-dnat-netns-$suffix" -j DNAT --to-destination 192.168.10.100:8080 2>/dev/null
    iptables -w -t nat -D POSTROUTING -o wg1 -p tcp -d 192.168.10.100 --dport 8080 -m conntrack --ctstate DNAT -m comment --comment "wgrouter-dnat-netns-$suffix" -j SNAT --to-source 10.222.222.1 2>/dev/null
    iptables -w -D FORWARD -i "$ext_host" -o wg1 -p tcp -d 192.168.10.100 --dport 8080 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "wgrouter-dnat-netns-$suffix" -j ACCEPT 2>/dev/null
    iptables -w -D FORWARD -i wg1 -o "$ext_host" -p tcp -s 192.168.10.100 --sport 8080 -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "wgrouter-dnat-netns-$suffix" -j ACCEPT 2>/dev/null
    iptables -w -D FORWARD -i "$ext_host" -o wg1 -p tcp -d 192.168.10.100 --dport 8080 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$rule_mark" -j ACCEPT 2>/dev/null
    iptables -w -D FORWARD -i wg1 -o "$ext_host" -p tcp -s 192.168.10.100 --sport 8080 -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$rule_mark" -j ACCEPT 2>/dev/null
    iptables -w -t nat -D POSTROUTING -o wg1 -p tcp -d 192.168.10.100 --dport 8080 -m conntrack --ctstate DNAT -m comment --comment "$rule_mark" -j SNAT --to-source 10.222.222.1 2>/dev/null
    iptables -w -t nat -D PREROUTING -i "$ext_host" -p tcp --dport 18080 -m comment --comment "$rule_mark" -j DNAT --to-destination 192.168.10.100:8080 2>/dev/null
    ip netns del "$ns_ext" 2>/dev/null
    ip netns del "$ns_router" 2>/dev/null
    ip netns del "$ns_lan" 2>/dev/null
    ip link del "$ext_host" 2>/dev/null
    ip link del wg1 2>/dev/null
    sysctl -w "net.ipv4.ip_forward=$old_forward" >/dev/null 2>&1
}
trap cleanup EXIT

ip netns add "$ns_ext"
ip netns add "$ns_router"
ip netns add "$ns_lan"

ip link add "$ext_host" type veth peer name "$ext_ns"
ip link set "$ext_ns" netns "$ns_ext"
ip link set "$ext_host" up
ip addr add 198.51.100.1/24 dev "$ext_host"
ip -n "$ns_ext" link set lo up
ip -n "$ns_ext" link set "$ext_ns" name eth0
ip -n "$ns_ext" addr add 198.51.100.2/24 dev eth0
ip -n "$ns_ext" link set eth0 up
ip -n "$ns_ext" route add default via 198.51.100.1

ip link add "$wg_host" type veth peer name "$wg_ns"
ip link set "$wg_ns" netns "$ns_router"
ip link set "$wg_host" name wg1
ip link set wg1 up
ip addr add 10.222.222.1/24 dev wg1
ip -n "$ns_router" link set lo up
ip -n "$ns_router" link set "$wg_ns" name wg1
ip -n "$ns_router" addr add 10.222.222.2/24 dev wg1
ip -n "$ns_router" link set wg1 up

ip link add "$lan_router" type veth peer name "$lan_host"
ip link set "$lan_host" netns "$ns_lan"
ip link set "$lan_router" netns "$ns_router"
ip -n "$ns_router" addr add 192.168.10.1/24 dev "$lan_router"
ip -n "$ns_router" link set "$lan_router" up
ip -n "$ns_lan" link set lo up
ip -n "$ns_lan" link set "$lan_host" name eth0
ip -n "$ns_lan" addr add 192.168.10.100/24 dev eth0
ip -n "$ns_lan" link set eth0 up
ip -n "$ns_lan" route add default via 192.168.10.1

ip route add 192.168.10.0/24 via 10.222.222.2 dev wg1
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$ns_router" sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Generate the interface config through create_interface, then execute
# its actual PreUp/PreDown SNAT hooks against this isolated network.
eval "$(sed -n '/^init_ip_pool() {/,/^}/p; /^get_available_public_ip() {/,/^}/p; /^mark_ip_used() {/,/^}/p; /^rollback_ip_allocation() {/,/^}/p; /^get_available_port() {/,/^}/p; /^create_interface() {/,/^}/p' "$SCRIPT")"
config_root="$(mktemp -d)"
CONFIG_DIR="$config_root"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="$CONFIG_DIR/test.log"
printf '%s\\n' '198.51.100.25' > "$PUBLIC_IP_FILE"
: > "$USED_IP_FILE"
SUBNET="10.222.222.0/24"
FIXED_IFACE="wg1"
log() { :; }
get_available_port() { printf '%s\\n' '51620'; }
ip() { printf '%s\\n' "default via 198.51.100.1 dev $ext_host"; }
wg() {
    case "${1:-}" in
        genkey) printf '%s\\n' 'TEST_PRIVATE_KEY' ;;
        pubkey) printf '%s\\n' 'TEST_PUBLIC_KEY' ;;
        *) return 1 ;;
    esac
}
systemctl() { return 0; }
create_interface >/dev/null
unset -f ip wg systemctl get_available_port log
grep -Fq "PreUp = iptables -t nat -A POSTROUTING -s $SUBNET -o $ext_host -j SNAT --to-source 198.51.100.25" "$CONFIG_DIR/$FIXED_IFACE.conf"
grep -Fq "PreDown = iptables -t nat -D POSTROUTING -s $SUBNET -o $ext_host -j SNAT --to-source 198.51.100.25" "$CONFIG_DIR/$FIXED_IFACE.conf"
while IFS= read -r hook_line; do
    eval "${hook_line#PreUp = }"
done < <(grep '^PreUp = ' "$CONFIG_DIR/$FIXED_IFACE.conf")
iptables -w -t nat -C POSTROUTING -s "$SUBNET" -o "$ext_host" -j SNAT --to-source 198.51.100.25
while IFS= read -r hook_line; do
    eval "${hook_line#PreDown = }"
done < <(grep '^PreDown = ' "$CONFIG_DIR/$FIXED_IFACE.conf")
if iptables -w -t nat -C POSTROUTING -s "$SUBNET" -o "$ext_host" -j SNAT --to-source 198.51.100.25; then
    echo "generated interface PreDown hook did not remove the SNAT rule" >&2
    exit 1
fi

iptables -w -t nat -A PREROUTING -i "$ext_host" -p tcp --dport 18080 -m comment --comment "$rule_mark" -j DNAT --to-destination 192.168.10.100:8080
iptables -w -t nat -A POSTROUTING -o wg1 -p tcp -d 192.168.10.100 --dport 8080 -m conntrack --ctstate DNAT -m comment --comment "$rule_mark" -j SNAT --to-source 10.222.222.1
iptables -w -I FORWARD 1 -i "$ext_host" -o wg1 -p tcp -d 192.168.10.100 --dport 8080 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$rule_mark" -j ACCEPT
iptables -w -I FORWARD 1 -i wg1 -o "$ext_host" -p tcp -s 192.168.10.100 --sport 8080 -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$rule_mark" -j ACCEPT

ip netns exec "$ns_lan" python3 -u -c '
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(1)
conn, _ = s.accept()
with conn:
    request = conn.recv(128)
    conn.sendall(("source=" + conn.getpeername()[0] + ";request=" + request.decode()).encode())
s.close()
' >"/tmp/${suffix}-server.log" 2>&1 &
server_pid=$!

for _ in $(seq 1 30); do
    if ip netns exec "$ns_ext" python3 -c '
import socket
s = socket.socket()
s.settimeout(0.2)
try:
    s.connect(("198.51.100.1", 18080))
except OSError:
    raise SystemExit(1)
s.close()
' >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
kill "$server_pid" 2>/dev/null || :
wait "$server_pid" 2>/dev/null || :

# Exercise the actual generated wg-quick PostUp/PostDown command strings.
hook_output="$(dnat_hook_lines "netns-$suffix" tcp "$ext_host" 18081 192.168.10.100 8080 10.222.222.1)"
while IFS= read -r hook_line; do
    case "$hook_line" in
        "PostUp = "*) eval "${hook_line#PostUp = }" ;;
    esac
done <<< "$hook_output"
hook_mark="wgrouter-dnat-netns-$suffix"
[[ "$(iptables-save | grep -Fc "$hook_mark")" == "4" ]] || {
    echo "generated PostUp hooks did not install all four rules" >&2
    exit 1
}
while IFS= read -r hook_line; do
    case "$hook_line" in
        "PostDown = "*) eval "${hook_line#PostDown = }" ;;
    esac
done <<< "$hook_output"
if iptables-save | grep -Fq "$hook_mark"; then
    echo "generated PostDown hooks did not remove all owned rules" >&2
    exit 1
fi

# Start a fresh target listener for the actual request/response assertion.
ip netns exec "$ns_lan" python3 -u -c '
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(1)
conn, _ = s.accept()
with conn:
    request = conn.recv(128)
    conn.sendall(("source=" + conn.getpeername()[0] + ";request=" + request.decode()).encode())
s.close()
' >"/tmp/${suffix}-server.log" 2>&1 &
server_pid=$!
sleep 0.2
response="$(ip netns exec "$ns_ext" python3 -c '
import socket
s = socket.create_connection(("198.51.100.1", 18080), timeout=3)
s.sendall(b"wgrouter-probe")
print(s.recv(256).decode())
s.close()
')"
kill "$server_pid" 2>/dev/null || :
wait "$server_pid" 2>/dev/null || :
rm -f "/tmp/${suffix}-server.log"

[[ "$response" == "source=10.222.222.1;request=wgrouter-probe" ]] || {
    echo "unexpected DNAT/SNAT response: $response" >&2
    exit 1
}

# Remove only the test-owned rules and confirm their exact markers are gone.
cleanup
trap - EXIT
if iptables -w -t nat -S | grep -Fq "$rule_mark"; then
    echo "test-owned NAT rules remained after cleanup" >&2
    exit 1
fi
if iptables -w -S FORWARD | grep -Fq "$rule_mark"; then
    echo "test-owned FORWARD rules remained after cleanup" >&2
    exit 1
fi

echo "isolated DNAT -> routed tunnel -> LAN -> SNAT return-path integration passed"
