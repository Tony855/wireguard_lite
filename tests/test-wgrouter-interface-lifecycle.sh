#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wgrouter-server.sh}"
[[ -f "$SCRIPT" ]] || { echo "missing script: $SCRIPT" >&2; exit 1; }
bash -n "$SCRIPT"

eval "$(sed -n '/^init_ip_pool() {/,/^}/p; /^get_available_public_ip() {/,/^}/p; /^mark_ip_used() {/,/^}/p; /^rollback_ip_allocation() {/,/^}/p; /^create_interface() {/,/^}/p; /^delete_interface() {/,/^}/p' "$SCRIPT")"

tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT
FIXED_IFACE="wg1"
SUBNET="10.222.222.0/24"
log() { :; }
get_available_port() { printf '%s\n' 51620; }
wg() {
    case "${1:-}" in
        genkey) printf '%s\n' 'TEST_SERVER_PRIVATE_KEY' ;;
        pubkey) printf '%s\n' 'TEST_SERVER_PUBLIC_KEY' ;;
        *) return 1 ;;
    esac
}
systemctl() { return 0; }

# Existing interface: a rejected second create must not change its IP marker
# or consume another address from the pool.
CONFIG_DIR="$tmp_root/existing"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="$tmp_root/existing.log"
mkdir -p "$CONFIG_DIR"
printf '%s\n' '198.51.100.10' '198.51.100.11' > "$PUBLIC_IP_FILE"
printf '%s\n' '198.51.100.10' > "$USED_IP_FILE"
printf '%s\n' '[Interface]' 'Address = 10.222.222.1/24' > "$CONFIG_DIR/$FIXED_IFACE.conf"
printf '%s\n' '198.51.100.10' > "$CONFIG_DIR/${FIXED_IFACE}_public_ip"
if create_interface >/dev/null 2>&1; then
    echo "create_interface accepted an already-existing interface" >&2
    exit 1
fi
[[ "$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip")" == "198.51.100.10" ]]
[[ "$(cat "$USED_IP_FILE")" == "198.51.100.10" ]]

# Successful create: reserve and persist exactly the selected address.
CONFIG_DIR="$tmp_root/new"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="$tmp_root/new.log"
mkdir -p "$CONFIG_DIR"
printf '%s\n' '198.51.100.20' > "$PUBLIC_IP_FILE"
: > "$USED_IP_FILE"
ip() { printf '%s\n' 'default via 198.51.100.1 dev eth0'; }
create_interface >/dev/null
[[ "$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip")" == "198.51.100.20" ]]
grep -Fxq '198.51.100.20' "$USED_IP_FILE"
grep -Fq 'SNAT --to-source 198.51.100.20' "$CONFIG_DIR/$FIXED_IFACE.conf"
[[ "$(stat -c '%a' "$CONFIG_DIR/$FIXED_IFACE.conf")" == "600" ]]

# Failed route preflight: release the reservation and do not leave a stale
# public-IP marker behind.
CONFIG_DIR="$tmp_root/no-route"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="$tmp_root/no-route.log"
mkdir -p "$CONFIG_DIR"
printf '%s\n' '198.51.100.30' > "$PUBLIC_IP_FILE"
: > "$USED_IP_FILE"
ip() { :; }
if create_interface >/dev/null 2>&1; then
    echo "create_interface succeeded without a default route" >&2
    exit 1
fi
[[ ! -s "$USED_IP_FILE" ]]
[[ ! -e "$CONFIG_DIR/${FIXED_IFACE}_public_ip" ]]
[[ ! -e "$CONFIG_DIR/$FIXED_IFACE.conf" ]]

# Failed service startup: release the reservation and remove both generated
# files, including the persisted public-IP marker.
CONFIG_DIR="$tmp_root/start-failure"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="$tmp_root/start-failure.log"
mkdir -p "$CONFIG_DIR"
printf '%s\\n' '198.51.100.35' > "$PUBLIC_IP_FILE"
: > "$USED_IP_FILE"
ip() { printf '%s\\n' 'default via 198.51.100.1 dev eth0'; }
systemctl() { return 1; }
if create_interface >/dev/null 2>&1; then
    echo "create_interface succeeded when wg-quick service startup failed" >&2
    exit 1
fi
[[ ! -s "$USED_IP_FILE" ]]
[[ ! -e "$CONFIG_DIR/${FIXED_IFACE}_public_ip" ]]
[[ ! -e "$CONFIG_DIR/$FIXED_IFACE.conf" ]]
systemctl() { return 0; }

# Interface deletion must release the exact stored address before removing
# the marker file, and must not flush unrelated firewall state.
CONFIG_DIR="$tmp_root/delete"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="$tmp_root/delete.log"
mkdir -p "$CONFIG_DIR"
printf '%s\n' '198.51.100.40' > "$USED_IP_FILE"
printf '%s\n' '198.51.100.40' > "$CONFIG_DIR/${FIXED_IFACE}_public_ip"
cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<'EOF'
[Interface]
Address = 10.222.222.1/24
PreUp = iptables -t nat -A POSTROUTING -s 10.222.222.0/24 -o eth0 -j SNAT --to-source 198.51.100.40
EOF
systemctl() { return 0; }
IPTABLES_LOG="$tmp_root/delete-iptables.log"
: > "$IPTABLES_LOG"
iptables-save() {
    printf '%s\n' "iptables-save was called" >> "$IPTABLES_LOG"
    printf '%s\n' '-A POSTROUTING -s 10.222.222.0/24 -o eth1 -j SNAT --to-source 203.0.113.99'
}
iptables() { printf '%s\n' "$*" >> "$IPTABLES_LOG"; }
set -x
delete_interface <<< 'y' >/dev/null
set +x
[[ ! -e "$CONFIG_DIR/$FIXED_IFACE.conf" ]]
[[ ! -e "$CONFIG_DIR/${FIXED_IFACE}_public_ip" ]]
[[ ! -s "$USED_IP_FILE" ]]
[[ "$(cat "$IPTABLES_LOG")" == "-t nat -D POSTROUTING -s 10.222.222.0/24 -o eth0 -j SNAT --to-source 198.51.100.40" ]]

echo "WireGuard interface public-IP lifecycle regression checks passed"
