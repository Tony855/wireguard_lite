#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wgrouter-server.sh}"
[[ -f "$SCRIPT" ]] || { echo "missing script: $SCRIPT" >&2; exit 1; }

bash -n "$SCRIPT"

# Load only the pure CIDR helpers; do not execute the interactive/root-only menu.
eval "$(sed -n '/^valid_ipv4_cidr() {/,/^dnat_apply_rule() {/p' "$SCRIPT" | sed '$d')"

valid_ipv4_cidr "192.168.10.0/24"
valid_ipv4_cidr "10.20.30.40/32"
if valid_ipv4_cidr "192.168.10.1/24"; then
    echo "CIDR with host bits was accepted" >&2
    exit 1
fi
if valid_ipv4_cidr "256.168.10.0/24"; then
    echo "out-of-range IPv4 octet was accepted" >&2
    exit 1
fi
if valid_ipv4_cidr "0.0.0.0/0"; then
    echo "default route was accepted as a RouterOS LAN" >&2
    exit 1
fi
if valid_ipv4_cidr "2001:db8::/64"; then
    echo "IPv6 CIDR was accepted as IPv4 LAN" >&2
    exit 1
fi

tmp_conf="$(mktemp)"
trap 'rm -f "$tmp_conf"' EXIT
cat > "$tmp_conf" <<'EOF'
[Interface]
Address = 10.222.222.1/24

[Peer]
# router-a
AllowedIPs = 10.222.222.2/32, 192.168.10.0/24
EOF

if cidr_overlaps_existing_peers "192.168.10.128/25" "$tmp_conf" >/dev/null; then
    :
else
    echo "overlapping peer LAN prefix was not detected" >&2
    exit 1
fi
if cidr_overlaps_existing_peers "192.168.20.0/24" "$tmp_conf" >/dev/null; then
    echo "non-overlapping peer LAN prefix was reported as overlap" >&2
    exit 1
fi

grep -Fq -- '-m conntrack --ctstate DNAT' "$SCRIPT"
grep -Fq 'PostUp = iptables -t nat -A POSTROUTING' "$SCRIPT"
grep -Fq 'PostDown = iptables -t nat -D POSTROUTING' "$SCRIPT"
grep -Fq 'ip -4 route get "$target_ip"' "$SCRIPT"
if grep -Eq '^[[:space:]]*iptables([[:space:]]+-t[[:space:]]+nat)?[[:space:]]+-F([[:space:]]|$)' "$SCRIPT"; then
    echo "global iptables flush is forbidden" >&2
    exit 1
fi


# The LAN prefix must not overlap the WireGuard interface subnet.
if cidr_overlaps_existing_peers "10.222.222.128/25" "$tmp_conf" >/dev/null; then
    :
else
    echo "LAN prefix overlapping the WireGuard interface subnet was not rejected" >&2
    exit 1
fi

# Exercise the RouterOS exporter with isolated temporary files and a mocked wg tool.
eval "$(sed -n '/^valid_ipv4() {/,/^}/p; /^valid_port() {/,/^}/p' "$SCRIPT")"
eval "$(sed -n '/^export_routeros_config() {/,/^}/p' "$SCRIPT")"
tmp_root="$(mktemp -d)"
trap 'rm -f "$tmp_conf"; rm -rf "$tmp_root"' EXIT
CONFIG_DIR="$tmp_root/etc-wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
FIXED_IFACE="wg1"
IPTABLES_LOG="$tmp_root/delete-iptables.log"
mkdir -p "$CLIENT_DIR/$FIXED_IFACE"
cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<'EOF'
[Interface]
Address = 10.222.222.1/24
PrivateKey = SERVER_PRIVATE_KEY
ListenPort = 51620

[Peer]
# router-a
# WGROUTER-LAN-CIDR=192.168.10.0/24
PublicKey = ROUTER_PUBLIC_KEY
PresharedKey = ROUTER_PSK
AllowedIPs = 10.222.222.2/32, 192.168.10.0/24
EOF
printf '%s\n' '198.51.100.25' > "$CONFIG_DIR/${FIXED_IFACE}_public_ip"
cat > "$CLIENT_DIR/$FIXED_IFACE/router-a.conf" <<'EOF'
[Interface]
PrivateKey = ROUTER_PRIVATE_KEY
Address = 10.222.222.2/24

[Peer]
PublicKey = SERVER_PUBLIC_KEY
PresharedKey = ROUTER_PSK
EOF
wg() { printf '%s\n' 'DERIVED_SERVER_PUBLIC_KEY'; }
export_path="$(export_routeros_config router-a)"
[[ -f "$export_path" ]]
[[ "$(stat -c '%a' "$export_path")" == "600" ]]
grep -Fq 'private-key="ROUTER_PRIVATE_KEY"' "$export_path"
grep -Fq 'preshared-key="ROUTER_PSK"' "$export_path"
grep -Fq 'public-key="DERIVED_SERVER_PUBLIC_KEY"' "$export_path"
grep -Fq 'endpoint-address="198.51.100.25" endpoint-port=51620' "$export_path"
grep -Fq 'allowed-address=10.222.222.1/32' "$export_path"
grep -Fq 'dst-address="192.168.10.0/24"' "$export_path"
grep -Fq 'src-address=10.222.222.1/32' "$export_path"
grep -Fq ':if ([:len [/interface/wireguard find where name="wg-2"]] = 0) do={' "$export_path"
grep -Fq ':if ([:len [/interface/wireguard/peers find where interface="wg-2" and public-key="DERIVED_SERVER_PUBLIC_KEY"]] = 0) do={' "$export_path"
grep -Fq ':if ([:len [/ip/firewall/filter find where comment="WGROUTER wg-2 WG to LAN"]] = 0) do={' "$export_path"
grep -Fq ':if ([:len [/ip/firewall/filter find where comment="WGROUTER wg-2 LAN return"]] = 0) do={' "$export_path"
if grep -Eq 'allowed-address=0.0.0.0/0|add[[:space:]].*dst-address=0.0.0.0/0' "$export_path"; then
    echo "RouterOS export unexpectedly routes the default network" >&2
    exit 1
fi

# Re-export must replace the file, not append duplicate configuration blocks.
cp "$export_path" "$tmp_root/first.rsc"
export_routeros_config router-a >/dev/null
cmp -s "$tmp_root/first.rsc" "$export_path"
[[ "$(grep -Fxc ':if ([:len [/interface/wireguard find where name="wg-2"]] = 0) do={' "$export_path")" == "1" ]]

# The client deletion path must remove the generated RouterOS export.
grep -Fq '${client_file%.conf}.rsc' "$SCRIPT"
rm -f "$CLIENT_DIR/$FIXED_IFACE/router-a.conf" "${export_path}"
[[ ! -e "$export_path" ]]


# Exercise the real client deletion function with stubbed host commands.
eval "$(sed -n '/^delete_client() {/,/^}/p' "$SCRIPT")"
CONFIG_DIR="$tmp_root/delete-test"
CLIENT_DIR="$CONFIG_DIR/clients"
FIXED_IFACE="wg1"
mkdir -p "$CLIENT_DIR/$FIXED_IFACE"
cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<'EOF'
[Interface]
Address = 10.222.222.1/24
PrivateKey = SERVER_PRIVATE_KEY
ListenPort = 51620

[Peer]
# router-a
PublicKey = ROUTER_A_PUBLIC_KEY
AllowedIPs = 10.222.222.2/32, 192.168.10.0/24

[Peer]
# router-b
PublicKey = ROUTER_B_PUBLIC_KEY
AllowedIPs = 10.222.222.3/32, 192.168.20.0/24
EOF
printf '%s\n' '[Interface]' 'Address = 10.222.222.2/24' > "$CLIENT_DIR/$FIXED_IFACE/router-a.conf"
touch "$CLIENT_DIR/$FIXED_IFACE/router-a.conf.png" "$CLIENT_DIR/$FIXED_IFACE/router-a.rsc"
backup_config() { cp "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.conf.bak"; }
log() { :; }
ip() { return 0; }
IPTABLES_LOG="$tmp_root/client-delete-iptables.log"
: > "$IPTABLES_LOG"
iptables-save() { printf '%s\n' '-A POSTROUTING -s 10.222.222.2/24 -o eth0 -j SNAT --to-source 198.51.100.25'; }
iptables() { printf '%s\n' "$*" >> "$IPTABLES_LOG"; }
wg() { return 0; }
wg-quick() { return 0; }
set -x
delete_client <<< 'router-a'
[[ ! -s "$IPTABLES_LOG" ]]
grep -Fq '[Interface]' "$CONFIG_DIR/$FIXED_IFACE.conf"
grep -Fq '# router-b' "$CONFIG_DIR/$FIXED_IFACE.conf"
if grep -Fq '# router-a' "$CONFIG_DIR/$FIXED_IFACE.conf"; then
    echo "deleted client Peer remained in the server configuration" >&2
    exit 1
fi
[[ ! -e "$CLIENT_DIR/$FIXED_IFACE/router-a.conf" ]]
[[ ! -e "$CLIENT_DIR/$FIXED_IFACE/router-a.conf.png" ]]
[[ ! -e "$CLIENT_DIR/$FIXED_IFACE/router-a.rsc" ]]
set +x

# Exercise exact iptables arguments for add/delete and persistent hooks.
set -x
eval "$(sed -n '/^dnat_delete_iptables_rule() {/,/^}/p; /^dnat_apply_rule() {/,/^}/p; /^dnat_hook_lines() {/,/^}/p' "$SCRIPT")"
FIXED_IFACE="wg1"
IPTABLES_LOG="$tmp_root/iptables.log"
iptables() { printf '%s\n' "$*" >> "$IPTABLES_LOG"; }
: > "$IPTABLES_LOG"
dnat_apply_rule -A tcp eth0 8080 192.168.10.100 80 test-8080 10.222.222.1
[[ "$(wc -l < "$IPTABLES_LOG")" == "4" ]]
grep -Fq -- '-t nat -A POSTROUTING -o wg1 -p tcp -d 192.168.10.100 --dport 80 -m conntrack --ctstate DNAT' "$IPTABLES_LOG"
grep -Fq -- '-j SNAT --to-source 10.222.222.1' "$IPTABLES_LOG"
grep -Fq -- '-I FORWARD 1 -i eth0 -o wg1' "$IPTABLES_LOG"
grep -Fq -- '-I FORWARD 1 -i wg1 -o eth0' "$IPTABLES_LOG"

: > "$IPTABLES_LOG"
dnat_apply_rule -D tcp eth0 8080 192.168.10.100 80 test-8080 10.222.222.1
[[ "$(wc -l < "$IPTABLES_LOG")" == "8" ]]
grep -Fq -- '-t nat -C POSTROUTING -o wg1' "$IPTABLES_LOG"
grep -Fq -- '-t nat -D POSTROUTING -o wg1' "$IPTABLES_LOG"
grep -Fq -- '-D FORWARD -i eth0 -o wg1' "$IPTABLES_LOG"
grep -Fq -- '-D FORWARD -i wg1 -o eth0' "$IPTABLES_LOG"

# Missing rules are treated as already-clean; real iptables errors are returned.
: > "$IPTABLES_LOG"
iptables() {
    printf '%s\n' "$*" >> "$IPTABLES_LOG"
    [[ " $* " == *" -C "* ]] && return 1
    return 0
}
dnat_apply_rule -D tcp eth0 8080 192.168.10.100 80 test-missing 10.222.222.1
[[ "$(wc -l < "$IPTABLES_LOG")" == "4" ]]
if grep -Eq '(^| )-D( |$)' "$IPTABLES_LOG"; then
    echo "missing DNAT rules should not trigger delete commands" >&2
    exit 1
fi

: > "$IPTABLES_LOG"
iptables() {
    printf '%s\n' "$*" >> "$IPTABLES_LOG"
    if [[ " $* " == *" -C "* ]]; then return 2; fi
    return 0
}
if dnat_apply_rule -D tcp eth0 8080 192.168.10.100 80 test-error 10.222.222.1; then
    echo "iptables check error was silently accepted" >&2
    exit 1
fi

hook_output="$(dnat_hook_lines test-8080 tcp eth0 8080 192.168.10.100 80 10.222.222.1)"
[[ "$(grep -c '^PostUp =' <<< "$hook_output")" == "4" ]]
[[ "$(grep -c '^PostDown =' <<< "$hook_output")" == "4" ]]
grep -Fq 'WGROUTER-DNAT-BEGIN|test-8080|tcp|eth0|8080|192.168.10.100|80|10.222.222.1' <<< "$hook_output"
grep -Fq 'WGROUTER-DNAT-END|test-8080' <<< "$hook_output"

# The interactive deletion path must keep its metadata if iptables reports a
# real error, but remove it after successful or already-absent rule cleanup.
eval "$(sed -n '/^list_dnat_rules() {/,/^}/p; /^delete_dnat_rule() {/,/^}/p' "$SCRIPT")"
CONFIG_DIR="$tmp_root/delete-dnat"
FIXED_IFACE="wg1"
mkdir -p "$CONFIG_DIR"
backup_config() { cp "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.conf.bak"; }
write_dnat_fixture() {
    cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<'EOF'
[Interface]
Address = 10.222.222.1/24
# WGROUTER-DNAT-BEGIN|123-456-8080|tcp|eth0|8080|192.168.10.100|80|10.222.222.1
PostUp = iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 8080 -m comment --comment wgrouter-dnat-123-456-8080 -j DNAT --to-destination 192.168.10.100:80
# WGROUTER-DNAT-END|123-456-8080
EOF
}
write_dnat_fixture
: > "$IPTABLES_LOG"
iptables() { printf '%s\n' "$*" >> "$IPTABLES_LOG"; return 0; }
delete_dnat_rule <<< '123-456-8080' >/dev/null
if grep -Fq 'WGROUTER-DNAT-BEGIN|123-456-8080' "$CONFIG_DIR/$FIXED_IFACE.conf"; then
    echo "successfully deleted DNAT rule remained in config" >&2
    exit 1
fi
[[ "$(grep -Ec '(^| )-D ' "$IPTABLES_LOG")" == "4" ]]

write_dnat_fixture
: > "$IPTABLES_LOG"
iptables() { printf '%s\n' "$*" >> "$IPTABLES_LOG"; if [[ " $* " == *" -C "* ]]; then return 2; fi; return 0; }
if delete_dnat_rule <<< '123-456-8080' >/dev/null 2>&1; then
    echo "DNAT metadata was removed despite an iptables error" >&2
    exit 1
fi
grep -Fq 'WGROUTER-DNAT-BEGIN|123-456-8080' "$CONFIG_DIR/$FIXED_IFACE.conf"

echo "wgrouter-server DNAT/CIDR regression checks passed"
