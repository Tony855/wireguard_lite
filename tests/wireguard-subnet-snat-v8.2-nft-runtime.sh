#!/usr/bin/env bash
set -euo pipefail

script="wireguard-subnet-SNAT-v8.2.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

command -v nft >/dev/null 2>&1 || fail "nft CLI is unavailable"
command -v jq >/dev/null 2>&1 || fail "jq is unavailable"
[[ "${EUID}" -eq 0 ]] || fail "runtime nftables test must run as root"
[[ -s "$script" ]] || fail "canonical server script missing"

# This test uses only an ephemeral GitHub-hosted runner. Never replace an
# existing table: its presence means the test cannot prove ownership/isolation.
if nft list table ip wg_subnet >/dev/null 2>&1; then
    fail "ip wg_subnet already exists; refusing to alter an existing table"
fi

source "$script"
fixture=$(mktemp -d)
batch=$(mktemp)
cleanup() {
    nft delete table ip wg_subnet >/dev/null 2>&1 || true
    rm -rf "$fixture"
    rm -f "$batch"
}
trap cleanup EXIT

cat > "$fixture/wg0.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.21.0.1/24
ListenPort = 51830

[Peer]
AllowedIPs = 192.168.88.0/24, 10.21.0.2/32
EOF
printf '%s\n' '{"192.168.88.2":"198.51.100.20"}' > "$fixture/route_mappings_wg0.json"

# Build exactly the same batch used by production reconcile.
build_nft_batch "$batch" eth0 "$fixture" || fail "ruleset generation failed"

# Create only the dedicated table/chains in the disposable CI VM.
nft add table ip wg_subnet
nft add chain ip wg_subnet forward '{ type filter hook forward priority filter; policy accept; }'
nft add chain ip wg_subnet input '{ type filter hook input priority filter; policy accept; }'
nft add chain ip wg_subnet postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'

# First parse/validate, then really load into the kernel and read it back.
nft -c -f "$batch" || fail "nftables parser/kernel validation rejected generated batch"
nft -f "$batch" || fail "kernel rejected generated nftables batch"
loaded=$(nft -a list table ip wg_subnet) || fail "loaded table cannot be read back"

grep -Fq 'type filter hook forward priority filter; policy accept;' <<< "$loaded" || fail "forward base chain differs after load"
grep -Fq 'type filter hook input priority filter; policy accept;' <<< "$loaded" || fail "input base chain differs after load"
grep -Fq 'type nat hook postrouting priority srcnat; policy accept;' <<< "$loaded" || fail "postrouting base chain differs after load"
grep -Fq 'iifname "eth0" udp dport 51830 accept' <<< "$loaded" || fail "WireGuard UDP input rule missing after load"
grep -Fq 'iifname "wg0" oifname "eth0" ip saddr 192.168.88.2 accept' <<< "$loaded" || fail "mapped WG-to-WAN forwarding rule missing after load"
grep -Fq 'iifname "wg0" drop' <<< "$loaded" || fail "unmapped WG source was not denied after load"
grep -Fq 'iifname "eth0" oifname "wg0" ip daddr 192.168.88.2 ct state established,related accept' <<< "$loaded" || fail "Conntrack return rule missing after load"
grep -Fq 'iifname "eth0" oifname "wg0" drop' <<< "$loaded" || fail "unsolicited WAN-to-WG drop rule missing after load"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 198.51.100.20' <<< "$loaded" || fail "per-device SNAT rule missing after load"
if grep -Eiq 'dnat|redirect|dport 53|sport 53' <<< "$loaded"; then
    fail "loaded rules contain forbidden DNAT or DNS interception"
fi
for chain in input forward postrouting; do
    nft_chain_rules_match_expected "$chain" "$batch" || fail "kernel read-back differs from generated $chain rule sequence"
done
pass "generated nftables batch parses, loads into kernel, and exactly matches ordered read-back rules"
