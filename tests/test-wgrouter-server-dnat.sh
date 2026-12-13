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

echo "wgrouter-server DNAT/CIDR regression checks passed"
