#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wireguard-subnet-SNAT-v8.1.sh}"
[ -f "$SCRIPT" ] || { echo "missing script: $SCRIPT" >&2; exit 1; }

bash -n "$SCRIPT"

if grep -Eq '_add_dnat|_del_dnat|CHAIN_DNAT|DNAT --to-destination' "$SCRIPT"; then
    echo "inbound DNAT implementation must not exist" >&2
    exit 1
fi
if grep -Eq 'iptables .* (-A|-I) PREROUTING|iptables .* -j DNAT' "$SCRIPT"; then
    echo "new inbound DNAT/PREROUTING rules must not be created" >&2
    exit 1
fi

grep -Fq 'SNAT --to-source' "$SCRIPT"
grep -Fq -- '--ctstate INVALID -j DROP' "$SCRIPT"
grep -Fq -- '--ctstate NEW,ESTABLISHED,RELATED -j ACCEPT' "$SCRIPT"
grep -Fq -- '--ctstate ESTABLISHED,RELATED -j ACCEPT' "$SCRIPT"
grep -Fq 'route_mappings_' "$SCRIPT"
grep -Fq '_remove_legacy_dnat' "$SCRIPT"
grep -Fq 'iptables -t nat -D PREROUTING -j WG_DNAT' "$SCRIPT"

echo "v8.1 per-device SNAT / conntrack / no-inbound-DNAT checks passed"
