#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wireguard-subnet-SNAT.sh}"
[ -f "$SCRIPT" ] || { echo "missing main entry point: $SCRIPT" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

bash -n "$SCRIPT"
grep -Fq 'readonly SCRIPT_VERSION="8.2.1"' "$SCRIPT" || fail "main entry point release version is not 8.2.1"
grep -Fq 'DNS = $dns_servers' "$SCRIPT" || fail "main entry point does not embed selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$SCRIPT" || fail "main entry point is not full tunnel"
if grep -Eq -- '--dport[[:space:]]+53|--sport[[:space:]]+53|--to-ports[[:space:]]+53|--on-port[[:space:]]+53' "$SCRIPT"; then
    fail "main entry point contains DNS-specific redirect/port translation"
fi
if grep -Eq '_add_dnat|_del_dnat|CHAIN_DNAT|DNAT --to-destination|iptables .* (-A|-I) PREROUTING|iptables .* -j DNAT' "$SCRIPT"; then
    fail "main entry point contains inbound DNAT implementation"
fi
if grep -Eq 'api\.ipify\.org|169\.254\.169\.254/latest/meta-data/public-ipv4' "$SCRIPT"; then
    fail "main entry point auto-discovers upstream NAT identity as SNAT pool"
fi
pass "main entry point release, DNS full-tunnel and no-inbound-DNAT contract"
