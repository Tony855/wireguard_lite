#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SCRIPT_DIR/lib/network-validation.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CONFIG_DIR="$TMP_DIR"

fail() { echo "FAIL: $1" >&2; exit 1; }
pass() { echo "PASS: $1"; }

cat > "$CONFIG_DIR/wg0.conf" <<'EOF'
[Interface]
Address = 10.10.0.1/24

[Peer]
AllowedIPs = 10.10.0.2/32, 192.168.50.0/24
EOF

validate_subnet "192.168.51.0/24" || fail "valid canonical subnet rejected"
pass "valid canonical subnet"

if validate_subnet "192.168.1.1/24" 2>/dev/null; then fail "host address accepted as network"; fi
if validate_subnet "192.168.1.0/33" 2>/dev/null; then fail "invalid prefix accepted"; fi
if validate_subnet "192.168.300.0/24" 2>/dev/null; then fail "invalid octet accepted"; fi
pass "invalid CIDRs rejected"

validate_subnet "192.168.50.128/25" || fail "valid overlapping CIDR rejected by parser"
if subnet_conflicts_with_existing >/dev/null 2>&1; then fail "overlapping peer subnet accepted"; fi
pass "overlapping peer and tunnel ranges rejected"

if subnet_is_peer_allowed "wg0" "192.168.51.0/24" >/dev/null 2>&1; then fail "unconfigured downstream subnet accepted"; fi
subnet_is_peer_allowed "wg0" "192.168.50.0/24" || fail "configured peer subnet rejected"
pass "downstream subnet must belong to selected peer"

cat > "$CONFIG_DIR/route_mappings_wg0.json" <<'EOF'
{"192.168.50.2":"203.0.113.10"}
EOF
allocate_downstream_ips "192.168.50.0/24" 3 || fail "address allocation failed"
[[ "${DOWNSTREAM_IPS[*]}" == "192.168.50.3 192.168.50.4 192.168.50.5" ]] || fail "allocation reused an existing mapped address: ${DOWNSTREAM_IPS[*]}"
pass "mapped downstream addresses are not reused"

echo "All network validation tests passed."
