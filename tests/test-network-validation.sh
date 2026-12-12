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

# Exact SNAT rule matching and cleanup with mocked iptables state.
MOCK_RULES=$(cat <<'RULES'
-A POSTROUTING -s 192.168.1.2/32 -o eth0 -j SNAT --to-source 198.51.100.10
-A POSTROUTING -s 192.168.1.2 -o eth1 -j SNAT --to-source 198.51.100.10
-A POSTROUTING -s 192.168.1.20 -o eth0 -j SNAT --to-source 198.51.100.10
-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.11
RULES
)
MOCK_DELETE_FAIL=false
MOCK_DELETE_NOOP=false
iptables-save() {
    [[ "$1" == "-t" && "$2" == "nat" ]] || return 2
    printf '%s\n' "$MOCK_RULES"
}
iptables() {
    [[ "$MOCK_DELETE_FAIL" == false ]] || return 1
    [[ "$1" == "-t" && "$2" == "nat" && "$3" == "-D" && "$4" == "POSTROUTING" ]] || return 2
    if [[ "$MOCK_DELETE_NOOP" == false ]]; then
        local expected="-A POSTROUTING ${*:5}" updated="" line
        while IFS= read -r line; do
            [[ "$line" == "$expected" ]] || updated+="$line"
snat_rule_matches "-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.10" 192.168.1.2 198.51.100.10 || fail "exact SNAT rule not matched"
if snat_rule_matches "-A POSTROUTING -s 192.168.1.20 -o eth0 -j SNAT --to-source 198.51.100.10" 192.168.1.2 198.51.100.10; then fail "substring IP collision matched"; fi
if snat_rule_matches "-A POSTROUTING -s 192.168.1.2 -o eth0 -j MASQUERADE" 192.168.1.2 198.51.100.10; then fail "non-SNAT rule matched"; fi
pass "SNAT matcher uses exact source, target and SNAT action"

remove_managed_device_snat 192.168.1.2 198.51.100.10 || fail "old-WAN/duplicate SNAT cleanup failed"
[[ "$MOCK_RULES" != *"192.168.1.2/32"* && "$MOCK_RULES" != *"192.168.1.2 -o eth1"* ]] || fail "matching old-WAN rules remain"
[[ "$MOCK_RULES" == *"192.168.1.20"* ]] || fail "cleanup removed a similar but different source IP"
[[ "$MOCK_RULES" == *"198.51.100.11"* ]] || fail "cleanup removed a different SNAT target"
pass "all matching WAN rules removed; adjacent IP and different target preserved"

MOCK_RULES="-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.10"
MOCK_DELETE_FAIL=true
if remove_managed_device_snat 192.168.1.2 198.51.100.10; then fail "iptables deletion failure was ignored"; fi
[[ "$MOCK_RULES" == *"192.168.1.2"* ]] || fail "mock rule unexpectedly disappeared after failed deletion"
MOCK_DELETE_FAIL=false
pass "SNAT deletion failure fails closed"

printf '8.8.8.8\n1.1.1.1\n' > "$TMP_DIR/public-ips.txt"
validate_public_ip_pool "$TMP_DIR/public-ips.txt" || fail "valid public IPv4 pool rejected"
printf '192.168.1.1\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "private IPv4 accepted in public pool"; fi
printf '100.64.1.1\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "CGNAT IPv4 accepted in public pool"; fi
printf '203.0.113.10\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "documentation IPv4 accepted in public pool"; fi
printf '300.1.1.1\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "invalid IPv4 accepted in public pool"; fi
printf '8.8.8.8\n8.8.8.8\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "duplicate public IPv4 accepted"; fi
pass "public IPv4 pool validation rejects private, CGNAT, invalid and duplicate addresses"

echo "All SNAT cleanup and public IP pool regression tests passed."

MOCK_RULES="-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.10"
MOCK_DELETE_NOOP=true
if remove_managed_device_snat 192.168.1.2 198.51.100.10; then fail "cleanup did not verify the remaining NAT rule"; fi
MOCK_DELETE_NOOP=false
pass "SNAT cleanup verifies the rule is absent after deletion"
\n'
        done <<< "$MOCK_RULES"
        MOCK_RULES="$updated"
    fi
    return 0
}
snat_rule_matches "-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.10" 192.168.1.2 198.51.100.10 || fail "exact SNAT rule not matched"
if snat_rule_matches "-A POSTROUTING -s 192.168.1.20 -o eth0 -j SNAT --to-source 198.51.100.10" 192.168.1.2 198.51.100.10; then fail "substring IP collision matched"; fi
if snat_rule_matches "-A POSTROUTING -s 192.168.1.2 -o eth0 -j MASQUERADE" 192.168.1.2 198.51.100.10; then fail "non-SNAT rule matched"; fi
pass "SNAT matcher uses exact source, target and SNAT action"

remove_managed_device_snat 192.168.1.2 198.51.100.10 || fail "old-WAN/duplicate SNAT cleanup failed"
[[ "$MOCK_RULES" != *"192.168.1.2/32"* && "$MOCK_RULES" != *"192.168.1.2 -o eth1"* ]] || fail "matching old-WAN rules remain"
[[ "$MOCK_RULES" == *"192.168.1.20"* ]] || fail "cleanup removed a similar but different source IP"
[[ "$MOCK_RULES" == *"198.51.100.11"* ]] || fail "cleanup removed a different SNAT target"
pass "all matching WAN rules removed; adjacent IP and different target preserved"

MOCK_RULES="-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.10"
MOCK_DELETE_FAIL=true
if remove_managed_device_snat 192.168.1.2 198.51.100.10; then fail "iptables deletion failure was ignored"; fi
[[ "$MOCK_RULES" == *"192.168.1.2"* ]] || fail "mock rule unexpectedly disappeared after failed deletion"
MOCK_DELETE_FAIL=false
pass "SNAT deletion failure fails closed"

printf '8.8.8.8\n1.1.1.1\n' > "$TMP_DIR/public-ips.txt"
validate_public_ip_pool "$TMP_DIR/public-ips.txt" || fail "valid public IPv4 pool rejected"
printf '192.168.1.1\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "private IPv4 accepted in public pool"; fi
printf '100.64.1.1\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "CGNAT IPv4 accepted in public pool"; fi
printf '203.0.113.10\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "documentation IPv4 accepted in public pool"; fi
printf '300.1.1.1\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "invalid IPv4 accepted in public pool"; fi
printf '8.8.8.8\n8.8.8.8\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "duplicate public IPv4 accepted"; fi
pass "public IPv4 pool validation rejects private, CGNAT, invalid and duplicate addresses"

echo "All SNAT cleanup and public IP pool regression tests passed."

MOCK_RULES="-A POSTROUTING -s 192.168.1.2 -o eth0 -j SNAT --to-source 198.51.100.10"
MOCK_DELETE_NOOP=true
if remove_managed_device_snat 192.168.1.2 198.51.100.10; then fail "cleanup did not verify the remaining NAT rule"; fi
MOCK_DELETE_NOOP=false
pass "SNAT cleanup verifies the rule is absent after deletion"
