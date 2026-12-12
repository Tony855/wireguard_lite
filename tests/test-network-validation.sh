#!/bin/bash
# Covers network validation, managed SNAT cleanup, and shared-resource uninstall guards.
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

# DNS resolver lists are configurable and validated; routing remains full-tunnel.
validate_dns_servers "8.8.8.8, 1.1.1.1" || fail "valid DNS resolver list rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "8.8.8.8, 1.1.1.1" ]] || fail "DNS resolver normalization failed"
if validate_dns_servers "8.8.8.8,not-an-ip" >/dev/null 2>&1; then fail "invalid DNS resolver accepted"; fi
if validate_dns_servers "0.0.0.0" >/dev/null 2>&1; then fail "unspecified DNS resolver accepted"; fi
if validate_dns_servers "8.8.8.8,1.1.1.1,9.9.9.9,4.2.2.2,4.2.2.1" >/dev/null 2>&1; then fail "more than four DNS resolvers accepted"; fi
pass "custom DNS resolver list validation and normalization"

grep -Fq 'DNS = $dns_servers' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" || fail "main generated profile does not use selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" || fail "main generated profile is not full tunnel"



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
[[ "${DOWNSTREAM_IPS[*]}" == "192.168.50.3 192.168.50.4 192.168.50.5" ]] || fail "allocation reused an existing mapped address"
pass "mapped downstream addresses are not reused"

# Exact SNAT matching and cleanup with mocked iptables state.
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
            [[ "$line" == "$expected" ]] || updated+="$line"$'\n'
        done <<< "$MOCK_RULES"
        MOCK_RULES="${updated%$'\n'}"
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

MOCK_DELETE_NOOP=true
if remove_managed_device_snat 192.168.1.2 198.51.100.10; then fail "cleanup did not verify the remaining NAT rule"; fi
MOCK_DELETE_NOOP=false
pass "SNAT cleanup verifies the rule is absent after deletion"

printf '8.8.8.8\n1.1.1.1\n' > "$TMP_DIR/public-ips.txt"
validate_public_ip_pool "$TMP_DIR/public-ips.txt" || fail "valid public IPv4 pool rejected"
for bad_ip in 192.168.1.1 100.64.1.1 203.0.113.10 300.1.1.1; do
    printf '%s\n' "$bad_ip" > "$TMP_DIR/public-ips.txt"
    if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "invalid public pool address accepted: $bad_ip"; fi
done
printf '8.8.8.8\n8.8.8.8\n' > "$TMP_DIR/public-ips.txt"
if validate_public_ip_pool "$TMP_DIR/public-ips.txt" 2>/dev/null; then fail "duplicate public IPv4 accepted"; fi
pass "public IPv4 pool validation rejects private, CGNAT, documentation, invalid and duplicate addresses"

# Static regression guards: full system-level WireGuard uninstall is intentional.
uninstall_body="$(sed -n '/^uninstall_wireguard_locked() {/,/^}/p' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh")"
[[ -n "$uninstall_body" ]] || fail "uninstall function not found"
for required in '[[ "$confirm" == "YES" ]]' 'systemctl disable --now "wg-quick@$iface"' 'rm -rf "$CONFIG_DIR"' 'rm -f /etc/iptables/rules.v4 /etc/iptables/rules.v6' 'apt-get purge -y' 'apt-get autoremove -y --purge' 'remove_device_snat "$dip" "$pub"'; do
    grep -Fq "$required" <<< "$uninstall_body" || fail "full uninstall operation missing: $required"
done
for forbidden in 'iptables -F' 'iptables -t nat -F' 'ip6tables -F'; do
    if grep -Fq "$forbidden" <<< "$uninstall_body"; then fail "uninstall flushes unrelated firewall rules: $forbidden"; fi
done
pass "full uninstall is explicit, destructive, and avoids flushing unrelated live firewall chains"

# Dynamic uninstall checks: cancellation and interface-stop failure must be non-destructive.
uninstall_harness="$TMP_DIR/uninstall-harness.sh"
sed -n '/^uninstall_wireguard_locked() {/,/^}/p' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" > "$uninstall_harness"
source "$uninstall_harness"
CONFIG_DIR="$TMP_DIR/uninstall-config"
mkdir -p "$CONFIG_DIR"
printf '[Interface]\n' > "$CONFIG_DIR/wg0.conf"
MOCK_SYSTEMCTL_CALLS=0
systemctl() { MOCK_SYSTEMCTL_CALLS=$((MOCK_SYSTEMCTL_CALLS + 1)); return 1; }
wg() { [[ "$1" == "show" && "$2" == "interfaces" ]] && printf 'wg0\n'; }
wg-quick() { return 1; }
ip() { return 1; }
if printf 'NO\n' | uninstall_wireguard_locked >/dev/null 2>&1; then :; else fail "cancellation returned failure"; fi
[[ "$MOCK_SYSTEMCTL_CALLS" -eq 0 ]] || fail "cancelled uninstall invoked systemctl"
[[ -f "$CONFIG_DIR/wg0.conf" ]] || fail "cancelled uninstall removed interface config"
if printf 'YES\n' | uninstall_wireguard_locked >/dev/null 2>&1; then fail "interface-stop failure was ignored"; fi
[[ -f "$CONFIG_DIR/wg0.conf" ]] || fail "stop failure removed interface config"
pass "uninstall cancellation and interface-stop failure leave configuration intact"

# Ensure apt source cleanup uses three separate rm commands, not literal backslash-n text.
if grep -Fq '\\n    rm -f /etc/apt/sources.list.d/wireguard-ubuntu' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh"; then
    fail "apt source cleanup contains literal \\n separators"
fi
grep -Fq 'rm -f /etc/apt/sources.list.d/backports.list' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" || fail "backports source cleanup missing"
grep -Fq 'rm -f /etc/apt/sources.list.d/wireguard-ubuntu-wireguard-*.list' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" || fail "Ubuntu WireGuard list cleanup missing"
grep -Fq 'rm -f /etc/apt/sources.list.d/wireguard-ubuntu-wireguard-*.sources' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" || fail "Ubuntu WireGuard sources cleanup missing"
pass "apt source cleanup commands are separate and regression-guarded"

# Historical WAN cleanup: forwarding rules must be removed independent of current default route.
forward_harness="$TMP_DIR/forward-harness.sh"
sed -n '/^remove_interface_forward_rules() {/,/^}/p' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" > "$forward_harness"
source "$forward_harness"
MOCK_FORWARD_RULES=$(cat <<'RULES'
-A FORWARD -i wg0 -o eth0 -j ACCEPT
-A FORWARD -i eth1 -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -i wg0 -o eth2 -j ACCEPT
-A FORWARD -i wg1 -o eth0 -j ACCEPT
-A FORWARD -i wg0 -o eth0 -j DROP
RULES
)
iptables-save() { printf '%s\n' "$MOCK_FORWARD_RULES"; }
iptables() {
    [[ "$1" == "-D" && "$2" == "FORWARD" ]] || return 2
    local expected="-A FORWARD ${*:3}" updated="" line
    while IFS= read -r line; do
        [[ "$line" == "$expected" ]] || updated+="$line"$'\n'
    done <<< "$MOCK_FORWARD_RULES"
    MOCK_FORWARD_RULES="${updated%$'\n'}"
}
remove_interface_forward_rules wg0 || fail "historical WAN forwarding cleanup failed"
[[ "$MOCK_FORWARD_RULES" != *"-i wg0 -o eth0 -j ACCEPT"* ]] || fail "old WAN eth0 outbound rule remains"
[[ "$MOCK_FORWARD_RULES" != *"-i wg0 -o eth2 -j ACCEPT"* ]] || fail "old WAN eth2 outbound rule remains"
[[ "$MOCK_FORWARD_RULES" != *"-o wg0 -m conntrack"* ]] || fail "old WAN reverse conntrack rule remains"
[[ "$MOCK_FORWARD_RULES" == *"-i wg1 -o eth0 -j ACCEPT"* ]] || fail "cleanup removed another interface's rule"
[[ "$MOCK_FORWARD_RULES" == *"-i wg0 -o eth0 -j DROP"* ]] || fail "cleanup removed a non-ACCEPT rule"
pass "historical WAN forwarding rules removed without touching unrelated interfaces or policies"


# Neither script may auto-adopt an external NAT/metadata address as a routed SNAT pool.
if grep -Fq 'latest/meta-data/public-ipv4' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" "$SCRIPT_DIR/wireguard-subnet-SNAT-v8.1.sh"; then
    fail "cloud metadata public IP is still treated as an automatically usable SNAT address"
fi
detect_body="$(sed -n '/^detect_public_ips() {/,/^}/p' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh")"
grep -Fq 'validate_public_ip_pool "$PUBLIC_IP_FILE"' <<< "$detect_body" || fail "main script public IP detection does not validate the pool"
pass "both entry points require validated public IPv4 pool entries and avoid upstream NAT discovery"

echo "All network validation and uninstall safety regression tests passed."

# Release version and DNS path contract for both entry points.
grep -Fq 'readonly SCRIPT_VERSION="8.2.1"' "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" || fail "main entry point release version is not 8.2.1"
grep -Fq 'readonly SCRIPT_VERSION="8.2.1"' "$SCRIPT_DIR/wireguard-subnet-SNAT-v8.1.sh" || fail "v8.1 compatibility entry point release version is not 8.2.1"
for script in "$SCRIPT_DIR/wireguard-subnet-SNAT.sh" "$SCRIPT_DIR/wireguard-subnet-SNAT-v8.1.sh"; do
    grep -Fq 'AllowedIPs = 0.0.0.0/0' "$script" || fail "full-tunnel route missing in $(basename "$script")"
    grep -Eq 'DNS = \\$(\\{)?dns_servers(\\})?' "$script" || fail "configured DNS upstream missing in $(basename "$script")"
    if grep -Eq -- '--dport[[:space:]]+53|--sport[[:space:]]+53|--to-ports[[:space:]]+53|--on-port[[:space:]]+53' "$script"; then
        fail "DNS-specific redirect/port translation found in $(basename "$script")"
    fi
done
pass "release 8.2.1 and direct full-tunnel DNS contract for both entry points"
