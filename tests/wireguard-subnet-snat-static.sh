#!/usr/bin/env bash
set -euo pipefail

script="wireguard-subnet-SNAT-v8.1.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ -s "$script" ]] || fail "server script missing"
bash -n "$script" || fail "bash syntax check"
pass "bash syntax"

# Load function definitions without entering the interactive menu.
source "$script"

# A failed rule rebuild must install one top-priority DROP and leave a
# persistent diagnostic marker. Repeated failures must not stack DROP rules.
mock_drop_file=$(mktemp)
mock_failure_file=$(mktemp)
rm -f "$mock_drop_file" "$mock_failure_file"
mock_insert_count=0
iptables() {
    if [[ "$1" == "-t" && "$2" == "filter" && "$3" == "-C" ]]; then
        [[ -f "$mock_drop_file" ]]
        return $?
    fi
    if [[ "$1" == "-t" && "$2" == "filter" && "$3" == "-I" &&
          "$4" == "WG_FORWARD" && "$5" == "1" && "$6" == "-j" && "$7" == "DROP" ]]; then
        mock_insert_count=$((mock_insert_count + 1))
        : > "$mock_drop_file"
        return 0
    fi
    return 1
}
save_rules() { return 0; }
reconcile_fail_closed "injected rule failure" "$mock_failure_file" || :
reconcile_fail_closed "repeated injected rule failure" "$mock_failure_file" || :
[[ -f "$mock_drop_file" && -f "$mock_failure_file" ]] || fail "fail-closed marker or DROP missing"
[[ "$mock_insert_count" -eq 1 ]] || fail "fail-closed DROP was inserted more than once"
grep -Fq "repeated injected rule failure" "$mock_failure_file" || fail "latest reconcile failure reason not recorded"
rm -f "$mock_drop_file" "$mock_failure_file"
mock_failed_marker=$(mktemp)
rm -f "$mock_failed_marker"
iptables() { return 1; }
reconcile_fail_closed "injected DROP insertion failure" "$mock_failed_marker" || :
[[ -f "$mock_failed_marker" ]] || fail "failure marker missing when DROP insertion fails"
rm -f "$mock_failed_marker"
unset -f iptables save_rules
pass "partial reconcile failure installs idempotent fail-closed DROP and records protection failures"

# Strict IPv4 parsing must not accept ambiguous octet forms or overflow values.
validate_ip 192.0.2.1 || fail "canonical IPv4 rejected"
if validate_ip 192.000.2.1; then fail "leading-zero IPv4 accepted"; fi
if validate_ip 192.0.2.999; then fail "out-of-range IPv4 accepted"; fi
if validate_ip 192.0.2.123456; then fail "oversized IPv4 octet accepted"; fi
pass "strict IPv4 octet validation"

grep -Fq 'iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack' "$script" || \
    fail "stateful return-path rule missing"
grep -Fq -- '--ctstate ESTABLISHED,RELATED -j ACCEPT' "$script" || \
    fail "ESTABLISHED,RELATED return path missing"
grep -Fq 'iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j DROP' "$script" || \
    fail "WAN-to-WG default drop missing"
grep -Fq 'iptables -I FORWARD 1 -j "$CHAIN_FORWARD"' "$script" || \
    fail "WireGuard forwarding chain is not placed before general FORWARD rules"
pass "stateful standard-routing policy"

grep -Fq 'iptables -t nat -A "$CHAIN_SNAT"' "$script" || \
    fail "SNAT rule missing"
grep -Fq 'iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT"' "$script" || \
    fail "POSTROUTING SNAT hook missing"
pass "SNAT-only outbound NAT"

# Persistence must have one atomic writer; a post-rename helper failure must not
# report failure after the previous rules file has already been replaced.
grep -Fq 'iptables-save > "$tmp"' "$script" || fail "atomic iptables-save staging missing"
grep -Fq 'mv -f "$tmp" "$IPTABLES_RULES"' "$script" || fail "atomic persistence rename missing"
if grep -Fq 'netfilter-persistent save' "$script"; then
    fail "second persistence writer can fail after replacing the previous rules file"
fi
pass "single-writer atomic firewall persistence"

# A missing default route must be detected before any firewall chain creation
# or flush, so a WAN outage cannot alter the active forwarding/NAT rules.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
wan_check_line=$(printf '%s\\n' "$reconcile_body" | grep -n 'wan=$(get_wan_iface)' | cut -d: -f1)
chain_init_line=$(printf '%s\\n' "$reconcile_body" | grep -n 'ensure_chains' | cut -d: -f1)
flush_line=$(printf '%s\\n' "$reconcile_body" | grep -n 'flush_wg_chains' | cut -d: -f1)
[[ -n "$wan_check_line" && -n "$chain_init_line" && -n "$flush_line" ]] || fail "WAN preflight/reconcile steps missing"
(( wan_check_line < chain_init_line && chain_init_line < flush_line )) || fail "firewall mutation can occur before WAN availability check"
pass "WAN outage preflight preserves active firewall rules"

# Mapping files whose WireGuard interface config is missing must fail preflight
# before the active SNAT/FORWARD chains are flushed.
mapped_iface_check_line=$(printf '%s\\n' "$reconcile_body" | grep -n 'conf_exists "$iface"' | head -n1 | cut -d: -f1)
mapped_iface_name_check_line=$(printf '%s\\n' "$reconcile_body" | grep -n 'validate_iface "$iface"' | head -n1 | cut -d: -f1)
mapped_port_check_line=$(printf '%s\\n' "$reconcile_body" | grep -n 'validate_port "$preflight_port"' | head -n1 | cut -d: -f1)
[[ -n "$mapped_iface_check_line" && -n "$mapped_iface_name_check_line" && -n "$mapped_port_check_line" ]] || fail "mapped-interface metadata preflight missing"
(( mapped_iface_name_check_line < chain_init_line && mapped_iface_check_line < chain_init_line && mapped_port_check_line < chain_init_line && mapped_iface_check_line < flush_line )) || fail "invalid mapped interface metadata can be discovered after firewall mutation"
if grep -A5 -F 'conf_exists "$iface" || {' <<< "$reconcile_body" | grep -Fq 'continue'; then
    fail "missing mapped interface is silently skipped during reconcile"
fi
pass "mapped-interface preflight preserves active rules"

# Rule-add failures after the chain flush must invoke fail-closed protection,
# and health checks must expose the persisted failure marker.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
grep -Fq 'reconcile_fail_closed "FORWARD 规则恢复失败' <<< "$reconcile_body" || fail "FORWARD failure lacks fail-closed handling"
grep -Fq 'reconcile_fail_closed "SNAT 恢复失败' <<< "$reconcile_body" || fail "SNAT failure lacks fail-closed handling"
grep -Fq 'reconcile_failed' "$script" || fail "reconcile failure marker missing"
pass "reconcile rule-add failures fail closed and remain diagnosable"

# Health checks must not issue an invalid -o "" SNAT query when WAN is absent.
health_body=$(sed -n '/^health_check_impl() {/,/^}/p' "$script")
snat_probe_line=$(printf '%s\\n' "$health_body" | grep -n 'iptables -t nat -C "$CHAIN_SNAT"' | cut -d: -f1)
wan_guard_line=$(printf '%s\\n' "$health_body" | grep -nF 'if [ -n "$wan" ]; then' | tail -n1 | cut -d: -f1)
[[ -n "$snat_probe_line" && -n "$wan_guard_line" ]] || fail "WAN-guarded health SNAT probe missing"
(( wan_guard_line < snat_probe_line )) || fail "health check probes SNAT with empty WAN"
pass "health check tolerates missing WAN without malformed SNAT probe"

if grep -Eq -- '(^|[[:space:]])-j[[:space:]]+DNAT|--to-destination|CHAIN_DNAT|_add_dnat|_del_dnat' "$script"; then
    fail "active DNAT implementation remains"
fi
if grep -Fq 'iptables -t nat -A PREROUTING' "$script"; then
    fail "PREROUTING DNAT hook remains"
fi
pass "no active DNAT or inbound port mapping"

if grep -Fq 'iptables -D INPUT -p udp --dport' "$script"; then
    fail "unscoped INPUT deletion could remove another service rule"
fi
pass "INPUT cleanup remains interface-scoped"

grep -Fq 'ip -4 addr show scope global' "$script" || \
    fail "public address discovery must use local globally-scoped interface addresses"
if grep -Eq 'api\.ipify\.org|169\.254\.169\.254/latest/meta-data/public-ipv4' "$script"; then
    fail "external observed/metadata address must not be auto-added to SNAT pool"
fi
pass "SNAT pool discovery avoids unverified external public IP"

printf 'All static regression checks passed.\n'
# Exercise server-side CIDR and Peer route collision checks using isolated configs.
tmp_config=$(mktemp -d)
trap 'rm -rf "$tmp_config"' EXIT

# Exercise SNAT pool and persisted mapping integrity with isolated fixture files.
pool_file="$tmp_config/public_ips.txt"
reserved_file="$tmp_config/reserved_ip"
cat > "$tmp_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.11.0.1/24

[Peer]
AllowedIPs = 192.168.88.0/24, 10.11.0.2/32
EOF
cat > "$tmp_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.12.0.1/24

[Peer]
AllowedIPs = 192.168.99.0/24, 10.12.0.2/32
EOF
printf '%s\n' '8.8.8.8' '1.1.1.1' > "$pool_file"
printf '%s\n' '8.8.8.8' > "$reserved_file"
validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file" || fail "valid SNAT pool rejected"
printf '%s\n' '8.8.8.8' '8.8.8.8' > "$pool_file"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "duplicate SNAT pool entry accepted"; fi
printf '%s\n' '8.8.8.8' '1.1.1.1' > "$pool_file"
printf '%s\n' '9.9.9.9' > "$reserved_file"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "reserved IP outside pool accepted"; fi
printf '%s\n' '8.8.8.8' > "$reserved_file"
printf '%s\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file" || fail "valid persisted mapping rejected"
printf '%s\n' '{"192.168.88.0":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "network address accepted as downstream host"; fi
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "mapping outside owning Peer LAN accepted"; fi
printf '%s\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg1.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "duplicate public IP mapping across interfaces accepted"; fi
rm -f "$tmp_config/route_mappings_wg1.json"
printf '%s\n' '{"192.168.88.2":"9.9.9.9"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "mapping to unapproved public IP accepted"; fi
pass "SNAT pool and persisted mapping integrity checks"
cat > "$tmp_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.11.0.1/24

[Peer]
AllowedIPs = 192.168.88.0/24, 10.11.0.2/32
EOF
cat > "$tmp_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.12.0.1/24

[Peer]
AllowedIPs = 192.168.99.0/24, 10.12.0.2/32
EOF
cidr_overlaps 192.168.88.0/24 192.168.88.128/25 || fail "overlapping CIDRs were not detected"
if cidr_overlaps 192.168.88.0/24 192.168.100.0/24; then fail "disjoint CIDRs reported as overlapping"; fi
pass "CIDR range overlap arithmetic"
assert_cidr_unclaimed 192.168.100.0/24 "$tmp_config" || fail "valid non-overlapping Peer LAN rejected"
if assert_cidr_unclaimed 192.168.88.128/25 "$tmp_config"; then fail "overlapping Peer LAN accepted"; fi
if assert_cidr_unclaimed 10.12.0.0/24 "$tmp_config"; then fail "new LAN overlapping an existing interface accepted"; fi
pass "Peer LAN and interface subnet conflict checks"
assert_peer_subnet_unambiguous 192.168.88.0/24 wg0 "$tmp_config" || fail "unique selected Peer LAN rejected"
if assert_peer_subnet_unambiguous 192.168.88.128/25 wg0 "$tmp_config"; then fail "partially overlapping selected Peer LAN accepted"; fi
cat > "$tmp_config/wg2.conf" <<'EOF'
[Interface]
Address = 10.13.0.1/24

[Peer]
AllowedIPs = 192.168.88.0/24
EOF
if assert_peer_subnet_unambiguous 192.168.88.0/24 wg0 "$tmp_config"; then fail "duplicate Peer LAN across interfaces accepted"; fi
rm -f "$tmp_config/wg2.conf"
pass "selected Peer ownership and route ambiguity checks"
assert_tunnel_ip_available 10.11.0.3 wg0 "$tmp_config" || fail "unused tunnel IP rejected"
if assert_tunnel_ip_available 10.11.0.2 wg0 "$tmp_config"; then fail "existing Peer tunnel IP accepted twice"; fi
if assert_tunnel_ip_available 192.168.88.10 wg0 "$tmp_config"; then fail "tunnel IP inside another Peer LAN accepted"; fi
if assert_tunnel_ip_available 10.12.0.1 wg0 "$tmp_config"; then fail "other interface server address accepted as tunnel IP"; fi
if assert_tunnel_ip_available 10.12.0.3 wg0 "$tmp_config"; then fail "tunnel IP inside another interface subnet accepted"; fi
pass "cross-interface tunnel IP uniqueness checks"

# Used public IP enumeration must work under set -u and accept an isolated
# config root, otherwise allocated addresses can be offered again.
printf '%s\\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
mapfile -t used_public < <(_list_used_public_ips "$tmp_config")
[[ "${#used_public[@]}" -eq 1 && "${used_public[0]}" == "1.1.1.1" ]] || \
    fail "used public IP lookup failed under strict unset-variable handling"
pass "used public IP lookup honors config root under set -u"
