#!/usr/bin/env bash
set -euo pipefail

script="wireguard-subnet-SNAT-v8.2.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ -s "$script" ]] || fail "canonical server script missing"
bash -n "$script" || fail "bash syntax check"
pass "bash syntax"
source "$script"

# Base-chain ownership requires exact type, hook, priority, and policy.
valid_forward_dump=# The interactive menu uses 0 as the sole exit selection; feature numbers stay 1-16.
grep -Fq '0) 退出' "$script" || fail "menu does not expose 0 as exit"
grep -Fq '选择 [0-16]:' "$script" || fail "menu input prompt does not advertise 0-16"
grep -Fq '0)  info "再见"; exit 0 ;;' "$script" || fail "menu option 0 does not exit cleanly"
if grep -Fq '17) 退出' "$script" || grep -Fq '17) info "再见"' "$script"; then
    fail "legacy menu exit option 17 remains"
fi
pass "interactive menu exits with option 0 and preserves feature numbering"
# Client QR generation is retained as a PNG artifact, but never rendered in the terminal.
grep -Fq 'qrencode -o "${cfile%.conf}.png" < "$cfile"' "$script" || fail "client QR PNG generation is missing"
if grep -Fq 'qrencode -t ansiutf8' "$script"; then fail "client QR is still rendered in the terminal"; fi
pass "client QR is generated to PNG without terminal display"
# Ensure helper functions are loaded before exercising their failure paths.
type atomic_jq >/dev/null 2>&1 || fail "atomic_jq function was not loaded"
type atomic_write_str >/dev/null 2>&1 || fail "atomic_write_str function was not loaded"

# Persistence unit ownership accepts marked and exact legacy v8.2 units only.
unit_fixture=$(mktemp -d)
printf '%s\n' '# Managed-By: wg-subnet' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/managed.service"
persistence_unit_owned "$unit_fixture/managed.service" service || fail "managed service unit rejected"
if persistence_unit_owned "$unit_fixture/managed.service" timer; then
    fail "marked service unit accepted as a timer"
fi
printf '%s\n' '[Unit]' 'Description=WireGuard Subnet reconcile (native nftables rules)' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/legacy.service"
persistence_unit_owned "$unit_fixture/legacy.service" service || fail "legacy service unit rejected"
printf '%s\n' '[Unit]' 'Description=Unrelated service' '[Service]' 'ExecStart=/usr/bin/true' > "$unit_fixture/foreign.service"
if persistence_unit_owned "$unit_fixture/foreign.service" service; then fail "foreign service unit treated as script-owned"; fi
printf '%s\n' '[Unit]' 'Description=Periodic WireGuard Subnet reconcile' '[Timer]' "Unit=${SVC_NAME}.service" > "$unit_fixture/legacy.timer"
persistence_unit_owned "$unit_fixture/legacy.timer" timer || fail "legacy timer unit rejected"
if persistence_unit_owned "$unit_fixture/legacy.timer" service; then fail "timer unit accepted as service"; fi
rm -rf "$unit_fixture"
pass "systemd unit ownership accepts managed/legacy units and rejects foreign units"

install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
line_number() { grep -nF "$1" <<< "$2" | head -n1 | cut -d: -f1; }
stop_timer_line=$(line_number 'systemctl stop "$SVC_NAME.timer"' "$install_service_body")
disable_timer_line=$(line_number 'systemctl disable "$SVC_NAME.timer"' "$install_service_body")
start_reconcile_line=$(line_number 'systemctl start "$SVC_NAME.service"' "$install_service_body")
enable_timer_line=$(line_number 'systemctl enable "$SVC_NAME.timer"' "$install_service_body")
restart_timer_line=$(line_number 'systemctl restart "$SVC_NAME.timer"' "$install_service_body")
[[ -n "$stop_timer_line" && -n "$disable_timer_line" && -n "$start_reconcile_line" && -n "$enable_timer_line" && -n "$restart_timer_line" ]] || fail "persistence lifecycle steps missing"
(( stop_timer_line < disable_timer_line && disable_timer_line < start_reconcile_line && start_reconcile_line < enable_timer_line && enable_timer_line < restart_timer_line )) || fail "timer enabled before successful first reconcile"
uninstall_service_body=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
ownership_preflight_line=$(line_number 'persistence_unit_owned "$SVC_FILE" service' "$uninstall_service_body")
stop_uninstall_line=$(line_number 'systemctl stop "$timer_unit"' "$uninstall_service_body")
[[ -n "$ownership_preflight_line" && -n "$stop_uninstall_line" ]] && (( ownership_preflight_line < stop_uninstall_line )) || fail "service removal mutates units before ownership preflight"
pass "persistence update and removal ordering is fail-closed"

# Fresh-install regression: with no persisted pool, initialization must finish
# before persistence installation can trigger the first reconcile.
install_order_fixture=$(mktemp -d)
install_order_pool="$install_order_fixture/public_ips.txt"
install_order_reserved="$install_order_fixture/reserved_ip"
install_order_events="$install_order_fixture/events"
apt-get() { :; }
optimize_system() { printf '%s\n' optimize >> "$install_order_events"; }
install_self() { printf '%s\n' self >> "$install_order_events"; }
init_resources() {
    [[ ! -e "$install_order_pool" && ! -e "$install_order_reserved" ]] || return 1
    printf '%s\n' '198.51.100.10' > "$install_order_pool"
    printf '%s\n' '198.51.100.10' > "$install_order_reserved"
    printf '%s\n' init >> "$install_order_events"
}
install_persistence_service() {
    [[ -s "$install_order_pool" && -s "$install_order_reserved" ]] || return 1
    printf '%s\n' reconcile >> "$install_order_events"
}
install_dependencies || fail "fresh install failed with an initially absent SNAT pool"
[[ "$(paste -sd, "$install_order_events")" == "optimize,self,init,reconcile" ]] || \
    fail "first reconcile ran before public IP pool/reserved address initialization"
unset -f apt-get optimize_system install_self init_resources install_persistence_service
rm -rf "$install_order_fixture"
pass "fresh install initializes SNAT pool and reserved address before first reconcile"

# Atomic replacement failures must preserve the original file and clean temp files.
atomic_fixture=$(mktemp -d)
atomic_file="$atomic_fixture/state.json"
printf '%s\n' '{"before":"preserved"}' > "$atomic_file"
mv() { return 1; }
if atomic_jq "$atomic_file" --arg value "after" '.state = $value'; then
    fail "atomic_jq reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_jq damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_jq left a temporary file after rename failure"; fi
if atomic_write_str "$atomic_file" '{"changed":"no"}'; then
    fail "atomic_write_stdin reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_write_stdin damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_write_stdin left a temporary file after rename failure"; fi
unset -f mv
rm -rf "$atomic_fixture"
pass "atomic JSON and text write failures preserve original files and clean temporary files"

# Ownership checks must prevent delete operations from touching unrelated
# WireGuard configurations while retaining manifest and legacy-map discovery.
ownership_config=$(mktemp -d)
ownership_state=$(mktemp -d)
cat > "$ownership_config/wgowned.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.40.0.1/24
EOF
cat > "$ownership_config/wgunowned.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24
EOF
printf '%s\n' '{}' > "$ownership_config/route_mappings_wglegacy.json"
printf '%s\n' 'wgmanifest' > "$ownership_state/managed_interfaces"
is_managed_interface wgowned "$ownership_config" "$ownership_state" || fail "marked interface not recognized as managed"
is_managed_interface wglegacy "$ownership_config" "$ownership_state" || fail "legacy mapping interface not recognized as managed"
is_managed_interface wgmanifest "$ownership_config" "$ownership_state" || fail "manifest interface not recognized as managed"
if is_managed_interface wgunowned "$ownership_config" "$ownership_state"; then
    fail "unowned WireGuard config incorrectly recognized as managed"
fi
rm -rf "$ownership_config" "$ownership_state"
pass "destructive interface operations enforce script ownership"
# Keep unit tests independent of privileged system log paths.
err() { :; }
warn() { :; }

validate_ip 192.0.2.1 || fail "canonical IPv4 rejected"
if validate_ip 192.000.2.1; then fail "leading-zero IPv4 accepted"; fi
if validate_ip 192.0.2.999; then fail "out-of-range IPv4 accepted"; fi
if validate_ip 192.0.2.123456; then fail "oversized IPv4 octet accepted"; fi
if validate_ip "10..10.1.1"; then fail "empty IPv4 octet accepted"; fi
if validate_ip "10.10.1.1.1"; then fail "extra IPv4 octet accepted"; fi
pass "strict IPv4 octet validation"

# DNS is configurable but remains ordinary full-tunnel traffic (no DNS NAT).
validate_dns_servers "8.8.8.8, 1.1.1.1" || fail "valid DNS resolver list rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "8.8.8.8, 1.1.1.1" ]] || fail "DNS resolver normalization failed"
validate_dns_servers "9.9.9.9" || fail "single custom DNS resolver rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "9.9.9.9" ]] || fail "single DNS resolver was not preserved"
if validate_dns_servers "8.8.8.8,not-an-ip"; then fail "invalid DNS resolver accepted"; fi
if validate_dns_servers "0.0.0.0"; then fail "unspecified DNS resolver accepted"; fi
for bad_dns in "127.0.0.1" "169.254.1.1" "224.0.0.1" "255.255.255.255"; do
    if validate_dns_servers "$bad_dns"; then fail "unusable special DNS resolver accepted: $bad_dns"; fi
done
validate_dns_servers "10.0.0.53,192.168.1.1" || fail "private routed DNS resolvers rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "10.0.0.53, 192.168.1.1" ]] || fail "private DNS resolver list was not preserved"
if validate_dns_servers "8.8.8.8,1.1.1.1,9.9.9.9,4.2.2.2,4.2.2.1"; then fail "more than four DNS resolvers accepted"; fi
grep -Fq 'DNS = ${dns_servers}' "$script" || fail "generated client profile does not use selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$script" || fail "client profile is not full tunnel"
pass "custom DNS resolver validation and full-tunnel profile generation"


# Generate an isolated multi-interface nftables ruleset.
tmp_config=$(mktemp -d)
trap 'rm -rf "$tmp_config"' EXIT
cat > "$tmp_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.11.0.1/24
ListenPort = 51820

[Peer]
AllowedIPs = 192.168.88.0/24, 10.11.0.2/32
EOF
cat > "$tmp_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.12.0.1/24
ListenPort = 51821

[Peer]
AllowedIPs = 192.168.99.0/24, 10.12.0.2/32
EOF
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg1.json"
nft_batch=$(mktemp)
build_nft_batch "$nft_batch" eth0 "$tmp_config" || fail "nftables batch generation failed"

grep -Fq 'flush chain ip wg_subnet forward' "$nft_batch" || fail "owned forward chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet input' "$nft_batch" || fail "owned input chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet postrouting' "$nft_batch" || fail "owned NAT chain is not transactionally flushed"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$nft_batch" || fail "wg0 outbound forwarding rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" ct state established,related accept' "$nft_batch" || fail "wg0 stateful return rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" drop' "$nft_batch" || fail "wg0 unsolicited WAN ingress drop missing"
grep -Fq 'iifname "eth0" udp dport 51820 accept' "$nft_batch" || fail "wg0 scoped UDP input rule missing"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$nft_batch" || fail "wg0 downstream SNAT mapping missing"
grep -Fq 'iifname "wg1" ip saddr 192.168.99.2 oifname "eth0" snat to 1.1.1.1' "$nft_batch" || fail "wg1 independent SNAT mapping missing"
if grep -Eq 'dnat|prerouting|flush ruleset' "$nft_batch"; then fail "DNAT or global ruleset flush found in nftables batch"; fi
nft_batch_wan2=$(mktemp)
build_nft_batch "$nft_batch_wan2" eth1 "$tmp_config" || fail "WAN-switch nftables batch generation failed"
grep -Fq 'oifname "eth1"' "$nft_batch_wan2" || fail "WAN switch did not update output-interface rules"
if grep -Fq 'oifname "eth0"' "$nft_batch_wan2"; then fail "stale WAN interface remains after rebuild"; fi
rm -f "$nft_batch" "$nft_batch_wan2"
pass "native nftables multi-interface routing, SNAT, INPUT and WAN-switch rules"

if validate_nft_ifname 'eth0; flush ruleset'; then fail "nftables interface injection accepted"; fi
validate_nft_ifname eth0 || fail "valid WAN interface rejected"
pass "nftables interface-name validation"

# nft -c validates first; nft -f is the single transactional apply operation.
mock_nft_calls=()
nft() {
    mock_nft_calls+=("$*")
    if [[ "$1" == "-f" ]]; then return 1; fi
    return 0
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "failed nftables apply reported success"; fi
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "nftables apply did not use exactly check+transaction calls"
[[ "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nftables syntax check did not run first"
[[ "${mock_nft_calls[1]}" == "-f $mock_batch" ]] || fail "nftables transaction apply missing"
unset -f nft
rm -f "$mock_batch"
pass "nftables transaction precheck and failure propagation"

# A same-named nftables table is not sufficient proof of ownership. Refuse
# to reconcile or uninstall when it contains an unmanaged chain/rule.
ownership_fixture=$(mktemp -d)
cat > "$ownership_fixture/table.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "wg0" oifname "eth0" accept comment "wg-subnet-managed"
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-chain.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
 chain shared {
  type filter hook input priority filter; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-rule.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  tcp dport 22 accept
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
mock_nft_table="$ownership_fixture/table.txt"
mock_nft_foreign_chain=0
mock_nft_foreign_rule=0
nft() {
    case "$1 $2 $3" in
        "list table ip")
            if [ "$mock_nft_foreign_chain" = 1 ]; then cat "$ownership_fixture/foreign-chain.txt"
            elif [ "$mock_nft_foreign_rule" = 1 ]; then cat "$ownership_fixture/foreign-rule.txt"
            else cat "$mock_nft_table"; fi ;;
        "list chain ip")
            local chain="${5:-}"
            local file="$mock_nft_table"
            [ "$mock_nft_foreign_chain" = 1 ] && file="$ownership_fixture/foreign-chain.txt"
            [ "$mock_nft_foreign_rule" = 1 ] && file="$ownership_fixture/foreign-rule.txt"
            awk -v wanted="$chain" '
                $1 == "chain" && $2 == wanted { printing = 1 }
                printing { print }
                printing && /^ *}/ { exit }
            ' "$file"
            grep -q "chain $chain" "$file" ;;
        *) return 1 ;;
    esac
}
# Keep nft output out of grep -q pipelines: with pipefail, an early grep exit
# can turn a valid base-chain match into a false negative via SIGPIPE.
if awk '/nft list chain/ && index($0, "| grep -Fq") { found = 1 } END { exit !found }' "$script"; then
    fail "nft base-chain validation still uses a grep -q pipeline"
fi
nft_table_ownership_valid || fail "script-owned nftables table rejected"
mock_nft_foreign_chain=1
if nft_table_ownership_valid; then fail "foreign nftables chain was treated as script-owned"; fi
mock_nft_foreign_chain=0
mock_nft_foreign_rule=1
if nft_table_ownership_valid; then fail "unmanaged nftables rule was treated as script-owned"; fi
unset -f nft
rm -rf "$ownership_fixture"
pass "nftables table, chain and rule ownership fail-closed checks"

ensure_nftables_body=$(sed -n '/^ensure_nftables() {/,/^}/p' "$script")
ensure_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$ensure_nftables_body" | head -n1 | cut -d: -f1)
ensure_create_table_line=$(grep -n 'nft add table ip wg_subnet' <<< "$ensure_nftables_body" | cut -d: -f1)
[[ -n "$ensure_ownership_line" && -n "$ensure_create_table_line" ]] || fail "nftables initialization ownership preflight missing"
(( ensure_ownership_line < ensure_create_table_line )) || fail "nftables table mutation occurs before ownership preflight"
uninstall_nft_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
uninstall_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_nft_body" | head -n1 | cut -d: -f1)
uninstall_delete_table_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_nft_body" | cut -d: -f1)
[[ -n "$uninstall_ownership_line" && -n "$uninstall_delete_table_line" ]] || fail "nftables uninstall ownership preflight missing"
(( uninstall_ownership_line < uninstall_delete_table_line )) || fail "nftables table deletion occurs before ownership preflight"



# Repeated WAN transitions must always render a complete replacement batch.
for transition_wan in eth1 eth0 eth1; do
    transition_batch=$(mktemp)
    build_nft_batch "$transition_batch" "$transition_wan" "$tmp_config" || fail "WAN transition batch failed for $transition_wan"
    grep -Fq "oifname \"$transition_wan\"" "$transition_batch" || fail "WAN transition omitted active interface $transition_wan"
    if grep -Fq 'oifname "eth0"' "$transition_batch" && [ "$transition_wan" != eth0 ]; then
        fail "stale eth0 rule survived transition to $transition_wan"
    fi
    if grep -Fq 'oifname "eth1"' "$transition_batch" && [ "$transition_wan" != eth1 ]; then
        fail "stale eth1 rule survived transition to $transition_wan"
    fi
    rm -f "$transition_batch"
done
pass "repeated WAN eth0/eth1 transitions produce no stale-interface rules"

# Removing one interface's mapping must leave the other interface's rules intact.
delete_fixture=$(mktemp -d)
cp "$tmp_config/wg0.conf" "$tmp_config/wg1.conf" "$delete_fixture/"
cp "$tmp_config/route_mappings_wg0.json" "$tmp_config/route_mappings_wg1.json" "$delete_fixture/"
rm -f "$delete_fixture/route_mappings_wg1.json"
delete_batch=$(mktemp)
build_nft_batch "$delete_batch" eth0 "$delete_fixture" || fail "remaining-interface batch failed after mapping removal"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$delete_batch" || fail "removing wg1 also removed wg0 forwarding"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$delete_batch" || fail "removing wg1 also removed wg0 SNAT"
if grep -Fq 'wg1' "$delete_batch" || grep -Fq '192.168.99.2' "$delete_batch"; then
    fail "deleted wg1 mapping remains in the replacement batch"
fi
rm -rf "$delete_fixture"
rm -f "$delete_batch"
pass "interface removal rebuild preserves unaffected interface rules"

# Model nft's all-or-nothing transaction contract: a failed -f must not
# mutate the previously active ruleset; a failed -c must not submit -f.
mock_active_ruleset='previous-ruleset:wg0+wg1'
mock_nft_calls=()
mock_check_fail=0
nft() {
    mock_nft_calls+=("$*")
    case "$1" in
        -c)
            [ "$mock_check_fail" -eq 0 ] || return 1
            return 0 ;;
        -f)
            return 1 ;;
    esac
    return 1
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "transaction failure was reported as success"; fi
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft transaction changed the modeled active ruleset"
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "failed nft transaction did not perform check then apply"
mock_nft_calls=()
mock_check_fail=1
if apply_nft_batch "$mock_batch"; then fail "nft syntax-check failure was reported as success"; fi
[[ "${#mock_nft_calls[@]}" -eq 1 && "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nft apply ran after syntax-check failure"
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft precheck changed the modeled active ruleset"
unset -f nft
rm -f "$mock_batch"
pass "nft transaction and precheck failures preserve the prior active ruleset"

grep -Fq 'local deps=(wg wg-quick nft' "$script" || fail "nftables is not a required runtime dependency"
grep -Fq 'nftables wireguard-tools qrencode curl jq' "$script" || fail "nftables package set is incomplete"
if grep -Eq 'iptables-save|iptables-persistent|netfilter-persistent|IPTABLES_RULES' "$script"; then
    fail "legacy iptables persistence remains active"
fi
if grep -Fq 'flush ruleset' "$script"; then fail "global nftables ruleset flush is forbidden"; fi
grep -Fq 'nft delete table ip wg_subnet' "$script" || fail "owned IPv4 nftables table uninstall missing"
grep -Fq 'WantedBy=multi-user.target' "$script" || fail "boot-time nftables restore service is not enabled"
install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
for required_cmd in 'systemctl daemon-reload' 'systemctl enable "$SVC_NAME.service"' 'systemctl enable "$SVC_NAME.timer"' 'systemctl start "$SVC_NAME.service"' 'systemctl restart "$SVC_NAME.timer"'; do
    grep -Fq "$required_cmd" <<< "$install_service_body" || fail "systemd installer command missing: $required_cmd"
done
if grep -Fq '|| true' <<< "$install_service_body"; then
    fail "systemd install masks a critical service/timer failure"
fi
pass "nftables-only dependency, scoped cleanup and boot restore"

if awk '
    /^(remove_legacy_iptables_rules|legacy_iptables_cleanup_preflight)\(\) \{/ { inside = 1 }
    inside && /^}/ { inside = 0; next }
    /^[[:space:]]*(iptables|command -v iptables)[[:space:]]/ && !inside { bad = 1 }
    END { exit bad }
' "$script"; then
    :
else
    fail "iptables commands exist outside the one-time legacy migration cleanup"
fi
restart_body=$(sed -n '/^restart_interface_impl() {/,/^}/p' "$script")
grep -Fq '接口已启动，但 nftables 规则同步失败' <<< "$restart_body" || fail "restart reports success when nftables reconcile fails"
delete_iface_body=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
grep -Fq 'nftables 规则同步失败' <<< "$delete_iface_body" || fail "interface deletion hides nftables reconcile failure"
pass "native nftables backend is exclusive outside legacy cleanup and lifecycle errors are surfaced"

# Ownership manifest must include managed interfaces but never claim unrelated
# WireGuard configurations in the shared /etc/wireguard directory.
owned_config=$(mktemp -d)
owned_state=$(mktemp -d)
record_managed_interface wg0 "$owned_state" || fail "cannot record owned interface"
printf '{}' > "$owned_config/route_mappings_wg1.json"
printf '%s\n' '# Managed-By: wg-subnet' '[Interface]' > "$owned_config/wg2.conf"
printf '%s\n' '[Interface]' > "$owned_config/wg3.conf"
mapfile -t owned_ifaces < <(list_managed_interfaces "$owned_config" "$owned_state")
[[ "${#owned_ifaces[@]}" -eq 3 ]] || fail "owned interface discovery missed or overclaimed interfaces"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg0 || fail "manifest interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg1 || fail "legacy mapping interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg2 || fail "marked config interface missing"
if printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg3; then fail "unowned WireGuard config was claimed"; fi
forget_managed_interface wg0 "$owned_state" || fail "cannot forget removed interface"
if grep -Fxq wg0 "$owned_state/managed_interfaces" 2>/dev/null; then fail "removed interface remains in ownership manifest"; fi
rm -rf "$owned_config" "$owned_state"
pass "managed interface manifest and legacy ownership discovery"

mock_service_active=1
mock_link_exists=1
mock_delete_fail=0
systemctl() {
    case "$1" in
        stop) return 0 ;;
        is-active) [ "$mock_service_active" -eq 1 ] ;;
        *) return 0 ;;
    esac
}
iface_link_exists() { [ "$mock_link_exists" -eq 1 ]; }
ip() {
    if [[ "$1" == link && "$2" == delete ]]; then
        [ "$mock_delete_fail" -eq 0 ] || return 1
        mock_link_exists=0
        return 0
    fi
    return 1
}
if stop_managed_interface wg0; then fail "active systemd interface was allowed to be deleted"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "active interface device was deleted despite stop failure"
mock_service_active=0
mock_link_exists=1
stop_managed_interface wg0 || fail "inactive service with removable link was not stopped"
[[ "$mock_link_exists" -eq 0 ]] || fail "interface link remained after successful stop"
mock_link_exists=1
mock_delete_fail=1
if stop_managed_interface wg0; then fail "failed link deletion reported success"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "failed link deletion changed mocked device state"
unset -f systemctl iface_link_exists ip
iface_link_exists() { ip link show "$1" >/dev/null 2>&1; }
pass "interface stop refuses active services and propagates link deletion failures"

delete_order=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
stop_line=$(grep -n 'stop_managed_interface' <<< "$delete_order" | cut -d: -f1)
disable_line=$(grep -n 'systemctl disable "wg-quick@\${iface}"' <<< "$delete_order" | cut -d: -f1)
stage_config_line=$(grep -n 'mv "${CONFIG_DIR}/${iface}.conf" "$staged_config"' <<< "$delete_order" | cut -d: -f1)
reconcile_line=$(grep -n 'reconcile_impl 1' <<< "$delete_order" | head -n1 | cut -d: -f1)
remove_config_line=$(grep -n 'rm -f "$staged_config"' <<< "$delete_order" | tail -n1 | cut -d: -f1)
[[ -n "$stop_line" && -n "$disable_line" && -n "$stage_config_line" && -n "$reconcile_line" && -n "$remove_config_line" ]] || fail "safe interface deletion stages missing"
(( stop_line < disable_line && disable_line < stage_config_line && stage_config_line < reconcile_line && reconcile_line < remove_config_line )) || fail "interface config removed before nftables reconcile or autostart disable"
grep -Fq '无法禁用接口自启动，保留接口配置并尝试恢复接口' <<< "$delete_order" || fail "autostart disable failure is not fail-closed"
disable_failure_block=$(sed -n '/systemctl disable "wg-quick@\${iface}" .*|| {/,/^    }/p' <<< "$delete_order")
grep -Fq 'start_interface_impl "$iface"' <<< "$disable_failure_block" || fail "interface is not restarted when autostart disable fails"
grep -Fq '恢复接口配置失败' <<< "$delete_order" || fail "failed nftables reconcile does not restore staged interface config"
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
create_body=$(sed -n '/^create_interface_impl() {/,/^}/p' "$script")
grep -Fq 'while true; do' <<< "$create_body" || fail "server tunnel IP prompt does not allow retry after invalid input"
grep -Fq '创建阶段: 启动 WireGuard 接口' <<< "$create_body" || fail "interface startup stage timing marker missing"
grep -Fq '创建阶段: 同步 nftables 规则' <<< "$create_body" || fail "nftables reconcile stage timing marker missing"
start_impl=$(sed -n '/^start_interface_impl() {/,/^}/p' "$script")
grep -Fq 'systemd start' <<< "$start_impl" || fail "systemd start timing marker missing"
grep -Fq 'wg-quick up' <<< "$start_impl" || fail "wg-quick fallback timing marker missing"
config_write_line=$(grep -n 'cat > "$config_tmp"' <<< "$create_body" | cut -d: -f1)
manifest_line=$(grep -n 'record_managed_interface "$iface"' <<< "$create_body" | cut -d: -f1)
start_line=$(grep -n 'start_interface_impl "$iface"' <<< "$create_body" | cut -d: -f1)
reconcile_create_line=$(grep -n 'if ! reconcile_impl 1' <<< "$create_body" | cut -d: -f1)
[[ -n "$config_write_line" && -n "$manifest_line" && -n "$start_line" && -n "$reconcile_create_line" ]] || fail "interface creation transaction stages missing"
(( config_write_line < manifest_line && manifest_line < start_line && start_line < reconcile_create_line )) || fail "interface ownership is recorded before atomic config creation or resources start too early"
grep -Fq '接口启动失败且无法确认接口已停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "partial interface startup failure may delete files while interface remains active"
grep -Fq 'cleanup_new_interface_state "$iface"' <<< "$create_body" || fail "interface creation does not centralize ownership-safe cleanup"
grep -Fq '新接口无法安全停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "failed interface creation may delete files while interface remains active"
grep -Fq 'atomic_write_str "$mf" "{}"' <<< "$create_body" || fail "interface mapping is not atomically initialized"
grep -Fq 'list_managed_interfaces' <<< "$uninstall_body" || fail "uninstall does not use ownership inventory"
grep -Fq 'stop_managed_interface' <<< "$uninstall_body" || fail "uninstall does not stop owned interfaces first"
uninstall_stop_line=$(grep -n 'stop_managed_interface "$iface"' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_nft_preflight_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_iptables_preflight_line=$(grep -n 'legacy_iptables_cleanup_preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_persistence_preflight_line=$(grep -n 'cleanup_legacy_iptables_persistence "" preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_systemd_preflight_line=$(grep -n 'persistence_unit_owned "$SVC_FILE" service' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$uninstall_stop_line" && -n "$uninstall_nft_preflight_line" && -n "$uninstall_iptables_preflight_line" && -n "$uninstall_persistence_preflight_line" && -n "$uninstall_systemd_preflight_line" ]] || fail "full uninstall preflight stages are incomplete"
(( uninstall_nft_preflight_line < uninstall_stop_line && uninstall_iptables_preflight_line < uninstall_stop_line && uninstall_persistence_preflight_line < uninstall_stop_line && uninstall_systemd_preflight_line < uninstall_stop_line )) || fail "uninstall stops interfaces before all resource ownership preflights"
if grep -Eq 'rm -rf "\$CONFIG_DIR"|apt-get remove|apt-get purge' <<< "$uninstall_body"; then
    fail "uninstall deletes shared WireGuard directory or shared packages"
fi
grep -Fq 'SYSCTL_FILE' <<< "$uninstall_body" || fail "uninstall does not remove its owned sysctl drop-in"
persistence_uninstall=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
grep -Fq 'systemctl disable "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall leaves an enabled systemd service symlink"
grep -Fq 'systemctl is-active --quiet "$timer_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify timer is stopped"
grep -Fq 'systemctl is-enabled --quiet "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify service is disabled"

# Mock systemd to prove a never-installed unit is harmless and an active unit
# that refuses to stop prevents deletion of the service files.
(
    mock_mode=missing
    mock_rm_called=0
    mock_calls=()
    systemctl() {
        mock_calls+=("$*")
        case "$1" in
            stop|disable)
                [ "$mock_mode" != missing ] || return 1
                if [ "$mock_mode" = active ] && [ "$1" = stop ] && [ "$2" = wg-subnet-reconcile.timer ]; then return 1; fi
                return 0 ;;
            is-active)
                [ "$mock_mode" = active ] && [ "$3" = wg-subnet-reconcile.timer ] ;;
            is-enabled) return 1 ;;
            daemon-reload) return 0 ;;
            *) return 0 ;;
        esac
    }
    rm() { mock_rm_called=1; return 0; }
    ok() { :; }
    err() { :; }
    # A never-installed unit returns errors from stop/disable but is not active/enabled.
    if ! uninstall_persistence_service; then
        printf 'missing-unit cleanup failed; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    mock_mode=active
    mock_rm_called=0
    if uninstall_persistence_service; then
        printf 'active-unit cleanup unexpectedly succeeded; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    [ "$mock_rm_called" -eq 0 ] || { printf 'systemd files removed while timer active\\n' >&2; exit 1; }
) || fail "systemd uninstall does not safely handle missing/active units"
pass "systemd uninstall handles absent units and refuses active-unit cleanup"
grep -Fq 'uninstall_persistence_service ||' <<< "$uninstall_body" || fail "full uninstall ignores systemd cleanup failure"
legacy_cleanup_line=$(grep -n 'remove_legacy_iptables_rules' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
nft_delete_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$legacy_cleanup_line" && -n "$nft_delete_line" ]] || fail "full uninstall cleanup order is incomplete"
(( legacy_cleanup_line < nft_delete_line )) || fail "nftables table is deleted before legacy migration cleanup succeeds"
pass "interface deletion ordering and scoped full uninstall"

uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$uninstall_body" || fail "uninstall may delete a user-supplied public IP pool"
grep -Fq '删除接口配置或映射失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores interface config/mapping deletion failures"
grep -Fq '删除接口客户端目录失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores client directory deletion failures"
grep -Fq '删除本脚本创建的公网 IP 池失败' <<< "$uninstall_body" || fail "uninstall ignores owned public IP pool deletion failures"
grep -Fq '删除本脚本 sysctl 配置失败' <<< "$uninstall_body" || fail "uninstall ignores owned sysctl deletion failures"
grep -Fq '删除本脚本安装文件失败' <<< "$uninstall_body" || fail "uninstall ignores installed script deletion failures"
grep -Fq '删除本脚本状态目录失败' <<< "$uninstall_body" || fail "uninstall ignores state directory deletion failures"
init_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$init_body" || fail "newly generated public IP pool ownership is not recorded"
grep -Fq '# Managed-By: wg-subnet' "$script" || fail "new WireGuard configs lack ownership marker"
install_body=$(sed -n '/^install_dependencies() {/,/^}/p' "$script")
if grep -Eq '(cron|iftop|irqbalance|iputils-ping)' <<< "$install_body"; then
    fail "installer still installs unrelated optional packages"
fi
optimize_body=$(sed -n '/^optimize_system() {/,/^}/p' "$script")
if grep -Eq '/etc/sysctl.conf|/etc/default/irqbalance|tcp_congestion_control|netdev_max_backlog' <<< "$optimize_body"; then
    fail "system optimizer still overwrites shared global tuning files"
fi
grep -Fq 'net.ipv4.ip_forward=1' <<< "$optimize_body" || fail "minimal forwarding sysctl is missing"
pass "public IP pool ownership and minimal system integration"
if grep -Eq 'add-apt-repository|backports\.list|sources\.list\.d' <<< "$install_body"; then
    fail "installer modifies global apt repository configuration"
fi
grep -Fq 'nftables wireguard-tools qrencode curl jq' <<< "$install_body" || fail "installer package set is incomplete"
pass "installer does not alter global apt repository configuration"
health_body=$(sed -n '/^health_check_impl() {/,/^}/p' "$script")
grep -Fq "type filter hook forward" <<< "$health_body" || fail "health check does not validate forward base-chain type"
grep -Fq "type filter hook input" <<< "$health_body" || fail "health check does not validate input base-chain type"
grep -Fq "type nat hook postrouting" <<< "$health_body" || fail "health check does not validate NAT base-chain type"
grep -Fq '发现旧 WAN 或非当前 WAN 的脚本托管规则' <<< "$health_body" || fail "health check does not detect stale WAN rules"
grep -Fq '发现已移除的 DNAT 或 DNS 拦截规则' <<< "$health_body" || fail "health check does not detect forbidden DNAT or DNS interception rules"
grep -Fq "printf '%s\\\\n' \"nftables transaction validation/application failed\"" "$script" && fail "reconcile failure marker contains a literal escaped newline"
grep -Fq "printf '%s\n' \"nftables transaction validation/application failed\"" "$script" || fail "reconcile failure marker write missing"
pass "nftables base-chain, stale-WAN and failure-marker health checks"

# WAN and every mapped interface must be validated before creating or mutating
# any owned nftables chain.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
wan_preflight_line=$(grep -n 'wan=$(get_wan_iface)' <<< "$reconcile_body" | cut -d: -f1)
nft_setup_line=$(grep -n 'ensure_nftables' <<< "$reconcile_body" | cut -d: -f1)
iface_preflight_line=$(grep -n 'conf_exists "$iface"' <<< "$reconcile_body" | head -n1 | cut -d: -f1)
[[ -n "$wan_preflight_line" && -n "$nft_setup_line" && -n "$iface_preflight_line" ]] || fail "nftables reconcile preflight missing"
(( wan_preflight_line < nft_setup_line && iface_preflight_line < nft_setup_line )) || fail "nftables mutation can occur before WAN/interface preflight"
pass "WAN and mapped-interface preflight precedes nftables setup"

legacy_block=$(sed -n '/^remove_legacy_iptables_rules() {/,/^}/p' "$script")
[[ -n "$legacy_block" ]] || fail "legacy compatibility cleanup function missing"
grep -Fq 'legacy_iptables_chain_is_owned "" WG_FORWARD' <<< "$legacy_block" || fail "legacy FORWARD chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_SNAT' <<< "$legacy_block" || fail "legacy SNAT chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_DNAT' <<< "$legacy_block" || fail "legacy DNAT chain ownership is not verified"
grep -Fq 'iptables -D FORWARD -j WG_FORWARD' <<< "$legacy_block" || fail "legacy owned FORWARD hook cleanup missing"
grep -Fq 'iptables -t nat -D POSTROUTING -j WG_SNAT' <<< "$legacy_block" || fail "legacy owned SNAT hook cleanup missing"
if grep -Eq 'iptables -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)|iptables -t (filter|nat) -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)' <<< "$legacy_block"; then
    fail "legacy migration cleanup flushes a built-in chain"
fi
pass "legacy migration removes only script-owned iptables chains"

# Ambiguous same-name chains are not proof of ownership: leave the
# persisted firewall file byte-for-byte intact and fail closed.
ambiguous_rules_file=$(mktemp)
cat > "$ambiguous_rules_file" <<'EOF'
*filter
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -p tcp --dport 22 -j ACCEPT
COMMIT
EOF
ambiguous_before=$(cat "$ambiguous_rules_file")
if cleanup_legacy_iptables_persistence "$ambiguous_rules_file"; then
    fail "ambiguous legacy chain was treated as script-owned"
fi
[[ "$(cat "$ambiguous_rules_file")" == "$ambiguous_before" ]] || fail "ambiguous legacy rules file was modified"
rm -f "$ambiguous_rules_file"
pass "legacy persistence cleanup fails closed for ambiguous shared chain names"

legacy_rules_file=$(mktemp)
cat > "$legacy_rules_file" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -i wg0 -o eth0 -j ACCEPT
-A FORWARD -j OTHER_SERVICE
COMMIT
*nat
:POSTROUTING ACCEPT [0:0]
:WG_SNAT - [0:0]
:WG_DNAT - [0:0]
-A POSTROUTING -j WG_SNAT
-A PREROUTING -j WG_DNAT
-A WG_SNAT -s 192.168.88.2 -o eth0 -j SNAT --to-source 8.8.8.8
-A WG_DNAT -d 8.8.8.8 -j DNAT --to-destination 192.168.88.2
COMMIT
EOF
cleanup_legacy_iptables_persistence "$legacy_rules_file" || fail "legacy iptables persistence cleanup failed"
grep -Fq -- '-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT' "$legacy_rules_file" || fail "unowned INPUT rule was removed"
grep -Fq -- '-A FORWARD -j OTHER_SERVICE' "$legacy_rules_file" || fail "unrelated FORWARD rule was removed"
if grep -Eq '^:WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain declarations remain in persisted rules"
fi
if grep -Eq '^-A WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain rules remain in persisted rules"
fi
if grep -Eq '^-A (POSTROUTING -j WG_SNAT|FORWARD -j WG_FORWARD|PREROUTING -j WG_DNAT)$' "$legacy_rules_file"; then
    fail "script-owned legacy hooks remain in persisted rules"
fi
rm -f "$legacy_rules_file"
pass "legacy persistence cleanup preserves unrelated firewall rules"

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
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "server-reserved public IP was assigned to a downstream device"; fi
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

# Integrated multi-interface/multi-peer regression: every downstream device
# receives a unique SNAT address and DNS remains ordinary full-tunnel traffic.
integration_config=$(mktemp -d)
integration_pool=$(mktemp)
integration_reserved=$(mktemp)
cat > "$integration_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.21.0.1/24
ListenPort = 51830
[Peer]
AllowedIPs = 192.168.88.0/24, 10.21.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.21.0.3/32
EOF
cat > "$integration_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.22.0.1/24
ListenPort = 51831
[Peer]
AllowedIPs = 192.168.99.0/24, 10.22.0.2/32
EOF
printf '%s\n' 8.8.8.8 1.1.1.1 9.9.9.9 4.4.4.4 5.5.5.5 > "$integration_pool"
printf '%s\n' 8.8.8.8 > "$integration_reserved"
printf '%s\n' '{"192.168.88.2":"4.4.4.4","192.168.88.3":"9.9.9.9","192.168.89.2":"5.5.5.5"}' > "$integration_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$integration_config/route_mappings_wg1.json"
validate_public_ip_state "$integration_config" "$integration_pool" "$integration_reserved" || fail "integrated multi-interface public IP validation failed"
integration_batch=$(mktemp)
build_nft_batch "$integration_batch" eth0 "$integration_config" || fail "integrated multi-interface nftables batch failed"
[[ "$(grep -c 'snat to' "$integration_batch")" -eq 4 ]] || fail "integrated ruleset does not contain four independent SNAT mappings"
for iface in wg0 wg1; do
    grep -Fq "iifname \"$iface\" oifname \"eth0\" accept" "$integration_batch" || fail "missing full-tunnel forwarding for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" ct state established,related accept" "$integration_batch" || fail "missing conntrack return for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" drop" "$integration_batch" || fail "missing unsolicited WAN ingress drop for $iface"
done
if grep -Eiq 'dnat|redirect|dport 53|sport 53|flush ruleset' "$integration_batch"; then
    fail "integrated ruleset contains DNAT, DNS interception or global flush"
fi
rm -f "$integration_batch" "$integration_pool" "$integration_reserved"
rm -rf "$integration_config"
pass "integrated multi-interface, multi-peer, per-device SNAT and DNS full-tunnel regression"

# Exercise mapping state transitions on disk and verify each generated ruleset.
mapping_fixture=$(mktemp -d)
mapping_pool=$(mktemp)
mapping_reserved=$(mktemp)
cat > "$mapping_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.31.0.1/24
ListenPort = 51840
[Peer]
AllowedIPs = 192.168.88.0/24, 10.31.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.31.0.3/32
EOF
printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$mapping_pool"
printf '%s\n' 4.4.4.4 > "$mapping_reserved"
mapping_file_path="$mapping_fixture/route_mappings_wg0.json"
printf '%s\n' '{"192.168.88.2":"5.5.5.5"}' > "$mapping_file_path"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "initial mapping state rejected"
mapping_batch=$(mktemp)
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "initial mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "initial mapping should produce one SNAT rule"

atomic_jq "$mapping_file_path" --arg k "192.168.89.2" --arg v "6.6.6.6" '.[$k] = $v' || fail "adding second Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "two-Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "two-Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 2 ]] || fail "adding mapping did not create exactly two SNAT rules"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "new Peer mapping missing from generated rules"

atomic_jq "$mapping_file_path" --arg k "192.168.88.2" 'del(.[$k])' || fail "deleting first Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "remaining Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "remaining Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "deleting mapping did not remove exactly one SNAT rule"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "unmodified Peer mapping was not preserved"
if grep -Fq '192.168.88.2' "$mapping_batch"; then fail "deleted Peer mapping remains in generated rules"; fi

rm -f "$mapping_batch" "$mapping_pool" "$mapping_reserved"
rm -rf "$mapping_fixture"
pass "same-interface multi-Peer mapping add/delete rebuild consistency"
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

# The route-client flow must pass its selected interface to the tunnel-IP guard.
grep -Fq 'assert_tunnel_ip_available "$client_ip" "$iface" || return 1' "$script" || \
    fail "route-client tunnel IP guard omits the selected interface argument"
pass "route-client tunnel IP guard receives the selected interface under set -u"

# Used public IP enumeration must work under set -u and accept an isolated
# config root, otherwise allocated addresses can be offered again.
printf '%s\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
mapfile -t used_public < <(_list_used_public_ips "$tmp_config")
[[ "${#used_public[@]}" -eq 1 && "${used_public[0]}" == "1.1.1.1" ]] || \
    fail "used public IP lookup failed under strict unset-variable handling"
pass "used public IP lookup honors config root under set -u"


# An unavailable WAN must abort reconcile before even creating owned nftables chains.
wanless_config=$CONFIG_DIR
wanless_state=$STATE_DIR
mock_nft_invocations=0
mock_ensure_invocations=0
validate_public_ip_state() { return 0; }
get_wan_iface() { return 0; }
ensure_nftables() { mock_ensure_invocations=$((mock_ensure_invocations + 1)); return 0; }
nft() { mock_nft_invocations=$((mock_nft_invocations + 1)); return 0; }
if reconcile_impl 1; then fail "reconcile succeeded without a WAN interface"; fi
[[ "$mock_ensure_invocations" -eq 0 ]] || fail "WAN-less reconcile initialized or mutated nftables"
[[ "$mock_nft_invocations" -eq 0 ]] || fail "WAN-less reconcile invoked nft"
unset -f validate_public_ip_state get_wan_iface ensure_nftables nft
pass "WAN-unavailable reconcile exits before nftables mutation"
table ip wg_subnet {\n chain forward {\n  type filter hook forward priority filter; policy accept;\n }\n}'
valid_input_dump=# The interactive menu uses 0 as the sole exit selection; feature numbers stay 1-16.
grep -Fq '0) 退出' "$script" || fail "menu does not expose 0 as exit"
grep -Fq '选择 [0-16]:' "$script" || fail "menu input prompt does not advertise 0-16"
grep -Fq '0)  info "再见"; exit 0 ;;' "$script" || fail "menu option 0 does not exit cleanly"
if grep -Fq '17) 退出' "$script" || grep -Fq '17) info "再见"' "$script"; then
    fail "legacy menu exit option 17 remains"
fi
pass "interactive menu exits with option 0 and preserves feature numbering"
# Client QR generation is retained as a PNG artifact, but never rendered in the terminal.
grep -Fq 'qrencode -o "${cfile%.conf}.png" < "$cfile"' "$script" || fail "client QR PNG generation is missing"
if grep -Fq 'qrencode -t ansiutf8' "$script"; then fail "client QR is still rendered in the terminal"; fi
pass "client QR is generated to PNG without terminal display"
# Ensure helper functions are loaded before exercising their failure paths.
type atomic_jq >/dev/null 2>&1 || fail "atomic_jq function was not loaded"
type atomic_write_str >/dev/null 2>&1 || fail "atomic_write_str function was not loaded"

# Persistence unit ownership accepts marked and exact legacy v8.2 units only.
unit_fixture=$(mktemp -d)
printf '%s\n' '# Managed-By: wg-subnet' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/managed.service"
persistence_unit_owned "$unit_fixture/managed.service" service || fail "managed service unit rejected"
if persistence_unit_owned "$unit_fixture/managed.service" timer; then
    fail "marked service unit accepted as a timer"
fi
printf '%s\n' '[Unit]' 'Description=WireGuard Subnet reconcile (native nftables rules)' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/legacy.service"
persistence_unit_owned "$unit_fixture/legacy.service" service || fail "legacy service unit rejected"
printf '%s\n' '[Unit]' 'Description=Unrelated service' '[Service]' 'ExecStart=/usr/bin/true' > "$unit_fixture/foreign.service"
if persistence_unit_owned "$unit_fixture/foreign.service" service; then fail "foreign service unit treated as script-owned"; fi
printf '%s\n' '[Unit]' 'Description=Periodic WireGuard Subnet reconcile' '[Timer]' "Unit=${SVC_NAME}.service" > "$unit_fixture/legacy.timer"
persistence_unit_owned "$unit_fixture/legacy.timer" timer || fail "legacy timer unit rejected"
if persistence_unit_owned "$unit_fixture/legacy.timer" service; then fail "timer unit accepted as service"; fi
rm -rf "$unit_fixture"
pass "systemd unit ownership accepts managed/legacy units and rejects foreign units"

install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
line_number() { grep -nF "$1" <<< "$2" | head -n1 | cut -d: -f1; }
stop_timer_line=$(line_number 'systemctl stop "$SVC_NAME.timer"' "$install_service_body")
disable_timer_line=$(line_number 'systemctl disable "$SVC_NAME.timer"' "$install_service_body")
start_reconcile_line=$(line_number 'systemctl start "$SVC_NAME.service"' "$install_service_body")
enable_timer_line=$(line_number 'systemctl enable "$SVC_NAME.timer"' "$install_service_body")
restart_timer_line=$(line_number 'systemctl restart "$SVC_NAME.timer"' "$install_service_body")
[[ -n "$stop_timer_line" && -n "$disable_timer_line" && -n "$start_reconcile_line" && -n "$enable_timer_line" && -n "$restart_timer_line" ]] || fail "persistence lifecycle steps missing"
(( stop_timer_line < disable_timer_line && disable_timer_line < start_reconcile_line && start_reconcile_line < enable_timer_line && enable_timer_line < restart_timer_line )) || fail "timer enabled before successful first reconcile"
uninstall_service_body=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
ownership_preflight_line=$(line_number 'persistence_unit_owned "$SVC_FILE" service' "$uninstall_service_body")
stop_uninstall_line=$(line_number 'systemctl stop "$timer_unit"' "$uninstall_service_body")
[[ -n "$ownership_preflight_line" && -n "$stop_uninstall_line" ]] && (( ownership_preflight_line < stop_uninstall_line )) || fail "service removal mutates units before ownership preflight"
pass "persistence update and removal ordering is fail-closed"

# Fresh-install regression: with no persisted pool, initialization must finish
# before persistence installation can trigger the first reconcile.
install_order_fixture=$(mktemp -d)
install_order_pool="$install_order_fixture/public_ips.txt"
install_order_reserved="$install_order_fixture/reserved_ip"
install_order_events="$install_order_fixture/events"
apt-get() { :; }
optimize_system() { printf '%s\n' optimize >> "$install_order_events"; }
install_self() { printf '%s\n' self >> "$install_order_events"; }
init_resources() {
    [[ ! -e "$install_order_pool" && ! -e "$install_order_reserved" ]] || return 1
    printf '%s\n' '198.51.100.10' > "$install_order_pool"
    printf '%s\n' '198.51.100.10' > "$install_order_reserved"
    printf '%s\n' init >> "$install_order_events"
}
install_persistence_service() {
    [[ -s "$install_order_pool" && -s "$install_order_reserved" ]] || return 1
    printf '%s\n' reconcile >> "$install_order_events"
}
install_dependencies || fail "fresh install failed with an initially absent SNAT pool"
[[ "$(paste -sd, "$install_order_events")" == "optimize,self,init,reconcile" ]] || \
    fail "first reconcile ran before public IP pool/reserved address initialization"
unset -f apt-get optimize_system install_self init_resources install_persistence_service
rm -rf "$install_order_fixture"
pass "fresh install initializes SNAT pool and reserved address before first reconcile"

# Atomic replacement failures must preserve the original file and clean temp files.
atomic_fixture=$(mktemp -d)
atomic_file="$atomic_fixture/state.json"
printf '%s\n' '{"before":"preserved"}' > "$atomic_file"
mv() { return 1; }
if atomic_jq "$atomic_file" --arg value "after" '.state = $value'; then
    fail "atomic_jq reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_jq damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_jq left a temporary file after rename failure"; fi
if atomic_write_str "$atomic_file" '{"changed":"no"}'; then
    fail "atomic_write_stdin reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_write_stdin damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_write_stdin left a temporary file after rename failure"; fi
unset -f mv
rm -rf "$atomic_fixture"
pass "atomic JSON and text write failures preserve original files and clean temporary files"

# Ownership checks must prevent delete operations from touching unrelated
# WireGuard configurations while retaining manifest and legacy-map discovery.
ownership_config=$(mktemp -d)
ownership_state=$(mktemp -d)
cat > "$ownership_config/wgowned.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.40.0.1/24
EOF
cat > "$ownership_config/wgunowned.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24
EOF
printf '%s\n' '{}' > "$ownership_config/route_mappings_wglegacy.json"
printf '%s\n' 'wgmanifest' > "$ownership_state/managed_interfaces"
is_managed_interface wgowned "$ownership_config" "$ownership_state" || fail "marked interface not recognized as managed"
is_managed_interface wglegacy "$ownership_config" "$ownership_state" || fail "legacy mapping interface not recognized as managed"
is_managed_interface wgmanifest "$ownership_config" "$ownership_state" || fail "manifest interface not recognized as managed"
if is_managed_interface wgunowned "$ownership_config" "$ownership_state"; then
    fail "unowned WireGuard config incorrectly recognized as managed"
fi
rm -rf "$ownership_config" "$ownership_state"
pass "destructive interface operations enforce script ownership"
# Keep unit tests independent of privileged system log paths.
err() { :; }
warn() { :; }

validate_ip 192.0.2.1 || fail "canonical IPv4 rejected"
if validate_ip 192.000.2.1; then fail "leading-zero IPv4 accepted"; fi
if validate_ip 192.0.2.999; then fail "out-of-range IPv4 accepted"; fi
if validate_ip 192.0.2.123456; then fail "oversized IPv4 octet accepted"; fi
if validate_ip "10..10.1.1"; then fail "empty IPv4 octet accepted"; fi
if validate_ip "10.10.1.1.1"; then fail "extra IPv4 octet accepted"; fi
pass "strict IPv4 octet validation"

# DNS is configurable but remains ordinary full-tunnel traffic (no DNS NAT).
validate_dns_servers "8.8.8.8, 1.1.1.1" || fail "valid DNS resolver list rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "8.8.8.8, 1.1.1.1" ]] || fail "DNS resolver normalization failed"
validate_dns_servers "9.9.9.9" || fail "single custom DNS resolver rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "9.9.9.9" ]] || fail "single DNS resolver was not preserved"
if validate_dns_servers "8.8.8.8,not-an-ip"; then fail "invalid DNS resolver accepted"; fi
if validate_dns_servers "0.0.0.0"; then fail "unspecified DNS resolver accepted"; fi
for bad_dns in "127.0.0.1" "169.254.1.1" "224.0.0.1" "255.255.255.255"; do
    if validate_dns_servers "$bad_dns"; then fail "unusable special DNS resolver accepted: $bad_dns"; fi
done
validate_dns_servers "10.0.0.53,192.168.1.1" || fail "private routed DNS resolvers rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "10.0.0.53, 192.168.1.1" ]] || fail "private DNS resolver list was not preserved"
if validate_dns_servers "8.8.8.8,1.1.1.1,9.9.9.9,4.2.2.2,4.2.2.1"; then fail "more than four DNS resolvers accepted"; fi
grep -Fq 'DNS = ${dns_servers}' "$script" || fail "generated client profile does not use selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$script" || fail "client profile is not full tunnel"
pass "custom DNS resolver validation and full-tunnel profile generation"


# Generate an isolated multi-interface nftables ruleset.
tmp_config=$(mktemp -d)
trap 'rm -rf "$tmp_config"' EXIT
cat > "$tmp_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.11.0.1/24
ListenPort = 51820

[Peer]
AllowedIPs = 192.168.88.0/24, 10.11.0.2/32
EOF
cat > "$tmp_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.12.0.1/24
ListenPort = 51821

[Peer]
AllowedIPs = 192.168.99.0/24, 10.12.0.2/32
EOF
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg1.json"
nft_batch=$(mktemp)
build_nft_batch "$nft_batch" eth0 "$tmp_config" || fail "nftables batch generation failed"

grep -Fq 'flush chain ip wg_subnet forward' "$nft_batch" || fail "owned forward chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet input' "$nft_batch" || fail "owned input chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet postrouting' "$nft_batch" || fail "owned NAT chain is not transactionally flushed"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$nft_batch" || fail "wg0 outbound forwarding rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" ct state established,related accept' "$nft_batch" || fail "wg0 stateful return rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" drop' "$nft_batch" || fail "wg0 unsolicited WAN ingress drop missing"
grep -Fq 'iifname "eth0" udp dport 51820 accept' "$nft_batch" || fail "wg0 scoped UDP input rule missing"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$nft_batch" || fail "wg0 downstream SNAT mapping missing"
grep -Fq 'iifname "wg1" ip saddr 192.168.99.2 oifname "eth0" snat to 1.1.1.1' "$nft_batch" || fail "wg1 independent SNAT mapping missing"
if grep -Eq 'dnat|prerouting|flush ruleset' "$nft_batch"; then fail "DNAT or global ruleset flush found in nftables batch"; fi
nft_batch_wan2=$(mktemp)
build_nft_batch "$nft_batch_wan2" eth1 "$tmp_config" || fail "WAN-switch nftables batch generation failed"
grep -Fq 'oifname "eth1"' "$nft_batch_wan2" || fail "WAN switch did not update output-interface rules"
if grep -Fq 'oifname "eth0"' "$nft_batch_wan2"; then fail "stale WAN interface remains after rebuild"; fi
rm -f "$nft_batch" "$nft_batch_wan2"
pass "native nftables multi-interface routing, SNAT, INPUT and WAN-switch rules"

if validate_nft_ifname 'eth0; flush ruleset'; then fail "nftables interface injection accepted"; fi
validate_nft_ifname eth0 || fail "valid WAN interface rejected"
pass "nftables interface-name validation"

# nft -c validates first; nft -f is the single transactional apply operation.
mock_nft_calls=()
nft() {
    mock_nft_calls+=("$*")
    if [[ "$1" == "-f" ]]; then return 1; fi
    return 0
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "failed nftables apply reported success"; fi
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "nftables apply did not use exactly check+transaction calls"
[[ "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nftables syntax check did not run first"
[[ "${mock_nft_calls[1]}" == "-f $mock_batch" ]] || fail "nftables transaction apply missing"
unset -f nft
rm -f "$mock_batch"
pass "nftables transaction precheck and failure propagation"

# A same-named nftables table is not sufficient proof of ownership. Refuse
# to reconcile or uninstall when it contains an unmanaged chain/rule.
ownership_fixture=$(mktemp -d)
cat > "$ownership_fixture/table.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "wg0" oifname "eth0" accept comment "wg-subnet-managed"
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-chain.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
 chain shared {
  type filter hook input priority filter; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-rule.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  tcp dport 22 accept
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
mock_nft_table="$ownership_fixture/table.txt"
mock_nft_foreign_chain=0
mock_nft_foreign_rule=0
nft() {
    case "$1 $2 $3" in
        "list table ip")
            if [ "$mock_nft_foreign_chain" = 1 ]; then cat "$ownership_fixture/foreign-chain.txt"
            elif [ "$mock_nft_foreign_rule" = 1 ]; then cat "$ownership_fixture/foreign-rule.txt"
            else cat "$mock_nft_table"; fi ;;
        "list chain ip")
            local chain="${5:-}"
            local file="$mock_nft_table"
            [ "$mock_nft_foreign_chain" = 1 ] && file="$ownership_fixture/foreign-chain.txt"
            [ "$mock_nft_foreign_rule" = 1 ] && file="$ownership_fixture/foreign-rule.txt"
            awk -v wanted="$chain" '
                $1 == "chain" && $2 == wanted { printing = 1 }
                printing { print }
                printing && /^ *}/ { exit }
            ' "$file"
            grep -q "chain $chain" "$file" ;;
        *) return 1 ;;
    esac
}
# Keep nft output out of grep -q pipelines: with pipefail, an early grep exit
# can turn a valid base-chain match into a false negative via SIGPIPE.
if awk '/nft list chain/ && index($0, "| grep -Fq") { found = 1 } END { exit !found }' "$script"; then
    fail "nft base-chain validation still uses a grep -q pipeline"
fi
nft_table_ownership_valid || fail "script-owned nftables table rejected"
mock_nft_foreign_chain=1
if nft_table_ownership_valid; then fail "foreign nftables chain was treated as script-owned"; fi
mock_nft_foreign_chain=0
mock_nft_foreign_rule=1
if nft_table_ownership_valid; then fail "unmanaged nftables rule was treated as script-owned"; fi
unset -f nft
rm -rf "$ownership_fixture"
pass "nftables table, chain and rule ownership fail-closed checks"

ensure_nftables_body=$(sed -n '/^ensure_nftables() {/,/^}/p' "$script")
ensure_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$ensure_nftables_body" | head -n1 | cut -d: -f1)
ensure_create_table_line=$(grep -n 'nft add table ip wg_subnet' <<< "$ensure_nftables_body" | cut -d: -f1)
[[ -n "$ensure_ownership_line" && -n "$ensure_create_table_line" ]] || fail "nftables initialization ownership preflight missing"
(( ensure_ownership_line < ensure_create_table_line )) || fail "nftables table mutation occurs before ownership preflight"
uninstall_nft_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
uninstall_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_nft_body" | head -n1 | cut -d: -f1)
uninstall_delete_table_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_nft_body" | cut -d: -f1)
[[ -n "$uninstall_ownership_line" && -n "$uninstall_delete_table_line" ]] || fail "nftables uninstall ownership preflight missing"
(( uninstall_ownership_line < uninstall_delete_table_line )) || fail "nftables table deletion occurs before ownership preflight"



# Repeated WAN transitions must always render a complete replacement batch.
for transition_wan in eth1 eth0 eth1; do
    transition_batch=$(mktemp)
    build_nft_batch "$transition_batch" "$transition_wan" "$tmp_config" || fail "WAN transition batch failed for $transition_wan"
    grep -Fq "oifname \"$transition_wan\"" "$transition_batch" || fail "WAN transition omitted active interface $transition_wan"
    if grep -Fq 'oifname "eth0"' "$transition_batch" && [ "$transition_wan" != eth0 ]; then
        fail "stale eth0 rule survived transition to $transition_wan"
    fi
    if grep -Fq 'oifname "eth1"' "$transition_batch" && [ "$transition_wan" != eth1 ]; then
        fail "stale eth1 rule survived transition to $transition_wan"
    fi
    rm -f "$transition_batch"
done
pass "repeated WAN eth0/eth1 transitions produce no stale-interface rules"

# Removing one interface's mapping must leave the other interface's rules intact.
delete_fixture=$(mktemp -d)
cp "$tmp_config/wg0.conf" "$tmp_config/wg1.conf" "$delete_fixture/"
cp "$tmp_config/route_mappings_wg0.json" "$tmp_config/route_mappings_wg1.json" "$delete_fixture/"
rm -f "$delete_fixture/route_mappings_wg1.json"
delete_batch=$(mktemp)
build_nft_batch "$delete_batch" eth0 "$delete_fixture" || fail "remaining-interface batch failed after mapping removal"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$delete_batch" || fail "removing wg1 also removed wg0 forwarding"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$delete_batch" || fail "removing wg1 also removed wg0 SNAT"
if grep -Fq 'wg1' "$delete_batch" || grep -Fq '192.168.99.2' "$delete_batch"; then
    fail "deleted wg1 mapping remains in the replacement batch"
fi
rm -rf "$delete_fixture"
rm -f "$delete_batch"
pass "interface removal rebuild preserves unaffected interface rules"

# Model nft's all-or-nothing transaction contract: a failed -f must not
# mutate the previously active ruleset; a failed -c must not submit -f.
mock_active_ruleset='previous-ruleset:wg0+wg1'
mock_nft_calls=()
mock_check_fail=0
nft() {
    mock_nft_calls+=("$*")
    case "$1" in
        -c)
            [ "$mock_check_fail" -eq 0 ] || return 1
            return 0 ;;
        -f)
            return 1 ;;
    esac
    return 1
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "transaction failure was reported as success"; fi
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft transaction changed the modeled active ruleset"
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "failed nft transaction did not perform check then apply"
mock_nft_calls=()
mock_check_fail=1
if apply_nft_batch "$mock_batch"; then fail "nft syntax-check failure was reported as success"; fi
[[ "${#mock_nft_calls[@]}" -eq 1 && "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nft apply ran after syntax-check failure"
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft precheck changed the modeled active ruleset"
unset -f nft
rm -f "$mock_batch"
pass "nft transaction and precheck failures preserve the prior active ruleset"

grep -Fq 'local deps=(wg wg-quick nft' "$script" || fail "nftables is not a required runtime dependency"
grep -Fq 'nftables wireguard-tools qrencode curl jq' "$script" || fail "nftables package set is incomplete"
if grep -Eq 'iptables-save|iptables-persistent|netfilter-persistent|IPTABLES_RULES' "$script"; then
    fail "legacy iptables persistence remains active"
fi
if grep -Fq 'flush ruleset' "$script"; then fail "global nftables ruleset flush is forbidden"; fi
grep -Fq 'nft delete table ip wg_subnet' "$script" || fail "owned IPv4 nftables table uninstall missing"
grep -Fq 'WantedBy=multi-user.target' "$script" || fail "boot-time nftables restore service is not enabled"
install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
for required_cmd in 'systemctl daemon-reload' 'systemctl enable "$SVC_NAME.service"' 'systemctl enable "$SVC_NAME.timer"' 'systemctl start "$SVC_NAME.service"' 'systemctl restart "$SVC_NAME.timer"'; do
    grep -Fq "$required_cmd" <<< "$install_service_body" || fail "systemd installer command missing: $required_cmd"
done
if grep -Fq '|| true' <<< "$install_service_body"; then
    fail "systemd install masks a critical service/timer failure"
fi
pass "nftables-only dependency, scoped cleanup and boot restore"

if awk '
    /^(remove_legacy_iptables_rules|legacy_iptables_cleanup_preflight)\(\) \{/ { inside = 1 }
    inside && /^}/ { inside = 0; next }
    /^[[:space:]]*(iptables|command -v iptables)[[:space:]]/ && !inside { bad = 1 }
    END { exit bad }
' "$script"; then
    :
else
    fail "iptables commands exist outside the one-time legacy migration cleanup"
fi
restart_body=$(sed -n '/^restart_interface_impl() {/,/^}/p' "$script")
grep -Fq '接口已启动，但 nftables 规则同步失败' <<< "$restart_body" || fail "restart reports success when nftables reconcile fails"
delete_iface_body=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
grep -Fq 'nftables 规则同步失败' <<< "$delete_iface_body" || fail "interface deletion hides nftables reconcile failure"
pass "native nftables backend is exclusive outside legacy cleanup and lifecycle errors are surfaced"

# Ownership manifest must include managed interfaces but never claim unrelated
# WireGuard configurations in the shared /etc/wireguard directory.
owned_config=$(mktemp -d)
owned_state=$(mktemp -d)
record_managed_interface wg0 "$owned_state" || fail "cannot record owned interface"
printf '{}' > "$owned_config/route_mappings_wg1.json"
printf '%s\n' '# Managed-By: wg-subnet' '[Interface]' > "$owned_config/wg2.conf"
printf '%s\n' '[Interface]' > "$owned_config/wg3.conf"
mapfile -t owned_ifaces < <(list_managed_interfaces "$owned_config" "$owned_state")
[[ "${#owned_ifaces[@]}" -eq 3 ]] || fail "owned interface discovery missed or overclaimed interfaces"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg0 || fail "manifest interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg1 || fail "legacy mapping interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg2 || fail "marked config interface missing"
if printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg3; then fail "unowned WireGuard config was claimed"; fi
forget_managed_interface wg0 "$owned_state" || fail "cannot forget removed interface"
if grep -Fxq wg0 "$owned_state/managed_interfaces" 2>/dev/null; then fail "removed interface remains in ownership manifest"; fi
rm -rf "$owned_config" "$owned_state"
pass "managed interface manifest and legacy ownership discovery"

mock_service_active=1
mock_link_exists=1
mock_delete_fail=0
systemctl() {
    case "$1" in
        stop) return 0 ;;
        is-active) [ "$mock_service_active" -eq 1 ] ;;
        *) return 0 ;;
    esac
}
iface_link_exists() { [ "$mock_link_exists" -eq 1 ]; }
ip() {
    if [[ "$1" == link && "$2" == delete ]]; then
        [ "$mock_delete_fail" -eq 0 ] || return 1
        mock_link_exists=0
        return 0
    fi
    return 1
}
if stop_managed_interface wg0; then fail "active systemd interface was allowed to be deleted"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "active interface device was deleted despite stop failure"
mock_service_active=0
mock_link_exists=1
stop_managed_interface wg0 || fail "inactive service with removable link was not stopped"
[[ "$mock_link_exists" -eq 0 ]] || fail "interface link remained after successful stop"
mock_link_exists=1
mock_delete_fail=1
if stop_managed_interface wg0; then fail "failed link deletion reported success"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "failed link deletion changed mocked device state"
unset -f systemctl iface_link_exists ip
iface_link_exists() { ip link show "$1" >/dev/null 2>&1; }
pass "interface stop refuses active services and propagates link deletion failures"

delete_order=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
stop_line=$(grep -n 'stop_managed_interface' <<< "$delete_order" | cut -d: -f1)
disable_line=$(grep -n 'systemctl disable "wg-quick@\${iface}"' <<< "$delete_order" | cut -d: -f1)
stage_config_line=$(grep -n 'mv "${CONFIG_DIR}/${iface}.conf" "$staged_config"' <<< "$delete_order" | cut -d: -f1)
reconcile_line=$(grep -n 'reconcile_impl 1' <<< "$delete_order" | head -n1 | cut -d: -f1)
remove_config_line=$(grep -n 'rm -f "$staged_config"' <<< "$delete_order" | tail -n1 | cut -d: -f1)
[[ -n "$stop_line" && -n "$disable_line" && -n "$stage_config_line" && -n "$reconcile_line" && -n "$remove_config_line" ]] || fail "safe interface deletion stages missing"
(( stop_line < disable_line && disable_line < stage_config_line && stage_config_line < reconcile_line && reconcile_line < remove_config_line )) || fail "interface config removed before nftables reconcile or autostart disable"
grep -Fq '无法禁用接口自启动，保留接口配置并尝试恢复接口' <<< "$delete_order" || fail "autostart disable failure is not fail-closed"
disable_failure_block=$(sed -n '/systemctl disable "wg-quick@\${iface}" .*|| {/,/^    }/p' <<< "$delete_order")
grep -Fq 'start_interface_impl "$iface"' <<< "$disable_failure_block" || fail "interface is not restarted when autostart disable fails"
grep -Fq '恢复接口配置失败' <<< "$delete_order" || fail "failed nftables reconcile does not restore staged interface config"
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
create_body=$(sed -n '/^create_interface_impl() {/,/^}/p' "$script")
grep -Fq 'while true; do' <<< "$create_body" || fail "server tunnel IP prompt does not allow retry after invalid input"
grep -Fq '创建阶段: 启动 WireGuard 接口' <<< "$create_body" || fail "interface startup stage timing marker missing"
grep -Fq '创建阶段: 同步 nftables 规则' <<< "$create_body" || fail "nftables reconcile stage timing marker missing"
start_impl=$(sed -n '/^start_interface_impl() {/,/^}/p' "$script")
grep -Fq 'systemd start' <<< "$start_impl" || fail "systemd start timing marker missing"
grep -Fq 'wg-quick up' <<< "$start_impl" || fail "wg-quick fallback timing marker missing"
config_write_line=$(grep -n 'cat > "$config_tmp"' <<< "$create_body" | cut -d: -f1)
manifest_line=$(grep -n 'record_managed_interface "$iface"' <<< "$create_body" | cut -d: -f1)
start_line=$(grep -n 'start_interface_impl "$iface"' <<< "$create_body" | cut -d: -f1)
reconcile_create_line=$(grep -n 'if ! reconcile_impl 1' <<< "$create_body" | cut -d: -f1)
[[ -n "$config_write_line" && -n "$manifest_line" && -n "$start_line" && -n "$reconcile_create_line" ]] || fail "interface creation transaction stages missing"
(( config_write_line < manifest_line && manifest_line < start_line && start_line < reconcile_create_line )) || fail "interface ownership is recorded before atomic config creation or resources start too early"
grep -Fq '接口启动失败且无法确认接口已停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "partial interface startup failure may delete files while interface remains active"
grep -Fq 'cleanup_new_interface_state "$iface"' <<< "$create_body" || fail "interface creation does not centralize ownership-safe cleanup"
grep -Fq '新接口无法安全停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "failed interface creation may delete files while interface remains active"
grep -Fq 'atomic_write_str "$mf" "{}"' <<< "$create_body" || fail "interface mapping is not atomically initialized"
grep -Fq 'list_managed_interfaces' <<< "$uninstall_body" || fail "uninstall does not use ownership inventory"
grep -Fq 'stop_managed_interface' <<< "$uninstall_body" || fail "uninstall does not stop owned interfaces first"
uninstall_stop_line=$(grep -n 'stop_managed_interface "$iface"' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_nft_preflight_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_iptables_preflight_line=$(grep -n 'legacy_iptables_cleanup_preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_persistence_preflight_line=$(grep -n 'cleanup_legacy_iptables_persistence "" preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_systemd_preflight_line=$(grep -n 'persistence_unit_owned "$SVC_FILE" service' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$uninstall_stop_line" && -n "$uninstall_nft_preflight_line" && -n "$uninstall_iptables_preflight_line" && -n "$uninstall_persistence_preflight_line" && -n "$uninstall_systemd_preflight_line" ]] || fail "full uninstall preflight stages are incomplete"
(( uninstall_nft_preflight_line < uninstall_stop_line && uninstall_iptables_preflight_line < uninstall_stop_line && uninstall_persistence_preflight_line < uninstall_stop_line && uninstall_systemd_preflight_line < uninstall_stop_line )) || fail "uninstall stops interfaces before all resource ownership preflights"
if grep -Eq 'rm -rf "\$CONFIG_DIR"|apt-get remove|apt-get purge' <<< "$uninstall_body"; then
    fail "uninstall deletes shared WireGuard directory or shared packages"
fi
grep -Fq 'SYSCTL_FILE' <<< "$uninstall_body" || fail "uninstall does not remove its owned sysctl drop-in"
persistence_uninstall=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
grep -Fq 'systemctl disable "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall leaves an enabled systemd service symlink"
grep -Fq 'systemctl is-active --quiet "$timer_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify timer is stopped"
grep -Fq 'systemctl is-enabled --quiet "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify service is disabled"

# Mock systemd to prove a never-installed unit is harmless and an active unit
# that refuses to stop prevents deletion of the service files.
(
    mock_mode=missing
    mock_rm_called=0
    mock_calls=()
    systemctl() {
        mock_calls+=("$*")
        case "$1" in
            stop|disable)
                [ "$mock_mode" != missing ] || return 1
                if [ "$mock_mode" = active ] && [ "$1" = stop ] && [ "$2" = wg-subnet-reconcile.timer ]; then return 1; fi
                return 0 ;;
            is-active)
                [ "$mock_mode" = active ] && [ "$3" = wg-subnet-reconcile.timer ] ;;
            is-enabled) return 1 ;;
            daemon-reload) return 0 ;;
            *) return 0 ;;
        esac
    }
    rm() { mock_rm_called=1; return 0; }
    ok() { :; }
    err() { :; }
    # A never-installed unit returns errors from stop/disable but is not active/enabled.
    if ! uninstall_persistence_service; then
        printf 'missing-unit cleanup failed; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    mock_mode=active
    mock_rm_called=0
    if uninstall_persistence_service; then
        printf 'active-unit cleanup unexpectedly succeeded; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    [ "$mock_rm_called" -eq 0 ] || { printf 'systemd files removed while timer active\\n' >&2; exit 1; }
) || fail "systemd uninstall does not safely handle missing/active units"
pass "systemd uninstall handles absent units and refuses active-unit cleanup"
grep -Fq 'uninstall_persistence_service ||' <<< "$uninstall_body" || fail "full uninstall ignores systemd cleanup failure"
legacy_cleanup_line=$(grep -n 'remove_legacy_iptables_rules' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
nft_delete_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$legacy_cleanup_line" && -n "$nft_delete_line" ]] || fail "full uninstall cleanup order is incomplete"
(( legacy_cleanup_line < nft_delete_line )) || fail "nftables table is deleted before legacy migration cleanup succeeds"
pass "interface deletion ordering and scoped full uninstall"

uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$uninstall_body" || fail "uninstall may delete a user-supplied public IP pool"
grep -Fq '删除接口配置或映射失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores interface config/mapping deletion failures"
grep -Fq '删除接口客户端目录失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores client directory deletion failures"
grep -Fq '删除本脚本创建的公网 IP 池失败' <<< "$uninstall_body" || fail "uninstall ignores owned public IP pool deletion failures"
grep -Fq '删除本脚本 sysctl 配置失败' <<< "$uninstall_body" || fail "uninstall ignores owned sysctl deletion failures"
grep -Fq '删除本脚本安装文件失败' <<< "$uninstall_body" || fail "uninstall ignores installed script deletion failures"
grep -Fq '删除本脚本状态目录失败' <<< "$uninstall_body" || fail "uninstall ignores state directory deletion failures"
init_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$init_body" || fail "newly generated public IP pool ownership is not recorded"
grep -Fq '# Managed-By: wg-subnet' "$script" || fail "new WireGuard configs lack ownership marker"
install_body=$(sed -n '/^install_dependencies() {/,/^}/p' "$script")
if grep -Eq '(cron|iftop|irqbalance|iputils-ping)' <<< "$install_body"; then
    fail "installer still installs unrelated optional packages"
fi
optimize_body=$(sed -n '/^optimize_system() {/,/^}/p' "$script")
if grep -Eq '/etc/sysctl.conf|/etc/default/irqbalance|tcp_congestion_control|netdev_max_backlog' <<< "$optimize_body"; then
    fail "system optimizer still overwrites shared global tuning files"
fi
grep -Fq 'net.ipv4.ip_forward=1' <<< "$optimize_body" || fail "minimal forwarding sysctl is missing"
pass "public IP pool ownership and minimal system integration"
if grep -Eq 'add-apt-repository|backports\.list|sources\.list\.d' <<< "$install_body"; then
    fail "installer modifies global apt repository configuration"
fi
grep -Fq 'nftables wireguard-tools qrencode curl jq' <<< "$install_body" || fail "installer package set is incomplete"
pass "installer does not alter global apt repository configuration"
health_body=$(sed -n '/^health_check_impl() {/,/^}/p' "$script")
grep -Fq "type filter hook forward" <<< "$health_body" || fail "health check does not validate forward base-chain type"
grep -Fq "type filter hook input" <<< "$health_body" || fail "health check does not validate input base-chain type"
grep -Fq "type nat hook postrouting" <<< "$health_body" || fail "health check does not validate NAT base-chain type"
grep -Fq '发现旧 WAN 或非当前 WAN 的脚本托管规则' <<< "$health_body" || fail "health check does not detect stale WAN rules"
grep -Fq '发现已移除的 DNAT 或 DNS 拦截规则' <<< "$health_body" || fail "health check does not detect forbidden DNAT or DNS interception rules"
grep -Fq "printf '%s\\\\n' \"nftables transaction validation/application failed\"" "$script" && fail "reconcile failure marker contains a literal escaped newline"
grep -Fq "printf '%s\n' \"nftables transaction validation/application failed\"" "$script" || fail "reconcile failure marker write missing"
pass "nftables base-chain, stale-WAN and failure-marker health checks"

# WAN and every mapped interface must be validated before creating or mutating
# any owned nftables chain.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
wan_preflight_line=$(grep -n 'wan=$(get_wan_iface)' <<< "$reconcile_body" | cut -d: -f1)
nft_setup_line=$(grep -n 'ensure_nftables' <<< "$reconcile_body" | cut -d: -f1)
iface_preflight_line=$(grep -n 'conf_exists "$iface"' <<< "$reconcile_body" | head -n1 | cut -d: -f1)
[[ -n "$wan_preflight_line" && -n "$nft_setup_line" && -n "$iface_preflight_line" ]] || fail "nftables reconcile preflight missing"
(( wan_preflight_line < nft_setup_line && iface_preflight_line < nft_setup_line )) || fail "nftables mutation can occur before WAN/interface preflight"
pass "WAN and mapped-interface preflight precedes nftables setup"

legacy_block=$(sed -n '/^remove_legacy_iptables_rules() {/,/^}/p' "$script")
[[ -n "$legacy_block" ]] || fail "legacy compatibility cleanup function missing"
grep -Fq 'legacy_iptables_chain_is_owned "" WG_FORWARD' <<< "$legacy_block" || fail "legacy FORWARD chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_SNAT' <<< "$legacy_block" || fail "legacy SNAT chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_DNAT' <<< "$legacy_block" || fail "legacy DNAT chain ownership is not verified"
grep -Fq 'iptables -D FORWARD -j WG_FORWARD' <<< "$legacy_block" || fail "legacy owned FORWARD hook cleanup missing"
grep -Fq 'iptables -t nat -D POSTROUTING -j WG_SNAT' <<< "$legacy_block" || fail "legacy owned SNAT hook cleanup missing"
if grep -Eq 'iptables -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)|iptables -t (filter|nat) -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)' <<< "$legacy_block"; then
    fail "legacy migration cleanup flushes a built-in chain"
fi
pass "legacy migration removes only script-owned iptables chains"

# Ambiguous same-name chains are not proof of ownership: leave the
# persisted firewall file byte-for-byte intact and fail closed.
ambiguous_rules_file=$(mktemp)
cat > "$ambiguous_rules_file" <<'EOF'
*filter
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -p tcp --dport 22 -j ACCEPT
COMMIT
EOF
ambiguous_before=$(cat "$ambiguous_rules_file")
if cleanup_legacy_iptables_persistence "$ambiguous_rules_file"; then
    fail "ambiguous legacy chain was treated as script-owned"
fi
[[ "$(cat "$ambiguous_rules_file")" == "$ambiguous_before" ]] || fail "ambiguous legacy rules file was modified"
rm -f "$ambiguous_rules_file"
pass "legacy persistence cleanup fails closed for ambiguous shared chain names"

legacy_rules_file=$(mktemp)
cat > "$legacy_rules_file" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -i wg0 -o eth0 -j ACCEPT
-A FORWARD -j OTHER_SERVICE
COMMIT
*nat
:POSTROUTING ACCEPT [0:0]
:WG_SNAT - [0:0]
:WG_DNAT - [0:0]
-A POSTROUTING -j WG_SNAT
-A PREROUTING -j WG_DNAT
-A WG_SNAT -s 192.168.88.2 -o eth0 -j SNAT --to-source 8.8.8.8
-A WG_DNAT -d 8.8.8.8 -j DNAT --to-destination 192.168.88.2
COMMIT
EOF
cleanup_legacy_iptables_persistence "$legacy_rules_file" || fail "legacy iptables persistence cleanup failed"
grep -Fq -- '-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT' "$legacy_rules_file" || fail "unowned INPUT rule was removed"
grep -Fq -- '-A FORWARD -j OTHER_SERVICE' "$legacy_rules_file" || fail "unrelated FORWARD rule was removed"
if grep -Eq '^:WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain declarations remain in persisted rules"
fi
if grep -Eq '^-A WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain rules remain in persisted rules"
fi
if grep -Eq '^-A (POSTROUTING -j WG_SNAT|FORWARD -j WG_FORWARD|PREROUTING -j WG_DNAT)$' "$legacy_rules_file"; then
    fail "script-owned legacy hooks remain in persisted rules"
fi
rm -f "$legacy_rules_file"
pass "legacy persistence cleanup preserves unrelated firewall rules"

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
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "server-reserved public IP was assigned to a downstream device"; fi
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

# Integrated multi-interface/multi-peer regression: every downstream device
# receives a unique SNAT address and DNS remains ordinary full-tunnel traffic.
integration_config=$(mktemp -d)
integration_pool=$(mktemp)
integration_reserved=$(mktemp)
cat > "$integration_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.21.0.1/24
ListenPort = 51830
[Peer]
AllowedIPs = 192.168.88.0/24, 10.21.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.21.0.3/32
EOF
cat > "$integration_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.22.0.1/24
ListenPort = 51831
[Peer]
AllowedIPs = 192.168.99.0/24, 10.22.0.2/32
EOF
printf '%s\n' 8.8.8.8 1.1.1.1 9.9.9.9 4.4.4.4 5.5.5.5 > "$integration_pool"
printf '%s\n' 8.8.8.8 > "$integration_reserved"
printf '%s\n' '{"192.168.88.2":"4.4.4.4","192.168.88.3":"9.9.9.9","192.168.89.2":"5.5.5.5"}' > "$integration_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$integration_config/route_mappings_wg1.json"
validate_public_ip_state "$integration_config" "$integration_pool" "$integration_reserved" || fail "integrated multi-interface public IP validation failed"
integration_batch=$(mktemp)
build_nft_batch "$integration_batch" eth0 "$integration_config" || fail "integrated multi-interface nftables batch failed"
[[ "$(grep -c 'snat to' "$integration_batch")" -eq 4 ]] || fail "integrated ruleset does not contain four independent SNAT mappings"
for iface in wg0 wg1; do
    grep -Fq "iifname \"$iface\" oifname \"eth0\" accept" "$integration_batch" || fail "missing full-tunnel forwarding for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" ct state established,related accept" "$integration_batch" || fail "missing conntrack return for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" drop" "$integration_batch" || fail "missing unsolicited WAN ingress drop for $iface"
done
if grep -Eiq 'dnat|redirect|dport 53|sport 53|flush ruleset' "$integration_batch"; then
    fail "integrated ruleset contains DNAT, DNS interception or global flush"
fi
rm -f "$integration_batch" "$integration_pool" "$integration_reserved"
rm -rf "$integration_config"
pass "integrated multi-interface, multi-peer, per-device SNAT and DNS full-tunnel regression"

# Exercise mapping state transitions on disk and verify each generated ruleset.
mapping_fixture=$(mktemp -d)
mapping_pool=$(mktemp)
mapping_reserved=$(mktemp)
cat > "$mapping_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.31.0.1/24
ListenPort = 51840
[Peer]
AllowedIPs = 192.168.88.0/24, 10.31.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.31.0.3/32
EOF
printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$mapping_pool"
printf '%s\n' 4.4.4.4 > "$mapping_reserved"
mapping_file_path="$mapping_fixture/route_mappings_wg0.json"
printf '%s\n' '{"192.168.88.2":"5.5.5.5"}' > "$mapping_file_path"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "initial mapping state rejected"
mapping_batch=$(mktemp)
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "initial mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "initial mapping should produce one SNAT rule"

atomic_jq "$mapping_file_path" --arg k "192.168.89.2" --arg v "6.6.6.6" '.[$k] = $v' || fail "adding second Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "two-Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "two-Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 2 ]] || fail "adding mapping did not create exactly two SNAT rules"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "new Peer mapping missing from generated rules"

atomic_jq "$mapping_file_path" --arg k "192.168.88.2" 'del(.[$k])' || fail "deleting first Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "remaining Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "remaining Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "deleting mapping did not remove exactly one SNAT rule"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "unmodified Peer mapping was not preserved"
if grep -Fq '192.168.88.2' "$mapping_batch"; then fail "deleted Peer mapping remains in generated rules"; fi

rm -f "$mapping_batch" "$mapping_pool" "$mapping_reserved"
rm -rf "$mapping_fixture"
pass "same-interface multi-Peer mapping add/delete rebuild consistency"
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

# The route-client flow must pass its selected interface to the tunnel-IP guard.
grep -Fq 'assert_tunnel_ip_available "$client_ip" "$iface" || return 1' "$script" || \
    fail "route-client tunnel IP guard omits the selected interface argument"
pass "route-client tunnel IP guard receives the selected interface under set -u"

# Used public IP enumeration must work under set -u and accept an isolated
# config root, otherwise allocated addresses can be offered again.
printf '%s\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
mapfile -t used_public < <(_list_used_public_ips "$tmp_config")
[[ "${#used_public[@]}" -eq 1 && "${used_public[0]}" == "1.1.1.1" ]] || \
    fail "used public IP lookup failed under strict unset-variable handling"
pass "used public IP lookup honors config root under set -u"


# An unavailable WAN must abort reconcile before even creating owned nftables chains.
wanless_config=$CONFIG_DIR
wanless_state=$STATE_DIR
mock_nft_invocations=0
mock_ensure_invocations=0
validate_public_ip_state() { return 0; }
get_wan_iface() { return 0; }
ensure_nftables() { mock_ensure_invocations=$((mock_ensure_invocations + 1)); return 0; }
nft() { mock_nft_invocations=$((mock_nft_invocations + 1)); return 0; }
if reconcile_impl 1; then fail "reconcile succeeded without a WAN interface"; fi
[[ "$mock_ensure_invocations" -eq 0 ]] || fail "WAN-less reconcile initialized or mutated nftables"
[[ "$mock_nft_invocations" -eq 0 ]] || fail "WAN-less reconcile invoked nft"
unset -f validate_public_ip_state get_wan_iface ensure_nftables nft
pass "WAN-unavailable reconcile exits before nftables mutation"
table ip wg_subnet {\n chain input {\n  type filter hook input priority filter; policy accept;\n }\n}'
valid_nat_dump=# The interactive menu uses 0 as the sole exit selection; feature numbers stay 1-16.
grep -Fq '0) 退出' "$script" || fail "menu does not expose 0 as exit"
grep -Fq '选择 [0-16]:' "$script" || fail "menu input prompt does not advertise 0-16"
grep -Fq '0)  info "再见"; exit 0 ;;' "$script" || fail "menu option 0 does not exit cleanly"
if grep -Fq '17) 退出' "$script" || grep -Fq '17) info "再见"' "$script"; then
    fail "legacy menu exit option 17 remains"
fi
pass "interactive menu exits with option 0 and preserves feature numbering"
# Client QR generation is retained as a PNG artifact, but never rendered in the terminal.
grep -Fq 'qrencode -o "${cfile%.conf}.png" < "$cfile"' "$script" || fail "client QR PNG generation is missing"
if grep -Fq 'qrencode -t ansiutf8' "$script"; then fail "client QR is still rendered in the terminal"; fi
pass "client QR is generated to PNG without terminal display"
# Ensure helper functions are loaded before exercising their failure paths.
type atomic_jq >/dev/null 2>&1 || fail "atomic_jq function was not loaded"
type atomic_write_str >/dev/null 2>&1 || fail "atomic_write_str function was not loaded"

# Persistence unit ownership accepts marked and exact legacy v8.2 units only.
unit_fixture=$(mktemp -d)
printf '%s\n' '# Managed-By: wg-subnet' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/managed.service"
persistence_unit_owned "$unit_fixture/managed.service" service || fail "managed service unit rejected"
if persistence_unit_owned "$unit_fixture/managed.service" timer; then
    fail "marked service unit accepted as a timer"
fi
printf '%s\n' '[Unit]' 'Description=WireGuard Subnet reconcile (native nftables rules)' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/legacy.service"
persistence_unit_owned "$unit_fixture/legacy.service" service || fail "legacy service unit rejected"
printf '%s\n' '[Unit]' 'Description=Unrelated service' '[Service]' 'ExecStart=/usr/bin/true' > "$unit_fixture/foreign.service"
if persistence_unit_owned "$unit_fixture/foreign.service" service; then fail "foreign service unit treated as script-owned"; fi
printf '%s\n' '[Unit]' 'Description=Periodic WireGuard Subnet reconcile' '[Timer]' "Unit=${SVC_NAME}.service" > "$unit_fixture/legacy.timer"
persistence_unit_owned "$unit_fixture/legacy.timer" timer || fail "legacy timer unit rejected"
if persistence_unit_owned "$unit_fixture/legacy.timer" service; then fail "timer unit accepted as service"; fi
rm -rf "$unit_fixture"
pass "systemd unit ownership accepts managed/legacy units and rejects foreign units"

install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
line_number() { grep -nF "$1" <<< "$2" | head -n1 | cut -d: -f1; }
stop_timer_line=$(line_number 'systemctl stop "$SVC_NAME.timer"' "$install_service_body")
disable_timer_line=$(line_number 'systemctl disable "$SVC_NAME.timer"' "$install_service_body")
start_reconcile_line=$(line_number 'systemctl start "$SVC_NAME.service"' "$install_service_body")
enable_timer_line=$(line_number 'systemctl enable "$SVC_NAME.timer"' "$install_service_body")
restart_timer_line=$(line_number 'systemctl restart "$SVC_NAME.timer"' "$install_service_body")
[[ -n "$stop_timer_line" && -n "$disable_timer_line" && -n "$start_reconcile_line" && -n "$enable_timer_line" && -n "$restart_timer_line" ]] || fail "persistence lifecycle steps missing"
(( stop_timer_line < disable_timer_line && disable_timer_line < start_reconcile_line && start_reconcile_line < enable_timer_line && enable_timer_line < restart_timer_line )) || fail "timer enabled before successful first reconcile"
uninstall_service_body=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
ownership_preflight_line=$(line_number 'persistence_unit_owned "$SVC_FILE" service' "$uninstall_service_body")
stop_uninstall_line=$(line_number 'systemctl stop "$timer_unit"' "$uninstall_service_body")
[[ -n "$ownership_preflight_line" && -n "$stop_uninstall_line" ]] && (( ownership_preflight_line < stop_uninstall_line )) || fail "service removal mutates units before ownership preflight"
pass "persistence update and removal ordering is fail-closed"

# Fresh-install regression: with no persisted pool, initialization must finish
# before persistence installation can trigger the first reconcile.
install_order_fixture=$(mktemp -d)
install_order_pool="$install_order_fixture/public_ips.txt"
install_order_reserved="$install_order_fixture/reserved_ip"
install_order_events="$install_order_fixture/events"
apt-get() { :; }
optimize_system() { printf '%s\n' optimize >> "$install_order_events"; }
install_self() { printf '%s\n' self >> "$install_order_events"; }
init_resources() {
    [[ ! -e "$install_order_pool" && ! -e "$install_order_reserved" ]] || return 1
    printf '%s\n' '198.51.100.10' > "$install_order_pool"
    printf '%s\n' '198.51.100.10' > "$install_order_reserved"
    printf '%s\n' init >> "$install_order_events"
}
install_persistence_service() {
    [[ -s "$install_order_pool" && -s "$install_order_reserved" ]] || return 1
    printf '%s\n' reconcile >> "$install_order_events"
}
install_dependencies || fail "fresh install failed with an initially absent SNAT pool"
[[ "$(paste -sd, "$install_order_events")" == "optimize,self,init,reconcile" ]] || \
    fail "first reconcile ran before public IP pool/reserved address initialization"
unset -f apt-get optimize_system install_self init_resources install_persistence_service
rm -rf "$install_order_fixture"
pass "fresh install initializes SNAT pool and reserved address before first reconcile"

# Atomic replacement failures must preserve the original file and clean temp files.
atomic_fixture=$(mktemp -d)
atomic_file="$atomic_fixture/state.json"
printf '%s\n' '{"before":"preserved"}' > "$atomic_file"
mv() { return 1; }
if atomic_jq "$atomic_file" --arg value "after" '.state = $value'; then
    fail "atomic_jq reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_jq damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_jq left a temporary file after rename failure"; fi
if atomic_write_str "$atomic_file" '{"changed":"no"}'; then
    fail "atomic_write_stdin reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_write_stdin damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_write_stdin left a temporary file after rename failure"; fi
unset -f mv
rm -rf "$atomic_fixture"
pass "atomic JSON and text write failures preserve original files and clean temporary files"

# Ownership checks must prevent delete operations from touching unrelated
# WireGuard configurations while retaining manifest and legacy-map discovery.
ownership_config=$(mktemp -d)
ownership_state=$(mktemp -d)
cat > "$ownership_config/wgowned.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.40.0.1/24
EOF
cat > "$ownership_config/wgunowned.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24
EOF
printf '%s\n' '{}' > "$ownership_config/route_mappings_wglegacy.json"
printf '%s\n' 'wgmanifest' > "$ownership_state/managed_interfaces"
is_managed_interface wgowned "$ownership_config" "$ownership_state" || fail "marked interface not recognized as managed"
is_managed_interface wglegacy "$ownership_config" "$ownership_state" || fail "legacy mapping interface not recognized as managed"
is_managed_interface wgmanifest "$ownership_config" "$ownership_state" || fail "manifest interface not recognized as managed"
if is_managed_interface wgunowned "$ownership_config" "$ownership_state"; then
    fail "unowned WireGuard config incorrectly recognized as managed"
fi
rm -rf "$ownership_config" "$ownership_state"
pass "destructive interface operations enforce script ownership"
# Keep unit tests independent of privileged system log paths.
err() { :; }
warn() { :; }

validate_ip 192.0.2.1 || fail "canonical IPv4 rejected"
if validate_ip 192.000.2.1; then fail "leading-zero IPv4 accepted"; fi
if validate_ip 192.0.2.999; then fail "out-of-range IPv4 accepted"; fi
if validate_ip 192.0.2.123456; then fail "oversized IPv4 octet accepted"; fi
if validate_ip "10..10.1.1"; then fail "empty IPv4 octet accepted"; fi
if validate_ip "10.10.1.1.1"; then fail "extra IPv4 octet accepted"; fi
pass "strict IPv4 octet validation"

# DNS is configurable but remains ordinary full-tunnel traffic (no DNS NAT).
validate_dns_servers "8.8.8.8, 1.1.1.1" || fail "valid DNS resolver list rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "8.8.8.8, 1.1.1.1" ]] || fail "DNS resolver normalization failed"
validate_dns_servers "9.9.9.9" || fail "single custom DNS resolver rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "9.9.9.9" ]] || fail "single DNS resolver was not preserved"
if validate_dns_servers "8.8.8.8,not-an-ip"; then fail "invalid DNS resolver accepted"; fi
if validate_dns_servers "0.0.0.0"; then fail "unspecified DNS resolver accepted"; fi
for bad_dns in "127.0.0.1" "169.254.1.1" "224.0.0.1" "255.255.255.255"; do
    if validate_dns_servers "$bad_dns"; then fail "unusable special DNS resolver accepted: $bad_dns"; fi
done
validate_dns_servers "10.0.0.53,192.168.1.1" || fail "private routed DNS resolvers rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "10.0.0.53, 192.168.1.1" ]] || fail "private DNS resolver list was not preserved"
if validate_dns_servers "8.8.8.8,1.1.1.1,9.9.9.9,4.2.2.2,4.2.2.1"; then fail "more than four DNS resolvers accepted"; fi
grep -Fq 'DNS = ${dns_servers}' "$script" || fail "generated client profile does not use selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$script" || fail "client profile is not full tunnel"
pass "custom DNS resolver validation and full-tunnel profile generation"


# Generate an isolated multi-interface nftables ruleset.
tmp_config=$(mktemp -d)
trap 'rm -rf "$tmp_config"' EXIT
cat > "$tmp_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.11.0.1/24
ListenPort = 51820

[Peer]
AllowedIPs = 192.168.88.0/24, 10.11.0.2/32
EOF
cat > "$tmp_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.12.0.1/24
ListenPort = 51821

[Peer]
AllowedIPs = 192.168.99.0/24, 10.12.0.2/32
EOF
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg1.json"
nft_batch=$(mktemp)
build_nft_batch "$nft_batch" eth0 "$tmp_config" || fail "nftables batch generation failed"

grep -Fq 'flush chain ip wg_subnet forward' "$nft_batch" || fail "owned forward chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet input' "$nft_batch" || fail "owned input chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet postrouting' "$nft_batch" || fail "owned NAT chain is not transactionally flushed"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$nft_batch" || fail "wg0 outbound forwarding rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" ct state established,related accept' "$nft_batch" || fail "wg0 stateful return rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" drop' "$nft_batch" || fail "wg0 unsolicited WAN ingress drop missing"
grep -Fq 'iifname "eth0" udp dport 51820 accept' "$nft_batch" || fail "wg0 scoped UDP input rule missing"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$nft_batch" || fail "wg0 downstream SNAT mapping missing"
grep -Fq 'iifname "wg1" ip saddr 192.168.99.2 oifname "eth0" snat to 1.1.1.1' "$nft_batch" || fail "wg1 independent SNAT mapping missing"
if grep -Eq 'dnat|prerouting|flush ruleset' "$nft_batch"; then fail "DNAT or global ruleset flush found in nftables batch"; fi
nft_batch_wan2=$(mktemp)
build_nft_batch "$nft_batch_wan2" eth1 "$tmp_config" || fail "WAN-switch nftables batch generation failed"
grep -Fq 'oifname "eth1"' "$nft_batch_wan2" || fail "WAN switch did not update output-interface rules"
if grep -Fq 'oifname "eth0"' "$nft_batch_wan2"; then fail "stale WAN interface remains after rebuild"; fi
rm -f "$nft_batch" "$nft_batch_wan2"
pass "native nftables multi-interface routing, SNAT, INPUT and WAN-switch rules"

if validate_nft_ifname 'eth0; flush ruleset'; then fail "nftables interface injection accepted"; fi
validate_nft_ifname eth0 || fail "valid WAN interface rejected"
pass "nftables interface-name validation"

# nft -c validates first; nft -f is the single transactional apply operation.
mock_nft_calls=()
nft() {
    mock_nft_calls+=("$*")
    if [[ "$1" == "-f" ]]; then return 1; fi
    return 0
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "failed nftables apply reported success"; fi
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "nftables apply did not use exactly check+transaction calls"
[[ "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nftables syntax check did not run first"
[[ "${mock_nft_calls[1]}" == "-f $mock_batch" ]] || fail "nftables transaction apply missing"
unset -f nft
rm -f "$mock_batch"
pass "nftables transaction precheck and failure propagation"

# A same-named nftables table is not sufficient proof of ownership. Refuse
# to reconcile or uninstall when it contains an unmanaged chain/rule.
ownership_fixture=$(mktemp -d)
cat > "$ownership_fixture/table.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "wg0" oifname "eth0" accept comment "wg-subnet-managed"
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-chain.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
 chain shared {
  type filter hook input priority filter; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-rule.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  tcp dport 22 accept
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
mock_nft_table="$ownership_fixture/table.txt"
mock_nft_foreign_chain=0
mock_nft_foreign_rule=0
nft() {
    case "$1 $2 $3" in
        "list table ip")
            if [ "$mock_nft_foreign_chain" = 1 ]; then cat "$ownership_fixture/foreign-chain.txt"
            elif [ "$mock_nft_foreign_rule" = 1 ]; then cat "$ownership_fixture/foreign-rule.txt"
            else cat "$mock_nft_table"; fi ;;
        "list chain ip")
            local chain="${5:-}"
            local file="$mock_nft_table"
            [ "$mock_nft_foreign_chain" = 1 ] && file="$ownership_fixture/foreign-chain.txt"
            [ "$mock_nft_foreign_rule" = 1 ] && file="$ownership_fixture/foreign-rule.txt"
            awk -v wanted="$chain" '
                $1 == "chain" && $2 == wanted { printing = 1 }
                printing { print }
                printing && /^ *}/ { exit }
            ' "$file"
            grep -q "chain $chain" "$file" ;;
        *) return 1 ;;
    esac
}
# Keep nft output out of grep -q pipelines: with pipefail, an early grep exit
# can turn a valid base-chain match into a false negative via SIGPIPE.
if awk '/nft list chain/ && index($0, "| grep -Fq") { found = 1 } END { exit !found }' "$script"; then
    fail "nft base-chain validation still uses a grep -q pipeline"
fi
nft_table_ownership_valid || fail "script-owned nftables table rejected"
mock_nft_foreign_chain=1
if nft_table_ownership_valid; then fail "foreign nftables chain was treated as script-owned"; fi
mock_nft_foreign_chain=0
mock_nft_foreign_rule=1
if nft_table_ownership_valid; then fail "unmanaged nftables rule was treated as script-owned"; fi
unset -f nft
rm -rf "$ownership_fixture"
pass "nftables table, chain and rule ownership fail-closed checks"

ensure_nftables_body=$(sed -n '/^ensure_nftables() {/,/^}/p' "$script")
ensure_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$ensure_nftables_body" | head -n1 | cut -d: -f1)
ensure_create_table_line=$(grep -n 'nft add table ip wg_subnet' <<< "$ensure_nftables_body" | cut -d: -f1)
[[ -n "$ensure_ownership_line" && -n "$ensure_create_table_line" ]] || fail "nftables initialization ownership preflight missing"
(( ensure_ownership_line < ensure_create_table_line )) || fail "nftables table mutation occurs before ownership preflight"
uninstall_nft_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
uninstall_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_nft_body" | head -n1 | cut -d: -f1)
uninstall_delete_table_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_nft_body" | cut -d: -f1)
[[ -n "$uninstall_ownership_line" && -n "$uninstall_delete_table_line" ]] || fail "nftables uninstall ownership preflight missing"
(( uninstall_ownership_line < uninstall_delete_table_line )) || fail "nftables table deletion occurs before ownership preflight"



# Repeated WAN transitions must always render a complete replacement batch.
for transition_wan in eth1 eth0 eth1; do
    transition_batch=$(mktemp)
    build_nft_batch "$transition_batch" "$transition_wan" "$tmp_config" || fail "WAN transition batch failed for $transition_wan"
    grep -Fq "oifname \"$transition_wan\"" "$transition_batch" || fail "WAN transition omitted active interface $transition_wan"
    if grep -Fq 'oifname "eth0"' "$transition_batch" && [ "$transition_wan" != eth0 ]; then
        fail "stale eth0 rule survived transition to $transition_wan"
    fi
    if grep -Fq 'oifname "eth1"' "$transition_batch" && [ "$transition_wan" != eth1 ]; then
        fail "stale eth1 rule survived transition to $transition_wan"
    fi
    rm -f "$transition_batch"
done
pass "repeated WAN eth0/eth1 transitions produce no stale-interface rules"

# Removing one interface's mapping must leave the other interface's rules intact.
delete_fixture=$(mktemp -d)
cp "$tmp_config/wg0.conf" "$tmp_config/wg1.conf" "$delete_fixture/"
cp "$tmp_config/route_mappings_wg0.json" "$tmp_config/route_mappings_wg1.json" "$delete_fixture/"
rm -f "$delete_fixture/route_mappings_wg1.json"
delete_batch=$(mktemp)
build_nft_batch "$delete_batch" eth0 "$delete_fixture" || fail "remaining-interface batch failed after mapping removal"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$delete_batch" || fail "removing wg1 also removed wg0 forwarding"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$delete_batch" || fail "removing wg1 also removed wg0 SNAT"
if grep -Fq 'wg1' "$delete_batch" || grep -Fq '192.168.99.2' "$delete_batch"; then
    fail "deleted wg1 mapping remains in the replacement batch"
fi
rm -rf "$delete_fixture"
rm -f "$delete_batch"
pass "interface removal rebuild preserves unaffected interface rules"

# Model nft's all-or-nothing transaction contract: a failed -f must not
# mutate the previously active ruleset; a failed -c must not submit -f.
mock_active_ruleset='previous-ruleset:wg0+wg1'
mock_nft_calls=()
mock_check_fail=0
nft() {
    mock_nft_calls+=("$*")
    case "$1" in
        -c)
            [ "$mock_check_fail" -eq 0 ] || return 1
            return 0 ;;
        -f)
            return 1 ;;
    esac
    return 1
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "transaction failure was reported as success"; fi
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft transaction changed the modeled active ruleset"
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "failed nft transaction did not perform check then apply"
mock_nft_calls=()
mock_check_fail=1
if apply_nft_batch "$mock_batch"; then fail "nft syntax-check failure was reported as success"; fi
[[ "${#mock_nft_calls[@]}" -eq 1 && "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nft apply ran after syntax-check failure"
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft precheck changed the modeled active ruleset"
unset -f nft
rm -f "$mock_batch"
pass "nft transaction and precheck failures preserve the prior active ruleset"

grep -Fq 'local deps=(wg wg-quick nft' "$script" || fail "nftables is not a required runtime dependency"
grep -Fq 'nftables wireguard-tools qrencode curl jq' "$script" || fail "nftables package set is incomplete"
if grep -Eq 'iptables-save|iptables-persistent|netfilter-persistent|IPTABLES_RULES' "$script"; then
    fail "legacy iptables persistence remains active"
fi
if grep -Fq 'flush ruleset' "$script"; then fail "global nftables ruleset flush is forbidden"; fi
grep -Fq 'nft delete table ip wg_subnet' "$script" || fail "owned IPv4 nftables table uninstall missing"
grep -Fq 'WantedBy=multi-user.target' "$script" || fail "boot-time nftables restore service is not enabled"
install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
for required_cmd in 'systemctl daemon-reload' 'systemctl enable "$SVC_NAME.service"' 'systemctl enable "$SVC_NAME.timer"' 'systemctl start "$SVC_NAME.service"' 'systemctl restart "$SVC_NAME.timer"'; do
    grep -Fq "$required_cmd" <<< "$install_service_body" || fail "systemd installer command missing: $required_cmd"
done
if grep -Fq '|| true' <<< "$install_service_body"; then
    fail "systemd install masks a critical service/timer failure"
fi
pass "nftables-only dependency, scoped cleanup and boot restore"

if awk '
    /^(remove_legacy_iptables_rules|legacy_iptables_cleanup_preflight)\(\) \{/ { inside = 1 }
    inside && /^}/ { inside = 0; next }
    /^[[:space:]]*(iptables|command -v iptables)[[:space:]]/ && !inside { bad = 1 }
    END { exit bad }
' "$script"; then
    :
else
    fail "iptables commands exist outside the one-time legacy migration cleanup"
fi
restart_body=$(sed -n '/^restart_interface_impl() {/,/^}/p' "$script")
grep -Fq '接口已启动，但 nftables 规则同步失败' <<< "$restart_body" || fail "restart reports success when nftables reconcile fails"
delete_iface_body=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
grep -Fq 'nftables 规则同步失败' <<< "$delete_iface_body" || fail "interface deletion hides nftables reconcile failure"
pass "native nftables backend is exclusive outside legacy cleanup and lifecycle errors are surfaced"

# Ownership manifest must include managed interfaces but never claim unrelated
# WireGuard configurations in the shared /etc/wireguard directory.
owned_config=$(mktemp -d)
owned_state=$(mktemp -d)
record_managed_interface wg0 "$owned_state" || fail "cannot record owned interface"
printf '{}' > "$owned_config/route_mappings_wg1.json"
printf '%s\n' '# Managed-By: wg-subnet' '[Interface]' > "$owned_config/wg2.conf"
printf '%s\n' '[Interface]' > "$owned_config/wg3.conf"
mapfile -t owned_ifaces < <(list_managed_interfaces "$owned_config" "$owned_state")
[[ "${#owned_ifaces[@]}" -eq 3 ]] || fail "owned interface discovery missed or overclaimed interfaces"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg0 || fail "manifest interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg1 || fail "legacy mapping interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg2 || fail "marked config interface missing"
if printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg3; then fail "unowned WireGuard config was claimed"; fi
forget_managed_interface wg0 "$owned_state" || fail "cannot forget removed interface"
if grep -Fxq wg0 "$owned_state/managed_interfaces" 2>/dev/null; then fail "removed interface remains in ownership manifest"; fi
rm -rf "$owned_config" "$owned_state"
pass "managed interface manifest and legacy ownership discovery"

mock_service_active=1
mock_link_exists=1
mock_delete_fail=0
systemctl() {
    case "$1" in
        stop) return 0 ;;
        is-active) [ "$mock_service_active" -eq 1 ] ;;
        *) return 0 ;;
    esac
}
iface_link_exists() { [ "$mock_link_exists" -eq 1 ]; }
ip() {
    if [[ "$1" == link && "$2" == delete ]]; then
        [ "$mock_delete_fail" -eq 0 ] || return 1
        mock_link_exists=0
        return 0
    fi
    return 1
}
if stop_managed_interface wg0; then fail "active systemd interface was allowed to be deleted"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "active interface device was deleted despite stop failure"
mock_service_active=0
mock_link_exists=1
stop_managed_interface wg0 || fail "inactive service with removable link was not stopped"
[[ "$mock_link_exists" -eq 0 ]] || fail "interface link remained after successful stop"
mock_link_exists=1
mock_delete_fail=1
if stop_managed_interface wg0; then fail "failed link deletion reported success"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "failed link deletion changed mocked device state"
unset -f systemctl iface_link_exists ip
iface_link_exists() { ip link show "$1" >/dev/null 2>&1; }
pass "interface stop refuses active services and propagates link deletion failures"

delete_order=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
stop_line=$(grep -n 'stop_managed_interface' <<< "$delete_order" | cut -d: -f1)
disable_line=$(grep -n 'systemctl disable "wg-quick@\${iface}"' <<< "$delete_order" | cut -d: -f1)
stage_config_line=$(grep -n 'mv "${CONFIG_DIR}/${iface}.conf" "$staged_config"' <<< "$delete_order" | cut -d: -f1)
reconcile_line=$(grep -n 'reconcile_impl 1' <<< "$delete_order" | head -n1 | cut -d: -f1)
remove_config_line=$(grep -n 'rm -f "$staged_config"' <<< "$delete_order" | tail -n1 | cut -d: -f1)
[[ -n "$stop_line" && -n "$disable_line" && -n "$stage_config_line" && -n "$reconcile_line" && -n "$remove_config_line" ]] || fail "safe interface deletion stages missing"
(( stop_line < disable_line && disable_line < stage_config_line && stage_config_line < reconcile_line && reconcile_line < remove_config_line )) || fail "interface config removed before nftables reconcile or autostart disable"
grep -Fq '无法禁用接口自启动，保留接口配置并尝试恢复接口' <<< "$delete_order" || fail "autostart disable failure is not fail-closed"
disable_failure_block=$(sed -n '/systemctl disable "wg-quick@\${iface}" .*|| {/,/^    }/p' <<< "$delete_order")
grep -Fq 'start_interface_impl "$iface"' <<< "$disable_failure_block" || fail "interface is not restarted when autostart disable fails"
grep -Fq '恢复接口配置失败' <<< "$delete_order" || fail "failed nftables reconcile does not restore staged interface config"
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
create_body=$(sed -n '/^create_interface_impl() {/,/^}/p' "$script")
grep -Fq 'while true; do' <<< "$create_body" || fail "server tunnel IP prompt does not allow retry after invalid input"
grep -Fq '创建阶段: 启动 WireGuard 接口' <<< "$create_body" || fail "interface startup stage timing marker missing"
grep -Fq '创建阶段: 同步 nftables 规则' <<< "$create_body" || fail "nftables reconcile stage timing marker missing"
start_impl=$(sed -n '/^start_interface_impl() {/,/^}/p' "$script")
grep -Fq 'systemd start' <<< "$start_impl" || fail "systemd start timing marker missing"
grep -Fq 'wg-quick up' <<< "$start_impl" || fail "wg-quick fallback timing marker missing"
config_write_line=$(grep -n 'cat > "$config_tmp"' <<< "$create_body" | cut -d: -f1)
manifest_line=$(grep -n 'record_managed_interface "$iface"' <<< "$create_body" | cut -d: -f1)
start_line=$(grep -n 'start_interface_impl "$iface"' <<< "$create_body" | cut -d: -f1)
reconcile_create_line=$(grep -n 'if ! reconcile_impl 1' <<< "$create_body" | cut -d: -f1)
[[ -n "$config_write_line" && -n "$manifest_line" && -n "$start_line" && -n "$reconcile_create_line" ]] || fail "interface creation transaction stages missing"
(( config_write_line < manifest_line && manifest_line < start_line && start_line < reconcile_create_line )) || fail "interface ownership is recorded before atomic config creation or resources start too early"
grep -Fq '接口启动失败且无法确认接口已停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "partial interface startup failure may delete files while interface remains active"
grep -Fq 'cleanup_new_interface_state "$iface"' <<< "$create_body" || fail "interface creation does not centralize ownership-safe cleanup"
grep -Fq '新接口无法安全停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "failed interface creation may delete files while interface remains active"
grep -Fq 'atomic_write_str "$mf" "{}"' <<< "$create_body" || fail "interface mapping is not atomically initialized"
grep -Fq 'list_managed_interfaces' <<< "$uninstall_body" || fail "uninstall does not use ownership inventory"
grep -Fq 'stop_managed_interface' <<< "$uninstall_body" || fail "uninstall does not stop owned interfaces first"
uninstall_stop_line=$(grep -n 'stop_managed_interface "$iface"' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_nft_preflight_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_iptables_preflight_line=$(grep -n 'legacy_iptables_cleanup_preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_persistence_preflight_line=$(grep -n 'cleanup_legacy_iptables_persistence "" preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_systemd_preflight_line=$(grep -n 'persistence_unit_owned "$SVC_FILE" service' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$uninstall_stop_line" && -n "$uninstall_nft_preflight_line" && -n "$uninstall_iptables_preflight_line" && -n "$uninstall_persistence_preflight_line" && -n "$uninstall_systemd_preflight_line" ]] || fail "full uninstall preflight stages are incomplete"
(( uninstall_nft_preflight_line < uninstall_stop_line && uninstall_iptables_preflight_line < uninstall_stop_line && uninstall_persistence_preflight_line < uninstall_stop_line && uninstall_systemd_preflight_line < uninstall_stop_line )) || fail "uninstall stops interfaces before all resource ownership preflights"
if grep -Eq 'rm -rf "\$CONFIG_DIR"|apt-get remove|apt-get purge' <<< "$uninstall_body"; then
    fail "uninstall deletes shared WireGuard directory or shared packages"
fi
grep -Fq 'SYSCTL_FILE' <<< "$uninstall_body" || fail "uninstall does not remove its owned sysctl drop-in"
persistence_uninstall=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
grep -Fq 'systemctl disable "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall leaves an enabled systemd service symlink"
grep -Fq 'systemctl is-active --quiet "$timer_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify timer is stopped"
grep -Fq 'systemctl is-enabled --quiet "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify service is disabled"

# Mock systemd to prove a never-installed unit is harmless and an active unit
# that refuses to stop prevents deletion of the service files.
(
    mock_mode=missing
    mock_rm_called=0
    mock_calls=()
    systemctl() {
        mock_calls+=("$*")
        case "$1" in
            stop|disable)
                [ "$mock_mode" != missing ] || return 1
                if [ "$mock_mode" = active ] && [ "$1" = stop ] && [ "$2" = wg-subnet-reconcile.timer ]; then return 1; fi
                return 0 ;;
            is-active)
                [ "$mock_mode" = active ] && [ "$3" = wg-subnet-reconcile.timer ] ;;
            is-enabled) return 1 ;;
            daemon-reload) return 0 ;;
            *) return 0 ;;
        esac
    }
    rm() { mock_rm_called=1; return 0; }
    ok() { :; }
    err() { :; }
    # A never-installed unit returns errors from stop/disable but is not active/enabled.
    if ! uninstall_persistence_service; then
        printf 'missing-unit cleanup failed; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    mock_mode=active
    mock_rm_called=0
    if uninstall_persistence_service; then
        printf 'active-unit cleanup unexpectedly succeeded; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    [ "$mock_rm_called" -eq 0 ] || { printf 'systemd files removed while timer active\\n' >&2; exit 1; }
) || fail "systemd uninstall does not safely handle missing/active units"
pass "systemd uninstall handles absent units and refuses active-unit cleanup"
grep -Fq 'uninstall_persistence_service ||' <<< "$uninstall_body" || fail "full uninstall ignores systemd cleanup failure"
legacy_cleanup_line=$(grep -n 'remove_legacy_iptables_rules' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
nft_delete_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$legacy_cleanup_line" && -n "$nft_delete_line" ]] || fail "full uninstall cleanup order is incomplete"
(( legacy_cleanup_line < nft_delete_line )) || fail "nftables table is deleted before legacy migration cleanup succeeds"
pass "interface deletion ordering and scoped full uninstall"

uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$uninstall_body" || fail "uninstall may delete a user-supplied public IP pool"
grep -Fq '删除接口配置或映射失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores interface config/mapping deletion failures"
grep -Fq '删除接口客户端目录失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores client directory deletion failures"
grep -Fq '删除本脚本创建的公网 IP 池失败' <<< "$uninstall_body" || fail "uninstall ignores owned public IP pool deletion failures"
grep -Fq '删除本脚本 sysctl 配置失败' <<< "$uninstall_body" || fail "uninstall ignores owned sysctl deletion failures"
grep -Fq '删除本脚本安装文件失败' <<< "$uninstall_body" || fail "uninstall ignores installed script deletion failures"
grep -Fq '删除本脚本状态目录失败' <<< "$uninstall_body" || fail "uninstall ignores state directory deletion failures"
init_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$init_body" || fail "newly generated public IP pool ownership is not recorded"
grep -Fq '# Managed-By: wg-subnet' "$script" || fail "new WireGuard configs lack ownership marker"
install_body=$(sed -n '/^install_dependencies() {/,/^}/p' "$script")
if grep -Eq '(cron|iftop|irqbalance|iputils-ping)' <<< "$install_body"; then
    fail "installer still installs unrelated optional packages"
fi
optimize_body=$(sed -n '/^optimize_system() {/,/^}/p' "$script")
if grep -Eq '/etc/sysctl.conf|/etc/default/irqbalance|tcp_congestion_control|netdev_max_backlog' <<< "$optimize_body"; then
    fail "system optimizer still overwrites shared global tuning files"
fi
grep -Fq 'net.ipv4.ip_forward=1' <<< "$optimize_body" || fail "minimal forwarding sysctl is missing"
pass "public IP pool ownership and minimal system integration"
if grep -Eq 'add-apt-repository|backports\.list|sources\.list\.d' <<< "$install_body"; then
    fail "installer modifies global apt repository configuration"
fi
grep -Fq 'nftables wireguard-tools qrencode curl jq' <<< "$install_body" || fail "installer package set is incomplete"
pass "installer does not alter global apt repository configuration"
health_body=$(sed -n '/^health_check_impl() {/,/^}/p' "$script")
grep -Fq "type filter hook forward" <<< "$health_body" || fail "health check does not validate forward base-chain type"
grep -Fq "type filter hook input" <<< "$health_body" || fail "health check does not validate input base-chain type"
grep -Fq "type nat hook postrouting" <<< "$health_body" || fail "health check does not validate NAT base-chain type"
grep -Fq '发现旧 WAN 或非当前 WAN 的脚本托管规则' <<< "$health_body" || fail "health check does not detect stale WAN rules"
grep -Fq '发现已移除的 DNAT 或 DNS 拦截规则' <<< "$health_body" || fail "health check does not detect forbidden DNAT or DNS interception rules"
grep -Fq "printf '%s\\\\n' \"nftables transaction validation/application failed\"" "$script" && fail "reconcile failure marker contains a literal escaped newline"
grep -Fq "printf '%s\n' \"nftables transaction validation/application failed\"" "$script" || fail "reconcile failure marker write missing"
pass "nftables base-chain, stale-WAN and failure-marker health checks"

# WAN and every mapped interface must be validated before creating or mutating
# any owned nftables chain.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
wan_preflight_line=$(grep -n 'wan=$(get_wan_iface)' <<< "$reconcile_body" | cut -d: -f1)
nft_setup_line=$(grep -n 'ensure_nftables' <<< "$reconcile_body" | cut -d: -f1)
iface_preflight_line=$(grep -n 'conf_exists "$iface"' <<< "$reconcile_body" | head -n1 | cut -d: -f1)
[[ -n "$wan_preflight_line" && -n "$nft_setup_line" && -n "$iface_preflight_line" ]] || fail "nftables reconcile preflight missing"
(( wan_preflight_line < nft_setup_line && iface_preflight_line < nft_setup_line )) || fail "nftables mutation can occur before WAN/interface preflight"
pass "WAN and mapped-interface preflight precedes nftables setup"

legacy_block=$(sed -n '/^remove_legacy_iptables_rules() {/,/^}/p' "$script")
[[ -n "$legacy_block" ]] || fail "legacy compatibility cleanup function missing"
grep -Fq 'legacy_iptables_chain_is_owned "" WG_FORWARD' <<< "$legacy_block" || fail "legacy FORWARD chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_SNAT' <<< "$legacy_block" || fail "legacy SNAT chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_DNAT' <<< "$legacy_block" || fail "legacy DNAT chain ownership is not verified"
grep -Fq 'iptables -D FORWARD -j WG_FORWARD' <<< "$legacy_block" || fail "legacy owned FORWARD hook cleanup missing"
grep -Fq 'iptables -t nat -D POSTROUTING -j WG_SNAT' <<< "$legacy_block" || fail "legacy owned SNAT hook cleanup missing"
if grep -Eq 'iptables -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)|iptables -t (filter|nat) -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)' <<< "$legacy_block"; then
    fail "legacy migration cleanup flushes a built-in chain"
fi
pass "legacy migration removes only script-owned iptables chains"

# Ambiguous same-name chains are not proof of ownership: leave the
# persisted firewall file byte-for-byte intact and fail closed.
ambiguous_rules_file=$(mktemp)
cat > "$ambiguous_rules_file" <<'EOF'
*filter
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -p tcp --dport 22 -j ACCEPT
COMMIT
EOF
ambiguous_before=$(cat "$ambiguous_rules_file")
if cleanup_legacy_iptables_persistence "$ambiguous_rules_file"; then
    fail "ambiguous legacy chain was treated as script-owned"
fi
[[ "$(cat "$ambiguous_rules_file")" == "$ambiguous_before" ]] || fail "ambiguous legacy rules file was modified"
rm -f "$ambiguous_rules_file"
pass "legacy persistence cleanup fails closed for ambiguous shared chain names"

legacy_rules_file=$(mktemp)
cat > "$legacy_rules_file" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -i wg0 -o eth0 -j ACCEPT
-A FORWARD -j OTHER_SERVICE
COMMIT
*nat
:POSTROUTING ACCEPT [0:0]
:WG_SNAT - [0:0]
:WG_DNAT - [0:0]
-A POSTROUTING -j WG_SNAT
-A PREROUTING -j WG_DNAT
-A WG_SNAT -s 192.168.88.2 -o eth0 -j SNAT --to-source 8.8.8.8
-A WG_DNAT -d 8.8.8.8 -j DNAT --to-destination 192.168.88.2
COMMIT
EOF
cleanup_legacy_iptables_persistence "$legacy_rules_file" || fail "legacy iptables persistence cleanup failed"
grep -Fq -- '-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT' "$legacy_rules_file" || fail "unowned INPUT rule was removed"
grep -Fq -- '-A FORWARD -j OTHER_SERVICE' "$legacy_rules_file" || fail "unrelated FORWARD rule was removed"
if grep -Eq '^:WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain declarations remain in persisted rules"
fi
if grep -Eq '^-A WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain rules remain in persisted rules"
fi
if grep -Eq '^-A (POSTROUTING -j WG_SNAT|FORWARD -j WG_FORWARD|PREROUTING -j WG_DNAT)$' "$legacy_rules_file"; then
    fail "script-owned legacy hooks remain in persisted rules"
fi
rm -f "$legacy_rules_file"
pass "legacy persistence cleanup preserves unrelated firewall rules"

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
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "server-reserved public IP was assigned to a downstream device"; fi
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

# Integrated multi-interface/multi-peer regression: every downstream device
# receives a unique SNAT address and DNS remains ordinary full-tunnel traffic.
integration_config=$(mktemp -d)
integration_pool=$(mktemp)
integration_reserved=$(mktemp)
cat > "$integration_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.21.0.1/24
ListenPort = 51830
[Peer]
AllowedIPs = 192.168.88.0/24, 10.21.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.21.0.3/32
EOF
cat > "$integration_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.22.0.1/24
ListenPort = 51831
[Peer]
AllowedIPs = 192.168.99.0/24, 10.22.0.2/32
EOF
printf '%s\n' 8.8.8.8 1.1.1.1 9.9.9.9 4.4.4.4 5.5.5.5 > "$integration_pool"
printf '%s\n' 8.8.8.8 > "$integration_reserved"
printf '%s\n' '{"192.168.88.2":"4.4.4.4","192.168.88.3":"9.9.9.9","192.168.89.2":"5.5.5.5"}' > "$integration_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$integration_config/route_mappings_wg1.json"
validate_public_ip_state "$integration_config" "$integration_pool" "$integration_reserved" || fail "integrated multi-interface public IP validation failed"
integration_batch=$(mktemp)
build_nft_batch "$integration_batch" eth0 "$integration_config" || fail "integrated multi-interface nftables batch failed"
[[ "$(grep -c 'snat to' "$integration_batch")" -eq 4 ]] || fail "integrated ruleset does not contain four independent SNAT mappings"
for iface in wg0 wg1; do
    grep -Fq "iifname \"$iface\" oifname \"eth0\" accept" "$integration_batch" || fail "missing full-tunnel forwarding for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" ct state established,related accept" "$integration_batch" || fail "missing conntrack return for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" drop" "$integration_batch" || fail "missing unsolicited WAN ingress drop for $iface"
done
if grep -Eiq 'dnat|redirect|dport 53|sport 53|flush ruleset' "$integration_batch"; then
    fail "integrated ruleset contains DNAT, DNS interception or global flush"
fi
rm -f "$integration_batch" "$integration_pool" "$integration_reserved"
rm -rf "$integration_config"
pass "integrated multi-interface, multi-peer, per-device SNAT and DNS full-tunnel regression"

# Exercise mapping state transitions on disk and verify each generated ruleset.
mapping_fixture=$(mktemp -d)
mapping_pool=$(mktemp)
mapping_reserved=$(mktemp)
cat > "$mapping_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.31.0.1/24
ListenPort = 51840
[Peer]
AllowedIPs = 192.168.88.0/24, 10.31.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.31.0.3/32
EOF
printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$mapping_pool"
printf '%s\n' 4.4.4.4 > "$mapping_reserved"
mapping_file_path="$mapping_fixture/route_mappings_wg0.json"
printf '%s\n' '{"192.168.88.2":"5.5.5.5"}' > "$mapping_file_path"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "initial mapping state rejected"
mapping_batch=$(mktemp)
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "initial mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "initial mapping should produce one SNAT rule"

atomic_jq "$mapping_file_path" --arg k "192.168.89.2" --arg v "6.6.6.6" '.[$k] = $v' || fail "adding second Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "two-Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "two-Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 2 ]] || fail "adding mapping did not create exactly two SNAT rules"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "new Peer mapping missing from generated rules"

atomic_jq "$mapping_file_path" --arg k "192.168.88.2" 'del(.[$k])' || fail "deleting first Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "remaining Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "remaining Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "deleting mapping did not remove exactly one SNAT rule"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "unmodified Peer mapping was not preserved"
if grep -Fq '192.168.88.2' "$mapping_batch"; then fail "deleted Peer mapping remains in generated rules"; fi

rm -f "$mapping_batch" "$mapping_pool" "$mapping_reserved"
rm -rf "$mapping_fixture"
pass "same-interface multi-Peer mapping add/delete rebuild consistency"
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

# The route-client flow must pass its selected interface to the tunnel-IP guard.
grep -Fq 'assert_tunnel_ip_available "$client_ip" "$iface" || return 1' "$script" || \
    fail "route-client tunnel IP guard omits the selected interface argument"
pass "route-client tunnel IP guard receives the selected interface under set -u"

# Used public IP enumeration must work under set -u and accept an isolated
# config root, otherwise allocated addresses can be offered again.
printf '%s\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
mapfile -t used_public < <(_list_used_public_ips "$tmp_config")
[[ "${#used_public[@]}" -eq 1 && "${used_public[0]}" == "1.1.1.1" ]] || \
    fail "used public IP lookup failed under strict unset-variable handling"
pass "used public IP lookup honors config root under set -u"


# An unavailable WAN must abort reconcile before even creating owned nftables chains.
wanless_config=$CONFIG_DIR
wanless_state=$STATE_DIR
mock_nft_invocations=0
mock_ensure_invocations=0
validate_public_ip_state() { return 0; }
get_wan_iface() { return 0; }
ensure_nftables() { mock_ensure_invocations=$((mock_ensure_invocations + 1)); return 0; }
nft() { mock_nft_invocations=$((mock_nft_invocations + 1)); return 0; }
if reconcile_impl 1; then fail "reconcile succeeded without a WAN interface"; fi
[[ "$mock_ensure_invocations" -eq 0 ]] || fail "WAN-less reconcile initialized or mutated nftables"
[[ "$mock_nft_invocations" -eq 0 ]] || fail "WAN-less reconcile invoked nft"
unset -f validate_public_ip_state get_wan_iface ensure_nftables nft
pass "WAN-unavailable reconcile exits before nftables mutation"
table ip wg_subnet {\n chain postrouting {\n  type nat hook postrouting priority srcnat; policy accept;\n }\n}'
nft_chain_definition_valid forward "$valid_forward_dump" || fail "canonical forward chain definition rejected"
nft_chain_definition_valid input "$valid_input_dump" || fail "canonical input chain definition rejected"
nft_chain_definition_valid postrouting "$valid_nat_dump" || fail "canonical postrouting chain definition rejected"
if nft_chain_definition_valid forward "${valid_forward_dump/priority filter/priority raw}"; then fail "wrong forward priority accepted"; fi
if nft_chain_definition_valid forward "${valid_forward_dump/policy accept/policy drop}"; then fail "wrong forward policy accepted"; fi
if nft_chain_definition_valid input "${valid_input_dump/hook input/hook forward}"; then fail "wrong input hook accepted"; fi
if nft_chain_definition_valid postrouting "${valid_nat_dump/type nat/type filter}"; then fail "wrong postrouting type accepted"; fi
if nft_chain_definition_valid postrouting "${valid_nat_dump/priority srcnat/priority filter}"; then fail "wrong postrouting priority accepted"; fi
if nft_chain_definition_valid postrouting "${valid_nat_dump/policy accept/policy drop}"; then fail "wrong postrouting policy accepted"; fi
pass "nftables chain validation enforces exact type, hook, priority, and policy"
# The interactive menu uses 0 as the sole exit selection; feature numbers stay 1-16.
grep -Fq '0) 退出' "$script" || fail "menu does not expose 0 as exit"
grep -Fq '选择 [0-16]:' "$script" || fail "menu input prompt does not advertise 0-16"
grep -Fq '0)  info "再见"; exit 0 ;;' "$script" || fail "menu option 0 does not exit cleanly"
if grep -Fq '17) 退出' "$script" || grep -Fq '17) info "再见"' "$script"; then
    fail "legacy menu exit option 17 remains"
fi
pass "interactive menu exits with option 0 and preserves feature numbering"
# Client QR generation is retained as a PNG artifact, but never rendered in the terminal.
grep -Fq 'qrencode -o "${cfile%.conf}.png" < "$cfile"' "$script" || fail "client QR PNG generation is missing"
if grep -Fq 'qrencode -t ansiutf8' "$script"; then fail "client QR is still rendered in the terminal"; fi
pass "client QR is generated to PNG without terminal display"
# Ensure helper functions are loaded before exercising their failure paths.
type atomic_jq >/dev/null 2>&1 || fail "atomic_jq function was not loaded"
type atomic_write_str >/dev/null 2>&1 || fail "atomic_write_str function was not loaded"

# Persistence unit ownership accepts marked and exact legacy v8.2 units only.
unit_fixture=$(mktemp -d)
printf '%s\n' '# Managed-By: wg-subnet' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/managed.service"
persistence_unit_owned "$unit_fixture/managed.service" service || fail "managed service unit rejected"
if persistence_unit_owned "$unit_fixture/managed.service" timer; then
    fail "marked service unit accepted as a timer"
fi
printf '%s\n' '[Unit]' 'Description=WireGuard Subnet reconcile (native nftables rules)' '[Service]' "ExecStart=${SELF_INSTALL_PATH} --reconcile" > "$unit_fixture/legacy.service"
persistence_unit_owned "$unit_fixture/legacy.service" service || fail "legacy service unit rejected"
printf '%s\n' '[Unit]' 'Description=Unrelated service' '[Service]' 'ExecStart=/usr/bin/true' > "$unit_fixture/foreign.service"
if persistence_unit_owned "$unit_fixture/foreign.service" service; then fail "foreign service unit treated as script-owned"; fi
printf '%s\n' '[Unit]' 'Description=Periodic WireGuard Subnet reconcile' '[Timer]' "Unit=${SVC_NAME}.service" > "$unit_fixture/legacy.timer"
persistence_unit_owned "$unit_fixture/legacy.timer" timer || fail "legacy timer unit rejected"
if persistence_unit_owned "$unit_fixture/legacy.timer" service; then fail "timer unit accepted as service"; fi
rm -rf "$unit_fixture"
pass "systemd unit ownership accepts managed/legacy units and rejects foreign units"

install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
line_number() { grep -nF "$1" <<< "$2" | head -n1 | cut -d: -f1; }
stop_timer_line=$(line_number 'systemctl stop "$SVC_NAME.timer"' "$install_service_body")
disable_timer_line=$(line_number 'systemctl disable "$SVC_NAME.timer"' "$install_service_body")
start_reconcile_line=$(line_number 'systemctl start "$SVC_NAME.service"' "$install_service_body")
enable_timer_line=$(line_number 'systemctl enable "$SVC_NAME.timer"' "$install_service_body")
restart_timer_line=$(line_number 'systemctl restart "$SVC_NAME.timer"' "$install_service_body")
[[ -n "$stop_timer_line" && -n "$disable_timer_line" && -n "$start_reconcile_line" && -n "$enable_timer_line" && -n "$restart_timer_line" ]] || fail "persistence lifecycle steps missing"
(( stop_timer_line < disable_timer_line && disable_timer_line < start_reconcile_line && start_reconcile_line < enable_timer_line && enable_timer_line < restart_timer_line )) || fail "timer enabled before successful first reconcile"
uninstall_service_body=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
ownership_preflight_line=$(line_number 'persistence_unit_owned "$SVC_FILE" service' "$uninstall_service_body")
stop_uninstall_line=$(line_number 'systemctl stop "$timer_unit"' "$uninstall_service_body")
[[ -n "$ownership_preflight_line" && -n "$stop_uninstall_line" ]] && (( ownership_preflight_line < stop_uninstall_line )) || fail "service removal mutates units before ownership preflight"
pass "persistence update and removal ordering is fail-closed"

# Fresh-install regression: with no persisted pool, initialization must finish
# before persistence installation can trigger the first reconcile.
install_order_fixture=$(mktemp -d)
install_order_pool="$install_order_fixture/public_ips.txt"
install_order_reserved="$install_order_fixture/reserved_ip"
install_order_events="$install_order_fixture/events"
apt-get() { :; }
optimize_system() { printf '%s\n' optimize >> "$install_order_events"; }
install_self() { printf '%s\n' self >> "$install_order_events"; }
init_resources() {
    [[ ! -e "$install_order_pool" && ! -e "$install_order_reserved" ]] || return 1
    printf '%s\n' '198.51.100.10' > "$install_order_pool"
    printf '%s\n' '198.51.100.10' > "$install_order_reserved"
    printf '%s\n' init >> "$install_order_events"
}
install_persistence_service() {
    [[ -s "$install_order_pool" && -s "$install_order_reserved" ]] || return 1
    printf '%s\n' reconcile >> "$install_order_events"
}
install_dependencies || fail "fresh install failed with an initially absent SNAT pool"
[[ "$(paste -sd, "$install_order_events")" == "optimize,self,init,reconcile" ]] || \
    fail "first reconcile ran before public IP pool/reserved address initialization"
unset -f apt-get optimize_system install_self init_resources install_persistence_service
rm -rf "$install_order_fixture"
pass "fresh install initializes SNAT pool and reserved address before first reconcile"

# Atomic replacement failures must preserve the original file and clean temp files.
atomic_fixture=$(mktemp -d)
atomic_file="$atomic_fixture/state.json"
printf '%s\n' '{"before":"preserved"}' > "$atomic_file"
mv() { return 1; }
if atomic_jq "$atomic_file" --arg value "after" '.state = $value'; then
    fail "atomic_jq reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_jq damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_jq left a temporary file after rename failure"; fi
if atomic_write_str "$atomic_file" '{"changed":"no"}'; then
    fail "atomic_write_stdin reported success when rename failed"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "atomic_write_stdin damaged original file after rename failure"
if compgen -G "\${atomic_file}.*" >/dev/null; then fail "atomic_write_stdin left a temporary file after rename failure"; fi
unset -f mv
rm -rf "$atomic_fixture"
pass "atomic JSON and text write failures preserve original files and clean temporary files"

# Ownership checks must prevent delete operations from touching unrelated
# WireGuard configurations while retaining manifest and legacy-map discovery.
ownership_config=$(mktemp -d)
ownership_state=$(mktemp -d)
cat > "$ownership_config/wgowned.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.40.0.1/24
EOF
cat > "$ownership_config/wgunowned.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24
EOF
printf '%s\n' '{}' > "$ownership_config/route_mappings_wglegacy.json"
printf '%s\n' 'wgmanifest' > "$ownership_state/managed_interfaces"
is_managed_interface wgowned "$ownership_config" "$ownership_state" || fail "marked interface not recognized as managed"
is_managed_interface wglegacy "$ownership_config" "$ownership_state" || fail "legacy mapping interface not recognized as managed"
is_managed_interface wgmanifest "$ownership_config" "$ownership_state" || fail "manifest interface not recognized as managed"
if is_managed_interface wgunowned "$ownership_config" "$ownership_state"; then
    fail "unowned WireGuard config incorrectly recognized as managed"
fi
rm -rf "$ownership_config" "$ownership_state"
pass "destructive interface operations enforce script ownership"
# Keep unit tests independent of privileged system log paths.
err() { :; }
warn() { :; }

validate_ip 192.0.2.1 || fail "canonical IPv4 rejected"
if validate_ip 192.000.2.1; then fail "leading-zero IPv4 accepted"; fi
if validate_ip 192.0.2.999; then fail "out-of-range IPv4 accepted"; fi
if validate_ip 192.0.2.123456; then fail "oversized IPv4 octet accepted"; fi
if validate_ip "10..10.1.1"; then fail "empty IPv4 octet accepted"; fi
if validate_ip "10.10.1.1.1"; then fail "extra IPv4 octet accepted"; fi
pass "strict IPv4 octet validation"

# DNS is configurable but remains ordinary full-tunnel traffic (no DNS NAT).
validate_dns_servers "8.8.8.8, 1.1.1.1" || fail "valid DNS resolver list rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "8.8.8.8, 1.1.1.1" ]] || fail "DNS resolver normalization failed"
validate_dns_servers "9.9.9.9" || fail "single custom DNS resolver rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "9.9.9.9" ]] || fail "single DNS resolver was not preserved"
if validate_dns_servers "8.8.8.8,not-an-ip"; then fail "invalid DNS resolver accepted"; fi
if validate_dns_servers "0.0.0.0"; then fail "unspecified DNS resolver accepted"; fi
for bad_dns in "127.0.0.1" "169.254.1.1" "224.0.0.1" "255.255.255.255"; do
    if validate_dns_servers "$bad_dns"; then fail "unusable special DNS resolver accepted: $bad_dns"; fi
done
validate_dns_servers "10.0.0.53,192.168.1.1" || fail "private routed DNS resolvers rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "10.0.0.53, 192.168.1.1" ]] || fail "private DNS resolver list was not preserved"
if validate_dns_servers "8.8.8.8,1.1.1.1,9.9.9.9,4.2.2.2,4.2.2.1"; then fail "more than four DNS resolvers accepted"; fi
grep -Fq 'DNS = ${dns_servers}' "$script" || fail "generated client profile does not use selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$script" || fail "client profile is not full tunnel"
pass "custom DNS resolver validation and full-tunnel profile generation"


# Generate an isolated multi-interface nftables ruleset.
tmp_config=$(mktemp -d)
trap 'rm -rf "$tmp_config"' EXIT
cat > "$tmp_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.11.0.1/24
ListenPort = 51820

[Peer]
AllowedIPs = 192.168.88.0/24, 10.11.0.2/32
EOF
cat > "$tmp_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.12.0.1/24
ListenPort = 51821

[Peer]
AllowedIPs = 192.168.99.0/24, 10.12.0.2/32
EOF
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg1.json"
nft_batch=$(mktemp)
build_nft_batch "$nft_batch" eth0 "$tmp_config" || fail "nftables batch generation failed"

grep -Fq 'flush chain ip wg_subnet forward' "$nft_batch" || fail "owned forward chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet input' "$nft_batch" || fail "owned input chain is not transactionally flushed"
grep -Fq 'flush chain ip wg_subnet postrouting' "$nft_batch" || fail "owned NAT chain is not transactionally flushed"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$nft_batch" || fail "wg0 outbound forwarding rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" ct state established,related accept' "$nft_batch" || fail "wg0 stateful return rule missing"
grep -Fq 'iifname "eth0" oifname "wg0" drop' "$nft_batch" || fail "wg0 unsolicited WAN ingress drop missing"
grep -Fq 'iifname "eth0" udp dport 51820 accept' "$nft_batch" || fail "wg0 scoped UDP input rule missing"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$nft_batch" || fail "wg0 downstream SNAT mapping missing"
grep -Fq 'iifname "wg1" ip saddr 192.168.99.2 oifname "eth0" snat to 1.1.1.1' "$nft_batch" || fail "wg1 independent SNAT mapping missing"
if grep -Eq 'dnat|prerouting|flush ruleset' "$nft_batch"; then fail "DNAT or global ruleset flush found in nftables batch"; fi
nft_batch_wan2=$(mktemp)
build_nft_batch "$nft_batch_wan2" eth1 "$tmp_config" || fail "WAN-switch nftables batch generation failed"
grep -Fq 'oifname "eth1"' "$nft_batch_wan2" || fail "WAN switch did not update output-interface rules"
if grep -Fq 'oifname "eth0"' "$nft_batch_wan2"; then fail "stale WAN interface remains after rebuild"; fi
rm -f "$nft_batch" "$nft_batch_wan2"
pass "native nftables multi-interface routing, SNAT, INPUT and WAN-switch rules"

if validate_nft_ifname 'eth0; flush ruleset'; then fail "nftables interface injection accepted"; fi
validate_nft_ifname eth0 || fail "valid WAN interface rejected"
pass "nftables interface-name validation"

# nft -c validates first; nft -f is the single transactional apply operation.
mock_nft_calls=()
nft() {
    mock_nft_calls+=("$*")
    if [[ "$1" == "-f" ]]; then return 1; fi
    return 0
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "failed nftables apply reported success"; fi
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "nftables apply did not use exactly check+transaction calls"
[[ "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nftables syntax check did not run first"
[[ "${mock_nft_calls[1]}" == "-f $mock_batch" ]] || fail "nftables transaction apply missing"
unset -f nft
rm -f "$mock_batch"
pass "nftables transaction precheck and failure propagation"

# A same-named nftables table is not sufficient proof of ownership. Refuse
# to reconcile or uninstall when it contains an unmanaged chain/rule.
ownership_fixture=$(mktemp -d)
cat > "$ownership_fixture/table.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "wg0" oifname "eth0" accept comment "wg-subnet-managed"
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-chain.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
 chain shared {
  type filter hook input priority filter; policy accept;
 }
}
EOF
cat > "$ownership_fixture/foreign-rule.txt" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  tcp dport 22 accept
 }
 chain input {
  type filter hook input priority filter; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}
EOF
mock_nft_table="$ownership_fixture/table.txt"
mock_nft_foreign_chain=0
mock_nft_foreign_rule=0
nft() {
    case "$1 $2 $3" in
        "list table ip")
            if [ "$mock_nft_foreign_chain" = 1 ]; then cat "$ownership_fixture/foreign-chain.txt"
            elif [ "$mock_nft_foreign_rule" = 1 ]; then cat "$ownership_fixture/foreign-rule.txt"
            else cat "$mock_nft_table"; fi ;;
        "list chain ip")
            local chain="${5:-}"
            local file="$mock_nft_table"
            [ "$mock_nft_foreign_chain" = 1 ] && file="$ownership_fixture/foreign-chain.txt"
            [ "$mock_nft_foreign_rule" = 1 ] && file="$ownership_fixture/foreign-rule.txt"
            awk -v wanted="$chain" '
                $1 == "chain" && $2 == wanted { printing = 1 }
                printing { print }
                printing && /^ *}/ { exit }
            ' "$file"
            grep -q "chain $chain" "$file" ;;
        *) return 1 ;;
    esac
}
# Keep nft output out of grep -q pipelines: with pipefail, an early grep exit
# can turn a valid base-chain match into a false negative via SIGPIPE.
if awk '/nft list chain/ && index($0, "| grep -Fq") { found = 1 } END { exit !found }' "$script"; then
    fail "nft base-chain validation still uses a grep -q pipeline"
fi
nft_table_ownership_valid || fail "script-owned nftables table rejected"
mock_nft_foreign_chain=1
if nft_table_ownership_valid; then fail "foreign nftables chain was treated as script-owned"; fi
mock_nft_foreign_chain=0
mock_nft_foreign_rule=1
if nft_table_ownership_valid; then fail "unmanaged nftables rule was treated as script-owned"; fi
unset -f nft
rm -rf "$ownership_fixture"
pass "nftables table, chain and rule ownership fail-closed checks"

ensure_nftables_body=$(sed -n '/^ensure_nftables() {/,/^}/p' "$script")
ensure_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$ensure_nftables_body" | head -n1 | cut -d: -f1)
ensure_create_table_line=$(grep -n 'nft add table ip wg_subnet' <<< "$ensure_nftables_body" | cut -d: -f1)
[[ -n "$ensure_ownership_line" && -n "$ensure_create_table_line" ]] || fail "nftables initialization ownership preflight missing"
(( ensure_ownership_line < ensure_create_table_line )) || fail "nftables table mutation occurs before ownership preflight"
uninstall_nft_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
uninstall_ownership_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_nft_body" | head -n1 | cut -d: -f1)
uninstall_delete_table_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_nft_body" | cut -d: -f1)
[[ -n "$uninstall_ownership_line" && -n "$uninstall_delete_table_line" ]] || fail "nftables uninstall ownership preflight missing"
(( uninstall_ownership_line < uninstall_delete_table_line )) || fail "nftables table deletion occurs before ownership preflight"



# Repeated WAN transitions must always render a complete replacement batch.
for transition_wan in eth1 eth0 eth1; do
    transition_batch=$(mktemp)
    build_nft_batch "$transition_batch" "$transition_wan" "$tmp_config" || fail "WAN transition batch failed for $transition_wan"
    grep -Fq "oifname \"$transition_wan\"" "$transition_batch" || fail "WAN transition omitted active interface $transition_wan"
    if grep -Fq 'oifname "eth0"' "$transition_batch" && [ "$transition_wan" != eth0 ]; then
        fail "stale eth0 rule survived transition to $transition_wan"
    fi
    if grep -Fq 'oifname "eth1"' "$transition_batch" && [ "$transition_wan" != eth1 ]; then
        fail "stale eth1 rule survived transition to $transition_wan"
    fi
    rm -f "$transition_batch"
done
pass "repeated WAN eth0/eth1 transitions produce no stale-interface rules"

# Removing one interface's mapping must leave the other interface's rules intact.
delete_fixture=$(mktemp -d)
cp "$tmp_config/wg0.conf" "$tmp_config/wg1.conf" "$delete_fixture/"
cp "$tmp_config/route_mappings_wg0.json" "$tmp_config/route_mappings_wg1.json" "$delete_fixture/"
rm -f "$delete_fixture/route_mappings_wg1.json"
delete_batch=$(mktemp)
build_nft_batch "$delete_batch" eth0 "$delete_fixture" || fail "remaining-interface batch failed after mapping removal"
grep -Fq 'iifname "wg0" oifname "eth0" accept' "$delete_batch" || fail "removing wg1 also removed wg0 forwarding"
grep -Fq 'ip saddr 192.168.88.2 oifname "eth0" snat to 8.8.8.8' "$delete_batch" || fail "removing wg1 also removed wg0 SNAT"
if grep -Fq 'wg1' "$delete_batch" || grep -Fq '192.168.99.2' "$delete_batch"; then
    fail "deleted wg1 mapping remains in the replacement batch"
fi
rm -rf "$delete_fixture"
rm -f "$delete_batch"
pass "interface removal rebuild preserves unaffected interface rules"

# Model nft's all-or-nothing transaction contract: a failed -f must not
# mutate the previously active ruleset; a failed -c must not submit -f.
mock_active_ruleset='previous-ruleset:wg0+wg1'
mock_nft_calls=()
mock_check_fail=0
nft() {
    mock_nft_calls+=("$*")
    case "$1" in
        -c)
            [ "$mock_check_fail" -eq 0 ] || return 1
            return 0 ;;
        -f)
            return 1 ;;
    esac
    return 1
}
mock_batch=$(mktemp)
if apply_nft_batch "$mock_batch"; then fail "transaction failure was reported as success"; fi
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft transaction changed the modeled active ruleset"
[[ "${#mock_nft_calls[@]}" -eq 2 ]] || fail "failed nft transaction did not perform check then apply"
mock_nft_calls=()
mock_check_fail=1
if apply_nft_batch "$mock_batch"; then fail "nft syntax-check failure was reported as success"; fi
[[ "${#mock_nft_calls[@]}" -eq 1 && "${mock_nft_calls[0]}" == "-c -f $mock_batch" ]] || fail "nft apply ran after syntax-check failure"
[[ "$mock_active_ruleset" == 'previous-ruleset:wg0+wg1' ]] || fail "failed nft precheck changed the modeled active ruleset"
unset -f nft
rm -f "$mock_batch"
pass "nft transaction and precheck failures preserve the prior active ruleset"

grep -Fq 'local deps=(wg wg-quick nft' "$script" || fail "nftables is not a required runtime dependency"
grep -Fq 'nftables wireguard-tools qrencode curl jq' "$script" || fail "nftables package set is incomplete"
if grep -Eq 'iptables-save|iptables-persistent|netfilter-persistent|IPTABLES_RULES' "$script"; then
    fail "legacy iptables persistence remains active"
fi
if grep -Fq 'flush ruleset' "$script"; then fail "global nftables ruleset flush is forbidden"; fi
grep -Fq 'nft delete table ip wg_subnet' "$script" || fail "owned IPv4 nftables table uninstall missing"
grep -Fq 'WantedBy=multi-user.target' "$script" || fail "boot-time nftables restore service is not enabled"
install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
for required_cmd in 'systemctl daemon-reload' 'systemctl enable "$SVC_NAME.service"' 'systemctl enable "$SVC_NAME.timer"' 'systemctl start "$SVC_NAME.service"' 'systemctl restart "$SVC_NAME.timer"'; do
    grep -Fq "$required_cmd" <<< "$install_service_body" || fail "systemd installer command missing: $required_cmd"
done
if grep -Fq '|| true' <<< "$install_service_body"; then
    fail "systemd install masks a critical service/timer failure"
fi
pass "nftables-only dependency, scoped cleanup and boot restore"

if awk '
    /^(remove_legacy_iptables_rules|legacy_iptables_cleanup_preflight)\(\) \{/ { inside = 1 }
    inside && /^}/ { inside = 0; next }
    /^[[:space:]]*(iptables|command -v iptables)[[:space:]]/ && !inside { bad = 1 }
    END { exit bad }
' "$script"; then
    :
else
    fail "iptables commands exist outside the one-time legacy migration cleanup"
fi
restart_body=$(sed -n '/^restart_interface_impl() {/,/^}/p' "$script")
grep -Fq '接口已启动，但 nftables 规则同步失败' <<< "$restart_body" || fail "restart reports success when nftables reconcile fails"
delete_iface_body=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
grep -Fq 'nftables 规则同步失败' <<< "$delete_iface_body" || fail "interface deletion hides nftables reconcile failure"
pass "native nftables backend is exclusive outside legacy cleanup and lifecycle errors are surfaced"

# Ownership manifest must include managed interfaces but never claim unrelated
# WireGuard configurations in the shared /etc/wireguard directory.
owned_config=$(mktemp -d)
owned_state=$(mktemp -d)
record_managed_interface wg0 "$owned_state" || fail "cannot record owned interface"
printf '{}' > "$owned_config/route_mappings_wg1.json"
printf '%s\n' '# Managed-By: wg-subnet' '[Interface]' > "$owned_config/wg2.conf"
printf '%s\n' '[Interface]' > "$owned_config/wg3.conf"
mapfile -t owned_ifaces < <(list_managed_interfaces "$owned_config" "$owned_state")
[[ "${#owned_ifaces[@]}" -eq 3 ]] || fail "owned interface discovery missed or overclaimed interfaces"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg0 || fail "manifest interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg1 || fail "legacy mapping interface missing"
printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg2 || fail "marked config interface missing"
if printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg3; then fail "unowned WireGuard config was claimed"; fi
forget_managed_interface wg0 "$owned_state" || fail "cannot forget removed interface"
if grep -Fxq wg0 "$owned_state/managed_interfaces" 2>/dev/null; then fail "removed interface remains in ownership manifest"; fi
rm -rf "$owned_config" "$owned_state"
pass "managed interface manifest and legacy ownership discovery"

mock_service_active=1
mock_link_exists=1
mock_delete_fail=0
systemctl() {
    case "$1" in
        stop) return 0 ;;
        is-active) [ "$mock_service_active" -eq 1 ] ;;
        *) return 0 ;;
    esac
}
iface_link_exists() { [ "$mock_link_exists" -eq 1 ]; }
ip() {
    if [[ "$1" == link && "$2" == delete ]]; then
        [ "$mock_delete_fail" -eq 0 ] || return 1
        mock_link_exists=0
        return 0
    fi
    return 1
}
if stop_managed_interface wg0; then fail "active systemd interface was allowed to be deleted"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "active interface device was deleted despite stop failure"
mock_service_active=0
mock_link_exists=1
stop_managed_interface wg0 || fail "inactive service with removable link was not stopped"
[[ "$mock_link_exists" -eq 0 ]] || fail "interface link remained after successful stop"
mock_link_exists=1
mock_delete_fail=1
if stop_managed_interface wg0; then fail "failed link deletion reported success"; fi
[[ "$mock_link_exists" -eq 1 ]] || fail "failed link deletion changed mocked device state"
unset -f systemctl iface_link_exists ip
iface_link_exists() { ip link show "$1" >/dev/null 2>&1; }
pass "interface stop refuses active services and propagates link deletion failures"

delete_order=$(sed -n '/^delete_interface_impl() {/,/^}/p' "$script")
stop_line=$(grep -n 'stop_managed_interface' <<< "$delete_order" | cut -d: -f1)
disable_line=$(grep -n 'systemctl disable "wg-quick@\${iface}"' <<< "$delete_order" | cut -d: -f1)
stage_config_line=$(grep -n 'mv "${CONFIG_DIR}/${iface}.conf" "$staged_config"' <<< "$delete_order" | cut -d: -f1)
reconcile_line=$(grep -n 'reconcile_impl 1' <<< "$delete_order" | head -n1 | cut -d: -f1)
remove_config_line=$(grep -n 'rm -f "$staged_config"' <<< "$delete_order" | tail -n1 | cut -d: -f1)
[[ -n "$stop_line" && -n "$disable_line" && -n "$stage_config_line" && -n "$reconcile_line" && -n "$remove_config_line" ]] || fail "safe interface deletion stages missing"
(( stop_line < disable_line && disable_line < stage_config_line && stage_config_line < reconcile_line && reconcile_line < remove_config_line )) || fail "interface config removed before nftables reconcile or autostart disable"
grep -Fq '无法禁用接口自启动，保留接口配置并尝试恢复接口' <<< "$delete_order" || fail "autostart disable failure is not fail-closed"
disable_failure_block=$(sed -n '/systemctl disable "wg-quick@\${iface}" .*|| {/,/^    }/p' <<< "$delete_order")
grep -Fq 'start_interface_impl "$iface"' <<< "$disable_failure_block" || fail "interface is not restarted when autostart disable fails"
grep -Fq '恢复接口配置失败' <<< "$delete_order" || fail "failed nftables reconcile does not restore staged interface config"
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
create_body=$(sed -n '/^create_interface_impl() {/,/^}/p' "$script")
grep -Fq 'while true; do' <<< "$create_body" || fail "server tunnel IP prompt does not allow retry after invalid input"
grep -Fq '创建阶段: 启动 WireGuard 接口' <<< "$create_body" || fail "interface startup stage timing marker missing"
grep -Fq '创建阶段: 同步 nftables 规则' <<< "$create_body" || fail "nftables reconcile stage timing marker missing"
start_impl=$(sed -n '/^start_interface_impl() {/,/^}/p' "$script")
grep -Fq 'systemd start' <<< "$start_impl" || fail "systemd start timing marker missing"
grep -Fq 'wg-quick up' <<< "$start_impl" || fail "wg-quick fallback timing marker missing"
config_write_line=$(grep -n 'cat > "$config_tmp"' <<< "$create_body" | cut -d: -f1)
manifest_line=$(grep -n 'record_managed_interface "$iface"' <<< "$create_body" | cut -d: -f1)
start_line=$(grep -n 'start_interface_impl "$iface"' <<< "$create_body" | cut -d: -f1)
reconcile_create_line=$(grep -n 'if ! reconcile_impl 1' <<< "$create_body" | cut -d: -f1)
[[ -n "$config_write_line" && -n "$manifest_line" && -n "$start_line" && -n "$reconcile_create_line" ]] || fail "interface creation transaction stages missing"
(( config_write_line < manifest_line && manifest_line < start_line && start_line < reconcile_create_line )) || fail "interface ownership is recorded before atomic config creation or resources start too early"
grep -Fq '接口启动失败且无法确认接口已停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "partial interface startup failure may delete files while interface remains active"
grep -Fq 'cleanup_new_interface_state "$iface"' <<< "$create_body" || fail "interface creation does not centralize ownership-safe cleanup"
grep -Fq '新接口无法安全停止，保留配置、映射和所有权记录' <<< "$create_body" || fail "failed interface creation may delete files while interface remains active"
grep -Fq 'atomic_write_str "$mf" "{}"' <<< "$create_body" || fail "interface mapping is not atomically initialized"
grep -Fq 'list_managed_interfaces' <<< "$uninstall_body" || fail "uninstall does not use ownership inventory"
grep -Fq 'stop_managed_interface' <<< "$uninstall_body" || fail "uninstall does not stop owned interfaces first"
uninstall_stop_line=$(grep -n 'stop_managed_interface "$iface"' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_nft_preflight_line=$(grep -n 'nft_table_ownership_valid' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
uninstall_iptables_preflight_line=$(grep -n 'legacy_iptables_cleanup_preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_persistence_preflight_line=$(grep -n 'cleanup_legacy_iptables_persistence "" preflight ||' <<< "$uninstall_body" | cut -d: -f1)
uninstall_systemd_preflight_line=$(grep -n 'persistence_unit_owned "$SVC_FILE" service' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$uninstall_stop_line" && -n "$uninstall_nft_preflight_line" && -n "$uninstall_iptables_preflight_line" && -n "$uninstall_persistence_preflight_line" && -n "$uninstall_systemd_preflight_line" ]] || fail "full uninstall preflight stages are incomplete"
(( uninstall_nft_preflight_line < uninstall_stop_line && uninstall_iptables_preflight_line < uninstall_stop_line && uninstall_persistence_preflight_line < uninstall_stop_line && uninstall_systemd_preflight_line < uninstall_stop_line )) || fail "uninstall stops interfaces before all resource ownership preflights"
if grep -Eq 'rm -rf "\$CONFIG_DIR"|apt-get remove|apt-get purge' <<< "$uninstall_body"; then
    fail "uninstall deletes shared WireGuard directory or shared packages"
fi
grep -Fq 'SYSCTL_FILE' <<< "$uninstall_body" || fail "uninstall does not remove its owned sysctl drop-in"
persistence_uninstall=$(sed -n '/^uninstall_persistence_service() {/,/^}/p' "$script")
grep -Fq 'systemctl disable "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall leaves an enabled systemd service symlink"
grep -Fq 'systemctl is-active --quiet "$timer_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify timer is stopped"
grep -Fq 'systemctl is-enabled --quiet "$service_unit"' <<< "$persistence_uninstall" || fail "uninstall does not verify service is disabled"

# Mock systemd to prove a never-installed unit is harmless and an active unit
# that refuses to stop prevents deletion of the service files.
(
    mock_mode=missing
    mock_rm_called=0
    mock_calls=()
    systemctl() {
        mock_calls+=("$*")
        case "$1" in
            stop|disable)
                [ "$mock_mode" != missing ] || return 1
                if [ "$mock_mode" = active ] && [ "$1" = stop ] && [ "$2" = wg-subnet-reconcile.timer ]; then return 1; fi
                return 0 ;;
            is-active)
                [ "$mock_mode" = active ] && [ "$3" = wg-subnet-reconcile.timer ] ;;
            is-enabled) return 1 ;;
            daemon-reload) return 0 ;;
            *) return 0 ;;
        esac
    }
    rm() { mock_rm_called=1; return 0; }
    ok() { :; }
    err() { :; }
    # A never-installed unit returns errors from stop/disable but is not active/enabled.
    if ! uninstall_persistence_service; then
        printf 'missing-unit cleanup failed; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    mock_mode=active
    mock_rm_called=0
    if uninstall_persistence_service; then
        printf 'active-unit cleanup unexpectedly succeeded; calls: %s\\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    [ "$mock_rm_called" -eq 0 ] || { printf 'systemd files removed while timer active\\n' >&2; exit 1; }
) || fail "systemd uninstall does not safely handle missing/active units"
pass "systemd uninstall handles absent units and refuses active-unit cleanup"
grep -Fq 'uninstall_persistence_service ||' <<< "$uninstall_body" || fail "full uninstall ignores systemd cleanup failure"
legacy_cleanup_line=$(grep -n 'remove_legacy_iptables_rules' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
nft_delete_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$legacy_cleanup_line" && -n "$nft_delete_line" ]] || fail "full uninstall cleanup order is incomplete"
(( legacy_cleanup_line < nft_delete_line )) || fail "nftables table is deleted before legacy migration cleanup succeeds"
pass "interface deletion ordering and scoped full uninstall"

uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$uninstall_body" || fail "uninstall may delete a user-supplied public IP pool"
grep -Fq '删除接口配置或映射失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores interface config/mapping deletion failures"
grep -Fq '删除接口客户端目录失败，保留所有权状态以便重试' <<< "$uninstall_body" || fail "uninstall ignores client directory deletion failures"
grep -Fq '删除本脚本创建的公网 IP 池失败' <<< "$uninstall_body" || fail "uninstall ignores owned public IP pool deletion failures"
grep -Fq '删除本脚本 sysctl 配置失败' <<< "$uninstall_body" || fail "uninstall ignores owned sysctl deletion failures"
grep -Fq '删除本脚本安装文件失败' <<< "$uninstall_body" || fail "uninstall ignores installed script deletion failures"
grep -Fq '删除本脚本状态目录失败' <<< "$uninstall_body" || fail "uninstall ignores state directory deletion failures"
init_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$init_body" || fail "newly generated public IP pool ownership is not recorded"
grep -Fq '# Managed-By: wg-subnet' "$script" || fail "new WireGuard configs lack ownership marker"
install_body=$(sed -n '/^install_dependencies() {/,/^}/p' "$script")
if grep -Eq '(cron|iftop|irqbalance|iputils-ping)' <<< "$install_body"; then
    fail "installer still installs unrelated optional packages"
fi
optimize_body=$(sed -n '/^optimize_system() {/,/^}/p' "$script")
if grep -Eq '/etc/sysctl.conf|/etc/default/irqbalance|tcp_congestion_control|netdev_max_backlog' <<< "$optimize_body"; then
    fail "system optimizer still overwrites shared global tuning files"
fi
grep -Fq 'net.ipv4.ip_forward=1' <<< "$optimize_body" || fail "minimal forwarding sysctl is missing"
pass "public IP pool ownership and minimal system integration"
if grep -Eq 'add-apt-repository|backports\.list|sources\.list\.d' <<< "$install_body"; then
    fail "installer modifies global apt repository configuration"
fi
grep -Fq 'nftables wireguard-tools qrencode curl jq' <<< "$install_body" || fail "installer package set is incomplete"
pass "installer does not alter global apt repository configuration"
health_body=$(sed -n '/^health_check_impl() {/,/^}/p' "$script")
grep -Fq "type filter hook forward" <<< "$health_body" || fail "health check does not validate forward base-chain type"
grep -Fq "type filter hook input" <<< "$health_body" || fail "health check does not validate input base-chain type"
grep -Fq "type nat hook postrouting" <<< "$health_body" || fail "health check does not validate NAT base-chain type"
grep -Fq '发现旧 WAN 或非当前 WAN 的脚本托管规则' <<< "$health_body" || fail "health check does not detect stale WAN rules"
grep -Fq '发现已移除的 DNAT 或 DNS 拦截规则' <<< "$health_body" || fail "health check does not detect forbidden DNAT or DNS interception rules"
grep -Fq "printf '%s\\\\n' \"nftables transaction validation/application failed\"" "$script" && fail "reconcile failure marker contains a literal escaped newline"
grep -Fq "printf '%s\n' \"nftables transaction validation/application failed\"" "$script" || fail "reconcile failure marker write missing"
pass "nftables base-chain, stale-WAN and failure-marker health checks"

# WAN and every mapped interface must be validated before creating or mutating
# any owned nftables chain.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
wan_preflight_line=$(grep -n 'wan=$(get_wan_iface)' <<< "$reconcile_body" | cut -d: -f1)
nft_setup_line=$(grep -n 'ensure_nftables' <<< "$reconcile_body" | cut -d: -f1)
iface_preflight_line=$(grep -n 'conf_exists "$iface"' <<< "$reconcile_body" | head -n1 | cut -d: -f1)
[[ -n "$wan_preflight_line" && -n "$nft_setup_line" && -n "$iface_preflight_line" ]] || fail "nftables reconcile preflight missing"
(( wan_preflight_line < nft_setup_line && iface_preflight_line < nft_setup_line )) || fail "nftables mutation can occur before WAN/interface preflight"
pass "WAN and mapped-interface preflight precedes nftables setup"

legacy_block=$(sed -n '/^remove_legacy_iptables_rules() {/,/^}/p' "$script")
[[ -n "$legacy_block" ]] || fail "legacy compatibility cleanup function missing"
grep -Fq 'legacy_iptables_chain_is_owned "" WG_FORWARD' <<< "$legacy_block" || fail "legacy FORWARD chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_SNAT' <<< "$legacy_block" || fail "legacy SNAT chain ownership is not verified"
grep -Fq 'legacy_iptables_chain_is_owned nat WG_DNAT' <<< "$legacy_block" || fail "legacy DNAT chain ownership is not verified"
grep -Fq 'iptables -D FORWARD -j WG_FORWARD' <<< "$legacy_block" || fail "legacy owned FORWARD hook cleanup missing"
grep -Fq 'iptables -t nat -D POSTROUTING -j WG_SNAT' <<< "$legacy_block" || fail "legacy owned SNAT hook cleanup missing"
if grep -Eq 'iptables -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)|iptables -t (filter|nat) -F (INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)([[:space:]]|$)' <<< "$legacy_block"; then
    fail "legacy migration cleanup flushes a built-in chain"
fi
pass "legacy migration removes only script-owned iptables chains"

# Ambiguous same-name chains are not proof of ownership: leave the
# persisted firewall file byte-for-byte intact and fail closed.
ambiguous_rules_file=$(mktemp)
cat > "$ambiguous_rules_file" <<'EOF'
*filter
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -p tcp --dport 22 -j ACCEPT
COMMIT
EOF
ambiguous_before=$(cat "$ambiguous_rules_file")
if cleanup_legacy_iptables_persistence "$ambiguous_rules_file"; then
    fail "ambiguous legacy chain was treated as script-owned"
fi
[[ "$(cat "$ambiguous_rules_file")" == "$ambiguous_before" ]] || fail "ambiguous legacy rules file was modified"
rm -f "$ambiguous_rules_file"
pass "legacy persistence cleanup fails closed for ambiguous shared chain names"

legacy_rules_file=$(mktemp)
cat > "$legacy_rules_file" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT
-A FORWARD -j WG_FORWARD
-A WG_FORWARD -i wg0 -o eth0 -j ACCEPT
-A FORWARD -j OTHER_SERVICE
COMMIT
*nat
:POSTROUTING ACCEPT [0:0]
:WG_SNAT - [0:0]
:WG_DNAT - [0:0]
-A POSTROUTING -j WG_SNAT
-A PREROUTING -j WG_DNAT
-A WG_SNAT -s 192.168.88.2 -o eth0 -j SNAT --to-source 8.8.8.8
-A WG_DNAT -d 8.8.8.8 -j DNAT --to-destination 192.168.88.2
COMMIT
EOF
cleanup_legacy_iptables_persistence "$legacy_rules_file" || fail "legacy iptables persistence cleanup failed"
grep -Fq -- '-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT' "$legacy_rules_file" || fail "unowned INPUT rule was removed"
grep -Fq -- '-A FORWARD -j OTHER_SERVICE' "$legacy_rules_file" || fail "unrelated FORWARD rule was removed"
if grep -Eq '^:WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain declarations remain in persisted rules"
fi
if grep -Eq '^-A WG_(SNAT|FORWARD|DNAT) ' "$legacy_rules_file"; then
    fail "script-owned legacy chain rules remain in persisted rules"
fi
if grep -Eq '^-A (POSTROUTING -j WG_SNAT|FORWARD -j WG_FORWARD|PREROUTING -j WG_DNAT)$' "$legacy_rules_file"; then
    fail "script-owned legacy hooks remain in persisted rules"
fi
rm -f "$legacy_rules_file"
pass "legacy persistence cleanup preserves unrelated firewall rules"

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
printf '%s\n' '{"192.168.88.2":"8.8.8.8"}' > "$tmp_config/route_mappings_wg0.json"
if validate_public_ip_state "$tmp_config" "$pool_file" "$reserved_file"; then fail "server-reserved public IP was assigned to a downstream device"; fi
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

# Integrated multi-interface/multi-peer regression: every downstream device
# receives a unique SNAT address and DNS remains ordinary full-tunnel traffic.
integration_config=$(mktemp -d)
integration_pool=$(mktemp)
integration_reserved=$(mktemp)
cat > "$integration_config/wg0.conf" <<'EOF'
[Interface]
Address = 10.21.0.1/24
ListenPort = 51830
[Peer]
AllowedIPs = 192.168.88.0/24, 10.21.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.21.0.3/32
EOF
cat > "$integration_config/wg1.conf" <<'EOF'
[Interface]
Address = 10.22.0.1/24
ListenPort = 51831
[Peer]
AllowedIPs = 192.168.99.0/24, 10.22.0.2/32
EOF
printf '%s\n' 8.8.8.8 1.1.1.1 9.9.9.9 4.4.4.4 5.5.5.5 > "$integration_pool"
printf '%s\n' 8.8.8.8 > "$integration_reserved"
printf '%s\n' '{"192.168.88.2":"4.4.4.4","192.168.88.3":"9.9.9.9","192.168.89.2":"5.5.5.5"}' > "$integration_config/route_mappings_wg0.json"
printf '%s\n' '{"192.168.99.2":"1.1.1.1"}' > "$integration_config/route_mappings_wg1.json"
validate_public_ip_state "$integration_config" "$integration_pool" "$integration_reserved" || fail "integrated multi-interface public IP validation failed"
integration_batch=$(mktemp)
build_nft_batch "$integration_batch" eth0 "$integration_config" || fail "integrated multi-interface nftables batch failed"
[[ "$(grep -c 'snat to' "$integration_batch")" -eq 4 ]] || fail "integrated ruleset does not contain four independent SNAT mappings"
for iface in wg0 wg1; do
    grep -Fq "iifname \"$iface\" oifname \"eth0\" accept" "$integration_batch" || fail "missing full-tunnel forwarding for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" ct state established,related accept" "$integration_batch" || fail "missing conntrack return for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" drop" "$integration_batch" || fail "missing unsolicited WAN ingress drop for $iface"
done
if grep -Eiq 'dnat|redirect|dport 53|sport 53|flush ruleset' "$integration_batch"; then
    fail "integrated ruleset contains DNAT, DNS interception or global flush"
fi
rm -f "$integration_batch" "$integration_pool" "$integration_reserved"
rm -rf "$integration_config"
pass "integrated multi-interface, multi-peer, per-device SNAT and DNS full-tunnel regression"

# Exercise mapping state transitions on disk and verify each generated ruleset.
mapping_fixture=$(mktemp -d)
mapping_pool=$(mktemp)
mapping_reserved=$(mktemp)
cat > "$mapping_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.31.0.1/24
ListenPort = 51840
[Peer]
AllowedIPs = 192.168.88.0/24, 10.31.0.2/32
[Peer]
AllowedIPs = 192.168.89.0/24, 10.31.0.3/32
EOF
printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$mapping_pool"
printf '%s\n' 4.4.4.4 > "$mapping_reserved"
mapping_file_path="$mapping_fixture/route_mappings_wg0.json"
printf '%s\n' '{"192.168.88.2":"5.5.5.5"}' > "$mapping_file_path"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "initial mapping state rejected"
mapping_batch=$(mktemp)
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "initial mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "initial mapping should produce one SNAT rule"

atomic_jq "$mapping_file_path" --arg k "192.168.89.2" --arg v "6.6.6.6" '.[$k] = $v' || fail "adding second Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "two-Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "two-Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 2 ]] || fail "adding mapping did not create exactly two SNAT rules"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "new Peer mapping missing from generated rules"

atomic_jq "$mapping_file_path" --arg k "192.168.88.2" 'del(.[$k])' || fail "deleting first Peer mapping failed"
validate_public_ip_state "$mapping_fixture" "$mapping_pool" "$mapping_reserved" || fail "remaining Peer mapping state rejected"
build_nft_batch "$mapping_batch" eth0 "$mapping_fixture" || fail "remaining Peer mapping ruleset failed"
[[ "$(grep -c 'snat to' "$mapping_batch")" -eq 1 ]] || fail "deleting mapping did not remove exactly one SNAT rule"
grep -Fq 'iifname "wg0" ip saddr 192.168.89.2 oifname "eth0" snat to 6.6.6.6' "$mapping_batch" || fail "unmodified Peer mapping was not preserved"
if grep -Fq '192.168.88.2' "$mapping_batch"; then fail "deleted Peer mapping remains in generated rules"; fi

rm -f "$mapping_batch" "$mapping_pool" "$mapping_reserved"
rm -rf "$mapping_fixture"
pass "same-interface multi-Peer mapping add/delete rebuild consistency"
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

# The route-client flow must pass its selected interface to the tunnel-IP guard.
grep -Fq 'assert_tunnel_ip_available "$client_ip" "$iface" || return 1' "$script" || \
    fail "route-client tunnel IP guard omits the selected interface argument"
pass "route-client tunnel IP guard receives the selected interface under set -u"

# Used public IP enumeration must work under set -u and accept an isolated
# config root, otherwise allocated addresses can be offered again.
printf '%s\n' '{"192.168.88.2":"1.1.1.1"}' > "$tmp_config/route_mappings_wg0.json"
mapfile -t used_public < <(_list_used_public_ips "$tmp_config")
[[ "${#used_public[@]}" -eq 1 && "${used_public[0]}" == "1.1.1.1" ]] || \
    fail "used public IP lookup failed under strict unset-variable handling"
pass "used public IP lookup honors config root under set -u"


# An unavailable WAN must abort reconcile before even creating owned nftables chains.
wanless_config=$CONFIG_DIR
wanless_state=$STATE_DIR
mock_nft_invocations=0
mock_ensure_invocations=0
validate_public_ip_state() { return 0; }
get_wan_iface() { return 0; }
ensure_nftables() { mock_ensure_invocations=$((mock_ensure_invocations + 1)); return 0; }
nft() { mock_nft_invocations=$((mock_nft_invocations + 1)); return 0; }
if reconcile_impl 1; then fail "reconcile succeeded without a WAN interface"; fi
[[ "$mock_ensure_invocations" -eq 0 ]] || fail "WAN-less reconcile initialized or mutated nftables"
[[ "$mock_nft_invocations" -eq 0 ]] || fail "WAN-less reconcile invoked nft"
unset -f validate_public_ip_state get_wan_iface ensure_nftables nft
pass "WAN-unavailable reconcile exits before nftables mutation"
