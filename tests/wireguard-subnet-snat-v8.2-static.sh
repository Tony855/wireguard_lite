# If the reserved-IP state file is lost, recovery must skip addresses already
# assigned to downstream devices rather than blindly taking the pool's first row.
printf '%s\n' 5.5.5.5 4.4.4.4 6.6.6.6 > "$pool_consistency_pool"
rm -f "$pool_consistency_reserved"
recovery_available=$(_list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved") ||
    fail "pool state could not be evaluated while recovering a missing reserved IP"
read -r recovery_reserved _ <<< "$recovery_available"
[[ "$recovery_reserved" == 4.4.4.4 ]] || fail "reserved-IP recovery selected an address already used by a downstream mapping"
init_recovery_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq '_list_available_public_ips "$CONFIG_DIR" "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE"' <<< "$init_recovery_body" ||
    fail "init_resources does not recover the reserved address from currently unused pool entries"
printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$pool_consistency_pool"
printf '%s\n' 4.4.4.4 > "$pool_consistency_reserved"

pool_mapping_backup=$(mktemp)
cp -p "$pool_consistency_map" "$pool_mapping_backup" || fail "mapping rollback fixture backup failed"
atomic_jq "$pool_consistency_map" 'del(."192.168.88.2")' || fail "mapping deletion fixture update failed"
available_pool=$( _list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved" ) || fail "pool state rejected after mapping deletion"
[[ "$available_pool" == $'5.5.5.5\n6.6.6.6' ]] || fail "deleted mapping did not release its public IP back to the pool"
mv -f "$pool_mapping_backup" "$pool_consistency_map" || fail "mapping rollback fixture restore failed"
available_pool=$( _list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved" ) || fail "pool state rejected after mapping rollback"
[[ "$available_pool" == 6.6.6.6 ]] || fail "restored mapping did not reclaim its public IP"

cat > "$pool_consistency_root/wg1.conf" <<'EOF'
[Interface]
Address = 10.52.0.1/24
[Peer]
AllowedIPs = 192.168.89.0/24, 10.52.0.2/32
EOF
printf '%s\n' '{"192.168.89.2":"5.5.5.5"}' > "$pool_consistency_root/route_mappings_wg1.json"
if validate_public_ip_state "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved"; then
    fail "same public IP was accepted by mappings on separate interfaces"
fi
rm -rf "$pool_consistency_root"
rm -f "$pool_consistency_pool" "$pool_consistency_reserved"
pass "SNAT pool edits, reserved address, duplicate mappings and mapping rollback remain consistent"

# Ownership-manifest changes must use durable atomic replacement.
record_body=$(sed -n '/^record_managed_interface() {/,/^}/p' "$script")
forget_body=$(sed -n '/^forget_managed_interface() {/,/^}/p' "$script")
grep -Fq 'atomic_write_stdin "$manifest"' <<< "$record_body" || fail "ownership record is not durably atomically replaced"
grep -Fq 'atomic_write_stdin "$manifest"' <<< "$forget_body" || fail "ownership removal is not durably atomically replaced"
pass "ownership manifest record/removal use durable atomic writes"

# Public IP discovery includes explicit kernel-local routed /32s, but never
# arbitrary routes, gateways, non-public ranges, or duplicate candidates.
(
    ip() {
        case "$*" in
            "-4 addr show scope global")
                cat <<'EOF'
2: eth0    inet 8.8.8.8/24 scope global eth0
2: eth0    inet 10.20.0.2/24 scope global eth0
EOF
                ;;
            "-4 route show table local type local")
                cat <<'EOF'
local 8.8.8.8 dev eth0 proto kernel scope host src 8.8.8.8
local 1.1.1.1 dev lo proto static scope host
local 192.168.50.9 dev lo proto static scope host
local 100.64.1.9 dev lo proto static scope host
EOF
                ;;
            *) return 1 ;;
        esac
    }
    discovered=$(_public_ip_candidates) || exit 1
    expected=$(printf '%s\n' 1.1.1.1 8.8.8.8)
    [[ "$discovered" == "$expected" ]] || {
        printf 'unexpected local public-IP candidates: %s\n' "$discovered" >&2
        exit 1
    }
) || fail "public IP discovery includes routed local addresses and filters non-public/duplicate entries"

discovery_fixture=$(mktemp -d)
discovery_pool="$discovery_fixture/public_ips.txt"
discovery_reserved="$discovery_fixture/reserved_ip"
printf '%s\n' 203.0.113.77 > "$discovery_pool"
if detect_public_ips "$discovery_pool" "$discovery_reserved" >/dev/null 2>&1; then
    fail "public IP detection overwrote an existing operator-managed pool"
fi
[[ "$(cat "$discovery_pool")" == 203.0.113.77 ]] || fail "existing public IP pool was modified by detection"
rm -rf "$discovery_fixture"
pass "public IP discovery preserves existing pool and reserved/mapped state"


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

# Full uninstall must snapshot each managed interface's exact service state
# and restore it on every abort path before configuration files are removed.
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
restore_body=$(sed -n '/^restore_uninstall_interfaces() {/,/^}/p' "$script")
[[ -n "$uninstall_body" && -n "$restore_body" ]] || fail "transactional uninstall state recovery helpers missing"
grep -Fq 'systemctl is-active --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot active state"
grep -Fq 'systemctl is-enabled --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot enabled state"
grep -Fq 'restore_uninstall_interfaces interfaces interface_active interface_enabled' <<< "$uninstall_body" || fail "uninstall abort paths do not restore interface states"
grep -Fq 'systemctl enable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore enabled interfaces"
grep -Fq 'systemctl disable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve disabled interfaces"
grep -Fq 'systemctl start "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore previously active interfaces"
grep -Fq 'systemctl stop "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve previously inactive interfaces"
grep -Fq 'reconcile_impl 1' <<< "$restore_body" || fail "rollback does not rebuild the owned firewall table from persisted mappings"
pass "uninstall abort restores exact per-interface active/enabled states and reconciles owned firewall rules"

# Uninstall file transaction: staging uses same-filesystem rename and can restore
# the exact original path tree when a later commit stage fails.
transaction_root=$(mktemp -d)
transaction_stage=$(mktemp -d "$transaction_root/stage.XXXXXX")
transaction_file="$transaction_root/interface.conf"
printf '%s' 'preserve-me' > "$transaction_file"
transaction_manifest="$transaction_stage/manifest"
: > "$transaction_manifest"
stage_uninstall_path "$transaction_file" "$transaction_stage" 0 "$transaction_manifest" || fail "owned config staging failed"
[[ ! -e "$transaction_file" && -f "$transaction_stage/item.0" ]] || fail "staging did not atomically move the original file"
restore_staged_uninstall_paths "$transaction_manifest" || fail "staged config rollback failed"
[[ -f "$transaction_file" && "$(cat "$transaction_file")" == preserve-me ]] || fail "staged config rollback did not restore exact file contents"
rm -rf "$transaction_root"
pass "uninstall staged-file rollback restores original path and contents"

uninstall_transaction_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
stage_helper_body=$(sed -n '/^stage_uninstall_path() {/,/^}/p' "$script")
restore_files_body=$(sed -n '/^restore_staged_uninstall_paths() {/,/^}/p' "$script")
restore_units_body=$(sed -n '/^restore_uninstall_services() {/,/^}/p' "$script")
[[ -n "$uninstall_transaction_body" && -n "$stage_helper_body" && -n "$restore_files_body" && -n "$restore_units_body" ]] || fail "uninstall transaction helpers missing"
grep -Fq 'mktemp -d "${STATE_DIR}/uninstall-transaction.XXXXXX"' <<< "$uninstall_transaction_body" || fail "uninstall transaction staging directory missing"
grep -Fq '"${CONFIG_DIR}/${iface}.conf"' <<< "$uninstall_transaction_body" || fail "interface config is not staged"
grep -Fq '"${CONFIG_DIR}/route_mappings_${iface}.json"' <<< "$uninstall_transaction_body" || fail "mapping JSON is not staged"
grep -Fq '"${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body" || fail "client directory is not staged"
grep -Fq '"$PUBLIC_IP_FILE"' <<< "$uninstall_transaction_body" || fail "owned public IP pool is not staged"
grep -Fq '"$SYSCTL_FILE"' <<< "$uninstall_transaction_body" || fail "owned sysctl file is not staged"
grep -Fq '"$SELF_INSTALL_PATH"' <<< "$uninstall_transaction_body" || fail "installed script is not staged"
grep -Fq '"$SVC_FILE"' <<< "$uninstall_transaction_body" || fail "systemd service unit is not staged"
grep -Fq '"$TIMER_FILE"' <<< "$uninstall_transaction_body" || fail "systemd timer unit is not staged"
grep -Fq 'restore_staged_uninstall_paths "$uninstall_manifest"' <<< "$uninstall_transaction_body" || fail "uninstall failure paths do not restore staged files"
grep -Fq 'systemctl daemon-reload' <<< "$uninstall_transaction_body" || fail "systemd cache is not reloaded after staging"
grep -Fq 'restore_uninstall_services' <<< "$uninstall_transaction_body" || fail "systemd active/enabled state rollback missing"
grep -Fq 'rm -rf "$uninstall_stage"' <<< "$uninstall_transaction_body" || fail "successful uninstall does not commit staged backup removal"
if grep -Eq 'rm -f "${CONFIG_DIR}/${iface}\.conf"|rm -rf "${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body"; then
    fail "uninstall still directly deletes per-interface files outside transaction staging"
fi
grep -Fq '"${STATE_DIR}/public_ip_pool_owned"' <<< "$uninstall_transaction_body" || fail "public IP pool ownership guard missing"
grep -Fq 'for stage_path in "${STATE_DIR}/reserved_ip"' <<< "$uninstall_transaction_body" || fail "reserved IP state is not transactionally staged"
grep -Fq '"${STATE_DIR}/managed_interfaces"' <<< "$uninstall_transaction_body" || fail "managed-interface ownership manifest is not transactionally staged"
pass "full uninstall stages owned config, mappings, clients, pool, sysctl, service and state files before commit"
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

# Full uninstall must snapshot each managed interface's exact service state
# and restore it on every abort path before configuration files are removed.
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
restore_body=$(sed -n '/^restore_uninstall_interfaces() {/,/^}/p' "$script")
[[ -n "$uninstall_body" && -n "$restore_body" ]] || fail "transactional uninstall state recovery helpers missing"
grep -Fq 'systemctl is-active --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot active state"
grep -Fq 'systemctl is-enabled --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot enabled state"
grep -Fq 'restore_uninstall_interfaces interfaces interface_active interface_enabled' <<< "$uninstall_body" || fail "uninstall abort paths do not restore interface states"
grep -Fq 'systemctl enable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore enabled interfaces"
grep -Fq 'systemctl disable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve disabled interfaces"
grep -Fq 'systemctl start "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore previously active interfaces"
grep -Fq 'systemctl stop "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve previously inactive interfaces"
grep -Fq 'reconcile_impl 1' <<< "$restore_body" || fail "rollback does not rebuild the owned firewall table from persisted mappings"
pass "uninstall abort restores exact per-interface active/enabled states and reconciles owned firewall rules"

# Uninstall file transaction: staging uses same-filesystem rename and can restore
# the exact original path tree when a later commit stage fails.
transaction_root=$(mktemp -d)
transaction_stage=$(mktemp -d "$transaction_root/stage.XXXXXX")
transaction_file="$transaction_root/interface.conf"
printf '%s' 'preserve-me' > "$transaction_file"
transaction_manifest="$transaction_stage/manifest"
: > "$transaction_manifest"
stage_uninstall_path "$transaction_file" "$transaction_stage" 0 "$transaction_manifest" || fail "owned config staging failed"
[[ ! -e "$transaction_file" && -f "$transaction_stage/item.0" ]] || fail "staging did not atomically move the original file"
restore_staged_uninstall_paths "$transaction_manifest" || fail "staged config rollback failed"
[[ -f "$transaction_file" && "$(cat "$transaction_file")" == preserve-me ]] || fail "staged config rollback did not restore exact file contents"
rm -rf "$transaction_root"
pass "uninstall staged-file rollback restores original path and contents"

uninstall_transaction_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
stage_helper_body=$(sed -n '/^stage_uninstall_path() {/,/^}/p' "$script")
restore_files_body=$(sed -n '/^restore_staged_uninstall_paths() {/,/^}/p' "$script")
restore_units_body=$(sed -n '/^restore_uninstall_services() {/,/^}/p' "$script")
[[ -n "$uninstall_transaction_body" && -n "$stage_helper_body" && -n "$restore_files_body" && -n "$restore_units_body" ]] || fail "uninstall transaction helpers missing"
grep -Fq 'mktemp -d "${STATE_DIR}/uninstall-transaction.XXXXXX"' <<< "$uninstall_transaction_body" || fail "uninstall transaction staging directory missing"
grep -Fq '"${CONFIG_DIR}/${iface}.conf"' <<< "$uninstall_transaction_body" || fail "interface config is not staged"
grep -Fq '"${CONFIG_DIR}/route_mappings_${iface}.json"' <<< "$uninstall_transaction_body" || fail "mapping JSON is not staged"
grep -Fq '"${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body" || fail "client directory is not staged"
grep -Fq '"$PUBLIC_IP_FILE"' <<< "$uninstall_transaction_body" || fail "owned public IP pool is not staged"
grep -Fq '"$SYSCTL_FILE"' <<< "$uninstall_transaction_body" || fail "owned sysctl file is not staged"
grep -Fq '"$SELF_INSTALL_PATH"' <<< "$uninstall_transaction_body" || fail "installed script is not staged"
grep -Fq '"$SVC_FILE"' <<< "$uninstall_transaction_body" || fail "systemd service unit is not staged"
grep -Fq '"$TIMER_FILE"' <<< "$uninstall_transaction_body" || fail "systemd timer unit is not staged"
grep -Fq 'restore_staged_uninstall_paths "$uninstall_manifest"' <<< "$uninstall_transaction_body" || fail "uninstall failure paths do not restore staged files"
grep -Fq 'systemctl daemon-reload' <<< "$uninstall_transaction_body" || fail "systemd cache is not reloaded after staging"
grep -Fq 'restore_uninstall_services' <<< "$uninstall_transaction_body" || fail "systemd active/enabled state rollback missing"
grep -Fq 'rm -rf "$uninstall_stage"' <<< "$uninstall_transaction_body" || fail "successful uninstall does not commit staged backup removal"
if grep -Eq 'rm -f "${CONFIG_DIR}/${iface}\.conf"|rm -rf "${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body"; then
    fail "uninstall still directly deletes per-interface files outside transaction staging"
fi
grep -Fq '"${STATE_DIR}/public_ip_pool_owned"' <<< "$uninstall_transaction_body" || fail "public IP pool ownership guard missing"
grep -Fq 'for stage_path in "${STATE_DIR}/reserved_ip"' <<< "$uninstall_transaction_body" || fail "reserved IP state is not transactionally staged"
grep -Fq '"${STATE_DIR}/managed_interfaces"' <<< "$uninstall_transaction_body" || fail "managed-interface ownership manifest is not transactionally staged"
pass "full uninstall stages owned config, mappings, clients, pool, sysctl, service and state files before commit"
\\n'*}"
[[ "$recovery_reserved" == 4.4.4.4 ]] || fail "reserved-IP recovery selected an address already used by a downstream mapping"
init_recovery_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq '_list_available_public_ips "$CONFIG_DIR" "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE"' <<< "$init_recovery_body" ||
    fail "init_resources does not recover the reserved address from currently unused pool entries"
printf '%s\\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$pool_consistency_pool"
printf '%s\\n' 4.4.4.4 > "$pool_consistency_reserved"

pool_mapping_backup=$(mktemp)
cp -p "$pool_consistency_map" "$pool_mapping_backup" || fail "mapping rollback fixture backup failed"
atomic_jq "$pool_consistency_map" 'del(."192.168.88.2")' || fail "mapping deletion fixture update failed"
available_pool=$( _list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved" ) || fail "pool state rejected after mapping deletion"
[[ "$available_pool" == $'5.5.5.5\n6.6.6.6' ]] || fail "deleted mapping did not release its public IP back to the pool"
mv -f "$pool_mapping_backup" "$pool_consistency_map" || fail "mapping rollback fixture restore failed"
available_pool=$( _list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved" ) || fail "pool state rejected after mapping rollback"
[[ "$available_pool" == 6.6.6.6 ]] || fail "restored mapping did not reclaim its public IP"

cat > "$pool_consistency_root/wg1.conf" <<'EOF'
[Interface]
Address = 10.52.0.1/24
[Peer]
AllowedIPs = 192.168.89.0/24, 10.52.0.2/32
EOF
printf '%s\n' '{"192.168.89.2":"5.5.5.5"}' > "$pool_consistency_root/route_mappings_wg1.json"
if validate_public_ip_state "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved"; then
    fail "same public IP was accepted by mappings on separate interfaces"
fi
rm -rf "$pool_consistency_root"
rm -f "$pool_consistency_pool" "$pool_consistency_reserved"
pass "SNAT pool edits, reserved address, duplicate mappings and mapping rollback remain consistent"

# Ownership-manifest changes must use durable atomic replacement.
record_body=$(sed -n '/^record_managed_interface() {/,/^}/p' "$script")
forget_body=$(sed -n '/^forget_managed_interface() {/,/^}/p' "$script")
grep -Fq 'atomic_write_stdin "$manifest"' <<< "$record_body" || fail "ownership record is not durably atomically replaced"
grep -Fq 'atomic_write_stdin "$manifest"' <<< "$forget_body" || fail "ownership removal is not durably atomically replaced"
pass "ownership manifest record/removal use durable atomic writes"

# Public IP discovery includes explicit kernel-local routed /32s, but never
# arbitrary routes, gateways, non-public ranges, or duplicate candidates.
(
    ip() {
        case "$*" in
            "-4 addr show scope global")
                cat <<'EOF'
2: eth0    inet 8.8.8.8/24 scope global eth0
2: eth0    inet 10.20.0.2/24 scope global eth0
EOF
                ;;
            "-4 route show table local type local")
                cat <<'EOF'
local 8.8.8.8 dev eth0 proto kernel scope host src 8.8.8.8
local 1.1.1.1 dev lo proto static scope host
local 192.168.50.9 dev lo proto static scope host
local 100.64.1.9 dev lo proto static scope host
EOF
                ;;
            *) return 1 ;;
        esac
    }
    discovered=$(_public_ip_candidates) || exit 1
    expected=$(printf '%s\n' 1.1.1.1 8.8.8.8)
    [[ "$discovered" == "$expected" ]] || {
        printf 'unexpected local public-IP candidates: %s\n' "$discovered" >&2
        exit 1
    }
) || fail "public IP discovery includes routed local addresses and filters non-public/duplicate entries"

discovery_fixture=$(mktemp -d)
discovery_pool="$discovery_fixture/public_ips.txt"
discovery_reserved="$discovery_fixture/reserved_ip"
printf '%s\n' 203.0.113.77 > "$discovery_pool"
if detect_public_ips "$discovery_pool" "$discovery_reserved" >/dev/null 2>&1; then
    fail "public IP detection overwrote an existing operator-managed pool"
fi
[[ "$(cat "$discovery_pool")" == 203.0.113.77 ]] || fail "existing public IP pool was modified by detection"
rm -rf "$discovery_fixture"
pass "public IP discovery preserves existing pool and reserved/mapped state"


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

# Full uninstall must snapshot each managed interface's exact service state
# and restore it on every abort path before configuration files are removed.
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
restore_body=$(sed -n '/^restore_uninstall_interfaces() {/,/^}/p' "$script")
[[ -n "$uninstall_body" && -n "$restore_body" ]] || fail "transactional uninstall state recovery helpers missing"
grep -Fq 'systemctl is-active --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot active state"
grep -Fq 'systemctl is-enabled --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot enabled state"
grep -Fq 'restore_uninstall_interfaces interfaces interface_active interface_enabled' <<< "$uninstall_body" || fail "uninstall abort paths do not restore interface states"
grep -Fq 'systemctl enable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore enabled interfaces"
grep -Fq 'systemctl disable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve disabled interfaces"
grep -Fq 'systemctl start "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore previously active interfaces"
grep -Fq 'systemctl stop "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve previously inactive interfaces"
grep -Fq 'reconcile_impl 1' <<< "$restore_body" || fail "rollback does not rebuild the owned firewall table from persisted mappings"
pass "uninstall abort restores exact per-interface active/enabled states and reconciles owned firewall rules"

# Uninstall file transaction: staging uses same-filesystem rename and can restore
# the exact original path tree when a later commit stage fails.
transaction_root=$(mktemp -d)
transaction_stage=$(mktemp -d "$transaction_root/stage.XXXXXX")
transaction_file="$transaction_root/interface.conf"
printf '%s' 'preserve-me' > "$transaction_file"
transaction_manifest="$transaction_stage/manifest"
: > "$transaction_manifest"
stage_uninstall_path "$transaction_file" "$transaction_stage" 0 "$transaction_manifest" || fail "owned config staging failed"
[[ ! -e "$transaction_file" && -f "$transaction_stage/item.0" ]] || fail "staging did not atomically move the original file"
restore_staged_uninstall_paths "$transaction_manifest" || fail "staged config rollback failed"
[[ -f "$transaction_file" && "$(cat "$transaction_file")" == preserve-me ]] || fail "staged config rollback did not restore exact file contents"
rm -rf "$transaction_root"
pass "uninstall staged-file rollback restores original path and contents"

uninstall_transaction_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
stage_helper_body=$(sed -n '/^stage_uninstall_path() {/,/^}/p' "$script")
restore_files_body=$(sed -n '/^restore_staged_uninstall_paths() {/,/^}/p' "$script")
restore_units_body=$(sed -n '/^restore_uninstall_services() {/,/^}/p' "$script")
[[ -n "$uninstall_transaction_body" && -n "$stage_helper_body" && -n "$restore_files_body" && -n "$restore_units_body" ]] || fail "uninstall transaction helpers missing"
grep -Fq 'mktemp -d "${STATE_DIR}/uninstall-transaction.XXXXXX"' <<< "$uninstall_transaction_body" || fail "uninstall transaction staging directory missing"
grep -Fq '"${CONFIG_DIR}/${iface}.conf"' <<< "$uninstall_transaction_body" || fail "interface config is not staged"
grep -Fq '"${CONFIG_DIR}/route_mappings_${iface}.json"' <<< "$uninstall_transaction_body" || fail "mapping JSON is not staged"
grep -Fq '"${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body" || fail "client directory is not staged"
grep -Fq '"$PUBLIC_IP_FILE"' <<< "$uninstall_transaction_body" || fail "owned public IP pool is not staged"
grep -Fq '"$SYSCTL_FILE"' <<< "$uninstall_transaction_body" || fail "owned sysctl file is not staged"
grep -Fq '"$SELF_INSTALL_PATH"' <<< "$uninstall_transaction_body" || fail "installed script is not staged"
grep -Fq '"$SVC_FILE"' <<< "$uninstall_transaction_body" || fail "systemd service unit is not staged"
grep -Fq '"$TIMER_FILE"' <<< "$uninstall_transaction_body" || fail "systemd timer unit is not staged"
grep -Fq 'restore_staged_uninstall_paths "$uninstall_manifest"' <<< "$uninstall_transaction_body" || fail "uninstall failure paths do not restore staged files"
grep -Fq 'systemctl daemon-reload' <<< "$uninstall_transaction_body" || fail "systemd cache is not reloaded after staging"
grep -Fq 'restore_uninstall_services' <<< "$uninstall_transaction_body" || fail "systemd active/enabled state rollback missing"
grep -Fq 'rm -rf "$uninstall_stage"' <<< "$uninstall_transaction_body" || fail "successful uninstall does not commit staged backup removal"
if grep -Eq 'rm -f "${CONFIG_DIR}/${iface}\.conf"|rm -rf "${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body"; then
    fail "uninstall still directly deletes per-interface files outside transaction staging"
fi
grep -Fq '"${STATE_DIR}/public_ip_pool_owned"' <<< "$uninstall_transaction_body" || fail "public IP pool ownership guard missing"
grep -Fq 'for stage_path in "${STATE_DIR}/reserved_ip"' <<< "$uninstall_transaction_body" || fail "reserved IP state is not transactionally staged"
grep -Fq '"${STATE_DIR}/managed_interfaces"' <<< "$uninstall_transaction_body" || fail "managed-interface ownership manifest is not transactionally staged"
pass "full uninstall stages owned config, mappings, clients, pool, sysctl, service and state files before commit"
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

# Full uninstall must snapshot each managed interface's exact service state
# and restore it on every abort path before configuration files are removed.
uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
restore_body=$(sed -n '/^restore_uninstall_interfaces() {/,/^}/p' "$script")
[[ -n "$uninstall_body" && -n "$restore_body" ]] || fail "transactional uninstall state recovery helpers missing"
grep -Fq 'systemctl is-active --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot active state"
grep -Fq 'systemctl is-enabled --quiet "wg-quick@${iface}"' <<< "$uninstall_body" || fail "uninstall does not snapshot enabled state"
grep -Fq 'restore_uninstall_interfaces interfaces interface_active interface_enabled' <<< "$uninstall_body" || fail "uninstall abort paths do not restore interface states"
grep -Fq 'systemctl enable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore enabled interfaces"
grep -Fq 'systemctl disable "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve disabled interfaces"
grep -Fq 'systemctl start "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot restore previously active interfaces"
grep -Fq 'systemctl stop "wg-quick@${iface}"' <<< "$restore_body" || fail "rollback cannot preserve previously inactive interfaces"
grep -Fq 'reconcile_impl 1' <<< "$restore_body" || fail "rollback does not rebuild the owned firewall table from persisted mappings"
pass "uninstall abort restores exact per-interface active/enabled states and reconciles owned firewall rules"

# Uninstall file transaction: staging uses same-filesystem rename and can restore
# the exact original path tree when a later commit stage fails.
transaction_root=$(mktemp -d)
transaction_stage=$(mktemp -d "$transaction_root/stage.XXXXXX")
transaction_file="$transaction_root/interface.conf"
printf '%s' 'preserve-me' > "$transaction_file"
transaction_manifest="$transaction_stage/manifest"
: > "$transaction_manifest"
stage_uninstall_path "$transaction_file" "$transaction_stage" 0 "$transaction_manifest" || fail "owned config staging failed"
[[ ! -e "$transaction_file" && -f "$transaction_stage/item.0" ]] || fail "staging did not atomically move the original file"
restore_staged_uninstall_paths "$transaction_manifest" || fail "staged config rollback failed"
[[ -f "$transaction_file" && "$(cat "$transaction_file")" == preserve-me ]] || fail "staged config rollback did not restore exact file contents"
rm -rf "$transaction_root"
pass "uninstall staged-file rollback restores original path and contents"

uninstall_transaction_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
stage_helper_body=$(sed -n '/^stage_uninstall_path() {/,/^}/p' "$script")
restore_files_body=$(sed -n '/^restore_staged_uninstall_paths() {/,/^}/p' "$script")
restore_units_body=$(sed -n '/^restore_uninstall_services() {/,/^}/p' "$script")
[[ -n "$uninstall_transaction_body" && -n "$stage_helper_body" && -n "$restore_files_body" && -n "$restore_units_body" ]] || fail "uninstall transaction helpers missing"
grep -Fq 'mktemp -d "${STATE_DIR}/uninstall-transaction.XXXXXX"' <<< "$uninstall_transaction_body" || fail "uninstall transaction staging directory missing"
grep -Fq '"${CONFIG_DIR}/${iface}.conf"' <<< "$uninstall_transaction_body" || fail "interface config is not staged"
grep -Fq '"${CONFIG_DIR}/route_mappings_${iface}.json"' <<< "$uninstall_transaction_body" || fail "mapping JSON is not staged"
grep -Fq '"${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body" || fail "client directory is not staged"
grep -Fq '"$PUBLIC_IP_FILE"' <<< "$uninstall_transaction_body" || fail "owned public IP pool is not staged"
grep -Fq '"$SYSCTL_FILE"' <<< "$uninstall_transaction_body" || fail "owned sysctl file is not staged"
grep -Fq '"$SELF_INSTALL_PATH"' <<< "$uninstall_transaction_body" || fail "installed script is not staged"
grep -Fq '"$SVC_FILE"' <<< "$uninstall_transaction_body" || fail "systemd service unit is not staged"
grep -Fq '"$TIMER_FILE"' <<< "$uninstall_transaction_body" || fail "systemd timer unit is not staged"
grep -Fq 'restore_staged_uninstall_paths "$uninstall_manifest"' <<< "$uninstall_transaction_body" || fail "uninstall failure paths do not restore staged files"
grep -Fq 'systemctl daemon-reload' <<< "$uninstall_transaction_body" || fail "systemd cache is not reloaded after staging"
grep -Fq 'restore_uninstall_services' <<< "$uninstall_transaction_body" || fail "systemd active/enabled state rollback missing"
grep -Fq 'rm -rf "$uninstall_stage"' <<< "$uninstall_transaction_body" || fail "successful uninstall does not commit staged backup removal"
if grep -Eq 'rm -f "${CONFIG_DIR}/${iface}\.conf"|rm -rf "${CLIENT_DIR}/${iface}"' <<< "$uninstall_transaction_body"; then
    fail "uninstall still directly deletes per-interface files outside transaction staging"
fi
grep -Fq '"${STATE_DIR}/public_ip_pool_owned"' <<< "$uninstall_transaction_body" || fail "public IP pool ownership guard missing"
grep -Fq 'for stage_path in "${STATE_DIR}/reserved_ip"' <<< "$uninstall_transaction_body" || fail "reserved IP state is not transactionally staged"
grep -Fq '"${STATE_DIR}/managed_interfaces"' <<< "$uninstall_transaction_body" || fail "managed-interface ownership manifest is not transactionally staged"
pass "full uninstall stages owned config, mappings, clients, pool, sysctl, service and state files before commit"
