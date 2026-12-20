#!/usr/bin/env bash
set -euo pipefail

script="wireguard-subnet-SNAT-v8.2.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ -s "$script" ]] || fail "canonical server script missing"
bash -n "$script" || fail "bash syntax check"
pass "bash syntax"
source "$script"

# Client names are single safe path components with an explicit 32-byte limit.
validate_client_name "a" || fail "one-character client name rejected"
validate_client_name "Client_01.test-2" || fail "safe client name rejected"
validate_client_name "Abcdefghijklmnopqrstuvwxyz123456" || fail "32-character client name rejected"
for invalid_name in "" ".hidden" "-leading" "bad/name" "bad name" "abcdefghijklmnopqrstuvwxyz1234567"; do
    if validate_client_name "$invalid_name" >/dev/null 2>&1; then
        fail "unsafe or oversized client name accepted: [$invalid_name]"
    fi
done
pass "client names reject path separators, unsafe prefixes and values over 32 characters"

# The managed INPUT chain cannot override another nftables base chain's drop.
(
    nft() {
        [[ "$*" == "list ruleset" ]] || return 1
        cat <<'EOF'
table ip wg_subnet {
    chain input {
        type filter hook input priority filter; policy accept;
    }
}
table inet firewalld {
    chain input {
        type filter hook input priority filter; policy drop;
    }
}
table ip6 filter {
    chain INPUT {
        type filter hook input priority filter; policy drop;
    }
}
EOF
    }
    discovered=$(nft_other_input_base_chains)
    expected=$(printf '%s\n' 'inet firewalld/input' 'ip6 filter/INPUT')
    [[ "$discovered" == "$expected" ]] || {
        printf 'unexpected external INPUT base chains: %s\n' "$discovered" >&2
        exit 1
    }
) || fail "external nftables INPUT base chains were not detected correctly"
pass "external nftables INPUT base chains are detected without flagging the managed chain"


# Systemd boot recovery: enable the timer only after the first reconcile succeeds.
(
    mock_calls=()
    mock_fail_target=""
    systemctl() {
        local unit="${2:-}"
        mock_calls+=("$1${unit:+ $unit}")
        [[ "$1 ${2:-}" != "$mock_fail_target" ]] || return 1
        return 0
    }
    err() { :; }
    ok() { :; }

    activate_persistence_service wg-subnet-test || exit 1
    expected_calls='daemon-reload start wg-subnet-test.service enable wg-subnet-test.service enable wg-subnet-test.timer restart wg-subnet-test.timer'
    [[ "${mock_calls[*]}" == "$expected_calls" ]] || {
        printf 'unexpected systemd activation order: %s\n' "${mock_calls[*]}" >&2
        exit 1
    }

    mock_calls=()
    mock_fail_target="start wg-subnet-test.service"
    if activate_persistence_service wg-subnet-test; then
        printf 'failed first reconcile unexpectedly enabled persistence\\n' >&2
        exit 1
    fi
    [[ "${mock_calls[*]}" == 'daemon-reload start wg-subnet-test.service' ]] || {
        printf 'timer/service enabled after failed first reconcile: %s\n' "${mock_calls[*]}" >&2
        exit 1
    }

    mock_calls=()
    mock_fail_target="daemon-reload "
    if activate_persistence_service wg-subnet-test; then
        printf 'daemon-reload failure unexpectedly activated persistence\\n' >&2
        exit 1
    fi
    [[ "${#mock_calls[@]}" -eq 1 ]] || exit 1

    mock_calls=()
    mock_fail_target="enable wg-subnet-test.timer"
    if activate_persistence_service wg-subnet-test; then
        printf 'timer enable failure unexpectedly succeeded\\n' >&2
        exit 1
    fi
    [[ "${mock_calls[*]}" == 'daemon-reload start wg-subnet-test.service enable wg-subnet-test.service enable wg-subnet-test.timer' ]] || exit 1
) || fail "systemd boot recovery activation ordering/failure handling"

failure_marker_dir=$(mktemp -d)
record_reconcile_failure "$failure_marker_dir" || fail "reconcile failure marker was not created"
grep -Fq 'reconcile command failed before a detailed failure reason was recorded' "$failure_marker_dir/reconcile_failed" || fail "generic reconcile failure marker content missing"
printf '%s\n' 'nftables transaction validation/application failed' > "$failure_marker_dir/reconcile_failed"
record_reconcile_failure "$failure_marker_dir" || fail "existing reconcile failure marker handling failed"
grep -Fq 'nftables transaction validation/application failed' "$failure_marker_dir/reconcile_failed" || fail "detailed reconcile failure reason was overwritten"
rm -rf "$failure_marker_dir"
pass "reconcile failure marker preserves detailed causes and covers early failures"

# Generated-versus-kernel comparison must preserve order and multiplicity.
parity_tmp=$(mktemp -d)
parity_batch="$parity_tmp/expected.nft"
parity_actual="$parity_tmp/actual.txt"
cat > "$parity_batch" <<'EOF'
add rule ip wg_subnet forward iifname "wg0" oifname "eth0" accept comment "wg-subnet-managed"
add rule ip wg_subnet forward iifname "eth0" oifname "wg0" ip daddr 192.168.88.2 ct state established,related accept comment "wg-subnet-managed"
EOF
cat > "$parity_actual" <<'EOF'
table ip wg_subnet {
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "wg0" oifname "eth0" accept comment "wg-subnet-managed" # handle 10
  iifname "eth0" oifname "wg0" ip daddr 192.168.88.2 ct state established,related accept comment "wg-subnet-managed" # handle 11
 }
}
EOF
mock_nft_forward="$parity_actual"
nft() {
    if [[ "$*" == "-a list chain ip wg_subnet forward" ]]; then cat "$mock_nft_forward"; else return 1; fi
}
nft_chain_rules_match_expected forward "$parity_batch" || fail "matching kernel rule sequence rejected"
# Rebuild a valid chain dump with the rules in reverse order.
{
    sed -n '1,3p' "$parity_actual"
    sed -n '5p' "$parity_actual"
    sed -n '4p' "$parity_actual"
    sed -n '6,7p' "$parity_actual"
} > "$parity_tmp/reordered"
mock_nft_forward="$parity_tmp/reordered"
if nft_chain_rules_match_expected forward "$parity_batch"; then fail "reordered kernel rules accepted"; fi
{
    sed -n '1,5p' "$parity_actual"
    sed -n '4p' "$parity_actual"
    sed -n '6,7p' "$parity_actual"
} > "$parity_tmp/duplicated"
mock_nft_forward="$parity_tmp/duplicated"
if nft_chain_rules_match_expected forward "$parity_batch"; then fail "duplicate kernel rule accepted"; fi
unset -f nft
rm -rf "$parity_tmp"
pass "nftables expected-versus-actual comparison detects ordering and duplicate drift"

# Base-chain ownership requires exact type, hook, priority, and policy.
valid_forward_dump='type filter hook forward priority filter; policy accept;'
valid_input_dump='type filter hook input priority filter; policy accept;'
valid_nat_dump='type nat hook postrouting priority srcnat; policy accept;'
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

# Client onboarding is transactional: the profile must exist before the live
# Peer is applied, and rollback must use a unique backup rather than a fixed
# path that could overwrite an earlier recovery copy.
client_body=$(sed -n '/^add_client_impl() {/,/^}/p' "$script")
line_number() { grep -nF "$1" <<< "$2" | head -n1 | cut -d: -f1; }
profile_line=$(line_number 'cat > "$cfile" <<EOF' "$client_body")
sync_line=$(line_number 'wg syncconf "$iface"' "$client_body")
backup_line=$(line_number 'mktemp "${CONFIG_DIR}/${iface}.conf.bak.XXXXXX"' "$client_body")
[[ -n "$profile_line" && -n "$sync_line" && -n "$backup_line" ]] || fail "client transaction staging or unique backup missing"
(( profile_line < sync_line )) || fail "live Peer applied before client profile was staged"
if grep -Fq 'local bak_conf="${CONFIG_DIR}/${iface}.conf.bak"' <<< "$client_body"; then
    fail "fixed client backup path can overwrite an existing backup"
fi
grep -Fq 'cpriv=$(wg genkey) ||' <<< "$client_body" || fail "client private-key generation failure is not checked"
grep -Fq 'cpub=$(printf' <<< "$client_body" || fail "client public-key generation failure is not checked"
pass "client profile staging, unique backup and key-generation failure handling"

start_body=$(sed -n '/^start_interface_impl() {/,/^}/p' "$script")
grep -Fq 'if ! systemctl enable "wg-quick@${iface}"' <<< "$start_body" || fail "interface startup ignores systemd enable failure"
if grep -Fq 'systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true' <<< "$start_body"; then
    fail "interface startup still suppresses enable failure"
fi
service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
grep -Fq 'install_self ||' <<< "$service_body" || fail "persistence reinstall does not refresh installed script"
grep -Fq '14) with_lock "$LOCK_TIMEOUT_INTERACTIVE" install_persistence_service' "$script" || fail "persistence install is not serialized"
grep -Fq '15) with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_persistence_service' "$script" || fail "persistence removal is not serialized"
lock_body=$(sed -n '/^with_lock() {/,/^}/p' "$script")
grep -Fq 'chmod 600 "$LOCK_FILE"' <<< "$lock_body" || fail "lock file permissions are not enforced"
grep -Fq '[ -L "$LOCK_FILE" ]' <<< "$lock_body" || fail "lock file symlink is not rejected"
grep -Fq '9>>"$LOCK_FILE"' <<< "$lock_body" || fail "lock descriptor truncates the persistent lock inode"
grep -Fq '无法安全准备操作锁文件' <<< "$lock_body" || fail "lock preparation failures are not fail-closed"
grep -Fq '1)  with_lock "$LOCK_TIMEOUT_INTERACTIVE" install_dependencies' "$script" || fail "first-install resource initialization is not serialized"
pass "interface startup and persistence lifecycle fail-closed/locking regressions"
# Self-install must reject foreign files and symlinks, replace owned copies
# atomically, and restore the previous executable when the directory sync fails.
self_install_fixture=$(mktemp -d)
foreign_target="$self_install_fixture/foreign"
printf '%s\\n' '#!/bin/sh' 'echo foreign' > "$foreign_target"
if install_self "$foreign_target" "$script" >/dev/null 2>&1; then
    fail "self-install overwrote an unowned executable"
fi
grep -Fq 'echo foreign' "$foreign_target" || fail "foreign self-install target was modified"
owned_target="$self_install_fixture/wg-subnet"
cp "$script" "$owned_target"
install_self "$owned_target" "$script" || fail "owned self-install target update failed"
cmp -s "$script" "$owned_target" || fail "self-install did not atomically publish current script"
ln -s "$foreign_target" "$self_install_fixture/symlink"
if install_self "$self_install_fixture/symlink" "$script" >/dev/null 2>&1; then
    fail "self-install accepted a symlink target"
fi
grep -Fq 'echo foreign' "$foreign_target" || fail "symlink target was modified"
rollback_target="$self_install_fixture/rollback"
cp "$script" "$rollback_target"
printf '\\n# previous-installed-copy\\n' >> "$rollback_target"
rollback_before=$(sha256sum "$rollback_target" | awk '{print $1}')
(
    sync_calls=0
    sync() {
        sync_calls=$((sync_calls + 1))
        if [ "$sync_calls" -eq 3 ]; then return 1; fi
        command sync "$@"
    }
    if install_self "$rollback_target" "$script" >/dev/null 2>&1; then exit 1; fi
    exit 0
) || fail "self-install directory-sync failure unexpectedly succeeded"
rollback_after=$(sha256sum "$rollback_target" | awk '{print $1}')
[[ "$rollback_before" = "$rollback_after" ]] || fail "self-install did not restore previous executable after sync failure"
rm -rf "$self_install_fixture"
pass "self-install ownership checks, atomic replacement and rollback"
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
# Unit snapshot restoration must atomically restore owned files or remove
# files that did not exist before a failed first-time installation.
unit_restore_fixture=$(mktemp -d)
printf '%s\n' 'old-service-unit' > "$unit_restore_fixture/backup.service"
printf '%s\n' 'new-service-unit' > "$unit_restore_fixture/current.service"
restore_persistence_unit_snapshot "$unit_restore_fixture/current.service" "$unit_restore_fixture/backup.service" 1 || fail "existing service unit snapshot restore failed"
grep -Fqx 'old-service-unit' "$unit_restore_fixture/current.service" || fail "old service unit snapshot was not restored"
printf '%s\n' 'new-timer-unit' > "$unit_restore_fixture/new.timer"
restore_persistence_unit_snapshot "$unit_restore_fixture/new.timer" "$unit_restore_fixture/absent.timer" 0 || fail "new timer unit rollback failed"
[ ! -e "$unit_restore_fixture/new.timer" ] || fail "new timer unit survived rollback despite no previous file"
rm -rf "$unit_restore_fixture"
pass "systemd unit snapshot restoration covers replacement and first-install rollback"
# Exercise the complete systemd rollback path with isolated unit paths and
# a mocked systemctl, including preservation of snapshots when state recovery fails.
systemd_rollback_fixture=$(mktemp -d)
mkdir -p "$systemd_rollback_fixture/stage" "$systemd_rollback_fixture/exec-stage"
printf '%s\n' 'old-service' > "$systemd_rollback_fixture/stage/previous.service"
printf '%s\n' 'old-timer' > "$systemd_rollback_fixture/stage/previous.timer"
printf '%s\n' 'old-executable' > "$systemd_rollback_fixture/exec-stage/previous.executable"
printf '%s\n' 'new-service' > "$systemd_rollback_fixture/service"
printf '%s\n' 'new-timer' > "$systemd_rollback_fixture/timer"
printf '%s\n' 'new-executable' > "$systemd_rollback_fixture/executable"
(
    systemctl_calls=()
    systemctl() { systemctl_calls+=("$*"); return 0; }
    rollback_persistence_install "$systemd_rollback_fixture/stage" 1 1 inactive disabled active enabled \
        "$systemd_rollback_fixture/service" "$systemd_rollback_fixture/timer" wg-subnet-test \
        "$systemd_rollback_fixture/executable" "$systemd_rollback_fixture/exec-stage/previous.executable" 1 "$systemd_rollback_fixture/exec-stage" || exit 1
    grep -Fqx 'old-service' "$systemd_rollback_fixture/service" || exit 1
    grep -Fqx 'old-timer' "$systemd_rollback_fixture/timer" || exit 1
    grep -Fqx 'old-executable' "$systemd_rollback_fixture/executable" || exit 1
    [[ ! -e "$systemd_rollback_fixture/stage" && ! -e "$systemd_rollback_fixture/exec-stage" ]] || exit 1
    [[ " ${systemctl_calls[*]} " == *" start wg-subnet-test.service "* ]] || exit 1
    [[ " ${systemctl_calls[*]} " == *" enable wg-subnet-test.service "* ]] || exit 1
) || fail "systemd rollback did not restore executable, both units and prior active/enabled state"
mkdir -p "$systemd_rollback_fixture/stage" "$systemd_rollback_fixture/exec-stage"
printf '%s\n' 'old-service' > "$systemd_rollback_fixture/stage/previous.service"
printf '%s\n' 'old-timer' > "$systemd_rollback_fixture/stage/previous.timer"
printf '%s\n' 'old-executable' > "$systemd_rollback_fixture/exec-stage/previous.executable"
printf '%s\n' 'new-service' > "$systemd_rollback_fixture/service"
printf '%s\n' 'new-timer' > "$systemd_rollback_fixture/timer"
printf '%s\n' 'new-executable' > "$systemd_rollback_fixture/executable"
(
    fail_restore=1
    systemctl() {
        if [[ "$*" == 'enable wg-subnet-test.timer' && "$fail_restore" -eq 1 ]]; then return 1; fi
        return 0
    }
    if rollback_persistence_install "$systemd_rollback_fixture/stage" 1 1 inactive enabled inactive disabled \
        "$systemd_rollback_fixture/service" "$systemd_rollback_fixture/timer" wg-subnet-test \
        "$systemd_rollback_fixture/executable" "$systemd_rollback_fixture/exec-stage/previous.executable" 1 "$systemd_rollback_fixture/exec-stage"; then exit 1; fi
    grep -Fqx 'old-service' "$systemd_rollback_fixture/service" || exit 1
    grep -Fqx 'old-executable' "$systemd_rollback_fixture/executable" || exit 1
    [ -s "$systemd_rollback_fixture/stage/previous.service" ] || exit 1
    [ -s "$systemd_rollback_fixture/exec-stage/previous.executable" ] || exit 1
) || fail "incomplete systemd rollback did not retain unit and executable snapshots"
rm -rf "$systemd_rollback_fixture"
pass "systemd rollback restores executable, unit files and service state, retaining snapshots on incomplete recovery"


install_service_transaction_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
grep -Fq 'rollback_persistence_install' <<< "$install_service_transaction_body" || fail "systemd install transaction rollback helper is not used"
grep -Fq 'previous.service' <<< "$install_service_transaction_body" || fail "systemd service unit snapshot missing"
grep -Fq 'previous.timer' <<< "$install_service_transaction_body" || fail "systemd timer unit snapshot missing"
grep -Fq 'previous.executable' <<< "$install_service_transaction_body" || fail "installed executable snapshot missing"
grep -Fq 'self_install_target_owned "$SELF_INSTALL_PATH"' <<< "$install_service_transaction_body" || fail "installed executable ownership preflight missing"
grep -Fq 'install_self || {' <<< "$install_service_transaction_body" || fail "executable replacement is not inside the systemd transaction"
grep -Fq 'sync -d "$stage_dir/$SVC_NAME.service"' <<< "$install_service_transaction_body" || fail "staged service unit is not synced before replacement"
grep -Fq 'activate_persistence_service "$SVC_NAME" ||' <<< "$install_service_transaction_body" || fail "systemd install transaction does not gate commit on first reconcile"
pass "systemd install/update stages both units and restores prior service state on failure"

install_service_body=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
activation_body=$(sed -n '/^activate_persistence_service() {/,/^}/p' "$script")
line_number() { grep -nF "$1" <<< "$2" | head -n1 | cut -d: -f1; }
stop_timer_line=$(line_number 'systemctl stop "$SVC_NAME.timer"' "$install_service_body")
disable_timer_line=$(line_number 'systemctl disable "$SVC_NAME.timer"' "$install_service_body")
start_reconcile_line=$(line_number 'systemctl start "$service_name.service"' "$activation_body")
enable_service_line=$(line_number 'systemctl enable "$service_name.service"' "$activation_body")
enable_timer_line=$(line_number 'systemctl enable "$service_name.timer"' "$activation_body")
restart_timer_line=$(line_number 'systemctl restart "$service_name.timer"' "$activation_body")
[[ -n "$stop_timer_line" && -n "$disable_timer_line" && -n "$start_reconcile_line" && -n "$enable_service_line" && -n "$enable_timer_line" && -n "$restart_timer_line" ]] || fail "persistence lifecycle steps missing"
(( stop_timer_line < disable_timer_line && start_reconcile_line < enable_service_line && enable_service_line < enable_timer_line && enable_timer_line < restart_timer_line )) || fail "timer enabled before successful first reconcile"
grep -Fq 'activate_persistence_service "$SVC_NAME" || {' <<< "$install_service_body" || fail "installer does not roll back when first reconcile/activation fails"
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
sync() {
    [[ "$1" == "-d" ]] && return 1
    command sync "$@"
}
if atomic_write_str "$atomic_file" '{"changed":"no"}'; then
    fail "atomic_write_stdin ignored a failed file-data durability barrier"
fi
[[ "$(cat "$atomic_file")" == '{"before":"preserved"}' ]] || fail "failed data sync changed the original file"
unset -f sync
rm -rf "$atomic_fixture"
pass "atomic JSON and text writes preserve originals on rename/data-sync failure"

# A directory-sync failure happens after rename: the caller must restore the
# prior mapping durably and retain its backup if restoration cannot be synced.
mapping_tx_fixture=$(mktemp -d)
mapping_tx_file="$mapping_tx_fixture/route_mappings_wg0.json"
mapping_tx_backup="$mapping_tx_fixture/mapping.backup"
printf '%s\n' '{"before":"preserved"}' > "$mapping_tx_file"
cp -p "$mapping_tx_file" "$mapping_tx_backup"
mapping_sync_fail_once=1
sync() {
    if [[ "$1" == "-f" && "$mapping_sync_fail_once" -eq 1 ]]; then
        mapping_sync_fail_once=0
        return 1
    fi
    command sync "$@"
}
if atomic_jq "$mapping_tx_file" --arg value "after" '.state = $value'; then
    fail "atomic_jq ignored directory-sync failure after rename"
fi
[[ "$(jq -r '.state' "$mapping_tx_file")" == "after" ]] ||
    fail "directory-sync failure fixture did not exercise post-rename state"
restore_mapping_backup "$mapping_tx_backup" "$mapping_tx_file" ||
    fail "mapping snapshot was not durably restored after post-rename sync failure"
[[ "$(cat "$mapping_tx_file")" == '{"before":"preserved"}' && ! -e "$mapping_tx_backup" ]] ||
    fail "mapping rollback did not restore original content and retire backup"
unset -f sync
rm -rf "$mapping_tx_fixture"
add_body=$(sed -n '/^add_downstream_impl() {/,/^}/p' "$script")
delete_body=$(sed -n '/^delete_downstream_impl() {/,/^}/p' "$script")
grep -Fq 'restore_mapping_backup "$backup" "$mf"' <<< "$add_body" ||
    fail "add-downstream transaction does not use durable snapshot restoration"
[[ "$(grep -Fc 'restore_mapping_backup "$backup" "$mf"' <<< "$delete_body")" -ge 3 ]] ||
    fail "delete-downstream failure paths do not use durable snapshot restoration"
pass "SNAT mapping transactions recover post-rename sync failures with durable backups"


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
grep -Fq 'iifname "wg0" oifname "eth0" ip saddr 192.168.88.2 accept' "$nft_batch" || fail "wg0 mapped outbound forwarding rule missing"
grep -Fq 'iifname "wg0" drop' "$nft_batch" || fail "wg0 unmapped forwarding drop missing"
grep -Fq 'iifname "wg1" oifname "eth0" ip saddr 192.168.99.2 accept' "$nft_batch" || fail "wg1 mapped outbound forwarding rule missing"
grep -Fq 'iifname "wg1" drop' "$nft_batch" || fail "wg1 unmapped forwarding drop missing"
grep -Fq 'iifname "eth0" oifname "wg0" ip daddr 192.168.88.2 ct state established,related accept' "$nft_batch" || fail "wg0 stateful return rule missing"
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

# A managed interface whose mapping file is missing must still receive a
# fail-closed drop policy; it must never silently become an unrestricted route.
missing_map_fixture=$(mktemp -d)
missing_map_state=$(mktemp -d)
cat > "$missing_map_fixture/wg2.conf" <<'EOF'
# Managed-By: wg-subnet
[Interface]
Address = 10.13.0.1/24
ListenPort = 51822
EOF
missing_map_batch=$(mktemp)
build_nft_batch "$missing_map_batch" eth0 "$missing_map_fixture" "$missing_map_state" ||
    fail "ruleset generation failed for managed interface without mapping JSON"
grep -Fq 'iifname "wg2" drop' "$missing_map_batch" ||
    fail "managed interface without mapping JSON lacks outbound fail-closed drop"
grep -Fq 'iifname "eth0" oifname "wg2" drop' "$missing_map_batch" ||
    fail "managed interface without mapping JSON lacks inbound fail-closed drop"
grep -Fq 'iifname "eth0" udp dport 51822 accept' "$missing_map_batch" ||
    fail "managed interface without mapping JSON lost its WireGuard listener rule"
if grep -Fq 'iifname "wg2" oifname "eth0" ip saddr' "$missing_map_batch"; then
    fail "missing mapping JSON generated an unrestricted source accept rule"
fi
printf '%s\n' 'wg2' > "$missing_map_state/managed_interfaces"
reconcile_managed_interfaces_preflight "$missing_map_fixture" "$missing_map_state" ||
    fail "preflight rejected an owned interface with no mapping entries"
rm -rf "$missing_map_fixture" "$missing_map_state"
rm -f "$missing_map_batch"
pass "managed interfaces without mapping JSON remain fail-closed"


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
grep -Fq 'iifname "wg0" oifname "eth0" ip saddr 192.168.88.2 accept' "$delete_batch" || fail "removing wg1 also removed wg0 mapped forwarding"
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
activation_body=$(sed -n '/^activate_persistence_service() {/,/^}/p' "$script")
grep -Fq 'activate_persistence_service "$SVC_NAME" || {' <<< "$install_service_body" || fail "systemd installer does not roll back failed activation"
for required_cmd in 'systemctl daemon-reload' 'systemctl enable "$service_name.service"' 'systemctl enable "$service_name.timer"' 'systemctl start "$service_name.service"' 'systemctl restart "$service_name.timer"'; do
    grep -Fq "$required_cmd" <<< "$activation_body" || fail "systemd activation command missing: $required_cmd"
done
if grep -Fq '|| true' <<< "$activation_body"; then
    fail "systemd activation masks a critical service/timer failure"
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
grep -Fq 'stop_managed_interface "$iface"' <<< "$restart_body" || fail "restart does not verify the interface is fully stopped"
if grep -Eq 'systemctl stop .*\|\| true|ip link delete .*\|\| true' <<< "$restart_body"; then
    fail "restart still suppresses stop or link deletion failures"
fi
grep -Fq '接口未能安全停止，取消重启并保留现有配置' <<< "$restart_body" || fail "restart does not fail closed when stop verification fails"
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
printf '%s\n' '[Interface]' > "$owned_config/wg0.conf"
mapfile -t selectable_ifaces < <(list_wg_interfaces "$owned_config" "$owned_state")
[[ "${#selectable_ifaces[@]}" -eq 2 ]] || fail "interactive selection included an orphan mapping or unowned config"
printf '%s\n' "${selectable_ifaces[@]}" | grep -Fxq wg0 || fail "manifest-owned existing interface missing from selection"
printf '%s\n' "${selectable_ifaces[@]}" | grep -Fxq wg2 || fail "marker-owned interface missing from selection"
if printf '%s\n' "${selectable_ifaces[@]}" | grep -Fxq wg1; then fail "orphan mapping without interface config was selectable"; fi
if printf '%s\n' "${selectable_ifaces[@]}" | grep -Fxq wg3; then fail "unowned config was selectable"; fi
if printf '%s\n' "${owned_ifaces[@]}" | grep -Fxq wg3; then fail "unowned WireGuard config was claimed"; fi
forget_managed_interface wg0 "$owned_state" || fail "cannot forget removed interface"
if grep -Fxq wg0 "$owned_state/managed_interfaces" 2>/dev/null; then fail "removed interface remains in ownership manifest"; fi
rm -rf "$owned_config" "$owned_state"
pass "managed interface manifest and legacy ownership discovery"
list_interfaces_body=$(sed -n '/^list_wg_interfaces() {/,/^}/p' "$script")
grep -Fq 'list_managed_interfaces "$config_root" "$state_root"' <<< "$list_interfaces_body" || fail "interactive interface list bypasses ownership manifest"
grep -Fq '[ -f "$config_root/$iface.conf" ] || continue' <<< "$list_interfaces_body" || fail "interactive interface list includes stale manifest entries"
add_downstream_body=$(sed -n '/^add_downstream_impl() {/,/^}/p' "$script")
delete_downstream_body=$(sed -n '/^delete_downstream_impl() {/,/^}/p' "$script")
grep -Fq 'is_managed_interface "$iface"' <<< "$add_downstream_body" || fail "adding downstream mapping does not enforce interface ownership"
grep -Fq 'is_managed_interface "$iface"' <<< "$delete_downstream_body" || fail "deleting downstream mapping does not enforce interface ownership"
pass "interactive and downstream mutations are restricted to owned WireGuard interfaces"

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
grep -Fq '无法禁用接口自启动，按删除前状态恢复接口' <<< "$delete_order" || fail "autostart disable failure does not restore original interface state"
grep -Fq 'restore_deleted_interface_state "$iface" "$active_before" "$enabled_before"' <<< "$delete_order" || fail "autostart disable failure does not restore original service state"
delete_restore_body=$(sed -n '/^restore_deleted_interface_files() {/,/^}/p' "$script")
delete_state_body=$(sed -n '/^restore_deleted_interface_state() {/,/^}/p' "$script")
[[ -n "$delete_state_body" ]] || fail "interface deletion state restore helper missing"
grep -Fq 'systemctl enable "wg-quick@${iface}"' <<< "$delete_state_body" || fail "rollback cannot restore previously enabled interface"
grep -Fq 'systemctl disable "wg-quick@${iface}"' <<< "$delete_state_body" || fail "rollback cannot preserve previously disabled interface"
grep -Fq 'systemctl start "wg-quick@${iface}"' <<< "$delete_state_body" || fail "rollback cannot restore previously active interface"
grep -Fq 'systemctl stop "wg-quick@${iface}"' <<< "$delete_state_body" || fail "rollback cannot preserve previously inactive interface"
grep -Fq 'systemctl is-active "wg-quick@${iface}"' <<< "$delete_state_body" || fail "rollback does not verify active state"
grep -Fq 'systemctl is-enabled "wg-quick@${iface}"' <<< "$delete_state_body" || fail "rollback does not verify enabled state"
grep -Fq 'active_before=$(systemctl is-active "wg-quick@${iface}"' <<< "$delete_order" || fail "delete does not snapshot pre-operation active state"
grep -Fq 'enabled_before=$(systemctl is-enabled "wg-quick@${iface}"' <<< "$delete_order" || fail "delete does not snapshot pre-operation enabled state"
grep -Fq 'restore_deleted_interface_state "$iface" "$active_before" "$enabled_before"' <<< "$delete_order" || fail "delete abort paths do not restore exact original service state"
pass "interface deletion rollback restores and verifies original active/enabled state"
grep -Fq '恢复接口配置失败' <<< "$delete_restore_body" || fail "failed nftables reconcile does not restore staged interface config"
[[ -n "$delete_restore_body" ]] || fail "transactional interface deletion restore helper missing"
grep -Fq 'mv -- "$staged_mapping" "$mapping_file_path"' <<< "$delete_restore_body" || fail "rollback does not restore staged mapping with checked rename"
grep -Fq 'mv -- "$staged_config" "${CONFIG_DIR}/${iface}.conf"' <<< "$delete_restore_body" || fail "rollback does not restore staged interface config with checked rename"
grep -Fq 'restore_deleted_interface_files "$iface" "$staged_config" "$staged_mapping" "$mf"' <<< "$delete_order" || fail "failed reconcile does not use checked file restoration"
grep -Fq 'forget_managed_interface "$iface"' <<< "$delete_order" || fail "interface deletion does not clear manifest ownership before reconcile"
grep -Fq 'record_managed_interface "$iface"' <<< "$delete_order" || fail "interface deletion rollback does not restore manifest ownership"
delete_forget_line=$(grep -n 'if ! forget_managed_interface "$iface"' <<< "$delete_order" | cut -d: -f1)
delete_reconcile_line=$(grep -n 'if ! reconcile_impl 1' <<< "$delete_order" | tail -n1 | cut -d: -f1)
[[ -n "$delete_forget_line" && -n "$delete_reconcile_line" ]] || fail "interface deletion ownership/reconcile transaction stages missing"
(( delete_forget_line < delete_reconcile_line )) || fail "interface deletion reconciles before removing stale manifest ownership"
grep -Fq '接口保持停止' <<< "$delete_order" || fail "rollback failure may start an interface without restored config"
if grep -Fq 'mv "$staged_mapping" "$mf" || true' <<< "$delete_order"; then fail "mapping restoration failure is still suppressed"; fi
pass "interface deletion rollback checks both staged-file restores and fails closed before interface restart"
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
grep -Fq 'restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled"' <<< "$persistence_uninstall" || fail "standalone unit uninstall does not restore exact pre-operation service state on failure"
grep -Fq '.wg-subnet-uninstall.XXXXXX' <<< "$persistence_uninstall" || fail "standalone unit uninstall does not stage unit files transactionally"
grep -Fq 'systemctl daemon-reload' <<< "$persistence_uninstall" || fail "standalone unit uninstall does not reload systemd after staging"
grep -Fq '已尝试恢复 unit 文件及原 active/enabled 状态' <<< "$persistence_uninstall" || fail "daemon-reload failure is not reported as a rollback attempt"

# Mock systemd to prove a never-installed unit is harmless and an active unit
# that refuses to stop prevents deletion of the service files.
(
    mock_mode=missing
    mock_rm_called=0
    mock_calls=()
    mock_stage_root=$(command mktemp -d)
    mktemp() {
        mkdir -p "$mock_stage_root/stage"
        printf '%s\n' "$mock_stage_root/stage"
    }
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
        printf 'missing-unit cleanup failed; calls: %s\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    mock_mode=active
    mock_rm_called=0
    if uninstall_persistence_service; then
        printf 'active-unit cleanup unexpectedly succeeded; calls: %s\n' "${mock_calls[*]}" >&2
        exit 1
    fi
    [ "$mock_rm_called" -eq 0 ] || { printf 'systemd files removed while timer active\\n' >&2; exit 1; }
) || fail "systemd uninstall does not safely handle missing/active units"
pass "systemd uninstall handles absent units and refuses active-unit cleanup"
persistence_install=$(sed -n '/^install_persistence_service() {/,/^}/p' "$script")
grep -Fq 'activate_persistence_service "$SVC_NAME" || {' <<< "$persistence_install" || fail "persistence installer does not roll back failed activation"
grep -Fq 'After=network-online.target wg-quick.target nftables.service' <<< "$persistence_install" || fail "boot reconcile does not wait for network/WireGuard/nftables ordering"
grep -Fq 'OnBootSec=2min' <<< "$persistence_install" || fail "boot reconcile timer delay missing"
grep -Fq 'OnUnitActiveSec=15min' <<< "$persistence_install" || fail "periodic reconcile interval missing"
grep -Fq 'Persistent=true' <<< "$persistence_install" || fail "persistent boot timer behavior missing"
reconcile_cli_body=$(sed -n '/^reconcile_cli() {/,/^}/p' "$script")
grep -Fq 'record_reconcile_failure "$STATE_DIR"' <<< "$reconcile_cli_body" || fail "reconcile CLI does not record preflight/lock failures"
pass "systemd boot ordering and reconcile failure marker wiring"

grep -Fq 'systemctl is-active --quiet "$SVC_NAME.timer"' <<< "$uninstall_body" || fail "full uninstall does not stop/track the persistence timer"
grep -Fq 'systemctl is-enabled --quiet "$SVC_NAME.service"' <<< "$uninstall_body" || fail "full uninstall does not preserve persistence service enablement state"
grep -Fq 'restore_uninstall_services' <<< "$uninstall_body" || fail "full uninstall does not roll back persistence service state"
legacy_cleanup_line=$(grep -n 'remove_legacy_iptables_rules' <<< "$uninstall_body" | head -n1 | cut -d: -f1)
nft_delete_line=$(grep -n 'nft delete table ip wg_subnet' <<< "$uninstall_body" | cut -d: -f1)
[[ -n "$legacy_cleanup_line" && -n "$nft_delete_line" ]] || fail "full uninstall cleanup order is incomplete"
(( legacy_cleanup_line < nft_delete_line )) || fail "nftables table is deleted before legacy migration cleanup succeeds"
pass "interface deletion ordering and scoped full uninstall"

uninstall_body=$(sed -n '/^uninstall_all_impl() {/,/^}/p' "$script")
grep -Fq 'public_ip_pool_owned' <<< "$uninstall_body" || fail "uninstall may delete a user-supplied public IP pool"
grep -Fq 'stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest"' <<< "$uninstall_body" || fail "uninstall does not stage persistent file deletions"
grep -Fq 'restore_staged_uninstall_paths "$uninstall_manifest"' <<< "$uninstall_body" || fail "uninstall does not restore staged files on failure"
grep -Fq 'local uninstall_manifest stage_path' <<< "$uninstall_body" || fail "uninstall transaction manifest is missing"
grep -Fq 'Keep STATE_DIR itself' <<< "$uninstall_body" || fail "uninstall recursively removes the state directory and may remove the active lock inode"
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

# Generated pool initialization is transactional: rollback removes only files
# created by this attempt and preserves an operator-provided reserved address.
rollback_fixture=$(mktemp -d)
mkdir -p "$rollback_fixture/config" "$rollback_fixture/state"
rollback_pool="$rollback_fixture/config/public_ips.txt"
rollback_reserved="$rollback_fixture/state/reserved_ip"
printf '%s\n' 203.0.113.10 > "$rollback_pool"
printf '%s\n' 203.0.113.20 > "$rollback_reserved"
rollback_generated_public_ip_state "$rollback_pool" "$rollback_reserved" 1 ||
    fail "rollback with pre-existing reserved IP failed"
[[ ! -e "$rollback_pool" && "$(cat "$rollback_reserved")" == 203.0.113.20 ]] ||
    fail "rollback deleted an operator-provided reserved IP or retained generated pool"
printf '%s\n' 203.0.113.10 > "$rollback_pool"
printf '%s\n' 203.0.113.10 > "$rollback_reserved"
rollback_generated_public_ip_state "$rollback_pool" "$rollback_reserved" 0 ||
    fail "rollback of fully generated address state failed"
[[ ! -e "$rollback_pool" && ! -e "$rollback_reserved" ]] ||
    fail "rollback retained files generated by the failed initialization"
rm -rf "$rollback_fixture"
init_resources_body=$(sed -n '/^init_resources() {/,/^}/p' "$script")
grep -Fq 'rollback_generated_public_ip_state "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE" "$reserved_preexisting"' <<< "$init_resources_body" ||
    fail "initialization does not roll back generated address state"
pass "SNAT pool initialization rollback preserves operator state and removes only generated files"

if grep -Eq 'add-apt-repository|backports\.list|sources\.list\.d' <<< "$install_body"; then
    fail "installer modifies global apt repository configuration"
fi
grep -Fq 'nftables wireguard-tools qrencode curl jq' <<< "$install_body" || fail "installer package set is incomplete"
pass "installer does not alter global apt repository configuration"
health_body=$(sed -n '/^health_check_impl() {/,/^}/p' "$script")
grep -Fq 'nft_chain_definition_valid forward "$forward_chain_dump"' <<< "$health_body" || fail "health check does not validate forward base-chain definition"
grep -Fq 'nft_chain_definition_valid input "$input_chain_dump"' <<< "$health_body" || fail "health check does not validate input base-chain definition"
grep -Fq 'nft_chain_definition_valid postrouting "$postrouting_chain_dump"' <<< "$health_body" || fail "health check does not validate NAT base-chain definition"
grep -Fq '发现旧 WAN 或非当前 WAN 的脚本托管规则' <<< "$health_body" || fail "health check does not detect stale WAN rules"
grep -Fq '发现已移除的 DNAT 或 DNS 拦截规则' <<< "$health_body" || fail "health check does not detect forbidden DNAT or DNS interception rules"
grep -Fq 'nft_chain_rules_match_expected "$chain" "$expected_batch"' <<< "$health_body" || fail "health check does not compare generated and kernel rule sequences"
grep -Fq "printf '%s\n' \"nftables transaction validation/application failed\"" "$script" || fail "reconcile failure marker write missing"
pass "nftables base-chain, stale-WAN and failure-marker health checks"

# WAN and every mapped interface must be validated before creating or mutating
# any owned nftables chain.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
wan_preflight_line=$(grep -n 'wan=$(get_wan_iface)' <<< "$reconcile_body" | cut -d: -f1)
nft_setup_line=$(grep -n 'ensure_nftables' <<< "$reconcile_body" | cut -d: -f1)
managed_preflight_line=$(grep -n 'reconcile_managed_interfaces_preflight "$CONFIG_DIR" "$STATE_DIR"' <<< "$reconcile_body" | cut -d: -f1)
managed_preflight_body=$(sed -n '/^reconcile_managed_interfaces_preflight() {/,/^}/p' "$script")
grep -Fq '[ -f "$config_root/$iface.conf" ]' <<< "$managed_preflight_body" || fail "managed-interface config validation missing from preflight helper"
[[ -n "$wan_preflight_line" && -n "$nft_setup_line" && -n "$managed_preflight_line" ]] || fail "nftables reconcile preflight missing"
(( wan_preflight_line < managed_preflight_line && managed_preflight_line < nft_setup_line )) || fail "nftables mutation can occur before WAN/managed-interface preflight"
pass "WAN and managed-interface preflight precedes nftables setup"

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

# Reconcile must snapshot the owned nftables table before applying the new
# rules and restore it if runtime legacy iptables cleanup fails.
reconcile_body=$(sed -n '/^reconcile_impl() {/,/^}/p' "$script")
snapshot_line=$(grep -n 'snapshot_nft_table "$nft_snapshot"' <<< "$reconcile_body" | cut -d: -f1)
ensure_line=$(grep -n 'ensure_nftables' <<< "$reconcile_body" | cut -d: -f1)
apply_line=$(grep -n 'apply_nft_batch "$batch"' <<< "$reconcile_body" | cut -d: -f1)
legacy_line=$(grep -n 'if ! remove_legacy_iptables_rules' <<< "$reconcile_body" | cut -d: -f1)
rollback_line=$(grep -n 'restore_nft_table_snapshot "$nft_snapshot" "$nft_table_existed"' <<< "$reconcile_body" | cut -d: -f1)
[[ -n "$snapshot_line" && -n "$ensure_line" && -n "$apply_line" && -n "$legacy_line" && -n "$rollback_line" ]] || fail "nftables migration rollback stages are incomplete"
(( snapshot_line < ensure_line && ensure_line < apply_line && apply_line < legacy_line && legacy_line < rollback_line )) || fail "nftables snapshot/rollback ordering is unsafe"
snapshot_fn=$(sed -n '/^snapshot_nft_table() {/,/^}/p' "$script")
restore_fn=$(sed -n '/^restore_nft_table_snapshot() {/,/^}/p' "$script")
grep -Fq 'nft list table ip wg_subnet > "$snapshot"' <<< "$snapshot_fn" || fail "pre-migration nftables table snapshot missing"
grep -Fq "printf '%s\n' 'delete table ip wg_subnet'" <<< "$restore_fn" || fail "atomic nftables table replacement missing during rollback"
grep -Fq 'nft -c -f "$rollback_batch"' <<< "$restore_fn" || fail "rollback batch is not validated before application"
grep -Fq 'nft -f "$rollback_batch"' <<< "$restore_fn" || fail "rollback batch is not applied"
grep -Fq '快照保留在 $nft_snapshot' <<< "$reconcile_body" || fail "failed rollback does not preserve and report recovery snapshot"
pass "legacy iptables cleanup failure rolls nftables back to the pre-migration snapshot"

# Setup, render and apply failures must all restore the exact pre-reconcile snapshot.
rollback_helper=$(sed -n '/^rollback_reconcile_nft_state() {/,/^}/p' "$script")
grep -Fq 'restore_nft_table_snapshot "$snapshot" "$existed"' <<< "$rollback_helper" || fail "reconcile setup rollback helper missing snapshot restore"
grep -Fq 'rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "初始化 nftables 专属表/链失败"' <<< "$reconcile_body" || fail "ensure_nftables failure does not restore pre-state"
grep -Fq 'rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "生成 nftables 规则事务失败"' <<< "$reconcile_body" || fail "batch generation failure does not restore pre-state"
grep -Fq 'rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "nftables 事务验证或应用失败"' <<< "$reconcile_body" || fail "nft transaction failure does not restore pre-state"
grep -Fq 'if nft list table ip wg_subnet >/dev/null 2>&1; then' <<< "$restore_fn" || fail "absent-table rollback is not idempotent"
pass "all reconcile setup/render/apply failures restore pre-state and preserve failed-recovery snapshots"

# Ambiguous same-name chains are not proof of ownership: leave the
# persisted firewall file byte-for-byte intact and fail closed.
ambiguous_rules_file=$(mktemp)
cat > "$ambiguous_rules_file" <<'EOF'
*filter
:FORWARD ACCEPT [0:0]
:WG_FORWARD - [0:0]
-A FORWARD -j WG_FORWARD
-A INPUT -j WG_FORWARD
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

# Downstream host validation must derive reserved addresses from the actual
# Peer CIDR rather than assuming every subnet is /24.
cidr_host_fixture=$(mktemp -d)
cat > "$cidr_host_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24

[Peer]
AllowedIPs = 192.168.88.128/25
EOF
assert_downstream_ip_owned 192.168.88.254 wg0 "$cidr_host_fixture" || fail "valid /25 host near the upper boundary was rejected"
for reserved_ip in 192.168.88.128 192.168.88.129 192.168.88.255; do
    if assert_downstream_ip_owned "$reserved_ip" wg0 "$cidr_host_fixture"; then
        fail "reserved /25 network, gateway or broadcast address accepted: $reserved_ip"
    fi
done
cat > "$cidr_host_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24

[Peer]
AllowedIPs = 192.168.88.0/23
EOF
assert_downstream_ip_owned 192.168.88.255 wg0 "$cidr_host_fixture" || fail "valid /23 host ending in .255 was rejected"
if assert_downstream_ip_owned 192.168.89.255 wg0 "$cidr_host_fixture"; then
    fail "/23 broadcast address was accepted"
fi
if assert_downstream_ip_owned 192.168.88.0 wg0 "$cidr_host_fixture"; then
    fail "/23 network address was accepted"
fi
if assert_downstream_ip_owned 192.168.88.1 wg0 "$cidr_host_fixture"; then
    fail "/23 reserved gateway address was accepted"
fi
cat > "$cidr_host_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24

[Peer]
AllowedIPs = 192.0.2.0/31
EOF
assert_downstream_ip_owned 192.0.2.0 wg0 "$cidr_host_fixture" || fail "valid /31 point-to-point endpoint was rejected"
cat > "$cidr_host_fixture/wg0.conf" <<'EOF'
[Interface]
Address = 10.41.0.1/24

[Peer]
AllowedIPs = 192.0.2.42/32
EOF
assert_downstream_ip_owned 192.0.2.42 wg0 "$cidr_host_fixture" || fail "valid /32 host route was rejected"
rm -rf "$cidr_host_fixture"
pass "CIDR-aware downstream host validation covers /25, /23, /31 and /32"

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
    grep -Fq "iifname \"$iface\" oifname \"eth0\" ip saddr" "$integration_batch" || fail "missing mapped forwarding for $iface"
    grep -Fq "iifname \"$iface\" drop" "$integration_batch" || fail "missing unmapped-source drop for $iface"
    grep -Fq "iifname \"eth0\" oifname \"$iface\" ip daddr" "$integration_batch" || fail "missing mapped conntrack return for $iface"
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


# Public-IP pool changes must remain consistent with persisted mapping JSON.
# Removing an unused pool entry is valid; removing a mapped entry or moving the
# reserved server address onto a mapped address must fail before allocation.
pool_consistency_root=$(mktemp -d)
pool_consistency_pool=$(mktemp)
pool_consistency_reserved=$(mktemp)
cat > "$pool_consistency_root/wg0.conf" <<'EOF'
[Interface]
Address = 10.51.0.1/24
[Peer]
AllowedIPs = 192.168.88.0/24, 10.51.0.2/32
EOF
pool_consistency_map="$pool_consistency_root/route_mappings_wg0.json"
printf '%s\n' '{"192.168.88.2":"5.5.5.5"}' > "$pool_consistency_map"
printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$pool_consistency_pool"
printf '%s\n' 4.4.4.4 > "$pool_consistency_reserved"
available_pool=$( _list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved" ) || fail "valid pool/mapping state rejected"
[[ "$available_pool" == 6.6.6.6 ]] || fail "allocated and reserved public IPs were offered as available"

printf '%s\n' 4.4.4.4 5.5.5.5 > "$pool_consistency_pool"
validate_public_ip_state "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved" || fail "removing an unused pool address was rejected"
printf '%s\n' 4.4.4.4 6.6.6.6 > "$pool_consistency_pool"
if validate_public_ip_state "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved"; then
    fail "pool validation accepted a mapping whose public IP was removed"
fi

printf '%s\n' 4.4.4.4 5.5.5.5 6.6.6.6 > "$pool_consistency_pool"
printf '%s\n' 5.5.5.5 > "$pool_consistency_reserved"
if validate_public_ip_state "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved"; then
    fail "pool validation accepted server-reserved IP that is already mapped"
fi
printf '%s\n' 4.4.4.4 > "$pool_consistency_reserved"

# If the reserved-IP state file is lost, recovery must skip addresses already
# assigned to downstream devices rather than blindly taking the pool's first row.
printf '%s\n' 5.5.5.5 4.4.4.4 6.6.6.6 > "$pool_consistency_pool"
rm -f "$pool_consistency_reserved"
recovery_available=$(_list_available_public_ips "$pool_consistency_root" "$pool_consistency_pool" "$pool_consistency_reserved") ||
    fail "pool state could not be evaluated while recovering a missing reserved IP"
recovery_reserved="${recovery_available%%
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
