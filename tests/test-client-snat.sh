#!/usr/bin/env bash
set -eEuo pipefail
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/client-snat.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
CONFIG_DIR="$TMP/etc/wireguard"
WG_IP_POOL_DIR="$CONFIG_DIR/ip-pools"
mkdir -p "$CONFIG_DIR"
CONF="$CONFIG_DIR/wg0.conf"
cat > "$CONF" <<'EOF'
[Interface]
Address = 10.20.0.1/24
PrivateKey = test
ListenPort = 51820

[Peer]
PublicKey = peer
AllowedIPs = 10.20.0.2/32
EOF
wg_client_snat_add_config "$CONF" 10.20.0.2 203.0.113.10 eth0
[[ "$(grep -c '^# WG_CLIENT_SNAT client=10.20.0.2 ' "$CONF")" -eq 1 ]]
grep -q '^PostUp = iptables -t nat -C POSTROUTING .*--to-source 203.0.113.10' "$CONF"
grep -q '^PostDown = iptables -t nat -D POSTROUTING .*--to-source 203.0.113.10' "$CONF"
# Re-applying for the same client replaces rather than duplicates its block.
wg_client_snat_add_config "$CONF" 10.20.0.2 203.0.113.11 eth1
[[ "$(grep -c '^# WG_CLIENT_SNAT client=10.20.0.2 ' "$CONF")" -eq 1 ]]
! grep -q -- '--to-source 203.0.113.10' "$CONF"
grep -q -- '--to-source 203.0.113.11' "$CONF"
# Another client remains intact when the first client's rules are removed.
wg_client_snat_add_config "$CONF" 10.20.0.3 203.0.113.12 eth0
wg_client_snat_remove_config "$CONF" 10.20.0.2
! grep -q 'WG_CLIENT_SNAT client=10.20.0.2 ' "$CONF"
grep -q 'WG_CLIENT_SNAT client=10.20.0.3 ' "$CONF"
grep -q '^\[Peer\]$' "$CONF"
grep -q '^\[Interface\]$' "$CONF"
grep -q '^Address = 10.20.0.1/24$' "$CONF"
grep -q '^PublicKey = peer$' "$CONF"
if wg_client_snat_add_config "$CONF" 10.20.0.999 203.0.113.13 eth0 2>/dev/null; then
  echo "invalid client IPv4 accepted" >&2; exit 1
fi
# Legacy configs without marker comments still expose the exact interface in PostDown.
cat > "$CONF" <<'EOF'
[Interface]
Address = 10.20.0.1/24
PostDown = iptables -t nat -D POSTROUTING -s 10.20.0.4/32 -o ens3 -j SNAT --to-source 203.0.113.14
EOF
[[ "$(wg_client_snat_find_iface "$CONF" 10.20.0.4 203.0.113.14)" == "ens3" ]]
# Marker metadata takes precedence when present.
cat >> "$CONF" <<'EOF'
# WG_CLIENT_SNAT client=10.20.0.4 nat=203.0.113.14 iface=eth0
PostDown = iptables -t nat -D POSTROUTING -s 10.20.0.4/32 -o eth0 -j SNAT --to-source 203.0.113.14
EOF
[[ "$(wg_client_snat_find_iface "$CONF" 10.20.0.4 203.0.113.14)" == "eth0" ]]

# Runtime rule application must not turn iptables check errors into inserts.
IPTABLES_INSERT_LOG="$TMP/iptables-insert.log"
export IPTABLES_INSERT_LOG
# The mock records any attempted insert during check-error mode.
# Extend the existing mock's final fallback to record -I calls.
# Runtime rule deletion distinguishes "not present" from iptables errors.
MOCK_BIN="$TMP/mock-bin"
mkdir -p "$MOCK_BIN"
IPTABLES_STATE_FILE="$TMP/iptables-rule-present"
export IPTABLES_STATE_FILE
cat > "$MOCK_BIN/iptables" <<'MOCK'
#!/usr/bin/env bash
case "${IPTABLES_MODE:-absent}" in
  present)
    if [[ "${1:-}" == "-t" && "${3:-}" == "-C" ]]; then
      [[ -f "$IPTABLES_STATE_FILE" ]] && exit 0
      exit 1
    fi
    if [[ "${1:-}" == "-t" && "${3:-}" == "-D" ]]; then
      [[ "${IPTABLES_DELETE_FAIL:-0}" == "1" ]] && exit 2
      rm -f "$IPTABLES_STATE_FILE"
      exit 0
    fi
    ;;
  absent)
    if [[ "${1:-}" == "-t" && "${3:-}" == "-C" ]]; then exit 1; fi
    ;;
  check-error)
    if [[ "${1:-}" == "-t" && "${3:-}" == "-C" ]]; then exit 2; fi
    ;;
esac
if [[ "${1:-}" == "-t" && "${3:-}" == "-I" ]]; then
  printf '%s\n' "$*" >> "$IPTABLES_INSERT_LOG"
  [[ "${IPTABLES_INSERT_FAIL:-0}" == "1" ]] && exit 2
  exit 0
fi
exit 2
MOCK
chmod +x "$MOCK_BIN/iptables"
PATH="$MOCK_BIN:$PATH"
IPTABLES_MODE=absent
export IPTABLES_MODE
wg_client_snat_remove_runtime 10.20.0.2 203.0.113.10 eth0
IPTABLES_MODE=check-error
export IPTABLES_MODE
: > "$IPTABLES_INSERT_LOG"
if wg_client_snat_apply 10.20.0.2 203.0.113.10 eth0; then
  echo "iptables apply check error was incorrectly treated as an absent rule" >&2; exit 1
fi
[[ ! -s "$IPTABLES_INSERT_LOG" ]] || {
  echo "iptables apply attempted insertion after a check error" >&2; exit 1
}
IPTABLES_MODE=absent
export IPTABLES_MODE
wg_client_snat_apply 10.20.0.2 203.0.113.10 eth0
[[ -s "$IPTABLES_INSERT_LOG" ]] || {
  echo "iptables apply did not insert a genuinely absent rule" >&2; exit 1
}
: > "$IPTABLES_INSERT_LOG"
IPTABLES_MODE=check-error
export IPTABLES_MODE
if wg_client_snat_remove_runtime 10.20.0.2 203.0.113.10 eth0; then
  echo "iptables check operational error was incorrectly treated as absent" >&2; exit 1
fi
IPTABLES_MODE=present
: > "$IPTABLES_STATE_FILE"
IPTABLES_DELETE_FAIL=1
export IPTABLES_MODE IPTABLES_DELETE_FAIL
if wg_client_snat_remove_runtime 10.20.0.2 203.0.113.10 eth0; then
  echo "iptables delete failure was incorrectly treated as success" >&2; exit 1
fi
unset IPTABLES_DELETE_FAIL
wg_client_snat_remove_runtime 10.20.0.2 203.0.113.10 eth0

# Stage both client artifacts before the IP reservation is released.
CLIENT_ARTIFACT="$TMP/client-cleanup/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\n' > "$CLIENT_ARTIFACT"
printf 'png\n' > "${CLIENT_ARTIFACT}.png"
STAGED_DIR="$(wg_client_snat_stage_client_files "$CLIENT_ARTIFACT")"
[[ -f "$STAGED_DIR/client.conf" && -f "$STAGED_DIR/client.png" ]]
[[ ! -e "$CLIENT_ARTIFACT" && ! -e "${CLIENT_ARTIFACT}.png" ]]
wg_client_snat_purge_staged_client_files "$STAGED_DIR"
[[ ! -e "$STAGED_DIR" ]]

# If staging the QR fails, the config must be restored and no quarantine remains.
CLIENT_ARTIFACT="$TMP/client-cleanup-fail/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\n' > "$CLIENT_ARTIFACT"
printf 'png\n' > "${CLIENT_ARTIFACT}.png"
cat > "$MOCK_BIN/mv" <<'MOCK_MV'
#!/usr/bin/env bash
case "$*" in
  *client.png) exit 1 ;;
esac
exec /bin/mv "$@"
MOCK_MV
chmod +x "$MOCK_BIN/mv"
if PATH="$MOCK_BIN:$PATH" wg_client_snat_stage_client_files "$CLIENT_ARTIFACT"; then
  echo "staging unexpectedly succeeded after QR move failure" >&2; exit 1
fi
[[ -f "$CLIENT_ARTIFACT" && -f "${CLIENT_ARTIFACT}.png" ]] || {
  echo "client artifacts were not restored after staging failure" >&2; exit 1
}
# Do not leak the one-shot mv failure mock into subsequent transaction tests.
rm -f "$MOCK_BIN/mv"

# Two clients may share the same public SNAT address while their source /32
# rules remain independent. Removing one must leave the other runtime rule intact.
EXACT_MOCK_BIN="$TMP/exact-mock-bin"
EXACT_STATE_DIR="$TMP/exact-rule-state"
EXACT_DELETE_LOG="$TMP/exact-delete.log"
mkdir -p "$EXACT_MOCK_BIN" "$EXACT_STATE_DIR"
export EXACT_STATE_DIR EXACT_DELETE_LOG
cat > "$EXACT_MOCK_BIN/iptables" <<'MOCK_EXACT'
#!/usr/bin/env bash
source_ip=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  if [[ "${args[$i]}" == "-s" ]]; then
    next=$((i+1))
    source_ip="${args[$next]%/32}"
  fi
done
[[ -n "$source_ip" ]] || exit 2
state="$EXACT_STATE_DIR/${source_ip//./_}"
case "${3:-}" in
  -C) [[ -f "$state" ]] && exit 0 || exit 1 ;;
  -D) printf '%s\n' "$*" >> "$EXACT_DELETE_LOG"; rm -f "$state"; exit 0 ;;
  *) exit 2 ;;
esac
MOCK_EXACT
chmod +x "$EXACT_MOCK_BIN/iptables"
touch "$EXACT_STATE_DIR/10_20_0_2" "$EXACT_STATE_DIR/10_20_0_3"
PATH="$EXACT_MOCK_BIN:$PATH" wg_client_snat_remove_runtime 10.20.0.2 203.0.113.60 eth0
[[ ! -e "$EXACT_STATE_DIR/10_20_0_2" && -e "$EXACT_STATE_DIR/10_20_0_3" ]]
grep -q -- '-s 10.20.0.2/32' "$EXACT_DELETE_LOG"
! grep -q -- '-s 10.20.0.3/32' "$EXACT_DELETE_LOG"

# Verify the delete rollback helper restores the old config and reports
# runtime-sync/SNAT restoration failures independently.
RESTORE_MOCK_BIN="$TMP/restore-mock-bin"
mkdir -p "$RESTORE_MOCK_BIN"
cat > "$RESTORE_MOCK_BIN/wg" <<'MOCK_WG'
#!/usr/bin/env bash
[[ "\${1:-}" == "syncconf" ]] || exit 2
[[ "\${WG_SYNC_FAIL:-0}" == "1" ]] && exit 1
exit 0
MOCK_WG
cat > "$RESTORE_MOCK_BIN/wg-quick" <<'MOCK_WG_QUICK'
#!/usr/bin/env bash
[[ "\${1:-}" == "strip" ]] || exit 2
printf 'mock-interface-config\n'
MOCK_WG_QUICK
chmod +x "$RESTORE_MOCK_BIN/wg" "$RESTORE_MOCK_BIN/wg-quick"
RESTORE_ORIGINAL="$TMP/rollback-success/wg0.conf"
RESTORE_BACKUP="$TMP/rollback-success/wg0.rollback"
mkdir -p "$(dirname "$RESTORE_ORIGINAL")"
printf 'new config\n' > "$RESTORE_ORIGINAL"
printf 'old config\n' > "$RESTORE_BACKUP"
PATH="$RESTORE_MOCK_BIN:$PATH" WG_SYNC_FAIL=0 wg_client_snat_restore_delete_transaction wg0 "$RESTORE_ORIGINAL" "$RESTORE_BACKUP" 10.20.0.8 203.0.113.80 eth0
grep -qxF 'old config' "$RESTORE_ORIGINAL"

# If the restored config cannot be synced, keep it and attempt to restore SNAT.
RESTORE_ORIGINAL="$TMP/rollback-sync-fail/wg0.conf"
RESTORE_BACKUP="$TMP/rollback-sync-fail/wg0.rollback"
mkdir -p "$(dirname "$RESTORE_ORIGINAL")"
printf 'new config\n' > "$RESTORE_ORIGINAL"
printf 'old config\n' > "$RESTORE_BACKUP"
IPTABLES_MODE=absent
unset IPTABLES_INSERT_FAIL
: > "$IPTABLES_INSERT_LOG"
if PATH="$RESTORE_MOCK_BIN:$PATH" WG_SYNC_FAIL=1 wg_client_snat_restore_delete_transaction wg0 "$RESTORE_ORIGINAL" "$RESTORE_BACKUP" 10.20.0.8 203.0.113.80 eth0; then
  echo "rollback helper hid a failed wg syncconf" >&2; exit 1
else
  [[ "$?" -eq 2 ]]
fi
grep -qxF 'old config' "$RESTORE_ORIGINAL"
grep -q -- '--to-source 203.0.113.80' "$IPTABLES_INSERT_LOG"

# If runtime SNAT cannot be re-added, return the dedicated failure code.
RESTORE_ORIGINAL="$TMP/rollback-snat-fail/wg0.conf"
RESTORE_BACKUP="$TMP/rollback-snat-fail/wg0.rollback"
mkdir -p "$(dirname "$RESTORE_ORIGINAL")"
printf 'new config\n' > "$RESTORE_ORIGINAL"
printf 'old config\n' > "$RESTORE_BACKUP"
IPTABLES_INSERT_FAIL=1
export IPTABLES_INSERT_FAIL
if PATH="$RESTORE_MOCK_BIN:$PATH" WG_SYNC_FAIL=0 wg_client_snat_restore_delete_transaction wg0 "$RESTORE_ORIGINAL" "$RESTORE_BACKUP" 10.20.0.8 203.0.113.80 eth0; then
  echo "rollback helper hid a failed SNAT restoration" >&2; exit 1
else
  [[ "$?" -eq 3 ]]
fi
grep -qxF 'old config' "$RESTORE_ORIGINAL"
unset IPTABLES_INSERT_FAIL

# Finalization is transactional: failed pool release keeps both staged artifacts
# and the reservation; successful release purges only that interface's reservation.
POOL_STATE="$TMP/pool-state"
printf '%s\n' 'wg0:203.0.113.50' 'wg1:203.0.113.50' > "$POOL_STATE"
POOL_RELEASE_MODE=fail
wg_ip_pool_release() {
  local iface="$1" ip="$2"
  [[ "$POOL_RELEASE_MODE" == "fail" ]] && return 1
  grep -qxF "$iface:$ip" "$POOL_STATE" || return 1
  grep -vxF "$iface:$ip" "$POOL_STATE" > "$POOL_STATE.tmp"
  mv "$POOL_STATE.tmp" "$POOL_STATE"
}
FAILED_ARTIFACT="$TMP/finalize-fail/client.conf"
mkdir -p "$(dirname "$FAILED_ARTIFACT")"
printf 'wg0 client config\n' > "$FAILED_ARTIFACT"
printf 'wg0 qr\n' > "${FAILED_ARTIFACT}.png"
if wg_client_snat_finalize_client_delete "$FAILED_ARTIFACT" wg0 203.0.113.50 2>/dev/null; then
  echo "finalization succeeded despite public IP release failure" >&2; exit 1
fi
[[ ! -e "$FAILED_ARTIFACT" && ! -e "${FAILED_ARTIFACT}.png" ]]
grep -qxF 'wg0:203.0.113.50' "$POOL_STATE"
grep -qxF 'wg1:203.0.113.50' "$POOL_STATE"
FAILED_STAGE="$(find "$(dirname "$FAILED_ARTIFACT")" -maxdepth 1 -type d -name '.client-delete.*' -print -quit)"
[[ -n "$FAILED_STAGE" && -f "$FAILED_STAGE/client.conf" && -f "$FAILED_STAGE/client.png" ]] || {
  echo "staged client artifacts were not retained after release failure" >&2; exit 1
}

# Releasing wg0's shared IP must not release wg1's independent reservation.
POOL_RELEASE_MODE=success
SUCCESS_ARTIFACT="$TMP/finalize-success/client.conf"
mkdir -p "$(dirname "$SUCCESS_ARTIFACT")"
printf 'wg0 client config\n' > "$SUCCESS_ARTIFACT"
printf 'wg0 qr\n' > "${SUCCESS_ARTIFACT}.png"
wg_client_snat_finalize_client_delete "$SUCCESS_ARTIFACT" wg0 203.0.113.50
[[ ! -e "$SUCCESS_ARTIFACT" && ! -e "${SUCCESS_ARTIFACT}.png" ]]
! grep -qxF 'wg0:203.0.113.50' "$POOL_STATE"
grep -qxF 'wg1:203.0.113.50' "$POOL_STATE"

# Client names must not escape the selected interface client directory.
for invalid_name in '' '.' '..' '../wg1/client' 'client\\other' $'client\nname' $'client\rname'; do
  if wg_client_snat_validate_client_name "$invalid_name"; then
    echo "unsafe client name accepted: $invalid_name" >&2; exit 1
  fi
done
for valid_name in client1 client-1 client_1 'client name' '客户端1'; do
  wg_client_snat_validate_client_name "$valid_name" || {
    echo "valid client name rejected: $valid_name" >&2; exit 1
  }
done
echo "client SNAT lifecycle tests passed"
