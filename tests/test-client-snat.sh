#!/usr/bin/env bash
set -euo pipefail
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
  printf '%s\\n' "$*" >> "$IPTABLES_INSERT_LOG"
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

# Client artifact cleanup must report rm failures so callers can retain IP reservations.
CLIENT_ARTIFACT="$TMP/client-cleanup/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\\n' > "$CLIENT_ARTIFACT"
printf 'png\\n' > "${CLIENT_ARTIFACT}.png"
wg_client_snat_remove_client_files "$CLIENT_ARTIFACT"
[[ ! -e "$CLIENT_ARTIFACT" && ! -e "${CLIENT_ARTIFACT}.png" ]]
cat > "$MOCK_BIN/rm" <<'MOCK_RM'
#!/usr/bin/env bash
case "$*" in
  *client-cleanup-fail*) exit 1 ;;
esac
exec /bin/rm "$@"
MOCK_RM
chmod +x "$MOCK_BIN/rm"
FAIL_ARTIFACT="$TMP/client-cleanup-fail.conf"
printf 'client config\\n' > "$FAIL_ARTIFACT"
if PATH="$MOCK_BIN:$PATH" wg_client_snat_remove_client_files "$FAIL_ARTIFACT"; then
  echo "client artifact cleanup failure was incorrectly reported as success" >&2; exit 1
fi
[[ -e "$FAIL_ARTIFACT" ]] || {
  echo "failed cleanup unexpectedly removed the artifact" >&2; exit 1
}

# Client names must not escape the selected interface client directory.
for invalid_name in '' '.' '..' '../wg1/client' 'client\\other' 'client name' ; do
  if [[ "$invalid_name" != 'client name' ]] && wg_client_snat_validate_client_name "$invalid_name"; then
    echo "unsafe client name accepted: $invalid_name" >&2; exit 1
  fi
done
for valid_name in client1 client-1 client_1 'client name' '客户端1'; do
  wg_client_snat_validate_client_name "$valid_name" || {
    echo "valid client name rejected: $valid_name" >&2; exit 1
  }
done

echo "client SNAT lifecycle tests passed"
client\nname' 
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
  printf '%s\\n' "$*" >> "$IPTABLES_INSERT_LOG"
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

# Client artifact cleanup must report rm failures so callers can retain IP reservations.
CLIENT_ARTIFACT="$TMP/client-cleanup/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\\n' > "$CLIENT_ARTIFACT"
printf 'png\\n' > "${CLIENT_ARTIFACT}.png"
wg_client_snat_remove_client_files "$CLIENT_ARTIFACT"
[[ ! -e "$CLIENT_ARTIFACT" && ! -e "${CLIENT_ARTIFACT}.png" ]]
cat > "$MOCK_BIN/rm" <<'MOCK_RM'
#!/usr/bin/env bash
case "$*" in
  *client-cleanup-fail*) exit 1 ;;
esac
exec /bin/rm "$@"
MOCK_RM
chmod +x "$MOCK_BIN/rm"
FAIL_ARTIFACT="$TMP/client-cleanup-fail.conf"
printf 'client config\\n' > "$FAIL_ARTIFACT"
if PATH="$MOCK_BIN:$PATH" wg_client_snat_remove_client_files "$FAIL_ARTIFACT"; then
  echo "client artifact cleanup failure was incorrectly reported as success" >&2; exit 1
fi
[[ -e "$FAIL_ARTIFACT" ]] || {
  echo "failed cleanup unexpectedly removed the artifact" >&2; exit 1
}

echo "client SNAT lifecycle tests passed"
client\rname'; do
  if wg_client_snat_validate_client_name "$invalid_name"; then
    echo "unsafe client name accepted: $invalid_name" >&2; exit 1
  fi
done
for valid_name in "client1" "client-1" "client_1" "client 1" "客户端1"; do
  wg_client_snat_validate_client_name "$valid_name" || {
    echo "valid client name rejected: $valid_name" >&2; exit 1
  }
done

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
  printf '%s\\n' "$*" >> "$IPTABLES_INSERT_LOG"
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

# Client artifact cleanup must report rm failures so callers can retain IP reservations.
CLIENT_ARTIFACT="$TMP/client-cleanup/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\\n' > "$CLIENT_ARTIFACT"
printf 'png\\n' > "${CLIENT_ARTIFACT}.png"
wg_client_snat_remove_client_files "$CLIENT_ARTIFACT"
[[ ! -e "$CLIENT_ARTIFACT" && ! -e "${CLIENT_ARTIFACT}.png" ]]
cat > "$MOCK_BIN/rm" <<'MOCK_RM'
#!/usr/bin/env bash
case "$*" in
  *client-cleanup-fail*) exit 1 ;;
esac
exec /bin/rm "$@"
MOCK_RM
chmod +x "$MOCK_BIN/rm"
FAIL_ARTIFACT="$TMP/client-cleanup-fail.conf"
printf 'client config\\n' > "$FAIL_ARTIFACT"
if PATH="$MOCK_BIN:$PATH" wg_client_snat_remove_client_files "$FAIL_ARTIFACT"; then
  echo "client artifact cleanup failure was incorrectly reported as success" >&2; exit 1
fi
[[ -e "$FAIL_ARTIFACT" ]] || {
  echo "failed cleanup unexpectedly removed the artifact" >&2; exit 1
}

echo "client SNAT lifecycle tests passed"
