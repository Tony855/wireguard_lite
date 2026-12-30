#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/interface-snat.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
MOCK="$TMP/bin"
mkdir -p "$MOCK"
STATE="$TMP/rules"
LOG="$TMP/log"
export STATE LOG
cat > "$MOCK/iptables" <<'MOCK_IPT'
#!/usr/bin/env bash
if [[ "${1:-}" == "-t" ]]; then table="$2"; shift 2; else table="filter"; fi
op="$1"; chain="$2"; shift 2
if [[ "$op" == "-I" && "${1:-}" =~ ^[0-9]+$ ]]; then shift; fi
case "$op" in
  -C) grep -qxF "$table $chain $*" "$STATE" && exit 0; exit 1 ;;
  -I) printf '%s\n' "$table $chain $*" >> "$LOG"; count="$(wc -l < "$LOG")"; [[ "${MOCK_FAIL_INSERT:-0}" == "$count" ]] && exit 2; printf '%s\n' "$table $chain $*" >> "$STATE"; exit 0 ;;
  -D) printf '%s\n' "$table $chain $*" >> "$LOG"; grep -vxF "$table $chain $*" "$STATE" > "$STATE.tmp" || :; mv "$STATE.tmp" "$STATE"; exit 0 ;;
esac
exit 2
MOCK_IPT

chmod +x "$MOCK/iptables"
: > "$STATE"; : > "$LOG"
CONFIG_DIR="$TMP/etc/wireguard"
WG_IP_POOL_DIR="$CONFIG_DIR/ip-pools"
mkdir -p "$WG_IP_POOL_DIR"
PATH="$MOCK:$PATH"
export PATH
wg_iface_snat_validate wg0 10.20.0.0/24 203.0.113.10 eth0
! wg_iface_snat_validate "bad iface" 10.20.0.0/24 203.0.113.10 eth0
! wg_iface_snat_validate wg0 10.20.0.1/24 203.0.113.10 eth0
wg_iface_snat_apply wg0 10.20.0.0/24 203.0.113.10 eth0
[[ "$(wc -l < "$STATE")" -eq 3 ]]
wg_iface_snat_apply wg0 10.20.0.0/24 203.0.113.10 eth0
[[ "$(wc -l < "$STATE")" -eq 3 ]]
grep -q -- '-j SNAT --to-source 203.0.113.10' "$STATE"
grep -q -- '--ctstate NEW,ESTABLISHED,RELATED' "$STATE"
grep -q -- '--ctstate ESTABLISHED,RELATED' "$STATE"
wg_iface_snat_apply wg1 10.21.0.0/24 203.0.113.11 eth0
[[ "$(wc -l < "$STATE")" -eq 6 ]]
printf '%s\n' 'nat POSTROUTING -s 10.20.0.0/24 -o eth0 -j SNAT --to-source 203.0.113.10' >> "$STATE"
wg_iface_snat_remove wg0 10.20.0.0/24 203.0.113.10 eth0
[[ "$(wc -l < "$STATE")" -eq 4 ]]
grep -qF 'nat POSTROUTING -s 10.20.0.0/24 -o eth0 -j SNAT --to-source 203.0.113.10' "$STATE"
grep -q '203.0.113.11' "$STATE"
! grep -q '203.0.113.10' <(grep -vF 'nat POSTROUTING -s 10.20.0.0/24 -o eth0 -j SNAT --to-source 203.0.113.10' "$STATE")

# Persisted hooks must be idempotent and replace legacy MASQUERADE hooks.
CONF="$TMP/wg0.conf"
cat > "$CONF" <<'CONF_EOF'
[Interface]
Address = 10.20.0.1/24
PrivateKey = test
ListenPort = 51820
PreUp = iptables -t nat -A POSTROUTING -s 10.20.0.0/24 -o eth0 -j MASQUERADE
PreDown = iptables -t nat -D POSTROUTING -s 10.20.0.0/24 -o eth0 -j MASQUERADE
CONF_EOF
wg_iface_snat_configure_config "$CONF" wg0 10.20.0.0/24 203.0.113.10 eth0
wg_iface_snat_configure_config "$CONF" wg0 10.20.0.0/24 203.0.113.10 eth0
[[ "$(grep -c '^# WG_INTERFACE_SNAT ' "$CONF")" -eq 1 ]]
[[ "$(grep -c '^PostUp = ' "$CONF")" -eq 3 ]]
[[ "$(grep -c '^PreDown = ' "$CONF")" -eq 3 ]]
grep -q -- '--to-source 203.0.113.10' "$CONF"
! grep -q 'MASQUERADE' "$CONF"
grep -q "^PreUp = ip -4 addr show dev eth0" "$CONF"
grep -q -- '--comment wireguard-lite:wg0' "$CONF"

: > "$STATE"; : > "$LOG"
if MOCK_FAIL_INSERT=2 wg_iface_snat_apply wg2 10.22.0.0/24 203.0.113.12 eth0; then
  echo "injected forwarding-rule failure was ignored" >&2
  exit 1
fi
[[ ! -s "$STATE" ]]

echo "interface SNAT and conntrack rule tests passed"
