#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/interface-snat.sh"
TMP="$(mktemp -d)"
WG_NFT_LOCK_DIR="$TMP/locks"
export WG_NFT_LOCK_DIR
trap 'rm -rf "$TMP"' EXIT
MOCK="$TMP/bin"
mkdir -p "$MOCK"
export NFT_CAPTURE="$TMP/nft-batch" NFT_TABLES="$TMP/nft-tables" NFT_DELETES="$TMP/nft-deletes"
cat > "$MOCK/nft" <<'MOCK_NFT'
#!/usr/bin/env bash
case "$1" in
  list)
    if [[ "$2" == "tables" ]]; then
      while IFS= read -r table; do printf 'table inet %s\n' "$table"; done < "$NFT_TABLES"
      exit 0
    fi
    if [[ "$2" == "table" && "$3" == "inet" ]]; then
      grep -qxF "$4" "$NFT_TABLES"
      exit $?
    fi
    if [[ "$2" == "chain" ]]; then exit 1; fi
    exit 2
    ;;
  add)
    if [[ "$2" == "table" && "$3" == "inet" ]]; then
      grep -qxF "$4" "$NFT_TABLES" 2>/dev/null || printf '%s\n' "$4" >> "$NFT_TABLES"
      exit 0
    fi
    if [[ "$2" == "chain" ]]; then exit 0; fi
    exit 2
    ;;
  -f)
    [[ "$2" == "-" ]] || exit 2
    cat > "$NFT_CAPTURE"
    grep -q '^flush chain inet ' "$NFT_CAPTURE" || exit 2
    grep -q 'snat to ' "$NFT_CAPTURE" || exit 2
    ;;
  delete)
    [[ "$2" == "table" && "$3" == "inet" ]] || exit 2
    printf '%s\n' "$4" >> "$NFT_DELETES"
    grep -vxF "$4" "$NFT_TABLES" > "$NFT_TABLES.tmp" || true
    mv "$NFT_TABLES.tmp" "$NFT_TABLES"
    ;;
  *) exit 2 ;;
esac
MOCK_NFT
chmod +x "$MOCK/nft"
PATH="$MOCK:$PATH"
export PATH
: > "$NFT_TABLES"
: > "$NFT_DELETES"

wg_iface_snat_validate wg0 10.20.0.0/24 203.0.113.10 eth0
! wg_iface_snat_validate "bad iface" 10.20.0.0/24 203.0.113.10 eth0
! wg_iface_snat_validate wg0 10.20.0.1/24 203.0.113.10 eth0
[[ "$(wg_nft_table_name wg-a)" != "$(wg_nft_table_name wg_a)" ]]

wg_iface_snat_apply wg0 10.20.0.0/24 203.0.113.10 eth0
grep -q 'snat to 203.0.113.10' "$NFT_CAPTURE"
grep -q 'iifname "wg0" oifname "eth0"' "$NFT_CAPTURE"
grep -q 'ct state new,established,related accept' "$NFT_CAPTURE"
grep -q 'ct state established,related accept' "$NFT_CAPTURE"
wg_iface_snat_apply wg1 10.21.0.0/24 203.0.113.11 eth0
grep -q 'snat to 203.0.113.11' "$NFT_CAPTURE"
[[ "$(wc -l < "$NFT_TABLES")" -eq 2 ]]

CONF="$TMP/wg0.conf"
RULES="$TMP/wg0.nft"
cat > "$CONF" <<'CONF_EOF'
[Interface]
Address = 10.20.0.1/24
PrivateKey = test
ListenPort = 51820
PreUp = iptables -t nat -A POSTROUTING -s 10.20.0.0/24 -o eth0 -j MASQUERADE
PreDown = iptables -t nat -D POSTROUTING -s 10.20.0.0/24 -o eth0 -j MASQUERADE
CONF_EOF
wg_iface_snat_configure_config "$CONF" wg0 10.20.0.0/24 203.0.113.10 eth0 "$RULES"
wg_iface_snat_configure_config "$CONF" wg0 10.20.0.0/24 203.0.113.10 eth0 "$RULES"
[[ "$(grep -c '^# WG_INTERFACE_NFT ' "$CONF")" -eq 1 ]]
[[ "$(grep -c '^PostUp = ' "$CONF")" -eq 1 ]]
[[ "$(grep -c '^PreDown = ' "$CONF")" -eq 1 ]]
grep -q '^PostUp = /bin/bash ' "$CONF"
grep -q '^PreDown = flock -x /run/lock/' "$CONF"
[[ -x "$TMP/wg0-nft-up.sh" ]]
bash -n "$TMP/wg0-nft-up.sh"
grep -q 'nft add table inet' "$TMP/wg0-nft-up.sh"
grep -q 'nft -f ' "$TMP/wg0-nft-up.sh"
! grep -q 'iptables' "$CONF"
grep -q 'snat to 203.0.113.10' "$RULES"
[[ "$(stat -c '%a' "$RULES")" == 600 ]]

wg_iface_snat_remove wg0
! grep -qxF "$(wg_nft_table_name wg0)" "$NFT_TABLES"
grep -qxF "$(wg_nft_table_name wg1)" "$NFT_TABLES"
grep -qxF "$(wg_nft_table_name wg0)" "$NFT_DELETES"

# The production entry points and runtime libraries must not execute iptables.
! grep -Eq '(^|[;&|[:space:]])iptables[[:space:]]+-' "$ROOT/wireguard-lite.sh"
! grep -Eq '(^|[[:space:]])iptables[[:space:]]' "$ROOT/WireGuard-only_wg.sh"
! grep -Eq '(^|[[:space:]])iptables[[:space:]]' "$ROOT/lib/interface-snat.sh"
! grep -Eq '(^|[[:space:]])iptables[[:space:]]' "$ROOT/lib/client-snat.sh"

echo "native nftables interface SNAT tests passed"
