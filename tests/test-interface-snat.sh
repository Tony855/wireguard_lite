#!/usr/bin/env bash
set -euo pipefail
set -x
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
cat > "$MOCK/ip" <<'MOCK_IP'
#!/usr/bin/env bash
set -e
if [[ "$1" == "-o" && "$2" == "-4" && "$3" == "addr" && "$4" == "show" ]]; then
  if [[ "$5" == "dev" ]]; then
    awk -v dev="$6" '$1==dev {printf "2: %s inet %s/32 scope global %s\n",$1,$2,$1}' "$IP_STATE"
  else
    awk '{printf "2: %s inet %s/32 scope global %s\n",$1,$2,$1}' "$IP_STATE"
  fi
  exit 0
fi
if [[ "$1" == "address" && "$2" == "add" ]]; then
  ip="${3%/32}"; dev="$6"
  grep -qxF "$dev $ip" "$IP_STATE" && exit 2
  printf '%s %s\n' "$dev" "$ip" >> "$IP_STATE"
  exit 0
fi
if [[ "$1" == "address" && "$2" == "del" ]]; then
  [[ "${IP_FAIL_DELETE:-0}" == 0 ]] || exit 1
  ip="${3%/32}"; dev="$5"
  grep -qxF "$dev $ip" "$IP_STATE" || exit 1
  grep -vxF "$dev $ip" "$IP_STATE" > "$IP_STATE.tmp" || true
  mv "$IP_STATE.tmp" "$IP_STATE"
  exit 0
fi
exit 2
MOCK_IP
chmod +x "$MOCK/ip"
export IP_STATE="$TMP/ip-state"
: > "$IP_STATE"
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


# Public-IP ownership is serialized and never adopts an unowned address.
OWN="$TMP/ownership/wg0.public-ip"
wg_iface_snat_ensure_public_ip 203.0.113.20 eth0 "$OWN"
grep -qxF 'eth0 203.0.113.20' "$IP_STATE"
[[ "$(cat "$OWN")" == "eth0 203.0.113.20" ]]
# Repeated ensure is idempotent for the matching owner.
wg_iface_snat_ensure_public_ip 203.0.113.20 eth0 "$OWN"
[[ "$(grep -c '^eth0 203.0.113.20$' "$IP_STATE")" -eq 1 ]]
# A mismatched ownership record must not move or overwrite the address.
if wg_iface_snat_ensure_public_ip 203.0.113.21 eth0 "$OWN"; then
  echo "expected ownership mismatch to fail" >&2; exit 1
fi
[[ "$(cat "$OWN")" == "eth0 203.0.113.20" ]]
# An address present without a matching ownership record must not be adopted.
ip address add 203.0.113.22/32 dev eth1
if wg_iface_snat_ensure_public_ip 203.0.113.22 eth1 "$TMP/ownership/unowned"; then
  echo "expected unowned existing address to fail" >&2; exit 1
fi
[[ ! -e "$TMP/ownership/unowned" ]]
# Malformed ownership metadata is rejected without assigning the address.
BAD_OWN="$TMP/ownership/malformed.public-ip"
printf 'eth0 203.0.113.24 unexpected-field\\n' > "$BAD_OWN"
if wg_iface_snat_ensure_public_ip 203.0.113.24 eth0 "$BAD_OWN"; then
  echo "expected malformed ownership record to fail" >&2; exit 1
fi
if wg_iface_snat_release_public_ip "$BAD_OWN"; then
  echo "expected malformed ownership release to fail" >&2; exit 1
fi
[[ -f "$BAD_OWN" ]]
! grep -qxF 'eth0 203.0.113.24' "$IP_STATE"

# If an owned address moves to another NIC, release must preserve ownership.
ip address del 203.0.113.20/32 dev eth0
ip address add 203.0.113.20/32 dev eth1
if wg_iface_snat_release_public_ip "$OWN"; then
  echo "expected release to reject address moved to another interface" >&2; exit 1
fi
[[ -f "$OWN" ]]
ip address del 203.0.113.20/32 dev eth1
ip address add 203.0.113.20/32 dev eth0

# Failed kernel deletion preserves the ownership record for safe retry.
export IP_FAIL_DELETE=1
if wg_iface_snat_release_public_ip "$OWN"; then
  echo "expected address deletion failure" >&2; exit 1
fi
[[ -f "$OWN" ]]
unset IP_FAIL_DELETE
wg_iface_snat_release_public_ip "$OWN"
[[ ! -e "$OWN" ]]
! grep -qxF 'eth0 203.0.113.20' "$IP_STATE"
# Repeated release is harmless.
wg_iface_snat_release_public_ip "$OWN"

# Concurrent ensure operations serialize on the ownership lock and add once.
CONCURRENT_OWN="$TMP/ownership/concurrent.public-ip"
wg_iface_snat_ensure_public_ip 203.0.113.23 eth0 "$CONCURRENT_OWN" &
pid1=$!
wg_iface_snat_ensure_public_ip 203.0.113.23 eth0 "$CONCURRENT_OWN" &
pid2=$!
wait "$pid1"
wait "$pid2"
[[ "$(grep -c '^eth0 203.0.113.23$' "$IP_STATE")" -eq 1 ]]
[[ "$(cat "$CONCURRENT_OWN")" == "eth0 203.0.113.23" ]]

# Concurrent release is idempotent and leaves neither ownership nor address.
wg_iface_snat_release_public_ip "$CONCURRENT_OWN" &
pid1=$!
wg_iface_snat_release_public_ip "$CONCURRENT_OWN" &
pid2=$!
wait "$pid1"
wait "$pid2"
[[ ! -e "$CONCURRENT_OWN" ]]
! grep -qxF 'eth0 203.0.113.23' "$IP_STATE"

echo "native nftables interface SNAT tests passed"
