#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/interface-nft.sh"
TMP="$(mktemp -d)"
WG_NFT_LOCK_DIR="$TMP/locks"
export WG_NFT_LOCK_DIR
trap 'rm -rf "$TMP"' EXIT
MOCK="$TMP/bin"
mkdir -p "$MOCK"
export NFT_CAPTURE="$TMP/nft-batch" NFT_STATE="$TMP/nft-state" NFT_DELETE_LOG="$TMP/delete-log"
cat > "$MOCK/nft" <<'MOCK_NFT'
#!/usr/bin/env bash
case "$1" in
  list)
    if [[ "$2" == "tables" ]]; then
      while IFS= read -r table; do printf 'table inet %s\n' "$table"; done < "$NFT_STATE"
      exit 0
    fi
    if [[ "$2" == "table" && "$3" == "inet" ]]; then
      grep -qxF "$4" "$NFT_STATE"
      exit $?
    fi
    if [[ "$2" == "chain" ]]; then exit 1; fi
    exit 2
    ;;
  add)
    if [[ "$2" == "table" && "$3" == "inet" ]]; then
      grep -qxF "$4" "$NFT_STATE" 2>/dev/null || printf '%s\n' "$4" >> "$NFT_STATE"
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
    printf '%s\n' "$4" >> "$NFT_DELETE_LOG"
    grep -vxF "$4" "$NFT_STATE" > "$NFT_STATE.tmp" || true
    mv "$NFT_STATE.tmp" "$NFT_STATE"
    ;;
  *) exit 2 ;;
esac
MOCK_NFT
chmod +x "$MOCK/nft"
PATH="$MOCK:$PATH"
export PATH

wg_nft_validate wg0 10.20.0.0/24 203.0.113.10 eth0
! wg_nft_validate "bad iface" 10.20.0.0/24 203.0.113.10 eth0
! wg_nft_validate wg0 10.20.0.1/24 203.0.113.10 eth0
wg_nft_apply wg0 10.20.0.0/24 203.0.113.10 eth0
grep -q 'iifname "wg0" oifname "eth0"' "$NFT_CAPTURE"
grep -q 'ct state new,established,related accept' "$NFT_CAPTURE"
grep -q 'ct state established,related accept' "$NFT_CAPTURE"
grep -q 'ip saddr 10.20.0.0/24 oifname "eth0" snat to 203.0.113.10' "$NFT_CAPTURE"

# A second interface has a separate table and distinct public SNAT address.
wg_nft_apply wg1 10.21.0.0/24 203.0.113.11 eth0
grep -q "flush chain inet $(wg_nft_table_name wg1) forward" "$NFT_CAPTURE"
grep -q 'snat to 203.0.113.11' "$NFT_CAPTURE"

# The generated rules file is atomically persisted and private.
RULES="$TMP/wg0.nft"
wg_nft_write_rules_file "$RULES" wg0 10.20.0.0/24 203.0.113.10 eth0
[[ "$(stat -c '%a' "$RULES")" == 600 ]]
grep -q 'snat to 203.0.113.10' "$RULES"

# Removing wg0 addresses only its own table, never wg1.
wg_nft_remove wg0
grep -qxF "$(wg_nft_table_name wg0)" "$NFT_DELETE_LOG"
! grep -qxF "$(wg_nft_table_name wg1)" "$NFT_DELETE_LOG"
echo "nftables interface SNAT tests passed"
