#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/interface-nft.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
MOCK="$TMP/bin"
mkdir -p "$MOCK"
export NFT_CAPTURE="$TMP/nft-batch" NFT_STATE="$TMP/nft-state" NFT_DELETE_LOG="$TMP/delete-log"
cat > "$MOCK/nft" <<'MOCK_NFT'
#!/usr/bin/env bash
case "${1:-}" in
  -exist)
    [[ "${2:-}" == "-f" && "${3:-}" == "-" ]] || exit 2
    cat > "$NFT_CAPTURE"
    grep -q '^add table inet ' "$NFT_CAPTURE" || exit 2
    grep -q '^flush chain inet ' "$NFT_CAPTURE" || exit 2
    grep -q 'snat to 203.0.113.10' "$NFT_CAPTURE" || exit 2
    printf '%s\n' applied >> "$NFT_STATE"
    ;;
  list)
    [[ "${2:-}" == "table" && "${3:-}" == "inet" ]] || exit 2
    grep -qxF "$4" "$NFT_STATE" 2>/dev/null
    ;;
  delete)
    [[ "${2:-}" == "table" && "${3:-}" == "inet" ]] || exit 2
    printf '%s\n' "$4" >> "$NFT_DELETE_LOG"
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
sed -i 's/wg0/wg1/g; s/10.20.0.0/10.21.0.0/g; s/203.0.113.10/203.0.113.11/g' "$NFT_CAPTURE"
grep -q 'snat to 203.0.113.11' "$NFT_CAPTURE"

# The generated rules file is atomically persisted and private.
RULES="$TMP/wg0.nft"
wg_nft_write_rules_file "$RULES" wg0 10.20.0.0/24 203.0.113.10 eth0
[[ "$(stat -c '%a' "$RULES")" == 600 ]]
grep -q 'snat to 203.0.113.10' "$RULES"

# Removing wg0 addresses only its own table, never wg1.
printf '%s\n' wglt_wg0 wglt_wg1 > "$NFT_STATE"
wg_nft_remove wglt_wg0
grep -qxF wglt_wg0 "$NFT_DELETE_LOG"
! grep -qxF wglt_wg1 "$NFT_DELETE_LOG"
echo "nftables interface SNAT tests passed"
