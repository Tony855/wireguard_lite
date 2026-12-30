#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/interface-nft.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
MOCK="$TMP/bin"
mkdir -p "$MOCK"
export NFT_STATE="$TMP/state" NFT_CHAINS="$TMP/chains" NFT_BATCHES="$TMP/batches" NFT_FAIL_BATCH=0 WG_NFT_LOCK_DIR="$TMP/locks"
: > "$NFT_STATE"; : > "$NFT_CHAINS"; : > "$NFT_BATCHES"
cat > "$MOCK/nft" <<'MOCK_NFT'
#!/usr/bin/env bash
set -e
case "$1" in
  list)
    if [[ "$2" == table && "$3" == inet ]]; then grep -qxF "$4" "$NFT_STATE"; exit $?; fi
    if [[ "$2" == chain ]]; then
      key="$4/$5"
      if grep -qxF "$key" "$NFT_CHAINS"; then
        case "$5" in
          forward) echo 'type filter hook forward priority filter; policy accept;' ;;
          postrouting) echo 'type nat hook postrouting priority srcnat; policy accept;' ;;
        esac
        exit 0
      fi
      exit 1
    fi
    exit 2
    ;;
  add)
    if [[ "$2" == table && "$3" == inet ]]; then
      grep -qxF "$4" "$NFT_STATE" 2>/dev/null || echo "$4" >> "$NFT_STATE"
      exit 0
    fi
    if [[ "$2" == chain ]]; then echo "$4/$5" >> "$NFT_CHAINS"; exit 0; fi
    exit 2
    ;;
  -f)
    [[ "$NFT_FAIL_BATCH" == 0 ]] || exit 42
    printf '%s\n' "$2" >> "$NFT_BATCHES"
    [[ -s "$2" ]] && grep -q '^add rule inet ' "$2"
    ;;
  delete)
    [[ "$2" == table && "$3" == inet ]] || exit 2
    grep -vxF "$4" "$NFT_STATE" > "$NFT_STATE.tmp" || true
    mv "$NFT_STATE.tmp" "$NFT_STATE"
    grep -v "^$4/" "$NFT_CHAINS" > "$NFT_CHAINS.tmp" || true
    mv "$NFT_CHAINS.tmp" "$NFT_CHAINS"
    ;;
  *) exit 2 ;;
esac
MOCK_NFT
chmod +x "$MOCK/nft"
export PATH="$MOCK:$PATH"

TABLE="$(wg_nft_table_name wg0)"
RULES="$TMP/wg0.nft"
HELPER="$TMP/wg0-nft-up.sh"
wg_nft_write_rules_file "$RULES" wg0 10.20.0.0/24 203.0.113.10 eth0
wg_nft_write_up_helper "$HELPER" "$RULES" wg0 10.20.0.0/24 203.0.113.10 eth0
bash -n "$HELPER"

# First PostUp bootstraps table/chains and installs rules.
bash "$HELPER"
grep -qxF "$TABLE.lock" < <(find "$WG_NFT_LOCK_DIR" -maxdepth 1 -type f -printf "%f\\n")
grep -qxF "$TABLE" "$NFT_STATE"
grep -qxF "$TABLE/forward" "$NFT_CHAINS"
grep -qxF "$TABLE/postrouting" "$NFT_CHAINS"
[[ "$(wc -l < "$NFT_BATCHES")" -eq 1 ]]

# Repeated PostUp is idempotent: no duplicate table or chain objects.
bash "$HELPER"
[[ "$(wc -l < "$NFT_STATE")" -eq 1 ]]
[[ "$(wc -l < "$NFT_CHAINS")" -eq 2 ]]
[[ "$(wc -l < "$NFT_BATCHES")" -eq 2 ]]

# Simulate reboot: nftables state is empty; PostUp restores it.
: > "$NFT_STATE"; : > "$NFT_CHAINS"
bash "$HELPER"
grep -qxF "$TABLE" "$NFT_STATE"
[[ "$(wc -l < "$NFT_CHAINS")" -eq 2 ]]
[[ "$(wc -l < "$NFT_BATCHES")" -eq 3 ]]

# A failed nft transaction must propagate failure from PostUp.
NFT_FAIL_BATCH=1
export NFT_FAIL_BATCH
if bash "$HELPER"; then
  echo "expected nft batch failure to fail PostUp" >&2
  exit 1
fi

echo "nftables PostUp lifecycle tests passed"
