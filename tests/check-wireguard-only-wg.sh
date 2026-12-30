#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OLD="$ROOT/wireguard-lite.sh"
NEW="$ROOT/WireGuard-only_wg.sh"
[[ -f "$OLD" && -f "$NEW" ]]
bash -n "$OLD"
bash -n "$NEW"
for script in "$OLD" "$NEW"; do
  grep -q 'source "$SCRIPT_DIR/lib/public-ip-pool.sh"' "$script"
  grep -q 'source "$SCRIPT_DIR/lib/interface-snat.sh"' "$script"
  grep -q 'wg_iface_snat_apply' "$script"
  grep -q 'wg_iface_snat_flush_conntrack' "$script"
  grep -q 'nftables' "$script"
  ! grep -Eq '(^|[;&|[:space:]])iptables[[:space:]]+-' "$script"
  ! grep -Eq 'apt-get install[^[:cntrl:]]*iptables|command -v iptables' "$script"
  grep -q 'apt-get install -y wireguard-tools nftables' "$script"
  ! grep -Fq "printf '%s\\\\n' \"\$public_ip\"" "$script"
  ! grep -q '保持不变，请直接参考用户原始代码' "$script"
done
grep -q 'LOG_FILE="/var/log/wireguard-only-wg.log"' "$NEW"
! grep -q 'LOG_FILE="/var/log/wireguard-lite.log"' "$NEW"
diff -u \
  <(sed -e '/^# WireGuard-only_wg.sh：/d' -e 's|LOG_FILE="/var/log/wireguard-only-wg.log"|LOG_FILE="/var/log/wireguard-lite.log"|' "$NEW") \
  "$OLD"
echo "WireGuard-only_wg.sh parity and syntax checks passed"
