#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
CONFIG_DIR="$TMP/etc/wireguard"
WG_IP_POOL_DIR="$CONFIG_DIR/ip-pools"
mkdir -p "$CONFIG_DIR" "$WG_IP_POOL_DIR"
printf '203.0.113.10\n203.0.113.11\ninvalid\n203.0.113.999\n' > "$WG_IP_POOL_DIR/public_ips.txt"
wg_ip_pool_init
[[ "$(wg_ip_pool_current_mode)" == exclusive ]]
[[ "$(wg_ip_pool_allocate wg0)" == 203.0.113.10 ]]
if wg_ip_pool_reserve wg1 203.0.113.10 2>/dev/null; then
  echo "exclusive mode allowed cross-interface duplicate" >&2; exit 1
fi
[[ "$(wg_ip_pool_allocate wg1)" == 203.0.113.11 ]]
wg_ip_pool_release wg0 203.0.113.10
wg_ip_pool_release wg1 203.0.113.11
[[ "$(wg_ip_pool_allocate wg1)" == 203.0.113.10 ]]
# Shared mode is no longer permitted. Legacy shared pools migrate only when
# there are no cross-interface duplicate reservations.
printf 'shared\n' > "$WG_IP_POOL_DIR/allocation_mode.conf"
wg_ip_pool_init
wg_ip_pool_migrate_exclusive
[[ "$(wg_ip_pool_current_mode)" == exclusive ]]
if wg_ip_pool_set_mode shared 2>/dev/null; then
  echo "shared mode was incorrectly re-enabled" >&2; exit 1
fi
wg_ip_pool_release wg1 203.0.113.10
wg_ip_pool_reserve wg0 203.0.113.10
if wg_ip_pool_reserve wg0 203.0.113.10 2>/dev/null; then
  echo "duplicate reservation within one interface was accepted" >&2; exit 1
fi
wg_ip_pool_release wg1 203.0.113.11
[[ "$(wg_ip_pool_allocate wg2)" == 203.0.113.11 ]]
# A legacy shared-mode file with cross-interface duplicates must fail closed.
printf '%s\n' '203.0.113.10' >> "$WG_IP_POOL_DIR/wg2/used_ips.txt"
printf 'shared\n' > "$WG_IP_POOL_DIR/allocation_mode.conf"
if wg_ip_pool_allocate wg3 2>/dev/null; then
  echo "allocation continued while shared mode contained duplicate owners" >&2; exit 1
fi
# Release remains available during recovery, even while allocation is blocked.
wg_ip_pool_release wg0 203.0.113.10
wg_ip_pool_release wg2 203.0.113.10
[[ "$(wg_ip_pool_allocate wg3)" == 203.0.113.10 ]]
[[ "$(wg_ip_pool_current_mode)" == exclusive ]]
if wg_ip_pool_reserve wg0 999.999.999.999 2>/dev/null; then
  echo "invalid IPv4 address accepted" >&2; exit 1
fi
echo "public IP pool mode tests passed"
