#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/singbox-H.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/state"
export MOCK_STATE="$TMP/state"
cat >"$TMP/bin/ip" <<'IP'
#!/usr/bin/env bash
set -e
case "$*" in
  "-4 route show default") cat "$MOCK_STATE/route4" 2>/dev/null || : ;;
  "-6 route show default") cat "$MOCK_STATE/route6" 2>/dev/null || : ;;
  *" route del "*) printf '%s\\n' "$*" >>"$MOCK_STATE/deletions" ;;
  *" rule del "*) printf '%s\\n' "$*" >>"$MOCK_STATE/deletions" ;;
  "-o -4 addr show dev "*)
    dev="$6"; cat "$MOCK_STATE/addr4_$dev" 2>/dev/null || : ;;
  "-o -6 addr show dev "*)
    dev="$6"; cat "$MOCK_STATE/addr6_$dev" 2>/dev/null || : ;;
  *) echo "unexpected mock ip call: $*" >&2; exit 90 ;;
esac
IP
cat >"$TMP/bin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
exit 1
SYSTEMCTL
chmod +x "$TMP/bin/ip" "$TMP/bin/systemctl"
export PATH="$TMP/bin:$PATH"
export OWNED_FILE="$TMP/owned.tsv"
export CONFIG_FILE="$TMP/config.json"
export SINGBOX_BIN=/bin/true
: >"$OWNED_FILE"
{
  printf 'OWNED_FILE=%q\nCONFIG_FILE=%q\nSINGBOX_BIN=%q\nENDPOINT_ALLOW4=true\nENDPOINT_ALLOW6=true\n' "$OWNED_FILE" "$CONFIG_FILE" "$SINGBOX_BIN"
  sed -n '/^probe_egress(){/,/^EGRESS_RUNTIME$/p' "$SCRIPT" | sed '$d'
} >"$TMP/runtime.sh"
SINGBOX_EGRESS_LIBRARY_ONLY=1 source "$TMP/runtime.sh"

# Probe sockets must use the dedicated routing mark and selected source address.
cat >"$TMP/bin/python3" <<'PYMOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MOCK_STATE/probe-calls"
exit "${MOCK_PROBE_RESULT:-0}"
PYMOCK
chmod +x "$TMP/bin/python3"
export PROBE_STATE_FILE="$TMP/probe-state.tsv"
export PROBE_TARGETS4="192.0.2.1:443"
export PROBE_TARGETS6="[2001:db8::1]:443"
export PROBE_FAILURE_THRESHOLD=2
export MOCK_PROBE_RESULT=0
probe_egress 4 5898260 192.0.2.10
grep -Fq -- '4 5898260 192.0.2.10 192.0.2.1:443' "$MOCK_STATE/probe-calls"
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10
grep -Eq '^4\|5898260\|0\|success\|' "$PROBE_STATE_FILE"

# Once the failure threshold is reached, the lock persists across timer runs.
# Recovery probes use mark 0 so they bypass the endpoint mark's blackhole rule.
set_probe_failure_count 4 5898260 2 true
probe_is_locked 4 5898260
export MOCK_PROBE_RESULT=1
: >"$MOCK_STATE/probe-calls"
check_locked_egress 4 5898260 192.0.2.10 && { echo "locked egress unexpectedly recovered" >&2; exit 1; } || [[ $? -eq 2 ]]
probe_is_locked 4 5898260
grep -Fq -- '4 0 192.0.2.10 192.0.2.1:443' "$MOCK_STATE/probe-calls"
export MOCK_PROBE_RESULT=0
check_locked_egress 4 5898260 192.0.2.10
if probe_is_locked 4 5898260; then
  echo "successful physical probe did not clear the lock" >&2
  exit 1
fi
grep -Eq '^4\|5898260\|0\|success\|.*\|false# A single failed probe is tolerated; the second consecutive failure deletes
# only the exact owned route and leaves the blackhole as the sole route.
export MOCK_PROBE_RESULT=1
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10 && { echo "failed probe unexpectedly passed" >&2; exit 1; } || [[ $? -eq 1 ]]
[[ "$(probe_failure_count 4 5898260)" == 1 ]]
: >"$MOCK_STATE/deletions"
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10 && { echo "threshold failure unexpectedly passed" >&2; exit 1; } || [[ $? -eq 2 ]]
grep -Fq -- '-4 route del default via 192.0.2.1 dev eth0 src 192.0.2.10 metric 100 proto 99 table 59020' "$MOCK_STATE/deletions"
[[ "$(probe_failure_count 4 5898260)" == 2 ]]
export MOCK_PROBE_RESULT=0
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10
grep -Eq '^4\|5898260\|0\|success\|' "$PROBE_STATE_FILE"

printf '%s\n' 'default via 192.0.2.1 dev eth0 proto dhcp' >"$MOCK_STATE/route4"
printf '%s\n' 'default via 2001:db8:1::1 dev eth0 proto ra' >"$MOCK_STATE/route6"
printf '%s\n' '2: eth0 inet 192.0.2.10/24 scope global eth0' >"$MOCK_STATE/addr4_eth0"
printf '%s\n' '2: eth0 inet6 2001:db8:1::10/64 scope global dynamic' >"$MOCK_STATE/addr6_eth0"
discover_default 4
[[ "$CURRENT_GW" == 192.0.2.1 && "$CURRENT_DEV" == eth0 && "$CURRENT_ADDR" == 192.0.2.10 ]]
discover_default 6
[[ "$CURRENT_GW" == 2001:db8:1::1 && "$CURRENT_DEV" == eth0 && "$CURRENT_ADDR" == 2001:db8:1::10 ]]

printf '%s\n' 'default via 198.51.100.1 dev ens3 proto dhcp' >"$MOCK_STATE/route4"
printf '%s\n' '3: ens3 inet 198.51.100.20/24 scope global ens3' >"$MOCK_STATE/addr4_ens3"
discover_default 4
[[ "$CURRENT_GW" == 198.51.100.1 && "$CURRENT_DEV" == ens3 && "$CURRENT_ADDR" == 198.51.100.20 ]]

rm -f "$MOCK_STATE/route4"
if discover_default 4; then echo "IPv4 unexpectedly discovered without a default route" >&2; exit 1; fi
[[ -z "$CURRENT_DEV" && -z "$CURRENT_ADDR" ]]
discover_default 6
[[ "$CURRENT_ADDR" == 2001:db8:1::10 ]]
rm -f "$MOCK_STATE/addr6_eth0"
if discover_default 6; then echo "IPv6 unexpectedly discovered without a global source address" >&2; exit 1; fi

printf '%s\n' '{"endpoints":[{"tag":"wg-endpoint","domain_resolver":{"server":"wg-bootstrap","strategy":"prefer_ipv4"}}]}' >"$CONFIG_FILE"
printf '%s\n' '4|5898260|59020|19020|198.51.100.1|ens3|198.51.100.20|dynamic' >"$OWNED_FILE"
sync_wireguard_config
[[ "$(jq -r '.endpoints[0].domain_resolver.strategy' "$CONFIG_FILE")" == ipv4_only ]]
printf '%s\n' '6|5898260|59020|19020|2001:db8:1::1|eth0|2001:db8:1::10|dynamic' >>"$OWNED_FILE"
sync_wireguard_config
[[ "$(jq -r '.endpoints[0].domain_resolver.strategy' "$CONFIG_FILE")" == prefer_ipv4 ]]
# Cleanup must use all recorded route selectors, and incomplete dynamic
# ownership records must never delete an arbitrary metric-100 default route.
: >"$MOCK_STATE/deletions"
cat >"$TMP/cleanup-owned.tsv" <<'OWNED'
4|5898260|59020|19020|198.51.100.1|ens3|198.51.100.20|dynamic
6|5898260|59020|19020||||dynamic
OWNED
cleanup_file "$TMP/cleanup-owned.tsv"
grep -F -- '-4 route del default via 198.51.100.1 dev ens3 src 198.51.100.20 metric 100 proto 99 table 59020' "$MOCK_STATE/deletions" >/dev/null
if grep -F -- '-6 route del default metric 100' "$MOCK_STATE/deletions" >/dev/null; then
  echo "incomplete dynamic ownership record deleted an unqualified default route" >&2
  exit 1
fi
grep -F -- '-4 route del blackhole default metric 32767 proto 99 table 59020' "$MOCK_STATE/deletions" >/dev/null
grep -F -- '-4 rule del priority 19020 fwmark 5898260 lookup 59020 protocol 99' "$MOCK_STATE/deletions" >/dev/null

printf '%s\\n' 'WireGuard dynamic egress runtime and exact-cleanup simulation passed'
 "$PROBE_STATE_FILE"

# A single failed probe is tolerated; the second consecutive failure deletes
# only the exact owned route and leaves the blackhole as the sole route.
export MOCK_PROBE_RESULT=1
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10 && { echo "failed probe unexpectedly passed" >&2; exit 1; } || [[ $? -eq 1 ]]
[[ "$(probe_failure_count 4 5898260)" == 1 ]]
: >"$MOCK_STATE/deletions"
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10 && { echo "threshold failure unexpectedly passed" >&2; exit 1; } || [[ $? -eq 2 ]]
grep -Fq -- '-4 route del default via 192.0.2.1 dev eth0 src 192.0.2.10 metric 100 proto 99 table 59020' "$MOCK_STATE/deletions"
[[ "$(probe_failure_count 4 5898260)" == 2 ]]
export MOCK_PROBE_RESULT=0
check_dynamic_egress 4 5898260 59020 192.0.2.1 eth0 192.0.2.10
grep -Eq '^4\|5898260\|0\|success\|' "$PROBE_STATE_FILE"

printf '%s\n' 'default via 192.0.2.1 dev eth0 proto dhcp' >"$MOCK_STATE/route4"
printf '%s\n' 'default via 2001:db8:1::1 dev eth0 proto ra' >"$MOCK_STATE/route6"
printf '%s\n' '2: eth0 inet 192.0.2.10/24 scope global eth0' >"$MOCK_STATE/addr4_eth0"
printf '%s\n' '2: eth0 inet6 2001:db8:1::10/64 scope global dynamic' >"$MOCK_STATE/addr6_eth0"
discover_default 4
[[ "$CURRENT_GW" == 192.0.2.1 && "$CURRENT_DEV" == eth0 && "$CURRENT_ADDR" == 192.0.2.10 ]]
discover_default 6
[[ "$CURRENT_GW" == 2001:db8:1::1 && "$CURRENT_DEV" == eth0 && "$CURRENT_ADDR" == 2001:db8:1::10 ]]

printf '%s\n' 'default via 198.51.100.1 dev ens3 proto dhcp' >"$MOCK_STATE/route4"
printf '%s\n' '3: ens3 inet 198.51.100.20/24 scope global ens3' >"$MOCK_STATE/addr4_ens3"
discover_default 4
[[ "$CURRENT_GW" == 198.51.100.1 && "$CURRENT_DEV" == ens3 && "$CURRENT_ADDR" == 198.51.100.20 ]]

rm -f "$MOCK_STATE/route4"
if discover_default 4; then echo "IPv4 unexpectedly discovered without a default route" >&2; exit 1; fi
[[ -z "$CURRENT_DEV" && -z "$CURRENT_ADDR" ]]
discover_default 6
[[ "$CURRENT_ADDR" == 2001:db8:1::10 ]]
rm -f "$MOCK_STATE/addr6_eth0"
if discover_default 6; then echo "IPv6 unexpectedly discovered without a global source address" >&2; exit 1; fi

printf '%s\n' '{"endpoints":[{"tag":"wg-endpoint","domain_resolver":{"server":"wg-bootstrap","strategy":"prefer_ipv4"}}]}' >"$CONFIG_FILE"
printf '%s\n' '4|5898260|59020|19020|198.51.100.1|ens3|198.51.100.20|dynamic' >"$OWNED_FILE"
sync_wireguard_config
[[ "$(jq -r '.endpoints[0].domain_resolver.strategy' "$CONFIG_FILE")" == ipv4_only ]]
printf '%s\n' '6|5898260|59020|19020|2001:db8:1::1|eth0|2001:db8:1::10|dynamic' >>"$OWNED_FILE"
sync_wireguard_config
[[ "$(jq -r '.endpoints[0].domain_resolver.strategy' "$CONFIG_FILE")" == prefer_ipv4 ]]
# Cleanup must use all recorded route selectors, and incomplete dynamic
# ownership records must never delete an arbitrary metric-100 default route.
: >"$MOCK_STATE/deletions"
cat >"$TMP/cleanup-owned.tsv" <<'OWNED'
4|5898260|59020|19020|198.51.100.1|ens3|198.51.100.20|dynamic
6|5898260|59020|19020||||dynamic
OWNED
cleanup_file "$TMP/cleanup-owned.tsv"
grep -F -- '-4 route del default via 198.51.100.1 dev ens3 src 198.51.100.20 metric 100 proto 99 table 59020' "$MOCK_STATE/deletions" >/dev/null
if grep -F -- '-6 route del default metric 100' "$MOCK_STATE/deletions" >/dev/null; then
  echo "incomplete dynamic ownership record deleted an unqualified default route" >&2
  exit 1
fi
grep -F -- '-4 route del blackhole default metric 32767 proto 99 table 59020' "$MOCK_STATE/deletions" >/dev/null
grep -F -- '-4 rule del priority 19020 fwmark 5898260 lookup 59020 protocol 99' "$MOCK_STATE/deletions" >/dev/null

printf '%s\\n' 'WireGuard dynamic egress runtime and exact-cleanup simulation passed'
