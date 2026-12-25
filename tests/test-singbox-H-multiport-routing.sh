#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/singbox-H.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
source "$SCRIPT"
CONFIG_FILE="$TMP/config.json"
BIN=/bin/true
INBOUND_TYPE=mixed
OUTBOUND_TYPE=direct
START_PORT=30000
PORT_COUNT=3
RESOURCE_MARKS=(5912345 5912346 5912347)
RESOURCE_TABLES=(59200 59201 59202)
RESOURCE_PRIORITIES=(19200 19201 19202)
EGRESS_WANT4=true
EGRESS_WANT6=true
EGRESS_IPV4=""
EGRESS_IPV6=""
DEV4=eth0
DEV6=eth0
collect_addresses(){
 local family="$1"
 local -n output="$4"
 output=()
 if [[ "$family" == 4 ]]; then output=(198.51.100.10 198.51.100.11)
 else output=(2001:db8:1::10 2001:db8:1::11); fi
}
config_input=$'n\nn\nn\n'
create_config <<<"$config_input"
jq -e '.inbounds|length==3' "$CONFIG_FILE" >/dev/null
jq -e '[.inbounds[].tag] == ["in-30000","in-30001","in-30002"]' "$CONFIG_FILE" >/dev/null
jq -e '[.outbounds[] | select(.tag|startswith("out-")) | .routing_mark] == [5912345,5912346,5912347]' "$CONFIG_FILE" >/dev/null
jq -e '[.outbounds[] | select(.tag|startswith("out-")) | .inet4_bind_address] == ["198.51.100.10","198.51.100.11","198.51.100.10"]' "$CONFIG_FILE" >/dev/null
jq -e '[.outbounds[] | select(.tag|startswith("out-")) | .inet6_bind_address] == ["2001:db8:1::10","2001:db8:1::11","2001:db8:1::10"]' "$CONFIG_FILE" >/dev/null
jq -e '[.route.rules[] | select(.action=="route") | {inbound:.[ "inbound"][0],outbound:.outbound}] == [{"inbound":"in-30000","outbound":"out-30000"},{"inbound":"in-30001","outbound":"out-30001"},{"inbound":"in-30002","outbound":"out-30002"}]' "$CONFIG_FILE" >/dev/null
jq -e '.route.final=="block" and (.outbounds[]|select(.tag=="block")|.type=="block")' "$CONFIG_FILE" >/dev/null
# Disabled IPv6 must be rejected independently for every listener.
EGRESS_WANT6=false
CONFIG_FILE="$TMP/config-v4-only.json"
create_config <<<"$config_input"
jq -e '[.route.rules[] | select(.action=="reject" and .ip_version==6) | .inbound[0]] == ["in-30000","in-30001","in-30002"]' "$CONFIG_FILE" >/dev/null
printf '%s\n' 'singbox-H multi-port routing-mark and source-binding isolation tests passed'
