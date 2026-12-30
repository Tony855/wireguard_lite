#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../singbox-N.sh
source "$ROOT/singbox-N.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
CONFIG_DIR="$tmp/etc"
CONFIG_FILE="$CONFIG_DIR/config.json"
LOG_DIR="$tmp/log"
LOG_FILE="$tmp/log/singbox-N.log"
EGRESS_MARK_BASE=4096
EGRESS_DEV=eth0
OUTBOUND_IP_VERSION=ipv6
OUTBOUND_DESC="IPv6 only"
OUTBOUND_IPV4_DISABLED=true
DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111")
LOG_LEVEL=info
detect_group(){ printf root; }
mkdir -p "$CONFIG_DIR" "$LOG_DIR"

for protocol in vmess socks http; do
  if [[ "$protocol" == vmess ]]; then
    generate_singbox_config "$protocol" 21080 2 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
  else
    generate_singbox_config "$protocol" 21080 2 "" "" "test-user" "test-pass"
  fi
  jq -e '(.inbounds|length)==2 and (.outbounds|map(select(.type=="direct" and (.tag|startswith("EGRESS-"))))|length)==2 and (.route.rules|map(select(.ip_version==4 and .action=="reject"))|length)==1 and (.route.rules|map(select(.inbound!=null))|length)==2' "$CONFIG_FILE" >/dev/null
  jq -e '.outbounds[] | select(.type=="direct" and .routing_mark==4096)' "$CONFIG_FILE" >/dev/null
  jq -e --arg iface "${EGRESS_DEV:-eth0}" '.outbounds[] | select(.tag=="DNS-DIRECT" and .type=="direct" and .bind_interface==$iface)' "$CONFIG_FILE" >/dev/null
  jq -e '.dns.servers | length==2 and all(.[]; .detour=="DNS-DIRECT")' "$CONFIG_FILE" >/dev/null
  if [[ "$protocol" == vmess ]]; then
    jq -e '.inbounds[0].type=="vmess" and .inbounds[0].transport.type=="ws" and .inbounds[0].users[0].uuid=="11111111-1111-4111-8111-111111111111"' "$CONFIG_FILE" >/dev/null
  elif [[ "$protocol" == socks ]]; then
    jq -e '.inbounds[0].type=="socks" and .inbounds[0].users[0].username=="test-user"' "$CONFIG_FILE" >/dev/null
  else
    jq -e '.inbounds[0].type=="http" and .inbounds[0].users[0].password=="test-pass"' "$CONFIG_FILE" >/dev/null
  fi
  if [[ -n "${SINGBOX_TEST_BIN:-}" ]]; then "$SINGBOX_TEST_BIN" check -c "$CONFIG_FILE"; fi
done
grep -Fq 'echo "0) 退出"' "$ROOT/singbox-N.sh" || { echo "Missing zero exit menu item" >&2; exit 1; }
grep -Fq '选择 [0-10]: ' "$ROOT/singbox-N.sh" || { echo "Menu prompt does not advertise 0-10" >&2; exit 1; }
grep -Fq '0) echo "已退出。"; exit 0 ;;' "$ROOT/singbox-N.sh" || { echo "Zero selection does not exit cleanly" >&2; exit 1; }
if grep -qi mihomo "$ROOT/singbox-N.sh"; then echo "Unexpected Mihomo reference remains" >&2; exit 1; fi
# Egress script must run fail-fast and only remove marks recorded by its prior generated version.
EGRESS_SCRIPT="$tmp/egress.sh"
EGRESS_MARK_BASE=4096
EGRESS_PRIORITY_BASE=1000
EGRESS_GW=""
EGRESS_DEV=eth0
EGRESS_ADDRS=("2001:db8::10" "2001:db8::11")
write_egress_script 2
grep -Fq 'set -Eeuo pipefail' "$EGRESS_SCRIPT"
grep -Fq 'ip -6 route replace default dev eth0 src 2001:db8::10 table 4096' "$EGRESS_SCRIPT"
# A second, smaller generation must emit cleanup for both previous marks, including the stale one.
EGRESS_ADDRS=("2001:db8::10")
write_egress_script 1
grep -Fq 'ip -6 rule del fwmark 4097 table 4097' "$EGRESS_SCRIPT"
grep -Fq 'ip -6 rule add fwmark 4096 table 4096 priority 1000' "$EGRESS_SCRIPT"
# Cleanup only touches marks extracted from this script, never sweeps 1000 arbitrary marks.
cleanup_calls="$tmp/cleanup-calls"
ip(){ printf '%s\n' "$*" >> "$cleanup_calls"; }
systemctl(){ :; }
cleanup_egress
grep -Fq -- '-6 rule del fwmark 4096 table 4096' "$cleanup_calls"
if grep -Fq -- 'fwmark 4097' "$cleanup_calls"; then echo "cleanup unexpectedly touched stale mark not in current manifest" >&2; exit 1; fi
if grep -Fq -- 'fwmark 4097' "$cleanup_calls"; then exit 1; fi
if grep -Fq 'for ((i=0; i<1000; i++))' "$ROOT/singbox-N.sh"; then echo "unsafe broad route cleanup remains" >&2; exit 1; fi
if grep -Fq -- '--no-check-certificate' "$ROOT/singbox-N.sh"; then echo "insecure BBR download remains" >&2; exit 1; fi
grep -Fq 'net.ipv4.tcp_congestion_control=bbr' "$ROOT/singbox-N.sh"
echo "singbox-N config generation and hardening tests passed."
