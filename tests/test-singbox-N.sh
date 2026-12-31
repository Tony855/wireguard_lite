#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../singbox-v6.sh
source "$ROOT/singbox-v6.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
trap 'rc=$?; echo "TEST FAILURE: line $LINENO: $BASH_COMMAND (exit $rc)" >&2' ERR
CONFIG_DIR="$tmp/etc"
CONFIG_FILE="$CONFIG_DIR/config.json"
LOG_DIR="$tmp/log"
LOG_FILE="$tmp/log/singbox-N.log"
EGRESS_MARK_BASE=4096
EGRESS_DEV=eth0
OUTBOUND_IP_VERSION=ipv6
OUTBOUND_DESC="IPv6 only"
OUTBOUND_IPV4_DISABLED=true
DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111" "2620:fe::fe")
LOG_LEVEL=info
detect_group(){ printf root; }
mkdir -p "$CONFIG_DIR" "$LOG_DIR"

[[ "$SINGBOX_DEFAULT_VERSION" == "v1.14.10" ]]
validate_singbox_version v1.14.10
validate_singbox_version 1.14.10
if validate_singbox_version latest 2>/dev/null; then
  echo "invalid Sing-box version was accepted" >&2
  exit 1
fi
! grep -Fq '/releases/latest' "$ROOT/singbox-v6.sh"
grep -Fq '"upgrade") upgrade_singbox' "$ROOT/singbox-v6.sh"
grep -Fq '11) local target_version;' "$ROOT/singbox-v6.sh"
# Upgrade rollback must verify restored bytes and retain the backup if restoration fails.
grep -Fq 'cmp -s "$BIN_PATH" "$backup"' "$ROOT/singbox-v6.sh"
grep -Fq '旧版本备份保留在: $backup' "$ROOT/singbox-v6.sh"
menu_upgrade_line=$(grep -nF '11) local target_version;' "$ROOT/singbox-v6.sh" | cut -d: -f1)
ipv4_prompt_line=$(grep -nF 'interactive_select_public_ipv4' "$ROOT/singbox-v6.sh" | tail -n1 | cut -d: -f1)
[[ "$ipv4_prompt_line" -gt "$menu_upgrade_line" ]] || { echo "Upgrade menu still prompts for public IPv4 first" >&2; exit 1; }


for protocol in vmess socks http; do
  rm -f "$CONFIG_FILE"
  if [[ "$protocol" == vmess ]]; then
    generate_singbox_config "$protocol" 21080 2 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
  else
    generate_singbox_config "$protocol" 21080 2 "" "" "test-user" "test-pass"
  fi
  jq -e '(.inbounds|length)==2 and (.outbounds|map(select(.type=="direct" and (.tag|startswith("EGRESS-"))))|length)==2 and (.route.rules|map(select(.ip_version==4 and .action=="reject"))|length)==1 and (.route.rules|map(select(.inbound!=null))|length)==2' "$CONFIG_FILE" >/dev/null
  jq -e '.outbounds[] | select(.type=="direct" and .routing_mark==4096)' "$CONFIG_FILE" >/dev/null
  jq -e --arg iface "${EGRESS_DEV:-eth0}" '.outbounds[] | select(.tag=="DNS-DIRECT" and .type=="direct" and .bind_interface==$iface and (has("routing_mark")|not))' "$CONFIG_FILE" >/dev/null
  jq -e '
    .dns.final=="upstream" and .dns.strategy=="ipv6_only" and
    .dns.timeout=="5s" and .dns.cache_capacity==8192 and .dns.optimistic.enabled==true and
    ([.dns.servers[] | select(.tag=="upstream" or .tag=="cloudflare" or .tag=="quad9")] | length)==3 and
    all(.dns.servers[];
      .type=="https" and .server_port==443 and .path=="/dns-query" and
      (.server|test("^[0-9A-Fa-f:]+$")) and (.server|contains(":")) and
      .tls.enabled==true and (.tls.server_name|length)>0 and
      .detour=="DNS-DIRECT" and .connect_timeout=="5s")
  ' "$CONFIG_FILE" >/dev/null
  ! jq -e '.dns.servers[] | select(.type=="udp" or .type=="tcp" or .server_port==53)' "$CONFIG_FILE" >/dev/null
  if [[ "$protocol" == vmess ]]; then
    jq -e '.inbounds[0].type=="vmess" and .inbounds[0].transport.type=="ws" and .inbounds[0].users[0].uuid=="11111111-1111-4111-8111-111111111111"' "$CONFIG_FILE" >/dev/null
  elif [[ "$protocol" == socks ]]; then
    jq -e '.inbounds[0].type=="socks" and .inbounds[0].users[0].username=="test-user"' "$CONFIG_FILE" >/dev/null
  else
    jq -e '.inbounds[0].type=="http" and .inbounds[0].users[0].password=="test-pass"' "$CONFIG_FILE" >/dev/null
  fi
  if [[ -n "${SINGBOX_TEST_BIN:-}" ]]; then "$SINGBOX_TEST_BIN" check -c "$CONFIG_FILE"; fi
done

# The embedded automatic failover controller must remain syntactically valid.
awk '/cat > "\$helper" <<'\''DNS_FAILOVER_EOF'\''/{found=1;next} found && /^DNS_FAILOVER_EOF$/{exit} found{print}' "$ROOT/singbox-v6.sh" > "$tmp/dns-failover.py"
python3 -m py_compile "$tmp/dns-failover.py"
grep -Fq 'OnUnitActiveSec=30s' "$ROOT/singbox-v6.sh"
grep -Fq 'failures.get(current, 0) >= 2' "$tmp/dns-failover.py"
grep -Fq 'successes.get(tag, 0) >= 5' "$tmp/dns-failover.py"
grep -Fq '2620:fe::fe' "$tmp/dns-failover.py"
grep -Fq 'cloudflare-dns.com' "$tmp/dns-failover.py"
grep -Fq 'dns.google' "$tmp/dns-failover.py"
grep -Fq 'dns.quad9.net' "$tmp/dns-failover.py"
grep -Fq -- '--resolve' "$tmp/dns-failover.py"
grep -Fq 'LOCK = str(CONFIG.parent / ".dns-failover.lock")' "$tmp/dns-failover.py"
grep -Fq 'flock -x "$dns_lock_fd"' "$ROOT/singbox-v6.sh"
python3 - "$tmp/dns-failover.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("dns_failover", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
choose = module.choose_target
assert choose("upstream", {"upstream": False, "cloudflare": True, "quad9": True},
              {"upstream": 2}, {}) == "cloudflare"
assert choose("cloudflare", {"upstream": False, "cloudflare": False, "quad9": True},
              {"cloudflare": 2}, {}) == "quad9"
assert choose("cloudflare", {"upstream": True}, {"cloudflare": 0},
              {"upstream": 4}) == "cloudflare"
assert choose("cloudflare", {"upstream": True}, {"cloudflare": 0},
              {"upstream": 5}) == "upstream"
assert choose("upstream", {"upstream": False, "cloudflare": False, "quad9": False},
              {"upstream": 3}, {}) is None
assert choose("upstream", {"upstream": True}, {"upstream": 1}, {}) == "upstream"
PY

# Mode-transition regression: old global reject, DNS tags and every retained
# EGRESS resolver must follow the selected policy, even when only one new port
# is generated in the second batch. User-owned DNS/routes/outbounds survive.
rm -f "$CONFIG_FILE"
OUTBOUND_IP_VERSION=ipv6
generate_singbox_config socks 21500 2 "" "" "mode-user" "mode-pass"
jq '.dns.servers += [{type:"https",tag:"custom-dns",server:"2606:4700:4700::1111",server_port:443,path:"/dns-query",tls:{enabled:true,server_name:"cloudflare-dns.com"},detour:"DNS-DIRECT"}]
    | .outbounds += [{type:"direct",tag:"CUSTOM-DIRECT"}]
    | .route.rules += [{domain_suffix:["example.org"],outbound:"CUSTOM-DIRECT"}]' "$CONFIG_FILE" > "$tmp/mode-custom.json"
mv "$tmp/mode-custom.json" "$CONFIG_FILE"

# IPv6-only is the sole supported policy; do not expose an IPv4-preferred mode.
! grep -Fq 'ipv6-prefer' "$ROOT/singbox-v6.sh"
! grep -Fq '8.8.8.8' "$ROOT/singbox-v6.sh"
! grep -Fq '1.1.1.1' "$ROOT/singbox-v6.sh"
set_outbound_policy
[[ "$OUTBOUND_IP_VERSION" == "ipv6" && "$OUTBOUND_IPV4_DISABLED" == "true" ]]

OUTBOUND_IP_VERSION=ipv6
generate_singbox_config http 21600 1 "" "" "mode-user" "mode-pass"
jq -e '
  ([.route.rules[] | select(.ip_version==4 and .action=="reject")] | length)==1 and
  ([.outbounds[] | select((.tag // "") | startswith("EGRESS-")) |
    .domain_resolver.strategy] | length==3 and all(.=="ipv6_only")) and
  .dns.strategy=="ipv6_only" and
  .route.default_domain_resolver.strategy=="ipv6_only" and
  ([.dns.servers[] | select(.tag=="upstream" or .tag=="cloudflare" or .tag=="quad9")] |
    all(.type=="https" and (.server|contains(":")) and .tls.enabled==true)) and
  ([.dns.servers[] | select(.tag=="upstream" or .tag=="cloudflare" or .tag=="quad9")] | length)==3 and
  ([.dns.servers[] | select(.tag=="custom-dns")] | length)==1 and
  ([.outbounds[] | select(.tag=="CUSTOM-DIRECT")] | length)==1 and
  ([.route.rules[] | select(.domain_suffix==["example.org"] and .outbound=="CUSTOM-DIRECT")] | length)==1
' "$CONFIG_FILE" >/dev/null

OUTBOUND_IP_VERSION=ipv6
generate_singbox_config socks 21700 1 "" "" "mode-user" "mode-pass"
jq -e '
  ([.route.rules[] | select(.ip_version==4 and .action=="reject")] | length)==1 and
  ([.outbounds[] | select((.tag // "") | startswith("EGRESS-")) |
    .domain_resolver.strategy] | length==4 and all(.=="ipv6_only")) and
  .dns.strategy=="ipv6_only" and
  .route.default_domain_resolver.strategy=="ipv6_only" and
  ([.dns.servers[] | select(.tag=="upstream" or .tag=="cloudflare")] |
    all(.server=="2001:4860:4860::8888" or .server=="2606:4700:4700::1111")) and
  ([.dns.servers[] | select(.tag=="upstream" or .tag=="cloudflare")] | length)==2 and
  ([.dns.servers[] | select(.tag=="custom-dns")] | length)==1 and
  ([.outbounds[] | select(.tag=="CUSTOM-DIRECT")] | length)==1 and
  ([.route.rules[] | select(.domain_suffix==["example.org"] and .outbound=="CUSTOM-DIRECT")] | length)==1
' "$CONFIG_FILE" >/dev/null

# Incremental lifecycle: two consecutive batches with mixed protocols,
# then an idempotent replacement of the first batch. All old exits/rules survive.
rm -f "$CONFIG_FILE"
generate_singbox_config socks 22000 2 "" "" "first-user" "first-pass"
generate_singbox_config http 23000 2 "" "" "second-user" "second-pass"
generate_singbox_config vmess 24000 2 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
jq -e '
  ([.inbounds[]] | length)==6 and
  ([.inbounds[].listen_port] | unique | length)==6 and
  ([.outbounds[] | select(.tag|startswith("EGRESS-"))] | length)==6 and
  ([.route.rules[] | select(.inbound!=null)] | length)==6 and
  ([.outbounds[] | select(.tag=="PROXY")][0].outbounds | length)==6
' "$CONFIG_FILE" >/dev/null
generate_singbox_config socks 22000 2 "" "" "updated-user" "updated-pass"
jq -e '
  ([.inbounds[]] | length)==6 and
  ([.inbounds[].listen_port] | unique | length)==6 and
  ([.inbounds[] | select(.type=="socks" and .users[0].username=="updated-user")] | length)==2 and
  ([.outbounds[] | select(.tag|startswith("EGRESS-"))] | length)==6 and
  ([.route.rules[] | select(.inbound!=null)] | length)==6 and
  ([.route.rules[] | select(.ip_version==4 and .action=="reject")] | length)==1 and
  ([.outbounds[] | select(.tag=="PROXY")][0].outbounds | length)==6
' "$CONFIG_FILE" >/dev/null
# Changing the protocol on an existing port range replaces by port identity,
# rather than leaving a duplicate listener under a different protocol tag.
generate_singbox_config vmess 22000 2 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
jq -e '
  ([.inbounds[]] | length)==6 and
  ([.inbounds[].listen_port] | unique | length)==6 and
  ([.inbounds[] | select(.listen_port==22000 and .type=="vmess")] | length)==1 and
  ([.inbounds[] | select(.listen_port==22000 and .type=="socks")] | length)==0 and
  ([.outbounds[] | select(.tag|startswith("EGRESS-"))] | length)==6 and
  ([.route.rules[] | select(.inbound!=null)] | length)==6 and
  ([.outbounds[] | select(.tag=="PROXY")][0].outbounds | length)==6
' "$CONFIG_FILE" >/dev/null

# Malformed pre-existing JSON must be left byte-for-byte intact on merge failure.
cp -p "$CONFIG_FILE" "$tmp/config-known-good.json"
printf '{broken-json\n' > "$CONFIG_FILE"
cp -p "$CONFIG_FILE" "$tmp/config-malformed.json"
if generate_singbox_config http 25000 1 "" "" "bad" "bad"; then
  echo "malformed existing config unexpectedly merged" >&2
  exit 1
fi
cmp -s "$CONFIG_FILE" "$tmp/config-malformed.json"
restore_config_backup "$tmp/config-known-good.json"
cmp -s "$CONFIG_FILE" "$tmp/config-known-good.json"

grep -Fq 'echo "0) 退出"' "$ROOT/singbox-v6.sh" || { echo "Missing zero exit menu item" >&2; exit 1; }
grep -Fq '选择 [0-11]: ' "$ROOT/singbox-v6.sh" || { echo "Menu prompt does not advertise 0-10" >&2; exit 1; }
grep -Fq '0) echo "已退出。"; exit 0 ;;' "$ROOT/singbox-v6.sh" || { echo "Zero selection does not exit cleanly" >&2; exit 1; }
if grep -qi mihomo "$ROOT/singbox-v6.sh"; then echo "Unexpected Mihomo reference remains" >&2; exit 1; fi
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
# When a gateway is configured, make it explicitly on-link in each isolated table.
EGRESS_GW=2001:db8::1
write_egress_script 1
grep -Fq 'ip -6 route replace default via 2001:db8::1 dev eth0 src 2001:db8::10 onlink table 4096' "$EGRESS_SCRIPT"
# Shrinking from two marks to one must clean the stale second mark during this generation.
grep -Fq 'ip -6 rule del fwmark 4097 table 4097' "$EGRESS_SCRIPT"
EGRESS_GW=""
EGRESS_ADDRS=("2001:db8::10")
write_egress_script 1
grep -Fq 'ip -6 rule add fwmark 4096 table 4096 priority 1000' "$EGRESS_SCRIPT"
# Legacy generated scripts without MANAGED_MARK comments are still recognized
# through their explicit rule-deletion lines during upgrade and cleanup.
printf '%s\\n' '#!/usr/bin/env bash' \
  'ip -6 rule del fwmark 4096 table 4096 2>/dev/null || true' \
  'ip -6 route flush table 4096 2>/dev/null || true' > "$EGRESS_SCRIPT"
EGRESS_ADDRS=("2001:db8::10")
write_egress_script 1
grep -Fq 'ip -6 rule del fwmark 4096 table 4096' "$EGRESS_SCRIPT"
grep -Fq '# MANAGED_MARK: 4096' "$EGRESS_SCRIPT"

# Execute a generated policy script with an injected mid-apply failure.
# The previous script must be replayed and restored as the executable.
rollback_dir="$tmp/rollback"
mkdir -p "$rollback_dir/bin"
EGRESS_SCRIPT="$rollback_dir/egress.sh"
EGRESS_GW=""
EGRESS_DEV=eth0
EGRESS_ADDRS=("2001:db8::10")
cat > "$EGRESS_SCRIPT" <<'PREVIOUS'
#!/usr/bin/env bash
PREVIOUS_SCRIPT_VERSION=old
printf '%s\\n' restored > "$ROLLBACK_MARKER"
PREVIOUS
chmod 0755 "$EGRESS_SCRIPT"
ROLLBACK_MARKER="$rollback_dir/restored"
export ROLLBACK_MARKER
write_egress_script 1
cat > "$rollback_dir/bin/ip" <<'MOCK_IP'
#!/usr/bin/env bash
case "$*" in
  *" rule add "*) exit 42 ;;
  *) exit 0 ;;
esac
MOCK_IP
chmod 0755 "$rollback_dir/bin/ip"
if PATH="$rollback_dir/bin:$PATH" "$EGRESS_SCRIPT"; then
  echo "injected egress rule failure unexpectedly succeeded" >&2
  exit 1
fi
grep -Fq 'PREVIOUS_SCRIPT_VERSION=old' "$EGRESS_SCRIPT"
grep -Fq restored "$ROLLBACK_MARKER"
unset ROLLBACK_MARKER
# Return to the original fixture for the cleanup ownership assertions.
EGRESS_SCRIPT="$tmp/egress.sh"

# Cleanup only touches marks extracted from this script, never sweeps 1000 arbitrary marks.
cleanup_calls="$tmp/cleanup-calls"
ip(){ printf '%s\\n' "$*" >> "$cleanup_calls"; }
systemctl(){ :; }
cleanup_egress
grep -Fq -- '-6 rule del fwmark 4096 table 4096' "$cleanup_calls"
grep -Fq -- '-6 rule del fwmark 4096 prohibit' "$cleanup_calls"
if grep -Fq -- '-6 rule del fwmark 4097 table 4097' "$cleanup_calls"; then
  echo "cleanup attempted to delete a stale mark no longer owned by the current script" >&2
  exit 1
fi
if grep -Fq 'for ((i=0; i<1000; i++))' "$ROOT/singbox-v6.sh"; then echo "unsafe broad route cleanup remains" >&2; exit 1; fi
if grep -Fq -- '--no-check-certificate' "$ROOT/singbox-v6.sh"; then echo "insecure BBR download remains" >&2; exit 1; fi
grep -Fq 'net.ipv4.tcp_congestion_control=bbr' "$ROOT/singbox-v6.sh"

# Client export artifacts: verify each supported client receives a usable protocol-specific output.
CONFIG_BASE_DIR="$tmp/exports"
PUBLIC_IPV4="203.0.113.10"
OUTBOUND_DESC="IPv6 only"
EGRESS_ADDRS=("2001:db8::10" "2001:db8::11")
for protocol in vmess socks http; do
  if [[ "$protocol" == vmess ]]; then
    generate_config_files "$protocol" 21080 2 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
  elif [[ "$protocol" == socks ]]; then
    generate_config_files "$protocol" 21080 2 "" "" "test user" "p@ss:word"
  else
    generate_config_files "$protocol" 21080 2 "" "" "test-user" "test-pass"
  fi
  export_dir="$(find "$CONFIG_BASE_DIR" -maxdepth 1 -type d -name "${protocol}_config_*" | sort | tail -n1)"
  [[ -n "$export_dir" ]]
  v2rayn="$export_dir/clients/v2rayN_import.txt"
  shadowrocket="$export_dir/clients/Shadowrocket_import.txt"
  [[ -s "$shadowrocket" ]]
  [[ "$(wc -l < "$shadowrocket")" -eq 2 ]]
  case "$protocol" in
    vmess)
      [[ "$(wc -l < "$v2rayn")" -eq 2 ]]
      while IFS= read -r link; do
        [[ "$link" == vmess://* ]]
        payload="${link#vmess://}"
        decoded="$(printf '%s' "$payload" | base64 -d)"
        jq -e '.net=="ws" and .tls=="" and .path=="/ws" and .port' <<< "$decoded" >/dev/null
      done < "$v2rayn"
      ;;
    socks)
      [[ "$(wc -l < "$v2rayn")" -eq 2 ]]
      grep -Fq 'socks5://test%20user:p%40ss%3Aword@203.0.113.10:21080' "$v2rayn"
      ! grep -Fq 'socks5h://' "$v2rayn"
      ;;
    http)
      [[ ! -s "$v2rayn" ]]
      [[ -s "$export_dir/clients/v2rayN_HTTP_manual.txt" ]]
      grep -Fq '端口: 21080' "$export_dir/clients/v2rayN_HTTP_manual.txt"
      grep -Fq '端口: 21081' "$export_dir/clients/v2rayN_HTTP_manual.txt"
      grep -Fq 'http://test-user:test-pass@203.0.113.10:21080' "$shadowrocket"
      ;;
  esac
  ! [[ -e "$export_dir/clients/v2rayn_config.json" ]]
  jq -e '.protocol and (.servers[0].count==2)' "$export_dir/json/metadata.json" >/dev/null
done


# Exercise full 10000-port JSON generation and verify every per-port object.
rm -f "$CONFIG_FILE"
generate_singbox_config socks 30000 10000 "" "" "" ""
jq -e '
  (.inbounds|length)==10000 and
  ([.outbounds[]|select(.type=="direct" and (.tag|startswith("EGRESS-")))]|length)==10000 and
  ([.route.rules[]|select(.inbound!=null)]|length)==10000 and
  ([.outbounds[]|select(.type=="direct" and (.tag|startswith("EGRESS-")))|.routing_mark]|unique|length)==10000 and
  ([.inbounds[].listen_port]|unique|length)==10000
' "$CONFIG_FILE" >/dev/null

# Verify 1000-port client export creates all VMess links using the batch path.
CONFIG_BASE_DIR="$tmp/exports-1000"
generate_config_files vmess 30000 1000 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
vmess_export="$(find "$CONFIG_BASE_DIR" -maxdepth 1 -type d -name 'vmess_config_*' | sort | tail -n1)"
[[ "$(wc -l < "$vmess_export/clients/v2rayN_import.txt")" -eq 1000 ]]
[[ "$(wc -l < "$vmess_export/clients/Shadowrocket_import.txt")" -eq 1000 ]]
[[ "$(wc -l < "$vmess_export/import/import_links.txt")" -eq 1000 ]]
head -n1 "$vmess_export/clients/v2rayN_import.txt" | grep -q '^vmess://'

# Scale guardrails: 10000 ports are accepted, but more are rejected.
validate_port_range 21080 10000
if validate_port_range 21080 10001; then
  echo "port range above 10000 was unexpectedly accepted" >&2
  exit 1
fi

# A request for two distinct exits must fail when only one unique IPv6 address exists.
EGRESS_DEV=eth0
EGRESS_GW=2001:db8::1
EGRESS_MARK_BASE=4096
EGRESS_PRIORITY_BASE=1000
EGRESS_SCRIPT="$tmp/egress-shortage.sh"
EGRESS_SERVICE="$tmp/egress-shortage.service"
EGRESS_IPV6=2001:db8::10
ip() {
  case "$*" in
    "-6 route show default") printf 'default via 2001:db8::1 dev eth0 metric 100\n' ;;
    "-o -6 addr show dev eth0"*) printf '2: eth0 inet6 2001:db8::10/64 scope global\n' ;;
    "-6 rule show") : ;;
    *) echo "unexpected mocked ip invocation: $*" >&2; return 1 ;;
  esac
}
if prepare_egress 22080 2; then
  echo "prepare_egress reused one IPv6 address for two ports" >&2
  exit 1
fi
unset -f ip
unset EGRESS_IPV6

# A second configuration may reuse marks explicitly owned by our prior script.
EGRESS_IPV6=2001:db8::10
EGRESS_SCRIPT="$tmp/egress-owned.sh"
EGRESS_SERVICE="$tmp/egress-owned.service"
printf '%s\n' '#!/usr/bin/env bash' '# MANAGED_MARK: 4096' \
  'ip -6 rule add fwmark 4096 table 4096 priority 1000' > "$EGRESS_SCRIPT"
ip() {
  case "$*" in
    "-6 route show default") printf 'default via 2001:db8::1 dev eth0 metric 100\n' ;;
    "-o -6 addr show dev eth0") printf '2: eth0 inet6 2001:db8::10/64 scope global\n' ;;
    "-6 rule show") printf '1000: from all fwmark 0x1000 lookup 4096\n' ;;
    "-6 route show table all") printf 'default via 2001:db8::1 dev eth0 table 4096\n' ;;
    *) echo "unexpected mocked ip invocation: $*" >&2; return 1 ;;
  esac
}
systemctl() { :; }
prepare_egress 22080 1 >/dev/null
grep -Fq '# MANAGED_MARK: 4096' "$EGRESS_SCRIPT"
unset -f ip systemctl
unset EGRESS_IPV6

# A foreign route occupying the first managed table must fail closed.
EGRESS_IPV6=2001:db8::10
ip() {
  case "$*" in
    "-6 route show default") printf 'default via 2001:db8::1 dev eth0 metric 100\n' ;;
    "-o -6 addr show dev eth0") printf '2: eth0 inet6 2001:db8::10/64 scope global\n' ;;
    "-6 rule show") : ;;
    "-6 route show table all") printf 'default via 2001:db8::1 dev eth0 table 4096\n' ;;
    *) echo "unexpected mocked ip invocation: $*" >&2; return 1 ;;
  esac
}
if prepare_egress 22080 1; then
  echo "prepare_egress accepted a foreign route table" >&2
  exit 1
fi
unset -f ip
unset EGRESS_IPV6

# Guard against reintroducing one socket-table scan per requested port.
grep -Fq 'ss_output=$(ss -H -lntup' "$ROOT/singbox-v6.sh"
grep -Fq 'rule_snapshot=$(ip -6 rule show' "$ROOT/singbox-v6.sh"
grep -Fq '拒绝复用出口' "$ROOT/singbox-v6.sh"


# Return-path contract: sing-box terminates each client flow and owns a separate
# outbound socket. The per-inbound route selects exactly one marked outbound;
# replies are received on that same socket and forwarded to the client session.
# Do not add reverse-direction fwmark rules or kernel DNAT/forwarding rules.
rm -f "$CONFIG_FILE"
for protocol in socks http vmess; do
  if [[ "$protocol" == vmess ]]; then
    generate_singbox_config vmess 26000 2 "11111111-1111-4111-8111-111111111111" "/ws" "" ""
  else
    generate_singbox_config "$protocol" 26000 2 "" "" "return-user" "return-pass"
  fi
  jq -e --arg p "$protocol" '
    ([.inbounds[] | select(.listen_port==26000 or .listen_port==26001)] | length)==2 and
    ([.route.rules[] | select(.inbound!=null and (.inbound|length)==1)] | length)==2 and
    all(.route.rules[] | select(.inbound!=null);
      . as $rule |
      ($rule.inbound[0] | split("-")[-1]) as $port |
      $rule.outbound == ("EGRESS-"+$port)) and
    ([.outbounds[] | select(.tag=="EGRESS-26000" or .tag=="EGRESS-26001") |
      .routing_mark] | unique | length)==2
  ' "$CONFIG_FILE" >/dev/null
done

# The kernel return path is source-address symmetric per established sing-box
# outbound socket: each isolated table advertises its own IPv6 src address.
# There must be no reverse mark rule; the same outbound socket receives replies.
EGRESS_SCRIPT="$tmp/return-path-egress.sh"
EGRESS_MARK_BASE=4096
EGRESS_PRIORITY_BASE=1000
EGRESS_GW=2001:db8::1
EGRESS_DEV=eth0
EGRESS_ADDRS=("2001:db8::10" "2001:db8::11")
write_egress_script 2
grep -Fq 'ip -6 route replace default via 2001:db8::1 dev eth0 src 2001:db8::10 onlink table 4096' "$EGRESS_SCRIPT"
grep -Fq 'ip -6 route replace default via 2001:db8::1 dev eth0 src 2001:db8::11 onlink table 4097' "$EGRESS_SCRIPT"
[[ "$(grep -cE 'ip -6 rule add fwmark [0-9]+ table [0-9]+ priority' "$EGRESS_SCRIPT")" -eq 2 ]]
[[ "$(grep -c 'ip -6 rule add fwmark .* prohibit' "$EGRESS_SCRIPT")" -eq 2 ]]
grep -Fq 'ip -6 rule add fwmark 4096 prohibit priority 11000' "$EGRESS_SCRIPT"
grep -Fq 'ip -6 rule add fwmark 4097 prohibit priority 11001' "$EGRESS_SCRIPT"
! grep -Eq 'ip -6 rule add .*from|ip -6 rule add .*iif|reverse|return' "$EGRESS_SCRIPT"

# A failed route application must not silently fall back to another port's
# source address; the existing generated-script rollback test above covers
# restoration of the previous policy script after an injected apply failure.

echo "singbox-v6 config generation, client exports, and hardening tests passed."
