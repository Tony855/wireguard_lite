#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/singbox-H.sh"
[[ -s "$SCRIPT" ]]
bash -n "$SCRIPT"
version=$(bash "$SCRIPT" --version)
[[ "$version" == "1.0.0" ]]
grep -q 'SINGBOX_REPO="SagerNet/sing-box"' "$SCRIPT"
grep -q 'inet4_bind_address' "$SCRIPT"
grep -q 'inet6_bind_address' "$SCRIPT"
grep -q 'routing_mark' "$SCRIPT"
grep -q 'build_outbound_template' "$SCRIPT"
grep -q 'action:"route"' "$SCRIPT"
grep -q 'action:"reject"' "$SCRIPT"
grep -q 'hysteria2|tuic|anytls' "$SCRIPT"
grep -q 'build_wireguard_endpoint' "$SCRIPT"
grep -q 'Number of WireGuard client peers' "$SCRIPT"
grep -q 'Peer .* AllowedIPs' "$SCRIPT"
grep -q 'AllowedIPs overlap across WireGuard peers' "$SCRIPT"
grep -q 'Duplicate WireGuard peer public key' "$SCRIPT"
grep -q 'WIREGUARD_NEEDS_BOOTSTRAP_DNS=true' "$SCRIPT"
grep -q 'domain_resolver:{server:"wg-bootstrap",strategy:$resolverStrategy}' "$SCRIPT"
grep -q 'type:"local",tag:"wg-bootstrap",prefer_go:false' "$SCRIPT"
grep -q 'resolver_strategy=prefer_ipv4' "$SCRIPT"
grep -q 'resolver_strategy=ipv4_only' "$SCRIPT"
grep -q 'resolver_strategy=ipv6_only' "$SCRIPT"
grep -q 'domain_resolver:{server:"wg-bootstrap",strategy:$resolverStrategy}' "$SCRIPT"
grep -q 'WireGuard hostname endpoint requires at least one usable IP egress family' "$SCRIPT"
grep -q 'WireGuard peer endpoint must be an IP address or valid DNS hostname' "$SCRIPT"
grep -Fq 'local mark=$((MARK_BASE + PORT_COUNT))' "$SCRIPT"
grep -Fq 'mark=$((MARK_BASE+PORT_COUNT)); table=$((TABLE_BASE+PORT_COUNT)); prio=$((PRIORITY_BASE+PORT_COUNT))' "$SCRIPT"
grep -q 'Keep WireGuard peer UDP sockets outside the tunnel' "$SCRIPT"
grep -q 'Keep the endpoint mark fail-closed for IPv4' "$SCRIPT"
grep -q 'Keep the endpoint mark fail-closed for IPv6' "$SCRIPT"
grep -q 'discover_default(){' "$SCRIPT"
grep -q 'probe_egress(){' "$SCRIPT"
grep -q 'SO_MARK' "$SCRIPT"
grep -q 'PROBE_FAILURE_THRESHOLD=%q' "$SCRIPT"
grep -q 'physical egress probe failed' "$SCRIPT"
grep -q 'delete_working_route' "$SCRIPT"
python3 - "$SCRIPT" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read().splitlines()
writers = [line for line in source if '>>"$resolved"' in line]
if not writers:
    raise SystemExit("resolved manifest writer is missing")
two_slashes = "printf '%s\\\\n'"
one_slash = "printf '%s\\n'"
for line in writers:
    if two_slashes in line:
        raise SystemExit("resolved manifest writer emits literal backslash-n instead of a record newline")
if not any(one_slash in line for line in writers):
    raise SystemExit("resolved manifest writer must terminate each record with a newline")
PY
awk '
  /^apply/ { in_apply=1 }
  in_apply && /check_locked_egress/ && !guard_line { guard_line=NR }
  in_apply && /route replace default via/ && !route_line { route_line=NR }
  in_apply && /^}/ { if (guard_line && route_line) { valid=(guard_line < route_line); exit } }
  END { exit !valid }
' "$SCRIPT"
grep -q 'EGRESS_PROBE_TARGETS4=' "$SCRIPT"
grep -q 'EGRESS_PROBE_TARGETS6=' "$SCRIPT"
grep -q 'write_probe_state' "$SCRIPT"
grep -q 'physical egress probe: no result recorded yet' "$SCRIPT"
grep -q 'Peer handshake telemetry: unavailable' "$SCRIPT"
grep -q 'no matching error does not prove a successful handshake' "$SCRIPT"
grep -q 'print_wireguard_log_category(){' "$SCRIPT"
grep -q 'DNS/Endpoint resolution' "$SCRIPT"
grep -q 'Physical route/socket send' "$SCRIPT"
grep -q 'Handshake retry/failure events' "$SCRIPT"
grep -q 'sync_wireguard_config(){' "$SCRIPT"
grep -q '|dynamic' "$SCRIPT"
grep -q 'WireGuard endpoint configuration will be retried' "$SCRIPT"
grep -q 'An unavailable family must retain only the blackhole route' "$SCRIPT"
grep -Fq 'if [[ -z "$dev" || -z "$addr" ]]; then' "$SCRIPT"
grep -Fq 'OUTBOUND_TYPE="${OUTBOUND_TYPE:-direct}"' "$SCRIPT"
grep -q 'wireguard):' "$SCRIPT"
grep -q 'WireGuard inbound requires a listen UDP port' "$SCRIPT"
grep -q 'one endpoint cannot safely represent two independent tunnel roles' "$SCRIPT"
grep -q 'WireGuard inbound provides one UDP listener' "$SCRIPT"
grep -q 'Server-side WireGuard requires explicit AllowedIPs for every client peer' "$SCRIPT"
grep -q 'default routes for configured address families' "$SCRIPT"
grep -q 'IPv4 AllowedIPs .* require an IPv4 local tunnel address' "$SCRIPT"
grep -q 'IPv6 AllowedIPs .* require an IPv6 local tunnel address' "$SCRIPT"
grep -q 'wg-peer-egress' "$SCRIPT"
grep -q 'type:"wireguard"' "$SCRIPT"
grep -q 'routing_mark' "$SCRIPT"
grep -q '/etc/singbox-H' "$SCRIPT"
grep -q '/usr/local/bin/singbox-H' "$SCRIPT"
grep -q 'sing-box check' "$SCRIPT"
grep -q 'sha256sum -c' "$SCRIPT"
grep -q 'blackhole default' "$SCRIPT"
grep -q 'singbox-H-egress.service' "$SCRIPT"
! grep -q 'sing-box-H-egress.service' "$SCRIPT"
grep -q 'flow=""' "$SCRIPT"
grep -q 'VLESS flow (blank=none; xtls-rprx-vision)' "$SCRIPT"
grep -q 'begin_transaction' "$SCRIPT"
grep -Fq "trap 'rollback_transaction \$?' EXIT" "$SCRIPT"
grep -q 'restore_managed_file config' "$SCRIPT"
grep -Fq 'restore_managed_file config "${CONFIG_DIR}/config.json"' "$SCRIPT"
grep -Fq 'rm -f "${CONFIG_DIR}/config.json.new" "$EGRESS_SCRIPT.new"' "$SCRIPT"
grep -q 'restore_managed_file egress-script' "$SCRIPT"
grep -q 'restore_managed_file egress-service' "$SCRIPT"
grep -q 'restore_managed_file service' "$SCRIPT"
grep -q 'restore_unit_enablement' "$SCRIPT"
grep -q 'commit_transaction' "$SCRIPT"
python3 - "$SCRIPT" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
main = source.split("main(){", 1)[1]
positions = {
    "active": main.find('local active_config="$CONFIG_FILE"'),
    "candidate": main.find('local temp_config="${active_config}.new"'),
    "egress": main.find("prepare_egress"),
    "candidate_config": main.find('CONFIG_FILE="$temp_config"'),
    "create": main.find("create_config"),
    "restore_active": main.find('CONFIG_FILE="$active_config"'),
    "atomic_move": main.find('mv -f -- "$temp_config" "$active_config"'),
}
if any(value < 0 for value in positions.values()):
    raise SystemExit(f"config transaction sequence is incomplete: {positions}")
if not (positions["active"] < positions["candidate"] < positions["egress"] < positions["candidate_config"] < positions["create"] < positions["restore_active"] < positions["atomic_move"]):
    raise SystemExit(f"config transaction order is unsafe: {positions}")
PY
# Egress cleanup must be limited to resources recorded by this installation.
grep -q 'egress-owned.tsv' "$SCRIPT"
grep -q 'OWNED+=(%q)' "$SCRIPT"
grep -q 'cleanup_file' "$SCRIPT"
grep -q 'preflight' "$SCRIPT"
grep -q 'Refusing to use occupied IPv' "$SCRIPT"
grep -q 'Refusing to use non-empty IPv' "$SCRIPT"
grep -q 'rule del priority' "$SCRIPT"
grep -q 'route del default metric 100 proto 99 table' "$SCRIPT"
grep -q 'Avoid periodic route churn' "$SCRIPT"
grep -q 'route show table "$table"' "$SCRIPT"
grep -q 'route del blackhole default metric 32767 proto 99 table' "$SCRIPT"
grep -q 'is_owned_resource' "$SCRIPT"
grep -q 'restore_file' "$SCRIPT"
grep -q 'cleanup_file "$resolved"' "$SCRIPT"
grep -q 'Record the actual discovered tuple before mutating' "$SCRIPT"
grep -q 'is_owned_resource "$tmp"' "$SCRIPT"
grep -q 'OWNED_FILE}.rollback' "$SCRIPT"
grep -q 'Validate the complete desired set before changing any live resource' "$SCRIPT"
grep -q 'route replace blackhole default metric 32767' "$SCRIPT"
grep -q 'route replace default .*metric 100 proto 99 table' "$SCRIPT"
grep -q 'retaining blackhole fail-closed route' "$SCRIPT"
grep -q 'route del default metric 100 proto 99 table' "$SCRIPT"
grep -q 'singbox-H-egress.timer' "$SCRIPT"
grep -q 'validate_service_file(){' "$SCRIPT"
grep -q 'resolves inside a home/runtime directory hidden by ProtectHome=true' "$SCRIPT"
grep -q 'realpath -e --' "$SCRIPT"
grep -q 'diagnose_wireguard(){' "$SCRIPT"
grep -q 'not a handshake success check' "$SCRIPT"
grep -q 'Recent WireGuard/network log events' "$SCRIPT"
grep -q 'OnUnitActiveSec=30s' "$SCRIPT"
grep -q 'OnBootSec=15s' "$SCRIPT"
grep -q 'snapshot_managed_file "$EGRESS_TIMER" egress-timer' "$SCRIPT"
grep -q 'snapshot_managed_file "$STATE_DIR/egress-owned.tsv" egress-owned' "$SCRIPT"
grep -q 'restore_managed_file egress-owned "$STATE_DIR/egress-owned.tsv"' "$SCRIPT"
python3 - "$SCRIPT" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
rollback = source.split("rollback_transaction(){", 1)[1].split("\n}\n", 1)[0]
needles = [
    'systemctl stop singbox-H-egress.timer',
    'systemctl stop singbox-H.service',
    'systemctl stop singbox-H-egress.service',
    '"$EGRESS_SCRIPT" cleanup',
]
positions = [rollback.find(needle) for needle in needles]
if any(position < 0 for position in positions) or positions != sorted(positions):
    raise SystemExit(f"rollback must stop timer and both services before route cleanup: {positions}")
PY
grep -q 'Remove routes created by the failed candidate before restoring prior ownership' "$SCRIPT"
grep -q 'restore_managed_file egress-timer "$EGRESS_TIMER"' "$SCRIPT"
grep -q 'timer.active' "$SCRIPT"
grep -q 'timer.enabled' "$SCRIPT"
grep -q 'restore_unit_enablement singbox-H-egress.timer' "$SCRIPT"
grep -q 'systemctl start singbox-H-egress.timer' "$SCRIPT"
! grep -q 'route flush table' "$SCRIPT"
! grep -q 'for ((i=0;i<100;i++))' "$SCRIPT"

# The hostname resolver belongs to the WireGuard Endpoint, never the proxy's direct outbound.
jq -e '.endpoints[] | select(.tag == "wg-endpoint") | .domain_resolver.server == "wg-bootstrap" and .domain_resolver.strategy == "prefer_ipv4"' "$ROOT/tests/fixtures/singbox-H-smoke.json" >/dev/null
jq -e 'all(.outbounds[]; .tag != "direct" or (.domain_resolver | not))' "$ROOT/tests/fixtures/singbox-H-smoke.json" >/dev/null

bash "$ROOT/tests/test-singbox-H-egress-runtime.sh"
bash "$ROOT/tests/test-singbox-H-wireguard-peers.sh"
bash "$ROOT/tests/test-singbox-H-multiport-routing.sh"
bash "$ROOT/tests/test-singbox-H-status.sh"
bash -c '
  set -Eeuo pipefail
  source "$1"
  tmp=$(mktemp)
  trap "rm -f $tmp" EXIT
  printf cert >"$tmp"
  [[ "$(validate_service_file "$tmp" "TLS certificate")" == "$(realpath -e "$tmp")" ]]
' _ "$SCRIPT"
if bash -c '
  set -Eeuo pipefail
  source "$1"
  realpath(){ printf "/home/example/cert.pem"; }
  validate_service_file /tmp/fake-home "TLS certificate"
' _ "$SCRIPT" >/dev/null 2>&1; then
  echo "home-backed TLS certificate path unexpectedly accepted" >&2
  exit 1
fi
printf 'singbox-H static regression checks passed (version %s)\n' "$version"
