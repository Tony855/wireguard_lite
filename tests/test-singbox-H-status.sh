#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/state"
cat >"$TMP/bin/singbox-H" <<'BIN'
#!/usr/bin/env bash
echo "sing-box version test"
BIN
cat >"$TMP/bin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
echo "Active: active (running)"
SYSTEMCTL
cat >"$TMP/bin/ip" <<'IP'
#!/usr/bin/env bash
case "$*" in
  "-4 rule show") printf '19020: from all fwmark 0x%x lookup 59020 proto 99\n' 5898260 ;;
  "-6 rule show") : ;;
  "-4 route show table 59020") printf 'default via 198.51.100.1 dev ens3 src 198.51.100.20 metric 100 proto 99\nblackhole default metric 32767 proto 99\n' ;;
  "-6 route show table 59020") printf 'blackhole default metric 32767 proto 99\n' ;;
  *) echo "unexpected ip call: $*" >&2; exit 90 ;;
esac
IP
cat >"$TMP/bin/journalctl" <<'JOURNAL'
#!/usr/bin/env bash
printf '%s\n' \
  'ERROR endpoint/wireguard[wg-endpoint]: failed to send handshake initiation: network is unreachable' \
  'WARN endpoint/wireguard[wg-endpoint]: failed to resolve peer endpoint: lookup wg.example.net: no such host' \
  'WARN wireguard: Handshake did not complete after 5 seconds, retrying'
JOURNAL
chmod +x "$TMP/bin/"*
export PATH="$TMP/bin:$PATH"
source "$ROOT/singbox-H.sh"
BIN="$TMP/bin/singbox-H"
CONFIG_FILE="$TMP/config.json"
STATE_DIR="$TMP/state"
PROBE_STATE_FILE="$STATE_DIR/egress-probe-state.tsv"
printf '%s\n' '{"endpoints":[{"tag":"wg-endpoint","domain_resolver":{"server":"wg-bootstrap","strategy":"ipv4_only"},"peers":[{"address":"wg.example.net","port":51820}]}]}' >"$CONFIG_FILE"
printf '%s\n' '4|5898260|59020|19020|198.51.100.1|ens3|198.51.100.20|dynamic' '6|5898260|59020|19020||||dynamic' >"$STATE_DIR/egress-owned.tsv"
printf '%s\n' '4|5898260|0|success|2026-12-20T00:00:00Z' '6|5898260|2|failed|2026-12-20T00:00:30Z' >"$PROBE_STATE_FILE"
output="$(status 2>&1)"
grep -q 'WireGuard Endpoint diagnostics (not a handshake success check)' <<<"$output"
grep -q 'Peer: wg.example.net:51820' <<<"$output"
grep -q 'Resolver strategy: ipv4_only' <<<"$output"
grep -q 'Peer handshake telemetry: unavailable (system=false userspace Endpoint' <<<"$output"
grep -q 'no matching error does not prove a successful handshake' <<<"$output"
if grep -Eiq 'Peer handshake (status|success):[[:space:]]*(success|connected)' <<<"$output"; then
  echo "status must not claim handshake success without a trustworthy data source" >&2
  exit 1
fi
grep -q 'IPv4 Endpoint policy' <<<"$output"
grep -q 'IPv6 Endpoint policy' <<<"$output"
grep -q 'IPv4 physical egress probe: success' <<<"$output"
grep -q 'IPv6 physical egress probe: failed' <<<"$output"
grep -q 'failed to send handshake initiation' <<<"$output"
grep -q 'DNS/Endpoint resolution:' <<<"$output"
grep -q 'no such host' <<<"$output"
grep -q 'Physical route/socket send:' <<<"$output"
grep -q 'Handshake retry/failure events:' <<<"$output"
grep -q 'Handshake did not complete after 5 seconds' <<<"$output"
grep -q 'not a handshake verdict' <<<"$output"
printf 'singbox-H WireGuard diagnostics simulation passed\n'
