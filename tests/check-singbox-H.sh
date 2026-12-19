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
grep -q 'wireguard):' "$SCRIPT"
grep -q 'WireGuard inbound requires a listen UDP port' "$SCRIPT"
grep -q 'wg-peer-egress' "$SCRIPT"
grep -q 'type:"wireguard"' "$SCRIPT"
grep -q 'routing_mark' "$SCRIPT"
grep -q '/etc/singbox-H' "$SCRIPT"
grep -q '/usr/local/bin/singbox-H' "$SCRIPT"
grep -q 'sing-box check' "$SCRIPT"
grep -q 'sha256sum -c' "$SCRIPT"
grep -q 'blackhole default' "$SCRIPT"
grep -q 'sing-box-H-egress.service' "$SCRIPT"
printf 'singbox-H static regression checks passed (version %s)\n' "$version"
