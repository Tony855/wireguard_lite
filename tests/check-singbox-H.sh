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
grep -q 'hysteria2|tuic|anytls' "$SCRIPT"
grep -q 'sing-box check' "$SCRIPT"
grep -q 'sha256sum -c' "$SCRIPT"
grep -q 'mihomoH-ipv6.sh' "$ROOT/.gitignore" 2>/dev/null || true
printf 'singbox-H static regression checks passed (version %s)\n' "$version"
