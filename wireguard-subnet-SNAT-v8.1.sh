#!/usr/bin/env bash
# Compatibility entry point. The maintained implementation lives in
# wireguard-subnet-SNAT.sh so firewall and ownership behavior cannot diverge.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/wireguard-subnet-SNAT.sh" "$@"
