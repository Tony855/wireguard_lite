#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/etc/singbox-H" "$TMP/libexec" "$TMP/state" "$TMP/log"
cat >"$TMP/bin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
exit 0
SYSTEMCTL
cat >"$TMP/bin/sing-box" <<'SINGBOX'
#!/usr/bin/env bash
exit 0
SINGBOX
cat >"$TMP/libexec/singbox-H-egress" <<'EGRESS'
#!/usr/bin/env bash
exit 0
EGRESS
chmod 0755 "$TMP/bin/systemctl" "$TMP/bin/sing-box" "$TMP/libexec/singbox-H-egress"
export PATH="$TMP/bin:$PATH"

# shellcheck source=../singbox-H.sh
source "$ROOT/singbox-H.sh"
CONFIG_DIR="$TMP/etc/singbox-H"
CONFIG_FILE="$CONFIG_DIR/config.json"
LOG_DIR="$TMP/log"
STATE_DIR="$TMP/state"
BIN="$TMP/bin/sing-box"
EGRESS_SCRIPT="$TMP/libexec/singbox-H-egress"
SERVICE="$TMP/etc/singbox-H.service"
EGRESS_SERVICE="$TMP/etc/singbox-H-egress.service"
EGRESS_TIMER="$TMP/etc/singbox-H-egress.timer"

write_service
write_egress_units

for directive in \
  'NoNewPrivileges=true' \
  'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE' \
  'AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE' \
  'ProtectSystem=strict' 'ProtectHome=true' 'PrivateTmp=true' \
  'ProtectKernelTunables=true' 'ProtectKernelModules=true' \
  'ProtectControlGroups=true' 'LockPersonality=true' \
  'RestrictSUIDSGID=true' \
  'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK'; do
  grep -Fqx "$directive" "$SERVICE" || {
    echo "main service missing hardening directive: $directive" >&2
    exit 1
  }
done

for directive in \
  'NoNewPrivileges=true' \
  'CapabilityBoundingSet=CAP_NET_ADMIN' \
  'AmbientCapabilities=CAP_NET_ADMIN' \
  'ProtectSystem=strict' 'ProtectHome=true' 'PrivateTmp=true' \
  'ProtectKernelTunables=true' 'ProtectKernelModules=true' \
  'ProtectControlGroups=true' 'LockPersonality=true' \
  'RestrictSUIDSGID=true' \
  'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK'; do
  grep -Fqx "$directive" "$EGRESS_SERVICE" || {
    echo "egress service missing hardening directive: $directive" >&2
    exit 1
  }
done
grep -Fqx "ReadWritePaths=$CONFIG_DIR $LOG_DIR $STATE_DIR" "$SERVICE"
grep -Fqx "ReadWritePaths=$CONFIG_DIR $STATE_DIR" "$EGRESS_SERVICE"

if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "$SERVICE" "$EGRESS_SERVICE" "$EGRESS_TIMER"
fi
echo "singbox-H systemd unit hardening tests passed"
