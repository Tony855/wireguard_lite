#!/usr/bin/env bash
# Copy to /etc/singbox-H/socks-defaults.sh and set permissions to 0600.
# These are server-side script variables. Never commit production credentials.
SOCKS_USERNAME="CHANGE_ME_USERNAME"
SOCKS_PASSWORD="CHANGE_ME_USE_A_LONG_RANDOM_SECRET"
SOCKS_PORT_START=20000
SOCKS_PORT_END=29999
SOCKS_LISTEN_ADDRESS="0.0.0.0"
SOCKS_PORT_STATE_FILE="/var/lib/singbox-H/socks-ports.json"

# Refuse to start with the example credentials.
if [[ "$SOCKS_USERNAME" == CHANGE_ME_* || "$SOCKS_PASSWORD" == CHANGE_ME_* ]]; then
  printf '%s\n' "Configure SOCKS_USERNAME and SOCKS_PASSWORD in /etc/singbox-H/socks-defaults.sh." >&2
  return 1 2>/dev/null || exit 1
fi
