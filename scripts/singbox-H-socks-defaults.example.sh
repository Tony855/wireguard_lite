#!/usr/bin/env bash
# Copy to /etc/singbox-H/socks-defaults.sh and set permissions to 0600.
# These are server-side script variables. Never commit production credentials.
SOCKS_USERNAME="CHANGE_ME_USERNAME"
SOCKS_PASSWORD="CHANGE_ME_USE_A_LONG_RANDOM_SECRET"
SOCKS_PORT_START=20000
SOCKS_PORT_END=29999
SOCKS_LISTEN_ADDRESS="0.0.0.0"
SOCKS_PORT_STATE_FILE="/var/lib/singbox-H/socks-ports.json"

# The provisioning command validates placeholders, RFC 1929 lengths and syntax.
