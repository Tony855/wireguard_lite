#!/usr/bin/env bash
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "This regression test must run as root." >&2
    exit 1
fi
command -v ip >/dev/null 2>&1 || { echo "iproute2 is required" >&2; exit 1; }

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/mihomoH-ipv6.sh"

if grep -q 'route flush table' "$ROOT_DIR/mihomoH-ipv6.sh"; then
    echo "SKIP: dev baseline still uses legacy Mihomo route cleanup; namespace ownership test activates with PR #169."
    exit 0
fi

TEST_ROOT=$(mktemp -d)
NS="mihomo-egress-test-$$"
trap 'ip netns del "$NS" 2>/dev/null || true; rm -rf -- "$TEST_ROOT"' EXIT

ip netns add "$NS"
ip -n "$NS" link set lo up
ip -n "$NS" link add dummy0 type dummy
ip -n "$NS" link set dummy0 up
ip -n "$NS" -6 addr add 2001:db8:1::2/64 dev dummy0 nodad
ip -n "$NS" -6 addr add 2001:db8:1::3/64 dev dummy0 nodad
ip -n "$NS" -6 route add 2001:db8:2::/64 dev dummy0 table 4096
ip -n "$NS" -6 route add default dev dummy0 src 2001:db8:1::2 table 4096
ip -n "$NS" -6 rule add fwmark 4096 table 4096 priority 1000

ip() {
    command ip -n "$NS" "$@"
}
systemctl() {
    return 0
}

EGRESS_STATE_DIR="$TEST_ROOT/state"
EGRESS_STATE_FILE="$EGRESS_STATE_DIR/egress.resources"
EGRESS_SERVICE="$TEST_ROOT/systemd/mihomo-egress.service"
EGRESS_SCRIPT="$TEST_ROOT/bin/mihomo-egress"
install -d -m 0700 "$EGRESS_STATE_DIR" "$(dirname "$EGRESS_SERVICE")" "$(dirname "$EGRESS_SCRIPT")"
printf '%s\n' '4096|1000|4096|dummy0|2001:db8:1::2|' > "$EGRESS_STATE_FILE"
chmod 0600 "$EGRESS_STATE_FILE"

cleanup_egress

[[ ! -e "$EGRESS_STATE_FILE" ]]
[[ -z "$(ip -6 route show table 4096 default)" ]]
ip -6 route show table 4096 | grep -q '2001:db8:2::/64'
! ip -6 rule show | grep -q '1000:'

# A default route whose source does not match the manifest must be preserved.
ip -6 route add default dev dummy0 src 2001:db8:1::3 table 4097
ip -6 rule add fwmark 4097 table 4097 priority 1001
printf '%s\n' '4097|1001|4097|dummy0|2001:db8:1::2|' > "$EGRESS_STATE_FILE"
if cleanup_egress; then
    echo "cleanup accepted a route that did not match the recorded source address" >&2
    exit 1
fi
[[ -e "$EGRESS_STATE_FILE" ]]
ip -6 route show table 4097 default | grep -q 'src 2001:db8:1::3'
ip -6 rule show | grep -q '1001:'

echo "Mihomo IPv6 real network-namespace route ownership tests passed."
