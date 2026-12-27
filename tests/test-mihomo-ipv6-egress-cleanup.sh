#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Sourcing defines functions without invoking the interactive main entry point.
source "$ROOT_DIR/mihomoH-ipv6.sh"

if grep -q 'route flush table' "$ROOT_DIR/mihomoH-ipv6.sh"; then
    echo "SKIP: dev baseline still uses legacy Mihomo route cleanup; exact ownership tests activate with the migration in PR #169."
    exit 0
fi

TEST_ROOT=$(mktemp -d)
trap 'rm -rf -- "$TEST_ROOT"' EXIT
EGRESS_STATE_DIR="$TEST_ROOT/state"
EGRESS_STATE_FILE="$EGRESS_STATE_DIR/egress.resources"
EGRESS_SERVICE="$TEST_ROOT/systemd/mihomo-egress.service"
EGRESS_SCRIPT="$TEST_ROOT/bin/mihomo-egress"
IP_LOG="$TEST_ROOT/ip.log"
ROUTE_ABSENT="$TEST_ROOT/route-absent"
MOCK_RULES='1000: from all fwmark 0x1000 lookup 4096'
MOCK_ROUTES='default via 2001:db8::1 dev eth0 proto static metric 1024 src 2001:db8::2'

install -d -m 0700 "$EGRESS_STATE_DIR" "$(dirname "$EGRESS_SERVICE")" "$(dirname "$EGRESS_SCRIPT")"

ip() {
    printf '%s\n' "$*" >> "$IP_LOG"
    if [[ "$1 $2 $3" == "-6 rule show" ]]; then
        printf '%s\n' "$MOCK_RULES"
        return 0
    fi
    if [[ "$1 $2 $3 $4" == "-6 route show table" ]]; then
        if [[ ! -e "$ROUTE_ABSENT" ]]; then printf '%s\n' "$MOCK_ROUTES"; fi
        return 0
    fi
    if [[ "$1 $2 $3" == "-6 rule del" ]]; then return 0; fi
    if [[ "$1 $2 $3" == "-6 route del" ]]; then
        touch "$ROUTE_ABSENT"
        return 0
    fi
    return 1
}

systemctl() {
    printf 'systemctl %s\n' "$*" >> "$IP_LOG"
    return 0
}

reset_fixture() {
    rm -f -- "$IP_LOG" "$ROUTE_ABSENT"
    printf '%s\n' '4096|1000|4096|eth0|2001:db8::2|2001:db8::1' > "$EGRESS_STATE_FILE"
    chmod 0600 "$EGRESS_STATE_FILE"
    MOCK_RULES='1000: from all fwmark 0x1000 lookup 4096'
    MOCK_ROUTES='default via 2001:db8::1 dev eth0 proto static metric 1024 src 2001:db8::2'
}

reset_fixture
cleanup_egress
[[ ! -e "$EGRESS_STATE_FILE" ]]
grep -q -- '-6 rule del fwmark 4096 table 4096 priority 1000' "$IP_LOG"
grep -q -- '-6 route del default via 2001:db8::1 dev eth0 src 2001:db8::2 table 4096' "$IP_LOG"
! grep -q 'route flush table' "$IP_LOG"

reset_fixture
MOCK_ROUTES='default via 2001:db8::99 dev eth1 proto static metric 1024 src 2001:db8::99'
if cleanup_egress; then
    echo "cleanup accepted a foreign default route" >&2
    exit 1
fi
[[ -e "$EGRESS_STATE_FILE" ]]
! grep -q -- '-6 route del' "$IP_LOG"
! grep -q -- '-6 rule del' "$IP_LOG"

reset_fixture
MOCK_RULES='1000: from all fwmark 0x2000 lookup 4097'
if cleanup_egress; then
    echo "cleanup accepted a foreign rule at the owned priority" >&2
    exit 1
fi
[[ -e "$EGRESS_STATE_FILE" ]]
! grep -q -- '-6 route del' "$IP_LOG"

reset_fixture
printf '%s\n' '4096 1000 4096' > "$EGRESS_STATE_FILE"
if cleanup_egress; then
    echo "cleanup accepted a legacy manifest without exact route ownership" >&2
    exit 1
fi
[[ -e "$EGRESS_STATE_FILE" ]]

echo "Mihomo IPv6 exact egress ownership cleanup tests passed."
