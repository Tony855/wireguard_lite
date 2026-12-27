#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/mihomoH-ipv6.sh"

if ! declare -F with_mihomo_transaction_lock >/dev/null; then
    echo "SKIP: transaction lock helper is introduced by the pending Mihomo safety migration in PR #169."
    exit 0
fi

TEST_ROOT=$(mktemp -d)
trap 'rm -rf -- "$TEST_ROOT"' EXIT
EGRESS_STATE_DIR="$TEST_ROOT/state"
install -d -m 0700 "$EGRESS_STATE_DIR"
LOCK_FILE="$EGRESS_STATE_DIR/transactions/transaction.lock"

hold_lock_briefly() {
    sleep 2
}

with_mihomo_transaction_lock hold_lock_briefly &
holder_pid=$!

locked=false
for _ in {1..50}; do
    if [[ -f "$LOCK_FILE" ]] && ! flock -n "$LOCK_FILE" -c true; then
        locked=true
        break
    fi
    sleep 0.05
done
[[ "$locked" == true ]] || {
    echo "transaction lock was not acquired by the first process" >&2
    kill "$holder_pid" 2>/dev/null || true
    exit 1
}

if with_mihomo_transaction_lock true; then
    echo "a concurrent Mihomo transaction unexpectedly acquired the lock" >&2
    kill "$holder_pid" 2>/dev/null || true
    exit 1
fi

wait "$holder_pid"
with_mihomo_transaction_lock true
[[ "$(stat -c '%a' "$LOCK_FILE")" == "600" ]]

echo "Mihomo transaction lock concurrency tests passed."
