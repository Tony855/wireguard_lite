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

# A failed rollback must preserve the durable snapshot for manual recovery.
snapshot_dir="$TEST_ROOT/rollback-snapshot"
stage_dir="$TEST_ROOT/rollback-stage"
mkdir -m 0700 "$snapshot_dir" "$stage_dir"
restore_mihomo_transaction() { return 1; }
if rollback_mihomo_transaction "$snapshot_dir" "$stage_dir" "expected rollback failure"; then
    echo "rollback unexpectedly reported success" >&2
    exit 1
fi
[[ -d "$snapshot_dir" && ! -e "$stage_dir" ]]

# A verified rollback may remove both temporary and durable transaction data.
snapshot_dir="$TEST_ROOT/rollback-snapshot-success"
stage_dir="$TEST_ROOT/rollback-stage-success"
mkdir -m 0700 "$snapshot_dir" "$stage_dir"
restore_mihomo_transaction() { return 0; }
rollback_mihomo_transaction "$snapshot_dir" "$stage_dir" "unexpected rollback failure"
[[ ! -e "$snapshot_dir" && ! -e "$stage_dir" ]]

echo "Mihomo transaction lock and rollback retention tests passed."
