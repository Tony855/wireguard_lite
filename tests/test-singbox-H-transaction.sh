#!/usr/bin/env bash
# Exercise transaction snapshots and rollback without touching host services.
set -Eeuo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d)"
cleanup_tmp(){ rm -rf -- "$TMP_ROOT"; }
trap cleanup_tmp EXIT

mkdir -p "$TMP_ROOT/bin" "$TMP_ROOT/etc" "$TMP_ROOT/libexec" "$TMP_ROOT/state" "$TMP_ROOT/log"
export SYSTEMCTL_LOG="$TMP_ROOT/systemctl.log"
cat >"$TMP_ROOT/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -u
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
case "$1" in
  is-active)
    case "$3" in
      singbox-H.service|singbox-H-egress.service) exit 0;;
      *) exit 3;;
    esac
    ;;
  is-enabled)
    if [[ "$2" == singbox-H-egress.timer ]]; then printf 'disabled\n'; else printf 'enabled\n'; fi
    exit 0
    ;;
  *) exit 0;;
esac
STUB
chmod 0700 "$TMP_ROOT/bin/systemctl"
export PATH="$TMP_ROOT/bin:$PATH"

# Sourcing defines the transaction helpers but does not invoke main().
# shellcheck source=../singbox-H.sh
source "$REPO_ROOT/singbox-H.sh"

CONFIG_DIR="$TMP_ROOT/etc"
CONFIG_FILE="$CONFIG_DIR/config.json"
SERVICE="$TMP_ROOT/etc/singbox-H.service"
EGRESS_SCRIPT="$TMP_ROOT/libexec/singbox-H-egress"
EGRESS_SERVICE="$TMP_ROOT/etc/singbox-H-egress.service"
EGRESS_TIMER="$TMP_ROOT/etc/singbox-H-egress.timer"
STATE_DIR="$TMP_ROOT/state"
PROBE_STATE_FILE="$STATE_DIR/egress-probe-state.tsv"
LOG_DIR="$TMP_ROOT/log"

printf 'old-config\n' >"$CONFIG_FILE"
printf 'old-service\n' >"$SERVICE"
printf 'old-egress-service\n' >"$EGRESS_SERVICE"
printf 'old-egress-owned\n' >"$STATE_DIR/egress-owned.tsv"
cat >"$EGRESS_SCRIPT" <<'OLD'
#!/usr/bin/env bash
exit 0
OLD
chmod 0750 "$EGRESS_SCRIPT"
# The timer unit intentionally does not exist before the transaction.

begin_transaction
trap 'rollback_transaction $?; cleanup_tmp' EXIT
[[ -d "$TRANSACTION_DIR" ]] || { echo "transaction snapshot directory missing" >&2; exit 1; }

printf 'candidate-config\n' >"$CONFIG_FILE"
printf 'candidate-service\n' >"$SERVICE"
printf 'candidate-egress-service\n' >"$EGRESS_SERVICE"
printf 'candidate-egress-owned\n' >"$STATE_DIR/egress-owned.tsv"
printf 'candidate-timer\n' >"$EGRESS_TIMER"
cat >"$EGRESS_SCRIPT" <<'NEW'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"$EGRESS_CLEANUP_LOG"
NEW
chmod 0750 "$EGRESS_SCRIPT"
export EGRESS_CLEANUP_LOG="$TMP_ROOT/egress-cleanup.log"

rollback_transaction 1
trap cleanup_tmp EXIT

[[ "$(cat "$CONFIG_FILE")" == old-config ]] || { echo "config snapshot was not restored" >&2; exit 1; }
[[ "$(cat "$SERVICE")" == old-service ]] || { echo "service snapshot was not restored" >&2; exit 1; }
[[ "$(cat "$EGRESS_SERVICE")" == old-egress-service ]] || { echo "egress service snapshot was not restored" >&2; exit 1; }
[[ "$(cat "$STATE_DIR/egress-owned.tsv")" == old-egress-owned ]] || { echo "egress ownership snapshot was not restored" >&2; exit 1; }
[[ ! -e "$EGRESS_TIMER" ]] || { echo "previously absent timer unit was not removed" >&2; exit 1; }
[[ "$(cat "$EGRESS_SCRIPT")" == *"exit 0"* ]] || { echo "previous egress script was not restored" >&2; exit 1; }
[[ "$(cat "$EGRESS_CLEANUP_LOG")" == cleanup ]] || { echo "candidate egress cleanup was not invoked" >&2; exit 1; }
[[ -z "$TRANSACTION_DIR" ]] || { echo "transaction snapshot was not removed" >&2; exit 1; }
grep -q '^restart singbox-H.service$' "$SYSTEMCTL_LOG" || { echo "previous active service was not restarted" >&2; exit 1; }
grep -q '^restart singbox-H-egress.service$' "$SYSTEMCTL_LOG" || { echo "previous active egress service was not restarted" >&2; exit 1; }
grep -q '^stop singbox-H-egress.timer

# A successful commit must discard the snapshot without restoring old files.
begin_transaction
trap 'rollback_transaction $?; cleanup_tmp' EXIT
printf 'committed-config\n' >"$CONFIG_FILE"
commit_transaction
trap cleanup_tmp EXIT
[[ "$(cat "$CONFIG_FILE")" == committed-config ]] || { echo "commit unexpectedly restored old config" >&2; exit 1; }
[[ -z "$TRANSACTION_DIR" ]] || { echo "commit left a transaction snapshot" >&2; exit 1; }

echo "singbox-H transaction rollback tests passed"
 "$SYSTEMCTL_LOG" || { echo "previous inactive timer was not kept stopped" >&2; exit 1; }

# A successful commit must discard the snapshot without restoring old files.
begin_transaction
trap 'rollback_transaction $?; cleanup_tmp' EXIT
printf 'committed-config\n' >"$CONFIG_FILE"
commit_transaction
trap cleanup_tmp EXIT
[[ "$(cat "$CONFIG_FILE")" == committed-config ]] || { echo "commit unexpectedly restored old config" >&2; exit 1; }
[[ -z "$TRANSACTION_DIR" ]] || { echo "commit left a transaction snapshot" >&2; exit 1; }

echo "singbox-H transaction rollback tests passed"
