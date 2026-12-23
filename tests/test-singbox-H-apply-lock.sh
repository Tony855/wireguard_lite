#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/singbox-H.sh"
TMP_ROOT="$(mktemp -d)"
trap 'release_apply_lock || true; rm -rf "$TMP_ROOT"' EXIT
STATE_DIR="$TMP_ROOT/state"
mkdir -p "$STATE_DIR"

acquire_apply_lock
[[ -n "$APPLY_LOCK_FD" ]] || { echo "apply lock descriptor was not retained" >&2; exit 1; }
if bash -c '
  set -Eeuo pipefail
  source "$1"
  STATE_DIR="$2"
  acquire_apply_lock
' _ "$ROOT/singbox-H.sh" "$STATE_DIR" >"$TMP_ROOT/contender.log" 2>&1; then
  echo "second apply unexpectedly acquired the active lock" >&2
  exit 1
fi
grep -q "already running" "$TMP_ROOT/contender.log" || {
  echo "second apply did not report the lock conflict" >&2
  cat "$TMP_ROOT/contender.log" >&2
  exit 1
}
release_apply_lock
[[ -z "$APPLY_LOCK_FD" ]] || { echo "apply lock descriptor was not released" >&2; exit 1; }

bash -c '
  set -Eeuo pipefail
  source "$1"
  STATE_DIR="$2"
  acquire_apply_lock
  release_apply_lock
' _ "$ROOT/singbox-H.sh" "$STATE_DIR"

[[ "$(stat -c '%a' "$STATE_DIR/apply.lock")" == 600 ]] || {
  echo "apply lock file permissions are not 0600" >&2
  exit 1
}
grep -q 'flock -n 9 || exit 0' "$ROOT/singbox-H.sh" || {
  echo "generated egress runtime does not contain its overlap lock" >&2
  exit 1
}
echo "singbox-H apply and egress lock tests passed"
