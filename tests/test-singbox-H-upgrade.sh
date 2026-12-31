#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TMP_ROOT"' EXIT
unset SINGBOX_VERSION
export SINGBOX_H_TEST_MODE=1
export SINGBOX_H_TEST_ROOT="$TMP_ROOT"
export SINGBOX_H_BIN="$TMP_ROOT/usr/bin/singbox-H"
export SINGBOX_H_CONFIG_DIR="$TMP_ROOT/etc/singbox-H"
export SINGBOX_H_CONFIG_FILE="$TMP_ROOT/etc/singbox-H/config.json"
export SINGBOX_H_SERVICE_FILE="$TMP_ROOT/systemd/singbox-H.service"
export SINGBOX_H_EGRESS_SCRIPT="$TMP_ROOT/libexec/singbox-H-egress"
export SINGBOX_H_EGRESS_SERVICE_FILE="$TMP_ROOT/systemd/singbox-H-egress.service"
export SINGBOX_H_EGRESS_TIMER_FILE="$TMP_ROOT/systemd/singbox-H-egress.timer"
export SINGBOX_H_STATE_DIR="$TMP_ROOT/var/lib/singbox-H"
export SINGBOX_H_LOG_DIR="$TMP_ROOT/var/log/singbox-H"
export FAIL_RESTART_MARKER="$TMP_ROOT/fail-restart-once"
mkdir -p "$SINGBOX_H_CONFIG_DIR" "$SINGBOX_H_STATE_DIR" "$(dirname "$SINGBOX_H_BIN")"
printf '{"log":{"level":"info"}}\n' >"$SINGBOX_H_CONFIG_FILE"

write_binary() {
  local path="$1" version="$2"
  printf '#!/usr/bin/env bash\nFAKE_VERSION=%q\n' "$version" >"$path"
  cat >>"$path" <<'EOF'
case "${1:-}" in
  version) echo "sing-box version $FAKE_VERSION";;
  check) [[ "${2:-}" == -c && -s "${3:-}" ]];;
  *) exit 2;;
esac
EOF
  chmod 0755 "$path"
}
write_binary "$SINGBOX_H_BIN" old

source "$ROOT/singbox-H.sh"
[[ "$SINGBOX_VERSION" == "v1.14.10" ]] || { echo "default sing-box version is not pinned to v1.14.10" >&2; exit 1; }

# Replace only the network installer in this isolated test; production uses the
# real signed-release metadata + SHA-256 verified download implementation.
install_singbox() {
  [[ "$SINGBOX_VERSION" == "$EXPECTED_REQUESTED_VERSION" ]] || { echo "requested version was not passed to installer: $SINGBOX_VERSION" >&2; return 1; }
  write_binary "$1" "${TEST_CANDIDATE_VERSION:?}"
}
systemctl() {
  case "$1" in
    is-active) return 0;;
    restart)
      if [[ -e "$FAIL_RESTART_MARKER" ]]; then
        rm -f "$FAIL_RESTART_MARKER"
        return 1
      fi
      return 0;;
    *) return 0;;
  esac
}

export TEST_CANDIDATE_VERSION=success
export EXPECTED_REQUESTED_VERSION=v1.14.10
upgrade_singbox v1.14.10
"$SINGBOX_H_BIN" version | grep -q 'version success'

# Simulate a candidate that passes config validation but cannot start. The
# first restart fails; the rollback restart succeeds and old binary is restored.
export TEST_CANDIDATE_VERSION=broken
export EXPECTED_REQUESTED_VERSION=v1.14.11
: >"$FAIL_RESTART_MARKER"
if upgrade_singbox v1.14.11; then
  echo "upgrade unexpectedly succeeded after simulated service restart failure" >&2
  exit 1
fi
"$SINGBOX_H_BIN" version | grep -q 'version success'
[[ -f "$SINGBOX_H_STATE_DIR/apply.lock" ]]
if (upgrade_singbox invalid-version) 2>/dev/null; then
  echo "invalid sing-box version was accepted" >&2
  exit 1
fi
echo "singbox-H pinned default, explicit version selection, and rollback tests passed"
