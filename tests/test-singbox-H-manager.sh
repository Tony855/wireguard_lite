#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER="$ROOT/singbox-H-manager.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat >"$tmp/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == list-unit-files ]]; then
  printf '%s\n' 'singbox-H.service enabled'
elif [[ "${1:-}" == is-active ]]; then
  printf '%s\n' active
else
  printf '%s\n' "$*" >>"$SINGBOX_MANAGER_TEST_LOG"
  if [[ "${SINGBOX_MANAGER_FAIL_START:-0}" == 1 && "${1:-}" == start ]]; then
    exit 23
  fi
fi
STUB
chmod +x "$tmp/bin/systemctl"
export SINGBOX_MANAGER_TEST_LOG="$tmp/systemctl.log"
: >"$SINGBOX_MANAGER_TEST_LOG"
output="$(
  printf '5\n\n0\n' |
    sudo -n env PATH="$tmp/bin:$PATH" SINGBOX_MANAGER_TEST_LOG="$SINGBOX_MANAGER_TEST_LOG" \
      SINGBOX_H_CONFIG_FILE="$tmp/config.json" SINGBOX_H_BACKUP_DIR="$tmp/backups" \
      bash "$MANAGER" 2>&1
)"
grep -q 'sing-box 多协议服务 · 中文交互管理' <<<"$output"
grep -q '操作已执行：start' <<<"$output"
grep -Fq '11. 升级 sing-box 核心程序' <<<"$output"
grep -Fq '12. 创建 SOCKS5 服务' <<<"$output"
grep -Fq '代理服务状态与网络出口诊断' <<<"$output"
grep -q '已退出管理菜单。' <<<"$output"
grep -q '^start singbox-H-egress.service singbox-H-egress.timer singbox-H.service$' "$SINGBOX_MANAGER_TEST_LOG"
printf '%s\n' 'singbox-H Chinese terminal manager interaction tests passed'

# A failed systemd operation must report failure and return to the menu.
failure_output="$(
  printf '5\n\n0\n' |
    sudo -n env PATH="$tmp/bin:$PATH" SINGBOX_MANAGER_TEST_LOG="$SINGBOX_MANAGER_TEST_LOG" \
      SINGBOX_MANAGER_FAIL_START=1 SINGBOX_H_CONFIG_FILE="$tmp/config.json" \
      SINGBOX_H_BACKUP_DIR="$tmp/backups" bash "$MANAGER" 2>&1
)"
grep -q '启动服务失败' <<<"$failure_output"
grep -q '操作失败（退出码：23）' <<<"$failure_output"
grep -q '已退出管理菜单。' <<<"$failure_output"
