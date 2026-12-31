#!/usr/bin/env bash
# 中文终端交互管理器：singbox-H 独立服务，不管理 Mihomo。
set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CORE_SCRIPT="${SINGBOX_H_SCRIPT:-$SCRIPT_DIR/singbox-H.sh}"
SERVICE="singbox-H.service"
EGRESS_SERVICE="singbox-H-egress.service"
EGRESS_TIMER="singbox-H-egress.timer"
CONFIG_FILE="${SINGBOX_H_CONFIG_FILE:-/etc/singbox-H/config.json}"
BACKUP_DIR="${SINGBOX_H_BACKUP_DIR:-/var/backups/singbox-H}"

RED='' GREEN='' YELLOW='' BLUE='' RESET=''
if [[ -t 1 ]]; then
  RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'
  BLUE=$'\033[36m'; RESET=$'\033[0m'
fi

say() { printf '%s\n' "$*"; }
pause_menu() { read -r -p '按回车键返回管理菜单…' _ || true; }
require_root() {
  if (( EUID != 0 )); then
    say "${RED}请使用 root 运行：sudo bash $0${RESET}"
    return 1
  fi
}
check_core() {
  if [[ ! -f "$CORE_SCRIPT" ]]; then
    say "${RED}未找到核心配置脚本：$CORE_SCRIPT${RESET}"
    say '请将 singbox-H-manager.sh 与 singbox-H.sh 放在同一目录。'
    return 1
  fi
}
show_service_status() {
  local unit state
  for unit in "$SERVICE" "$EGRESS_SERVICE" "$EGRESS_TIMER"; do
    if systemctl list-unit-files "$unit" --no-legend 2>/dev/null | grep -q "$unit"; then
      state=$(systemctl is-active "$unit" 2>/dev/null || true)
      printf '  %-30s %s\n' "$unit" "${state:-未知}"
    else
      printf '  %-30s %s\n' "$unit" '尚未安装'
    fi
  done
}
show_menu() {
  clear 2>/dev/null || true
  printf '%s\n' "${BLUE}============================================================${RESET}"
  printf '%s\n' '          sing-box 多协议服务 · 中文交互管理'
  printf '%s\n' "${BLUE}============================================================${RESET}"
  printf '配置文件：%s\n' "$CONFIG_FILE"
  show_service_status
  printf '%s\n' '------------------------------------------------------------'
  printf '%s\n' '  1. 新建 / 修改服务配置（交互式向导）'
  printf '%s\n' '  2. 查看当前配置（敏感信息仅在本机终端显示）'
  printf '%s\n' '  3. 校验当前 JSON 配置'
  printf '%s\n' '  4. 查看代理服务状态与网络出口诊断'
  printf '%s\n' '  5. 启动服务'
  printf '%s\n' '  6. 重启服务'
  printf '%s\n' '  7. 停止服务'
  printf '%s\n' '  8. 实时查看服务日志'
  printf '%s\n' '  9. 备份当前配置'
  printf '%s\n' ' 10. 卸载 singbox-H（会二次确认）'
  printf '%s\n' ' 11. 升级 sing-box 核心程序（校验失败自动回滚）'
  printf '%s\n' ' 12. 创建 SOCKS5 服务（自动分配端口和全局凭据；仅限空配置初始化）'
  printf '%s\n' '  0. 退出'
  printf '%s\n' '------------------------------------------------------------'
}
run_config_wizard() {
  check_core || return
  say '即将启动中文交互配置向导。现有配置会在成功应用前保留备份。'
  bash "$CORE_SCRIPT"
}
show_config() {
  if [[ ! -s "$CONFIG_FILE" ]]; then
    say '当前尚无配置文件。请先选择“新建 / 修改服务配置”。'
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    jq . "$CONFIG_FILE" || return $?
  else
    cat "$CONFIG_FILE" || return $?
  fi
  say ''
  say '注意：以上配置可能包含 UUID、密码或密钥，请勿复制给他人。'
}
validate_config() {
  check_core || return
  if [[ ! -s "$CONFIG_FILE" ]]; then
    say '配置文件不存在，无法校验。'
    return 1
  fi
  bash "$CORE_SCRIPT" --validate-json "$CONFIG_FILE"
}
control_service() {
  local action="$1" status
  if ! systemctl list-unit-files "$SERVICE" --no-legend 2>/dev/null | grep -q "$SERVICE"; then
    say '服务尚未安装，请先选择“新建 / 修改服务配置”。'
    return 1
  fi
  case "$action" in
    start)
      systemctl start "$EGRESS_SERVICE" "$EGRESS_TIMER" "$SERVICE" || {
        status=$?; say "${RED}启动服务失败，systemd 返回码：$status。${RESET}"; return "$status";
      } ;;
    restart)
      systemctl restart "$EGRESS_SERVICE" "$SERVICE" || {
        status=$?; say "${RED}重启服务失败，systemd 返回码：$status。${RESET}"; return "$status";
      }
      systemctl restart "$EGRESS_TIMER" || {
        status=$?; say "${RED}重启出口定时器失败，systemd 返回码：$status。${RESET}"; return "$status";
      } ;;
    stop)
      systemctl stop "$SERVICE" "$EGRESS_TIMER" "$EGRESS_SERVICE" || {
        status=$?; say "${RED}停止服务失败，systemd 返回码：$status。${RESET}"; return "$status";
      } ;;
    *) say '未知的服务操作。'; return 2 ;;
  esac
  say "${GREEN}操作已执行：$action${RESET}"
}
show_logs() {
  if ! command -v journalctl >/dev/null 2>&1; then
    say '当前系统没有 journalctl。'
    return 1
  fi
  say '按 Ctrl+C 返回管理菜单。'
  journalctl -fu "$SERVICE"
}
backup_config() {
  if [[ ! -s "$CONFIG_FILE" ]]; then
    say '配置文件不存在，无法备份。'
    return 1
  fi
  mkdir -p "$BACKUP_DIR" || { say '创建备份目录失败。'; return 1; }
  chmod 0700 "$BACKUP_DIR" || { say '设置备份目录权限失败。'; return 1; }
  local target
  target="$BACKUP_DIR/config-$(date +%Y%m%d-%H%M%S).json"
  install -m 0600 "$CONFIG_FILE" "$target" || { say '复制配置文件失败，未生成备份。'; return 1; }
  say "${GREEN}配置备份完成：$target${RESET}"
}
upgrade_service() {
  check_core || return
  local target_version
  read -r -p '请输入目标 sing-box 版本 [默认 v1.14.10]：' target_version
  target_version="${target_version:-v1.14.10}"
  if [[ ! "$target_version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    say '版本格式无效，请使用 vX.Y.Z，例如 v1.14.10。'
    return 2
  fi
  say "将升级到 sing-box ${target_version#v}；先校验当前配置，再原子替换二进制。若服务启动失败，将恢复旧版本。"
  bash "$CORE_SCRIPT" upgrade "$target_version"
}
create_socks5_bootstrap() {
  local helper="$SCRIPT_DIR/scripts/singbox-H-socks-provision.py" service_id server
  [[ -f "$helper" ]] || { say "未找到 SOCKS5 自动配置工具：$helper"; return 1; }
  read -r -p '业务服务 ID（例如 customer-001）：' service_id
  [[ -n "$service_id" ]] || { say '服务 ID 不能为空。'; return 2; }
  read -r -p '客户端连接使用的公网 IP 或域名：' server
  [[ -n "$server" ]] || { say '公网 IP 或域名不能为空。'; return 2; }
  python3 "$helper" --service-id "$service_id" --server "$server" \
    --core-script "$CORE_SCRIPT" --config-file "$CONFIG_FILE"
}
uninstall_service() {
  say "${YELLOW}警告：将删除 singbox-H 管理的服务、程序、配置和日志。${RESET}"
  say '不会修改 Mihomo 文件或服务。'
  read -r -p '请输入 DELETE 确认卸载：' answer
  [[ "$answer" == DELETE ]] || { say '已取消卸载。'; return; }
  check_core || return
  bash "$CORE_SCRIPT" uninstall
}

run_menu_action() {
  if "$@"; then
    return 0
  else
    local status=$?
    say "${RED}操作失败（退出码：$status），请检查上方错误信息和服务日志。管理菜单仍可继续使用。${RESET}"
    return 0
  fi
}
check_core_and_status() {
  check_core || return
  bash "$CORE_SCRIPT" status
}
main() {
  require_root || return 1
  while true; do
    show_menu
    read -r -p '请输入菜单编号 [0-12]：' choice || break
    case "$choice" in
      1) run_menu_action run_config_wizard; pause_menu ;;
      2) run_menu_action show_config; pause_menu ;;
      3) run_menu_action validate_config; pause_menu ;;
      4) run_menu_action check_core_and_status; pause_menu ;;
      5) run_menu_action control_service start; pause_menu ;;
      6) run_menu_action control_service restart; pause_menu ;;
      7) run_menu_action control_service stop; pause_menu ;;
      8) run_menu_action show_logs ;;
      9) run_menu_action backup_config; pause_menu ;;
      10) run_menu_action uninstall_service; pause_menu ;;
      11) run_menu_action upgrade_service; pause_menu ;;
      12) run_menu_action create_socks5_bootstrap; pause_menu ;;
      0) say '已退出管理菜单。'; break ;;
      *) say "${YELLOW}无效选项，请输入 0 到 12。${RESET}"; sleep 1 ;;
    esac
  done
}
main "$@"
