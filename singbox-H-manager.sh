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

红色='' 绿色='' 黄色='' 蓝色='' 重置=''
if [[ -t 1 ]]; then
  红色=$'\033[31m'; 绿色=$'\033[32m'; 黄色=$'\033[33m'
  蓝色=$'\033[36m'; 重置=$'\033[0m'
fi

提示() { printf '%s\n' "$*"; }
暂停() { read -r -p '按回车键返回管理菜单…' _ || true; }
需要管理员() {
  if (( EUID != 0 )); then
    提示 "${红色}请使用 root 运行：sudo bash $0${重置}"
    return 1
  fi
}
检查核心脚本() {
  if [[ ! -f "$CORE_SCRIPT" ]]; then
    提示 "${红色}未找到核心配置脚本：$CORE_SCRIPT${重置}"
    提示 '请将 singbox-H-manager.sh 与 singbox-H.sh 放在同一目录。'
    return 1
  fi
}
服务状态() {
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
显示菜单() {
  clear 2>/dev/null || true
  printf '%s\n' "${蓝色}============================================================${重置}"
  printf '%s\n' '          sing-box 多协议服务 · 中文交互管理'
  printf '%s\n' "${蓝色}============================================================${重置}"
  printf '配置文件：%s\n' "$CONFIG_FILE"
  服务状态
  printf '%s\n' '------------------------------------------------------------'
  printf '%s\n' '  1. 新建 / 修改服务配置（交互式向导）'
  printf '%s\n' '  2. 查看当前配置（敏感信息仅在本机终端显示）'
  printf '%s\n' '  3. 校验当前 JSON 配置'
  printf '%s\n' '  4. 查看完整服务状态与 WireGuard 诊断'
  printf '%s\n' '  5. 启动服务'
  printf '%s\n' '  6. 重启服务'
  printf '%s\n' '  7. 停止服务'
  printf '%s\n' '  8. 实时查看服务日志'
  printf '%s\n' '  9. 备份当前配置'
  printf '%s\n' ' 10. 卸载 singbox-H（会二次确认）'
  printf '%s\n' '  0. 退出'
  printf '%s\n' '------------------------------------------------------------'
}
执行配置向导() {
  检查核心脚本 || return
  提示 '即将启动中文交互配置向导。现有配置会在成功应用前保留备份。'
  bash "$CORE_SCRIPT"
}
查看配置() {
  if [[ ! -s "$CONFIG_FILE" ]]; then
    提示 '当前尚无配置文件。请先选择“新建 / 修改服务配置”。'
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    jq . "$CONFIG_FILE"
  else
    cat "$CONFIG_FILE"
  fi
  提示 ''
  提示 '注意：以上配置可能包含 UUID、密码或密钥，请勿复制给他人。'
}
校验配置() {
  检查核心脚本 || return
  if [[ ! -s "$CONFIG_FILE" ]]; then
    提示 '配置文件不存在，无法校验。'
    return 1
  fi
  bash "$CORE_SCRIPT" --validate-json "$CONFIG_FILE"
}
控制服务() {
  local action="$1"
  if ! systemctl list-unit-files "$SERVICE" --no-legend 2>/dev/null | grep -q "$SERVICE"; then
    提示 '服务尚未安装，请先执行配置向导。'
    return 1
  fi
  case "$action" in
    start) systemctl start "$EGRESS_SERVICE" "$EGRESS_TIMER" "$SERVICE" ;;
    restart) systemctl restart "$EGRESS_SERVICE" "$SERVICE"; systemctl restart "$EGRESS_TIMER" ;;
    stop) systemctl stop "$SERVICE" "$EGRESS_TIMER" "$EGRESS_SERVICE" ;;
  esac
  提示 "${绿色}操作已执行：$action${重置}"
}
查看日志() {
  if ! command -v journalctl >/dev/null 2>&1; then
    提示 '当前系统没有 journalctl。'
    return 1
  fi
  提示 '按 Ctrl+C 返回管理菜单。'
  journalctl -fu "$SERVICE"
}
备份配置() {
  if [[ ! -s "$CONFIG_FILE" ]]; then
    提示 '配置文件不存在，无法备份。'
    return 1
  fi
  mkdir -p "$BACKUP_DIR"
  chmod 0700 "$BACKUP_DIR"
  local target
  target="$BACKUP_DIR/config-$(date +%Y%m%d-%H%M%S).json"
  install -m 0600 "$CONFIG_FILE" "$target"
  提示 "${绿色}配置备份完成：$target${重置}"
}
卸载服务() {
  提示 "${黄色}警告：将删除 singbox-H 管理的服务、程序、配置和日志。${重置}"
  提示 '不会修改 Mihomo 文件或服务。'
  read -r -p '请输入 DELETE 确认卸载：' answer
  [[ "$answer" == DELETE ]] || { 提示 '已取消卸载。'; return; }
  检查核心脚本 || return
  bash "$CORE_SCRIPT" uninstall
}

main() {
  需要管理员 || return 1
  while true; do
    显示菜单
    read -r -p '请输入菜单编号 [0-10]：' choice || break
    case "$choice" in
      1) 执行配置向导; 暂停 ;;
      2) 查看配置; 暂停 ;;
      3) 校验配置; 暂停 ;;
      4) 检查核心脚本 && bash "$CORE_SCRIPT" status; 暂停 ;;
      5) 控制服务 start; 暂停 ;;
      6) 控制服务 restart; 暂停 ;;
      7) 控制服务 stop; 暂停 ;;
      8) 查看日志 || true ;;
      9) 备份配置; 暂停 ;;
      10) 卸载服务; 暂停 ;;
      0) 提示 '已退出管理菜单。'; break ;;
      *) 提示 "${黄色}无效选项，请输入 0 到 10。${重置}"; sleep 1 ;;
    esac
  done
}
main "$@"
