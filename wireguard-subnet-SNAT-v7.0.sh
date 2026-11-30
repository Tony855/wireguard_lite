#!/bin/bash
#===============================================================================
# WireGuard Subnet SNAT v7.0
# Long-term Stable Edition
#
# 设计原则:
#   1. 声明式   JSON 是唯一真相源, iptables 从状态重建
#   2. 幂等性   任意操作可重复执行, 结果一致
#   3. 原子性   所有写操作原子化, 不产生中间态
#   4. 隔离性   自定义链, 不影响系统其他规则
#   5. 可观测   日志轮转 / 健康检查 / 诊断
#   6. 自愈     systemd timer 定期 reconcile
#===============================================================================

set -uo pipefail

readonly SCRIPT_VERSION="7.0.0"

#-------------------------------------------------------------------------------
# 路径与常量
#-------------------------------------------------------------------------------
readonly CONFIG_DIR="/etc/wireguard"
readonly CLIENT_DIR="${CONFIG_DIR}/clients"
readonly STATE_DIR="/var/lib/wireguard-subnet"
readonly LOG_FILE="/var/log/wireguard-subnet.log"
readonly LOCK_FILE="/var/lock/wireguard-subnet.lock"
readonly IPTABLES_RULES="/etc/iptables/rules.v4"

readonly PUBLIC_IP_FILE="${CONFIG_DIR}/public_ips.txt"
readonly USED_IP_FILE="${CONFIG_DIR}/used_ips.txt"

readonly CHAIN_SNAT="WG_SNAT"
readonly CHAIN_DNAT="WG_DNAT"
readonly CHAIN_FORWARD="WG_FORWARD"

readonly SVC_NAME="wg-subnet-reconcile"
readonly SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
readonly TIMER_FILE="/etc/systemd/system/${SVC_NAME}.timer"
readonly RECONCILE_BIN="/usr/local/bin/wg-subnet-reconcile"

readonly LOG_MAX_BYTES=$((5 * 1024 * 1024))
readonly LOG_KEEP=3

# 终端颜色（非 tty 时禁用）
if [ -t 1 ]; then
    C_RED=$'\033[0;31m'; C_YEL=$'\033[0;33m'
    C_GRN=$'\033[0;32m'; C_BLU=$'\033[0;34m'; C_RST=$'\033[0m'
else
    C_RED= C_YEL= C_GRN= C_BLU= C_RST=
fi

#-------------------------------------------------------------------------------
# 日志（自带轮转）
#-------------------------------------------------------------------------------
_rotate_log() {
    [ -f "$LOG_FILE" ] || return 0
    local size
    size=$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)
    [ "$size" -lt "$LOG_MAX_BYTES" ] && return 0

    local i
    for ((i = LOG_KEEP - 1; i >= 1; i--)); do
        [ -f "${LOG_FILE}.${i}" ] && mv -f "${LOG_FILE}.${i}" "${LOG_FILE}.$((i + 1))" 2>/dev/null
    done
    mv -f "$LOG_FILE" "${LOG_FILE}.1" 2>/dev/null
    : > "$LOG_FILE"
}

_log() {
    local level="$1"; shift
    local ts; ts=$(date '+%Y-%m-%d %H:%M:%S')
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null
    _rotate_log
    printf '%s [%s] %s\n' "$ts" "$level" "$*" >> "$LOG_FILE" 2>/dev/null || true

    case "$level" in
        ERROR) printf '%s错误:%s %s\n' "$C_RED" "$C_RST" "$*" >&2 ;;
        WARN)  printf '%s警告:%s %s\n' "$C_YEL" "$C_RST" "$*" >&2 ;;
        INFO)  printf '%s\n' "$*" ;;
        OK)    printf '%s✓%s %s\n' "$C_GRN" "$C_RST" "$*" ;;
        DEBUG) [ "${WG_DEBUG:-0}" = "1" ] && printf '[DEBUG] %s\n' "$*" >&2 ;;
    esac
    return 0
}

info()  { _log INFO  "$@"; }
ok()    { _log OK    "$@"; }
warn()  { _log WARN  "$@"; }
err()   { _log ERROR "$@"; }
debug() { _log DEBUG "$@"; }
die()   { err "$@"; exit 1; }

#-------------------------------------------------------------------------------
# 锁与原子写
#-------------------------------------------------------------------------------
_lock_fd=9
acquire_lock() {
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null
    eval "exec ${_lock_fd}>\"$LOCK_FILE\""
    if ! flock -n "$_lock_fd"; then
        err "另一个实例正在运行，稍后重试"
        exit 1
    fi
}

# 原子写入 stdin → target
atomic_write_stdin() {
    local target="$1" tmp
    mkdir -p "$(dirname "$target")" 2>/dev/null
    tmp=$(mktemp "${target}.XXXXXX") || return 1
    if cat > "$tmp"; then
        chmod --reference="$target" "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$target"
    else
        rm -f "$tmp"; return 1
    fi
}

atomic_write_str() {
    local target="$1" content="$2"
    printf '%s\n' "$content" | atomic_write_stdin "$target"
}

# 原子 jq 更新: atomic_jq <file> <jq-args...>
atomic_jq() {
    local file="$1"; shift
    local tmp; tmp=$(mktemp "${file}.XXXXXX") || return 1
    if jq "$@" "$file" > "$tmp" 2>/dev/null; then
        chmod --reference="$file" "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$file"
    else
        rm -f "$tmp"; return 1
    fi
}

#-------------------------------------------------------------------------------
# 输入校验
#-------------------------------------------------------------------------------
validate_iface() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9]{1,15}$ ]] || { err "接口名无效（1-15 位字母数字）"; return 1; }
}

validate_ip() {
    local ip="${1:-}" IFS=. a b c d
    read -r a b c d <<< "$ip"
    [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ && "$c" =~ ^[0-9]+$ && "$d" =~ ^[0-9]+$ ]] || {
        err "IP 格式无效: $ip"; return 1
    }
    ((a <= 255 && b <= 255 && c <= 255 && d <= 255)) || { err "IP 超出范围: $ip"; return 1; }
}

validate_subnet() {
    local cidr="${1:-}"
    [[ "$cidr" == */* ]] || { err "子网需带掩码: $cidr"; return 1; }
    local ip="${cidr%/*}" mask="${cidr#*/}"
    validate_ip "$ip" || return 1
    [[ "$mask" =~ ^[0-9]+$ ]] && ((mask >= 0 && mask <= 32)) || { err "掩码无效"; return 1; }
}

validate_port() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && ((1 <= $1 && $1 <= 65535)) || { err "端口无效"; return 1; }
}

#-------------------------------------------------------------------------------
# 网络工具
#-------------------------------------------------------------------------------
get_wan_iface() {
    ip -4 route show default 2>/dev/null | awk '/^default/ {print $5; exit}'
}

iface_exists() { ip link show "$1" >/dev/null 2>&1; }
conf_exists()   { [ -f "${CONFIG_DIR}/$1.conf" ]; }
mapping_file()  { printf '%s/route_mappings_%s.json\n' "$CONFIG_DIR" "$1"; }

list_wg_interfaces() {
    local f
    for f in "$CONFIG_DIR"/*.conf; do
        [ -f "$f" ] || continue
        basename "$f" .conf
    done
}

#-------------------------------------------------------------------------------
# 依赖检查
#-------------------------------------------------------------------------------
check_dependencies() {
    local deps=(wg wg-quick iptables jq qrencode curl ip flock)
    local miss=() d
    for d in "${deps[@]}"; do
        command -v "$d" >/dev/null 2>&1 || miss+=("$d")
    done
    if [ ${#miss[@]} -gt 0 ]; then
        warn "缺少依赖: ${miss[*]}"
        return 1
    fi
    return 0
}

#-------------------------------------------------------------------------------
# iptables 原语（全部幂等）
#-------------------------------------------------------------------------------
ensure_chains() {
    iptables -t nat -N "$CHAIN_SNAT"  2>/dev/null || true
    iptables -t nat -N "$CHAIN_DNAT"  2>/dev/null || true
    iptables         -N "$CHAIN_FORWARD" 2>/dev/null || true

    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || \
        iptables -t nat -A POSTROUTING -j "$CHAIN_SNAT"
    iptables -t nat -C PREROUTING  -j "$CHAIN_DNAT" 2>/dev/null || \
        iptables -t nat -A PREROUTING  -j "$CHAIN_DNAT"
    iptables         -C FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || \
        iptables         -A FORWARD    -j "$CHAIN_FORWARD"
}

flush_wg_chains() {
    iptables -t nat -F "$CHAIN_SNAT"  2>/dev/null || true
    iptables -t nat -F "$CHAIN_DNAT"  2>/dev/null || true
    iptables         -F "$CHAIN_FORWARD" 2>/dev/null || true
}

_add_snat() {
    local dip="$1" pub="$2" wan="$3"
    [ -n "$wan" ] || return 1
    local r=(-s "$dip" -o "$wan" -j SNAT --to-source "$pub")
    iptables -t nat -C "$CHAIN_SNAT" "${r[@]}" 2>/dev/null && return 0
    iptables -t nat -A "$CHAIN_SNAT" "${r[@]}" || return 1
    debug "SNAT + $dip => $pub via $wan"
}

_del_snat() {
    local dip="$1" pub="$2" wan="$3"
    [ -n "$wan" ] || return 1
    local r=(-s "$dip" -o "$wan" -j SNAT --to-source "$pub")
    iptables -t nat -C "$CHAIN_SNAT" "${r[@]}" 2>/dev/null || return 1
    iptables -t nat -D "$CHAIN_SNAT" "${r[@]}" 2>/dev/null
}

_add_dnat() {
    local pub="$1" dip="$2" wan="$3"
    [ -n "$wan" ] || return 1
    local r=(-i "$wan" -d "$pub" -j DNAT --to-destination "$dip")
    iptables -t nat -C "$CHAIN_DNAT" "${r[@]}" 2>/dev/null && return 0
    iptables -t nat -A "$CHAIN_DNAT" "${r[@]}" || return 1
    debug "DNAT + $pub => $dip via $wan"
}

_del_dnat() {
    local pub="$1" dip="$2" wan="$3"
    [ -n "$wan" ] || return 1
    local r=(-i "$wan" -d "$pub" -j DNAT --to-destination "$dip")
    iptables -t nat -C "$CHAIN_DNAT" "${r[@]}" 2>/dev/null || return 1
    iptables -t nat -D "$CHAIN_DNAT" "${r[@]}" 2>/dev/null
}

_add_forward() {
    local wg="$1" wan="$2"
    [ -n "$wan" ] || return 1
    iptables -C "$CHAIN_FORWARD" -i "$wg" -o "$wan" -j ACCEPT 2>/dev/null || \
        iptables -A "$CHAIN_FORWARD" -i "$wg" -o "$wan" -j ACCEPT
    iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j ACCEPT 2>/dev/null || \
        iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j ACCEPT
}

_del_forward() {
    local wg="$1" wan="$2"
    [ -n "$wan" ] || return 0
    iptables -D "$CHAIN_FORWARD" -i "$wg" -o "$wan" -j ACCEPT 2>/dev/null || true
    iptables -D "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j ACCEPT 2>/dev/null || true
}

save_rules() {
    mkdir -p "$(dirname "$IPTABLES_RULES")"
    iptables-save > "$IPTABLES_RULES" 2>/dev/null || true
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
}

#-------------------------------------------------------------------------------
# ★ reconcile ★  从 JSON 状态完全重建 iptables
# 这是长期稳定运行的核心: 无论规则被谁破坏, 都能自动恢复
#-------------------------------------------------------------------------------
reconcile() {
    local quiet="${1:-0}"
    [ "$quiet" = "1" ] || info "开始 reconcile..."

    # 依赖检查
    command -v iptables >/dev/null 2>&1 || { err "iptables 未安装"; return 1; }
    command -v jq       >/dev/null 2>&1 || { err "jq 未安装";       return 1; }

    # 1. 确保自定义链
    ensure_chains

    # 2. 清空自定义链（从头重建）
    flush_wg_chains

    # 3. WAN 接口
    local wan
    wan=$(get_wan_iface)
    if [ -z "$wan" ]; then
        warn "未找到默认 WAN 接口，仅重建链结构"
        save_rules
        return 0
    fi

    # 4. 从状态重建
    local mf iface count=0
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || continue

        _add_forward "$iface" "$wan"

        # 用 \t 分隔, 避免 IP 中空格问题
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || continue
            _add_snat "$dip" "$pub" "$wan"
            _add_dnat "$pub" "$dip" "$wan"
            count=$((count + 1))
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
    done

    # 5. 保存
    save_rules
    mkdir -p "$STATE_DIR"
    date +%s > "${STATE_DIR}/last_reconcile"

    [ "$quiet" = "1" ] || ok "reconcile 完成: ${count} 条映射"
    return 0
}

#-------------------------------------------------------------------------------
# 公网 IP 检测（仅在文件缺失时使用）
#-------------------------------------------------------------------------------
detect_public_ips() {
    info "自动检测公网 IP..."
    local cands=()
    [ -n "${PUBLIC_IP:-}" ] && cands+=("$PUBLIC_IP")

    local x
    x=$(curl -s --connect-timeout 2 \
        http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)
    [ -n "$x" ] && cands+=("$x")

    x=$(curl -s --connect-timeout 3 https://api.ipify.org 2>/dev/null || true)
    [ -n "$x" ] && cands+=("$x")

    local ip
    while IFS= read -r ip; do
        local IFS=. a b c d
        read -r a b c d <<< "$ip"
        local p=false
        [[ $a -eq 10 ]] && p=true
        [[ $a -eq 172 && $b -ge 16 && $b -le 31 ]] && p=true
        [[ $a -eq 192 && $b -eq 168 ]] && p=true
        [[ $a -eq 127 ]] && p=true
        [[ $a -eq 169 && $b -eq 254 ]] && p=true
        $p || cands+=("$ip")
    done < <(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    # 过滤 + 去重
    {
        local c
        for c in "${cands[@]:-}"; do
            [[ "$c" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && echo "$c"
        done
    } | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE"

    [ -s "$PUBLIC_IP_FILE" ] || { err "未检测到公网 IP，请手动写入 $PUBLIC_IP_FILE"; return 1; }

    ok "公网 IP:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 资源初始化
#-------------------------------------------------------------------------------
init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR" /etc/iptables
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    [ -f "$USED_IP_FILE"   ] || : > "$USED_IP_FILE"

    ensure_chains
}

#-------------------------------------------------------------------------------
# IPAM
#-------------------------------------------------------------------------------
# 保留 PUBLIC_IP_FILE 第一行为服务器自身使用
_list_available_public_ips() {
    local first
    first=$(head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null || echo "")

    if [ -n "$first" ]; then
        comm -23 \
            <(grep -vx "$first" "$PUBLIC_IP_FILE" | sort -u) \
            <(sort -u "$USED_IP_FILE" 2>/dev/null)
    else
        comm -23 \
            <(sort -u "$PUBLIC_IP_FILE") \
            <(sort -u "$USED_IP_FILE" 2>/dev/null)
    fi
}

allocate_public_ips() {
    local n="$1"
    local pool=()
    mapfile -t pool < <(_list_available_public_ips)

    if [ ${#pool[@]} -lt "$n" ]; then
        err "公网 IP 不足（需要 $n，可用 ${#pool[@]}）"
        return 1
    fi

    local picked=()
    mapfile -t picked < <(printf '%s\n' "${pool[@]}" | shuf -n "$n")

    # 追加 + 去重排序，保持 comm 输入有序
    {
        sort -u "$USED_IP_FILE" 2>/dev/null
        printf '%s\n' "${picked[@]}"
    } | sort -u | atomic_write_stdin "$USED_IP_FILE"

    printf '%s\n' "${picked[@]}"
}

release_public_ip() {
    local ip="$1"
    [ -f "$USED_IP_FILE" ] || return 0
    grep -vx "$ip" "$USED_IP_FILE" | sort -u | atomic_write_stdin "$USED_IP_FILE"
}

show_remaining_public_ips() {
    local pool=()
    mapfile -t pool < <(_list_available_public_ips)
    info "剩余可用公网 IP: ${#pool[@]}"
    local first
    first=$(head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null || echo "")
    [ -n "$first" ] && info "保留公网 IP: $first"
}

#-------------------------------------------------------------------------------
# 接口操作
#-------------------------------------------------------------------------------
select_interface() {
    local arr=()
    mapfile -t arr < <(list_wg_interfaces)
    if [ ${#arr[@]} -eq 0 ]; then
        warn "没有可用的 WireGuard 接口"
        return 1
    fi

    local i
    for i in "${!arr[@]}"; do
        printf '  %d) %s\n' "$((i + 1))" "${arr[$i]}" >&2
    done
    printf '  0) 返回\n' >&2

    local choice
    read -rp "选择接口 [1-${#arr[@]}]: " choice

    if [ "$choice" = "0" ]; then
        return 2
    fi
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || \
       [ "$choice" -lt 1 ] || [ "$choice" -gt ${#arr[@]} ]; then
        err "无效选择"; return 1
    fi

    printf '%s' "${arr[$((choice - 1))]}"
}

start_interface() {
    local iface="$1"
    systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true

    if systemctl start "wg-quick@${iface}" 2>/dev/null; then
        local i
        for i in 1 2 3 4 5; do
            systemctl is-active "wg-quick@${iface}" >/dev/null 2>&1 && return 0
            sleep 1
        done
    fi

    warn "systemctl 启动失败，尝试 wg-quick up"
    wg-quick up "$iface" >/dev/null 2>&1 && {
        systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true
        return 0
    }

    return 1
}

create_interface() {
    init_resources || return 1
    info "创建 WireGuard 接口"

    local iface
    read -rp "接口名（如 wg1）: " iface
    validate_iface "$iface" || return 1
    conf_exists "$iface" && { err "接口 $iface 已存在"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP（如 10.11.0.1）: " server_ip
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"

    local port priv pub
    port=$(shuf -i 51620-52000 -n 1)
    priv=$(wg genkey)
    pub=$(echo "$priv" | wg pubkey)

    cat > "${CONFIG_DIR}/${iface}.conf" <<EOF
[Interface]
Address = ${server_ip}
PrivateKey = ${priv}
ListenPort = ${port}
SaveConfig = false
MTU = 1420
EOF
    chmod 600 "${CONFIG_DIR}/${iface}.conf"

    if ! start_interface "$iface"; then
        rm -f "${CONFIG_DIR}/${iface}.conf"
        err "接口启动失败"; return 1
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    # 放行 UDP
    iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
        iptables -A INPUT -p udp --dport "$port" -j ACCEPT

    # FORWARD（通过 reconcile 统一管理）
    reconcile 1

    ok "接口 $iface 创建成功（公钥: ${pub:0:20}...）"
    info "监听端口: $port"
}

restart_interface() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "配置不存在"; return 1; }

    info "重启接口 $iface..."
    systemctl stop "wg-quick@${iface}" 2>/dev/null || true
    sleep 1
    iface_exists "$iface" && ip link delete "$iface" 2>/dev/null || true

    wg-quick strip "$iface" >/dev/null 2>&1 || { err "配置语法错误"; return 1; }

    start_interface "$iface" || { err "启动失败"; return 1; }
    reconcile 1
    ok "接口 $iface 已重启"
}

delete_interface() {
    local iface; iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    local wan; wan=$(get_wan_iface)
    local mf; mf=$(mapping_file "$iface")

    # 清理下游映射
    if [ -f "$mf" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            _del_snat "$dip" "$pub" "$wan"
            _del_dnat "$pub" "$dip" "$wan"
            release_public_ip "$pub"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        rm -f "$mf"
    fi

    _del_forward "$iface" "$wan"

    systemctl stop "wg-quick@${iface}" 2>/dev/null || true
    systemctl disable "wg-quick@${iface}" 2>/dev/null || true
    iface_exists "$iface" && ip link delete "$iface" 2>/dev/null || true

    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"

    save_rules
    ok "接口 $iface 已删除"
}

#-------------------------------------------------------------------------------
# 客户端
#-------------------------------------------------------------------------------
add_client() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local name
    read -rp "客户端名（如 office-router）: " name
    [[ "$name" =~ [/\\] ]] && { err "名称含非法字符"; return 1; }

    local subnet
    read -rp "客户端路由子网（如 192.168.88.0/24）: " subnet
    validate_subnet "$subnet" || return 1

    local cpriv cpub spub
    cpriv=$(wg genkey)
    cpub=$(echo "$cpriv" | wg pubkey)
    spub=$(wg show "$iface" public-key)

    # 收集已用隧道 IP
    local used=()
    while IFS= read -r ip; do used+=("$ip"); done < <(
        {
            awk -F'=' '/^Address/ {gsub(/ /,"",$2); split($2,a,"/"); print a[1]}' \
                "${CONFIG_DIR}/${iface}.conf"
            awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
                tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || true
        } | sort -u
    )

    local subnet_base
    subnet_base=$(awk -F'=' '/^Address/ {gsub(/ /,"",$2); print $2}' \
        "${CONFIG_DIR}/${iface}.conf" | head -1 | cut -d/ -f1 | sed 's/\.[0-9]*$//')

    local ip="" i
    for i in $(seq 2 254); do
        local c="${subnet_base}.$i"
        printf '%s\n' "${used[@]:-}" | grep -qx "$c" || { ip="$c"; break; }
    done
    [ -n "$ip" ] || { err "无可用隧道 IP"; return 1; }

    # 服务端加 Peer
    cat >> "${CONFIG_DIR}/${iface}.conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${subnet}, ${ip}/32
EOF

    # 生成客户端配置
    local port spip
    port=$(awk -F'=' '/^ListenPort/ {gsub(/ /,"",$2); print $2}' \
        "${CONFIG_DIR}/${iface}.conf" | head -1)
    spip=$(head -n 1 "$PUBLIC_IP_FILE")

    mkdir -p "${CLIENT_DIR}/${iface}"
    local cfile="${CLIENT_DIR}/${iface}/${name}.conf"
    cat > "$cfile" <<EOF
[Interface]
PrivateKey = ${cpriv}
Address = ${ip}/24
DNS = 8.8.8.8, 8.8.4.4, 1.1.1.1

[Peer]
PublicKey = ${spub}
Endpoint = ${spip}:${port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    chmod 600 "$cfile"

    qrencode -t ansiutf8 < "$cfile"
    wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || true

    ok "客户端 $name 已添加"
    info "  隧道 IP: $ip"
    info "  子网: $subnet"
    info "  端点: ${spip}:${port}"
}

#-------------------------------------------------------------------------------
# 下游设备（SNAT + DNAT）
#-------------------------------------------------------------------------------
add_downstream() {
    init_resources || return 1

    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口"; return 1; }

    # 可选子网
    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | sort -u
    )

    local subnet=""
    if [ ${#subnets[@]} -gt 0 ]; then
        info "已检测到子网:"
        local i
        for i in "${!subnets[@]}"; do
            info "  $((i + 1))) ${subnets[$i]}"
        done
        info "  0) 输入新子网"
        local c
        read -rp "选择: " c
        if [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -ge 1 ] && [ "$c" -le ${#subnets[@]} ]; then
            subnet="${subnets[$((c - 1))]}"
        else
            read -rp "输入子网: " subnet
        fi
    else
        read -rp "输入子网: " subnet
    fi

    validate_subnet "$subnet" || return 1
    [ "${subnet#*/}" -eq 24 ] || { err "仅支持 /24"; return 1; }

    local count
    read -rp "分配公网 IP 数量: " count
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || { err "数量无效"; return 1; }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    # 已用下游 IP
    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf" 2>/dev/null)

    local base
    base=$(echo "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=() i
    for i in $(seq 2 254); do
        local c="${base}${i}"
        printf '%s\n' "${used_down[@]:-}" | grep -qx "$c" || {
            avail+=("$c")
            [ ${#avail[@]} -ge "$count" ] && break
        }
    done
    [ ${#avail[@]} -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    # 分配公网 IP
    local pubs=()
    mapfile -t pubs < <(allocate_public_ips "$count") || return 1

    # 写规则 + 映射
    for i in $(seq 0 $((count - 1))); do
        local dip="${avail[$i]}"
        local pub="${pubs[$i]}"

        _add_snat "$dip" "$pub" "$wan"
        _add_dnat "$pub" "$dip" "$wan"

        if ! atomic_jq "$mf" --arg k "$dip" --arg v "$pub" '. + { ($k): $v }'; then
            err "映射写入失败: $dip"; return 1
        fi
    done

    # FORWARD
    _add_forward "$iface" "$wan"
    save_rules

    # 触发 syncconf 保证 Peer 生效
    wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || true

    ok "下游设备添加完成"
    info "  接口: $iface"
    info "  WAN: $wan"
    info "  子网: $subnet"
    info "  公网 IP: ${pubs[*]}"
    info "  内网 IP: ${avail[*]}"
    show_remaining_public_ips
}

delete_downstream() {
    local iface; iface=$(select_interface) || return $?
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || { err "映射文件不存在"; return 1; }

    local wan; wan=$(get_wan_iface)

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf" 2>/dev/null || true

    local target
    read -rp "输入内网 IP（或 all 删除全部）: " target

    if [ "$target" = "all" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            _del_snat "$dip" "$pub" "$wan"
            _del_dnat "$pub" "$dip" "$wan"
            release_public_ip "$pub"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        atomic_write_str "$mf" "{}"
        ok "所有下游已删除"
    else
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf")
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }

        _del_snat "$target" "$pub" "$wan"
        _del_dnat "$pub" "$target" "$wan"
        release_public_ip "$pub"
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])'
        ok "已删除: $target => $pub"
    fi

    save_rules
    show_remaining_public_ips
}

#-------------------------------------------------------------------------------
# 状态与诊断
#-------------------------------------------------------------------------------
show_mappings() {
    info "路由映射状态:"
    local f found=false
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        local iface cnt
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        cnt=$(jq 'length' "$f" 2>/dev/null || echo 0)
        [ "$cnt" -gt 0 ] || continue
        found=true
        info "  接口 $iface:"
        jq -r 'to_entries[] | "    \(.key) => \(.value)"' "$f" 2>/dev/null
    done
    $found || info "  无映射记录"
}

show_interface_status() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }
    iface_exists "$iface" || { err "接口未运行"; return 1; }

    printf '\n===== %s =====\n' "$iface"
    printf '状态: %s\n' "$(ip link show "$iface" | grep -o "state [A-Z]*" | cut -d' ' -f2)"
    printf '地址: %s\n' "$(ip addr show "$iface" | awk '/inet /{print $2; exit}')"
    printf 'MTU : %s\n\n' "$(ip link show "$iface" | grep -o "mtu [0-9]*" | cut -d' ' -f2)"

    wg show "$iface"

    printf '\n下游映射:\n'
    local mf; mf=$(mapping_file "$iface")
    if [ -f "$mf" ]; then
        jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf" 2>/dev/null
    else
        echo "  无"
    fi

    printf '\n服务: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '上次 reconcile: %s\n' \
        "$(stat -c '%y' "${STATE_DIR}/last_reconcile" 2>/dev/null || echo 从未)"
}

show_firewall_status() {
    printf '\n===== 防火墙状态 =====\n'
    printf '自定义链: %s / %s / %s\n\n' "$CHAIN_SNAT" "$CHAIN_DNAT" "$CHAIN_FORWARD"

    printf 'SNAT:\n'; iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | sed 's/^/  /'
    printf '\nDNAT:\n'; iptables -t nat -S "$CHAIN_DNAT" 2>/dev/null | sed 's/^/  /'
    printf '\nFORWARD:\n'; iptables -S "$CHAIN_FORWARD" 2>/dev/null | sed 's/^/  /'

    printf '\nconntrack: %s\n' \
        "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check() {
    printf '\n===== 健康检查 =====\n'
    local issues=0

    # 1. 链存在
    iptables -t nat -L "$CHAIN_SNAT" >/dev/null 2>&1 || { warn "链 $CHAIN_SNAT 缺失"; ((issues++)); }
    iptables -t nat -L "$CHAIN_DNAT" >/dev/null 2>&1 || { warn "链 $CHAIN_DNAT 缺失"; ((issues++)); }
    iptables -L "$CHAIN_FORWARD" >/dev/null 2>&1 || { warn "链 $CHAIN_FORWARD 缺失"; ((issues++)); }

    # 2. 挂载点
    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || { warn "POSTROUTING 未挂载"; ((issues++)); }
    iptables -t nat -C PREROUTING -j "$CHAIN_DNAT" 2>/dev/null || { warn "PREROUTING 未挂载"; ((issues++)); }
    iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null || { warn "FORWARD 未挂载"; ((issues++)); }

    # 3. 映射与实际规则一致性
    local wan; wan=$(get_wan_iface)
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        local iface
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || { warn "接口 $iface 有映射但配置缺失"; ((issues++)); continue; }

        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            iptables -t nat -C "$CHAIN_SNAT" -s "$dip" -o "$wan" \
                -j SNAT --to-source "$pub" 2>/dev/null || {
                warn "缺少 SNAT: $dip => $pub"
                ((issues++))
            }
            iptables -t nat -C "$CHAIN_DNAT" -i "$wan" -d "$pub" \
                -j DNAT --to-destination "$dip" 2>/dev/null || {
                warn "缺少 DNAT: $pub => $dip"
                ((issues++))
            }
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
    done

    # 4. 内核转发
    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"
        ((issues++))
    }

    if [ "$issues" -eq 0 ]; then
        ok "健康检查通过"
        return 0
    fi

    warn "发现 $issues 个问题，建议执行 reconcile"
    return 1
}

diagnose() {
    local iface; iface=$(select_interface) || return $?

    printf '\n=== 诊断: %s ===\n' "$iface"
    printf '1) 配置文件: '
    if conf_exists "$iface"; then
        echo -n "存在, "
        wg-quick strip "$iface" >/dev/null 2>&1 && echo "语法正确" || echo "语法错误"
    else
        echo "不存在"
    fi

    printf '2) 服务状态: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '3) 接口: %s\n' "$(iface_exists "$iface" && echo 存在 || echo 不存在)"
    printf '4) 内核模块: %s\n' \
        "$(lsmod | grep -q wireguard && echo 已加载 || echo 未加载)"
    printf '5) WAN 接口: %s\n' "$(get_wan_iface)"
    printf '6) 链计数: SNAT=%s DNAT=%s FWD=%s\n' \
        "$(iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | grep -c '^-A')" \
        "$(iptables -t nat -S "$CHAIN_DNAT" 2>/dev/null | grep -c '^-A')" \
        "$(iptables -S "$CHAIN_FORWARD" 2>/dev/null | grep -c '^-A')"
}

#-------------------------------------------------------------------------------
# 依赖安装与系统优化
#-------------------------------------------------------------------------------
install_dependencies() {
    info "安装依赖..."
    export DEBIAN_FRONTEND=noninteractive

    [ -f /etc/os-release ] || { err "无法识别系统"; return 1; }
    . /etc/os-release
    local OS="${ID:-}" VER="${VERSION_ID:-}"

    apt-get update >/dev/null 2>&1 || { err "apt update 失败"; return 1; }

    printf '%s\n' \
        "iptables-persistent iptables-persistent/autosave_v4 boolean true" \
        "iptables-persistent iptables-persistent/autosave_v6 boolean true" | \
        debconf-set-selections 2>/dev/null || true

    apt-get install -y --no-install-recommends \
        iptables iptables-persistent netfilter-persistent \
        qrencode curl jq cron iputils-ping iftop irqbalance \
        >/dev/null 2>&1 || true

    case "$OS" in
        debian)
            if [[ "$VER" == "10" || "$VER" == "11" ]]; then
                echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" \
                    > /etc/apt/sources.list.d/backports.list
                apt-get update >/dev/null 2>&1
                apt-get install -y -t "${VERSION_CODENAME}-backports" wireguard-tools >/dev/null 2>&1 || true
            else
                apt-get install -y wireguard-tools >/dev/null 2>&1 || true
            fi
            ;;
        ubuntu)
            apt-get install -y software-properties-common >/dev/null 2>&1 || true
            add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1 || true
            apt-get update >/dev/null 2>&1
            apt-get install -y wireguard-tools >/dev/null 2>&1 || true
            ;;
        *)
            err "不支持的系统: $OS"
            return 1
            ;;
    esac

    systemctl enable netfilter-persistent >/dev/null 2>&1 || true
    systemctl start  netfilter-persistent >/dev/null 2>&1 || true
    systemctl enable cron >/dev/null 2>&1 || true
    systemctl start  cron >/dev/null 2>&1 || true

    optimize_system
    install_persistence_service

    ok "依赖安装完成"
}

optimize_system() {
    info "系统优化..."

    # 内核参数（追加，不覆盖已有）
    local params=(
        "net.ipv4.ip_forward=1"
        "net.core.default_qdisc=fq"
        "net.ipv4.tcp_congestion_control=bbr"
        "net.core.netdev_max_backlog = 16384"
        "net.core.somaxconn = 8192"
        "net.ipv4.tcp_rmem = 4096 87380 134217728"
        "net.ipv4.tcp_wmem = 4096 65536 134217728"
        "net.ipv4.tcp_tw_reuse = 1"
        "net.ipv4.tcp_fin_timeout = 30"
        "net.netfilter.nf_conntrack_max = 1048576"
    )

    # 幂等: 只追加未存在的键值对
    local p
    for p in "${params[@]}"; do
        grep -qxF "$p" /etc/sysctl.conf 2>/dev/null || echo "$p" >> /etc/sysctl.conf
    done

    # 加载 BBR
    modprobe tcp_bbr 2>/dev/null || true
    sysctl -p >/dev/null 2>&1 || true

    # irqbalance
    if command -v irqbalance >/dev/null 2>&1; then
        cat > /etc/default/irqbalance <<'EOF'
ENABLED="1"
ONESHOT="0"
IRQBALANCE_ARGS="--hintpolicy=exact --powerthresh=10 --deepestcache=1"
EOF
        systemctl enable irqbalance >/dev/null 2>&1 || true
        systemctl restart irqbalance >/dev/null 2>&1 || true
    fi

    ok "系统优化完成"
}

#-------------------------------------------------------------------------------
# systemd 自愈（替代 cron 抢修）
#-------------------------------------------------------------------------------
install_persistence_service() {
    info "安装自愈服务..."

    # 主命令包装: 调用 wg-subnet --reconcile
    cat > "$RECONCILE_BIN" <<EOF
#!/bin/bash
exec /usr/local/bin/wg-subnet --reconcile
EOF
    chmod 755 "$RECONCILE_BIN"

    # service (oneshot)
    cat > "$SVC_FILE" <<EOF
[Unit]
Description=WireGuard Subnet reconcile (self-heal iptables rules)
Documentation=file:/usr/local/bin/wg-subnet
After=network-online.target wg-quick.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${RECONCILE_BIN}
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

    # timer (每 15 分钟 + 启动后 2 分钟)
    cat > "$TIMER_FILE" <<EOF
[Unit]
Description=Run WireGuard Subnet reconcile periodically

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
AccuracySec=30s
Persistent=true
Unit=${SVC_NAME}.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl restart "$SVC_NAME.timer" >/dev/null 2>&1 || true

    # 立即执行一次
    systemctl start "$SVC_NAME.service" >/dev/null 2>&1 || true

    ok "自愈服务已安装（每 15 分钟 reconcile）"
}

uninstall_persistence_service() {
    systemctl stop    "$SVC_NAME.timer"   2>/dev/null || true
    systemctl disable "$SVC_NAME.timer"   2>/dev/null || true
    systemctl stop    "$SVC_NAME.service" 2>/dev/null || true
    rm -f "$TIMER_FILE" "$SVC_FILE" "$RECONCILE_BIN"
    systemctl daemon-reload
    ok "自愈服务已移除"
}

#-------------------------------------------------------------------------------
# 完全卸载（只删本脚本管理的资源）
#-------------------------------------------------------------------------------
uninstall_all() {
    read -rp "确认完全卸载？将删除所有本脚本创建的接口和规则 (y/N) " c
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."

    # 只处理有映射文件的接口（表明是本脚本管理的）
    local wan f iface
    wan=$(get_wan_iface)

    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')

        info "处理接口 $iface..."
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            _del_snat "$dip" "$pub" "$wan"
            _del_dnat "$pub" "$dip" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)

        _del_forward "$iface" "$wan"

        systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
        systemctl disable "wg-quick@${iface}" 2>/dev/null || true
        iface_exists "$iface" && ip link delete "$iface" 2>/dev/null || true

        rm -f "${CONFIG_DIR}/${iface}.conf"
        rm -rf "${CLIENT_DIR}/${iface}"
        rm -f "$f"
    done

    # 卸载自愈服务
    uninstall_persistence_service

    # 移除自定义链
    iptables -t nat -D POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || true
    iptables -t nat -D PREROUTING  -j "$CHAIN_DNAT" 2>/dev/null || true
    iptables         -D FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || true

    iptables -t nat -F "$CHAIN_SNAT"  2>/dev/null || true
    iptables -t nat -X "$CHAIN_SNAT"  2>/dev/null || true
    iptables -t nat -F "$CHAIN_DNAT"  2>/dev/null || true
    iptables -t nat -X "$CHAIN_DNAT"  2>/dev/null || true
    iptables         -F "$CHAIN_FORWARD" 2>/dev/null || true
    iptables         -X "$CHAIN_FORWARD" 2>/dev/null || true

    # 状态文件
    rm -f "$PUBLIC_IP_FILE" "$USED_IP_FILE"
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true

    save_rules
    ok "卸载完成"
}

#-------------------------------------------------------------------------------
# 主菜单
#-------------------------------------------------------------------------------
main_menu() {
    while true; do
        printf '\n%s===== WireGuard Subnet v%s =====%s\n' \
            "$C_BLU" "$SCRIPT_VERSION" "$C_RST"
        printf 'WAN: %s | 内核: %s\n' \
            "$(get_wan_iface)" "$(uname -r)"
        cat <<'EOF'
 1) 安装依赖
 2) 创建 WireGuard 接口
 3) 添加路由型客户端
 4) 添加下游设备 (SNAT+DNAT)
 5) 删除下游设备
 6) 显示当前映射
 7) 显示接口状态
 8) 重启接口
 9) 删除接口
10) 重建所有规则 (reconcile)
11) 健康检查
12) 防火墙状态
13) 诊断接口
14) 安装/更新自愈服务
15) 移除自愈服务
16) 完全卸载
17) 退出
EOF
        local c
        read -rp "选择 [1-17]: " c
        case "$c" in
            1)  install_dependencies ;;
            2)  check_dependencies && create_interface ;;
            3)  check_dependencies && add_client ;;
            4)  check_dependencies && add_downstream ;;
            5)  check_dependencies && delete_downstream ;;
            6)  show_mappings ;;
            7)  check_dependencies && show_interface_status ;;
            8)  check_dependencies && restart_interface ;;
            9)  check_dependencies && delete_interface ;;
            10) check_dependencies && reconcile ;;
            11) check_dependencies && health_check ;;
            12) show_firewall_status ;;
            13) check_dependencies && diagnose ;;
            14) install_persistence_service ;;
            15) uninstall_persistence_service ;;
            16) check_dependencies && uninstall_all ;;
            17) info "再见"; exit 0 ;;
            *)  err "无效选择" ;;
        esac
    done
}

#-------------------------------------------------------------------------------
# 入口
#-------------------------------------------------------------------------------
usage() {
    cat <<EOF
用法: $0 [命令]

无参数        进入交互菜单
--reconcile   从 JSON 状态重建所有 iptables 规则（供 systemd 调用）
--health      健康检查
--version     显示版本
-h, --help    显示本帮助
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "需要 root 权限"

    case "${1:-}" in
        --reconcile) acquire_lock; reconcile 1; exit $? ;;
        --health)    health_check; exit $? ;;
        --version)   echo "$SCRIPT_VERSION"; exit 0 ;;
        -h|--help)   usage; exit 0 ;;
        "")          acquire_lock; main_menu ;;
        *)           usage; exit 1 ;;
    esac
}

main "$@"
