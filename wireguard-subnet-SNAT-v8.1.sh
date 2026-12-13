#!/bin/bash
#===============================================================================
# WireGuard Subnet SNAT v8.2.1 — Standard Routing + SNAT + Conntrack
#
# 状态模型:
#   /etc/wireguard/route_mappings_<iface>.json    ← 唯一真相源
#   /var/lib/wireguard-subnet/reserved_ip          ← 服务器自身 IP
#   iptables WG_* 链                               ← 从上两者派生, 随时可重建
#
# 操作原则:
#   1. 任何写操作在锁保护下进行
#   2. 任何状态变更先落磁盘 (原子), 再应用到运行态
#   3. 任何失败都回滚磁盘, 保持一致性
#   4. reconcile 从 JSON 完全重建 iptables, 是自愈核心
#
# v8.1 修复:
#   P0: 删除接口时清理 INPUT 端口规则
#   P0: 重启接口前先校验配置语法
#   P0: 添加客户端时校验接口公钥非空
#   P0: 添加客户端时检查同名文件
#   P1: 添加下游时检查 iptables 返回值并回滚
#   P1: 公网 IP 检测排除 CGNAT / 保留段
#   P1: 下游子网列表过滤 /32
#   P1: 移除废弃的 WireGuard PPA
#   P2: IFS 作用域修正, 无 WAN 时 reconcile 返回非零
#   P2: 拒绝 0.0.0.0/0 子网
#   P2: DEBUG 不再写入日志文件
#   P3: 端口冲突检测 / INPUT 限制 -i WAN / 客户端掩码派生 / 端点选择
#===============================================================================

set -uo pipefail

readonly SCRIPT_VERSION="8.2.1"

#-------------------------------------------------------------------------------
# 路径
#-------------------------------------------------------------------------------
readonly CONFIG_DIR="/etc/wireguard"
readonly CLIENT_DIR="${CONFIG_DIR}/clients"
readonly STATE_DIR="/var/lib/wireguard-subnet"
readonly LOG_FILE="/var/log/wireguard-subnet.log"
readonly LOCK_FILE="/var/lock/wireguard-subnet.lock"
readonly IPTABLES_RULES="/etc/iptables/rules.v4"

readonly PUBLIC_IP_FILE="${CONFIG_DIR}/public_ips.txt"
readonly RESERVED_IP_FILE="${STATE_DIR}/reserved_ip"

readonly CHAIN_SNAT="WG_SNAT"
readonly CHAIN_FORWARD="WG_FORWARD"

readonly SVC_NAME="wg-subnet-reconcile"
readonly SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
readonly TIMER_FILE="/etc/systemd/system/${SVC_NAME}.timer"
readonly SELF_INSTALL_PATH="/usr/local/bin/wg-subnet"

readonly LOG_MAX_BYTES=$((5 * 1024 * 1024))
readonly LOG_KEEP=3

readonly LOCK_TIMEOUT_INTERACTIVE=0
readonly LOCK_TIMEOUT_RECONCILE=30

#-------------------------------------------------------------------------------
# 颜色
#-------------------------------------------------------------------------------
if [ -t 1 ]; then
    C_RED=$'\033[0;31m'; C_YEL=$'\033[0;33m'
    C_GRN=$'\033[0;32m'; C_BLU=$'\033[0;34m'; C_DIM=$'\033[2m'
    C_RST=$'\033[0m'
else
    C_RED= C_YEL= C_GRN= C_BLU= C_DIM= C_RST=
fi

#-------------------------------------------------------------------------------
# 日志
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
    local ts
    ts=$(date '+%Y-%m-%d %H:%M:%S')

    # DEBUG 仅在 WG_DEBUG=1 时落盘, 避免日志膨胀
    if [ "$level" != "DEBUG" ] || [ "${WG_DEBUG:-0}" = "1" ]; then
        _rotate_log
        printf '%s [%s] %s\n' "$ts" "$level" "$*" >> "$LOG_FILE" 2>/dev/null || true
    fi

    case "$level" in
        ERROR) printf '%s错误:%s %s\n'      "$C_RED" "$C_RST" "$*" >&2 ;;
        WARN)  printf '%s警告:%s %s\n'      "$C_YEL" "$C_RST" "$*" >&2 ;;
        INFO)  printf '%s\n' "$*" ;;
        OK)    printf '%s✓%s %s\n'          "$C_GRN" "$C_RST" "$*" ;;
        DIM)   printf '%s%s%s\n'            "$C_DIM" "$*" "$C_RST" ;;
        DEBUG) [ "${WG_DEBUG:-0}" = "1" ] && printf '[DEBUG] %s\n' "$*" >&2 ;;
    esac
    return 0
}

info()  { _log INFO  "$@"; }
ok()    { _log OK    "$@"; }
warn()  { _log WARN  "$@"; }
err()   { _log ERROR "$@"; }
dim()   { _log DIM   "$@"; }
debug() { _log DEBUG "$@"; }
die()   { err "$@"; exit 1; }

#-------------------------------------------------------------------------------
# 锁
#-------------------------------------------------------------------------------
with_lock() {
    local timeout="$1"; shift
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null
    touch "$LOCK_FILE" 2>/dev/null
    chmod 600 "$LOCK_FILE" 2>/dev/null || true

    if [ "$timeout" = "0" ]; then
        (
            flock -n 9 || { err "另一个实例正在运行"; exit 75; }
            "$@"
        ) 9>"$LOCK_FILE"
    else
        (
            flock -w "$timeout" 9 || { err "获取锁超时 (${timeout}s)"; exit 75; }
            "$@"
        ) 9>"$LOCK_FILE"
    fi
}

#-------------------------------------------------------------------------------
# 原子写
#-------------------------------------------------------------------------------
atomic_write_stdin() {
    local target="$1"
    local tmp
    mkdir -p "$(dirname "$target")" 2>/dev/null || return 1
    tmp=$(mktemp "${target}.XXXXXX") || return 1
    if cat > "$tmp"; then
        chmod --reference="$target" "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$target"
    else
        rm -f "$tmp"; return 1
    fi
}

atomic_write_str() {
    printf '%s\n' "$2" | atomic_write_stdin "$1"
}

atomic_jq() {
    local file="$1"; shift
    local tmp
    tmp=$(mktemp "${file}.XXXXXX") || return 1
    if jq "$@" "$file" > "$tmp" 2>/dev/null; then
        chmod --reference="$file" "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$file"
    else
        rm -f "$tmp"; return 1
    fi
}

#-------------------------------------------------------------------------------
# 校验
#-------------------------------------------------------------------------------
validate_iface() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9]{1,15}$ ]] || {
        err "接口名无效 (1-15 位字母数字)"; return 1
    }
}

# 使用 IFS=. 作为 read 前缀, 避免污染函数作用域
validate_ip() {
    local ip="${1:-}"
    local a b c d
    IFS=. read -r a b c d <<< "$ip"

    [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ && \
       "$c" =~ ^[0-9]+$ && "$d" =~ ^[0-9]+$ ]] || {
        err "IP 格式无效: $ip"; return 1
    }
    ((a <= 255 && b <= 255 && c <= 255 && d <= 255)) || {
        err "IP 超出范围: $ip"; return 1
    }
    return 0
}

validate_subnet() {
    local cidr="${1:-}"
    [[ "$cidr" == */* ]] || { err "子网须带掩码: $cidr"; return 1; }
    local ip="${cidr%/*}"
    local mask="${cidr#*/}"
    validate_ip "$ip" || return 1
    [[ "$mask" =~ ^[0-9]+$ ]] && ((mask >= 0 && mask <= 32)) || {
        err "掩码无效: $mask"; return 1
    }
    # 拒绝 0.0.0.0/0 (会吞掉全部路由)
    [ "$ip" = "0.0.0.0" ] && [ "$mask" = "0" ] && {
        err "不允许 0.0.0.0/0"; return 1
    }
    return 0
}

validate_dns_servers() {
    local input="${1:-}" item
    local -a entries=() normalized=()
    [[ -n "$input" ]] || { err "DNS 服务器列表不能为空"; return 1; }
    IFS=',' read -r -a entries <<< "$input"
    (( ${#entries[@]} >= 1 && ${#entries[@]} <= 4 )) || {
        err "DNS 服务器数量必须为 1 至 4 个"
        return 1
    }
    for item in "${entries[@]}"; do
        item="${item//[[:space:]]/}"
        validate_ip "$item" || return 1
        [[ "$item" != "0.0.0.0" ]] || { err "DNS 服务器不能是 0.0.0.0"; return 1; }
        normalized+=("$item")
    done
    DNS_SERVERS_NORMALIZED=$(printf '%s, ' "${normalized[@]}")
    DNS_SERVERS_NORMALIZED="${DNS_SERVERS_NORMALIZED%, }"
}

validate_port() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && ((1 <= $1 && $1 <= 65535)) || {
        err "端口无效: ${1:-}"; return 1
    }
}

# 判断是否为非公网地址 (含 CGNAT / benchmark / multicast / reserved)
is_private_ip() {
    local ip="$1"
    local a b c d
    IFS=. read -r a b c d <<< "$ip"
    [[ "$a" =~ ^[0-9]+$ ]] || return 1

    [ "$a" -eq 0 ]   && return 0                      # 0.0.0.0/8
    [ "$a" -eq 10 ]  && return 0                      # 10/8
    [ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ] && return 0  # CGNAT
    [ "$a" -eq 127 ] && return 0                      # loopback
    [ "$a" -eq 169 ] && [ "$b" -eq 254 ] && return 0  # link-local
    [ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ] && return 0
    [ "$a" -eq 192 ] && [ "$b" -eq 168 ] && return 0
    [ "$a" -eq 198 ] && [ "$b" -ge 18 ] && [ "$b" -le 19 ] && return 0   # benchmark
    [ "$a" -ge 224 ] && return 0                      # multicast + reserved
    return 1
}

# Validate every pool entry before it can be reserved for per-device SNAT.
# Special-purpose and documentation ranges are conservatively rejected.
is_public_ipv4() {
    local ip="${1:-}" a b c d
    validate_ip "$ip" >/dev/null 2>&1 || return 1
    IFS=. read -r a b c d <<< "$ip"
    a=$((10#$a)); b=$((10#$b)); c=$((10#$c)); d=$((10#$d))

    # Only globally routable unicast addresses; reject special-use blocks.
    (( a != 0 && a != 10 && a != 127 && a < 224 )) || return 1
    (( a == 100 && b >= 64 && b <= 127 )) && return 1
    (( a == 169 && b == 254 )) && return 1
    (( a == 172 && b >= 16 && b <= 31 )) && return 1
    (( a == 192 && b == 168 )) && return 1
    (( a == 192 && b == 0 && (c == 0 || c == 2) )) && return 1
    (( a == 192 && b == 88 && c == 99 )) && return 1
    (( a == 198 && (b == 18 || b == 19) )) && return 1
    (( a == 198 && b == 51 && c == 100 )) && return 1
    (( a == 203 && b == 0 && c == 113 )) && return 1
    (( a == 255 && b == 255 && c == 255 && d == 255 )) && return 1
    return 0
}
validate_public_ip_pool() {
    local file="${1:-$PUBLIC_IP_FILE}" ip
    local -A seen=()
    [ -f "$file" ] || { err "公网 IP 池文件不存在: $file"; return 1; }
    while IFS= read -r ip || [ -n "$ip" ]; do
        [ -n "$ip" ] || continue
        is_public_ipv4 "$ip" || { err "公网 IP 池包含无效或非全球单播地址: $ip"; return 1; }
        [ -z "${seen[$ip]+x}" ] || { err "公网 IP 池存在重复地址: $ip"; return 1; }
        seen["$ip"]=1
    done < "$file"
    [ "${#seen[@]}" -gt 0 ] || { err "公网 IP 池为空"; return 1; }
}

validate_reserved_public_ip() {
    [ -f "$RESERVED_IP_FILE" ] || return 0
    local -a entries=()
    mapfile -t entries < "$RESERVED_IP_FILE"
    [ "${#entries[@]}" -eq 1 ] || { err "服务器保留公网 IP 文件必须且只能包含一个地址"; return 1; }
    is_public_ipv4 "${entries[0]}" || { err "服务器保留地址不是有效全球单播 IPv4"; return 1; }
    grep -qxF "${entries[0]}" "$PUBLIC_IP_FILE" || {
        err "服务器保留地址不在公网 IP 池中: ${entries[0]}"
        return 1
    }
}

#-------------------------------------------------------------------------------
# 网络辅助
#-------------------------------------------------------------------------------
get_wan_iface() {
    ip -4 route show default 2>/dev/null | awk '/^default/ {print $5; exit}'
}

iface_link_exists() { ip link show "$1" >/dev/null 2>&1; }
conf_exists()       { [ -f "${CONFIG_DIR}/$1.conf" ]; }
mapping_file()      { printf '%s/route_mappings_%s.json\n' "$CONFIG_DIR" "$1"; }

# 读取接口的 ListenPort
iface_listen_port() {
    awk -F'=' '/^ListenPort/ {gsub(/ /,"",$2); print $2}' \
        "${CONFIG_DIR}/$1.conf" 2>/dev/null | head -1
}

# 读取接口的 Address CIDR (如 10.11.0.1/24)
iface_address_cidr() {
    awk -F'=' '/^Address/ {gsub(/ /,"",$2); print $2}' \
        "${CONFIG_DIR}/$1.conf" 2>/dev/null | head -1
}

list_wg_interfaces() {
    local f
    for f in "$CONFIG_DIR"/*.conf; do
        [ -f "$f" ] || continue
        basename "$f" .conf
        done
}

check_dependencies() {
    local deps=(wg wg-quick iptables jq qrencode curl ip flock)
    local miss=() d
    for d in "${deps[@]}"; do
        command -v "$d" >/dev/null 2>&1 || miss+=("$d")
        done
    if [ ${#miss[@]} -gt 0 ]; then
        warn "缺少依赖: ${miss[*]} (请先执行菜单 1)"
    return 1
    fi
    return 0
}

#-------------------------------------------------------------------------------
# iptables 原语
#-------------------------------------------------------------------------------
_remove_legacy_dnat() {
    # Remove only the legacy chain owned by this script and its PREROUTING jump.
    while iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; do
        iptables -t nat -D PREROUTING -j WG_DNAT || return 1
        done
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_DNAT || return 1
        iptables -t nat -X WG_DNAT || return 1
    fi
}
ensure_chains() {
    if ! iptables -t nat -L "$CHAIN_SNAT" >/dev/null 2>&1; then
        iptables -t nat -N "$CHAIN_SNAT" || return 1
    fi
    if ! iptables -L "$CHAIN_FORWARD" >/dev/null 2>&1; then
        iptables -N "$CHAIN_FORWARD" || return 1
    fi
    if ! iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null; then
        iptables -t nat -A POSTROUTING -j "$CHAIN_SNAT" || return 1
    fi
    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || return 1
    if ! iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null; then
        iptables -A FORWARD -j "$CHAIN_FORWARD" || return 1
    fi
    iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null || return 1
    _remove_legacy_dnat || return 1
}
flush_wg_chains() {
    iptables -t nat -F "$CHAIN_SNAT" || return 1
    iptables -F "$CHAIN_FORWARD" || return 1
}

_add_snat() {
    local dip="$1" pub="$2" wan="$3"
    [ -n "$dip" ] && [ -n "$pub" ] && [ -n "$wan" ] || return 1
    local r=(-s "$dip" -o "$wan" -j SNAT --to-source "$pub")
    iptables -t nat -C "$CHAIN_SNAT" "${r[@]}" 2>/dev/null && return 0
    iptables -t nat -A "$CHAIN_SNAT" "${r[@]}" || return 1
    debug "+ SNAT $dip => $pub via $wan"
    return 0
}

_del_snat() {
    local dip="$1" pub="$2" wan="$3"
    [ -n "$dip" ] && [ -n "$pub" ] && [ -n "$wan" ] || return 1
    local r=(-s "$dip" -o "$wan" -j SNAT --to-source "$pub")
    iptables -t nat -C "$CHAIN_SNAT" "${r[@]}" 2>/dev/null || return 1
    iptables -t nat -D "$CHAIN_SNAT" "${r[@]}" 2>/dev/null
}

_add_forward() {
    local wg="$1" wan="$2" outbound_added=0 return_added=0 deny_added=0
    [ -n "$wg" ] && [ -n "$wan" ] || return 1

    iptables -C "$CHAIN_FORWARD" -m conntrack --ctstate INVALID -j DROP 2>/dev/null || \
        iptables -A "$CHAIN_FORWARD" -m conntrack --ctstate INVALID -j DROP || return 1

    if ! iptables -C "$CHAIN_FORWARD" -i "$wg" -o "$wan" -m conntrack \
        --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then
        iptables -A "$CHAIN_FORWARD" -i "$wg" -o "$wan" -m conntrack \
            --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT || return 1
        outbound_added=1
    fi

    if ! iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
        --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then
        if ! iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
            --ctstate ESTABLISHED,RELATED -j ACCEPT; then
            [ "$outbound_added" -eq 0 ] || iptables -D "$CHAIN_FORWARD" -i "$wg" -o "$wan" -m conntrack \
                --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || warn "回程规则失败且出站规则回滚失败: $wg"
            return 1
        fi
        return_added=1
    fi

    # An explicit DROP is required because an unmatched packet returns to the
    # parent FORWARD chain, whose policy may be ACCEPT.
    if ! iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
        ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null; then
        if ! iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
            ! --ctstate ESTABLISHED,RELATED -j DROP; then
            [ "$return_added" -eq 0 ] || iptables -D "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
                --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || warn "入站拒绝规则失败且回程放行回滚失败: $wg"
            [ "$outbound_added" -eq 0 ] || iptables -D "$CHAIN_FORWARD" -i "$wg" -o "$wan" -m conntrack \
                --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || warn "入站拒绝规则失败且出站规则回滚失败: $wg"
            return 1
        fi
        deny_added=1
    fi
}
_del_forward() {
    local wg="$1" wan="$2"
    [ -n "$wg" ] && [ -n "$wan" ] || return 0
    iptables -D "$CHAIN_FORWARD" -i "$wg" -o "$wan" -m conntrack \
        --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    iptables -D "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
        --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    iptables -D "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack \
        ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null || true
}

# 添加接口的 INPUT 放行规则 (限制 WAN, 并兼容旧格式)
_add_input_rule() {
    local wan="$1" port="$2"
    [ -n "$wan" ] && [ -n "$port" ] || return 1
    iptables -C INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
        iptables -A INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT
    # 清理可能存在的旧格式 (无 -i 限制)
    iptables -D INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || true
}

# 删除接口的 INPUT 放行规则 (两种格式都尝试)
_del_input_rule() {
    local wan="$1" port="$2"
    [ -n "$port" ] || return 0
    [ -n "$wan" ] && \
        iptables -D INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT 2>/dev/null || true
    iptables -D INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || true
}

save_rules() {
    mkdir -p "$(dirname "$IPTABLES_RULES")"
    if ! iptables-save > "$IPTABLES_RULES" 2>/dev/null; then
        warn "iptables-save 写入 $IPTABLES_RULES 失败"
    return 1
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || {
            warn "netfilter-persistent save 失败"
            return 1
        }
    fi
    return 0
}

#-------------------------------------------------------------------------------
# reconcile — 从 JSON 完全重建 iptables WG_* 链
#-------------------------------------------------------------------------------
reconcile_impl() {
    local quiet="${1:-0}"

    command -v iptables >/dev/null 2>&1 || { err "iptables 未安装"; return 1; }
    command -v jq       >/dev/null 2>&1 || { err "jq 未安装";       return 1; }

    ensure_chains || { err "初始化 iptables 链失败"; return 1; }

    local wan
    wan=$(get_wan_iface)
    if [ -z "$wan" ]; then
        err "未找到默认 WAN 接口, 保留当前转发规则并终止 reconcile"
        return 1
    fi

    # Validate every persisted mapping before flushing the currently working chains.
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1
    local mf iface dip pub port
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        jq -e 'type == "object" and all(to_entries[]; (.key | type == "string") and (.value | type == "string"))' "$mf" >/dev/null || {
            err "映射文件格式无效, 保留当前规则: $mf"
            return 1
        }
        while IFS= {
    with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1
}

#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
_list_used_public_ips() {
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        jq -r '.[] | select(. != null)' "$f" 2>/dev/null
        done
}

_list_available_public_ips() {
    local reserved=""
    [ -f "$RESERVED_IP_FILE" ] && reserved=$(cat "$RESERVED_IP_FILE" 2>/dev/null || echo "")

    local -A used=() ip
    while IFS= read -r ip; do
        [ -n "$ip" ] && used["$ip"]=1
    done < <(_list_used_public_ips)

    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        [ "$ip" = "$reserved" ] && continue
        [ -n "${used[$ip]:-}" ] && continue
        printf '%s\n' "$ip"
    done < <(sort -u "$PUBLIC_IP_FILE" 2>/dev/null)
}

show_remaining_public_ips() {
    local pool=()
    mapfile -t pool < <(_list_available_public_ips)
    local reserved=""
    [ -f "$RESERVED_IP_FILE" ] && reserved=$(cat "$RESERVED_IP_FILE" 2>/dev/null || echo "")
    info "剩余可用公网 IP: ${#pool[@]}"
    [ -n "$reserved" ] && dim "  保留 (服务器自身): $reserved"
}

#-------------------------------------------------------------------------------
# 公网 IP 检测
#-------------------------------------------------------------------------------
detect_public_ips() {
    info "自动检测公网 IP..."
    # Only addresses actually assigned to a local interface are auto-discovered.
    # External "what is my IP" and cloud metadata responses may describe upstream
    # NAT addresses that cannot be used as per-device SNAT identities.
    local cands=()
    local ip
    while IFS= read -r ip; do
        is_private_ip "$ip" || cands+=("$ip")
    done < <(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    {
        local c
        for c in "${cands[@]:-}"; do
            [[ "$c" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && printf '%s\n' "$c"
        done
    } | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE"

    [ -s "$PUBLIC_IP_FILE" ] || {
        err "未检测到公网 IP, 请手动写入 $PUBLIC_IP_FILE"
        return 1
    }
    validate_public_ip_pool "$PUBLIC_IP_FILE" || {
        err "检测结果包含不可用于 SNAT 的地址，请修正 $PUBLIC_IP_FILE"
        return 1
    }

    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"

    ok "公网 IP 检测完成:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR" /etc/iptables
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"
    validate_reserved_public_ip || return 1

    ensure_chains
}

#-------------------------------------------------------------------------------
# 接口选择 (交互)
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
    read -rp "选择接口: " choice || return 1

    [ "$choice" = "0" ] && return 2
    [[ "$choice" =~ ^[0-9]+$ ]] && \
        [ "$choice" -ge 1 ] && [ "$choice" -le ${#arr[@]} ] || {
        err "无效选择"; return 1
    }

    printf '%s' "${arr[$((choice - 1))]}"
}

#-------------------------------------------------------------------------------
# 接口操作
#-------------------------------------------------------------------------------
start_interface_impl() {
    local iface="$1"
    systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true

    if systemctl start "wg-quick@${iface}" 2>/dev/null; then
        local i
        for i in 1 2 3 4 5; do
            systemctl is-active "wg-quick@${iface}" >/dev/null 2>&1 && return 0
            sleep 1
        done
    fi

    warn "systemctl 启动失败, 尝试 wg-quick up"
    wg-quick up "$iface" >/dev/null 2>&1 && {
        systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true
        return 0
    }
    return 1
}

# 分配未占用的监听端口
_alloc_listen_port() {
    local used_ports
    used_ports=$(grep -h '^ListenPort' "${CONFIG_DIR}"/*.conf 2>/dev/null | \
        awk -F'=' '{gsub(/ /,"",$2); print $2}' | sort -u)

    local tries=0 port
    while [ $tries -lt 50 ]; do
        port=$(shuf -i 51620-52000 -n 1)
        if ! printf '%s\n' "$used_ports" | grep -qx "$port"; then
            printf '%s' "$port"
            return 0
        fi
        tries=$((tries + 1))
        done
    return 1
}

create_interface_impl() {
    init_resources || return 1
    info "创建 WireGuard 接口"

    local iface
    read -rp "接口名 (如 wg1): " iface || return 1
    validate_iface "$iface" || return 1
    conf_exists "$iface" && { err "接口 $iface 已存在"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"

    local port priv pub
    port=$(_alloc_listen_port) || { err "无法分配监听端口"; return 1; }
    priv=$(wg genkey)
    pub=$(printf '%s' "$priv" | wg pubkey)

    cat > "${CONFIG_DIR}/${iface}.conf" <<EOF
[Interface]
Address = ${server_ip}
PrivateKey = ${priv}
ListenPort = ${port}
SaveConfig = false
MTU = 1420
EOF
    chmod 600 "${CONFIG_DIR}/${iface}.conf"

    if ! start_interface_impl "$iface"; then
        rm -f "${CONFIG_DIR}/${iface}.conf"
        err "接口启动失败"; return 1
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local wan
    wan=$(get_wan_iface)
    if [ -n "$wan" ]; then
        _add_input_rule "$wan" "$port"
    else
        # 退化为无 -i 限制
        iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
            iptables -A INPUT -p udp --dport "$port" -j ACCEPT
    fi

    reconcile_impl 1
    ok "接口 $iface 创建成功"
    info "  公钥: ${pub:0:24}..."
    info "  端口: $port"
}

restart_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "配置不存在"; return 1; }

    # 先校验语法, 再停止服务 (避免停在坏配置上)
    if ! wg-quick strip "$iface" >/dev/null 2>&1; then
        err "配置语法错误, 拒绝重启以免中断服务"
    return 1
    fi

    info "重启接口 $iface..."
    systemctl stop "wg-quick@${iface}" 2>/dev/null || true
    sleep 1
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    start_interface_impl "$iface" || { err "启动失败"; return 1; }
    reconcile_impl 1
    ok "接口 $iface 已重启"
}

delete_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    local wan; wan=$(get_wan_iface)
    local mf; mf=$(mapping_file "$iface")

    # 先取端口号, 用于清理 INPUT 规则
    local port=""
    conf_exists "$iface" && port=$(iface_listen_port "$iface")

    if [ -f "$mf" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        rm -f "$mf"
    fi

    _del_forward "$iface" "$wan"
    [ -n "$port" ] && _del_input_rule "$wan" "$port"

    systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
    systemctl disable "wg-quick@${iface}" 2>/dev/null || true
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"

    save_rules
    ok "接口 $iface 已删除"
}

#-------------------------------------------------------------------------------
# 添加客户端
#-------------------------------------------------------------------------------
add_client_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local name
    read -rp "客户端名: " name || return 1
    [[ -n "$name" && ! "$name" =~ [/\\] ]] || { err "名称无效"; return 1; }

    # 同名文件检查 (避免覆盖用户已发出的配置)
    local cfile="${CLIENT_DIR}/${iface}/${name}.conf"
    [ -f "$cfile" ] && { err "客户端 $name 已存在"; return 1; }

    local subnet
    read -rp "客户端路由子网 (如 192.168.88.0/24): " subnet || return 1
    validate_subnet "$subnet" || return 1

    local dns_servers
    read -rp "客户端 DNS 上游 IPv4（逗号分隔，默认 8.8.8.8,1.1.1.1）: " dns_servers || return 1
    dns_servers="${dns_servers:-8.8.8.8,1.1.1.1}"
    validate_dns_servers "$dns_servers" || return 1
    dns_servers="$DNS_SERVERS_NORMALIZED"

    # 接口必须运行以获取公钥
    if ! iface_link_exists "$iface"; then
        err "接口 $iface 未运行, 请先启动"; return 1
    fi
    local spub
    spub=$(wg show "$iface" public-key 2>/dev/null)
    [ -n "$spub" ] || { err "无法获取接口公钥"; return 1; }

    local cpriv cpub
    cpriv=$(wg genkey)
    cpub=$(printf '%s' "$cpriv" | wg pubkey)

    # 收集已用隧道 IP
    local used_ips=()
    while IFS= read -r x; do used_ips+=("$x"); done < <(
        {
            awk -F'=' '/^Address/ {gsub(/ /,"",$2); split($2,a,"/"); print a[1]}' \
                "${CONFIG_DIR}/${iface}.conf"
            awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
                tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || true
        } | sort -u
    )

    local server_cidr
    server_cidr=$(iface_address_cidr "$iface")
    local server_mask="${server_cidr#*/}"
    [ -n "$server_mask" ] || server_mask=24

    local base
    base=$(printf '%s' "$server_cidr" | cut -d/ -f1 | sed 's/\.[0-9]*$//')

    local client_ip="" i
    for i in $(seq 2 254); do
        local candidate="${base}.$i"
        local found=0 j
        for j in "${used_ips[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && { client_ip="$candidate"; break; }
        done
    [ -n "$client_ip" ] || { err "无可用隧道 IP"; return 1; }

    # 构建新配置
    local tmp_conf
    tmp_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.XXXXXX") || return 1
    cp "${CONFIG_DIR}/${iface}.conf" "$tmp_conf"

    cat >> "$tmp_conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${subnet}, ${client_ip}/32
EOF

    local bak_conf="${CONFIG_DIR}/${iface}.conf.bak"
    cp -a "${CONFIG_DIR}/${iface}.conf" "$bak_conf"
    mv -f "$tmp_conf" "${CONFIG_DIR}/${iface}.conf"

    if ! wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        warn "syncconf 失败, 回滚磁盘配置"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf"
        wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || \
            warn "回滚后 syncconf 仍失败, 建议重启接口"
        err "客户端添加失败"
    return 1
    fi
    rm -f "$bak_conf"

    # 生成客户端配置
    local port spip wan_ip
    port=$(iface_listen_port "$iface")

    # 端点选择: 优先取 WAN 接口的 IP (若在公网池中), 否则取池中第一个
    local wan; wan=$(get_wan_iface)
    wan_ip=""
    if [ -n "$wan" ]; then
        wan_ip=$(ip -4 addr show "$wan" 2>/dev/null | \
            awk '/inet /{print $2}' | cut -d/ -f1 | head -1)
    fi
    if [ -n "$wan_ip" ] && grep -qxF "$wan_ip" "$PUBLIC_IP_FILE" 2>/dev/null; then
        spip="$wan_ip"
    else
        spip=$(head -n 1 "$PUBLIC_IP_FILE")
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    cat > "$cfile" <<EOF
[Interface]
PrivateKey = ${cpriv}
Address = ${client_ip}/${server_mask}
DNS = ${dns_servers}

[Peer]
PublicKey = ${spub}
Endpoint = ${spip}:${port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    chmod 600 "$cfile"

    qrencode -t ansiutf8 < "$cfile"
    ok "客户端 $name 已添加"
    info "  隧道 IP: ${client_ip}/${server_mask}"
    info "  子网: $subnet"
    info "  端点: ${spip}:${port}"
}

#-------------------------------------------------------------------------------
# 下游设备
#-------------------------------------------------------------------------------
add_downstream_impl() {
    init_resources || return 1

    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口"; return 1; }
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1

    # 只列出 /24 及更宽的子网 (排除 /32 主机路由)
    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | \
        grep -vE '/3[0-2]$' | sort -u
    )
    if [ ${#subnets[@]} -eq 0 ]; then
        err "接口 $iface 上没有任何客户端子网, 请先执行菜单 3 添加客户端"
    return 1
    fi

    info "接口 $iface 上已有的子网:"
    local i
    for i in "${!subnets[@]}"; do
        info "  $((i + 1))) ${subnets[$i]}"
        done

    local choice
    read -rp "选择子网 [1-${#subnets[@]}]: " choice || return 1
    [[ "$choice" =~ ^[0-9]+$ ]] && \
        [ "$choice" -ge 1 ] && [ "$choice" -le ${#subnets[@]} ] || {
        err "无效选择"; return 1
    }
    local subnet="${subnets[$((choice - 1))]}"
    [ "${subnet#*/}" -eq 24 ] || { err "仅支持 /24"; return 1; }

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf" 2>/dev/null)

    local base
    base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=()
    for i in $(seq 2 254); do
        local candidate="${base}${i}"
        local found=0 j
        for j in "${used_down[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && {
            avail+=("$candidate")
            [ ${#avail[@]} -ge "$count" ] && break
        }
        done
    [ ${#avail[@]} -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    if [ ${#pubs[@]} -ne "$count" ]; then
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
    return 1
    fi

    # 逐条应用 iptables, 任一失败即回滚已添加部分
    local applied=() idx
    for i in $(seq 0 $((count - 1))); do
        if _add_snat "${avail[$i]}" "${pubs[$i]}" "$wan"; then
            applied+=("$i")
        else
            err "iptables 规则添加失败 (index=$i), 回滚"
            for idx in "${applied[@]}"; do
                _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
            # 尝试清理当前这条的半成品
                _del_snat "${avail[$i]}" "${pubs[$i]}" "$wan" 2>/dev/null || true
    return 1
        fi
        done

    # 构建 jq 过滤器并原子写入
    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
        done

    if ! _add_forward "$iface" "$wan"; then
        err "Conntrack 转发规则添加失败, 撤销 SNAT"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
        _del_forward "$iface" "$wan"
        return 1
    fi

    if ! atomic_jq "$mf" "$jq_filter"; then
        err "写入映射失败, 撤销 iptables 规则"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
        _del_forward "$iface" "$wan"
        return 1
    fi

    save_rules || { err "保存防火墙规则失败"; return 1; }

    ok "下游设备添加完成"
    info "  接口: $iface"
    info "  WAN: $wan"
    info "  子网: $subnet"
    info "  公网 IP: ${pubs[*]}"
    info "  内网 IP: ${avail[*]}"
    show_remaining_public_ips
}

delete_downstream_impl() {
    local iface; iface=$(select_interface) || return $?
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || { err "映射文件不存在"; return 1; }

    local wan; wan=$(get_wan_iface)

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf" 2>/dev/null || true

    local target
    read -rp "输入内网 IP (或 all): " target || return 1

    if [ "$target" = "all" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        atomic_write_str "$mf" "{}"
        ok "所有下游已删除"
    else
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf")
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }

                _del_snat "$target" "$pub" "$wan"
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            err "更新映射失败"; return 1
        }
        ok "已删除: $target => $pub"
    fi

    save_rules
    show_remaining_public_ips
}

#-------------------------------------------------------------------------------
# 状态显示
#-------------------------------------------------------------------------------
show_mappings_impl() {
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
    [ "$found" = true ] || info "  无映射记录"
}

show_interface_status_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }
    iface_link_exists "$iface" || { err "接口未运行"; return 1; }

    printf '\n%s===== %s =====%s\n' "$C_BLU" "$iface" "$C_RST"
    printf '状态: %s\n' \
        "$(ip link show "$iface" | grep -o "state [A-Z]*" | cut -d' ' -f2)"
    printf '地址: %s\n' \
        "$(ip addr show "$iface" | awk '/inet /{print $2; exit}')"
    printf 'MTU : %s\n\n' \
        "$(ip link show "$iface" | grep -o "mtu [0-9]*" | cut -d' ' -f2)"

    wg show "$iface"

    printf '\n下游映射:\n'
    local mf; mf=$(mapping_file "$iface")
    if [ -f "$mf" ] && [ "$(jq 'length' "$mf" 2>/dev/null || echo 0)" -gt 0 ]; then
        jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf"
    else
        echo "  无"
    fi

    printf '\n服务: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '上次 reconcile: %s\n' \
        "$(stat -c '%y' "${STATE_DIR}/last_reconcile" 2>/dev/null || echo 从未)"
}

show_firewall_status() {
    printf '\n%s===== 防火墙状态 =====%s\n' "$C_BLU" "$C_RST"
    printf '自定义链: %s / %s\n\n' "$CHAIN_SNAT" "$CHAIN_FORWARD"
    printf 'SNAT:\n'
    iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | sed 's/^/  /' || true
    printf '\nFORWARD:\n'
    iptables -S "$CHAIN_FORWARD" 2>/dev/null | sed 's/^/  /' || true

    printf '\nconntrack: %s\n' \
        "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0

    iptables -t nat -L "$CHAIN_SNAT" >/dev/null 2>&1 || {
        warn "链 $CHAIN_SNAT 缺失"; issues=$((issues + 1))
    }
    iptables -L "$CHAIN_FORWARD" >/dev/null 2>&1 || {
        warn "链 $CHAIN_FORWARD 缺失"; issues=$((issues + 1))
    }

    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || {
        warn "POSTROUTING 未挂载 $CHAIN_SNAT"; issues=$((issues + 1))
    }
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        warn "检测到旧版 WG_DNAT 链残留"; issues=$((issues + 1))
    fi
    if iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; then
        warn "检测到旧版 WG_DNAT PREROUTING 跳转残留"; issues=$((issues + 1))
    fi
    iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null || {
        warn "FORWARD 未挂载 $CHAIN_FORWARD"; issues=$((issues + 1))
    }
    iptables -C "$CHAIN_FORWARD" -m conntrack --ctstate INVALID -j DROP 2>/dev/null || {
        warn "缺少 Conntrack INVALID 丢弃规则"; issues=$((issues + 1))
    }

    local wan; wan=$(get_wan_iface)
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        local iface
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"
            issues=$((issues + 1))
            continue
        }

        iptables -C "$CHAIN_FORWARD" -i "$iface" -o "$wan" -m conntrack \
            --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || {
            warn "缺少 Conntrack 出站规则: $iface -> $wan"
            issues=$((issues + 1))
        }
        iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$iface" -m conntrack \
            --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || {
            warn "缺少 Conntrack 回程规则: $wan -> $iface"
            issues=$((issues + 1))
        }
        iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$iface" -m conntrack \
            ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null || {
            warn "缺少 WAN 新建/非回程流量拒绝规则: $wan -> $iface"
            issues=$((issues + 1))
        }

        # INPUT 端口检查
        local port
        port=$(iface_listen_port "$iface")
        if [ -n "$port" ] && [ -n "$wan" ]; then
            iptables -C INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
                iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || {
                warn "缺少 INPUT 放行: $iface port=$port"
                issues=$((issues + 1))
            }
        fi

        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            iptables -t nat -C "$CHAIN_SNAT" -s "$dip" -o "$wan" \
                -j SNAT --to-source "$pub" 2>/dev/null || {
                warn "缺少 SNAT: $dip => $pub"
                issues=$((issues + 1))
            }
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
        done

    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }

    if [ "$issues" -eq 0 ]; then
        ok "健康检查通过"
        return 0
    fi
    warn "发现 $issues 个问题, 建议执行菜单 10 (reconcile)"
    return 1
}

diagnose_impl() {
    local iface; iface=$(select_interface) || return $?

    printf '\n=== 诊断: %s ===\n' "$iface"
    printf '配置文件: '
    if conf_exists "$iface"; then
        echo -n "存在, "
        wg-quick strip "$iface" >/dev/null 2>&1 && echo "语法正确" || echo "语法错误"
    else
        echo "不存在"
    fi

    printf '服务状态: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '接口状态: %s\n' \
        "$(iface_link_exists "$iface" && echo 存在 || echo 不存在)"
    printf '内核模块: %s\n' \
        "$(lsmod | grep -q wireguard && echo 已加载 || echo 未加载)"
    printf 'WAN 接口: %s\n' "$(get_wan_iface)"
    printf '监听端口: %s\n' "$(iface_listen_port "$iface")"
    printf '链计数: SNAT=%s FWD=%s\n' \
        "$(iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | grep -c '^-A' || true)" \
        "$(iptables -S "$CHAIN_FORWARD" 2>/dev/null | grep -c '^-A' || true)"
}

#-------------------------------------------------------------------------------
# 依赖安装
#-------------------------------------------------------------------------------
install_dependencies() {
    info "安装依赖..."
    export DEBIAN_FRONTEND=noninteractive

    [ -f /etc/os-release ] || { err "无法识别系统"; return 1; }
    # shellcheck disable=SC1091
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
                # 老版本 Debian 需要 backports
                echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" \
                    > /etc/apt/sources.list.d/backports.list
                apt-get update >/dev/null 2>&1
                apt-get install -y -t "${VERSION_CODENAME}-backports" \
                    wireguard-tools >/dev/null 2>&1 || true
            else
                apt-get install -y wireguard-tools >/dev/null 2>&1 || true
            fi
            ;;
        ubuntu)
            # 现代 Ubuntu 已自带 wireguard-tools, 无需 PPA
            if ! apt-get install -y wireguard-tools >/dev/null 2>&1; then
                warn "默认源安装失败, 尝试启用 universe 后重试"
                add-apt-repository -y universe >/dev/null 2>&1 || true
                apt-get update >/dev/null 2>&1
                apt-get install -y wireguard-tools >/dev/null 2>&1 || \
                    warn "wireguard-tools 安装失败, 请手动安装"
            fi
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
    install_self
    install_persistence_service

    ok "依赖安装完成"
}

optimize_system() {
    info "系统优化..."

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

    local p
    for p in "${params[@]}"; do
        grep -qxF "$p" /etc/sysctl.conf 2>/dev/null || echo "$p" >> /etc/sysctl.conf
        done

    modprobe tcp_bbr 2>/dev/null || true
    sysctl -p >/dev/null 2>&1 || true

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
# 自安装
#-------------------------------------------------------------------------------
install_self() {
    local self
    self=$(readlink -f "$0" 2>/dev/null || echo "")
    [ -n "$self" ] || { warn "无法定位脚本自身路径"; return 1; }

    if [ "$self" = "$SELF_INSTALL_PATH" ]; then
        return 0
    fi

    install -m 755 "$self" "$SELF_INSTALL_PATH" || {
        warn "安装到 $SELF_INSTALL_PATH 失败"
    return 1
    }
    ok "已部署到 $SELF_INSTALL_PATH"
}

#-------------------------------------------------------------------------------
# systemd 自愈服务
#-------------------------------------------------------------------------------
install_persistence_service() {
    info "安装自愈服务..."

    if [ ! -x "$SELF_INSTALL_PATH" ]; then
        install_self || {
            err "自安装失败, 无法安装自愈服务"
    return 1
        }
    fi

    cat > "$SVC_FILE" <<EOF
[Unit]
Description=WireGuard Subnet reconcile (self-heal iptables rules)
Documentation=file:${SELF_INSTALL_PATH}
After=network-online.target wg-quick.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SELF_INSTALL_PATH} --reconcile
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

    cat > "$TIMER_FILE" <<EOF
[Unit]
Description=Periodic WireGuard Subnet reconcile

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
    systemctl enable  "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl restart "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl start   "$SVC_NAME.service" >/dev/null 2>&1 || true

    ok "自愈服务已安装 (每 15 分钟 reconcile)"
}

uninstall_persistence_service() {
    systemctl stop    "$SVC_NAME.timer"   2>/dev/null || true
    systemctl disable "$SVC_NAME.timer"   2>/dev/null || true
    systemctl stop    "$SVC_NAME.service" 2>/dev/null || true
    rm -f "$TIMER_FILE" "$SVC_FILE"
    systemctl daemon-reload
    ok "自愈服务已移除"
}

#-------------------------------------------------------------------------------
# 完全卸载
#-------------------------------------------------------------------------------
uninstall_all_impl() {
    read -rp "确认完全卸载？将删除所有本脚本创建的接口和规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."

    local wan f iface
    wan=$(get_wan_iface)

    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')

        info "处理接口 $iface..."
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)

        _del_forward "$iface" "$wan"

        local port
        port=$(iface_listen_port "$iface")
        [ -n "$port" ] && _del_input_rule "$wan" "$port"

        systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
        systemctl disable "wg-quick@${iface}" 2>/dev/null || true
        if iface_link_exists "$iface"; then
            ip link delete "$iface" 2>/dev/null || true
        fi

        rm -f "${CONFIG_DIR}/${iface}.conf"
        rm -rf "${CLIENT_DIR}/${iface}"
        rm -f "$f"
        done

    uninstall_persistence_service

    iptables -t nat -D POSTROUTING -j "$CHAIN_SNAT"    2>/dev/null || true
    _remove_legacy_dnat || warn "清理旧 WG_DNAT 链失败"
    iptables         -D FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || true

    iptables -t nat -F "$CHAIN_SNAT"    2>/dev/null || true
    iptables -t nat -X "$CHAIN_SNAT"    2>/dev/null || true
    iptables         -F "$CHAIN_FORWARD" 2>/dev/null || true
    iptables         -X "$CHAIN_FORWARD" 2>/dev/null || true

    rm -f "$PUBLIC_IP_FILE"
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true

    save_rules
    ok "卸载完成"
}

#-------------------------------------------------------------------------------
# 菜单
#-------------------------------------------------------------------------------
main_menu() {
    while true; do
        printf '\n%s===== WireGuard Subnet v%s =====%s\n' \
            "$C_BLU" "$SCRIPT_VERSION" "$C_RST"
        printf 'WAN: %s | 内核: %s\n' \
            "$(get_wan_iface)" "$(uname -r)"
        cat <<'EOF'
 1) 安装依赖与自愈服务
 2) 创建 WireGuard 接口
 3) 添加路由型客户端
 4) 添加下游设备 (独立公网 IP + SNAT)
 5) 删除下游设备
 6) 显示当前映射
 7) 显示接口状态
 8) 重启接口
 9) 删除接口
10) 重建所有规则 (reconcile)
11) 健康检查
12) 防火墙状态
13) 诊断接口
14) 重新安装/更新自愈服务
15) 移除自愈服务
16) 完全卸载
17) 退出
EOF
        local c
        read -rp "选择 [1-17]: " c || { info "再见"; exit 0; }
        case "$c" in
            1)  install_dependencies ;;
            2)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" create_interface_impl ;;
            3)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" add_client_impl ;;
            4)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" add_downstream_impl ;;
            5)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" delete_downstream_impl ;;
            6)  show_mappings_impl ;;
            7)  check_dependencies && show_interface_status_impl ;;
            8)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" restart_interface_impl ;;
            9)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" delete_interface_impl ;;
            10) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" reconcile_impl ;;
            11) check_dependencies && health_check_impl ;;
            12) show_firewall_status ;;
            13) check_dependencies && diagnose_impl ;;
            14) install_persistence_service ;;
            15) uninstall_persistence_service ;;
            16) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_all_impl ;;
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
--reconcile   从 JSON 重建 iptables (供 systemd 调用)
--health      健康检查
--version     版本
-h, --help    帮助
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "需要 root 权限"

    case "${1:-}" in
        --reconcile) reconcile_cli;         exit $? ;;
        --health)    health_check_impl;     exit $? ;;
        --version)   printf '%s\n' "$SCRIPT_VERSION"; exit 0 ;;
        -h|--help)   usage;                 exit 0 ;;
        "")          main_menu ;;
        *)           usage;                 exit 1 ;;
    esac
}

main "$@"
\\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || { err "映射包含空地址: $mf"; return 1; }
            validate_ip "$dip" && validate_ip "$pub" || {
                err "映射包含无效 IPv4: $dip => $pub"
                return 1
            }
            grep -qxF "$pub" "$PUBLIC_IP_FILE" || {
                err "映射公网 IP 不在已验证地址池中: $pub"
                return 1
            }
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$mf")
    done

    flush_wg_chains || { err "清理脚本 iptables 链失败"; return 1; }

    local count=0
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || {
            warn "映射文件 $mf 对应接口 $iface 配置缺失, 跳过"
            continue
        }

        _add_forward "$iface" "$wan" || {
            err "Conntrack 转发规则恢复失败: $iface"
            return 1
        }

        port=$(iface_listen_port "$iface")
        if [ -n "$port" ]; then
            _add_input_rule "$wan" "$port" || {
                err "WireGuard INPUT 端口规则恢复失败: $iface port=$port"
                return 1
            }
        fi

        while IFS= {
    with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1
}

#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
_list_used_public_ips() {
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        jq -r '.[] | select(. != null)' "$f" 2>/dev/null
        done
}

_list_available_public_ips() {
    local reserved=""
    [ -f "$RESERVED_IP_FILE" ] && reserved=$(cat "$RESERVED_IP_FILE" 2>/dev/null || echo "")

    local -A used=() ip
    while IFS= read -r ip; do
        [ -n "$ip" ] && used["$ip"]=1
    done < <(_list_used_public_ips)

    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        [ "$ip" = "$reserved" ] && continue
        [ -n "${used[$ip]:-}" ] && continue
        printf '%s\n' "$ip"
    done < <(sort -u "$PUBLIC_IP_FILE" 2>/dev/null)
}

show_remaining_public_ips() {
    local pool=()
    mapfile -t pool < <(_list_available_public_ips)
    local reserved=""
    [ -f "$RESERVED_IP_FILE" ] && reserved=$(cat "$RESERVED_IP_FILE" 2>/dev/null || echo "")
    info "剩余可用公网 IP: ${#pool[@]}"
    [ -n "$reserved" ] && dim "  保留 (服务器自身): $reserved"
}

#-------------------------------------------------------------------------------
# 公网 IP 检测
#-------------------------------------------------------------------------------
detect_public_ips() {
    info "自动检测公网 IP..."
    # Only addresses actually assigned to a local interface are auto-discovered.
    # External "what is my IP" and cloud metadata responses may describe upstream
    # NAT addresses that cannot be used as per-device SNAT identities.
    local cands=()
    local ip
    while IFS= read -r ip; do
        is_private_ip "$ip" || cands+=("$ip")
    done < <(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    {
        local c
        for c in "${cands[@]:-}"; do
            [[ "$c" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && printf '%s\n' "$c"
        done
    } | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE"

    [ -s "$PUBLIC_IP_FILE" ] || {
        err "未检测到公网 IP, 请手动写入 $PUBLIC_IP_FILE"
        return 1
    }
    validate_public_ip_pool "$PUBLIC_IP_FILE" || {
        err "检测结果包含不可用于 SNAT 的地址，请修正 $PUBLIC_IP_FILE"
        return 1
    }

    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"

    ok "公网 IP 检测完成:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR" /etc/iptables
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"
    validate_reserved_public_ip || return 1

    ensure_chains
}

#-------------------------------------------------------------------------------
# 接口选择 (交互)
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
    read -rp "选择接口: " choice || return 1

    [ "$choice" = "0" ] && return 2
    [[ "$choice" =~ ^[0-9]+$ ]] && \
        [ "$choice" -ge 1 ] && [ "$choice" -le ${#arr[@]} ] || {
        err "无效选择"; return 1
    }

    printf '%s' "${arr[$((choice - 1))]}"
}

#-------------------------------------------------------------------------------
# 接口操作
#-------------------------------------------------------------------------------
start_interface_impl() {
    local iface="$1"
    systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true

    if systemctl start "wg-quick@${iface}" 2>/dev/null; then
        local i
        for i in 1 2 3 4 5; do
            systemctl is-active "wg-quick@${iface}" >/dev/null 2>&1 && return 0
            sleep 1
        done
    fi

    warn "systemctl 启动失败, 尝试 wg-quick up"
    wg-quick up "$iface" >/dev/null 2>&1 && {
        systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true
        return 0
    }
    return 1
}

# 分配未占用的监听端口
_alloc_listen_port() {
    local used_ports
    used_ports=$(grep -h '^ListenPort' "${CONFIG_DIR}"/*.conf 2>/dev/null | \
        awk -F'=' '{gsub(/ /,"",$2); print $2}' | sort -u)

    local tries=0 port
    while [ $tries -lt 50 ]; do
        port=$(shuf -i 51620-52000 -n 1)
        if ! printf '%s\n' "$used_ports" | grep -qx "$port"; then
            printf '%s' "$port"
            return 0
        fi
        tries=$((tries + 1))
        done
    return 1
}

create_interface_impl() {
    init_resources || return 1
    info "创建 WireGuard 接口"

    local iface
    read -rp "接口名 (如 wg1): " iface || return 1
    validate_iface "$iface" || return 1
    conf_exists "$iface" && { err "接口 $iface 已存在"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"

    local port priv pub
    port=$(_alloc_listen_port) || { err "无法分配监听端口"; return 1; }
    priv=$(wg genkey)
    pub=$(printf '%s' "$priv" | wg pubkey)

    cat > "${CONFIG_DIR}/${iface}.conf" <<EOF
[Interface]
Address = ${server_ip}
PrivateKey = ${priv}
ListenPort = ${port}
SaveConfig = false
MTU = 1420
EOF
    chmod 600 "${CONFIG_DIR}/${iface}.conf"

    if ! start_interface_impl "$iface"; then
        rm -f "${CONFIG_DIR}/${iface}.conf"
        err "接口启动失败"; return 1
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local wan
    wan=$(get_wan_iface)
    if [ -n "$wan" ]; then
        _add_input_rule "$wan" "$port"
    else
        # 退化为无 -i 限制
        iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
            iptables -A INPUT -p udp --dport "$port" -j ACCEPT
    fi

    reconcile_impl 1
    ok "接口 $iface 创建成功"
    info "  公钥: ${pub:0:24}..."
    info "  端口: $port"
}

restart_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "配置不存在"; return 1; }

    # 先校验语法, 再停止服务 (避免停在坏配置上)
    if ! wg-quick strip "$iface" >/dev/null 2>&1; then
        err "配置语法错误, 拒绝重启以免中断服务"
    return 1
    fi

    info "重启接口 $iface..."
    systemctl stop "wg-quick@${iface}" 2>/dev/null || true
    sleep 1
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    start_interface_impl "$iface" || { err "启动失败"; return 1; }
    reconcile_impl 1
    ok "接口 $iface 已重启"
}

delete_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    local wan; wan=$(get_wan_iface)
    local mf; mf=$(mapping_file "$iface")

    # 先取端口号, 用于清理 INPUT 规则
    local port=""
    conf_exists "$iface" && port=$(iface_listen_port "$iface")

    if [ -f "$mf" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        rm -f "$mf"
    fi

    _del_forward "$iface" "$wan"
    [ -n "$port" ] && _del_input_rule "$wan" "$port"

    systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
    systemctl disable "wg-quick@${iface}" 2>/dev/null || true
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"

    save_rules
    ok "接口 $iface 已删除"
}

#-------------------------------------------------------------------------------
# 添加客户端
#-------------------------------------------------------------------------------
add_client_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local name
    read -rp "客户端名: " name || return 1
    [[ -n "$name" && ! "$name" =~ [/\\] ]] || { err "名称无效"; return 1; }

    # 同名文件检查 (避免覆盖用户已发出的配置)
    local cfile="${CLIENT_DIR}/${iface}/${name}.conf"
    [ -f "$cfile" ] && { err "客户端 $name 已存在"; return 1; }

    local subnet
    read -rp "客户端路由子网 (如 192.168.88.0/24): " subnet || return 1
    validate_subnet "$subnet" || return 1

    local dns_servers
    read -rp "客户端 DNS 上游 IPv4（逗号分隔，默认 8.8.8.8,1.1.1.1）: " dns_servers || return 1
    dns_servers="${dns_servers:-8.8.8.8,1.1.1.1}"
    validate_dns_servers "$dns_servers" || return 1
    dns_servers="$DNS_SERVERS_NORMALIZED"

    # 接口必须运行以获取公钥
    if ! iface_link_exists "$iface"; then
        err "接口 $iface 未运行, 请先启动"; return 1
    fi
    local spub
    spub=$(wg show "$iface" public-key 2>/dev/null)
    [ -n "$spub" ] || { err "无法获取接口公钥"; return 1; }

    local cpriv cpub
    cpriv=$(wg genkey)
    cpub=$(printf '%s' "$cpriv" | wg pubkey)

    # 收集已用隧道 IP
    local used_ips=()
    while IFS= read -r x; do used_ips+=("$x"); done < <(
        {
            awk -F'=' '/^Address/ {gsub(/ /,"",$2); split($2,a,"/"); print a[1]}' \
                "${CONFIG_DIR}/${iface}.conf"
            awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
                tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || true
        } | sort -u
    )

    local server_cidr
    server_cidr=$(iface_address_cidr "$iface")
    local server_mask="${server_cidr#*/}"
    [ -n "$server_mask" ] || server_mask=24

    local base
    base=$(printf '%s' "$server_cidr" | cut -d/ -f1 | sed 's/\.[0-9]*$//')

    local client_ip="" i
    for i in $(seq 2 254); do
        local candidate="${base}.$i"
        local found=0 j
        for j in "${used_ips[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && { client_ip="$candidate"; break; }
        done
    [ -n "$client_ip" ] || { err "无可用隧道 IP"; return 1; }

    # 构建新配置
    local tmp_conf
    tmp_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.XXXXXX") || return 1
    cp "${CONFIG_DIR}/${iface}.conf" "$tmp_conf"

    cat >> "$tmp_conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${subnet}, ${client_ip}/32
EOF

    local bak_conf="${CONFIG_DIR}/${iface}.conf.bak"
    cp -a "${CONFIG_DIR}/${iface}.conf" "$bak_conf"
    mv -f "$tmp_conf" "${CONFIG_DIR}/${iface}.conf"

    if ! wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        warn "syncconf 失败, 回滚磁盘配置"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf"
        wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || \
            warn "回滚后 syncconf 仍失败, 建议重启接口"
        err "客户端添加失败"
    return 1
    fi
    rm -f "$bak_conf"

    # 生成客户端配置
    local port spip wan_ip
    port=$(iface_listen_port "$iface")

    # 端点选择: 优先取 WAN 接口的 IP (若在公网池中), 否则取池中第一个
    local wan; wan=$(get_wan_iface)
    wan_ip=""
    if [ -n "$wan" ]; then
        wan_ip=$(ip -4 addr show "$wan" 2>/dev/null | \
            awk '/inet /{print $2}' | cut -d/ -f1 | head -1)
    fi
    if [ -n "$wan_ip" ] && grep -qxF "$wan_ip" "$PUBLIC_IP_FILE" 2>/dev/null; then
        spip="$wan_ip"
    else
        spip=$(head -n 1 "$PUBLIC_IP_FILE")
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    cat > "$cfile" <<EOF
[Interface]
PrivateKey = ${cpriv}
Address = ${client_ip}/${server_mask}
DNS = ${dns_servers}

[Peer]
PublicKey = ${spub}
Endpoint = ${spip}:${port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    chmod 600 "$cfile"

    qrencode -t ansiutf8 < "$cfile"
    ok "客户端 $name 已添加"
    info "  隧道 IP: ${client_ip}/${server_mask}"
    info "  子网: $subnet"
    info "  端点: ${spip}:${port}"
}

#-------------------------------------------------------------------------------
# 下游设备
#-------------------------------------------------------------------------------
add_downstream_impl() {
    init_resources || return 1

    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口"; return 1; }
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1

    # 只列出 /24 及更宽的子网 (排除 /32 主机路由)
    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | \
        grep -vE '/3[0-2]$' | sort -u
    )
    if [ ${#subnets[@]} -eq 0 ]; then
        err "接口 $iface 上没有任何客户端子网, 请先执行菜单 3 添加客户端"
    return 1
    fi

    info "接口 $iface 上已有的子网:"
    local i
    for i in "${!subnets[@]}"; do
        info "  $((i + 1))) ${subnets[$i]}"
        done

    local choice
    read -rp "选择子网 [1-${#subnets[@]}]: " choice || return 1
    [[ "$choice" =~ ^[0-9]+$ ]] && \
        [ "$choice" -ge 1 ] && [ "$choice" -le ${#subnets[@]} ] || {
        err "无效选择"; return 1
    }
    local subnet="${subnets[$((choice - 1))]}"
    [ "${subnet#*/}" -eq 24 ] || { err "仅支持 /24"; return 1; }

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf" 2>/dev/null)

    local base
    base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=()
    for i in $(seq 2 254); do
        local candidate="${base}${i}"
        local found=0 j
        for j in "${used_down[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && {
            avail+=("$candidate")
            [ ${#avail[@]} -ge "$count" ] && break
        }
        done
    [ ${#avail[@]} -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    if [ ${#pubs[@]} -ne "$count" ]; then
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
    return 1
    fi

    # 逐条应用 iptables, 任一失败即回滚已添加部分
    local applied=() idx
    for i in $(seq 0 $((count - 1))); do
        if _add_snat "${avail[$i]}" "${pubs[$i]}" "$wan"; then
            applied+=("$i")
        else
            err "iptables 规则添加失败 (index=$i), 回滚"
            for idx in "${applied[@]}"; do
                _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
            # 尝试清理当前这条的半成品
                _del_snat "${avail[$i]}" "${pubs[$i]}" "$wan" 2>/dev/null || true
    return 1
        fi
        done

    # 构建 jq 过滤器并原子写入
    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
        done

    if ! _add_forward "$iface" "$wan"; then
        err "Conntrack 转发规则添加失败, 撤销 SNAT"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
        _del_forward "$iface" "$wan"
        return 1
    fi

    if ! atomic_jq "$mf" "$jq_filter"; then
        err "写入映射失败, 撤销 iptables 规则"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
        _del_forward "$iface" "$wan"
        return 1
    fi

    save_rules || { err "保存防火墙规则失败"; return 1; }

    ok "下游设备添加完成"
    info "  接口: $iface"
    info "  WAN: $wan"
    info "  子网: $subnet"
    info "  公网 IP: ${pubs[*]}"
    info "  内网 IP: ${avail[*]}"
    show_remaining_public_ips
}

delete_downstream_impl() {
    local iface; iface=$(select_interface) || return $?
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || { err "映射文件不存在"; return 1; }

    local wan; wan=$(get_wan_iface)

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf" 2>/dev/null || true

    local target
    read -rp "输入内网 IP (或 all): " target || return 1

    if [ "$target" = "all" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        atomic_write_str "$mf" "{}"
        ok "所有下游已删除"
    else
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf")
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }

                _del_snat "$target" "$pub" "$wan"
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            err "更新映射失败"; return 1
        }
        ok "已删除: $target => $pub"
    fi

    save_rules
    show_remaining_public_ips
}

#-------------------------------------------------------------------------------
# 状态显示
#-------------------------------------------------------------------------------
show_mappings_impl() {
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
    [ "$found" = true ] || info "  无映射记录"
}

show_interface_status_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }
    iface_link_exists "$iface" || { err "接口未运行"; return 1; }

    printf '\n%s===== %s =====%s\n' "$C_BLU" "$iface" "$C_RST"
    printf '状态: %s\n' \
        "$(ip link show "$iface" | grep -o "state [A-Z]*" | cut -d' ' -f2)"
    printf '地址: %s\n' \
        "$(ip addr show "$iface" | awk '/inet /{print $2; exit}')"
    printf 'MTU : %s\n\n' \
        "$(ip link show "$iface" | grep -o "mtu [0-9]*" | cut -d' ' -f2)"

    wg show "$iface"

    printf '\n下游映射:\n'
    local mf; mf=$(mapping_file "$iface")
    if [ -f "$mf" ] && [ "$(jq 'length' "$mf" 2>/dev/null || echo 0)" -gt 0 ]; then
        jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf"
    else
        echo "  无"
    fi

    printf '\n服务: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '上次 reconcile: %s\n' \
        "$(stat -c '%y' "${STATE_DIR}/last_reconcile" 2>/dev/null || echo 从未)"
}

show_firewall_status() {
    printf '\n%s===== 防火墙状态 =====%s\n' "$C_BLU" "$C_RST"
    printf '自定义链: %s / %s\n\n' "$CHAIN_SNAT" "$CHAIN_FORWARD"
    printf 'SNAT:\n'
    iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | sed 's/^/  /' || true
    printf '\nFORWARD:\n'
    iptables -S "$CHAIN_FORWARD" 2>/dev/null | sed 's/^/  /' || true

    printf '\nconntrack: %s\n' \
        "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0

    iptables -t nat -L "$CHAIN_SNAT" >/dev/null 2>&1 || {
        warn "链 $CHAIN_SNAT 缺失"; issues=$((issues + 1))
    }
    iptables -L "$CHAIN_FORWARD" >/dev/null 2>&1 || {
        warn "链 $CHAIN_FORWARD 缺失"; issues=$((issues + 1))
    }

    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || {
        warn "POSTROUTING 未挂载 $CHAIN_SNAT"; issues=$((issues + 1))
    }
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        warn "检测到旧版 WG_DNAT 链残留"; issues=$((issues + 1))
    fi
    if iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; then
        warn "检测到旧版 WG_DNAT PREROUTING 跳转残留"; issues=$((issues + 1))
    fi
    iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null || {
        warn "FORWARD 未挂载 $CHAIN_FORWARD"; issues=$((issues + 1))
    }
    iptables -C "$CHAIN_FORWARD" -m conntrack --ctstate INVALID -j DROP 2>/dev/null || {
        warn "缺少 Conntrack INVALID 丢弃规则"; issues=$((issues + 1))
    }

    local wan; wan=$(get_wan_iface)
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        local iface
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"
            issues=$((issues + 1))
            continue
        }

        iptables -C "$CHAIN_FORWARD" -i "$iface" -o "$wan" -m conntrack \
            --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || {
            warn "缺少 Conntrack 出站规则: $iface -> $wan"
            issues=$((issues + 1))
        }
        iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$iface" -m conntrack \
            --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || {
            warn "缺少 Conntrack 回程规则: $wan -> $iface"
            issues=$((issues + 1))
        }
        iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$iface" -m conntrack \
            ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null || {
            warn "缺少 WAN 新建/非回程流量拒绝规则: $wan -> $iface"
            issues=$((issues + 1))
        }

        # INPUT 端口检查
        local port
        port=$(iface_listen_port "$iface")
        if [ -n "$port" ] && [ -n "$wan" ]; then
            iptables -C INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
                iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || {
                warn "缺少 INPUT 放行: $iface port=$port"
                issues=$((issues + 1))
            }
        fi

        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            iptables -t nat -C "$CHAIN_SNAT" -s "$dip" -o "$wan" \
                -j SNAT --to-source "$pub" 2>/dev/null || {
                warn "缺少 SNAT: $dip => $pub"
                issues=$((issues + 1))
            }
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
        done

    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }

    if [ "$issues" -eq 0 ]; then
        ok "健康检查通过"
        return 0
    fi
    warn "发现 $issues 个问题, 建议执行菜单 10 (reconcile)"
    return 1
}

diagnose_impl() {
    local iface; iface=$(select_interface) || return $?

    printf '\n=== 诊断: %s ===\n' "$iface"
    printf '配置文件: '
    if conf_exists "$iface"; then
        echo -n "存在, "
        wg-quick strip "$iface" >/dev/null 2>&1 && echo "语法正确" || echo "语法错误"
    else
        echo "不存在"
    fi

    printf '服务状态: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '接口状态: %s\n' \
        "$(iface_link_exists "$iface" && echo 存在 || echo 不存在)"
    printf '内核模块: %s\n' \
        "$(lsmod | grep -q wireguard && echo 已加载 || echo 未加载)"
    printf 'WAN 接口: %s\n' "$(get_wan_iface)"
    printf '监听端口: %s\n' "$(iface_listen_port "$iface")"
    printf '链计数: SNAT=%s FWD=%s\n' \
        "$(iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | grep -c '^-A' || true)" \
        "$(iptables -S "$CHAIN_FORWARD" 2>/dev/null | grep -c '^-A' || true)"
}

#-------------------------------------------------------------------------------
# 依赖安装
#-------------------------------------------------------------------------------
install_dependencies() {
    info "安装依赖..."
    export DEBIAN_FRONTEND=noninteractive

    [ -f /etc/os-release ] || { err "无法识别系统"; return 1; }
    # shellcheck disable=SC1091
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
                # 老版本 Debian 需要 backports
                echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" \
                    > /etc/apt/sources.list.d/backports.list
                apt-get update >/dev/null 2>&1
                apt-get install -y -t "${VERSION_CODENAME}-backports" \
                    wireguard-tools >/dev/null 2>&1 || true
            else
                apt-get install -y wireguard-tools >/dev/null 2>&1 || true
            fi
            ;;
        ubuntu)
            # 现代 Ubuntu 已自带 wireguard-tools, 无需 PPA
            if ! apt-get install -y wireguard-tools >/dev/null 2>&1; then
                warn "默认源安装失败, 尝试启用 universe 后重试"
                add-apt-repository -y universe >/dev/null 2>&1 || true
                apt-get update >/dev/null 2>&1
                apt-get install -y wireguard-tools >/dev/null 2>&1 || \
                    warn "wireguard-tools 安装失败, 请手动安装"
            fi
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
    install_self
    install_persistence_service

    ok "依赖安装完成"
}

optimize_system() {
    info "系统优化..."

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

    local p
    for p in "${params[@]}"; do
        grep -qxF "$p" /etc/sysctl.conf 2>/dev/null || echo "$p" >> /etc/sysctl.conf
        done

    modprobe tcp_bbr 2>/dev/null || true
    sysctl -p >/dev/null 2>&1 || true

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
# 自安装
#-------------------------------------------------------------------------------
install_self() {
    local self
    self=$(readlink -f "$0" 2>/dev/null || echo "")
    [ -n "$self" ] || { warn "无法定位脚本自身路径"; return 1; }

    if [ "$self" = "$SELF_INSTALL_PATH" ]; then
        return 0
    fi

    install -m 755 "$self" "$SELF_INSTALL_PATH" || {
        warn "安装到 $SELF_INSTALL_PATH 失败"
    return 1
    }
    ok "已部署到 $SELF_INSTALL_PATH"
}

#-------------------------------------------------------------------------------
# systemd 自愈服务
#-------------------------------------------------------------------------------
install_persistence_service() {
    info "安装自愈服务..."

    if [ ! -x "$SELF_INSTALL_PATH" ]; then
        install_self || {
            err "自安装失败, 无法安装自愈服务"
    return 1
        }
    fi

    cat > "$SVC_FILE" <<EOF
[Unit]
Description=WireGuard Subnet reconcile (self-heal iptables rules)
Documentation=file:${SELF_INSTALL_PATH}
After=network-online.target wg-quick.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SELF_INSTALL_PATH} --reconcile
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

    cat > "$TIMER_FILE" <<EOF
[Unit]
Description=Periodic WireGuard Subnet reconcile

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
    systemctl enable  "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl restart "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl start   "$SVC_NAME.service" >/dev/null 2>&1 || true

    ok "自愈服务已安装 (每 15 分钟 reconcile)"
}

uninstall_persistence_service() {
    systemctl stop    "$SVC_NAME.timer"   2>/dev/null || true
    systemctl disable "$SVC_NAME.timer"   2>/dev/null || true
    systemctl stop    "$SVC_NAME.service" 2>/dev/null || true
    rm -f "$TIMER_FILE" "$SVC_FILE"
    systemctl daemon-reload
    ok "自愈服务已移除"
}

#-------------------------------------------------------------------------------
# 完全卸载
#-------------------------------------------------------------------------------
uninstall_all_impl() {
    read -rp "确认完全卸载？将删除所有本脚本创建的接口和规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."

    local wan f iface
    wan=$(get_wan_iface)

    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')

        info "处理接口 $iface..."
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)

        _del_forward "$iface" "$wan"

        local port
        port=$(iface_listen_port "$iface")
        [ -n "$port" ] && _del_input_rule "$wan" "$port"

        systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
        systemctl disable "wg-quick@${iface}" 2>/dev/null || true
        if iface_link_exists "$iface"; then
            ip link delete "$iface" 2>/dev/null || true
        fi

        rm -f "${CONFIG_DIR}/${iface}.conf"
        rm -rf "${CLIENT_DIR}/${iface}"
        rm -f "$f"
        done

    uninstall_persistence_service

    iptables -t nat -D POSTROUTING -j "$CHAIN_SNAT"    2>/dev/null || true
    _remove_legacy_dnat || warn "清理旧 WG_DNAT 链失败"
    iptables         -D FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || true

    iptables -t nat -F "$CHAIN_SNAT"    2>/dev/null || true
    iptables -t nat -X "$CHAIN_SNAT"    2>/dev/null || true
    iptables         -F "$CHAIN_FORWARD" 2>/dev/null || true
    iptables         -X "$CHAIN_FORWARD" 2>/dev/null || true

    rm -f "$PUBLIC_IP_FILE"
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true

    save_rules
    ok "卸载完成"
}

#-------------------------------------------------------------------------------
# 菜单
#-------------------------------------------------------------------------------
main_menu() {
    while true; do
        printf '\n%s===== WireGuard Subnet v%s =====%s\n' \
            "$C_BLU" "$SCRIPT_VERSION" "$C_RST"
        printf 'WAN: %s | 内核: %s\n' \
            "$(get_wan_iface)" "$(uname -r)"
        cat <<'EOF'
 1) 安装依赖与自愈服务
 2) 创建 WireGuard 接口
 3) 添加路由型客户端
 4) 添加下游设备 (独立公网 IP + SNAT)
 5) 删除下游设备
 6) 显示当前映射
 7) 显示接口状态
 8) 重启接口
 9) 删除接口
10) 重建所有规则 (reconcile)
11) 健康检查
12) 防火墙状态
13) 诊断接口
14) 重新安装/更新自愈服务
15) 移除自愈服务
16) 完全卸载
17) 退出
EOF
        local c
        read -rp "选择 [1-17]: " c || { info "再见"; exit 0; }
        case "$c" in
            1)  install_dependencies ;;
            2)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" create_interface_impl ;;
            3)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" add_client_impl ;;
            4)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" add_downstream_impl ;;
            5)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" delete_downstream_impl ;;
            6)  show_mappings_impl ;;
            7)  check_dependencies && show_interface_status_impl ;;
            8)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" restart_interface_impl ;;
            9)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" delete_interface_impl ;;
            10) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" reconcile_impl ;;
            11) check_dependencies && health_check_impl ;;
            12) show_firewall_status ;;
            13) check_dependencies && diagnose_impl ;;
            14) install_persistence_service ;;
            15) uninstall_persistence_service ;;
            16) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_all_impl ;;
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
--reconcile   从 JSON 重建 iptables (供 systemd 调用)
--health      健康检查
--version     版本
-h, --help    帮助
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "需要 root 权限"

    case "${1:-}" in
        --reconcile) reconcile_cli;         exit $? ;;
        --health)    health_check_impl;     exit $? ;;
        --version)   printf '%s\n' "$SCRIPT_VERSION"; exit 0 ;;
        -h|--help)   usage;                 exit 0 ;;
        "")          main_menu ;;
        *)           usage;                 exit 1 ;;
    esac
}

main "$@"
\\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            _add_snat "$dip" "$pub" "$wan" || {
                err "SNAT 恢复失败: $dip => $pub"
                return 1
            }
            count=$((count + 1))
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$mf")
    done

    save_rules || { err "保存防火墙规则或持久化失败"; return 1; }
    mkdir -p "$STATE_DIR" || { err "无法创建状态目录"; return 1; }
    date +%s > "${STATE_DIR}/last_reconcile" || { err "无法写入 reconcile 时间戳"; return 1; }

    [ "$quiet" = "1" ] || ok "reconcile 完成: ${count} 条映射"
    return 0
}

reconcile_cli() {
    with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1
}

#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
_list_used_public_ips() {
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        jq -r '.[] | select(. != null)' "$f" 2>/dev/null
        done
}

_list_available_public_ips() {
    local reserved=""
    [ -f "$RESERVED_IP_FILE" ] && reserved=$(cat "$RESERVED_IP_FILE" 2>/dev/null || echo "")

    local -A used=() ip
    while IFS= read -r ip; do
        [ -n "$ip" ] && used["$ip"]=1
    done < <(_list_used_public_ips)

    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        [ "$ip" = "$reserved" ] && continue
        [ -n "${used[$ip]:-}" ] && continue
        printf '%s\n' "$ip"
    done < <(sort -u "$PUBLIC_IP_FILE" 2>/dev/null)
}

show_remaining_public_ips() {
    local pool=()
    mapfile -t pool < <(_list_available_public_ips)
    local reserved=""
    [ -f "$RESERVED_IP_FILE" ] && reserved=$(cat "$RESERVED_IP_FILE" 2>/dev/null || echo "")
    info "剩余可用公网 IP: ${#pool[@]}"
    [ -n "$reserved" ] && dim "  保留 (服务器自身): $reserved"
}

#-------------------------------------------------------------------------------
# 公网 IP 检测
#-------------------------------------------------------------------------------
detect_public_ips() {
    info "自动检测公网 IP..."
    # Only addresses actually assigned to a local interface are auto-discovered.
    # External "what is my IP" and cloud metadata responses may describe upstream
    # NAT addresses that cannot be used as per-device SNAT identities.
    local cands=()
    local ip
    while IFS= read -r ip; do
        is_private_ip "$ip" || cands+=("$ip")
    done < <(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    {
        local c
        for c in "${cands[@]:-}"; do
            [[ "$c" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && printf '%s\n' "$c"
        done
    } | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE"

    [ -s "$PUBLIC_IP_FILE" ] || {
        err "未检测到公网 IP, 请手动写入 $PUBLIC_IP_FILE"
        return 1
    }
    validate_public_ip_pool "$PUBLIC_IP_FILE" || {
        err "检测结果包含不可用于 SNAT 的地址，请修正 $PUBLIC_IP_FILE"
        return 1
    }

    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"

    ok "公网 IP 检测完成:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR" /etc/iptables
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"
    validate_reserved_public_ip || return 1

    ensure_chains
}

#-------------------------------------------------------------------------------
# 接口选择 (交互)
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
    read -rp "选择接口: " choice || return 1

    [ "$choice" = "0" ] && return 2
    [[ "$choice" =~ ^[0-9]+$ ]] && \
        [ "$choice" -ge 1 ] && [ "$choice" -le ${#arr[@]} ] || {
        err "无效选择"; return 1
    }

    printf '%s' "${arr[$((choice - 1))]}"
}

#-------------------------------------------------------------------------------
# 接口操作
#-------------------------------------------------------------------------------
start_interface_impl() {
    local iface="$1"
    systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true

    if systemctl start "wg-quick@${iface}" 2>/dev/null; then
        local i
        for i in 1 2 3 4 5; do
            systemctl is-active "wg-quick@${iface}" >/dev/null 2>&1 && return 0
            sleep 1
        done
    fi

    warn "systemctl 启动失败, 尝试 wg-quick up"
    wg-quick up "$iface" >/dev/null 2>&1 && {
        systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || true
        return 0
    }
    return 1
}

# 分配未占用的监听端口
_alloc_listen_port() {
    local used_ports
    used_ports=$(grep -h '^ListenPort' "${CONFIG_DIR}"/*.conf 2>/dev/null | \
        awk -F'=' '{gsub(/ /,"",$2); print $2}' | sort -u)

    local tries=0 port
    while [ $tries -lt 50 ]; do
        port=$(shuf -i 51620-52000 -n 1)
        if ! printf '%s\n' "$used_ports" | grep -qx "$port"; then
            printf '%s' "$port"
            return 0
        fi
        tries=$((tries + 1))
        done
    return 1
}

create_interface_impl() {
    init_resources || return 1
    info "创建 WireGuard 接口"

    local iface
    read -rp "接口名 (如 wg1): " iface || return 1
    validate_iface "$iface" || return 1
    conf_exists "$iface" && { err "接口 $iface 已存在"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"

    local port priv pub
    port=$(_alloc_listen_port) || { err "无法分配监听端口"; return 1; }
    priv=$(wg genkey)
    pub=$(printf '%s' "$priv" | wg pubkey)

    cat > "${CONFIG_DIR}/${iface}.conf" <<EOF
[Interface]
Address = ${server_ip}
PrivateKey = ${priv}
ListenPort = ${port}
SaveConfig = false
MTU = 1420
EOF
    chmod 600 "${CONFIG_DIR}/${iface}.conf"

    if ! start_interface_impl "$iface"; then
        rm -f "${CONFIG_DIR}/${iface}.conf"
        err "接口启动失败"; return 1
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local wan
    wan=$(get_wan_iface)
    if [ -n "$wan" ]; then
        _add_input_rule "$wan" "$port"
    else
        # 退化为无 -i 限制
        iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
            iptables -A INPUT -p udp --dport "$port" -j ACCEPT
    fi

    reconcile_impl 1
    ok "接口 $iface 创建成功"
    info "  公钥: ${pub:0:24}..."
    info "  端口: $port"
}

restart_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "配置不存在"; return 1; }

    # 先校验语法, 再停止服务 (避免停在坏配置上)
    if ! wg-quick strip "$iface" >/dev/null 2>&1; then
        err "配置语法错误, 拒绝重启以免中断服务"
    return 1
    fi

    info "重启接口 $iface..."
    systemctl stop "wg-quick@${iface}" 2>/dev/null || true
    sleep 1
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    start_interface_impl "$iface" || { err "启动失败"; return 1; }
    reconcile_impl 1
    ok "接口 $iface 已重启"
}

delete_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    local wan; wan=$(get_wan_iface)
    local mf; mf=$(mapping_file "$iface")

    # 先取端口号, 用于清理 INPUT 规则
    local port=""
    conf_exists "$iface" && port=$(iface_listen_port "$iface")

    if [ -f "$mf" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        rm -f "$mf"
    fi

    _del_forward "$iface" "$wan"
    [ -n "$port" ] && _del_input_rule "$wan" "$port"

    systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
    systemctl disable "wg-quick@${iface}" 2>/dev/null || true
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"

    save_rules
    ok "接口 $iface 已删除"
}

#-------------------------------------------------------------------------------
# 添加客户端
#-------------------------------------------------------------------------------
add_client_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local name
    read -rp "客户端名: " name || return 1
    [[ -n "$name" && ! "$name" =~ [/\\] ]] || { err "名称无效"; return 1; }

    # 同名文件检查 (避免覆盖用户已发出的配置)
    local cfile="${CLIENT_DIR}/${iface}/${name}.conf"
    [ -f "$cfile" ] && { err "客户端 $name 已存在"; return 1; }

    local subnet
    read -rp "客户端路由子网 (如 192.168.88.0/24): " subnet || return 1
    validate_subnet "$subnet" || return 1

    local dns_servers
    read -rp "客户端 DNS 上游 IPv4（逗号分隔，默认 8.8.8.8,1.1.1.1）: " dns_servers || return 1
    dns_servers="${dns_servers:-8.8.8.8,1.1.1.1}"
    validate_dns_servers "$dns_servers" || return 1
    dns_servers="$DNS_SERVERS_NORMALIZED"

    # 接口必须运行以获取公钥
    if ! iface_link_exists "$iface"; then
        err "接口 $iface 未运行, 请先启动"; return 1
    fi
    local spub
    spub=$(wg show "$iface" public-key 2>/dev/null)
    [ -n "$spub" ] || { err "无法获取接口公钥"; return 1; }

    local cpriv cpub
    cpriv=$(wg genkey)
    cpub=$(printf '%s' "$cpriv" | wg pubkey)

    # 收集已用隧道 IP
    local used_ips=()
    while IFS= read -r x; do used_ips+=("$x"); done < <(
        {
            awk -F'=' '/^Address/ {gsub(/ /,"",$2); split($2,a,"/"); print a[1]}' \
                "${CONFIG_DIR}/${iface}.conf"
            awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
                tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || true
        } | sort -u
    )

    local server_cidr
    server_cidr=$(iface_address_cidr "$iface")
    local server_mask="${server_cidr#*/}"
    [ -n "$server_mask" ] || server_mask=24

    local base
    base=$(printf '%s' "$server_cidr" | cut -d/ -f1 | sed 's/\.[0-9]*$//')

    local client_ip="" i
    for i in $(seq 2 254); do
        local candidate="${base}.$i"
        local found=0 j
        for j in "${used_ips[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && { client_ip="$candidate"; break; }
        done
    [ -n "$client_ip" ] || { err "无可用隧道 IP"; return 1; }

    # 构建新配置
    local tmp_conf
    tmp_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.XXXXXX") || return 1
    cp "${CONFIG_DIR}/${iface}.conf" "$tmp_conf"

    cat >> "$tmp_conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${subnet}, ${client_ip}/32
EOF

    local bak_conf="${CONFIG_DIR}/${iface}.conf.bak"
    cp -a "${CONFIG_DIR}/${iface}.conf" "$bak_conf"
    mv -f "$tmp_conf" "${CONFIG_DIR}/${iface}.conf"

    if ! wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        warn "syncconf 失败, 回滚磁盘配置"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf"
        wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || \
            warn "回滚后 syncconf 仍失败, 建议重启接口"
        err "客户端添加失败"
    return 1
    fi
    rm -f "$bak_conf"

    # 生成客户端配置
    local port spip wan_ip
    port=$(iface_listen_port "$iface")

    # 端点选择: 优先取 WAN 接口的 IP (若在公网池中), 否则取池中第一个
    local wan; wan=$(get_wan_iface)
    wan_ip=""
    if [ -n "$wan" ]; then
        wan_ip=$(ip -4 addr show "$wan" 2>/dev/null | \
            awk '/inet /{print $2}' | cut -d/ -f1 | head -1)
    fi
    if [ -n "$wan_ip" ] && grep -qxF "$wan_ip" "$PUBLIC_IP_FILE" 2>/dev/null; then
        spip="$wan_ip"
    else
        spip=$(head -n 1 "$PUBLIC_IP_FILE")
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    cat > "$cfile" <<EOF
[Interface]
PrivateKey = ${cpriv}
Address = ${client_ip}/${server_mask}
DNS = ${dns_servers}

[Peer]
PublicKey = ${spub}
Endpoint = ${spip}:${port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    chmod 600 "$cfile"

    qrencode -t ansiutf8 < "$cfile"
    ok "客户端 $name 已添加"
    info "  隧道 IP: ${client_ip}/${server_mask}"
    info "  子网: $subnet"
    info "  端点: ${spip}:${port}"
}

#-------------------------------------------------------------------------------
# 下游设备
#-------------------------------------------------------------------------------
add_downstream_impl() {
    init_resources || return 1

    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口"; return 1; }
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1

    # 只列出 /24 及更宽的子网 (排除 /32 主机路由)
    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/${iface}.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | \
        grep -vE '/3[0-2]$' | sort -u
    )
    if [ ${#subnets[@]} -eq 0 ]; then
        err "接口 $iface 上没有任何客户端子网, 请先执行菜单 3 添加客户端"
    return 1
    fi

    info "接口 $iface 上已有的子网:"
    local i
    for i in "${!subnets[@]}"; do
        info "  $((i + 1))) ${subnets[$i]}"
        done

    local choice
    read -rp "选择子网 [1-${#subnets[@]}]: " choice || return 1
    [[ "$choice" =~ ^[0-9]+$ ]] && \
        [ "$choice" -ge 1 ] && [ "$choice" -le ${#subnets[@]} ] || {
        err "无效选择"; return 1
    }
    local subnet="${subnets[$((choice - 1))]}"
    [ "${subnet#*/}" -eq 24 ] || { err "仅支持 /24"; return 1; }

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf" 2>/dev/null)

    local base
    base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=()
    for i in $(seq 2 254); do
        local candidate="${base}${i}"
        local found=0 j
        for j in "${used_down[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && {
            avail+=("$candidate")
            [ ${#avail[@]} -ge "$count" ] && break
        }
        done
    [ ${#avail[@]} -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    if [ ${#pubs[@]} -ne "$count" ]; then
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
    return 1
    fi

    # 逐条应用 iptables, 任一失败即回滚已添加部分
    local applied=() idx
    for i in $(seq 0 $((count - 1))); do
        if _add_snat "${avail[$i]}" "${pubs[$i]}" "$wan"; then
            applied+=("$i")
        else
            err "iptables 规则添加失败 (index=$i), 回滚"
            for idx in "${applied[@]}"; do
                _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
            # 尝试清理当前这条的半成品
                _del_snat "${avail[$i]}" "${pubs[$i]}" "$wan" 2>/dev/null || true
    return 1
        fi
        done

    # 构建 jq 过滤器并原子写入
    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
        done

    if ! _add_forward "$iface" "$wan"; then
        err "Conntrack 转发规则添加失败, 撤销 SNAT"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
        _del_forward "$iface" "$wan"
        return 1
    fi

    if ! atomic_jq "$mf" "$jq_filter"; then
        err "写入映射失败, 撤销 iptables 规则"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
        done
        _del_forward "$iface" "$wan"
        return 1
    fi

    save_rules || { err "保存防火墙规则失败"; return 1; }

    ok "下游设备添加完成"
    info "  接口: $iface"
    info "  WAN: $wan"
    info "  子网: $subnet"
    info "  公网 IP: ${pubs[*]}"
    info "  内网 IP: ${avail[*]}"
    show_remaining_public_ips
}

delete_downstream_impl() {
    local iface; iface=$(select_interface) || return $?
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || { err "映射文件不存在"; return 1; }

    local wan; wan=$(get_wan_iface)

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf" 2>/dev/null || true

    local target
    read -rp "输入内网 IP (或 all): " target || return 1

    if [ "$target" = "all" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        atomic_write_str "$mf" "{}"
        ok "所有下游已删除"
    else
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf")
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }

                _del_snat "$target" "$pub" "$wan"
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            err "更新映射失败"; return 1
        }
        ok "已删除: $target => $pub"
    fi

    save_rules
    show_remaining_public_ips
}

#-------------------------------------------------------------------------------
# 状态显示
#-------------------------------------------------------------------------------
show_mappings_impl() {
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
    [ "$found" = true ] || info "  无映射记录"
}

show_interface_status_impl() {
    local iface; iface=$(select_interface) || return $?
    conf_exists "$iface" || { err "接口不存在"; return 1; }
    iface_link_exists "$iface" || { err "接口未运行"; return 1; }

    printf '\n%s===== %s =====%s\n' "$C_BLU" "$iface" "$C_RST"
    printf '状态: %s\n' \
        "$(ip link show "$iface" | grep -o "state [A-Z]*" | cut -d' ' -f2)"
    printf '地址: %s\n' \
        "$(ip addr show "$iface" | awk '/inet /{print $2; exit}')"
    printf 'MTU : %s\n\n' \
        "$(ip link show "$iface" | grep -o "mtu [0-9]*" | cut -d' ' -f2)"

    wg show "$iface"

    printf '\n下游映射:\n'
    local mf; mf=$(mapping_file "$iface")
    if [ -f "$mf" ] && [ "$(jq 'length' "$mf" 2>/dev/null || echo 0)" -gt 0 ]; then
        jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf"
    else
        echo "  无"
    fi

    printf '\n服务: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '上次 reconcile: %s\n' \
        "$(stat -c '%y' "${STATE_DIR}/last_reconcile" 2>/dev/null || echo 从未)"
}

show_firewall_status() {
    printf '\n%s===== 防火墙状态 =====%s\n' "$C_BLU" "$C_RST"
    printf '自定义链: %s / %s\n\n' "$CHAIN_SNAT" "$CHAIN_FORWARD"
    printf 'SNAT:\n'
    iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | sed 's/^/  /' || true
    printf '\nFORWARD:\n'
    iptables -S "$CHAIN_FORWARD" 2>/dev/null | sed 's/^/  /' || true

    printf '\nconntrack: %s\n' \
        "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0

    iptables -t nat -L "$CHAIN_SNAT" >/dev/null 2>&1 || {
        warn "链 $CHAIN_SNAT 缺失"; issues=$((issues + 1))
    }
    iptables -L "$CHAIN_FORWARD" >/dev/null 2>&1 || {
        warn "链 $CHAIN_FORWARD 缺失"; issues=$((issues + 1))
    }

    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || {
        warn "POSTROUTING 未挂载 $CHAIN_SNAT"; issues=$((issues + 1))
    }
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        warn "检测到旧版 WG_DNAT 链残留"; issues=$((issues + 1))
    fi
    if iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; then
        warn "检测到旧版 WG_DNAT PREROUTING 跳转残留"; issues=$((issues + 1))
    fi
    iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null || {
        warn "FORWARD 未挂载 $CHAIN_FORWARD"; issues=$((issues + 1))
    }
    iptables -C "$CHAIN_FORWARD" -m conntrack --ctstate INVALID -j DROP 2>/dev/null || {
        warn "缺少 Conntrack INVALID 丢弃规则"; issues=$((issues + 1))
    }

    local wan; wan=$(get_wan_iface)
    local f
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        local iface
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"
            issues=$((issues + 1))
            continue
        }

        iptables -C "$CHAIN_FORWARD" -i "$iface" -o "$wan" -m conntrack \
            --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || {
            warn "缺少 Conntrack 出站规则: $iface -> $wan"
            issues=$((issues + 1))
        }
        iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$iface" -m conntrack \
            --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || {
            warn "缺少 Conntrack 回程规则: $wan -> $iface"
            issues=$((issues + 1))
        }
        iptables -C "$CHAIN_FORWARD" -i "$wan" -o "$iface" -m conntrack \
            ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null || {
            warn "缺少 WAN 新建/非回程流量拒绝规则: $wan -> $iface"
            issues=$((issues + 1))
        }

        # INPUT 端口检查
        local port
        port=$(iface_listen_port "$iface")
        if [ -n "$port" ] && [ -n "$wan" ]; then
            iptables -C INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT 2>/dev/null || \
                iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null || {
                warn "缺少 INPUT 放行: $iface port=$port"
                issues=$((issues + 1))
            }
        fi

        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            iptables -t nat -C "$CHAIN_SNAT" -s "$dip" -o "$wan" \
                -j SNAT --to-source "$pub" 2>/dev/null || {
                warn "缺少 SNAT: $dip => $pub"
                issues=$((issues + 1))
            }
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
        done

    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }

    if [ "$issues" -eq 0 ]; then
        ok "健康检查通过"
        return 0
    fi
    warn "发现 $issues 个问题, 建议执行菜单 10 (reconcile)"
    return 1
}

diagnose_impl() {
    local iface; iface=$(select_interface) || return $?

    printf '\n=== 诊断: %s ===\n' "$iface"
    printf '配置文件: '
    if conf_exists "$iface"; then
        echo -n "存在, "
        wg-quick strip "$iface" >/dev/null 2>&1 && echo "语法正确" || echo "语法错误"
    else
        echo "不存在"
    fi

    printf '服务状态: %s\n' \
        "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || echo unknown)"
    printf '接口状态: %s\n' \
        "$(iface_link_exists "$iface" && echo 存在 || echo 不存在)"
    printf '内核模块: %s\n' \
        "$(lsmod | grep -q wireguard && echo 已加载 || echo 未加载)"
    printf 'WAN 接口: %s\n' "$(get_wan_iface)"
    printf '监听端口: %s\n' "$(iface_listen_port "$iface")"
    printf '链计数: SNAT=%s FWD=%s\n' \
        "$(iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | grep -c '^-A' || true)" \
        "$(iptables -S "$CHAIN_FORWARD" 2>/dev/null | grep -c '^-A' || true)"
}

#-------------------------------------------------------------------------------
# 依赖安装
#-------------------------------------------------------------------------------
install_dependencies() {
    info "安装依赖..."
    export DEBIAN_FRONTEND=noninteractive

    [ -f /etc/os-release ] || { err "无法识别系统"; return 1; }
    # shellcheck disable=SC1091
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
                # 老版本 Debian 需要 backports
                echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" \
                    > /etc/apt/sources.list.d/backports.list
                apt-get update >/dev/null 2>&1
                apt-get install -y -t "${VERSION_CODENAME}-backports" \
                    wireguard-tools >/dev/null 2>&1 || true
            else
                apt-get install -y wireguard-tools >/dev/null 2>&1 || true
            fi
            ;;
        ubuntu)
            # 现代 Ubuntu 已自带 wireguard-tools, 无需 PPA
            if ! apt-get install -y wireguard-tools >/dev/null 2>&1; then
                warn "默认源安装失败, 尝试启用 universe 后重试"
                add-apt-repository -y universe >/dev/null 2>&1 || true
                apt-get update >/dev/null 2>&1
                apt-get install -y wireguard-tools >/dev/null 2>&1 || \
                    warn "wireguard-tools 安装失败, 请手动安装"
            fi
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
    install_self
    install_persistence_service

    ok "依赖安装完成"
}

optimize_system() {
    info "系统优化..."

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

    local p
    for p in "${params[@]}"; do
        grep -qxF "$p" /etc/sysctl.conf 2>/dev/null || echo "$p" >> /etc/sysctl.conf
        done

    modprobe tcp_bbr 2>/dev/null || true
    sysctl -p >/dev/null 2>&1 || true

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
# 自安装
#-------------------------------------------------------------------------------
install_self() {
    local self
    self=$(readlink -f "$0" 2>/dev/null || echo "")
    [ -n "$self" ] || { warn "无法定位脚本自身路径"; return 1; }

    if [ "$self" = "$SELF_INSTALL_PATH" ]; then
        return 0
    fi

    install -m 755 "$self" "$SELF_INSTALL_PATH" || {
        warn "安装到 $SELF_INSTALL_PATH 失败"
    return 1
    }
    ok "已部署到 $SELF_INSTALL_PATH"
}

#-------------------------------------------------------------------------------
# systemd 自愈服务
#-------------------------------------------------------------------------------
install_persistence_service() {
    info "安装自愈服务..."

    if [ ! -x "$SELF_INSTALL_PATH" ]; then
        install_self || {
            err "自安装失败, 无法安装自愈服务"
    return 1
        }
    fi

    cat > "$SVC_FILE" <<EOF
[Unit]
Description=WireGuard Subnet reconcile (self-heal iptables rules)
Documentation=file:${SELF_INSTALL_PATH}
After=network-online.target wg-quick.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SELF_INSTALL_PATH} --reconcile
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

    cat > "$TIMER_FILE" <<EOF
[Unit]
Description=Periodic WireGuard Subnet reconcile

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
    systemctl enable  "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl restart "$SVC_NAME.timer" >/dev/null 2>&1 || true
    systemctl start   "$SVC_NAME.service" >/dev/null 2>&1 || true

    ok "自愈服务已安装 (每 15 分钟 reconcile)"
}

uninstall_persistence_service() {
    systemctl stop    "$SVC_NAME.timer"   2>/dev/null || true
    systemctl disable "$SVC_NAME.timer"   2>/dev/null || true
    systemctl stop    "$SVC_NAME.service" 2>/dev/null || true
    rm -f "$TIMER_FILE" "$SVC_FILE"
    systemctl daemon-reload
    ok "自愈服务已移除"
}

#-------------------------------------------------------------------------------
# 完全卸载
#-------------------------------------------------------------------------------
uninstall_all_impl() {
    read -rp "确认完全卸载？将删除所有本脚本创建的接口和规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."

    local wan f iface
    wan=$(get_wan_iface)

    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')

        info "处理接口 $iface..."
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
                _del_snat "$dip" "$pub" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)

        _del_forward "$iface" "$wan"

        local port
        port=$(iface_listen_port "$iface")
        [ -n "$port" ] && _del_input_rule "$wan" "$port"

        systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
        systemctl disable "wg-quick@${iface}" 2>/dev/null || true
        if iface_link_exists "$iface"; then
            ip link delete "$iface" 2>/dev/null || true
        fi

        rm -f "${CONFIG_DIR}/${iface}.conf"
        rm -rf "${CLIENT_DIR}/${iface}"
        rm -f "$f"
        done

    uninstall_persistence_service

    iptables -t nat -D POSTROUTING -j "$CHAIN_SNAT"    2>/dev/null || true
    _remove_legacy_dnat || warn "清理旧 WG_DNAT 链失败"
    iptables         -D FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || true

    iptables -t nat -F "$CHAIN_SNAT"    2>/dev/null || true
    iptables -t nat -X "$CHAIN_SNAT"    2>/dev/null || true
    iptables         -F "$CHAIN_FORWARD" 2>/dev/null || true
    iptables         -X "$CHAIN_FORWARD" 2>/dev/null || true

    rm -f "$PUBLIC_IP_FILE"
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true

    save_rules
    ok "卸载完成"
}

#-------------------------------------------------------------------------------
# 菜单
#-------------------------------------------------------------------------------
main_menu() {
    while true; do
        printf '\n%s===== WireGuard Subnet v%s =====%s\n' \
            "$C_BLU" "$SCRIPT_VERSION" "$C_RST"
        printf 'WAN: %s | 内核: %s\n' \
            "$(get_wan_iface)" "$(uname -r)"
        cat <<'EOF'
 1) 安装依赖与自愈服务
 2) 创建 WireGuard 接口
 3) 添加路由型客户端
 4) 添加下游设备 (独立公网 IP + SNAT)
 5) 删除下游设备
 6) 显示当前映射
 7) 显示接口状态
 8) 重启接口
 9) 删除接口
10) 重建所有规则 (reconcile)
11) 健康检查
12) 防火墙状态
13) 诊断接口
14) 重新安装/更新自愈服务
15) 移除自愈服务
16) 完全卸载
17) 退出
EOF
        local c
        read -rp "选择 [1-17]: " c || { info "再见"; exit 0; }
        case "$c" in
            1)  install_dependencies ;;
            2)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" create_interface_impl ;;
            3)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" add_client_impl ;;
            4)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" add_downstream_impl ;;
            5)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" delete_downstream_impl ;;
            6)  show_mappings_impl ;;
            7)  check_dependencies && show_interface_status_impl ;;
            8)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" restart_interface_impl ;;
            9)  check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" delete_interface_impl ;;
            10) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" reconcile_impl ;;
            11) check_dependencies && health_check_impl ;;
            12) show_firewall_status ;;
            13) check_dependencies && diagnose_impl ;;
            14) install_persistence_service ;;
            15) uninstall_persistence_service ;;
            16) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_all_impl ;;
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
--reconcile   从 JSON 重建 iptables (供 systemd 调用)
--health      健康检查
--version     版本
-h, --help    帮助
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "需要 root 权限"

    case "${1:-}" in
        --reconcile) reconcile_cli;         exit $? ;;
        --health)    health_check_impl;     exit $? ;;
        --version)   printf '%s\n' "$SCRIPT_VERSION"; exit 0 ;;
        -h|--help)   usage;                 exit 0 ;;
        "")          main_menu ;;
        *)           usage;                 exit 1 ;;
    esac
}

main "$@"
