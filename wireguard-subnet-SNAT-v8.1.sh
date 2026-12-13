#!/bin/bash
#===============================================================================
# WireGuard Subnet SNAT v8.1 — Long-term Stability Edition
#
# 状态模型:
#   /etc/wireguard/route_mappings_<iface>.json    ← 唯一真相源
#   /var/lib/wireguard-subnet/reserved_ip          ← 服务器自身 IP
#   nftables 专属表                                 ← 从上两者派生, 随时可重建
#
# 操作原则:
#   1. 任何写操作在锁保护下进行
#   2. 任何状态变更先落磁盘 (原子), 再应用到运行态
#   3. 任何失败都回滚磁盘, 保持一致性
#   4. reconcile 从 JSON 以单个 nftables 事务重建规则
#
# v8.1 修复:
#   P0: 删除接口时清理 INPUT 端口规则
#   P0: 重启接口前先校验配置语法
#   P0: 添加客户端时校验接口公钥非空
#   P0: 添加客户端时检查同名文件
#   P1: 下游映射变更后通过 nftables 事务重建规则
#   P1: 公网 IP 检测排除 CGNAT / 保留段
#   P1: 下游子网列表过滤 /32
#   P1: 移除废弃的 WireGuard PPA
#   P2: IFS 作用域修正, 无 WAN 时 reconcile 返回非零
#   P2: 拒绝 0.0.0.0/0 子网
#   P2: DEBUG 不再写入日志文件
#   P3: 端口冲突检测 / INPUT 限制 -i WAN / 客户端掩码派生 / 端点选择
#===============================================================================

set -uo pipefail

readonly SCRIPT_VERSION="8.1.0"

#-------------------------------------------------------------------------------
# 路径
#-------------------------------------------------------------------------------
readonly CONFIG_DIR="/etc/wireguard"
readonly CLIENT_DIR="${CONFIG_DIR}/clients"
readonly STATE_DIR="/var/lib/wireguard-subnet"
readonly LOG_FILE="/var/log/wireguard-subnet.log"
readonly LOCK_FILE="/var/lock/wireguard-subnet.lock"

readonly PUBLIC_IP_FILE="${CONFIG_DIR}/public_ips.txt"
readonly RESERVED_IP_FILE="${STATE_DIR}/reserved_ip"
readonly SYSCTL_FILE="/etc/sysctl.d/99-wireguard-subnet.conf"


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

    # Require canonical decimal octets: reject signs, oversized values and
    # leading-zero forms that different networking tools may parse differently.
    [[ "$a" =~ ^(0|[1-9][0-9]{0,2})$ && \
       "$b" =~ ^(0|[1-9][0-9]{0,2})$ && \
       "$c" =~ ^(0|[1-9][0-9]{0,2})$ && \
       "$d" =~ ^(0|[1-9][0-9]{0,2})$ ]] || {
        err "IP 格式无效: $ip"; return 1
    }
    ((10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255)) || {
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
    [[ "$mask" =~ ^[0-9]+$ ]] && ((10#$mask <= 32)) || {
        err "掩码无效: $mask"; return 1
    }
    # 拒绝数值等于 0 的默认路由 (会吞掉全部路由)
    [ "$ip" = "0.0.0.0" ] && ((10#$mask == 0)) && {
        err "不允许 0.0.0.0/0"; return 1
    }
    return 0
}

validate_port() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && ((1 <= $1 && $1 <= 65535)) || {
        err "端口无效: ${1:-}"; return 1
    }
}
# Server-side IPv4 route overlap validation.
ipv4_to_uint() {
    local ip="${1:-}" a b c d
    validate_ip "$ip" || return 1
    IFS=. read -r a b c d <<< "$ip"
    printf '%u\n' "$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))"
}
cidr_to_range() {
    local cidr="${1:-}" ip mask addr bits mask_value first last
    validate_subnet "$cidr" || return 1
    ip="${cidr%/*}"; mask="${cidr#*/}"; bits=$((10#$mask))
    addr=$(ipv4_to_uint "$ip") || return 1
    if (( bits == 0 )); then mask_value=0; else mask_value=$(( (0xffffffff << (32 - bits)) & 0xffffffff )); fi
    first=$((addr & mask_value)); last=$((first | (0xffffffff ^ mask_value)))
    printf '%s %s\n' "$first" "$last"
}
cidr_overlaps() {
    local af al bf bl
    read -r af al <<< "$(cidr_to_range "$1")" || return 1
    read -r bf bl <<< "$(cidr_to_range "$2")" || return 1
    (( af <= bl && bf <= al ))
}
list_config_cidrs() {
    local root="${1:-$CONFIG_DIR}" conf iface section
    for conf in "$root"/*.conf; do
        [ -f "$conf" ] || continue; iface=$(basename "$conf" .conf)
        awk '/^\[Interface\]/{s=1;next} /^\[/{s=0} s && /^[[:space:]]*Address[[:space:]]*=/{sub(/^[^=]*=/, "");print}' "$conf" | tr ',' '\n' | sed 's/[[:space:]]//g' | while IFS= read -r section; do case "$section" in *.*/*) printf 'I|%s|%s\n' "$iface" "$section";; esac; done
        awk '/^\[Peer\]/{p=1;next} /^\[/{p=0} p && /^[[:space:]]*AllowedIPs[[:space:]]*=/{sub(/^[^=]*=/, "");print}' "$conf" | tr ',' '\n' | sed 's/[[:space:]]//g' | while IFS= read -r section; do case "$section" in *.*/*) printf 'P|%s|%s\n' "$iface" "$section";; esac; done
    done
}
assert_cidr_unclaimed() {
    local candidate="$1" root="${2:-$CONFIG_DIR}" row kind iface route
    while IFS='|' read -r kind iface route; do
        [ -n "$route" ] || continue
        cidr_to_range "$route" >/dev/null || { err "现有服务器路由 CIDR 无效: $iface $route"; return 1; }
        if cidr_overlaps "$candidate" "$route"; then err "路由冲突: $candidate 与 $iface 的 $route 重叠"; return 1; fi
    done < <(list_config_cidrs "$root")
    return 0
}
# Verify a selected downstream LAN is represented by exactly one Peer on
# the selected interface and does not overlap any other server/Peer route.
assert_peer_subnet_unambiguous() {
    local candidate="$1" current_iface="$2" root="${3:-$CONFIG_DIR}"
    local row kind iface route matches=0
    while IFS='|' read -r kind iface route; do
        [ -n "$route" ] || continue
        cidr_to_range "$route" >/dev/null || {
            err "现有服务器路由 CIDR 无效: $iface $route"
            return 1
        }
        if [ "$kind" = "P" ] && [ "$iface" = "$current_iface" ] && [ "$route" = "$candidate" ]; then
            matches=$((matches + 1))
            continue
        fi
        if cidr_overlaps "$candidate" "$route"; then
            err "下游子网路由歧义: $candidate 与 $iface 的 $route 重叠"
            return 1
        fi
    done < <(list_config_cidrs "$root")
    [ "$matches" -eq 1 ] || {
        err "下游子网 $candidate 在接口 $current_iface 上必须且只能属于一个 Peer (实际: $matches)"
        return 1
    }
    return 0
}

assert_tunnel_ip_available() {
    local candidate="$1" current_iface="$2" root="${3:-$CONFIG_DIR}" row kind iface route host
    while IFS='|' read -r kind iface route; do
        [ -n "$route" ] || continue
        if [ "$kind" = I ]; then
            host="${route%/*}"
            if [ "$iface" = "$current_iface" ]; then
                [ "$host" != "$candidate" ] || { err "隧道 IP $candidate 与本接口服务器地址冲突"; return 1; }
            elif cidr_overlaps "$candidate/32" "$route"; then
                err "隧道 IP $candidate 落入其他接口 $iface 的地址网段 $route"
                return 1
            fi
            continue
        fi
        cidr_to_range "$route" >/dev/null || { err "现有 Peer AllowedIPs 无效: $iface $route"; return 1; }
        if cidr_overlaps "$candidate/32" "$route"; then err "隧道 IP $candidate 与接口 $iface 的 Peer 路由 $route 冲突"; return 1; fi
    done < <(list_config_cidrs "$root")
    return 0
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
    [ "$a" -eq 192 ] && [ "$b" -eq 0 ] && return 0    # IETF special-purpose
    [ "$a" -eq 192 ] && [ "$b" -eq 88 ] && [ "$c" -eq 99 ] && return 0
    [ "$a" -eq 192 ] && [ "$b" -eq 0 ] && [ "$c" -eq 2 ] && return 0  # TEST-NET-1
    [ "$a" -eq 198 ] && [ "$b" -ge 18 ] && [ "$b" -le 19 ] && return 0
    [ "$a" -eq 198 ] && [ "$b" -eq 51 ] && [ "$c" -eq 100 ] && return 0 # TEST-NET-2
    [ "$a" -eq 203 ] && [ "$b" -eq 0 ] && [ "$c" -eq 113 ] && return 0 # TEST-NET-3
    [ "$a" -ge 224 ] && return 0                      # multicast + reserved
    [ "$a" -eq 255 ] && [ "$b" -eq 255 ] && [ "$c" -eq 255 ] && [ "$d" -eq 255 ] && return 0
    return 1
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

record_managed_interface() {
    local iface="$1" state_root="${2:-$STATE_DIR}" manifest tmp
    validate_iface "$iface" || return 1
    mkdir -p "$state_root" || return 1
    manifest="$state_root/managed_interfaces"
    tmp=$(mktemp "${manifest}.XXXXXX") || return 1
    if [ -f "$manifest" ]; then
        grep -Fxv "$iface" "$manifest" > "$tmp" || {
            [ "$?" -eq 1 ] || { rm -f "$tmp"; return 1; }
        }
    fi
    printf "%s\n" "$iface" >> "$tmp"
    sort -u "$tmp" -o "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$manifest"
}

forget_managed_interface() {
    local iface="$1" state_root="${2:-$STATE_DIR}" manifest tmp
    validate_iface "$iface" || return 1
    manifest="$state_root/managed_interfaces"
    [ -f "$manifest" ] || return 0
    tmp=$(mktemp "${manifest}.XXXXXX") || return 1
    grep -Fxv "$iface" "$manifest" > "$tmp" || {
        [ "$?" -eq 1 ] || { rm -f "$tmp"; return 1; }
    }
    if [ ! -s "$tmp" ]; then
        rm -f "$manifest" "$tmp"
        return 0
    fi
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$manifest"
}

list_managed_interfaces() {
    local config_root="${1:-$CONFIG_DIR}" state_root="${2:-$STATE_DIR}" f iface
    declare -A seen=()
    if [ -f "$state_root/managed_interfaces" ]; then
        while IFS= read -r iface; do
            validate_iface "$iface" >/dev/null 2>&1 || continue
            seen["$iface"]=1
        done < "$state_root/managed_interfaces"
    fi
    for f in "$config_root"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed "s/^route_mappings_//; s/\.json$//")
        validate_iface "$iface" >/dev/null 2>&1 || continue
        seen["$iface"]=1
    done
    for f in "$config_root"/*.conf; do
        [ -f "$f" ] || continue
        grep -q "^# Managed-By: wg-subnet$" "$f" || continue
        iface=$(basename "$f" .conf)
        validate_iface "$iface" >/dev/null 2>&1 || continue
        seen["$iface"]=1
    done
    printf "%s\n" "${!seen[@]}" | sort
}

stop_managed_interface() {
    local iface="$1"
    validate_iface "$iface" || return 1
    systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || true
    if systemctl is-active --quiet "wg-quick@${iface}" 2>/dev/null; then
        err "接口服务仍处于 active 状态，拒绝删除配置: $iface"
        return 1
    fi
    if iface_link_exists "$iface"; then
        ip link delete "$iface" >/dev/null 2>&1 || {
            err "无法停止接口设备: $iface"
            return 1
        }
    fi
    if iface_link_exists "$iface"; then
        err "接口设备仍存在，拒绝删除配置: $iface"
        return 1
    fi
    return 0
}

# 读取接口的 ListenPort
iface_listen_port() {
    local root="${2:-$CONFIG_DIR}"
    awk -F'=' '/^ListenPort/ {gsub(/ /,"",$2); print $2}' \
        "${root}/$1.conf" 2>/dev/null | head -1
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
    local deps=(wg wg-quick nft jq qrencode curl ip flock)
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
# nftables 原语
#-------------------------------------------------------------------------------
validate_nft_ifname() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || {
        err "网络接口名不适用于 nftables: ${1:-}"
        return 1
    }
}

ensure_nftables() {
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    nft list table ip wg_subnet >/dev/null 2>&1 || nft add table ip wg_subnet || return 1
    nft list chain ip wg_subnet forward >/dev/null 2>&1 || nft add chain ip wg_subnet forward '{ type filter hook forward priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet input >/dev/null 2>&1 || nft add chain ip wg_subnet input '{ type filter hook input priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || nft add chain ip wg_subnet postrouting '{ type nat hook postrouting priority srcnat; policy accept; }' || return 1

    nft list chain ip wg_subnet forward 2>/dev/null | grep -Fq 'type filter hook forward' || {
        err "ip wg_subnet forward 链不是预期的 forward base chain，拒绝覆盖"
        return 1
    }
    nft list chain ip wg_subnet input 2>/dev/null | grep -Fq 'type filter hook input' || {
        err "ip wg_subnet input 链不是预期的 input base chain，拒绝覆盖"
        return 1
    }
    nft list chain ip wg_subnet postrouting 2>/dev/null | grep -Fq 'type nat hook postrouting' || {
        err "ip wg_subnet postrouting 链不是预期的 NAT base chain，拒绝覆盖"
        return 1
    }
}

# Render the complete owned ruleset. nft -f applies this file as one kernel
# transaction: a failed flush/add batch leaves the previous active rules intact.
build_nft_batch() {
    local output="$1" wan="$2" config_root="${3:-$CONFIG_DIR}"
    local mf iface port dip pub
    validate_nft_ifname "$wan" || return 1
    {
        printf '%s\n' \
            'flush chain ip wg_subnet forward' \
            'flush chain ip wg_subnet input' \
            'flush chain ip wg_subnet postrouting'
        for mf in "$config_root"/route_mappings_*.json; do
            [ -f "$mf" ] || continue
            iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
            validate_iface "$iface" || return 1
            validate_nft_ifname "$iface" || return 1
            port=$(iface_listen_port "$iface" "$config_root")
            if [ -n "$port" ]; then
                validate_port "$port" || return 1
                printf 'add rule ip wg_subnet input iifname "%s" udp dport %s accept comment "wg-subnet-managed"\n' "$wan" "$port"
            fi
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" accept comment "wg-subnet-managed"\n' "$iface" "$wan"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" ct state established,related accept comment "wg-subnet-managed"\n' "$wan" "$iface"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" drop comment "wg-subnet-managed"\n' "$wan" "$iface"
            while IFS=$'\t' read -r dip pub; do
                [ -n "$dip" ] && [ -n "$pub" ] || continue
                validate_ip "$dip" || return 1
                validate_ip "$pub" || return 1
                printf 'add rule ip wg_subnet postrouting ip saddr %s oifname "%s" snat to %s comment "wg-subnet-managed"\n' "$dip" "$wan" "$pub"
            done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        done
    } > "$output"
}

# One-time migration cleanup: remove only the old, script-owned iptables
# chains and their exact jump hooks. Never flush a built-in chain or ruleset.
cleanup_legacy_iptables_persistence() {
    local rules_file="${1:-/etc/iptables/rules.v4}" tmp
    [ -f "$rules_file" ] || return 0
    tmp=$(mktemp "${rules_file}.XXXXXX") || return 1
    if ! awk '
        /^:WG_(SNAT|FORWARD|DNAT)[[:space:]]/ { next }
        /^-A WG_(SNAT|FORWARD|DNAT)([[:space:]]|$)/ { next }
        /^-A POSTROUTING -j WG_SNAT([[:space:]]|$)/ { next }
        /^-A FORWARD -j WG_FORWARD([[:space:]]|$)/ { next }
        /^-A PREROUTING -j WG_DNAT([[:space:]]|$)/ { next }
        { print }
    ' "$rules_file" > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if cmp -s "$rules_file" "$tmp"; then
        rm -f "$tmp"
        return 0
    fi
    chmod --reference="$rules_file" "$tmp" 2>/dev/null || chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$rules_file" || {
        rm -f "$tmp"
        return 1
    }
}

remove_legacy_iptables_rules() {
    command -v iptables >/dev/null 2>&1 || return 0
    while iptables -t nat -C POSTROUTING -j WG_SNAT 2>/dev/null; do
        iptables -t nat -D POSTROUTING -j WG_SNAT || return 1
    done
    while iptables -C FORWARD -j WG_FORWARD 2>/dev/null; do
        iptables -D FORWARD -j WG_FORWARD || return 1
    done
    while iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; do
        iptables -t nat -D PREROUTING -j WG_DNAT || return 1
    done
    if iptables -t nat -L WG_SNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_SNAT && iptables -t nat -X WG_SNAT || return 1
    fi
    if iptables -L WG_FORWARD >/dev/null 2>&1; then
        iptables -F WG_FORWARD && iptables -X WG_FORWARD || return 1
    fi
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_DNAT && iptables -t nat -X WG_DNAT || return 1
    fi
}

# Runtime state is restored at boot by the owned systemd reconcile service.

# nft -f submits all flush/add operations in one kernel transaction.
apply_nft_batch() {
    local batch="$1"
    nft -c -f "$batch" || return 1
    nft -f "$batch" || return 1
}

reconcile_impl() {
    local quiet="${1:-0}"
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    command -v jq  >/dev/null 2>&1 || { err "jq 未安装"; return 1; }
    validate_public_ip_state || { err "公网 IP 池或映射状态校验失败，保留当前防火墙规则"; return 1; }

    local wan
    wan=$(get_wan_iface)
    if [ -z "$wan" ]; then
        err "未找到默认 WAN 接口，保留现有 nftables SNAT/FORWARD 规则，不执行防火墙变更"
        return 1
    fi
    validate_nft_ifname "$wan" || return 1

    local mf iface preflight_port
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
        validate_iface "$iface" || { err "映射文件接口名无效: $mf"; return 1; }
        conf_exists "$iface" || { err "映射文件对应接口配置缺失: $iface"; return 1; }
        validate_nft_ifname "$iface" || return 1
        preflight_port=$(iface_listen_port "$iface")
        if [ -n "$preflight_port" ]; then
            validate_port "$preflight_port" || return 1
        fi
    done

    ensure_nftables || { err "初始化 nftables 专属表/链失败"; return 1; }
    mkdir -p "$STATE_DIR" || return 1
    local batch
    batch=$(mktemp "${STATE_DIR}/nft-reconcile.XXXXXX") || return 1
    if ! build_nft_batch "$batch" "$wan"; then
        rm -f "$batch"
        err "生成 nftables 规则事务失败，保留当前活动规则"
        return 1
    fi
    if ! apply_nft_batch "$batch"; then
        rm -f "$batch"
        printf '%s\n' "nftables transaction validation/application failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "nftables 事务验证或应用失败；内核事务失败时保留事务前规则，请检查 nftables 错误"
        return 1
    fi
    rm -f "$batch"

    remove_legacy_iptables_rules || {
        printf '%s\n' "legacy iptables runtime cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "nftables 已应用，但旧版专属 iptables 链清理失败"
        return 1
    }
    cleanup_legacy_iptables_persistence || {
        printf '%s\n' "legacy iptables persistence cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "旧版 rules.v4 中的专属链清理失败，保留原文件并报告错误"
        return 1
    }
    date +%s > "${STATE_DIR}/last_reconcile"
    rm -f "${STATE_DIR}/reconcile_failed"
    [ "$quiet" = "1" ] || ok "nftables reconcile 完成"
    return 0
}

reconcile_cli() {
    with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1
}

#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
_list_used_public_ips() {
    local config_root="${1:-$CONFIG_DIR}" f
    for f in "$config_root"/route_mappings_*.json; do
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
    info "仅检测服务器网卡实际持有的全局 IPv4 地址..."
    local cands=() ip
    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        validate_ip "$ip" || continue
        is_private_ip "$ip" && continue
        cands+=("$ip")
    done < <(ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    if [ "${#cands[@]}" -eq 0 ]; then
        err "未发现服务器网卡持有的公网 IPv4。请人工核实上游路由后写入 $PUBLIC_IP_FILE"
        return 1
    fi

    printf '%s\n' "${cands[@]}" | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE" || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1

    ok "已记录服务器网卡实际持有的公网 IPv4:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
# A persisted SNAT key must be a usable host address inside exactly one
# downstream Peer LAN on the interface named by its mapping file.
assert_downstream_ip_owned() {
    local dip="$1" map_iface="$2" root="${3:-$CONFIG_DIR}"
    local ipnum row kind iface route first last matches=0 a b c d
    validate_ip "$dip" || return 1
    IFS=. read -r a b c d <<< "$dip"
    ((10#$d >= 2 && 10#$d <= 254)) || {
        err "下游映射地址不能是 /24 网络、网关保留或广播地址: $dip"
        return 1
    }
    ipnum=$(ipv4_to_uint "$dip") || return 1
    while IFS='|' read -r kind iface route; do
        [ "$kind" = "P" ] || continue
        read -r first last <<< "$(cidr_to_range "$route")" || return 1
        if (( ipnum >= first && ipnum <= last )); then
            [ "$iface" = "$map_iface" ] || {
                err "下游 IP $dip 属于其他接口 $iface 的 Peer 路由"
                return 1
            }
            matches=$((matches + 1))
        fi
    done < <(list_config_cidrs "$root")
    [ "$matches" -eq 1 ] || {
        err "下游 IP $dip 必须且只能属于接口 $map_iface 的一个 Peer LAN (实际: $matches)"
        return 1
    }
}

# Validate the operator-approved SNAT pool and all persisted mappings before
# touching live firewall rules. Pool entries are canonical, unique IPv4s;
# the reserved server address must be a member; each public IP may map once.
validate_public_ip_state() {
    local config_root="${1:-$CONFIG_DIR}" pool_file="${2:-$PUBLIC_IP_FILE}" reserved_file="${3:-$RESERVED_IP_FILE}"
    [ -s "$pool_file" ] || { err "公网 SNAT 地址池为空"; return 1; }
    local -A pool=() used_public=()
    local ip reserved="" f dip pub map_iface
    while IFS= read -r ip || [ -n "$ip" ]; do
        [ -n "$ip" ] || continue
        validate_ip "$ip" || { err "公网地址池包含无效 IPv4: $ip"; return 1; }
        is_private_ip "$ip" && { err "公网地址池包含非公网 IPv4: $ip"; return 1; }
        [ -z "${pool[$ip]:-}" ] || { err "公网地址池存在重复地址: $ip"; return 1; }
        pool["$ip"]=1
    done < "$pool_file"

    if [ -f "$reserved_file" ]; then
        reserved=$(cat "$reserved_file") || return 1
        validate_ip "$reserved" || { err "服务器保留公网 IP 无效"; return 1; }
        [ -n "${pool[$reserved]:-}" ] || {
            err "服务器保留公网 IP 不在 SNAT 地址池中: $reserved"
            return 1
        }
    fi

    for f in "$config_root"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        map_iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        jq -e 'type == "object"' "$f" >/dev/null 2>&1 || {
            err "映射文件不是有效 JSON 对象: $f"
            return 1
        }
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || {
                err "映射文件存在空地址项: $f"
                return 1
            }
            assert_downstream_ip_owned "$dip" "$map_iface" "$config_root" || return 1
            validate_ip "$pub" || { err "映射公网 IPv4 无效: $pub"; return 1; }
            is_private_ip "$pub" && { err "映射使用了非公网地址: $pub"; return 1; }
            [ -n "${pool[$pub]:-}" ] || {
                err "映射公网地址不在已核准地址池: $pub ($f)"
                return 1
            }
            [ -z "${used_public[$pub]:-}" ] || {
                err "同一公网 IP 被重复分配: $pub"
                return 1
            }
            used_public["$pub"]=1
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f")
    done
    return 0
}

init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR"
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    [ -s "$PUBLIC_IP_FILE" ] || { err "公网 IP 池为空: $PUBLIC_IP_FILE"; return 1; }
    local pool_ip
    while IFS= read -r pool_ip; do
        [ -n "$pool_ip" ] || continue
        validate_ip "$pool_ip" || { err "公网 IP 池包含无效地址: $pool_ip"; return 1; }
        is_private_ip "$pool_ip" && { err "公网 IP 池包含非公网地址: $pool_ip"; return 1; }
    done < "$PUBLIC_IP_FILE"
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1
    validate_public_ip_state || return 1

    ensure_nftables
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
    local wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "未找到默认 WAN 接口，拒绝创建无法安全放行的接口"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"
    assert_cidr_unclaimed "$server_ip" || return 1

    local port priv pub
    port=$(_alloc_listen_port) || { err "无法分配监听端口"; return 1; }
    priv=$(wg genkey)
    pub=$(printf '%s' "$priv" | wg pubkey)

    record_managed_interface "$iface" || { err "无法记录接口所有权"; return 1; }
    cat > "${CONFIG_DIR}/${iface}.conf" <<EOF
# Managed-By: wg-subnet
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
        forget_managed_interface "$iface" || true
        err "接口启动失败"; return 1
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    reconcile_impl 1 || {
        err "防火墙规则重建失败，回收新建接口"
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        ip link delete "$iface" >/dev/null 2>&1 || true
        rm -f "${CONFIG_DIR}/$iface.conf" "$mf"
        rm -rf "${CLIENT_DIR}/$iface"
        forget_managed_interface "$iface" || true
        reconcile_impl 1 || warn "接口回收后 nftables 规则重建仍失败"
        return 1
    }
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
    reconcile_impl 1 || {
        err "接口已启动，但 nftables 规则同步失败"
        return 1
    }
    ok "接口 $iface 已重启"
}

delete_interface_impl() {
    local iface mf staged_mapping="" wan
    iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    wan=$(get_wan_iface)
    [ -n "$wan" ] || {
        err "WAN 不可用，拒绝删除接口以免留下旧 nftables 规则"
        return 1
    }
    mf=$(mapping_file "$iface")
    stop_managed_interface "$iface" || return 1

    if [ -f "$mf" ]; then
        staged_mapping=$(mktemp "${mf}.delete.XXXXXX") || return 1
        rm -f "$staged_mapping"
        mv "$mf" "$staged_mapping" || {
            rm -f "$staged_mapping"
            start_interface_impl "$iface" || warn "映射暂存失败后接口未能重新启动"
            err "暂存接口映射失败，未删除配置"
            return 1
        }
    fi

    if ! reconcile_impl 1; then
        if [ -n "$staged_mapping" ] && [ -f "$staged_mapping" ]; then
            mv "$staged_mapping" "$mf" || err "恢复接口映射失败: $mf"
        fi
        start_interface_impl "$iface" || warn "接口规则同步失败后，接口未能自动重新启动"
        err "nftables 规则同步失败，保留接口配置；请修复 WAN/映射后重试"
        return 1
    fi

    [ -n "$staged_mapping" ] && rm -f "$staged_mapping"
    systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || warn "接口服务自启动状态未能清除: $iface"
    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"
    forget_managed_interface "$iface" || warn "接口所有权记录未能清除: $iface"
    ok "接口 $iface 已删除，nftables 规则已同步"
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
    assert_cidr_unclaimed "$subnet" || return 1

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
    assert_tunnel_ip_available "$client_ip" || return 1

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
DNS = 8.8.8.8, 8.8.4.4, 1.1.1.1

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

    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/$iface.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | \
        grep -vE '/3[0-2]$' | sort -u
    )
    if [ "${#subnets[@]}" -eq 0 ]; then
        err "接口 $iface 上没有可分配的客户端子网"
        return 1
    fi

    info "接口 $iface 上已有的子网:"
    local i
    for i in "${!subnets[@]}"; do
        info "  $((i + 1))) ${subnets[$i]}"
    done

    local choice
    read -rp "选择子网 [1-${#subnets[@]}]: " choice || return 1
    [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && \
        [ "$choice" -le "${#subnets[@]}" ] || { err "无效选择"; return 1; }
    local subnet="${subnets[$((choice - 1))]}"
    [ "${subnet#*/}" -eq 24 ] || { err "目前仅支持 /24 下游子网"; return 1; }
    assert_peer_subnet_unambiguous "$subnet" "$iface" || return 1

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}" || return 1
    jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
        err "映射文件格式无效: $mf"
        return 1
    }

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf")
    local base
    base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=() candidate found j
    for i in $(seq 2 254); do
        candidate="${base}$i"
        found=0
        for j in "${used_down[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && {
            avail+=("$candidate")
            [ "${#avail[@]}" -ge "$count" ] && break
        }
    done
    [ "${#avail[@]}" -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    [ "${#pubs[@]}" -eq "$count" ] || {
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
        return 1
    }

    # JSON 是唯一状态源：先备份，再原子更新，最后由 reconcile 一次性重建规则。
    local backup
    backup=$(mktemp "${mf}.backup.XXXXXX") || return 1
    cp -p "$mf" "$backup" || { rm -f "$backup"; return 1; }

    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
    done
    if ! atomic_jq "$mf" "$jq_filter"; then
        rm -f "$backup"
        err "写入映射失败"
        return 1
    fi

    if ! reconcile_impl 1; then
        warn "规则重建失败，恢复原映射状态"
        mv -f "$backup" "$mf" || {
            err "映射回滚失败: $mf"
            return 1
        }
        reconcile_impl 1 || warn "原状态防火墙恢复仍失败，请检查 nftables"
        return 1
    fi
    rm -f "$backup"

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
    jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
        err "映射文件格式无效: $mf"
        return 1
    }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口，拒绝修改映射"; return 1; }

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf"

    local target
    read -rp "输入内网 IP (或 all): " target || return 1
    if [ "$target" != "all" ]; then
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf") || return 1
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }
    else
        [ "$(jq 'length' "$mf")" -gt 0 ] || { info "没有下游映射"; return 0; }
    fi

    local backup
    backup=$(mktemp "${mf}.backup.XXXXXX") || return 1
    cp -p "$mf" "$backup" || { rm -f "$backup"; return 1; }

    if [ "$target" = "all" ]; then
        atomic_write_str "$mf" "{}" || { mv -f "$backup" "$mf"; return 1; }
    else
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            mv -f "$backup" "$mf"
            err "更新映射失败"
            return 1
        }
    fi

    if ! reconcile_impl 1; then
        warn "删除后的规则重建失败，恢复原映射"
        mv -f "$backup" "$mf" || {
            err "映射回滚失败: $mf"
            return 1
        }
        reconcile_impl 1 || warn "原状态防火墙恢复仍失败，请检查 nftables"
        return 1
    fi
    rm -f "$backup"

    [ "$target" = "all" ] && ok "所有下游映射已删除" || ok "下游映射已删除: $target"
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
    printf '\n%s===== nftables 防火墙状态 =====%s\n' "$C_BLU" "$C_RST"
    printf 'ip wg_subnet forward/input:\n'
    nft -a list table ip wg_subnet 2>/dev/null | sed 's/^/  /' || true
    printf '\nip wg_subnet postrouting:\n'
    nft -a list table ip wg_subnet 2>/dev/null | sed 's/^/  /' || true
    printf '\nconntrack: %s\n' "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== nftables 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0 wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { warn "未找到默认 WAN 接口"; issues=$((issues + 1)); }

    nft list chain ip wg_subnet forward >/dev/null 2>&1 || {
        warn "nftables forward chain 缺失"; issues=$((issues + 1))
    }
    nft list chain ip wg_subnet input >/dev/null 2>&1 || {
        warn "nftables input chain 缺失"; issues=$((issues + 1))
    }
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || {
        warn "nftables SNAT chain 缺失"; issues=$((issues + 1))
    }
    if nft list chain ip wg_subnet forward 2>/dev/null | grep -Fq 'type filter hook forward'; then
        :
    else
        warn "nftables forward 不是预期的 filter base chain"; issues=$((issues + 1))
    fi
    if nft list chain ip wg_subnet input 2>/dev/null | grep -Fq 'type filter hook input'; then
        :
    else
        warn "nftables input 不是预期的 filter base chain"; issues=$((issues + 1))
    fi
    if nft list chain ip wg_subnet postrouting 2>/dev/null | grep -Fq 'type nat hook postrouting'; then
        :
    else
        warn "nftables postrouting 不是预期的 NAT base chain"; issues=$((issues + 1))
    fi
    if [ -n "$wan" ]; then
        local managed_rules
        managed_rules=$(nft -a list table ip wg_subnet 2>/dev/null | grep 'comment "wg-subnet-managed"' || true)
        while IFS= read -r rule; do
            [ -n "$rule" ] || continue
            if [[ "$rule" != *"iifname \"$wan\" "* && "$rule" != *"oifname \"$wan\" "* ]]; then
                warn "发现旧 WAN 或非当前 WAN 的脚本托管规则: $rule"
                issues=$((issues + 1))
            fi
        done <<< "$managed_rules"
    fi
    if [ -f "${STATE_DIR}/reconcile_failed" ]; then
        warn "上次 nftables reconcile 失败: $(cat "${STATE_DIR}/reconcile_failed" 2>/dev/null)"
        issues=$((issues + 1))
    fi

    local f iface port dip pub forward_rules input_rules nat_rules
    forward_rules=$(nft -a list chain ip wg_subnet forward 2>/dev/null || true)
    input_rules=$(nft -a list chain ip wg_subnet input 2>/dev/null || true)
    nat_rules=$(nft -a list chain ip wg_subnet postrouting 2>/dev/null || true)
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"; issues=$((issues + 1)); continue
        }
        port=$(iface_listen_port "$iface")
        if [ -n "$wan" ]; then
            if [ -n "$port" ] && ! grep -Fq "iifname \"$wan\" udp dport $port accept" <<< "$input_rules"; then
                warn "缺少 nftables INPUT 放行: $iface port=$port"; issues=$((issues + 1))
            fi
            grep -Fq "iifname \"$iface\" oifname \"$wan\" accept" <<< "$forward_rules" || {
                warn "缺少 WG 到 WAN 转发规则: $iface"; issues=$((issues + 1))
            }
            grep -Fq "iifname \"$wan\" oifname \"$iface\" ct state established,related accept" <<< "$forward_rules" || {
                warn "缺少 Conntrack 回程规则: WAN -> $iface"; issues=$((issues + 1))
            }
            grep -Fq "iifname \"$wan\" oifname \"$iface\" drop" <<< "$forward_rules" || {
                warn "缺少 WAN -> $iface 非回程丢弃规则"; issues=$((issues + 1))
            }
            if grep -Fq "iifname \"$wan\" oifname \"$iface\" accept" <<< "$forward_rules"; then
                warn "发现无状态 WAN -> WG ACCEPT 规则: $iface"; issues=$((issues + 1))
            fi
            while IFS=$'\t' read -r dip pub; do
                [ -n "$dip" ] && [ -n "$pub" ] || continue
                grep -Fq "ip saddr $dip oifname \"$wan\" snat to $pub" <<< "$nat_rules" || {
                    warn "缺少 SNAT: $dip => $pub"; issues=$((issues + 1))
                }
            done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
        fi
    done
    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }
    if [ "$issues" -eq 0 ]; then
        ok "nftables 健康检查通过"
        return 0
    fi
    warn "发现 $issues 个问题，建议执行菜单 10 (reconcile)"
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
    printf '规则计数: SNAT=%s FWD=%s\n' \
        "$(nft -a list chain ip wg_subnet postrouting 2>/dev/null | grep -c 'add rule' || true)" \
        "$(nft -a list chain ip wg_subnet forward 2>/dev/null | grep -c 'add rule' || true)"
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

    apt-get install -y --no-install-recommends \
        nftables qrencode curl jq \
        >/dev/null 2>&1 || { err "nftables 基础依赖安装失败"; return 1; }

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

    optimize_system
    install_self
    install_persistence_service

    ok "依赖安装完成"
}

optimize_system() {
    info "配置 WireGuard 转发所需的最小 sysctl..."
    mkdir -p "$(dirname "$SYSCTL_FILE")" || return 1
    if [ -e "$SYSCTL_FILE" ] && ! grep -q '^# Managed-By: wg-subnet$' "$SYSCTL_FILE"; then
        err "sysctl 文件已存在且不属于本脚本，拒绝覆盖: $SYSCTL_FILE"
        return 1
    fi
    {
        printf "%s\n" "# Managed-By: wg-subnet"
        printf "%s\n" "net.ipv4.ip_forward=1"
    } | atomic_write_stdin "$SYSCTL_FILE" || return 1
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || {
        err "无法启用 IPv4 转发"
        return 1
    }
    ok "IPv4 转发已启用；未修改 BBR、irqbalance 或其他全局网络调优项"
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
Description=WireGuard Subnet reconcile (native nftables rules)
Documentation=file:${SELF_INSTALL_PATH}
After=network-online.target wg-quick.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SELF_INSTALL_PATH} --reconcile
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7

[Install]
WantedBy=multi-user.target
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
    systemctl enable  "$SVC_NAME.service" >/dev/null 2>&1 || true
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
    read -rp "确认完全卸载？将删除本脚本登记的 WireGuard 接口、配置和 nftables 专属规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."
    local iface f cleanup_failed=0
    local interfaces=()
    mapfile -t interfaces < <(list_managed_interfaces "$CONFIG_DIR" "$STATE_DIR")

    # Stop every owned interface before deleting any configuration.
    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        stop_managed_interface "$iface" || {
            err "接口 $iface 无法安全停止，停止卸载并保留配置"
            return 1
        }
    done

    uninstall_persistence_service

    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft delete table ip wg_subnet || {
            err "无法删除本脚本 nftables 表，保留接口配置和状态以便重试"
            return 1
        }
    fi
    remove_legacy_iptables_rules || {
        err "旧版专属 iptables 链清理失败，保留配置以便重试"
        return 1
    }
    cleanup_legacy_iptables_persistence || {
        err "旧版 rules.v4 清理失败，保留配置以便重试"
        return 1
    }

    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || true
        rm -f "${CONFIG_DIR}/${iface}.conf" "${CONFIG_DIR}/route_mappings_${iface}.json"
        rm -rf "${CLIENT_DIR}/${iface}"
    done
    rm -f "$PUBLIC_IP_FILE"
    if [ -f "$SYSCTL_FILE" ]; then
        if grep -q '^# Managed-By: wg-subnet
    rm -f "$LOG_FILE" "${LOG_FILE}".[1-9] "${LOG_FILE}".[1-9][0-9]
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true
    ok "本脚本资源卸载完成；未删除 /etc/wireguard、其他 WireGuard 配置、全局防火墙规则或共享依赖"
    warn "没有卸载 nftables、wireguard-tools、jq 等共享系统软件包；运行时 ip_forward 保持当前值，避免影响其他转发服务"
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
 4) 添加下游设备 (标准路由 + SNAT)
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
--reconcile   从 JSON 以 nftables 事务重建规则 (供 systemd 调用)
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

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
 "$f" || continue
        iface=$(basename "$f" .conf)
        validate_iface "$iface" >/dev/null 2>&1 || continue
        seen["$iface"]=1
    done
    printf '%s\n' "${!seen[@]}" | sort
}

stop_managed_interface() {
    local iface="$1"
    validate_iface "$iface" || return 1
    systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || true
    if systemctl is-active --quiet "wg-quick@${iface}" 2>/dev/null; then
        err "接口服务仍处于 active 状态，拒绝删除配置: $iface"
        return 1
    fi
    if iface_link_exists "$iface"; then
        ip link delete "$iface" >/dev/null 2>&1 || {
            err "无法停止接口设备: $iface"
            return 1
        }
    fi
    if iface_link_exists "$iface"; then
        err "接口设备仍存在，拒绝删除配置: $iface"
        return 1
    fi
    return 0
}

# 读取接口的 ListenPort
iface_listen_port() {
    local root="${2:-$CONFIG_DIR}"
    awk -F'=' '/^ListenPort/ {gsub(/ /,"",$2); print $2}' \
        "${root}/$1.conf" 2>/dev/null | head -1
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
    local deps=(wg wg-quick nft jq qrencode curl ip flock)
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
# nftables 原语
#-------------------------------------------------------------------------------
validate_nft_ifname() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || {
        err "网络接口名不适用于 nftables: ${1:-}"
        return 1
    }
}

ensure_nftables() {
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    nft list table ip wg_subnet >/dev/null 2>&1 || nft add table ip wg_subnet || return 1
    nft list chain ip wg_subnet forward >/dev/null 2>&1 || nft add chain ip wg_subnet forward '{ type filter hook forward priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet input >/dev/null 2>&1 || nft add chain ip wg_subnet input '{ type filter hook input priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || nft add chain ip wg_subnet postrouting '{ type nat hook postrouting priority srcnat; policy accept; }' || return 1

    nft list chain ip wg_subnet forward 2>/dev/null | grep -Fq 'type filter hook forward' || {
        err "ip wg_subnet forward 链不是预期的 forward base chain，拒绝覆盖"
        return 1
    }
    nft list chain ip wg_subnet input 2>/dev/null | grep -Fq 'type filter hook input' || {
        err "ip wg_subnet input 链不是预期的 input base chain，拒绝覆盖"
        return 1
    }
    nft list chain ip wg_subnet postrouting 2>/dev/null | grep -Fq 'type nat hook postrouting' || {
        err "ip wg_subnet postrouting 链不是预期的 NAT base chain，拒绝覆盖"
        return 1
    }
}

# Render the complete owned ruleset. nft -f applies this file as one kernel
# transaction: a failed flush/add batch leaves the previous active rules intact.
build_nft_batch() {
    local output="$1" wan="$2" config_root="${3:-$CONFIG_DIR}"
    local mf iface port dip pub
    validate_nft_ifname "$wan" || return 1
    {
        printf '%s\n' \
            'flush chain ip wg_subnet forward' \
            'flush chain ip wg_subnet input' \
            'flush chain ip wg_subnet postrouting'
        for mf in "$config_root"/route_mappings_*.json; do
            [ -f "$mf" ] || continue
            iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
            validate_iface "$iface" || return 1
            validate_nft_ifname "$iface" || return 1
            port=$(iface_listen_port "$iface" "$config_root")
            if [ -n "$port" ]; then
                validate_port "$port" || return 1
                printf 'add rule ip wg_subnet input iifname "%s" udp dport %s accept comment "wg-subnet-managed"\n' "$wan" "$port"
            fi
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" accept comment "wg-subnet-managed"\n' "$iface" "$wan"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" ct state established,related accept comment "wg-subnet-managed"\n' "$wan" "$iface"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" drop comment "wg-subnet-managed"\n' "$wan" "$iface"
            while IFS=$'\t' read -r dip pub; do
                [ -n "$dip" ] && [ -n "$pub" ] || continue
                validate_ip "$dip" || return 1
                validate_ip "$pub" || return 1
                printf 'add rule ip wg_subnet postrouting ip saddr %s oifname "%s" snat to %s comment "wg-subnet-managed"\n' "$dip" "$wan" "$pub"
            done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        done
    } > "$output"
}

# One-time migration cleanup: remove only the old, script-owned iptables
# chains and their exact jump hooks. Never flush a built-in chain or ruleset.
cleanup_legacy_iptables_persistence() {
    local rules_file="${1:-/etc/iptables/rules.v4}" tmp
    [ -f "$rules_file" ] || return 0
    tmp=$(mktemp "${rules_file}.XXXXXX") || return 1
    if ! awk '
        /^:WG_(SNAT|FORWARD|DNAT)[[:space:]]/ { next }
        /^-A WG_(SNAT|FORWARD|DNAT)([[:space:]]|$)/ { next }
        /^-A POSTROUTING -j WG_SNAT([[:space:]]|$)/ { next }
        /^-A FORWARD -j WG_FORWARD([[:space:]]|$)/ { next }
        /^-A PREROUTING -j WG_DNAT([[:space:]]|$)/ { next }
        { print }
    ' "$rules_file" > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if cmp -s "$rules_file" "$tmp"; then
        rm -f "$tmp"
        return 0
    fi
    chmod --reference="$rules_file" "$tmp" 2>/dev/null || chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$rules_file" || {
        rm -f "$tmp"
        return 1
    }
}

remove_legacy_iptables_rules() {
    command -v iptables >/dev/null 2>&1 || return 0
    while iptables -t nat -C POSTROUTING -j WG_SNAT 2>/dev/null; do
        iptables -t nat -D POSTROUTING -j WG_SNAT || return 1
    done
    while iptables -C FORWARD -j WG_FORWARD 2>/dev/null; do
        iptables -D FORWARD -j WG_FORWARD || return 1
    done
    while iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; do
        iptables -t nat -D PREROUTING -j WG_DNAT || return 1
    done
    if iptables -t nat -L WG_SNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_SNAT && iptables -t nat -X WG_SNAT || return 1
    fi
    if iptables -L WG_FORWARD >/dev/null 2>&1; then
        iptables -F WG_FORWARD && iptables -X WG_FORWARD || return 1
    fi
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_DNAT && iptables -t nat -X WG_DNAT || return 1
    fi
}

# Runtime state is restored at boot by the owned systemd reconcile service.

# nft -f submits all flush/add operations in one kernel transaction.
apply_nft_batch() {
    local batch="$1"
    nft -c -f "$batch" || return 1
    nft -f "$batch" || return 1
}

reconcile_impl() {
    local quiet="${1:-0}"
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    command -v jq  >/dev/null 2>&1 || { err "jq 未安装"; return 1; }
    validate_public_ip_state || { err "公网 IP 池或映射状态校验失败，保留当前防火墙规则"; return 1; }

    local wan
    wan=$(get_wan_iface)
    if [ -z "$wan" ]; then
        err "未找到默认 WAN 接口，保留现有 nftables SNAT/FORWARD 规则，不执行防火墙变更"
        return 1
    fi
    validate_nft_ifname "$wan" || return 1

    local mf iface preflight_port
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
        validate_iface "$iface" || { err "映射文件接口名无效: $mf"; return 1; }
        conf_exists "$iface" || { err "映射文件对应接口配置缺失: $iface"; return 1; }
        validate_nft_ifname "$iface" || return 1
        preflight_port=$(iface_listen_port "$iface")
        if [ -n "$preflight_port" ]; then
            validate_port "$preflight_port" || return 1
        fi
    done

    ensure_nftables || { err "初始化 nftables 专属表/链失败"; return 1; }
    mkdir -p "$STATE_DIR" || return 1
    local batch
    batch=$(mktemp "${STATE_DIR}/nft-reconcile.XXXXXX") || return 1
    if ! build_nft_batch "$batch" "$wan"; then
        rm -f "$batch"
        err "生成 nftables 规则事务失败，保留当前活动规则"
        return 1
    fi
    if ! apply_nft_batch "$batch"; then
        rm -f "$batch"
        printf '%s\n' "nftables transaction validation/application failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "nftables 事务验证或应用失败；内核事务失败时保留事务前规则，请检查 nftables 错误"
        return 1
    fi
    rm -f "$batch"

    remove_legacy_iptables_rules || {
        printf '%s\n' "legacy iptables runtime cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "nftables 已应用，但旧版专属 iptables 链清理失败"
        return 1
    }
    cleanup_legacy_iptables_persistence || {
        printf '%s\n' "legacy iptables persistence cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "旧版 rules.v4 中的专属链清理失败，保留原文件并报告错误"
        return 1
    }
    date +%s > "${STATE_DIR}/last_reconcile"
    rm -f "${STATE_DIR}/reconcile_failed"
    [ "$quiet" = "1" ] || ok "nftables reconcile 完成"
    return 0
}

reconcile_cli() {
    with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1
}

#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
_list_used_public_ips() {
    local config_root="${1:-$CONFIG_DIR}" f
    for f in "$config_root"/route_mappings_*.json; do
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
    info "仅检测服务器网卡实际持有的全局 IPv4 地址..."
    local cands=() ip
    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        validate_ip "$ip" || continue
        is_private_ip "$ip" && continue
        cands+=("$ip")
    done < <(ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    if [ "${#cands[@]}" -eq 0 ]; then
        err "未发现服务器网卡持有的公网 IPv4。请人工核实上游路由后写入 $PUBLIC_IP_FILE"
        return 1
    fi

    printf '%s\n' "${cands[@]}" | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE" || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1

    ok "已记录服务器网卡实际持有的公网 IPv4:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
# A persisted SNAT key must be a usable host address inside exactly one
# downstream Peer LAN on the interface named by its mapping file.
assert_downstream_ip_owned() {
    local dip="$1" map_iface="$2" root="${3:-$CONFIG_DIR}"
    local ipnum row kind iface route first last matches=0 a b c d
    validate_ip "$dip" || return 1
    IFS=. read -r a b c d <<< "$dip"
    ((10#$d >= 2 && 10#$d <= 254)) || {
        err "下游映射地址不能是 /24 网络、网关保留或广播地址: $dip"
        return 1
    }
    ipnum=$(ipv4_to_uint "$dip") || return 1
    while IFS='|' read -r kind iface route; do
        [ "$kind" = "P" ] || continue
        read -r first last <<< "$(cidr_to_range "$route")" || return 1
        if (( ipnum >= first && ipnum <= last )); then
            [ "$iface" = "$map_iface" ] || {
                err "下游 IP $dip 属于其他接口 $iface 的 Peer 路由"
                return 1
            }
            matches=$((matches + 1))
        fi
    done < <(list_config_cidrs "$root")
    [ "$matches" -eq 1 ] || {
        err "下游 IP $dip 必须且只能属于接口 $map_iface 的一个 Peer LAN (实际: $matches)"
        return 1
    }
}

# Validate the operator-approved SNAT pool and all persisted mappings before
# touching live firewall rules. Pool entries are canonical, unique IPv4s;
# the reserved server address must be a member; each public IP may map once.
validate_public_ip_state() {
    local config_root="${1:-$CONFIG_DIR}" pool_file="${2:-$PUBLIC_IP_FILE}" reserved_file="${3:-$RESERVED_IP_FILE}"
    [ -s "$pool_file" ] || { err "公网 SNAT 地址池为空"; return 1; }
    local -A pool=() used_public=()
    local ip reserved="" f dip pub map_iface
    while IFS= read -r ip || [ -n "$ip" ]; do
        [ -n "$ip" ] || continue
        validate_ip "$ip" || { err "公网地址池包含无效 IPv4: $ip"; return 1; }
        is_private_ip "$ip" && { err "公网地址池包含非公网 IPv4: $ip"; return 1; }
        [ -z "${pool[$ip]:-}" ] || { err "公网地址池存在重复地址: $ip"; return 1; }
        pool["$ip"]=1
    done < "$pool_file"

    if [ -f "$reserved_file" ]; then
        reserved=$(cat "$reserved_file") || return 1
        validate_ip "$reserved" || { err "服务器保留公网 IP 无效"; return 1; }
        [ -n "${pool[$reserved]:-}" ] || {
            err "服务器保留公网 IP 不在 SNAT 地址池中: $reserved"
            return 1
        }
    fi

    for f in "$config_root"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        map_iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        jq -e 'type == "object"' "$f" >/dev/null 2>&1 || {
            err "映射文件不是有效 JSON 对象: $f"
            return 1
        }
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || {
                err "映射文件存在空地址项: $f"
                return 1
            }
            assert_downstream_ip_owned "$dip" "$map_iface" "$config_root" || return 1
            validate_ip "$pub" || { err "映射公网 IPv4 无效: $pub"; return 1; }
            is_private_ip "$pub" && { err "映射使用了非公网地址: $pub"; return 1; }
            [ -n "${pool[$pub]:-}" ] || {
                err "映射公网地址不在已核准地址池: $pub ($f)"
                return 1
            }
            [ -z "${used_public[$pub]:-}" ] || {
                err "同一公网 IP 被重复分配: $pub"
                return 1
            }
            used_public["$pub"]=1
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f")
    done
    return 0
}

init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR"
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    [ -s "$PUBLIC_IP_FILE" ] || { err "公网 IP 池为空: $PUBLIC_IP_FILE"; return 1; }
    local pool_ip
    while IFS= read -r pool_ip; do
        [ -n "$pool_ip" ] || continue
        validate_ip "$pool_ip" || { err "公网 IP 池包含无效地址: $pool_ip"; return 1; }
        is_private_ip "$pool_ip" && { err "公网 IP 池包含非公网地址: $pool_ip"; return 1; }
    done < "$PUBLIC_IP_FILE"
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1
    validate_public_ip_state || return 1

    ensure_nftables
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
    local wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "未找到默认 WAN 接口，拒绝创建无法安全放行的接口"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"
    assert_cidr_unclaimed "$server_ip" || return 1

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

    reconcile_impl 1 || {
        err "防火墙规则重建失败，回收新建接口"
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        ip link delete "$iface" >/dev/null 2>&1 || true
        rm -f "${CONFIG_DIR}/$iface.conf" "$mf"
        rm -rf "${CLIENT_DIR}/$iface"
        reconcile_impl 1 || warn "接口回收后 nftables 规则重建仍失败"
        return 1
    }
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
    reconcile_impl 1 || {
        err "接口已启动，但 nftables 规则同步失败"
        return 1
    }
    ok "接口 $iface 已重启"
}

delete_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    local mf; mf=$(mapping_file "$iface")

    if [ -f "$mf" ]; then
        rm -f "$mf"
    fi

    systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
    systemctl disable "wg-quick@${iface}" 2>/dev/null || true
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"

    reconcile_impl 1 || {
        err "接口配置已删除，但 nftables 规则尚未同步；请检查 WAN 状态后重新 reconcile"
        return 1
    }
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
    assert_cidr_unclaimed "$subnet" || return 1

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
    assert_tunnel_ip_available "$client_ip" || return 1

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
DNS = 8.8.8.8, 8.8.4.4, 1.1.1.1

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

    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/$iface.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | \
        grep -vE '/3[0-2]$' | sort -u
    )
    if [ "${#subnets[@]}" -eq 0 ]; then
        err "接口 $iface 上没有可分配的客户端子网"
        return 1
    fi

    info "接口 $iface 上已有的子网:"
    local i
    for i in "${!subnets[@]}"; do
        info "  $((i + 1))) ${subnets[$i]}"
    done

    local choice
    read -rp "选择子网 [1-${#subnets[@]}]: " choice || return 1
    [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && \
        [ "$choice" -le "${#subnets[@]}" ] || { err "无效选择"; return 1; }
    local subnet="${subnets[$((choice - 1))]}"
    [ "${subnet#*/}" -eq 24 ] || { err "目前仅支持 /24 下游子网"; return 1; }
    assert_peer_subnet_unambiguous "$subnet" "$iface" || return 1

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}" || return 1
    jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
        err "映射文件格式无效: $mf"
        return 1
    }

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf")
    local base
    base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=() candidate found j
    for i in $(seq 2 254); do
        candidate="${base}$i"
        found=0
        for j in "${used_down[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && {
            avail+=("$candidate")
            [ "${#avail[@]}" -ge "$count" ] && break
        }
    done
    [ "${#avail[@]}" -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    [ "${#pubs[@]}" -eq "$count" ] || {
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
        return 1
    }

    # JSON 是唯一状态源：先备份，再原子更新，最后由 reconcile 一次性重建规则。
    local backup
    backup=$(mktemp "${mf}.backup.XXXXXX") || return 1
    cp -p "$mf" "$backup" || { rm -f "$backup"; return 1; }

    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
    done
    if ! atomic_jq "$mf" "$jq_filter"; then
        rm -f "$backup"
        err "写入映射失败"
        return 1
    fi

    if ! reconcile_impl 1; then
        warn "规则重建失败，恢复原映射状态"
        mv -f "$backup" "$mf" || {
            err "映射回滚失败: $mf"
            return 1
        }
        reconcile_impl 1 || warn "原状态防火墙恢复仍失败，请检查 nftables"
        return 1
    fi
    rm -f "$backup"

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
    jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
        err "映射文件格式无效: $mf"
        return 1
    }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口，拒绝修改映射"; return 1; }

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf"

    local target
    read -rp "输入内网 IP (或 all): " target || return 1
    if [ "$target" != "all" ]; then
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf") || return 1
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }
    else
        [ "$(jq 'length' "$mf")" -gt 0 ] || { info "没有下游映射"; return 0; }
    fi

    local backup
    backup=$(mktemp "${mf}.backup.XXXXXX") || return 1
    cp -p "$mf" "$backup" || { rm -f "$backup"; return 1; }

    if [ "$target" = "all" ]; then
        atomic_write_str "$mf" "{}" || { mv -f "$backup" "$mf"; return 1; }
    else
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            mv -f "$backup" "$mf"
            err "更新映射失败"
            return 1
        }
    fi

    if ! reconcile_impl 1; then
        warn "删除后的规则重建失败，恢复原映射"
        mv -f "$backup" "$mf" || {
            err "映射回滚失败: $mf"
            return 1
        }
        reconcile_impl 1 || warn "原状态防火墙恢复仍失败，请检查 nftables"
        return 1
    fi
    rm -f "$backup"

    [ "$target" = "all" ] && ok "所有下游映射已删除" || ok "下游映射已删除: $target"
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
    printf '\n%s===== nftables 防火墙状态 =====%s\n' "$C_BLU" "$C_RST"
    printf 'ip wg_subnet forward/input:\n'
    nft -a list table ip wg_subnet 2>/dev/null | sed 's/^/  /' || true
    printf '\nip wg_subnet postrouting:\n'
    nft -a list table ip wg_subnet 2>/dev/null | sed 's/^/  /' || true
    printf '\nconntrack: %s\n' "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== nftables 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0 wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { warn "未找到默认 WAN 接口"; issues=$((issues + 1)); }

    nft list chain ip wg_subnet forward >/dev/null 2>&1 || {
        warn "nftables forward chain 缺失"; issues=$((issues + 1))
    }
    nft list chain ip wg_subnet input >/dev/null 2>&1 || {
        warn "nftables input chain 缺失"; issues=$((issues + 1))
    }
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || {
        warn "nftables SNAT chain 缺失"; issues=$((issues + 1))
    }
    if nft list chain ip wg_subnet forward 2>/dev/null | grep -Fq 'type filter hook forward'; then
        :
    else
        warn "nftables forward 不是预期的 filter base chain"; issues=$((issues + 1))
    fi
    if nft list chain ip wg_subnet input 2>/dev/null | grep -Fq 'type filter hook input'; then
        :
    else
        warn "nftables input 不是预期的 filter base chain"; issues=$((issues + 1))
    fi
    if nft list chain ip wg_subnet postrouting 2>/dev/null | grep -Fq 'type nat hook postrouting'; then
        :
    else
        warn "nftables postrouting 不是预期的 NAT base chain"; issues=$((issues + 1))
    fi
    if [ -n "$wan" ]; then
        local managed_rules
        managed_rules=$(nft -a list table ip wg_subnet 2>/dev/null | grep 'comment "wg-subnet-managed"' || true)
        while IFS= read -r rule; do
            [ -n "$rule" ] || continue
            if [[ "$rule" != *"iifname \"$wan\" "* && "$rule" != *"oifname \"$wan\" "* ]]; then
                warn "发现旧 WAN 或非当前 WAN 的脚本托管规则: $rule"
                issues=$((issues + 1))
            fi
        done <<< "$managed_rules"
    fi
    if [ -f "${STATE_DIR}/reconcile_failed" ]; then
        warn "上次 nftables reconcile 失败: $(cat "${STATE_DIR}/reconcile_failed" 2>/dev/null)"
        issues=$((issues + 1))
    fi

    local f iface port dip pub forward_rules input_rules nat_rules
    forward_rules=$(nft -a list chain ip wg_subnet forward 2>/dev/null || true)
    input_rules=$(nft -a list chain ip wg_subnet input 2>/dev/null || true)
    nat_rules=$(nft -a list chain ip wg_subnet postrouting 2>/dev/null || true)
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"; issues=$((issues + 1)); continue
        }
        port=$(iface_listen_port "$iface")
        if [ -n "$wan" ]; then
            if [ -n "$port" ] && ! grep -Fq "iifname \"$wan\" udp dport $port accept" <<< "$input_rules"; then
                warn "缺少 nftables INPUT 放行: $iface port=$port"; issues=$((issues + 1))
            fi
            grep -Fq "iifname \"$iface\" oifname \"$wan\" accept" <<< "$forward_rules" || {
                warn "缺少 WG 到 WAN 转发规则: $iface"; issues=$((issues + 1))
            }
            grep -Fq "iifname \"$wan\" oifname \"$iface\" ct state established,related accept" <<< "$forward_rules" || {
                warn "缺少 Conntrack 回程规则: WAN -> $iface"; issues=$((issues + 1))
            }
            grep -Fq "iifname \"$wan\" oifname \"$iface\" drop" <<< "$forward_rules" || {
                warn "缺少 WAN -> $iface 非回程丢弃规则"; issues=$((issues + 1))
            }
            if grep -Fq "iifname \"$wan\" oifname \"$iface\" accept" <<< "$forward_rules"; then
                warn "发现无状态 WAN -> WG ACCEPT 规则: $iface"; issues=$((issues + 1))
            fi
            while IFS=$'\t' read -r dip pub; do
                [ -n "$dip" ] && [ -n "$pub" ] || continue
                grep -Fq "ip saddr $dip oifname \"$wan\" snat to $pub" <<< "$nat_rules" || {
                    warn "缺少 SNAT: $dip => $pub"; issues=$((issues + 1))
                }
            done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
        fi
    done
    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }
    if [ "$issues" -eq 0 ]; then
        ok "nftables 健康检查通过"
        return 0
    fi
    warn "发现 $issues 个问题，建议执行菜单 10 (reconcile)"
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
    printf '规则计数: SNAT=%s FWD=%s\n' \
        "$(nft -a list chain ip wg_subnet postrouting 2>/dev/null | grep -c 'add rule' || true)" \
        "$(nft -a list chain ip wg_subnet forward 2>/dev/null | grep -c 'add rule' || true)"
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

    apt-get install -y --no-install-recommends \
        nftables qrencode curl jq cron iputils-ping iftop irqbalance \
        >/dev/null 2>&1 || { err "nftables 基础依赖安装失败"; return 1; }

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
Description=WireGuard Subnet reconcile (native nftables rules)
Documentation=file:${SELF_INSTALL_PATH}
After=network-online.target wg-quick.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SELF_INSTALL_PATH} --reconcile
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7

[Install]
WantedBy=multi-user.target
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
    systemctl enable  "$SVC_NAME.service" >/dev/null 2>&1 || true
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
    read -rp "确认完全卸载？将删除本脚本创建的 WireGuard 接口、配置和 nftables 专属规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."
    local f iface
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        info "处理接口 $iface..."
        systemctl stop "wg-quick@${iface}" 2>/dev/null || true
        systemctl disable "wg-quick@${iface}" 2>/dev/null || true
        if iface_link_exists "$iface"; then
            ip link delete "$iface" 2>/dev/null || true
        fi
        rm -f "${CONFIG_DIR}/${iface}.conf" "$f"
        rm -rf "${CLIENT_DIR}/${iface}"
    done

    uninstall_persistence_service
    nft delete table ip wg_subnet 2>/dev/null || true
    remove_legacy_iptables_rules || warn "旧版专属 iptables 链未能完全清理"
    cleanup_legacy_iptables_persistence || warn "旧版 rules.v4 专属链清理失败"

    rm -f "$PUBLIC_IP_FILE"
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true
    ok "本脚本资源卸载完成；未删除系统其他 nftables/iptables 规则或共享依赖"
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
 4) 添加下游设备 (标准路由 + SNAT)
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
--reconcile   从 JSON 以 nftables 事务重建规则 (供 systemd 调用)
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

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
 "$SYSCTL_FILE"; then
            rm -f "$SYSCTL_FILE"
        else
            warn "sysctl 文件不属于本脚本，保留: $SYSCTL_FILE"
        fi
    fi
    if [ -f "$SELF_INSTALL_PATH" ] && grep -q '^# WireGuard Subnet SNAT' "$SELF_INSTALL_PATH"; then
        rm -f "$SELF_INSTALL_PATH"
    else
        warn "安装路径不存在或不属于本脚本，未删除: $SELF_INSTALL_PATH"
    fi
    rm -f "$LOG_FILE" "${LOG_FILE}".[1-9] "${LOG_FILE}".[1-9][0-9]
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true
    ok "本脚本资源卸载完成；未删除 /etc/wireguard、其他 WireGuard 配置、全局防火墙规则或共享依赖"
    warn "没有卸载 nftables、wireguard-tools、jq 等共享系统软件包；运行时 ip_forward 保持当前值，避免影响其他转发服务"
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
 4) 添加下游设备 (标准路由 + SNAT)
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
--reconcile   从 JSON 以 nftables 事务重建规则 (供 systemd 调用)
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

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
 "$f" || continue
        iface=$(basename "$f" .conf)
        validate_iface "$iface" >/dev/null 2>&1 || continue
        seen["$iface"]=1
    done
    printf '%s\n' "${!seen[@]}" | sort
}

stop_managed_interface() {
    local iface="$1"
    validate_iface "$iface" || return 1
    systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || true
    if systemctl is-active --quiet "wg-quick@${iface}" 2>/dev/null; then
        err "接口服务仍处于 active 状态，拒绝删除配置: $iface"
        return 1
    fi
    if iface_link_exists "$iface"; then
        ip link delete "$iface" >/dev/null 2>&1 || {
            err "无法停止接口设备: $iface"
            return 1
        }
    fi
    if iface_link_exists "$iface"; then
        err "接口设备仍存在，拒绝删除配置: $iface"
        return 1
    fi
    return 0
}

# 读取接口的 ListenPort
iface_listen_port() {
    local root="${2:-$CONFIG_DIR}"
    awk -F'=' '/^ListenPort/ {gsub(/ /,"",$2); print $2}' \
        "${root}/$1.conf" 2>/dev/null | head -1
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
    local deps=(wg wg-quick nft jq qrencode curl ip flock)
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
# nftables 原语
#-------------------------------------------------------------------------------
validate_nft_ifname() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || {
        err "网络接口名不适用于 nftables: ${1:-}"
        return 1
    }
}

ensure_nftables() {
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    nft list table ip wg_subnet >/dev/null 2>&1 || nft add table ip wg_subnet || return 1
    nft list chain ip wg_subnet forward >/dev/null 2>&1 || nft add chain ip wg_subnet forward '{ type filter hook forward priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet input >/dev/null 2>&1 || nft add chain ip wg_subnet input '{ type filter hook input priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || nft add chain ip wg_subnet postrouting '{ type nat hook postrouting priority srcnat; policy accept; }' || return 1

    nft list chain ip wg_subnet forward 2>/dev/null | grep -Fq 'type filter hook forward' || {
        err "ip wg_subnet forward 链不是预期的 forward base chain，拒绝覆盖"
        return 1
    }
    nft list chain ip wg_subnet input 2>/dev/null | grep -Fq 'type filter hook input' || {
        err "ip wg_subnet input 链不是预期的 input base chain，拒绝覆盖"
        return 1
    }
    nft list chain ip wg_subnet postrouting 2>/dev/null | grep -Fq 'type nat hook postrouting' || {
        err "ip wg_subnet postrouting 链不是预期的 NAT base chain，拒绝覆盖"
        return 1
    }
}

# Render the complete owned ruleset. nft -f applies this file as one kernel
# transaction: a failed flush/add batch leaves the previous active rules intact.
build_nft_batch() {
    local output="$1" wan="$2" config_root="${3:-$CONFIG_DIR}"
    local mf iface port dip pub
    validate_nft_ifname "$wan" || return 1
    {
        printf '%s\n' \
            'flush chain ip wg_subnet forward' \
            'flush chain ip wg_subnet input' \
            'flush chain ip wg_subnet postrouting'
        for mf in "$config_root"/route_mappings_*.json; do
            [ -f "$mf" ] || continue
            iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
            validate_iface "$iface" || return 1
            validate_nft_ifname "$iface" || return 1
            port=$(iface_listen_port "$iface" "$config_root")
            if [ -n "$port" ]; then
                validate_port "$port" || return 1
                printf 'add rule ip wg_subnet input iifname "%s" udp dport %s accept comment "wg-subnet-managed"\n' "$wan" "$port"
            fi
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" accept comment "wg-subnet-managed"\n' "$iface" "$wan"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" ct state established,related accept comment "wg-subnet-managed"\n' "$wan" "$iface"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" drop comment "wg-subnet-managed"\n' "$wan" "$iface"
            while IFS=$'\t' read -r dip pub; do
                [ -n "$dip" ] && [ -n "$pub" ] || continue
                validate_ip "$dip" || return 1
                validate_ip "$pub" || return 1
                printf 'add rule ip wg_subnet postrouting ip saddr %s oifname "%s" snat to %s comment "wg-subnet-managed"\n' "$dip" "$wan" "$pub"
            done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        done
    } > "$output"
}

# One-time migration cleanup: remove only the old, script-owned iptables
# chains and their exact jump hooks. Never flush a built-in chain or ruleset.
cleanup_legacy_iptables_persistence() {
    local rules_file="${1:-/etc/iptables/rules.v4}" tmp
    [ -f "$rules_file" ] || return 0
    tmp=$(mktemp "${rules_file}.XXXXXX") || return 1
    if ! awk '
        /^:WG_(SNAT|FORWARD|DNAT)[[:space:]]/ { next }
        /^-A WG_(SNAT|FORWARD|DNAT)([[:space:]]|$)/ { next }
        /^-A POSTROUTING -j WG_SNAT([[:space:]]|$)/ { next }
        /^-A FORWARD -j WG_FORWARD([[:space:]]|$)/ { next }
        /^-A PREROUTING -j WG_DNAT([[:space:]]|$)/ { next }
        { print }
    ' "$rules_file" > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if cmp -s "$rules_file" "$tmp"; then
        rm -f "$tmp"
        return 0
    fi
    chmod --reference="$rules_file" "$tmp" 2>/dev/null || chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$rules_file" || {
        rm -f "$tmp"
        return 1
    }
}

remove_legacy_iptables_rules() {
    command -v iptables >/dev/null 2>&1 || return 0
    while iptables -t nat -C POSTROUTING -j WG_SNAT 2>/dev/null; do
        iptables -t nat -D POSTROUTING -j WG_SNAT || return 1
    done
    while iptables -C FORWARD -j WG_FORWARD 2>/dev/null; do
        iptables -D FORWARD -j WG_FORWARD || return 1
    done
    while iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; do
        iptables -t nat -D PREROUTING -j WG_DNAT || return 1
    done
    if iptables -t nat -L WG_SNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_SNAT && iptables -t nat -X WG_SNAT || return 1
    fi
    if iptables -L WG_FORWARD >/dev/null 2>&1; then
        iptables -F WG_FORWARD && iptables -X WG_FORWARD || return 1
    fi
    if iptables -t nat -L WG_DNAT >/dev/null 2>&1; then
        iptables -t nat -F WG_DNAT && iptables -t nat -X WG_DNAT || return 1
    fi
}

# Runtime state is restored at boot by the owned systemd reconcile service.

# nft -f submits all flush/add operations in one kernel transaction.
apply_nft_batch() {
    local batch="$1"
    nft -c -f "$batch" || return 1
    nft -f "$batch" || return 1
}

reconcile_impl() {
    local quiet="${1:-0}"
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    command -v jq  >/dev/null 2>&1 || { err "jq 未安装"; return 1; }
    validate_public_ip_state || { err "公网 IP 池或映射状态校验失败，保留当前防火墙规则"; return 1; }

    local wan
    wan=$(get_wan_iface)
    if [ -z "$wan" ]; then
        err "未找到默认 WAN 接口，保留现有 nftables SNAT/FORWARD 规则，不执行防火墙变更"
        return 1
    fi
    validate_nft_ifname "$wan" || return 1

    local mf iface preflight_port
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
        validate_iface "$iface" || { err "映射文件接口名无效: $mf"; return 1; }
        conf_exists "$iface" || { err "映射文件对应接口配置缺失: $iface"; return 1; }
        validate_nft_ifname "$iface" || return 1
        preflight_port=$(iface_listen_port "$iface")
        if [ -n "$preflight_port" ]; then
            validate_port "$preflight_port" || return 1
        fi
    done

    ensure_nftables || { err "初始化 nftables 专属表/链失败"; return 1; }
    mkdir -p "$STATE_DIR" || return 1
    local batch
    batch=$(mktemp "${STATE_DIR}/nft-reconcile.XXXXXX") || return 1
    if ! build_nft_batch "$batch" "$wan"; then
        rm -f "$batch"
        err "生成 nftables 规则事务失败，保留当前活动规则"
        return 1
    fi
    if ! apply_nft_batch "$batch"; then
        rm -f "$batch"
        printf '%s\n' "nftables transaction validation/application failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "nftables 事务验证或应用失败；内核事务失败时保留事务前规则，请检查 nftables 错误"
        return 1
    fi
    rm -f "$batch"

    remove_legacy_iptables_rules || {
        printf '%s\n' "legacy iptables runtime cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "nftables 已应用，但旧版专属 iptables 链清理失败"
        return 1
    }
    cleanup_legacy_iptables_persistence || {
        printf '%s\n' "legacy iptables persistence cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        err "旧版 rules.v4 中的专属链清理失败，保留原文件并报告错误"
        return 1
    }
    date +%s > "${STATE_DIR}/last_reconcile"
    rm -f "${STATE_DIR}/reconcile_failed"
    [ "$quiet" = "1" ] || ok "nftables reconcile 完成"
    return 0
}

reconcile_cli() {
    with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1
}

#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
#-------------------------------------------------------------------------------
# 状态派生: 已用公网 IP 从所有映射 JSON 派生
#-------------------------------------------------------------------------------
_list_used_public_ips() {
    local config_root="${1:-$CONFIG_DIR}" f
    for f in "$config_root"/route_mappings_*.json; do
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
    info "仅检测服务器网卡实际持有的全局 IPv4 地址..."
    local cands=() ip
    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        validate_ip "$ip" || continue
        is_private_ip "$ip" && continue
        cands+=("$ip")
    done < <(ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    if [ "${#cands[@]}" -eq 0 ]; then
        err "未发现服务器网卡持有的公网 IPv4。请人工核实上游路由后写入 $PUBLIC_IP_FILE"
        return 1
    fi

    printf '%s\n' "${cands[@]}" | sort -u | atomic_write_stdin "$PUBLIC_IP_FILE" || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1

    ok "已记录服务器网卡实际持有的公网 IPv4:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
# A persisted SNAT key must be a usable host address inside exactly one
# downstream Peer LAN on the interface named by its mapping file.
assert_downstream_ip_owned() {
    local dip="$1" map_iface="$2" root="${3:-$CONFIG_DIR}"
    local ipnum row kind iface route first last matches=0 a b c d
    validate_ip "$dip" || return 1
    IFS=. read -r a b c d <<< "$dip"
    ((10#$d >= 2 && 10#$d <= 254)) || {
        err "下游映射地址不能是 /24 网络、网关保留或广播地址: $dip"
        return 1
    }
    ipnum=$(ipv4_to_uint "$dip") || return 1
    while IFS='|' read -r kind iface route; do
        [ "$kind" = "P" ] || continue
        read -r first last <<< "$(cidr_to_range "$route")" || return 1
        if (( ipnum >= first && ipnum <= last )); then
            [ "$iface" = "$map_iface" ] || {
                err "下游 IP $dip 属于其他接口 $iface 的 Peer 路由"
                return 1
            }
            matches=$((matches + 1))
        fi
    done < <(list_config_cidrs "$root")
    [ "$matches" -eq 1 ] || {
        err "下游 IP $dip 必须且只能属于接口 $map_iface 的一个 Peer LAN (实际: $matches)"
        return 1
    }
}

# Validate the operator-approved SNAT pool and all persisted mappings before
# touching live firewall rules. Pool entries are canonical, unique IPv4s;
# the reserved server address must be a member; each public IP may map once.
validate_public_ip_state() {
    local config_root="${1:-$CONFIG_DIR}" pool_file="${2:-$PUBLIC_IP_FILE}" reserved_file="${3:-$RESERVED_IP_FILE}"
    [ -s "$pool_file" ] || { err "公网 SNAT 地址池为空"; return 1; }
    local -A pool=() used_public=()
    local ip reserved="" f dip pub map_iface
    while IFS= read -r ip || [ -n "$ip" ]; do
        [ -n "$ip" ] || continue
        validate_ip "$ip" || { err "公网地址池包含无效 IPv4: $ip"; return 1; }
        is_private_ip "$ip" && { err "公网地址池包含非公网 IPv4: $ip"; return 1; }
        [ -z "${pool[$ip]:-}" ] || { err "公网地址池存在重复地址: $ip"; return 1; }
        pool["$ip"]=1
    done < "$pool_file"

    if [ -f "$reserved_file" ]; then
        reserved=$(cat "$reserved_file") || return 1
        validate_ip "$reserved" || { err "服务器保留公网 IP 无效"; return 1; }
        [ -n "${pool[$reserved]:-}" ] || {
            err "服务器保留公网 IP 不在 SNAT 地址池中: $reserved"
            return 1
        }
    fi

    for f in "$config_root"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        map_iface=$(basename "$f" | sed 's/^route_mappings_//; s/\.json$//')
        jq -e 'type == "object"' "$f" >/dev/null 2>&1 || {
            err "映射文件不是有效 JSON 对象: $f"
            return 1
        }
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || {
                err "映射文件存在空地址项: $f"
                return 1
            }
            assert_downstream_ip_owned "$dip" "$map_iface" "$config_root" || return 1
            validate_ip "$pub" || { err "映射公网 IPv4 无效: $pub"; return 1; }
            is_private_ip "$pub" && { err "映射使用了非公网地址: $pub"; return 1; }
            [ -n "${pool[$pub]:-}" ] || {
                err "映射公网地址不在已核准地址池: $pub ($f)"
                return 1
            }
            [ -z "${used_public[$pub]:-}" ] || {
                err "同一公网 IP 被重复分配: $pub"
                return 1
            }
            used_public["$pub"]=1
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f")
    done
    return 0
}

init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR"
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    [ -s "$PUBLIC_IP_FILE" ] || { err "公网 IP 池为空: $PUBLIC_IP_FILE"; return 1; }
    local pool_ip
    while IFS= read -r pool_ip; do
        [ -n "$pool_ip" ] || continue
        validate_ip "$pool_ip" || { err "公网 IP 池包含无效地址: $pool_ip"; return 1; }
        is_private_ip "$pool_ip" && { err "公网 IP 池包含非公网地址: $pool_ip"; return 1; }
    done < "$PUBLIC_IP_FILE"
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1
    validate_public_ip_state || return 1

    ensure_nftables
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
    local wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "未找到默认 WAN 接口，拒绝创建无法安全放行的接口"; return 1; }

    local server_ip
    read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
    validate_ip "$server_ip" || return 1
    server_ip="${server_ip}/24"
    assert_cidr_unclaimed "$server_ip" || return 1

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

    reconcile_impl 1 || {
        err "防火墙规则重建失败，回收新建接口"
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        ip link delete "$iface" >/dev/null 2>&1 || true
        rm -f "${CONFIG_DIR}/$iface.conf" "$mf"
        rm -rf "${CLIENT_DIR}/$iface"
        reconcile_impl 1 || warn "接口回收后 nftables 规则重建仍失败"
        return 1
    }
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
    reconcile_impl 1 || {
        err "接口已启动，但 nftables 规则同步失败"
        return 1
    }
    ok "接口 $iface 已重启"
}

delete_interface_impl() {
    local iface; iface=$(select_interface) || return $?
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    local mf; mf=$(mapping_file "$iface")

    if [ -f "$mf" ]; then
        rm -f "$mf"
    fi

    systemctl stop    "wg-quick@${iface}" 2>/dev/null || true
    systemctl disable "wg-quick@${iface}" 2>/dev/null || true
    if iface_link_exists "$iface"; then
        ip link delete "$iface" 2>/dev/null || true
    fi

    rm -f "${CONFIG_DIR}/${iface}.conf"
    rm -rf "${CLIENT_DIR}/${iface}"

    reconcile_impl 1 || {
        err "接口配置已删除，但 nftables 规则尚未同步；请检查 WAN 状态后重新 reconcile"
        return 1
    }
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
    assert_cidr_unclaimed "$subnet" || return 1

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
    assert_tunnel_ip_available "$client_ip" || return 1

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
DNS = 8.8.8.8, 8.8.4.4, 1.1.1.1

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

    local subnets=()
    mapfile -t subnets < <(
        awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/$iface.conf" | \
        tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | \
        grep -vE '/3[0-2]$' | sort -u
    )
    if [ "${#subnets[@]}" -eq 0 ]; then
        err "接口 $iface 上没有可分配的客户端子网"
        return 1
    fi

    info "接口 $iface 上已有的子网:"
    local i
    for i in "${!subnets[@]}"; do
        info "  $((i + 1))) ${subnets[$i]}"
    done

    local choice
    read -rp "选择子网 [1-${#subnets[@]}]: " choice || return 1
    [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && \
        [ "$choice" -le "${#subnets[@]}" ] || { err "无效选择"; return 1; }
    local subnet="${subnets[$((choice - 1))]}"
    [ "${subnet#*/}" -eq 24 ] || { err "目前仅支持 /24 下游子网"; return 1; }
    assert_peer_subnet_unambiguous "$subnet" "$iface" || return 1

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}" || return 1
    jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
        err "映射文件格式无效: $mf"
        return 1
    }

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf")
    local base
    base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

    local avail=() candidate found j
    for i in $(seq 2 254); do
        candidate="${base}$i"
        found=0
        for j in "${used_down[@]:-}"; do
            [ "$j" = "$candidate" ] && { found=1; break; }
        done
        [ "$found" -eq 0 ] && {
            avail+=("$candidate")
            [ "${#avail[@]}" -ge "$count" ] && break
        }
    done
    [ "${#avail[@]}" -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    [ "${#pubs[@]}" -eq "$count" ] || {
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
        return 1
    }

    # JSON 是唯一状态源：先备份，再原子更新，最后由 reconcile 一次性重建规则。
    local backup
    backup=$(mktemp "${mf}.backup.XXXXXX") || return 1
    cp -p "$mf" "$backup" || { rm -f "$backup"; return 1; }

    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
    done
    if ! atomic_jq "$mf" "$jq_filter"; then
        rm -f "$backup"
        err "写入映射失败"
        return 1
    fi

    if ! reconcile_impl 1; then
        warn "规则重建失败，恢复原映射状态"
        mv -f "$backup" "$mf" || {
            err "映射回滚失败: $mf"
            return 1
        }
        reconcile_impl 1 || warn "原状态防火墙恢复仍失败，请检查 nftables"
        return 1
    fi
    rm -f "$backup"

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
    jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
        err "映射文件格式无效: $mf"
        return 1
    }

    local wan; wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "无默认 WAN 接口，拒绝修改映射"; return 1; }

    info "当前映射:"
    jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$mf"

    local target
    read -rp "输入内网 IP (或 all): " target || return 1
    if [ "$target" != "all" ]; then
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf") || return 1
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }
    else
        [ "$(jq 'length' "$mf")" -gt 0 ] || { info "没有下游映射"; return 0; }
    fi

    local backup
    backup=$(mktemp "${mf}.backup.XXXXXX") || return 1
    cp -p "$mf" "$backup" || { rm -f "$backup"; return 1; }

    if [ "$target" = "all" ]; then
        atomic_write_str "$mf" "{}" || { mv -f "$backup" "$mf"; return 1; }
    else
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            mv -f "$backup" "$mf"
            err "更新映射失败"
            return 1
        }
    fi

    if ! reconcile_impl 1; then
        warn "删除后的规则重建失败，恢复原映射"
        mv -f "$backup" "$mf" || {
            err "映射回滚失败: $mf"
            return 1
        }
        reconcile_impl 1 || warn "原状态防火墙恢复仍失败，请检查 nftables"
        return 1
    fi
    rm -f "$backup"

    [ "$target" = "all" ] && ok "所有下游映射已删除" || ok "下游映射已删除: $target"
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
    printf '\n%s===== nftables 防火墙状态 =====%s\n' "$C_BLU" "$C_RST"
    printf 'ip wg_subnet forward/input:\n'
    nft -a list table ip wg_subnet 2>/dev/null | sed 's/^/  /' || true
    printf '\nip wg_subnet postrouting:\n'
    nft -a list table ip wg_subnet 2>/dev/null | sed 's/^/  /' || true
    printf '\nconntrack: %s\n' "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== nftables 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0 wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { warn "未找到默认 WAN 接口"; issues=$((issues + 1)); }

    nft list chain ip wg_subnet forward >/dev/null 2>&1 || {
        warn "nftables forward chain 缺失"; issues=$((issues + 1))
    }
    nft list chain ip wg_subnet input >/dev/null 2>&1 || {
        warn "nftables input chain 缺失"; issues=$((issues + 1))
    }
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || {
        warn "nftables SNAT chain 缺失"; issues=$((issues + 1))
    }
    if nft list chain ip wg_subnet forward 2>/dev/null | grep -Fq 'type filter hook forward'; then
        :
    else
        warn "nftables forward 不是预期的 filter base chain"; issues=$((issues + 1))
    fi
    if nft list chain ip wg_subnet input 2>/dev/null | grep -Fq 'type filter hook input'; then
        :
    else
        warn "nftables input 不是预期的 filter base chain"; issues=$((issues + 1))
    fi
    if nft list chain ip wg_subnet postrouting 2>/dev/null | grep -Fq 'type nat hook postrouting'; then
        :
    else
        warn "nftables postrouting 不是预期的 NAT base chain"; issues=$((issues + 1))
    fi
    if [ -n "$wan" ]; then
        local managed_rules
        managed_rules=$(nft -a list table ip wg_subnet 2>/dev/null | grep 'comment "wg-subnet-managed"' || true)
        while IFS= read -r rule; do
            [ -n "$rule" ] || continue
            if [[ "$rule" != *"iifname \"$wan\" "* && "$rule" != *"oifname \"$wan\" "* ]]; then
                warn "发现旧 WAN 或非当前 WAN 的脚本托管规则: $rule"
                issues=$((issues + 1))
            fi
        done <<< "$managed_rules"
    fi
    if [ -f "${STATE_DIR}/reconcile_failed" ]; then
        warn "上次 nftables reconcile 失败: $(cat "${STATE_DIR}/reconcile_failed" 2>/dev/null)"
        issues=$((issues + 1))
    fi

    local f iface port dip pub forward_rules input_rules nat_rules
    forward_rules=$(nft -a list chain ip wg_subnet forward 2>/dev/null || true)
    input_rules=$(nft -a list chain ip wg_subnet input 2>/dev/null || true)
    nat_rules=$(nft -a list chain ip wg_subnet postrouting 2>/dev/null || true)
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"; issues=$((issues + 1)); continue
        }
        port=$(iface_listen_port "$iface")
        if [ -n "$wan" ]; then
            if [ -n "$port" ] && ! grep -Fq "iifname \"$wan\" udp dport $port accept" <<< "$input_rules"; then
                warn "缺少 nftables INPUT 放行: $iface port=$port"; issues=$((issues + 1))
            fi
            grep -Fq "iifname \"$iface\" oifname \"$wan\" accept" <<< "$forward_rules" || {
                warn "缺少 WG 到 WAN 转发规则: $iface"; issues=$((issues + 1))
            }
            grep -Fq "iifname \"$wan\" oifname \"$iface\" ct state established,related accept" <<< "$forward_rules" || {
                warn "缺少 Conntrack 回程规则: WAN -> $iface"; issues=$((issues + 1))
            }
            grep -Fq "iifname \"$wan\" oifname \"$iface\" drop" <<< "$forward_rules" || {
                warn "缺少 WAN -> $iface 非回程丢弃规则"; issues=$((issues + 1))
            }
            if grep -Fq "iifname \"$wan\" oifname \"$iface\" accept" <<< "$forward_rules"; then
                warn "发现无状态 WAN -> WG ACCEPT 规则: $iface"; issues=$((issues + 1))
            fi
            while IFS=$'\t' read -r dip pub; do
                [ -n "$dip" ] && [ -n "$pub" ] || continue
                grep -Fq "ip saddr $dip oifname \"$wan\" snat to $pub" <<< "$nat_rules" || {
                    warn "缺少 SNAT: $dip => $pub"; issues=$((issues + 1))
                }
            done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
        fi
    done
    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }
    if [ "$issues" -eq 0 ]; then
        ok "nftables 健康检查通过"
        return 0
    fi
    warn "发现 $issues 个问题，建议执行菜单 10 (reconcile)"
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
    printf '规则计数: SNAT=%s FWD=%s\n' \
        "$(nft -a list chain ip wg_subnet postrouting 2>/dev/null | grep -c 'add rule' || true)" \
        "$(nft -a list chain ip wg_subnet forward 2>/dev/null | grep -c 'add rule' || true)"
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

    apt-get install -y --no-install-recommends \
        nftables qrencode curl jq cron iputils-ping iftop irqbalance \
        >/dev/null 2>&1 || { err "nftables 基础依赖安装失败"; return 1; }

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
Description=WireGuard Subnet reconcile (native nftables rules)
Documentation=file:${SELF_INSTALL_PATH}
After=network-online.target wg-quick.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SELF_INSTALL_PATH} --reconcile
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7

[Install]
WantedBy=multi-user.target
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
    systemctl enable  "$SVC_NAME.service" >/dev/null 2>&1 || true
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
    read -rp "确认完全卸载？将删除本脚本创建的 WireGuard 接口、配置和 nftables 专属规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."
    local f iface
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        info "处理接口 $iface..."
        systemctl stop "wg-quick@${iface}" 2>/dev/null || true
        systemctl disable "wg-quick@${iface}" 2>/dev/null || true
        if iface_link_exists "$iface"; then
            ip link delete "$iface" 2>/dev/null || true
        fi
        rm -f "${CONFIG_DIR}/${iface}.conf" "$f"
        rm -rf "${CLIENT_DIR}/${iface}"
    done

    uninstall_persistence_service
    nft delete table ip wg_subnet 2>/dev/null || true
    remove_legacy_iptables_rules || warn "旧版专属 iptables 链未能完全清理"
    cleanup_legacy_iptables_persistence || warn "旧版 rules.v4 专属链清理失败"

    rm -f "$PUBLIC_IP_FILE"
    rm -rf "$STATE_DIR"
    rmdir "$CLIENT_DIR" 2>/dev/null || true
    ok "本脚本资源卸载完成；未删除系统其他 nftables/iptables 规则或共享依赖"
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
 4) 添加下游设备 (标准路由 + SNAT)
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
--reconcile   从 JSON 以 nftables 事务重建规则 (供 systemd 调用)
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

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
