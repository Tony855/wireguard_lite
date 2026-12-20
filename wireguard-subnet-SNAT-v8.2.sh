#!/bin/bash
# Managed-By: wg-subnet
#===============================================================================
# WireGuard Subnet SNAT — Standard Routing + SNAT + Conntrack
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

readonly SCRIPT_VERSION="8.2.2"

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
    if ! mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null ||
       [ -L "$LOCK_FILE" ] ||
       { [ -e "$LOCK_FILE" ] && [ ! -f "$LOCK_FILE" ]; } ||
       ! touch "$LOCK_FILE" 2>/dev/null ||
       ! chmod 600 "$LOCK_FILE" 2>/dev/null; then
        err "无法安全准备操作锁文件: $LOCK_FILE"
        return 1
    fi

    if [ "$timeout" = "0" ]; then
        (
            flock -n 9 || { err "另一个实例正在运行"; exit 75; }
            "$@"
        ) 9>>"$LOCK_FILE"
    else
        (
            flock -w "$timeout" 9 || { err "获取锁超时 (${timeout}s)"; exit 75; }
            "$@"
        ) 9>>"$LOCK_FILE"
    fi
}

#-------------------------------------------------------------------------------
# 原子写
#-------------------------------------------------------------------------------
atomic_write_stdin() {
    local target="$1"
    local tmp dir
    dir=$(dirname "$target")
    mkdir -p "$dir" 2>/dev/null || return 1
    tmp=$(mktemp "${target}.XXXXXX") || return 1
    if ! cat > "$tmp"; then rm -f "$tmp"; return 1; fi
    chmod --reference="$target" "$tmp" 2>/dev/null || true
    # Flush file data before rename; syncfs after rename flushes directory metadata.
    if ! sync -d "$tmp"; then
        rm -f "$tmp"; err "无法同步临时文件数据: $tmp"; return 1
    fi
    if ! mv -f "$tmp" "$target"; then rm -f "$tmp"; return 1; fi
    if ! sync -f "$dir"; then
        err "文件已原子替换，但目录持久化同步失败: $dir"; return 1
    fi
}

atomic_write_str() {
    printf '%s\n' "$2" | atomic_write_stdin "$1"
}

atomic_jq() {
    local file="$1"; shift
    local tmp
    tmp=$(mktemp "${file}.XXXXXX") || return 1
    if ! jq "$@" "$file" > "$tmp" 2>/dev/null; then rm -f "$tmp"; return 1; fi
    chmod --reference="$file" "$tmp" 2>/dev/null || true
    if ! sync -d "$tmp"; then
        rm -f "$tmp"; err "无法同步 JSON 临时文件数据: $tmp"; return 1
    fi
    if ! mv -f "$tmp" "$file"; then rm -f "$tmp"; return 1; fi
    if ! sync -f "$(dirname "$file")"; then
        err "JSON 已原子替换，但目录持久化同步失败: $(dirname "$file")"; return 1
    fi
}

#-------------------------------------------------------------------------------
# 校验
#-------------------------------------------------------------------------------
validate_client_name() {
    [[ "${1:-}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]] || {
        err "客户端名仅允许 1-32 位字母、数字、点、下划线和连字符"
        return 1
    }
}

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


validate_dns_servers() {
    local input="${1:-}" item
    local -a entries=() normalized=()
    [[ -n "$input" ]] || { err "DNS 上游列表不能为空"; return 1; }
    IFS=',' read -r -a entries <<< "$input"
    (( ${#entries[@]} >= 1 && ${#entries[@]} <= 4 )) || {
        err "DNS 上游数量必须为 1 至 4 个"
        return 1
    }
    for item in "${entries[@]}"; do
        item="${item//[[:space:]]/}"
        validate_ip "$item" || { err "DNS 上游 IPv4 无效: $item"; return 1; }
        local a b c d
        IFS=. read -r a b c d <<< "$item"
        # DNS resolvers may be private or provider-internal, but must not be
        # unspecified, loopback, link-local, multicast, or limited broadcast.
        if (( 10#$a == 0 || 10#$a == 127 ||
              (10#$a == 169 && 10#$b == 254) ||
              10#$a >= 224 ||
              (10#$a == 255 && 10#$b == 255 && 10#$c == 255 && 10#$d == 255) )); then
            err "DNS 上游不能使用不可路由的特殊 IPv4 地址: $item"
            return 1
        fi
        normalized+=("$item")
    done
    DNS_SERVERS_NORMALIZED=$(printf '%s, ' "${normalized[@]}")
    DNS_SERVERS_NORMALIZED="${DNS_SERVERS_NORMALIZED%, }"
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
    local iface="$1" state_root="${2:-$STATE_DIR}" manifest
    validate_iface "$iface" || return 1
    mkdir -p "$state_root" || return 1
    manifest="$state_root/managed_interfaces"
    # Ownership metadata must survive interruption without a partial rewrite.
    {
        if [ -f "$manifest" ]; then
            awk -v iface="$iface" '$0 != iface' "$manifest" || return 1
        fi
        printf '%s\n' "$iface"
    } | sort -u | atomic_write_stdin "$manifest"
}

forget_managed_interface() {
    local iface="$1" state_root="${2:-$STATE_DIR}" manifest
    validate_iface "$iface" || return 1
    manifest="$state_root/managed_interfaces"
    [ -f "$manifest" ] || return 0
    # Keep an empty manifest; atomic_write_stdin syncs data and directory metadata.
    awk -v iface="$iface" '$0 != iface' "$manifest" | atomic_write_stdin "$manifest"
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

# Refuse destructive operations on WireGuard configs not owned by this tool.
is_managed_interface() {
    local iface="${1:-}" config_root="${2:-$CONFIG_DIR}" state_root="${3:-$STATE_DIR}" candidate
    validate_iface "$iface" || return 1
    while IFS= read -r candidate; do
        [ "$candidate" = "$iface" ] && return 0
    done < <(list_managed_interfaces "$config_root" "$state_root")
    return 1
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
    local config_root="${1:-$CONFIG_DIR}" state_root="${2:-$STATE_DIR}" iface
    # Interactive mutating operations must never offer unrelated WireGuard
    # configs. Keep stale manifest entries out of selection while reconcile
    # still sees them through list_managed_interfaces and fails closed.
    while IFS= read -r iface; do
        [ -n "$iface" ] || continue
        [ -f "$config_root/$iface.conf" ] || continue
        printf '%s\n' "$iface"
    done < <(list_managed_interfaces "$config_root" "$state_root")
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

# The table name is reserved for this script. Never flush or delete a same-named
# table if it contains foreign objects, unexpected base-chain types, or rules
# without the script ownership comment.
# Other nftables input base chains can still drop packets after this
# script's accept verdict. Report them instead of implying our chain overrides
# firewall policy owned by another service.
nft_other_input_base_chains() {
    nft list ruleset 2>/dev/null | awk '
        /^[[:space:]]*table[[:space:]]/ { table=$2 " " $3 }
        /^[[:space:]]*chain[[:space:]]/ { chain=$2; in_chain=1; chain_table=table; next }
        /^[[:space:]]*}/ { in_chain=0; next }
        in_chain && /^[[:space:]]*type[[:space:]].*hook[[:space:]]+input([[:space:]]|$)/ {
            if (!(chain_table == "ip wg_subnet" && chain == "input"))
                print chain_table "/" chain
        }
    '
}

nft_chain_rules_are_owned() {
    local chain="$1" dump
    dump=$(nft list chain ip wg_subnet "$chain" 2>/dev/null) || return 1
    printf '%s\n' "$dump" | awk '
        /^[[:space:]]*(table|chain|type|policy)[[:space:]]/ { next }
        /^[[:space:]]*[{}][[:space:]]*$/ { next }
        NF && $0 !~ /comment "wg-subnet-managed"/ { bad = 1 }
        END { exit bad }
    '
}

# Validate the complete base-chain contract, not merely its type/hook.
nft_chain_definition_valid() {
    local chain="$1" dump="$2" expected
    case "$chain" in
        forward) expected='^[[:space:]]*type filter hook forward priority filter; policy accept;[[:space:]]*$' ;;
        input) expected='^[[:space:]]*type filter hook input priority filter; policy accept;[[:space:]]*$' ;;
        postrouting) expected='^[[:space:]]*type nat hook postrouting priority srcnat; policy accept;[[:space:]]*$' ;;
        *) return 1 ;;
    esac
    grep -Eq "$expected" <<< "$dump"
}

nft_table_ownership_valid() {
    local dump chain chain_dump
    dump=$(nft list table ip wg_subnet 2>/dev/null) || return 1
    printf '%s\n' "$dump" | awk '
        /^[[:space:]]*(chain|set|map|flowtable|counter|quota|ct[[:space:]]+helper|limit|meter|synproxy)[[:space:]]/ {
            if ($1 != "chain" || ($2 != "forward" && $2 != "input" && $2 != "postrouting")) bad = 1
        }
        END { exit bad }
    ' || {
        err "ip wg_subnet 表包含非本脚本对象，拒绝刷新或删除"
        return 1
    }

    for chain in forward input postrouting; do
        if nft list chain ip wg_subnet "$chain" >/dev/null 2>&1; then
            chain_dump=$(nft list chain ip wg_subnet "$chain" 2>/dev/null) || {
                err "无法读取 ip wg_subnet $chain 链"
                return 1
            }
            if ! nft_chain_definition_valid "$chain" "$chain_dump"; then
                err "ip wg_subnet $chain 链的类型、Hook、Priority 或 Policy 异常，拒绝覆盖"
                return 1
            fi
            nft_chain_rules_are_owned "$chain" || {
                err "ip wg_subnet $chain 链包含非本脚本规则，拒绝刷新或删除"
                return 1
            }
        fi
    done
}

ensure_nftables() {
    command -v nft >/dev/null 2>&1 || { err "nftables 未安装"; return 1; }
    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft_table_ownership_valid || return 1
    else
        nft add table ip wg_subnet || return 1
    fi
    nft list chain ip wg_subnet forward >/dev/null 2>&1 || nft add chain ip wg_subnet forward '{ type filter hook forward priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet input >/dev/null 2>&1 || nft add chain ip wg_subnet input '{ type filter hook input priority filter; policy accept; }' || return 1
    nft list chain ip wg_subnet postrouting >/dev/null 2>&1 || nft add chain ip wg_subnet postrouting '{ type nat hook postrouting priority srcnat; policy accept; }' || return 1
    nft_table_ownership_valid
}

# Render the complete owned ruleset. nft -f applies this file as one kernel
# transaction: a failed flush/add batch leaves the previous active rules intact.
build_nft_batch() {
    local output="$1" wan="$2" config_root="${3:-$CONFIG_DIR}" state_root="${4:-$STATE_DIR}"
    local mf iface port dip pub
    local -a managed_ifaces=()
    validate_nft_ifname "$wan" || return 1
    mapfile -t managed_ifaces < <(list_managed_interfaces "$config_root" "$state_root")
    {
        printf '%s\n' \
            'flush chain ip wg_subnet forward' \
            'flush chain ip wg_subnet input' \
            'flush chain ip wg_subnet postrouting'
        for iface in "${managed_ifaces[@]}"; do
            [ -n "$iface" ] || continue
            validate_iface "$iface" || return 1
            validate_nft_ifname "$iface" || return 1
            mf="$config_root/route_mappings_${iface}.json"
            port=$(iface_listen_port "$iface" "$config_root")
            if [ -n "$port" ]; then
                validate_port "$port" || return 1
                printf 'add rule ip wg_subnet input iifname "%s" udp dport %s accept comment "wg-subnet-managed"\n' "$wan" "$port"
            fi
            # Missing mapping JSON is a zero-mapping interface, not permission
            # to forward arbitrary client traffic without per-client SNAT.
            if [ -f "$mf" ]; then
                jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
                    err "映射文件格式无效，拒绝生成宽松转发规则: $mf"
                    return 1
                }
                while IFS=$'\t' read -r dip pub; do
                    [ -n "$dip" ] && [ -n "$pub" ] || continue
                    validate_ip "$dip" || return 1
                    validate_ip "$pub" || return 1
                    printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" ip saddr %s accept comment "wg-subnet-managed"\n' "$iface" "$wan" "$dip"
                    printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" ip daddr %s ct state established,related accept comment "wg-subnet-managed"\n' "$wan" "$iface" "$dip"
                    printf 'add rule ip wg_subnet postrouting iifname "%s" ip saddr %s oifname "%s" snat to %s comment "wg-subnet-managed"\n' "$iface" "$dip" "$wan" "$pub"
                done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf")
            fi
            printf 'add rule ip wg_subnet forward iifname "%s" drop comment "wg-subnet-managed"\n' "$iface"
            printf 'add rule ip wg_subnet forward iifname "%s" oifname "%s" drop comment "wg-subnet-managed"\n' "$wan" "$iface"
        done
    } > "$output"
}
# One-time migration cleanup: remove only the old, script-owned iptables
# chains and their exact jump hooks. Never flush a built-in chain or ruleset.
cleanup_legacy_iptables_persistence() {
    local rules_file="${1:-/etc/iptables/rules.v4}" tmp mode="${2:-apply}"
    [ -f "$rules_file" ] || return 0
    case "$mode" in preflight|apply) ;; *) return 2 ;; esac

    # Never infer ownership from a chain name alone. Only remove the historical
    # rule shapes generated by this script; ambiguous/shared chains fail closed.
    awk '
        /^[*]/ { table=$0 }
        /^:WG_FORWARD[[:space:]]/ { if (table != "*filter") bad=1; declared["WG_FORWARD"]=1 }
        /^:WG_SNAT[[:space:]]/ { if (table != "*nat") bad=1; declared["WG_SNAT"]=1 }
        /^:WG_DNAT[[:space:]]/ { if (table != "*nat") bad=1; declared["WG_DNAT"]=1 }
        /^-A WG_FORWARD([[:space:]]|$)/ {
            if (table != "*filter" || $0 !~ /^-A WG_FORWARD -i wg[[:alnum:]_.:-]+ -o [[:alnum:]_.:-]+ -j ACCEPT$/) bad=1
            rules["WG_FORWARD"]++
        }
        /^-A WG_SNAT([[:space:]]|$)/ {
            if (table != "*nat" || $0 !~ /^-A WG_SNAT -s [0-9.]+(\/[0-9]+)? -o [[:alnum:]_.:-]+ -j SNAT --to-source [0-9.]+$/) bad=1
            rules["WG_SNAT"]++
        }
        /^-A WG_DNAT([[:space:]]|$)/ {
            if (table != "*nat" || $0 !~ /^-A WG_DNAT -d [0-9.]+ -j DNAT --to-destination [0-9.]+$/) bad=1
            rules["WG_DNAT"]++
        }
        /^-A POSTROUTING -j WG_SNAT$/ { hooks["WG_SNAT"]++ }
        /^-A POSTROUTING -j WG_SNAT([[:space:]]|$)/ { if ($0 !~ /^-A POSTROUTING -j WG_SNAT$/) bad=1 }
        /^-A FORWARD -j WG_FORWARD$/ { hooks["WG_FORWARD"]++ }
        /^-A FORWARD -j WG_FORWARD([[:space:]]|$)/ { if ($0 !~ /^-A FORWARD -j WG_FORWARD$/) bad=1 }
        /^-A PREROUTING -j WG_DNAT$/ { hooks["WG_DNAT"]++ }
        /^-A PREROUTING -j WG_DNAT([[:space:]]|$)/ { if ($0 !~ /^-A PREROUTING -j WG_DNAT$/) bad=1 }
        # Any additional jump into an owned chain is a foreign dependency.
        /^-A / && /-j WG_(FORWARD|SNAT|DNAT)([[:space:]]|$)/ {
            if ($0 !~ /^-A (POSTROUTING -j WG_SNAT|FORWARD -j WG_FORWARD|PREROUTING -j WG_DNAT)$/) bad=1
        }
        END {
            for (chain in declared) if (!rules[chain]) bad=1
            for (chain in rules) if (!declared[chain]) bad=1
            for (chain in hooks) if (!declared[chain] || !rules[chain]) bad=1
            exit bad
        }
    ' "$rules_file" || {
        err "旧版 rules.v4 存在无法确认归属的 WG_* 链，保留文件不做修改"
        return 1
    }

    [ "$mode" = "preflight" ] && return 0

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

legacy_iptables_chain_is_owned() {
    local table="$1" chain="$2" rules line count=0
    if [ -n "$table" ]; then
        rules=$(iptables -t "$table" -S "$chain" 2>/dev/null) || return 1
    else
        rules=$(iptables -S "$chain" 2>/dev/null) || return 1
    fi
    [ -n "$rules" ] || return 1
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        case "$chain" in
            WG_FORWARD)
                [[ "$line" =~ ^-A\ WG_FORWARD\ -i\ wg[[:alnum:]_.:-]+\ -o\ [[:alnum:]_.:-]+\ -j\ ACCEPT$ ]] || return 1
                ;;
            WG_SNAT)
                [[ "$line" =~ ^-A\ WG_SNAT\ -s\ [0-9./]+\ -o\ [[:alnum:]_.:-]+\ -j\ SNAT\ --to-source\ [0-9.]+$ ]] || return 1
                ;;
            WG_DNAT)
                [[ "$line" =~ ^-A\ WG_DNAT\ -d\ [0-9.]+\ -j\ DNAT\ --to-destination\ [0-9.]+$ ]] || return 1
                ;;
            *) return 1 ;;
        esac
        count=$((count + 1))
    done <<< "$rules"
    [ "$count" -gt 0 ]
}

legacy_iptables_cleanup_preflight() {
    command -v iptables >/dev/null 2>&1 || return 0
    local filter_rules nat_rules
    filter_rules=$(iptables -S) || {
        err "无法读取 iptables filter 规则，拒绝迁移"
        return 1
    }
    nat_rules=$(iptables -t nat -S) || {
        err "无法读取 iptables nat 规则，拒绝迁移"
        return 1
    }
    if grep -Eq '^-N WG_FORWARD$|^-A WG_FORWARD([[:space:]]|$)' <<< "$filter_rules"; then
        legacy_iptables_chain_is_owned "" WG_FORWARD || {
            err "WG_FORWARD 链存在但无法确认归属，拒绝迁移"
            return 1
        }
    fi
    if grep -Eq '^-N WG_SNAT$|^-A WG_SNAT([[:space:]]|$)' <<< "$nat_rules"; then
        legacy_iptables_chain_is_owned nat WG_SNAT || {
            err "WG_SNAT 链存在但无法确认归属，拒绝迁移"
            return 1
        }
    fi
    if grep -Eq '^-N WG_DNAT$|^-A WG_DNAT([[:space:]]|$)' <<< "$nat_rules"; then
        legacy_iptables_chain_is_owned nat WG_DNAT || {
            err "WG_DNAT 链存在但无法确认归属，拒绝迁移"
            return 1
        }
    fi
}

remove_legacy_iptables_rules() {
    command -v iptables >/dev/null 2>&1 || return 0
    legacy_iptables_cleanup_preflight || return 1

    if iptables -S WG_FORWARD >/dev/null 2>&1; then
        legacy_iptables_chain_is_owned "" WG_FORWARD || {
            err "WG_FORWARD 链存在但无法确认归属，拒绝清理"
            return 1
        }
        while iptables -C FORWARD -j WG_FORWARD 2>/dev/null; do
            iptables -D FORWARD -j WG_FORWARD || return 1
        done
        iptables -F WG_FORWARD && iptables -X WG_FORWARD || return 1
    fi
    if iptables -t nat -S WG_SNAT >/dev/null 2>&1; then
        legacy_iptables_chain_is_owned nat WG_SNAT || {
            err "WG_SNAT 链存在但无法确认归属，拒绝清理"
            return 1
        }
        while iptables -t nat -C POSTROUTING -j WG_SNAT 2>/dev/null; do
            iptables -t nat -D POSTROUTING -j WG_SNAT || return 1
        done
        iptables -t nat -F WG_SNAT && iptables -t nat -X WG_SNAT || return 1
    fi
    if iptables -t nat -S WG_DNAT >/dev/null 2>&1; then
        legacy_iptables_chain_is_owned nat WG_DNAT || {
            err "WG_DNAT 链存在但无法确认归属，拒绝清理"
            return 1
        }
        while iptables -t nat -C PREROUTING -j WG_DNAT 2>/dev/null; do
            iptables -t nat -D PREROUTING -j WG_DNAT || return 1
        done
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

# Snapshot the owned nftables table before migration. If legacy iptables
# cleanup fails after the nft transaction commits, restore this exact state.
snapshot_nft_table() {
    local snapshot="$1"
    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft_table_ownership_valid || {
            err "nftables 表所有权预检失败，拒绝创建迁移快照"
            return 1
        }
        nft list table ip wg_subnet > "$snapshot" || {
            err "无法保存 nftables 迁移前快照"
            return 1
        }
        printf '%s' present
    else
        : > "$snapshot" || return 1
        printf '%s' absent
    fi
}

restore_nft_table_snapshot() {
    local snapshot="$1" existed="$2" rollback_batch
    if [ "$existed" = absent ]; then
        # Idempotent when setup failed before the table was actually created.
        if nft list table ip wg_subnet >/dev/null 2>&1; then
            nft delete table ip wg_subnet
            return $?
        fi
        return 0
    fi
    [ -s "$snapshot" ] || {
        err "nftables 回滚快照为空，拒绝执行恢复"
        return 1
    }
    rollback_batch=$(mktemp "${snapshot}.rollback.XXXXXX") || return 1
    {
        printf '%s\n' 'delete table ip wg_subnet'
        cat "$snapshot"
    } > "$rollback_batch" || {
        rm -f "$rollback_batch"
        return 1
    }
    if ! nft -c -f "$rollback_batch" || ! nft -f "$rollback_batch"; then
        rm -f "$rollback_batch"
        return 1
    fi
    rm -f "$rollback_batch"
}

rollback_reconcile_nft_state() {
    local snapshot="$1" existed="$2" reason="$3"
    if restore_nft_table_snapshot "$snapshot" "$existed"; then
        rm -f "$snapshot"
        err "$reason；已恢复 reconcile 操作前的 nftables 状态"
        return 0
    fi
    err "严重：$reason，且 nftables 状态回滚失败；快照保留在 $snapshot，请立即检查并恢复防火墙"
    return 1
}

reconcile_managed_interfaces_preflight() {
    local config_root="${1:-$CONFIG_DIR}" state_root="${2:-$STATE_DIR}"
    local iface preflight_port mf
    while IFS= read -r iface; do
        [ -n "$iface" ] || continue
        validate_iface "$iface" || { err "受管接口名无效: $iface"; return 1; }
        [ -f "$config_root/$iface.conf" ] || {
            err "受管接口配置缺失，拒绝放宽转发策略: $iface"
            return 1
        }
        validate_nft_ifname "$iface" || return 1
        preflight_port=$(iface_listen_port "$iface" "$config_root")
        if [ -n "$preflight_port" ]; then
            validate_port "$preflight_port" || return 1
        fi
        mf="$config_root/route_mappings_${iface}.json"
        if [ -e "$mf" ]; then
            jq -e 'type == "object"' "$mf" >/dev/null 2>&1 || {
                err "映射文件格式无效: $mf"
                return 1
            }
        fi
    done < <(list_managed_interfaces "$config_root" "$state_root")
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

    reconcile_managed_interfaces_preflight "$CONFIG_DIR" "$STATE_DIR" || return 1

    legacy_iptables_cleanup_preflight || {
        err "旧版运行态 iptables 规则所有权预检失败，保留现有防火墙"
        return 1
    }
    cleanup_legacy_iptables_persistence "" preflight || {
        err "旧版 rules.v4 所有权预检失败，保留现有防火墙和持久化文件"
        return 1
    }

    mkdir -p "$STATE_DIR" || return 1
    local nft_snapshot nft_table_existed
    nft_snapshot=$(mktemp "${STATE_DIR}/nft-before-migration.XXXXXX") || return 1
    nft_table_existed=$(snapshot_nft_table "$nft_snapshot") || {
        rm -f "$nft_snapshot"
        return 1
    }

    ensure_nftables || {
        rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "初始化 nftables 专属表/链失败" || true
        return 1
    }
    local batch
    batch=$(mktemp "${STATE_DIR}/nft-reconcile.XXXXXX") || {
        rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "创建 nftables 规则事务临时文件失败" || true
        return 1
    }
    if ! build_nft_batch "$batch" "$wan"; then
        rm -f "$batch"
        rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "生成 nftables 规则事务失败" || true
        return 1
    fi
    if ! apply_nft_batch "$batch"; then
        rm -f "$batch"
        printf '%s\n' "nftables transaction validation/application failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        rollback_reconcile_nft_state "$nft_snapshot" "$nft_table_existed" "nftables 事务验证或应用失败" || true
        return 1
    fi
    rm -f "$batch"

    if ! remove_legacy_iptables_rules; then
        printf '%s\n' "legacy iptables runtime cleanup failed" > "${STATE_DIR}/reconcile_failed" 2>/dev/null || true
        if restore_nft_table_snapshot "$nft_snapshot" "$nft_table_existed"; then
            rm -f "$nft_snapshot"
            err "旧版 iptables 清理失败；已回滚本次 nftables 变更，旧防火墙状态已保留"
        else
            err "严重：旧版 iptables 清理失败且 nftables 回滚失败；快照保留在 $nft_snapshot，请立即检查并恢复防火墙"
        fi
        return 1
    fi
    rm -f "$nft_snapshot"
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

record_reconcile_failure() {
    local state_dir="$1" marker
    mkdir -p "$state_dir" || return 1
    marker="${state_dir}/reconcile_failed"
    # Preserve the detailed failure reason written by reconcile_impl.
    [ -f "$marker" ] && return 0
    printf '%s\n' "reconcile command failed before a detailed failure reason was recorded; inspect wg-subnet-reconcile.service journal" > "$marker"
}

reconcile_cli() {
    if with_lock "$LOCK_TIMEOUT_RECONCILE" reconcile_impl 1; then
        return 0
    fi
    record_reconcile_failure "$STATE_DIR" || warn "无法写入 reconcile 失败标记: $STATE_DIR/reconcile_failed"
    return 1
}

# Restore a mapping snapshot durably. Keep the recovery copy until both the
# replacement file and its parent directory have passed their sync barriers.
restore_mapping_backup() {
    local backup="$1" target="$2" dir tmp
    [ -s "$backup" ] || { err "映射恢复备份不存在或为空: $backup"; return 1; }
    dir=$(dirname "$target")
    tmp=$(mktemp "${target}.restore.XXXXXX") || return 1
    if ! cp -p "$backup" "$tmp" || ! sync -d "$tmp"; then
        rm -f "$tmp"
        err "无法准备映射恢复文件，备份保留: $backup"
        return 1
    fi
    if ! mv -f "$tmp" "$target"; then
        rm -f "$tmp"
        err "无法替换映射文件，备份保留: $backup"
        return 1
    fi
    if ! sync -f "$dir"; then
        err "映射已恢复到当前文件系统视图，但目录持久化失败；备份保留: $backup"
        return 1
    fi
    rm -f "$backup" || {
        err "映射已恢复，但无法清理恢复备份: $backup"
        return 1
    }
    sync -f "$dir" || {
        err "映射已恢复，但备份清理目录同步失败: $dir"
        return 1
    }
    return 0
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
    local config_root="${1:-$CONFIG_DIR}" pool_file="${2:-$PUBLIC_IP_FILE}" reserved_file="${3:-$RESERVED_IP_FILE}"
    validate_public_ip_state "$config_root" "$pool_file" "$reserved_file" || return 1

    local reserved=""
    [ -f "$reserved_file" ] && reserved=$(cat "$reserved_file" 2>/dev/null || echo "")

    local -A used=()
    local ip
    while IFS= read -r ip; do
        [ -n "$ip" ] && used["$ip"]=1
    done < <(_list_used_public_ips "$config_root")

    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        [ "$ip" = "$reserved" ] && continue
        [ -n "${used[$ip]:-}" ] && continue
        printf '%s\n' "$ip"
    done < <(sort -u "$pool_file" 2>/dev/null)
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
# Enumerate addresses that the kernel considers local to this host.
# Besides interface addresses, this includes routed /32 addresses installed
# as explicit local routes (commonly used for provider-routed additional IPs).
# Do not inspect arbitrary main-table routes: their destinations may be remote.
_public_ip_candidates() {
    {
        ip -4 addr show scope global 2>/dev/null |
            awk '/inet / { print $2 }' | cut -d/ -f1
        ip -4 route show table local type local 2>/dev/null |
            awk '$1 == "local" { print $2 }'
    } | while IFS= read -r candidate; do
        [ -n "$candidate" ] || continue
        validate_ip "$candidate" >/dev/null 2>&1 || continue
        is_private_ip "$candidate" && continue
        printf '%s\n' "$candidate"
    done | sort -u

}

detect_public_ips() {
    local pool_file="${1:-$PUBLIC_IP_FILE}" reserved_file="${2:-$RESERVED_IP_FILE}"
    info "检测服务器本机持有及内核 local 路由登记的全局 IPv4 地址..."
    # Never replace an existing operator-managed pool, especially when mapping
    # JSON already references addresses from it.
    if [ -e "$pool_file" ]; then
        err "公网 IP 池文件已存在，自动检测不会覆盖: $pool_file"
        return 1
    fi

    local candidates
    candidates=$(_public_ip_candidates) || return 1
    if [ -z "$candidates" ]; then
        err "未发现服务器本机公网 IPv4（含 local 路由）。请核实上游路由后手动写入 $PUBLIC_IP_FILE"
        return 1
    fi

    printf '%s\n' "$candidates" | atomic_write_stdin "$pool_file" || return 1
    if [ ! -e "$reserved_file" ]; then
        head -n 1 "$pool_file" | atomic_write_stdin "$reserved_file" || {
            rm -f "$pool_file"
            return 1
        }
    fi

    ok "已记录服务器本机公网 IPv4（接口地址及 local 路由）:"
    sed 's/^/  - /' "$pool_file"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
# A persisted SNAT key must be a usable host address inside exactly one
# downstream Peer LAN on the interface named by its mapping file.
assert_downstream_ip_owned() {
    local dip="$1" map_iface="$2" root="${3:-$CONFIG_DIR}"
    local ipnum row kind iface route first last bits matches=0
    validate_ip "$dip" || return 1
    ipnum=$(ipv4_to_uint "$dip") || return 1
    while IFS='|' read -r kind iface route; do
        [ "$kind" = "P" ] || continue
        read -r first last <<< "$(cidr_to_range "$route")" || return 1
        bits=${route#*/}
        bits=$((10#$bits))
        if (( ipnum >= first && ipnum <= last )); then
            [ "$iface" = "$map_iface" ] || {
                err "下游 IP $dip 属于其他接口 $iface 的 Peer 路由"
                return 1
            }
            # For ordinary IPv4 subnets, reserve the network address, the
            # historical .1-style gateway (network+1), and broadcast address.
            # /31 point-to-point and /32 host routes have no network/broadcast
            # reservation under this host-address policy.
            if (( bits <= 30 )) && { (( ipnum == first || ipnum == first + 1 || ipnum == last )); }; then
                err "下游映射地址不能是网段网络地址、保留网关或广播地址: $dip ($route)"
                return 1
            fi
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
        jq -e 'type == "object" and all(to_entries[]; (.key|type) == "string" and (.value|type) == "string" and ((.key|test("[\\t\\r\\n]"))|not) and ((.value|test("[\\t\\r\\n]"))|not))' "$f" >/dev/null 2>&1 || {
            err "映射文件必须是键和值均为无制表符/换行符字符串的 JSON 对象: $f"
            return 1
        }
        while IFS=
            [ -n "$dip" ] && [ -n "$pub" ] || {
                err "映射文件存在空地址项: $f"
                return 1
            }
            assert_downstream_ip_owned "$dip" "$map_iface" "$config_root" || return 1
            [ -z "$reserved" ] || [ "$pub" != "$reserved" ] || {
                err "服务器保留公网 IP 不允许分配给下游设备: $pub"
                return 1
            }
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

rollback_generated_public_ip_state() {
    local pool_file="$1" reserved_file="$2" reserved_preexisting="$3"
    local config_dir state_dir failed=0
    config_dir=$(dirname "$pool_file")
    state_dir=$(dirname "$reserved_file")
    rm -f -- "$pool_file" || failed=1
    if [ "$reserved_preexisting" -eq 0 ]; then
        rm -f -- "$reserved_file" || failed=1
    fi
    sync -f "$config_dir" >/dev/null 2>&1 || failed=1
    sync -f "$state_dir" >/dev/null 2>&1 || failed=1
    [ "$failed" -eq 0 ]
}

init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR"
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        # Discovery creates both files as one logical initialization. If the
        # ownership marker cannot be committed, remove only files that were
        # absent before this attempt; never delete a pre-existing reserved IP.
        local reserved_preexisting=0
        [ -e "$RESERVED_IP_FILE" ] && reserved_preexisting=1
        if ! detect_public_ips; then
            rollback_generated_public_ip_state "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE" "$reserved_preexisting" ||
                err "地址池初始化失败后的回滚未能完整持久化"
            return 1
        fi
        if ! atomic_write_str "${STATE_DIR}/public_ip_pool_owned" "created-by-wg-subnet"; then
            err "无法记录公网 IP 池文件所有权；回滚本次生成的地址池"
            rollback_generated_public_ip_state "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE" "$reserved_preexisting" ||
                err "地址池所有权记录失败后的回滚未能完整持久化"
            return 1
        fi
    fi
    [ -s "$PUBLIC_IP_FILE" ] || { err "公网 IP 池为空: $PUBLIC_IP_FILE"; return 1; }
    local pool_ip available_pool reserved_candidate
    while IFS= read -r pool_ip; do
        [ -n "$pool_ip" ] || continue
        validate_ip "$pool_ip" || { err "公网 IP 池包含无效地址: $pool_ip"; return 1; }
        is_private_ip "$pool_ip" && { err "公网 IP 池包含非公网地址: $pool_ip"; return 1; }
    done < "$PUBLIC_IP_FILE"
    if [ ! -f "$RESERVED_IP_FILE" ]; then
        # Recover only from an address that is not currently assigned to a
        # downstream mapping; never silently reserve an in-use SNAT address.
        available_pool=$(_list_available_public_ips "$CONFIG_DIR" "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE") || return 1
        read -r reserved_candidate _ <<< "$available_pool"
        [ -n "$reserved_candidate" ] || {
            err "无法恢复服务器保留公网 IP：地址池中没有未分配地址"
            return 1
        }
        printf '%s\n' "$reserved_candidate" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1
    fi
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
    local iface="$1" started=$SECONDS i
    info "启动阶段: systemd enable ($iface)"
    if ! systemctl enable "wg-quick@${iface}" >/dev/null 2>&1; then
        err "阶段失败: 无法启用接口开机自启动 ($iface)"
        return 1
    fi
    info "阶段完成: systemd enable，耗时 $((SECONDS - started)) 秒"

    started=$SECONDS
    info "启动阶段: systemd start ($iface)"
    if systemctl start "wg-quick@${iface}" 2>/dev/null; then
        info "阶段完成: systemd start 命令返回，耗时 $((SECONDS - started)) 秒"
        for i in 1 2 3 4 5; do
            systemctl is-active "wg-quick@${iface}" >/dev/null 2>&1 && {
                info "阶段完成: 接口进入 active，累计耗时 $((SECONDS - started)) 秒"
                return 0
            }
            sleep 1
        done
    else
        warn "阶段失败: systemd start，耗时 $((SECONDS - started)) 秒"
    fi

    started=$SECONDS
    warn "启动阶段: systemd 未确认接口 active，尝试 wg-quick up"
    if wg-quick up "$iface" >/dev/null 2>&1; then
        info "阶段完成: wg-quick up，耗时 $((SECONDS - started)) 秒"
        return 0
    fi
    err "阶段失败: wg-quick up，耗时 $((SECONDS - started)) 秒"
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

cleanup_new_interface_state() {
    local iface="$1" config_file="$2" mapping_file_path="$3" client_dir="$4" mapping_created="$5"
    rm -f "$config_file" || {
        err "新接口配置清理失败，保留所有权记录: $config_file"
        return 1
    }
    if [ "$mapping_created" = "1" ]; then
        rm -f "$mapping_file_path" || {
            err "新接口映射清理失败，保留所有权记录: $mapping_file_path"
            return 1
        }
    fi
    rm -rf "$client_dir" || {
        err "新接口客户端目录清理失败，保留所有权记录: $client_dir"
        return 1
    }
    forget_managed_interface "$iface" || {
        err "新接口所有权记录清理失败: $iface"
        return 1
    }
}

restore_new_interface_enable_state() {
    local iface="$1" enabled_before="$2"
    [ "$enabled_before" = "1" ] && return 0
    if systemctl is-enabled "wg-quick@${iface}" >/dev/null 2>&1; then
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || {
            err "无法恢复接口创建前的 systemd 禁用状态: $iface"
            return 1
        }
    fi
    if systemctl is-enabled "wg-quick@${iface}" >/dev/null 2>&1; then
        err "接口创建失败后 systemd unit 仍处于 enabled: $iface"
        return 1
    fi
    return 0
}

create_interface_impl() {
    init_resources || return 1
    info "创建 WireGuard 接口"

    local iface
    read -rp "接口名 (如 wg1): " iface || return 1
    validate_iface "$iface" || return 1
    conf_exists "$iface" && { err "接口 $iface 已存在"; return 1; }
    is_managed_interface "$iface" && { err "接口 $iface 已有本脚本所有权记录或遗留映射，拒绝覆盖"; return 1; }
    local wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "未找到默认 WAN 接口，拒绝创建无法安全放行的接口"; return 1; }

    local server_ip
    while true; do
        read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
        if validate_ip "$server_ip"; then
            break
        fi
        warn "请输入合法 IPv4 地址，例如 10.11.0.1；输入 0) 取消创建"
        [[ "$server_ip" == "0" ]] && { info "已取消创建接口"; return 0; }
    done
    server_ip="${server_ip}/24"
    assert_cidr_unclaimed "$server_ip" || return 1

    local port priv pub config_file config_tmp mf client_dir mapping_created=0
    port=$(_alloc_listen_port) || { err "无法分配监听端口"; return 1; }
    priv=$(wg genkey) || { err "无法生成 WireGuard 私钥"; return 1; }
    pub=$(printf '%s' "$priv" | wg pubkey) || { err "无法生成 WireGuard 公钥"; return 1; }

    config_file="${CONFIG_DIR}/${iface}.conf"
    config_tmp=$(mktemp "${CONFIG_DIR}/.${iface}.conf.XXXXXX") || return 1
    if ! cat > "$config_tmp" <<EOF
# Managed-By: wg-subnet
[Interface]
Address = ${server_ip}
PrivateKey = ${priv}
ListenPort = ${port}
SaveConfig = false
MTU = 1420
EOF
    then
        rm -f "$config_tmp"
        err "写入接口配置失败"
        return 1
    fi
    chmod 600 "$config_tmp" || { rm -f "$config_tmp"; return 1; }
    mv -f "$config_tmp" "$config_file" || { rm -f "$config_tmp"; return 1; }

    # The config marker is a recovery source if the process stops before the
    # manifest update; record ownership only after the complete config exists.
    record_managed_interface "$iface" || {
        rm -f "$config_file"
        err "无法记录接口所有权"
        return 1
    }

    client_dir="${CLIENT_DIR}/${iface}"
    mf=$(mapping_file "$iface")
    if ! mkdir -p "$client_dir"; then
        cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" 0 || warn "新接口资源清理未完全完成"
        err "创建客户端目录失败"
        return 1
    fi
    if [ ! -f "$mf" ]; then
        atomic_write_str "$mf" "{}" || {
            cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" 0 || warn "新接口资源清理未完全完成"
            err "创建接口映射文件失败"
            return 1
        }
        mapping_created=1
    fi

    local service_enabled_before=0
    systemctl is-enabled "wg-quick@${iface}" >/dev/null 2>&1 && service_enabled_before=1

    local stage_started=$SECONDS
    info "创建阶段: 启动 WireGuard 接口"
    if ! start_interface_impl "$iface"; then
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        if systemctl is-active --quiet "wg-quick@$iface" 2>/dev/null || iface_link_exists "$iface"; then
            err "接口启动失败且无法确认接口已停止，保留配置、映射和所有权记录"
            return 1
        fi
        restore_new_interface_enable_state "$iface" "$service_enabled_before" || {
            err "接口启动失败且 systemd 状态回滚失败，保留配置、映射和所有权记录"
            return 1
        }
        cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" "$mapping_created" || warn "新接口资源清理未完全完成"
        err "接口启动失败"
        return 1
    fi

    info "创建阶段完成: WireGuard 接口启动，耗时 $((SECONDS - stage_started)) 秒"
    stage_started=$SECONDS
    info "创建阶段: 同步 nftables 规则"
    if ! reconcile_impl 1; then
        err "防火墙规则重建失败，尝试停止新建接口"
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        if systemctl is-active --quiet "wg-quick@$iface" 2>/dev/null || iface_link_exists "$iface"; then
            err "新接口无法安全停止，保留配置、映射和所有权记录，禁止删除活动接口文件"
            return 1
        fi
        restore_new_interface_enable_state "$iface" "$service_enabled_before" || {
            err "nftables 同步失败且 systemd 状态回滚失败，保留配置、映射和所有权记录"
            return 1
        }
        cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" "$mapping_created" || warn "新接口资源清理未完全完成"
        reconcile_impl 1 || warn "接口回收后 nftables 规则重建仍失败"
        return 1
    fi
    info "创建阶段完成: nftables 同步，耗时 $((SECONDS - stage_started)) 秒"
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
    # Do not hide a failed systemd stop or delete a live link behind a
    # best-effort fallback. Verify the service and device are both down first.
    stop_managed_interface "$iface" || {
        err "接口未能安全停止，取消重启并保留现有配置: $iface"
        return 1
    }

    start_interface_impl "$iface" || {
        err "接口启动失败；配置和所有权记录保持不变，需检查 systemd/journal: $iface"
        return 1
    }
    reconcile_impl 1 || {
        err "接口已启动，但 nftables 规则同步失败"
        return 1
    }
    ok "接口 $iface 已重启"
}

restore_deleted_interface_state() {
    local iface="$1" active_before="$2" enabled_before="$3" failed=0
    if [ "$enabled_before" = enabled ]; then
        systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    else
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    fi
    if [ "$active_before" = active ]; then
        systemctl start "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    else
        systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    fi
    [ "$failed" -eq 0 ] || return 1
    [ "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || true)" = "$active_before" ] || return 1
    local actual_enabled
    actual_enabled=$(systemctl is-enabled "wg-quick@${iface}" 2>/dev/null || true)
    if [ "$enabled_before" = enabled ]; then
        [ "$actual_enabled" = enabled ] || return 1
    else
        [ "$actual_enabled" != enabled ] || return 1
    fi
}
restore_deleted_interface_files() {
    local iface="$1" staged_config="$2" staged_mapping="$3" mapping_file_path="$4"
    local failed=0
    if [ -n "$staged_mapping" ] && [ -e "$staged_mapping" ]; then
        mv -- "$staged_mapping" "$mapping_file_path" || {
            err "恢复接口映射失败，保留暂存文件: $staged_mapping"
            failed=1
        }
    fi
    if [ -n "$staged_config" ] && [ -e "$staged_config" ]; then
        mv -- "$staged_config" "${CONFIG_DIR}/${iface}.conf" || {
            err "恢复接口配置失败，保留暂存文件: $staged_config"
            failed=1
        }
    fi
    [ "$failed" -eq 0 ]
}

delete_interface_impl() {
    local iface mf staged_mapping="" staged_config="" wan active_before enabled_before
    iface=$(select_interface) || return $?
    is_managed_interface "$iface" || {
        err "接口 $iface 不属于本脚本管理，拒绝删除其配置和网络设备"
        return 1
    }
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    wan=$(get_wan_iface)
    [ -n "$wan" ] || {
        err "WAN 不可用，拒绝删除接口以免留下旧 nftables 规则"
        return 1
    }
    mf=$(mapping_file "$iface")
    active_before=$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || true)
    enabled_before=$(systemctl is-enabled "wg-quick@${iface}" 2>/dev/null || true)
    [ "$active_before" = active ] || active_before=inactive
    [ "$enabled_before" = enabled ] || enabled_before=disabled
    stop_managed_interface "$iface" || return 1

    if ! systemctl disable "wg-quick@${iface}" >/dev/null 2>&1; then
        err "无法禁用接口自启动，按删除前状态恢复接口: $iface"
        restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "接口原 active/enabled 状态恢复失败: $iface"
        return 1
    fi

    staged_config=$(mktemp "${CONFIG_DIR}/.${iface}.conf.delete.XXXXXX") || {
        restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "接口原状态恢复失败: $iface"
        return 1
    }
    rm -f "$staged_config"
    if ! mv "${CONFIG_DIR}/${iface}.conf" "$staged_config"; then
        rm -f "$staged_config"
        restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "暂存失败后接口原状态恢复失败: $iface"
        err "暂存接口配置失败，未删除配置"
        return 1
    fi

    if [ -f "$mf" ]; then
        staged_mapping=$(mktemp "${mf}.delete.XXXXXX") || {
            mv "$staged_config" "${CONFIG_DIR}/${iface}.conf" || {
                err "映射暂存准备失败且配置恢复失败；接口保持停止: $iface"
                return 1
            }
            restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "映射暂存准备失败后接口原状态恢复失败: $iface"
            return 1
        }
        rm -f "$staged_mapping"
        if ! mv "$mf" "$staged_mapping"; then
            rm -f "$staged_mapping"
            if restore_deleted_interface_files "$iface" "$staged_config" "" "$mf"; then
                restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "映射暂存失败后接口原状态恢复失败: $iface"
            else
                err "映射暂存失败且配置恢复不完整；接口保持停止: $iface"
            fi
            err "暂存接口映射失败，未删除配置"
            return 1
        fi
    fi

    # Remove ownership before reconcile because the staged config is absent.
    # If the manifest update fails after rename, restore files and ownership
    # before attempting to restart the interface.
    if ! forget_managed_interface "$iface"; then
        if restore_deleted_interface_files "$iface" "$staged_config" "$staged_mapping" "$mf"; then
            record_managed_interface "$iface" || {
                err "接口文件已恢复但所有权记录恢复失败；接口保持停止: $iface"
                return 1
            }
            restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "所有权清理失败回滚后原 active/enabled 状态恢复失败: $iface"
        else
            record_managed_interface "$iface" || err "接口删除中止且所有权记录恢复失败: $iface"
            err "所有权清理失败且接口文件恢复不完整；接口保持停止: $iface"
        fi
        err "无法清理接口所有权记录，已中止删除: $iface"
        return 1
    fi

    if ! reconcile_impl 1; then
        if restore_deleted_interface_files "$iface" "$staged_config" "$staged_mapping" "$mf"; then
            if record_managed_interface "$iface"; then
                restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "接口删除回滚后原 active/enabled 状态恢复失败: $iface"
                reconcile_impl 1 || warn "接口删除回滚后 nftables 规则重建失败"
            else
                err "接口配置已恢复但所有权记录恢复失败；接口保持停止: $iface"
            fi
        else
            record_managed_interface "$iface" || err "接口删除回滚不完整且所有权记录恢复失败: $iface"
            err "接口删除回滚不完整；保留暂存文件及所有权记录，接口保持停止"
        fi
        err "nftables 规则同步失败，已尝试恢复接口配置；请检查暂存文件并修复 WAN/映射后重试"
        return 1
    fi

    [ -n "$staged_mapping" ] && rm -f "$staged_mapping"
    rm -f "$staged_config"
    rm -rf "${CLIENT_DIR}/${iface}"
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
    validate_client_name "$name" || return 1

    # 同名文件检查 (避免覆盖用户已发出的配置)
    local cfile="${CLIENT_DIR}/${iface}/${name}.conf"
    [ -f "$cfile" ] && { err "客户端 $name 已存在"; return 1; }

    local subnet
    read -rp "客户端路由子网 (如 192.168.88.0/24): " subnet || return 1
    validate_subnet "$subnet" || return 1
    assert_cidr_unclaimed "$subnet" || return 1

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
    cpriv=$(wg genkey) || { err "生成客户端私钥失败"; return 1; }
    [ -n "$cpriv" ] || { err "客户端私钥为空"; return 1; }
    cpub=$(printf '%s' "$cpriv" | wg pubkey) || { err "生成客户端公钥失败"; return 1; }
    [ -n "$cpub" ] || { err "客户端公钥为空"; return 1; }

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
    assert_tunnel_ip_available "$client_ip" "$iface" || return 1

    # 构建新配置
    local tmp_conf
    tmp_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.XXXXXX") || return 1
    cp "${CONFIG_DIR}/${iface}.conf" "$tmp_conf" || { rm -f "$tmp_conf"; err "复制接口配置失败"; return 1; }

    cat >> "$tmp_conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${subnet}, ${client_ip}/32
EOF

    local bak_conf
    bak_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.bak.XXXXXX") || {
        rm -f "$tmp_conf"
        err "无法创建客户端事务备份"
        return 1
    }
    if ! cp -a "${CONFIG_DIR}/${iface}.conf" "$bak_conf"; then
        rm -f "$tmp_conf" "$bak_conf"
        err "无法备份接口配置，未添加客户端"
        return 1
    fi
    if ! mv -f "$tmp_conf" "${CONFIG_DIR}/${iface}.conf"; then
        rm -f "$tmp_conf" "$bak_conf"
        err "无法提交接口配置，未添加客户端"
        return 1
    fi

    # Prepare the downloadable profile before applying the Peer to the kernel.
    # This avoids leaving an active orphan Peer when file creation fails.
    local port spip wan_ip
    port=$(iface_listen_port "$iface")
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

    if ! mkdir -p "${CLIENT_DIR}/${iface}" || ! cat > "$cfile" <<EOF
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
    then
        rm -f "$cfile" "$tmp_conf"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf" || {
            err "客户端配置创建失败且接口配置回滚失败，备份保留: $bak_conf"
            return 1
        }
        err "客户端配置文件创建失败，未应用 Peer"
        return 1
    fi
    chmod 600 "$cfile" || {
        rm -f "$cfile"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf" || {
            err "权限设置失败且接口配置回滚失败，备份保留: $bak_conf"
            return 1
        }
        err "无法设置客户端配置权限，未应用 Peer"
        return 1
    }

    if ! wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        warn "syncconf 失败, 回滚磁盘配置"
        rm -f "$cfile"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf" || {
            err "接口配置回滚失败，备份保留在: $bak_conf"
            return 1
        }
        wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || \
            warn "回滚后 syncconf 仍失败, 建议重启接口"
        err "客户端添加失败"
        return 1
    fi
    rm -f "$bak_conf"

    qrencode -o "${cfile%.conf}.png" < "$cfile" || { warn "客户端配置已生成，但二维码图片生成失败"; }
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
    is_managed_interface "$iface" || { err "拒绝修改非本脚本管理的 WireGuard 接口: $iface"; return 1; }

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
        err "写入映射失败，恢复原映射状态"
        restore_mapping_backup "$backup" "$mf" || {
            err "映射回滚失败；恢复备份保留: $backup"
            return 1
        }
        return 1
    fi

    if ! reconcile_impl 1; then
        warn "规则重建失败，恢复原映射状态"
        restore_mapping_backup "$backup" "$mf" || {
            err "映射回滚失败；恢复备份保留: $backup"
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
    is_managed_interface "$iface" || { err "拒绝修改非本脚本管理的 WireGuard 接口: $iface"; return 1; }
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
        atomic_write_str "$mf" "{}" || {
            err "清空映射失败，恢复原映射"
            restore_mapping_backup "$backup" "$mf" || {
                err "映射回滚失败；恢复备份保留: $backup"
                return 1
            }
            return 1
        }
    else
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            err "更新映射失败，恢复原映射"
            restore_mapping_backup "$backup" "$mf" || {
                err "映射回滚失败；恢复备份保留: $backup"
                return 1
            }
            return 1
        }
    fi

    if ! reconcile_impl 1; then
        warn "删除后的规则重建失败，恢复原映射"
        restore_mapping_backup "$backup" "$mf" || {
            err "映射回滚失败；恢复备份保留: $backup"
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

# Compare the rendered rule sequence with the kernel read-back sequence.
# Normalization removes only the ownership comment and nft handle; expressions,
# duplicate count, and order remain significant.
nft_chain_rules_match_expected() {
    local chain="$1" batch="$2" expected actual raw
    expected=$(mktemp) || return 1
    actual=$(mktemp) || { rm -f "$expected"; return 1; }
    raw=$(mktemp) || { rm -f "$expected" "$actual"; return 1; }

    sed -n "s/^add rule ip wg_subnet ${chain} //p" "$batch" |
        sed -E 's/[[:space:]]+comment "wg-subnet-managed"$//' |
        sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//' > "$expected"

    if ! nft -a list chain ip wg_subnet "$chain" > "$raw" 2>/dev/null; then
        rm -f "$expected" "$actual" "$raw"
        return 1
    fi
    awk '
        /^[[:space:]]*(table|chain|type|policy)[[:space:]]/ { next }
        /^[[:space:]]*[{}][[:space:]]*$/ { next }
        NF { print }
    ' "$raw" |
        sed -E 's/[[:space:]]+comment "wg-subnet-managed"([[:space:]]+# handle [0-9]+)?[[:space:]]*$//' |
        sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//' > "$actual"

    if ! cmp -s "$expected" "$actual"; then
        warn "nftables $chain 规则与配置生成结果不一致（包含顺序、重复或缺失差异）"
        diff -u "$expected" "$actual" >&2 || true
        rm -f "$expected" "$actual" "$raw"
        return 1
    fi
    rm -f "$expected" "$actual" "$raw"
    return 0
}

health_check_impl() {
    printf '\n%s===== nftables 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0 wan forward_chain_dump input_chain_dump postrouting_chain_dump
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
    forward_chain_dump=$(nft list chain ip wg_subnet forward 2>/dev/null) || forward_chain_dump=
    nft_chain_definition_valid forward "$forward_chain_dump" || {
        warn "nftables forward 的类型、Hook、Priority 或 Policy 不符合预期"; issues=$((issues + 1))
    }
    input_chain_dump=$(nft list chain ip wg_subnet input 2>/dev/null) || input_chain_dump=
    nft_chain_definition_valid input "$input_chain_dump" || {
        warn "nftables input 的类型、Hook、Priority 或 Policy 不符合预期"; issues=$((issues + 1))
    }
    postrouting_chain_dump=$(nft list chain ip wg_subnet postrouting 2>/dev/null) || postrouting_chain_dump=
    nft_chain_definition_valid postrouting "$postrouting_chain_dump" || {
        warn "nftables postrouting 的类型、Hook、Priority 或 Policy 不符合预期"; issues=$((issues + 1))
    }
    local other_input_chains
    other_input_chains=$(nft_other_input_base_chains || true)
    if [ -n "$other_input_chains" ]; then
        warn "检测到其他 nftables INPUT base chain: ${other_input_chains//$'\n'/, }；其他链的 drop 仍可阻断 WireGuard UDP 入站，需检查外部防火墙策略"
        issues=$((issues + 1))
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
    if nft -a list table ip wg_subnet 2>/dev/null | grep -Eiq '(^|[[:space:]])(dnat|redirect)([[:space:]]|$)|dport 53|sport 53'; then
        warn "脚本专属 nftables 表中发现已移除的 DNAT 或 DNS 拦截规则"
        issues=$((issues + 1))
    fi
    if [ -f "${STATE_DIR}/reconcile_failed" ]; then
        warn "上次 nftables reconcile 失败: $(cat "${STATE_DIR}/reconcile_failed" 2>/dev/null)"
        issues=$((issues + 1))
    fi

    if [ -n "$wan" ]; then
        expected_batch=$(mktemp) || {
            warn "无法创建 nftables 规则一致性检查临时文件"; issues=$((issues + 1))
            expected_batch=
        }
        if [ -n "$expected_batch" ]; then
            if ! build_nft_batch "$expected_batch" "$wan" "$CONFIG_DIR"; then
                warn "无法根据当前映射配置生成预期 nftables 规则"
                issues=$((issues + 1))
            else
                for chain in input forward postrouting; do
                    nft_chain_rules_match_expected "$chain" "$expected_batch" || issues=$((issues + 1))
                done
            fi
            rm -f "$expected_batch"
        fi
    fi

    # Mapping files must still refer to an existing WireGuard interface config.
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"; issues=$((issues + 1))
        }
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
    info "安装最小运行依赖..."
    export DEBIAN_FRONTEND=noninteractive
    [ -f /etc/os-release ] || { err "无法识别系统"; return 1; }
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        debian|ubuntu) ;;
        *) err "仅支持 Debian/Ubuntu；未修改软件源"; return 1 ;;
    esac
    apt-get update >/dev/null 2>&1 || { err "apt update 失败"; return 1; }
    apt-get install -y --no-install-recommends nftables wireguard-tools qrencode curl jq || {
        err "运行依赖安装失败；请检查当前系统软件源，不会自动添加或覆盖第三方软件源"
        return 1
    }
    optimize_system || return 1
    install_self || return 1
    # A fresh install has no persisted SNAT pool yet. Initialize and validate
    # pool/reserved-IP/mapping state before the service's first reconcile.
    init_resources || {
        err "公网 IP 池或映射状态初始化失败，未安装自愈服务"
        return 1
    }
    install_persistence_service || return 1
    ok "依赖安装完成"
}

optimize_system() {
    info "配置 WireGuard 转发所需的最小 sysctl..."
    mkdir -p "$(dirname "$SYSCTL_FILE")" || return 1
    if [ -e "$SYSCTL_FILE" ] && ! grep -q "^# Managed-By: wg-subnet$" "$SYSCTL_FILE"; then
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
self_install_target_owned() {
    local target="$1"
    [ -e "$target" ] || [ -L "$target" ] || return 0
    [ -f "$target" ] && [ ! -L "$target" ] || return 1
    grep -Fqx '# Managed-By: wg-subnet' "$target" && return 0
    # Compatibility for pre-marker v8.2 installations: require the exact
    # project header and version declaration, not a generic shebang alone.
    sed -n '3p' "$target" | grep -Fqx '# WireGuard Subnet SNAT — Standard Routing + SNAT + Conntrack' &&
        grep -Fqx 'readonly SCRIPT_VERSION="8.2.2"' "$target"
}

install_self() {
    local target="${1:-$SELF_INSTALL_PATH}" source_path="${2:-$0}"
    local self dir tmp backup rollback_tmp had_target=0
    self=$(readlink -f "$source_path" 2>/dev/null || echo "")
    [ -n "$self" ] && [ -f "$self" ] || { warn "无法定位脚本自身路径"; return 1; }

    if [ "$self" = "$target" ]; then
        return 0
    fi
    if [ -L "$target" ]; then
        err "自安装目标是符号链接，拒绝覆盖: $target"
        return 1
    fi
    self_install_target_owned "$target" || {
        err "自安装目标已存在但不属于本脚本，拒绝覆盖: $target"
        return 1
    }

    dir=$(dirname "$target")
    mkdir -p "$dir" || return 1
    tmp=$(mktemp "$dir/.wg-subnet.install.XXXXXX") || return 1
    backup=""
    if [ -e "$target" ]; then
        had_target=1
        backup=$(mktemp "$dir/.wg-subnet.backup.XXXXXX") || {
            rm -f "$tmp"
            return 1
        }
        if ! cp -p -- "$target" "$backup" || ! sync -d "$backup"; then
            rm -f "$tmp" "$backup"
            err "无法创建自安装回滚备份"
            return 1
        fi
    fi

    if ! install -m 755 "$self" "$tmp" || ! sync -d "$tmp"; then
        rm -f "$tmp" "$backup"
        err "无法准备自安装临时文件"
        return 1
    fi
    if ! mv -f -- "$tmp" "$target"; then
        rm -f "$tmp" "$backup"
        err "无法原子替换自安装目标"
        return 1
    fi
    if ! sync -f "$dir"; then
        rollback_tmp=$(mktemp "$dir/.wg-subnet.restore.XXXXXX") || rollback_tmp=""
        if [ "$had_target" -eq 1 ] && [ -n "$rollback_tmp" ] &&
           cp -p -- "$backup" "$rollback_tmp" && sync -d "$rollback_tmp" &&
           mv -f -- "$rollback_tmp" "$target" && sync -f "$dir"; then
            rm -f "$backup"
            err "自安装目录同步失败，已恢复原脚本"
        elif [ "$had_target" -eq 0 ] && rm -f "$target" && sync -f "$dir"; then
            err "自安装目录同步失败，已撤销新脚本"
        else
            [ -z "$rollback_tmp" ] || rm -f "$rollback_tmp"
            err "严重：自安装目录同步失败且回滚不完整；恢复备份保留于 ${backup:-$dir}"
        fi
        return 1
    fi
    [ -z "$backup" ] || rm -f "$backup"
    sync -f "$dir" || warn "自安装成功，但清理备份后的目录同步失败: $dir"
    ok "已部署到 $target"
}

#-------------------------------------------------------------------------------
# systemd 自愈服务
#-------------------------------------------------------------------------------
persistence_unit_owned() {
    local unit_file="$1" unit_kind="$2"
    [ -e "$unit_file" ] || return 0
    # Both current marked units and exact legacy v8.2 units must match the
    # expected kind-specific signature; a marker alone is never sufficient.
    case "$unit_kind" in
        service)
            grep -Fqx "ExecStart=${SELF_INSTALL_PATH} --reconcile" "$unit_file" &&
                { grep -Fqx '# Managed-By: wg-subnet' "$unit_file" ||
                  grep -Fqx 'Description=WireGuard Subnet reconcile (native nftables rules)' "$unit_file"; }
            ;;
        timer)
            grep -Fqx "Unit=${SVC_NAME}.service" "$unit_file" &&
                { grep -Fqx '# Managed-By: wg-subnet' "$unit_file" ||
                  grep -Fqx 'Description=Periodic WireGuard Subnet reconcile' "$unit_file"; }
            ;;
        *) return 1 ;;
    esac
}

# Keep boot recovery activation ordered: the one-shot reconcile must succeed
# before either the service or its periodic timer is enabled.
activate_persistence_service() {
    local service_name="${1:-$SVC_NAME}"
    systemctl daemon-reload || {
        err "systemd daemon-reload 失败"
        return 1
    }
    systemctl start "$service_name.service" || {
        err "自愈服务首次 reconcile 失败；定时器保持停止和禁用状态"
        return 1
    }
    systemctl enable "$service_name.service" >/dev/null 2>&1 || {
        err "无法启用自愈服务"
        return 1
    }
    systemctl enable "$service_name.timer" >/dev/null 2>&1 || {
        err "无法启用自愈定时器"
        return 1
    }
    systemctl restart "$service_name.timer" >/dev/null 2>&1 || {
        err "无法启动自愈定时器"
        return 1
    }
}

restore_persistence_unit_snapshot() {
    local target="$1" backup="$2" existed="$3"
    local dir tmp
    dir=$(dirname "$target")
    if [ "$existed" = "1" ]; then
        [ -f "$backup" ] || return 1
        tmp=$(mktemp "$dir/.wg-subnet-restore.XXXXXX") || return 1
        if ! cp -p -- "$backup" "$tmp" || ! sync -d "$tmp" ||
           ! mv -f -- "$tmp" "$target" || ! sync -f "$dir"; then
            rm -f "$tmp"
            return 1
        fi
    else
        rm -f -- "$target" || return 1
        sync -f "$dir" || return 1
    fi
}

rollback_persistence_install() {
    local stage_dir="$1" service_existed="$2" timer_existed="$3"
    local timer_active="$4" timer_enabled="$5" service_active="$6" service_enabled="$7"
    local service_file="${8:-$SVC_FILE}" timer_file="${9:-$TIMER_FILE}" service_name="${10:-$SVC_NAME}"
    local self_file="${11:-}" self_backup="${12:-}" self_existed="${13:-0}" self_stage_dir="${14:-}"
    local failed=0
    systemctl stop "$service_name.timer" >/dev/null 2>&1 || {
        systemctl is-active --quiet "$service_name.timer" 2>/dev/null && failed=1
    }
    systemctl stop "$service_name.service" >/dev/null 2>&1 || {
        systemctl is-active --quiet "$service_name.service" 2>/dev/null && failed=1
    }
    systemctl disable "$service_name.timer" >/dev/null 2>&1 || {
        systemctl is-enabled --quiet "$service_name.timer" 2>/dev/null && failed=1
    }
    systemctl disable "$service_name.service" >/dev/null 2>&1 || {
        systemctl is-enabled --quiet "$service_name.service" 2>/dev/null && failed=1
    }
    restore_persistence_unit_snapshot "$service_file" "$stage_dir/previous.service" "$service_existed" || failed=1
    restore_persistence_unit_snapshot "$timer_file" "$stage_dir/previous.timer" "$timer_existed" || failed=1
    if [ -n "$self_file" ]; then
        restore_persistence_unit_snapshot "$self_file" "$self_backup" "$self_existed" || failed=1
    fi
    systemctl daemon-reload >/dev/null 2>&1 || failed=1
    if [ "$service_enabled" = enabled ]; then systemctl enable "$service_name.service" >/dev/null 2>&1 || failed=1; else systemctl disable "$service_name.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$timer_enabled" = enabled ]; then systemctl enable "$service_name.timer" >/dev/null 2>&1 || failed=1; else systemctl disable "$service_name.timer" >/dev/null 2>&1 || failed=1; fi
    if [ "$service_active" = active ]; then systemctl start "$service_name.service" >/dev/null 2>&1 || failed=1; else systemctl stop "$service_name.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$timer_active" = active ]; then systemctl start "$service_name.timer" >/dev/null 2>&1 || failed=1; else systemctl stop "$service_name.timer" >/dev/null 2>&1 || failed=1; fi
    if [ "$failed" -eq 0 ]; then
        rm -rf "$stage_dir"
        [ -z "$self_stage_dir" ] || rm -rf "$self_stage_dir"
        err "自愈服务更新失败，已恢复原执行文件、unit 文件和服务状态"
        return 0
    fi
    err "严重：自愈服务更新失败且回滚不完整；unit 快照保留于 $stage_dir，执行文件快照保留于 ${self_stage_dir:-未创建}"
    return 1
}
install_persistence_service() {
    info "安装自愈服务..."

    persistence_unit_owned "$SVC_FILE" service && persistence_unit_owned "$TIMER_FILE" timer || {
        err "现有自愈 systemd unit 不属于本脚本，拒绝覆盖"
        return 1
    }

    # Verify executable ownership before preparing a cross-file transaction.
    self_install_target_owned "$SELF_INSTALL_PATH" || {
        err "自安装目标不属于本脚本，拒绝更新自愈服务"
        return 1
    }

    local timer_active=inactive timer_enabled=disabled service_active=inactive service_enabled=disabled
    local service_existed=0 timer_existed=0 stage_dir unit_dir self_dir self_stage_dir self_existed=0
    systemctl is-active --quiet "$SVC_NAME.timer" 2>/dev/null && timer_active=active
    systemctl is-enabled --quiet "$SVC_NAME.timer" 2>/dev/null && timer_enabled=enabled
    systemctl is-active --quiet "$SVC_NAME.service" 2>/dev/null && service_active=active
    systemctl is-enabled --quiet "$SVC_NAME.service" 2>/dev/null && service_enabled=enabled

    unit_dir=$(dirname "$SVC_FILE")
    stage_dir=$(mktemp -d "$unit_dir/.wg-subnet-install.XXXXXX") || {
        err "无法创建 systemd 更新事务目录"
        return 1
    }
    self_dir=$(dirname "$SELF_INSTALL_PATH")
    self_stage_dir=$(mktemp -d "$self_dir/.wg-subnet-executable-install.XXXXXX") || {
        rm -rf "$stage_dir"
        err "无法创建执行文件更新事务目录"
        return 1
    }
    if [ -e "$SELF_INSTALL_PATH" ]; then
        self_existed=1
        cp -p -- "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法备份现有执行文件"
            return 1
        }
        sync -d "$self_stage_dir/previous.executable" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法同步执行文件备份"
            return 1
        }
    fi
    if [ -e "$SVC_FILE" ]; then
        service_existed=1
        cp -p -- "$SVC_FILE" "$stage_dir/previous.service" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法备份现有 service unit"
            return 1
        }
    fi
    if [ -e "$TIMER_FILE" ]; then
        timer_existed=1
        cp -p -- "$TIMER_FILE" "$stage_dir/previous.timer" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法备份现有 timer unit"
            return 1
        }
    fi
    sync -d "$stage_dir/previous.service" 2>/dev/null || [ "$service_existed" -eq 0 ] || {
        rm -rf "$stage_dir" "$self_stage_dir"
        err "无法同步 service unit 备份"
        return 1
    }
    sync -d "$stage_dir/previous.timer" 2>/dev/null || [ "$timer_existed" -eq 0 ] || {
        rm -rf "$stage_dir" "$self_stage_dir"
        err "无法同步 timer unit 备份"
        return 1
    }
    if ! sync -f "$stage_dir" || ! sync -f "$unit_dir" ||
       ! sync -f "$self_stage_dir" || ! sync -f "$self_dir"; then
        rm -rf "$stage_dir" "$self_stage_dir"
        err "无法持久化 systemd/执行文件更新事务快照"
        return 1
    fi

    # Stop the old schedule before staging replacements. Any later failure
    # restores both files and the exact pre-update active/enabled state.
    if ! systemctl stop "$SVC_NAME.timer" >/dev/null 2>&1 &&
       systemctl is-active --quiet "$SVC_NAME.timer" 2>/dev/null; then
        err "无法停止现有自愈定时器"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi
    if ! systemctl stop "$SVC_NAME.service" >/dev/null 2>&1 &&
       systemctl is-active --quiet "$SVC_NAME.service" 2>/dev/null; then
        err "无法停止现有自愈服务"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi
    if ! systemctl disable "$SVC_NAME.timer" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$SVC_NAME.timer" 2>/dev/null; then
        err "无法禁用现有自愈定时器"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi
    if ! systemctl disable "$SVC_NAME.service" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$SVC_NAME.service" 2>/dev/null; then
        err "无法禁用现有自愈服务"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi

    # Install the new executable only after the old schedule is paused.
    install_self || {
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        err "自安装/更新失败，已恢复旧执行文件和服务状态"
        return 1
    }

    cat > "$stage_dir/$SVC_NAME.service" <<EOF
# Managed-By: wg-subnet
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

    cat > "$stage_dir/$SVC_NAME.timer" <<EOF
# Managed-By: wg-subnet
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

    if ! sync -d "$stage_dir/$SVC_NAME.service" ||
       ! sync -d "$stage_dir/$SVC_NAME.timer" ||
       ! mv -f -- "$stage_dir/$SVC_NAME.service" "$SVC_FILE" ||
       ! mv -f -- "$stage_dir/$SVC_NAME.timer" "$TIMER_FILE" ||
       ! sync -f "$unit_dir"; then
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi

    activate_persistence_service "$SVC_NAME" || {
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    }

    rm -rf "$stage_dir" "$self_stage_dir" || {
        warn "自愈服务已更新，但事务备份清理失败: $stage_dir / $self_stage_dir"
        return 1
    }
    sync -f "$unit_dir" || warn "自愈服务已更新，但 unit 目录清理后的同步失败"
    sync -f "$self_dir" || warn "自愈服务已更新，但执行文件目录清理后的同步失败"
    ok "自愈服务已安装 (每 15 分钟 reconcile)"
}
uninstall_persistence_service() {
    local timer_unit="$SVC_NAME.timer" service_unit="$SVC_NAME.service"
    local timer_active=inactive timer_enabled=disabled service_active=inactive service_enabled=disabled
    local stage_dir staged_timer=0 staged_service=0 rollback_failed=0

    persistence_unit_owned "$SVC_FILE" service && persistence_unit_owned "$TIMER_FILE" timer || {
        err "现有自愈 systemd unit 不属于本脚本，拒绝停止或删除"
        return 1
    }

    # Capture exact state before changing either unit; every failure restores it.
    systemctl is-active --quiet "$timer_unit" 2>/dev/null && timer_active=active
    systemctl is-enabled --quiet "$timer_unit" 2>/dev/null && timer_enabled=enabled
    systemctl is-active --quiet "$service_unit" 2>/dev/null && service_active=active
    systemctl is-enabled --quiet "$service_unit" 2>/dev/null && service_enabled=enabled

    if ! systemctl stop "$timer_unit" 2>/dev/null &&
       systemctl is-active --quiet "$timer_unit" 2>/dev/null; then
        err "无法停止仍在运行的自愈定时器，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if ! systemctl stop "$service_unit" 2>/dev/null &&
       systemctl is-active --quiet "$service_unit" 2>/dev/null; then
        err "无法停止仍在运行的自愈服务，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if ! systemctl disable "$timer_unit" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$timer_unit" 2>/dev/null; then
        err "无法禁用仍启用的自愈定时器，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if ! systemctl disable "$service_unit" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$service_unit" 2>/dev/null; then
        err "无法禁用仍启用的自愈服务，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if systemctl is-active --quiet "$timer_unit" 2>/dev/null ||
       systemctl is-active --quiet "$service_unit" 2>/dev/null ||
       systemctl is-enabled --quiet "$timer_unit" 2>/dev/null ||
       systemctl is-enabled --quiet "$service_unit" 2>/dev/null; then
        err "自愈服务或定时器仍处于 active/enabled 状态，拒绝删除 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi

    # Stage unit files on the same filesystem. A daemon-reload failure can then
    # restore the exact files and the pre-operation active/enabled state.
    stage_dir=$(mktemp -d "$(dirname "$SVC_FILE")/.wg-subnet-uninstall.XXXXXX") || {
        err "无法创建 systemd 卸载事务目录，保留 unit 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    }
    if [ -e "$TIMER_FILE" ] || [ -L "$TIMER_FILE" ]; then
        mv -- "$TIMER_FILE" "$stage_dir/timer" || rollback_failed=1
        [ "$rollback_failed" -ne 0 ] || staged_timer=1
    fi
    if [ "$rollback_failed" -eq 0 ] && { [ -e "$SVC_FILE" ] || [ -L "$SVC_FILE" ]; }; then
        mv -- "$SVC_FILE" "$stage_dir/service" || rollback_failed=1
        [ "$rollback_failed" -ne 0 ] || staged_service=1
    fi
    if [ "$rollback_failed" -ne 0 ]; then
        [ "$staged_service" -eq 0 ] || mv -- "$stage_dir/service" "$SVC_FILE" || rollback_failed=1
        [ "$staged_timer" -eq 0 ] || mv -- "$stage_dir/timer" "$TIMER_FILE" || rollback_failed=1
        systemctl daemon-reload >/dev/null 2>&1 || rollback_failed=1
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || rollback_failed=1
        [ "$rollback_failed" -eq 0 ] || err "严重：systemd unit 暂存失败且回滚不完整，恢复目录: $stage_dir"
        [ "$rollback_failed" -ne 0 ] || rm -rf "$stage_dir"
        err "暂存 systemd unit 失败，已尝试恢复原状态"
        return 1
    fi

    if ! systemctl daemon-reload; then
        [ "$staged_service" -eq 0 ] || mv -- "$stage_dir/service" "$SVC_FILE" || rollback_failed=1
        [ "$staged_timer" -eq 0 ] || mv -- "$stage_dir/timer" "$TIMER_FILE" || rollback_failed=1
        systemctl daemon-reload >/dev/null 2>&1 || rollback_failed=1
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || rollback_failed=1
        if [ "$rollback_failed" -eq 0 ]; then
            rm -rf "$stage_dir"
        else
            err "严重：systemd 卸载失败且回滚不完整，保留恢复目录: $stage_dir"
        fi
        err "systemd daemon-reload 失败，已尝试恢复 unit 文件及原 active/enabled 状态"
        return 1
    fi

    rm -rf "$stage_dir" || warn "systemd unit 已移除，但暂存目录清理失败: $stage_dir"
    ok "自愈服务已移除"
}
#-------------------------------------------------------------------------------
# 完全卸载
#-------------------------------------------------------------------------------
# Restore the pre-uninstall service state if any later uninstall stage fails.
# The arrays are indexed in the same order as the managed interface list.
restore_uninstall_interfaces() {
    local -n _ifaces="$1" _active="$2" _enabled="$3"
    local i iface failed=0
    for ((i=0; i<${#_ifaces[@]}; i++)); do
        iface="${_ifaces[i]}"
        [ -n "$iface" ] || continue
        if [ "${_enabled[i]}" = enabled ]; then
            systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        else
            systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        fi
        if [ "${_active[i]}" = active ]; then
            systemctl start "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        else
            systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        fi
    done
    # Rebuild only this tool's dedicated nftables table from the still-present
    # JSON source of truth; never flush the host's shared ruleset.
    reconcile_impl 1 >/dev/null 2>&1 || failed=1
    if [ "$failed" -ne 0 ]; then
        err "卸载回滚未能完全恢复；请检查 wg-quick 服务状态及 nftables 专属表"
        return 1
    fi
    warn "卸载阶段失败：已恢复各接口原有 active/enabled 状态，并重新协调专属规则"
    return 0
}

# Stage owned files/directories by rename so a later failure can restore them.
stage_uninstall_path() {
    local path="$1" backup_dir="$2" index="$3" manifest="$4"
    local slot="${backup_dir}/item.${index}"
    [ -e "$path" ] || [ -L "$path" ] || return 0
    if ! mv -- "$path" "$slot"; then
        err "无法暂存卸载资源，未继续删除: $path"
        return 1
    fi
    if ! printf '%s\t%s\n' "$path" "$slot" >> "$manifest"; then
        mv -- "$slot" "$path" || err "严重：暂存清单写入失败且原文件恢复失败: $path"
        return 1
    fi
}

restore_staged_uninstall_paths() {
    local manifest="$1" i entry path slot failed=0
    local entries=()
    [ -f "$manifest" ] || return 0
    mapfile -t entries < "$manifest" || return 1
    for ((i=${#entries[@]}-1; i>=0; i--)); do
        entry="${entries[i]}"
        path="${entry%%$'\t'*}"
        slot="${entry#*$'\t'}"
        [ -n "$path" ] && [ -n "$slot" ] || { failed=1; continue; }
        if [ -e "$slot" ] || [ -L "$slot" ]; then
            mkdir -p "$(dirname "$path")" || { failed=1; continue; }
            mv -- "$slot" "$path" || failed=1
        fi
    done
    [ "$failed" -eq 0 ]
}

restore_uninstall_services() {
    local timer_active="$1" timer_enabled="$2" service_active="$3" service_enabled="$4" failed=0
    systemctl daemon-reload >/dev/null 2>&1 || failed=1
    if [ "$timer_enabled" = enabled ]; then systemctl enable "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; else systemctl disable "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; fi
    if [ "$service_enabled" = enabled ]; then systemctl enable "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; else systemctl disable "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$service_active" = active ]; then systemctl start "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; else systemctl stop "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$timer_active" = active ]; then systemctl start "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; else systemctl stop "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; fi
    [ "$failed" -eq 0 ]
}

uninstall_all_impl() {
    read -rp "确认完全卸载？将删除本脚本登记的 WireGuard 接口、配置和 nftables 专属规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."
    local iface
    local interfaces=() interface_active=() interface_enabled=()
    mapfile -t interfaces < <(list_managed_interfaces "$CONFIG_DIR" "$STATE_DIR")

    # Capture exact pre-operation service state before touching any interface.
    local active_state enabled_state
    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        if systemctl is-active --quiet "wg-quick@${iface}" 2>/dev/null; then active_state=active; else active_state=inactive; fi
        if systemctl is-enabled --quiet "wg-quick@${iface}" 2>/dev/null; then enabled_state=enabled; else enabled_state=disabled; fi
        interface_active+=("$active_state")
        interface_enabled+=("$enabled_state")
    done

    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft_table_ownership_valid || {
            err "nftables 表所有权预检失败，未停止或删除任何接口资源"
            return 1
        }
    fi
    legacy_iptables_cleanup_preflight || {
        err "旧版运行态 iptables 规则所有权预检失败，停止卸载"
        return 1
    }
    cleanup_legacy_iptables_persistence "" preflight || {
        err "旧版 rules.v4 所有权预检失败，停止卸载"
        return 1
    }
    persistence_unit_owned "$SVC_FILE" service && persistence_unit_owned "$TIMER_FILE" timer || {
        err "自愈 systemd unit 所有权预检失败，停止卸载"
        return 1
    }

    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        stop_managed_interface "$iface" || {
            err "接口 $iface 无法安全停止，停止卸载并保留配置"
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
    done

    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || {
            err "无法禁用接口自启动，保留接口配置: $iface"
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
    done



    local timer_active=inactive timer_enabled=disabled service_active=inactive service_enabled=disabled
    systemctl is-active --quiet "$SVC_NAME.timer" 2>/dev/null && timer_active=active
    systemctl is-enabled --quiet "$SVC_NAME.timer" 2>/dev/null && timer_enabled=enabled
    systemctl is-active --quiet "$SVC_NAME.service" 2>/dev/null && service_active=active
    systemctl is-enabled --quiet "$SVC_NAME.service" 2>/dev/null && service_enabled=enabled
    local unit
    for unit in "$SVC_NAME.timer" "$SVC_NAME.service"; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            systemctl stop "$unit" >/dev/null 2>&1 || {
                err "无法停止自愈单元 $unit，保留配置"
                restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
                restore_uninstall_interfaces interfaces interface_active interface_enabled || true
                return 1
            }
        fi
        if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            systemctl disable "$unit" >/dev/null 2>&1 || {
                err "无法禁用自愈单元 $unit，保留配置"
                restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
                restore_uninstall_interfaces interfaces interface_active interface_enabled || true
                return 1
            }
        fi
    done
    remove_legacy_iptables_rules || {
        err "旧版专属 iptables 链清理失败，保留 nftables 和接口配置以便重试"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    cleanup_legacy_iptables_persistence || {
        err "旧版 rules.v4 清理失败，保留 nftables 和接口配置以便重试"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft_table_ownership_valid || {
            err "nftables 表包含非本脚本对象或规则，拒绝删除并保留接口配置"
            restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
        nft delete table ip wg_subnet || {
            err "无法删除本脚本 nftables 表，接口配置仍保留；请修复后重试"
            restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
    fi

    # Stage every owned persistent resource before committing any deletion.
    # The staging directory lives inside STATE_DIR and survives until commit.
    local uninstall_stage stage_index=0 stage_failed=0
    local uninstall_manifest stage_path
    uninstall_stage=$(mktemp -d "${STATE_DIR}/uninstall-transaction.XXXXXX") || {
        err "无法创建卸载事务暂存目录，保留所有配置"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    uninstall_manifest="${uninstall_stage}/manifest"
    : > "$uninstall_manifest" || {
        rm -rf "$uninstall_stage" 2>/dev/null || true
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        for stage_path in "${CONFIG_DIR}/${iface}.conf" "${CONFIG_DIR}/route_mappings_${iface}.json" "${CLIENT_DIR}/${iface}"; do
            stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || { stage_failed=1; break; }
            stage_index=$((stage_index + 1))
        done
        [ "$stage_failed" -eq 0 ] || break
    done
    if [ "$stage_failed" -eq 0 ] && [ -f "${STATE_DIR}/public_ip_pool_owned" ]; then
        stage_uninstall_path "$PUBLIC_IP_FILE" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    elif [ "$stage_failed" -eq 0 ]; then
        warn "公网 IP 池没有本脚本创建凭据，保留用户文件: $PUBLIC_IP_FILE"
    fi
    if [ "$stage_failed" -eq 0 ] && [ -f "$SYSCTL_FILE" ] && grep -q "^# Managed-By: wg-subnet$" "$SYSCTL_FILE"; then
        stage_uninstall_path "$SYSCTL_FILE" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    elif [ "$stage_failed" -eq 0 ] && [ -f "$SYSCTL_FILE" ]; then
        warn "sysctl 文件不属于本脚本，保留: $SYSCTL_FILE"
    fi
    if [ "$stage_failed" -eq 0 ] && [ -f "$SELF_INSTALL_PATH" ] && grep -q "^# WireGuard Subnet SNAT" "$SELF_INSTALL_PATH"; then
        stage_uninstall_path "$SELF_INSTALL_PATH" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    elif [ "$stage_failed" -eq 0 ]; then
        warn "安装路径不存在或不属于本脚本，未删除: $SELF_INSTALL_PATH"
    fi
    for stage_path in "$SVC_FILE" "$TIMER_FILE"; do
        [ "$stage_failed" -eq 0 ] || break
        stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    done
    for stage_path in "${STATE_DIR}/reserved_ip" "${STATE_DIR}/public_ip_pool_owned" "${STATE_DIR}/managed_interfaces" "${STATE_DIR}/last_reconcile" "${STATE_DIR}/reconcile_failed"; do
        [ "$stage_failed" -eq 0 ] || break
        stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    done
    if [ "$stage_failed" -ne 0 ]; then
        restore_staged_uninstall_paths "$uninstall_manifest" || err "严重：卸载文件回滚不完整，暂存目录: $uninstall_stage"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || err "自愈服务状态恢复失败"
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        rm -rf "$uninstall_stage" 2>/dev/null || true
        err "卸载资源暂存失败；已回滚此前暂存的配置文件"
        return 1
    fi
    systemctl daemon-reload || {
        restore_staged_uninstall_paths "$uninstall_manifest" || err "严重：文件回滚不完整，暂存目录: $uninstall_stage"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        rm -rf "$uninstall_stage" 2>/dev/null || true
        err "systemd daemon-reload 失败，已回滚卸载文件暂存"
        return 1
    }
    rm -rf "$uninstall_stage" || {
        restore_staged_uninstall_paths "$uninstall_manifest" || err "严重：暂存清理失败且文件回滚不完整，恢复目录: $uninstall_stage"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        err "卸载暂存目录提交失败；已尝试恢复文件和服务状态，残留目录: $uninstall_stage"
        return 1
    }
    rm -f "$LOG_FILE" "${LOG_FILE}".[1-9] "${LOG_FILE}".[1-9][0-9] || warn "部分日志文件未能删除"
    # Keep STATE_DIR itself; it may contain the active lock inode or unrelated
    # operator data. Remove only known script-owned transient state files.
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
0) 退出
EOF
        local c
        read -rp "选择 [0-16]: " c || { info "再见"; exit 0; }
        case "$c" in
            1)  with_lock "$LOCK_TIMEOUT_INTERACTIVE" install_dependencies ;;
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
            14) with_lock "$LOCK_TIMEOUT_INTERACTIVE" install_persistence_service ;;
            15) with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_persistence_service ;;
            16) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_all_impl ;;
            0)  info "再见"; exit 0 ;;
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
\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || {
                err "映射文件存在空地址项: $f"
                return 1
            }
            assert_downstream_ip_owned "$dip" "$map_iface" "$config_root" || return 1
            [ -z "$reserved" ] || [ "$pub" != "$reserved" ] || {
                err "服务器保留公网 IP 不允许分配给下游设备: $pub"
                return 1
            }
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

rollback_generated_public_ip_state() {
    local pool_file="$1" reserved_file="$2" reserved_preexisting="$3"
    local config_dir state_dir failed=0
    config_dir=$(dirname "$pool_file")
    state_dir=$(dirname "$reserved_file")
    rm -f -- "$pool_file" || failed=1
    if [ "$reserved_preexisting" -eq 0 ]; then
        rm -f -- "$reserved_file" || failed=1
    fi
    sync -f "$config_dir" >/dev/null 2>&1 || failed=1
    sync -f "$state_dir" >/dev/null 2>&1 || failed=1
    [ "$failed" -eq 0 ]
}

init_resources() {
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR"
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        # Discovery creates both files as one logical initialization. If the
        # ownership marker cannot be committed, remove only files that were
        # absent before this attempt; never delete a pre-existing reserved IP.
        local reserved_preexisting=0
        [ -e "$RESERVED_IP_FILE" ] && reserved_preexisting=1
        if ! detect_public_ips; then
            rollback_generated_public_ip_state "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE" "$reserved_preexisting" ||
                err "地址池初始化失败后的回滚未能完整持久化"
            return 1
        fi
        if ! atomic_write_str "${STATE_DIR}/public_ip_pool_owned" "created-by-wg-subnet"; then
            err "无法记录公网 IP 池文件所有权；回滚本次生成的地址池"
            rollback_generated_public_ip_state "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE" "$reserved_preexisting" ||
                err "地址池所有权记录失败后的回滚未能完整持久化"
            return 1
        fi
    fi
    [ -s "$PUBLIC_IP_FILE" ] || { err "公网 IP 池为空: $PUBLIC_IP_FILE"; return 1; }
    local pool_ip available_pool reserved_candidate
    while IFS= read -r pool_ip; do
        [ -n "$pool_ip" ] || continue
        validate_ip "$pool_ip" || { err "公网 IP 池包含无效地址: $pool_ip"; return 1; }
        is_private_ip "$pool_ip" && { err "公网 IP 池包含非公网地址: $pool_ip"; return 1; }
    done < "$PUBLIC_IP_FILE"
    if [ ! -f "$RESERVED_IP_FILE" ]; then
        # Recover only from an address that is not currently assigned to a
        # downstream mapping; never silently reserve an in-use SNAT address.
        available_pool=$(_list_available_public_ips "$CONFIG_DIR" "$PUBLIC_IP_FILE" "$RESERVED_IP_FILE") || return 1
        read -r reserved_candidate _ <<< "$available_pool"
        [ -n "$reserved_candidate" ] || {
            err "无法恢复服务器保留公网 IP：地址池中没有未分配地址"
            return 1
        }
        printf '%s\n' "$reserved_candidate" | atomic_write_stdin "$RESERVED_IP_FILE" || return 1
    fi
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
    local iface="$1" started=$SECONDS i
    info "启动阶段: systemd enable ($iface)"
    if ! systemctl enable "wg-quick@${iface}" >/dev/null 2>&1; then
        err "阶段失败: 无法启用接口开机自启动 ($iface)"
        return 1
    fi
    info "阶段完成: systemd enable，耗时 $((SECONDS - started)) 秒"

    started=$SECONDS
    info "启动阶段: systemd start ($iface)"
    if systemctl start "wg-quick@${iface}" 2>/dev/null; then
        info "阶段完成: systemd start 命令返回，耗时 $((SECONDS - started)) 秒"
        for i in 1 2 3 4 5; do
            systemctl is-active "wg-quick@${iface}" >/dev/null 2>&1 && {
                info "阶段完成: 接口进入 active，累计耗时 $((SECONDS - started)) 秒"
                return 0
            }
            sleep 1
        done
    else
        warn "阶段失败: systemd start，耗时 $((SECONDS - started)) 秒"
    fi

    started=$SECONDS
    warn "启动阶段: systemd 未确认接口 active，尝试 wg-quick up"
    if wg-quick up "$iface" >/dev/null 2>&1; then
        info "阶段完成: wg-quick up，耗时 $((SECONDS - started)) 秒"
        return 0
    fi
    err "阶段失败: wg-quick up，耗时 $((SECONDS - started)) 秒"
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

cleanup_new_interface_state() {
    local iface="$1" config_file="$2" mapping_file_path="$3" client_dir="$4" mapping_created="$5"
    rm -f "$config_file" || {
        err "新接口配置清理失败，保留所有权记录: $config_file"
        return 1
    }
    if [ "$mapping_created" = "1" ]; then
        rm -f "$mapping_file_path" || {
            err "新接口映射清理失败，保留所有权记录: $mapping_file_path"
            return 1
        }
    fi
    rm -rf "$client_dir" || {
        err "新接口客户端目录清理失败，保留所有权记录: $client_dir"
        return 1
    }
    forget_managed_interface "$iface" || {
        err "新接口所有权记录清理失败: $iface"
        return 1
    }
}

restore_new_interface_enable_state() {
    local iface="$1" enabled_before="$2"
    [ "$enabled_before" = "1" ] && return 0
    if systemctl is-enabled "wg-quick@${iface}" >/dev/null 2>&1; then
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || {
            err "无法恢复接口创建前的 systemd 禁用状态: $iface"
            return 1
        }
    fi
    if systemctl is-enabled "wg-quick@${iface}" >/dev/null 2>&1; then
        err "接口创建失败后 systemd unit 仍处于 enabled: $iface"
        return 1
    fi
    return 0
}

create_interface_impl() {
    init_resources || return 1
    info "创建 WireGuard 接口"

    local iface
    read -rp "接口名 (如 wg1): " iface || return 1
    validate_iface "$iface" || return 1
    conf_exists "$iface" && { err "接口 $iface 已存在"; return 1; }
    is_managed_interface "$iface" && { err "接口 $iface 已有本脚本所有权记录或遗留映射，拒绝覆盖"; return 1; }
    local wan
    wan=$(get_wan_iface)
    [ -n "$wan" ] || { err "未找到默认 WAN 接口，拒绝创建无法安全放行的接口"; return 1; }

    local server_ip
    while true; do
        read -rp "服务器隧道 IP (如 10.11.0.1): " server_ip || return 1
        if validate_ip "$server_ip"; then
            break
        fi
        warn "请输入合法 IPv4 地址，例如 10.11.0.1；输入 0) 取消创建"
        [[ "$server_ip" == "0" ]] && { info "已取消创建接口"; return 0; }
    done
    server_ip="${server_ip}/24"
    assert_cidr_unclaimed "$server_ip" || return 1

    local port priv pub config_file config_tmp mf client_dir mapping_created=0
    port=$(_alloc_listen_port) || { err "无法分配监听端口"; return 1; }
    priv=$(wg genkey) || { err "无法生成 WireGuard 私钥"; return 1; }
    pub=$(printf '%s' "$priv" | wg pubkey) || { err "无法生成 WireGuard 公钥"; return 1; }

    config_file="${CONFIG_DIR}/${iface}.conf"
    config_tmp=$(mktemp "${CONFIG_DIR}/.${iface}.conf.XXXXXX") || return 1
    if ! cat > "$config_tmp" <<EOF
# Managed-By: wg-subnet
[Interface]
Address = ${server_ip}
PrivateKey = ${priv}
ListenPort = ${port}
SaveConfig = false
MTU = 1420
EOF
    then
        rm -f "$config_tmp"
        err "写入接口配置失败"
        return 1
    fi
    chmod 600 "$config_tmp" || { rm -f "$config_tmp"; return 1; }
    mv -f "$config_tmp" "$config_file" || { rm -f "$config_tmp"; return 1; }

    # The config marker is a recovery source if the process stops before the
    # manifest update; record ownership only after the complete config exists.
    record_managed_interface "$iface" || {
        rm -f "$config_file"
        err "无法记录接口所有权"
        return 1
    }

    client_dir="${CLIENT_DIR}/${iface}"
    mf=$(mapping_file "$iface")
    if ! mkdir -p "$client_dir"; then
        cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" 0 || warn "新接口资源清理未完全完成"
        err "创建客户端目录失败"
        return 1
    fi
    if [ ! -f "$mf" ]; then
        atomic_write_str "$mf" "{}" || {
            cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" 0 || warn "新接口资源清理未完全完成"
            err "创建接口映射文件失败"
            return 1
        }
        mapping_created=1
    fi

    local service_enabled_before=0
    systemctl is-enabled "wg-quick@${iface}" >/dev/null 2>&1 && service_enabled_before=1

    local stage_started=$SECONDS
    info "创建阶段: 启动 WireGuard 接口"
    if ! start_interface_impl "$iface"; then
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        if systemctl is-active --quiet "wg-quick@$iface" 2>/dev/null || iface_link_exists "$iface"; then
            err "接口启动失败且无法确认接口已停止，保留配置、映射和所有权记录"
            return 1
        fi
        restore_new_interface_enable_state "$iface" "$service_enabled_before" || {
            err "接口启动失败且 systemd 状态回滚失败，保留配置、映射和所有权记录"
            return 1
        }
        cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" "$mapping_created" || warn "新接口资源清理未完全完成"
        err "接口启动失败"
        return 1
    fi

    info "创建阶段完成: WireGuard 接口启动，耗时 $((SECONDS - stage_started)) 秒"
    stage_started=$SECONDS
    info "创建阶段: 同步 nftables 规则"
    if ! reconcile_impl 1; then
        err "防火墙规则重建失败，尝试停止新建接口"
        systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || true
        if systemctl is-active --quiet "wg-quick@$iface" 2>/dev/null || iface_link_exists "$iface"; then
            err "新接口无法安全停止，保留配置、映射和所有权记录，禁止删除活动接口文件"
            return 1
        fi
        restore_new_interface_enable_state "$iface" "$service_enabled_before" || {
            err "nftables 同步失败且 systemd 状态回滚失败，保留配置、映射和所有权记录"
            return 1
        }
        cleanup_new_interface_state "$iface" "$config_file" "$mf" "$client_dir" "$mapping_created" || warn "新接口资源清理未完全完成"
        reconcile_impl 1 || warn "接口回收后 nftables 规则重建仍失败"
        return 1
    fi
    info "创建阶段完成: nftables 同步，耗时 $((SECONDS - stage_started)) 秒"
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
    # Do not hide a failed systemd stop or delete a live link behind a
    # best-effort fallback. Verify the service and device are both down first.
    stop_managed_interface "$iface" || {
        err "接口未能安全停止，取消重启并保留现有配置: $iface"
        return 1
    }

    start_interface_impl "$iface" || {
        err "接口启动失败；配置和所有权记录保持不变，需检查 systemd/journal: $iface"
        return 1
    }
    reconcile_impl 1 || {
        err "接口已启动，但 nftables 规则同步失败"
        return 1
    }
    ok "接口 $iface 已重启"
}

restore_deleted_interface_state() {
    local iface="$1" active_before="$2" enabled_before="$3" failed=0
    if [ "$enabled_before" = enabled ]; then
        systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    else
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    fi
    if [ "$active_before" = active ]; then
        systemctl start "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    else
        systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
    fi
    [ "$failed" -eq 0 ] || return 1
    [ "$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || true)" = "$active_before" ] || return 1
    local actual_enabled
    actual_enabled=$(systemctl is-enabled "wg-quick@${iface}" 2>/dev/null || true)
    if [ "$enabled_before" = enabled ]; then
        [ "$actual_enabled" = enabled ] || return 1
    else
        [ "$actual_enabled" != enabled ] || return 1
    fi
}
restore_deleted_interface_files() {
    local iface="$1" staged_config="$2" staged_mapping="$3" mapping_file_path="$4"
    local failed=0
    if [ -n "$staged_mapping" ] && [ -e "$staged_mapping" ]; then
        mv -- "$staged_mapping" "$mapping_file_path" || {
            err "恢复接口映射失败，保留暂存文件: $staged_mapping"
            failed=1
        }
    fi
    if [ -n "$staged_config" ] && [ -e "$staged_config" ]; then
        mv -- "$staged_config" "${CONFIG_DIR}/${iface}.conf" || {
            err "恢复接口配置失败，保留暂存文件: $staged_config"
            failed=1
        }
    fi
    [ "$failed" -eq 0 ]
}

delete_interface_impl() {
    local iface mf staged_mapping="" staged_config="" wan active_before enabled_before
    iface=$(select_interface) || return $?
    is_managed_interface "$iface" || {
        err "接口 $iface 不属于本脚本管理，拒绝删除其配置和网络设备"
        return 1
    }
    read -rp "确认删除接口 $iface？(y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    wan=$(get_wan_iface)
    [ -n "$wan" ] || {
        err "WAN 不可用，拒绝删除接口以免留下旧 nftables 规则"
        return 1
    }
    mf=$(mapping_file "$iface")
    active_before=$(systemctl is-active "wg-quick@${iface}" 2>/dev/null || true)
    enabled_before=$(systemctl is-enabled "wg-quick@${iface}" 2>/dev/null || true)
    [ "$active_before" = active ] || active_before=inactive
    [ "$enabled_before" = enabled ] || enabled_before=disabled
    stop_managed_interface "$iface" || return 1

    if ! systemctl disable "wg-quick@${iface}" >/dev/null 2>&1; then
        err "无法禁用接口自启动，按删除前状态恢复接口: $iface"
        restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "接口原 active/enabled 状态恢复失败: $iface"
        return 1
    fi

    staged_config=$(mktemp "${CONFIG_DIR}/.${iface}.conf.delete.XXXXXX") || {
        restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "接口原状态恢复失败: $iface"
        return 1
    }
    rm -f "$staged_config"
    if ! mv "${CONFIG_DIR}/${iface}.conf" "$staged_config"; then
        rm -f "$staged_config"
        restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "暂存失败后接口原状态恢复失败: $iface"
        err "暂存接口配置失败，未删除配置"
        return 1
    fi

    if [ -f "$mf" ]; then
        staged_mapping=$(mktemp "${mf}.delete.XXXXXX") || {
            mv "$staged_config" "${CONFIG_DIR}/${iface}.conf" || {
                err "映射暂存准备失败且配置恢复失败；接口保持停止: $iface"
                return 1
            }
            restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "映射暂存准备失败后接口原状态恢复失败: $iface"
            return 1
        }
        rm -f "$staged_mapping"
        if ! mv "$mf" "$staged_mapping"; then
            rm -f "$staged_mapping"
            if restore_deleted_interface_files "$iface" "$staged_config" "" "$mf"; then
                restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "映射暂存失败后接口原状态恢复失败: $iface"
            else
                err "映射暂存失败且配置恢复不完整；接口保持停止: $iface"
            fi
            err "暂存接口映射失败，未删除配置"
            return 1
        fi
    fi

    # Remove ownership before reconcile because the staged config is absent.
    # If the manifest update fails after rename, restore files and ownership
    # before attempting to restart the interface.
    if ! forget_managed_interface "$iface"; then
        if restore_deleted_interface_files "$iface" "$staged_config" "$staged_mapping" "$mf"; then
            record_managed_interface "$iface" || {
                err "接口文件已恢复但所有权记录恢复失败；接口保持停止: $iface"
                return 1
            }
            restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "所有权清理失败回滚后原 active/enabled 状态恢复失败: $iface"
        else
            record_managed_interface "$iface" || err "接口删除中止且所有权记录恢复失败: $iface"
            err "所有权清理失败且接口文件恢复不完整；接口保持停止: $iface"
        fi
        err "无法清理接口所有权记录，已中止删除: $iface"
        return 1
    fi

    if ! reconcile_impl 1; then
        if restore_deleted_interface_files "$iface" "$staged_config" "$staged_mapping" "$mf"; then
            if record_managed_interface "$iface"; then
                restore_deleted_interface_state "$iface" "$active_before" "$enabled_before" || err "接口删除回滚后原 active/enabled 状态恢复失败: $iface"
                reconcile_impl 1 || warn "接口删除回滚后 nftables 规则重建失败"
            else
                err "接口配置已恢复但所有权记录恢复失败；接口保持停止: $iface"
            fi
        else
            record_managed_interface "$iface" || err "接口删除回滚不完整且所有权记录恢复失败: $iface"
            err "接口删除回滚不完整；保留暂存文件及所有权记录，接口保持停止"
        fi
        err "nftables 规则同步失败，已尝试恢复接口配置；请检查暂存文件并修复 WAN/映射后重试"
        return 1
    fi

    [ -n "$staged_mapping" ] && rm -f "$staged_mapping"
    rm -f "$staged_config"
    rm -rf "${CLIENT_DIR}/${iface}"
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
    validate_client_name "$name" || return 1

    # 同名文件检查 (避免覆盖用户已发出的配置)
    local cfile="${CLIENT_DIR}/${iface}/${name}.conf"
    [ -f "$cfile" ] && { err "客户端 $name 已存在"; return 1; }

    local subnet
    read -rp "客户端路由子网 (如 192.168.88.0/24): " subnet || return 1
    validate_subnet "$subnet" || return 1
    assert_cidr_unclaimed "$subnet" || return 1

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
    cpriv=$(wg genkey) || { err "生成客户端私钥失败"; return 1; }
    [ -n "$cpriv" ] || { err "客户端私钥为空"; return 1; }
    cpub=$(printf '%s' "$cpriv" | wg pubkey) || { err "生成客户端公钥失败"; return 1; }
    [ -n "$cpub" ] || { err "客户端公钥为空"; return 1; }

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
    assert_tunnel_ip_available "$client_ip" "$iface" || return 1

    # 构建新配置
    local tmp_conf
    tmp_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.XXXXXX") || return 1
    cp "${CONFIG_DIR}/${iface}.conf" "$tmp_conf" || { rm -f "$tmp_conf"; err "复制接口配置失败"; return 1; }

    cat >> "$tmp_conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${subnet}, ${client_ip}/32
EOF

    local bak_conf
    bak_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.bak.XXXXXX") || {
        rm -f "$tmp_conf"
        err "无法创建客户端事务备份"
        return 1
    }
    if ! cp -a "${CONFIG_DIR}/${iface}.conf" "$bak_conf"; then
        rm -f "$tmp_conf" "$bak_conf"
        err "无法备份接口配置，未添加客户端"
        return 1
    fi
    if ! mv -f "$tmp_conf" "${CONFIG_DIR}/${iface}.conf"; then
        rm -f "$tmp_conf" "$bak_conf"
        err "无法提交接口配置，未添加客户端"
        return 1
    fi

    # Prepare the downloadable profile before applying the Peer to the kernel.
    # This avoids leaving an active orphan Peer when file creation fails.
    local port spip wan_ip
    port=$(iface_listen_port "$iface")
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

    if ! mkdir -p "${CLIENT_DIR}/${iface}" || ! cat > "$cfile" <<EOF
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
    then
        rm -f "$cfile" "$tmp_conf"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf" || {
            err "客户端配置创建失败且接口配置回滚失败，备份保留: $bak_conf"
            return 1
        }
        err "客户端配置文件创建失败，未应用 Peer"
        return 1
    fi
    chmod 600 "$cfile" || {
        rm -f "$cfile"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf" || {
            err "权限设置失败且接口配置回滚失败，备份保留: $bak_conf"
            return 1
        }
        err "无法设置客户端配置权限，未应用 Peer"
        return 1
    }

    if ! wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        warn "syncconf 失败, 回滚磁盘配置"
        rm -f "$cfile"
        mv -f "$bak_conf" "${CONFIG_DIR}/${iface}.conf" || {
            err "接口配置回滚失败，备份保留在: $bak_conf"
            return 1
        }
        wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null || \
            warn "回滚后 syncconf 仍失败, 建议重启接口"
        err "客户端添加失败"
        return 1
    fi
    rm -f "$bak_conf"

    qrencode -o "${cfile%.conf}.png" < "$cfile" || { warn "客户端配置已生成，但二维码图片生成失败"; }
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
    is_managed_interface "$iface" || { err "拒绝修改非本脚本管理的 WireGuard 接口: $iface"; return 1; }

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
        err "写入映射失败，恢复原映射状态"
        restore_mapping_backup "$backup" "$mf" || {
            err "映射回滚失败；恢复备份保留: $backup"
            return 1
        }
        return 1
    fi

    if ! reconcile_impl 1; then
        warn "规则重建失败，恢复原映射状态"
        restore_mapping_backup "$backup" "$mf" || {
            err "映射回滚失败；恢复备份保留: $backup"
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
    is_managed_interface "$iface" || { err "拒绝修改非本脚本管理的 WireGuard 接口: $iface"; return 1; }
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
        atomic_write_str "$mf" "{}" || {
            err "清空映射失败，恢复原映射"
            restore_mapping_backup "$backup" "$mf" || {
                err "映射回滚失败；恢复备份保留: $backup"
                return 1
            }
            return 1
        }
    else
        atomic_jq "$mf" --arg k "$target" 'del(.[$k])' || {
            err "更新映射失败，恢复原映射"
            restore_mapping_backup "$backup" "$mf" || {
                err "映射回滚失败；恢复备份保留: $backup"
                return 1
            }
            return 1
        }
    fi

    if ! reconcile_impl 1; then
        warn "删除后的规则重建失败，恢复原映射"
        restore_mapping_backup "$backup" "$mf" || {
            err "映射回滚失败；恢复备份保留: $backup"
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

# Compare the rendered rule sequence with the kernel read-back sequence.
# Normalization removes only the ownership comment and nft handle; expressions,
# duplicate count, and order remain significant.
nft_chain_rules_match_expected() {
    local chain="$1" batch="$2" expected actual raw
    expected=$(mktemp) || return 1
    actual=$(mktemp) || { rm -f "$expected"; return 1; }
    raw=$(mktemp) || { rm -f "$expected" "$actual"; return 1; }

    sed -n "s/^add rule ip wg_subnet ${chain} //p" "$batch" |
        sed -E 's/[[:space:]]+comment "wg-subnet-managed"$//' |
        sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//' > "$expected"

    if ! nft -a list chain ip wg_subnet "$chain" > "$raw" 2>/dev/null; then
        rm -f "$expected" "$actual" "$raw"
        return 1
    fi
    awk '
        /^[[:space:]]*(table|chain|type|policy)[[:space:]]/ { next }
        /^[[:space:]]*[{}][[:space:]]*$/ { next }
        NF { print }
    ' "$raw" |
        sed -E 's/[[:space:]]+comment "wg-subnet-managed"([[:space:]]+# handle [0-9]+)?[[:space:]]*$//' |
        sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//' > "$actual"

    if ! cmp -s "$expected" "$actual"; then
        warn "nftables $chain 规则与配置生成结果不一致（包含顺序、重复或缺失差异）"
        diff -u "$expected" "$actual" >&2 || true
        rm -f "$expected" "$actual" "$raw"
        return 1
    fi
    rm -f "$expected" "$actual" "$raw"
    return 0
}

health_check_impl() {
    printf '\n%s===== nftables 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0 wan forward_chain_dump input_chain_dump postrouting_chain_dump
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
    forward_chain_dump=$(nft list chain ip wg_subnet forward 2>/dev/null) || forward_chain_dump=
    nft_chain_definition_valid forward "$forward_chain_dump" || {
        warn "nftables forward 的类型、Hook、Priority 或 Policy 不符合预期"; issues=$((issues + 1))
    }
    input_chain_dump=$(nft list chain ip wg_subnet input 2>/dev/null) || input_chain_dump=
    nft_chain_definition_valid input "$input_chain_dump" || {
        warn "nftables input 的类型、Hook、Priority 或 Policy 不符合预期"; issues=$((issues + 1))
    }
    postrouting_chain_dump=$(nft list chain ip wg_subnet postrouting 2>/dev/null) || postrouting_chain_dump=
    nft_chain_definition_valid postrouting "$postrouting_chain_dump" || {
        warn "nftables postrouting 的类型、Hook、Priority 或 Policy 不符合预期"; issues=$((issues + 1))
    }
    local other_input_chains
    other_input_chains=$(nft_other_input_base_chains || true)
    if [ -n "$other_input_chains" ]; then
        warn "检测到其他 nftables INPUT base chain: ${other_input_chains//$'\n'/, }；其他链的 drop 仍可阻断 WireGuard UDP 入站，需检查外部防火墙策略"
        issues=$((issues + 1))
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
    if nft -a list table ip wg_subnet 2>/dev/null | grep -Eiq '(^|[[:space:]])(dnat|redirect)([[:space:]]|$)|dport 53|sport 53'; then
        warn "脚本专属 nftables 表中发现已移除的 DNAT 或 DNS 拦截规则"
        issues=$((issues + 1))
    fi
    if [ -f "${STATE_DIR}/reconcile_failed" ]; then
        warn "上次 nftables reconcile 失败: $(cat "${STATE_DIR}/reconcile_failed" 2>/dev/null)"
        issues=$((issues + 1))
    fi

    if [ -n "$wan" ]; then
        expected_batch=$(mktemp) || {
            warn "无法创建 nftables 规则一致性检查临时文件"; issues=$((issues + 1))
            expected_batch=
        }
        if [ -n "$expected_batch" ]; then
            if ! build_nft_batch "$expected_batch" "$wan" "$CONFIG_DIR"; then
                warn "无法根据当前映射配置生成预期 nftables 规则"
                issues=$((issues + 1))
            else
                for chain in input forward postrouting; do
                    nft_chain_rules_match_expected "$chain" "$expected_batch" || issues=$((issues + 1))
                done
            fi
            rm -f "$expected_batch"
        fi
    fi

    # Mapping files must still refer to an existing WireGuard interface config.
    for f in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$f" ] || continue
        iface=$(basename "$f" | sed 's/^route_mappings_//; s/[.]json$//')
        conf_exists "$iface" || {
            warn "接口 $iface 有映射但配置缺失"; issues=$((issues + 1))
        }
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
    info "安装最小运行依赖..."
    export DEBIAN_FRONTEND=noninteractive
    [ -f /etc/os-release ] || { err "无法识别系统"; return 1; }
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        debian|ubuntu) ;;
        *) err "仅支持 Debian/Ubuntu；未修改软件源"; return 1 ;;
    esac
    apt-get update >/dev/null 2>&1 || { err "apt update 失败"; return 1; }
    apt-get install -y --no-install-recommends nftables wireguard-tools qrencode curl jq || {
        err "运行依赖安装失败；请检查当前系统软件源，不会自动添加或覆盖第三方软件源"
        return 1
    }
    optimize_system || return 1
    install_self || return 1
    # A fresh install has no persisted SNAT pool yet. Initialize and validate
    # pool/reserved-IP/mapping state before the service's first reconcile.
    init_resources || {
        err "公网 IP 池或映射状态初始化失败，未安装自愈服务"
        return 1
    }
    install_persistence_service || return 1
    ok "依赖安装完成"
}

optimize_system() {
    info "配置 WireGuard 转发所需的最小 sysctl..."
    mkdir -p "$(dirname "$SYSCTL_FILE")" || return 1
    if [ -e "$SYSCTL_FILE" ] && ! grep -q "^# Managed-By: wg-subnet$" "$SYSCTL_FILE"; then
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
self_install_target_owned() {
    local target="$1"
    [ -e "$target" ] || [ -L "$target" ] || return 0
    [ -f "$target" ] && [ ! -L "$target" ] || return 1
    grep -Fqx '# Managed-By: wg-subnet' "$target" && return 0
    # Compatibility for pre-marker v8.2 installations: require the exact
    # project header and version declaration, not a generic shebang alone.
    sed -n '3p' "$target" | grep -Fqx '# WireGuard Subnet SNAT — Standard Routing + SNAT + Conntrack' &&
        grep -Fqx 'readonly SCRIPT_VERSION="8.2.2"' "$target"
}

install_self() {
    local target="${1:-$SELF_INSTALL_PATH}" source_path="${2:-$0}"
    local self dir tmp backup rollback_tmp had_target=0
    self=$(readlink -f "$source_path" 2>/dev/null || echo "")
    [ -n "$self" ] && [ -f "$self" ] || { warn "无法定位脚本自身路径"; return 1; }

    if [ "$self" = "$target" ]; then
        return 0
    fi
    if [ -L "$target" ]; then
        err "自安装目标是符号链接，拒绝覆盖: $target"
        return 1
    fi
    self_install_target_owned "$target" || {
        err "自安装目标已存在但不属于本脚本，拒绝覆盖: $target"
        return 1
    }

    dir=$(dirname "$target")
    mkdir -p "$dir" || return 1
    tmp=$(mktemp "$dir/.wg-subnet.install.XXXXXX") || return 1
    backup=""
    if [ -e "$target" ]; then
        had_target=1
        backup=$(mktemp "$dir/.wg-subnet.backup.XXXXXX") || {
            rm -f "$tmp"
            return 1
        }
        if ! cp -p -- "$target" "$backup" || ! sync -d "$backup"; then
            rm -f "$tmp" "$backup"
            err "无法创建自安装回滚备份"
            return 1
        fi
    fi

    if ! install -m 755 "$self" "$tmp" || ! sync -d "$tmp"; then
        rm -f "$tmp" "$backup"
        err "无法准备自安装临时文件"
        return 1
    fi
    if ! mv -f -- "$tmp" "$target"; then
        rm -f "$tmp" "$backup"
        err "无法原子替换自安装目标"
        return 1
    fi
    if ! sync -f "$dir"; then
        rollback_tmp=$(mktemp "$dir/.wg-subnet.restore.XXXXXX") || rollback_tmp=""
        if [ "$had_target" -eq 1 ] && [ -n "$rollback_tmp" ] &&
           cp -p -- "$backup" "$rollback_tmp" && sync -d "$rollback_tmp" &&
           mv -f -- "$rollback_tmp" "$target" && sync -f "$dir"; then
            rm -f "$backup"
            err "自安装目录同步失败，已恢复原脚本"
        elif [ "$had_target" -eq 0 ] && rm -f "$target" && sync -f "$dir"; then
            err "自安装目录同步失败，已撤销新脚本"
        else
            [ -z "$rollback_tmp" ] || rm -f "$rollback_tmp"
            err "严重：自安装目录同步失败且回滚不完整；恢复备份保留于 ${backup:-$dir}"
        fi
        return 1
    fi
    [ -z "$backup" ] || rm -f "$backup"
    sync -f "$dir" || warn "自安装成功，但清理备份后的目录同步失败: $dir"
    ok "已部署到 $target"
}

#-------------------------------------------------------------------------------
# systemd 自愈服务
#-------------------------------------------------------------------------------
persistence_unit_owned() {
    local unit_file="$1" unit_kind="$2"
    [ -e "$unit_file" ] || return 0
    # Both current marked units and exact legacy v8.2 units must match the
    # expected kind-specific signature; a marker alone is never sufficient.
    case "$unit_kind" in
        service)
            grep -Fqx "ExecStart=${SELF_INSTALL_PATH} --reconcile" "$unit_file" &&
                { grep -Fqx '# Managed-By: wg-subnet' "$unit_file" ||
                  grep -Fqx 'Description=WireGuard Subnet reconcile (native nftables rules)' "$unit_file"; }
            ;;
        timer)
            grep -Fqx "Unit=${SVC_NAME}.service" "$unit_file" &&
                { grep -Fqx '# Managed-By: wg-subnet' "$unit_file" ||
                  grep -Fqx 'Description=Periodic WireGuard Subnet reconcile' "$unit_file"; }
            ;;
        *) return 1 ;;
    esac
}

# Keep boot recovery activation ordered: the one-shot reconcile must succeed
# before either the service or its periodic timer is enabled.
activate_persistence_service() {
    local service_name="${1:-$SVC_NAME}"
    systemctl daemon-reload || {
        err "systemd daemon-reload 失败"
        return 1
    }
    systemctl start "$service_name.service" || {
        err "自愈服务首次 reconcile 失败；定时器保持停止和禁用状态"
        return 1
    }
    systemctl enable "$service_name.service" >/dev/null 2>&1 || {
        err "无法启用自愈服务"
        return 1
    }
    systemctl enable "$service_name.timer" >/dev/null 2>&1 || {
        err "无法启用自愈定时器"
        return 1
    }
    systemctl restart "$service_name.timer" >/dev/null 2>&1 || {
        err "无法启动自愈定时器"
        return 1
    }
}

restore_persistence_unit_snapshot() {
    local target="$1" backup="$2" existed="$3"
    local dir tmp
    dir=$(dirname "$target")
    if [ "$existed" = "1" ]; then
        [ -f "$backup" ] || return 1
        tmp=$(mktemp "$dir/.wg-subnet-restore.XXXXXX") || return 1
        if ! cp -p -- "$backup" "$tmp" || ! sync -d "$tmp" ||
           ! mv -f -- "$tmp" "$target" || ! sync -f "$dir"; then
            rm -f "$tmp"
            return 1
        fi
    else
        rm -f -- "$target" || return 1
        sync -f "$dir" || return 1
    fi
}

rollback_persistence_install() {
    local stage_dir="$1" service_existed="$2" timer_existed="$3"
    local timer_active="$4" timer_enabled="$5" service_active="$6" service_enabled="$7"
    local service_file="${8:-$SVC_FILE}" timer_file="${9:-$TIMER_FILE}" service_name="${10:-$SVC_NAME}"
    local self_file="${11:-}" self_backup="${12:-}" self_existed="${13:-0}" self_stage_dir="${14:-}"
    local failed=0
    systemctl stop "$service_name.timer" >/dev/null 2>&1 || {
        systemctl is-active --quiet "$service_name.timer" 2>/dev/null && failed=1
    }
    systemctl stop "$service_name.service" >/dev/null 2>&1 || {
        systemctl is-active --quiet "$service_name.service" 2>/dev/null && failed=1
    }
    systemctl disable "$service_name.timer" >/dev/null 2>&1 || {
        systemctl is-enabled --quiet "$service_name.timer" 2>/dev/null && failed=1
    }
    systemctl disable "$service_name.service" >/dev/null 2>&1 || {
        systemctl is-enabled --quiet "$service_name.service" 2>/dev/null && failed=1
    }
    restore_persistence_unit_snapshot "$service_file" "$stage_dir/previous.service" "$service_existed" || failed=1
    restore_persistence_unit_snapshot "$timer_file" "$stage_dir/previous.timer" "$timer_existed" || failed=1
    if [ -n "$self_file" ]; then
        restore_persistence_unit_snapshot "$self_file" "$self_backup" "$self_existed" || failed=1
    fi
    systemctl daemon-reload >/dev/null 2>&1 || failed=1
    if [ "$service_enabled" = enabled ]; then systemctl enable "$service_name.service" >/dev/null 2>&1 || failed=1; else systemctl disable "$service_name.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$timer_enabled" = enabled ]; then systemctl enable "$service_name.timer" >/dev/null 2>&1 || failed=1; else systemctl disable "$service_name.timer" >/dev/null 2>&1 || failed=1; fi
    if [ "$service_active" = active ]; then systemctl start "$service_name.service" >/dev/null 2>&1 || failed=1; else systemctl stop "$service_name.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$timer_active" = active ]; then systemctl start "$service_name.timer" >/dev/null 2>&1 || failed=1; else systemctl stop "$service_name.timer" >/dev/null 2>&1 || failed=1; fi
    if [ "$failed" -eq 0 ]; then
        rm -rf "$stage_dir"
        [ -z "$self_stage_dir" ] || rm -rf "$self_stage_dir"
        err "自愈服务更新失败，已恢复原执行文件、unit 文件和服务状态"
        return 0
    fi
    err "严重：自愈服务更新失败且回滚不完整；unit 快照保留于 $stage_dir，执行文件快照保留于 ${self_stage_dir:-未创建}"
    return 1
}
install_persistence_service() {
    info "安装自愈服务..."

    persistence_unit_owned "$SVC_FILE" service && persistence_unit_owned "$TIMER_FILE" timer || {
        err "现有自愈 systemd unit 不属于本脚本，拒绝覆盖"
        return 1
    }

    # Verify executable ownership before preparing a cross-file transaction.
    self_install_target_owned "$SELF_INSTALL_PATH" || {
        err "自安装目标不属于本脚本，拒绝更新自愈服务"
        return 1
    }

    local timer_active=inactive timer_enabled=disabled service_active=inactive service_enabled=disabled
    local service_existed=0 timer_existed=0 stage_dir unit_dir self_dir self_stage_dir self_existed=0
    systemctl is-active --quiet "$SVC_NAME.timer" 2>/dev/null && timer_active=active
    systemctl is-enabled --quiet "$SVC_NAME.timer" 2>/dev/null && timer_enabled=enabled
    systemctl is-active --quiet "$SVC_NAME.service" 2>/dev/null && service_active=active
    systemctl is-enabled --quiet "$SVC_NAME.service" 2>/dev/null && service_enabled=enabled

    unit_dir=$(dirname "$SVC_FILE")
    stage_dir=$(mktemp -d "$unit_dir/.wg-subnet-install.XXXXXX") || {
        err "无法创建 systemd 更新事务目录"
        return 1
    }
    self_dir=$(dirname "$SELF_INSTALL_PATH")
    self_stage_dir=$(mktemp -d "$self_dir/.wg-subnet-executable-install.XXXXXX") || {
        rm -rf "$stage_dir"
        err "无法创建执行文件更新事务目录"
        return 1
    }
    if [ -e "$SELF_INSTALL_PATH" ]; then
        self_existed=1
        cp -p -- "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法备份现有执行文件"
            return 1
        }
        sync -d "$self_stage_dir/previous.executable" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法同步执行文件备份"
            return 1
        }
    fi
    if [ -e "$SVC_FILE" ]; then
        service_existed=1
        cp -p -- "$SVC_FILE" "$stage_dir/previous.service" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法备份现有 service unit"
            return 1
        }
    fi
    if [ -e "$TIMER_FILE" ]; then
        timer_existed=1
        cp -p -- "$TIMER_FILE" "$stage_dir/previous.timer" || {
            rm -rf "$stage_dir" "$self_stage_dir"
            err "无法备份现有 timer unit"
            return 1
        }
    fi
    sync -d "$stage_dir/previous.service" 2>/dev/null || [ "$service_existed" -eq 0 ] || {
        rm -rf "$stage_dir" "$self_stage_dir"
        err "无法同步 service unit 备份"
        return 1
    }
    sync -d "$stage_dir/previous.timer" 2>/dev/null || [ "$timer_existed" -eq 0 ] || {
        rm -rf "$stage_dir" "$self_stage_dir"
        err "无法同步 timer unit 备份"
        return 1
    }
    if ! sync -f "$stage_dir" || ! sync -f "$unit_dir" ||
       ! sync -f "$self_stage_dir" || ! sync -f "$self_dir"; then
        rm -rf "$stage_dir" "$self_stage_dir"
        err "无法持久化 systemd/执行文件更新事务快照"
        return 1
    fi

    # Stop the old schedule before staging replacements. Any later failure
    # restores both files and the exact pre-update active/enabled state.
    if ! systemctl stop "$SVC_NAME.timer" >/dev/null 2>&1 &&
       systemctl is-active --quiet "$SVC_NAME.timer" 2>/dev/null; then
        err "无法停止现有自愈定时器"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi
    if ! systemctl stop "$SVC_NAME.service" >/dev/null 2>&1 &&
       systemctl is-active --quiet "$SVC_NAME.service" 2>/dev/null; then
        err "无法停止现有自愈服务"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi
    if ! systemctl disable "$SVC_NAME.timer" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$SVC_NAME.timer" 2>/dev/null; then
        err "无法禁用现有自愈定时器"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi
    if ! systemctl disable "$SVC_NAME.service" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$SVC_NAME.service" 2>/dev/null; then
        err "无法禁用现有自愈服务"
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi

    # Install the new executable only after the old schedule is paused.
    install_self || {
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        err "自安装/更新失败，已恢复旧执行文件和服务状态"
        return 1
    }

    cat > "$stage_dir/$SVC_NAME.service" <<EOF
# Managed-By: wg-subnet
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

    cat > "$stage_dir/$SVC_NAME.timer" <<EOF
# Managed-By: wg-subnet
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

    if ! sync -d "$stage_dir/$SVC_NAME.service" ||
       ! sync -d "$stage_dir/$SVC_NAME.timer" ||
       ! mv -f -- "$stage_dir/$SVC_NAME.service" "$SVC_FILE" ||
       ! mv -f -- "$stage_dir/$SVC_NAME.timer" "$TIMER_FILE" ||
       ! sync -f "$unit_dir"; then
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    fi

    activate_persistence_service "$SVC_NAME" || {
        rollback_persistence_install "$stage_dir" "$service_existed" "$timer_existed" "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" "$SVC_FILE" "$TIMER_FILE" "$SVC_NAME" "$SELF_INSTALL_PATH" "$self_stage_dir/previous.executable" "$self_existed" "$self_stage_dir" || true
        return 1
    }

    rm -rf "$stage_dir" "$self_stage_dir" || {
        warn "自愈服务已更新，但事务备份清理失败: $stage_dir / $self_stage_dir"
        return 1
    }
    sync -f "$unit_dir" || warn "自愈服务已更新，但 unit 目录清理后的同步失败"
    sync -f "$self_dir" || warn "自愈服务已更新，但执行文件目录清理后的同步失败"
    ok "自愈服务已安装 (每 15 分钟 reconcile)"
}
uninstall_persistence_service() {
    local timer_unit="$SVC_NAME.timer" service_unit="$SVC_NAME.service"
    local timer_active=inactive timer_enabled=disabled service_active=inactive service_enabled=disabled
    local stage_dir staged_timer=0 staged_service=0 rollback_failed=0

    persistence_unit_owned "$SVC_FILE" service && persistence_unit_owned "$TIMER_FILE" timer || {
        err "现有自愈 systemd unit 不属于本脚本，拒绝停止或删除"
        return 1
    }

    # Capture exact state before changing either unit; every failure restores it.
    systemctl is-active --quiet "$timer_unit" 2>/dev/null && timer_active=active
    systemctl is-enabled --quiet "$timer_unit" 2>/dev/null && timer_enabled=enabled
    systemctl is-active --quiet "$service_unit" 2>/dev/null && service_active=active
    systemctl is-enabled --quiet "$service_unit" 2>/dev/null && service_enabled=enabled

    if ! systemctl stop "$timer_unit" 2>/dev/null &&
       systemctl is-active --quiet "$timer_unit" 2>/dev/null; then
        err "无法停止仍在运行的自愈定时器，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if ! systemctl stop "$service_unit" 2>/dev/null &&
       systemctl is-active --quiet "$service_unit" 2>/dev/null; then
        err "无法停止仍在运行的自愈服务，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if ! systemctl disable "$timer_unit" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$timer_unit" 2>/dev/null; then
        err "无法禁用仍启用的自愈定时器，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if ! systemctl disable "$service_unit" >/dev/null 2>&1 &&
       systemctl is-enabled --quiet "$service_unit" 2>/dev/null; then
        err "无法禁用仍启用的自愈服务，保留 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi
    if systemctl is-active --quiet "$timer_unit" 2>/dev/null ||
       systemctl is-active --quiet "$service_unit" 2>/dev/null ||
       systemctl is-enabled --quiet "$timer_unit" 2>/dev/null ||
       systemctl is-enabled --quiet "$service_unit" 2>/dev/null; then
        err "自愈服务或定时器仍处于 active/enabled 状态，拒绝删除 systemd 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    fi

    # Stage unit files on the same filesystem. A daemon-reload failure can then
    # restore the exact files and the pre-operation active/enabled state.
    stage_dir=$(mktemp -d "$(dirname "$SVC_FILE")/.wg-subnet-uninstall.XXXXXX") || {
        err "无法创建 systemd 卸载事务目录，保留 unit 文件"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        return 1
    }
    if [ -e "$TIMER_FILE" ] || [ -L "$TIMER_FILE" ]; then
        mv -- "$TIMER_FILE" "$stage_dir/timer" || rollback_failed=1
        [ "$rollback_failed" -ne 0 ] || staged_timer=1
    fi
    if [ "$rollback_failed" -eq 0 ] && { [ -e "$SVC_FILE" ] || [ -L "$SVC_FILE" ]; }; then
        mv -- "$SVC_FILE" "$stage_dir/service" || rollback_failed=1
        [ "$rollback_failed" -ne 0 ] || staged_service=1
    fi
    if [ "$rollback_failed" -ne 0 ]; then
        [ "$staged_service" -eq 0 ] || mv -- "$stage_dir/service" "$SVC_FILE" || rollback_failed=1
        [ "$staged_timer" -eq 0 ] || mv -- "$stage_dir/timer" "$TIMER_FILE" || rollback_failed=1
        systemctl daemon-reload >/dev/null 2>&1 || rollback_failed=1
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || rollback_failed=1
        [ "$rollback_failed" -eq 0 ] || err "严重：systemd unit 暂存失败且回滚不完整，恢复目录: $stage_dir"
        [ "$rollback_failed" -ne 0 ] || rm -rf "$stage_dir"
        err "暂存 systemd unit 失败，已尝试恢复原状态"
        return 1
    fi

    if ! systemctl daemon-reload; then
        [ "$staged_service" -eq 0 ] || mv -- "$stage_dir/service" "$SVC_FILE" || rollback_failed=1
        [ "$staged_timer" -eq 0 ] || mv -- "$stage_dir/timer" "$TIMER_FILE" || rollback_failed=1
        systemctl daemon-reload >/dev/null 2>&1 || rollback_failed=1
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || rollback_failed=1
        if [ "$rollback_failed" -eq 0 ]; then
            rm -rf "$stage_dir"
        else
            err "严重：systemd 卸载失败且回滚不完整，保留恢复目录: $stage_dir"
        fi
        err "systemd daemon-reload 失败，已尝试恢复 unit 文件及原 active/enabled 状态"
        return 1
    fi

    rm -rf "$stage_dir" || warn "systemd unit 已移除，但暂存目录清理失败: $stage_dir"
    ok "自愈服务已移除"
}
#-------------------------------------------------------------------------------
# 完全卸载
#-------------------------------------------------------------------------------
# Restore the pre-uninstall service state if any later uninstall stage fails.
# The arrays are indexed in the same order as the managed interface list.
restore_uninstall_interfaces() {
    local -n _ifaces="$1" _active="$2" _enabled="$3"
    local i iface failed=0
    for ((i=0; i<${#_ifaces[@]}; i++)); do
        iface="${_ifaces[i]}"
        [ -n "$iface" ] || continue
        if [ "${_enabled[i]}" = enabled ]; then
            systemctl enable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        else
            systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        fi
        if [ "${_active[i]}" = active ]; then
            systemctl start "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        else
            systemctl stop "wg-quick@${iface}" >/dev/null 2>&1 || failed=1
        fi
    done
    # Rebuild only this tool's dedicated nftables table from the still-present
    # JSON source of truth; never flush the host's shared ruleset.
    reconcile_impl 1 >/dev/null 2>&1 || failed=1
    if [ "$failed" -ne 0 ]; then
        err "卸载回滚未能完全恢复；请检查 wg-quick 服务状态及 nftables 专属表"
        return 1
    fi
    warn "卸载阶段失败：已恢复各接口原有 active/enabled 状态，并重新协调专属规则"
    return 0
}

# Stage owned files/directories by rename so a later failure can restore them.
stage_uninstall_path() {
    local path="$1" backup_dir="$2" index="$3" manifest="$4"
    local slot="${backup_dir}/item.${index}"
    [ -e "$path" ] || [ -L "$path" ] || return 0
    if ! mv -- "$path" "$slot"; then
        err "无法暂存卸载资源，未继续删除: $path"
        return 1
    fi
    if ! printf '%s\t%s\n' "$path" "$slot" >> "$manifest"; then
        mv -- "$slot" "$path" || err "严重：暂存清单写入失败且原文件恢复失败: $path"
        return 1
    fi
}

restore_staged_uninstall_paths() {
    local manifest="$1" i entry path slot failed=0
    local entries=()
    [ -f "$manifest" ] || return 0
    mapfile -t entries < "$manifest" || return 1
    for ((i=${#entries[@]}-1; i>=0; i--)); do
        entry="${entries[i]}"
        path="${entry%%$'\t'*}"
        slot="${entry#*$'\t'}"
        [ -n "$path" ] && [ -n "$slot" ] || { failed=1; continue; }
        if [ -e "$slot" ] || [ -L "$slot" ]; then
            mkdir -p "$(dirname "$path")" || { failed=1; continue; }
            mv -- "$slot" "$path" || failed=1
        fi
    done
    [ "$failed" -eq 0 ]
}

restore_uninstall_services() {
    local timer_active="$1" timer_enabled="$2" service_active="$3" service_enabled="$4" failed=0
    systemctl daemon-reload >/dev/null 2>&1 || failed=1
    if [ "$timer_enabled" = enabled ]; then systemctl enable "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; else systemctl disable "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; fi
    if [ "$service_enabled" = enabled ]; then systemctl enable "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; else systemctl disable "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$service_active" = active ]; then systemctl start "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; else systemctl stop "$SVC_NAME.service" >/dev/null 2>&1 || failed=1; fi
    if [ "$timer_active" = active ]; then systemctl start "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; else systemctl stop "$SVC_NAME.timer" >/dev/null 2>&1 || failed=1; fi
    [ "$failed" -eq 0 ]
}

uninstall_all_impl() {
    read -rp "确认完全卸载？将删除本脚本登记的 WireGuard 接口、配置和 nftables 专属规则 (y/N) " c || return 1
    [[ "$c" =~ ^[Yy]$ ]] || return 0

    info "开始卸载..."
    local iface
    local interfaces=() interface_active=() interface_enabled=()
    mapfile -t interfaces < <(list_managed_interfaces "$CONFIG_DIR" "$STATE_DIR")

    # Capture exact pre-operation service state before touching any interface.
    local active_state enabled_state
    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        if systemctl is-active --quiet "wg-quick@${iface}" 2>/dev/null; then active_state=active; else active_state=inactive; fi
        if systemctl is-enabled --quiet "wg-quick@${iface}" 2>/dev/null; then enabled_state=enabled; else enabled_state=disabled; fi
        interface_active+=("$active_state")
        interface_enabled+=("$enabled_state")
    done

    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft_table_ownership_valid || {
            err "nftables 表所有权预检失败，未停止或删除任何接口资源"
            return 1
        }
    fi
    legacy_iptables_cleanup_preflight || {
        err "旧版运行态 iptables 规则所有权预检失败，停止卸载"
        return 1
    }
    cleanup_legacy_iptables_persistence "" preflight || {
        err "旧版 rules.v4 所有权预检失败，停止卸载"
        return 1
    }
    persistence_unit_owned "$SVC_FILE" service && persistence_unit_owned "$TIMER_FILE" timer || {
        err "自愈 systemd unit 所有权预检失败，停止卸载"
        return 1
    }

    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        stop_managed_interface "$iface" || {
            err "接口 $iface 无法安全停止，停止卸载并保留配置"
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
    done

    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        systemctl disable "wg-quick@${iface}" >/dev/null 2>&1 || {
            err "无法禁用接口自启动，保留接口配置: $iface"
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
    done



    local timer_active=inactive timer_enabled=disabled service_active=inactive service_enabled=disabled
    systemctl is-active --quiet "$SVC_NAME.timer" 2>/dev/null && timer_active=active
    systemctl is-enabled --quiet "$SVC_NAME.timer" 2>/dev/null && timer_enabled=enabled
    systemctl is-active --quiet "$SVC_NAME.service" 2>/dev/null && service_active=active
    systemctl is-enabled --quiet "$SVC_NAME.service" 2>/dev/null && service_enabled=enabled
    local unit
    for unit in "$SVC_NAME.timer" "$SVC_NAME.service"; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            systemctl stop "$unit" >/dev/null 2>&1 || {
                err "无法停止自愈单元 $unit，保留配置"
                restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
                restore_uninstall_interfaces interfaces interface_active interface_enabled || true
                return 1
            }
        fi
        if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            systemctl disable "$unit" >/dev/null 2>&1 || {
                err "无法禁用自愈单元 $unit，保留配置"
                restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
                restore_uninstall_interfaces interfaces interface_active interface_enabled || true
                return 1
            }
        fi
    done
    remove_legacy_iptables_rules || {
        err "旧版专属 iptables 链清理失败，保留 nftables 和接口配置以便重试"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    cleanup_legacy_iptables_persistence || {
        err "旧版 rules.v4 清理失败，保留 nftables 和接口配置以便重试"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    if nft list table ip wg_subnet >/dev/null 2>&1; then
        nft_table_ownership_valid || {
            err "nftables 表包含非本脚本对象或规则，拒绝删除并保留接口配置"
            restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
        nft delete table ip wg_subnet || {
            err "无法删除本脚本 nftables 表，接口配置仍保留；请修复后重试"
            restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
            restore_uninstall_interfaces interfaces interface_active interface_enabled || true
            return 1
        }
    fi

    # Stage every owned persistent resource before committing any deletion.
    # The staging directory lives inside STATE_DIR and survives until commit.
    local uninstall_stage stage_index=0 stage_failed=0
    local uninstall_manifest stage_path
    uninstall_stage=$(mktemp -d "${STATE_DIR}/uninstall-transaction.XXXXXX") || {
        err "无法创建卸载事务暂存目录，保留所有配置"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    uninstall_manifest="${uninstall_stage}/manifest"
    : > "$uninstall_manifest" || {
        rm -rf "$uninstall_stage" 2>/dev/null || true
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        return 1
    }
    for iface in "${interfaces[@]}"; do
        [ -n "$iface" ] || continue
        for stage_path in "${CONFIG_DIR}/${iface}.conf" "${CONFIG_DIR}/route_mappings_${iface}.json" "${CLIENT_DIR}/${iface}"; do
            stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || { stage_failed=1; break; }
            stage_index=$((stage_index + 1))
        done
        [ "$stage_failed" -eq 0 ] || break
    done
    if [ "$stage_failed" -eq 0 ] && [ -f "${STATE_DIR}/public_ip_pool_owned" ]; then
        stage_uninstall_path "$PUBLIC_IP_FILE" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    elif [ "$stage_failed" -eq 0 ]; then
        warn "公网 IP 池没有本脚本创建凭据，保留用户文件: $PUBLIC_IP_FILE"
    fi
    if [ "$stage_failed" -eq 0 ] && [ -f "$SYSCTL_FILE" ] && grep -q "^# Managed-By: wg-subnet$" "$SYSCTL_FILE"; then
        stage_uninstall_path "$SYSCTL_FILE" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    elif [ "$stage_failed" -eq 0 ] && [ -f "$SYSCTL_FILE" ]; then
        warn "sysctl 文件不属于本脚本，保留: $SYSCTL_FILE"
    fi
    if [ "$stage_failed" -eq 0 ] && [ -f "$SELF_INSTALL_PATH" ] && grep -q "^# WireGuard Subnet SNAT" "$SELF_INSTALL_PATH"; then
        stage_uninstall_path "$SELF_INSTALL_PATH" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    elif [ "$stage_failed" -eq 0 ]; then
        warn "安装路径不存在或不属于本脚本，未删除: $SELF_INSTALL_PATH"
    fi
    for stage_path in "$SVC_FILE" "$TIMER_FILE"; do
        [ "$stage_failed" -eq 0 ] || break
        stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    done
    for stage_path in "${STATE_DIR}/reserved_ip" "${STATE_DIR}/public_ip_pool_owned" "${STATE_DIR}/managed_interfaces" "${STATE_DIR}/last_reconcile" "${STATE_DIR}/reconcile_failed"; do
        [ "$stage_failed" -eq 0 ] || break
        stage_uninstall_path "$stage_path" "$uninstall_stage" "$stage_index" "$uninstall_manifest" || stage_failed=1
        stage_index=$((stage_index + 1))
    done
    if [ "$stage_failed" -ne 0 ]; then
        restore_staged_uninstall_paths "$uninstall_manifest" || err "严重：卸载文件回滚不完整，暂存目录: $uninstall_stage"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || err "自愈服务状态恢复失败"
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        rm -rf "$uninstall_stage" 2>/dev/null || true
        err "卸载资源暂存失败；已回滚此前暂存的配置文件"
        return 1
    fi
    systemctl daemon-reload || {
        restore_staged_uninstall_paths "$uninstall_manifest" || err "严重：文件回滚不完整，暂存目录: $uninstall_stage"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        rm -rf "$uninstall_stage" 2>/dev/null || true
        err "systemd daemon-reload 失败，已回滚卸载文件暂存"
        return 1
    }
    rm -rf "$uninstall_stage" || {
        restore_staged_uninstall_paths "$uninstall_manifest" || err "严重：暂存清理失败且文件回滚不完整，恢复目录: $uninstall_stage"
        restore_uninstall_services "$timer_active" "$timer_enabled" "$service_active" "$service_enabled" || true
        restore_uninstall_interfaces interfaces interface_active interface_enabled || true
        err "卸载暂存目录提交失败；已尝试恢复文件和服务状态，残留目录: $uninstall_stage"
        return 1
    }
    rm -f "$LOG_FILE" "${LOG_FILE}".[1-9] "${LOG_FILE}".[1-9][0-9] || warn "部分日志文件未能删除"
    # Keep STATE_DIR itself; it may contain the active lock inode or unrelated
    # operator data. Remove only known script-owned transient state files.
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
0) 退出
EOF
        local c
        read -rp "选择 [0-16]: " c || { info "再见"; exit 0; }
        case "$c" in
            1)  with_lock "$LOCK_TIMEOUT_INTERACTIVE" install_dependencies ;;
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
            14) with_lock "$LOCK_TIMEOUT_INTERACTIVE" install_persistence_service ;;
            15) with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_persistence_service ;;
            16) check_dependencies && \
                with_lock "$LOCK_TIMEOUT_INTERACTIVE" uninstall_all_impl ;;
            0)  info "再见"; exit 0 ;;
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
