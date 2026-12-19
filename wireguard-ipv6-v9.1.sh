#!/bin/bash
#===============================================================================
# WireGuard Subnet SNAT v9.1 — Long-term Stability Edition (IPv4 + IPv6)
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
# v9.1 新增:
#   重叠保护: 添加客户端 (IPv4/IPv6 子网) 与创建接口 (隧道网段) 时, 检查与服务器内核直连网络、
#             WAN 上所有地址、其他接口 AllowedIPs 的重叠, 重叠则拒绝 (整段路由场景下防止
#             把服务器自己的 /64 或 /56 路由进隧道)
#   健康检查: 检查每条 AllowedIPs 是否都有对应内核路由; 检查 IPv6 路由是否与 WAN 网络重叠
#   修复: systemd 单元移除不存在的 wg-quick.target 依赖 (menu 14 重新安装后生效)
#   修复: 删除路径加 ${var:?} 保护 (shellcheck SC2115)
#
# v9.0 新增:
#   IPv6: 下游设备可绑定 IPv6 子网, 每个设备 1:1 映射到 WAN 上的一个公网 IPv6
#         (ip6tables SNAT/DNAT, 与 IPv4 共用同一份 JSON 映射, 按地址族自动选择命令)
#   IPv6: 客户端可选 IPv6 子网, 客户端配置增加 ::/0 与 ULA 隧道地址
#   IPv6: 出口池取 WAN 上全局单播地址 (2000::/3), 排除 deprecated/tentative/temporary
#         以及服务器自身出口地址 (与 mihomo 脚本的出口筛选规则一致)
#   IPv6: 转发 sysctl (ip_forward / ipv6.forwarding / accept_ra=2) 每次 reconcile 强制确认
#   修复: wg syncconf 不会为新增 AllowedIPs 添加内核路由, 现在添加客户端后立即补路由,
#         reconcile 定时为所有接口补齐路由 (自愈)
#   修复: 外部探测 (元数据/ipify) 得到的 IP 必须真正配置在本机网卡上才进入公网池,
#         1:1 NAT 云主机上 SNAT 到非本机地址会被上游丢弃
#   修复: reconcile 时若无 WAN, 不再先清空 WG_* 链 (避免无 WAN 时断网)
#   修复: 私钥与客户端配置创建时即为 600 (umask 077), 消除短暂的可读窗口
#   依赖: 新增 python3 (仅用标准库 ipaddress 做 IPv6 规范化与分配)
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

readonly SCRIPT_VERSION="9.1.0"

#-------------------------------------------------------------------------------
# 路径
#-------------------------------------------------------------------------------
readonly CONFIG_DIR="/etc/wireguard"
readonly CLIENT_DIR="${CONFIG_DIR}/clients"
readonly STATE_DIR="/var/lib/wireguard-subnet"
readonly LOG_FILE="/var/log/wireguard-subnet.log"
readonly LOCK_FILE="/var/lock/wireguard-subnet.lock"
readonly IPTABLES_RULES="/etc/iptables/rules.v4"
readonly IPTABLES_RULES6="/etc/iptables/rules.v6"

readonly PUBLIC_IP_FILE="${CONFIG_DIR}/public_ips.txt"
readonly RESERVED_IP_FILE="${STATE_DIR}/reserved_ip"

readonly CHAIN_SNAT="WG_SNAT"
readonly CHAIN_DNAT="WG_DNAT"
readonly CHAIN_FORWARD="WG_FORWARD"
# IPv4 与 IPv6 使用同名链 (iptables / ip6tables 各自独立的表, 互不冲突)

# IPv6 地址运算片段 (python3 标准库 ipaddress)
readonly PY_CANON6='import ipaddress,sys
print(ipaddress.IPv6Address(sys.argv[1]).compressed)'
readonly PY_NET6='import ipaddress,sys
n=ipaddress.IPv6Network(sys.argv[1],strict=False)
print(n.with_prefixlen)'
# 在前缀内按序分配主机地址 (跳过网络地址 ::0/::1 与已占用地址), 输出 count 个
readonly PY_FREE_HOSTS6='import ipaddress,sys
net=ipaddress.IPv6Network(sys.argv[1],strict=False)
count=int(sys.argv[2])
used=set()
for x in sys.stdin.read().split():
    try:
        used.add(ipaddress.IPv6Address(x))
    except ValueError:
        pass
out=[]
for h in range(2,1<<16):
    a=net.network_address+h
    if a in net and a not in used:
        out.append(str(a))
        if len(out)>=count:
            break
print("\n".join(out))'

# 任一参数 (2 起) 与第 1 个参数 CIDR 重叠时输出它并以 0 退出, 否则以 1 退出
readonly PY_OVERLAP='import ipaddress,sys
a=ipaddress.ip_network(sys.argv[1],strict=False)
for x in sys.argv[2:]:
    try:
        b=ipaddress.ip_network(x,strict=False)
    except ValueError:
        continue
    if a.version==b.version and a.overlaps(b):
        print(x)
        sys.exit(0)
sys.exit(1)'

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

validate_port() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && ((1 <= $1 && $1 <= 65535)) || {
        err "端口无效: ${1:-}"; return 1
    }
}

# IPv6 规范化: 成功时输出压缩形式, 失败返回非零 (用于比较/存储, 保证映射键值唯一)
canon6() {
    python3 -c "$PY_CANON6" "${1:-}" 2>/dev/null
}

validate_ipv6() {
    canon6 "${1:-}" >/dev/null || { err "IPv6 地址无效: ${1:-}"; return 1; }
}

# IPv6 子网: 输出规范化结果 (如 2001:db8:1:88::/64); 仅接受 /48–/64
validate_subnet6() {
    local cidr="${1:-}" norm plen
    norm=$(python3 -c "$PY_NET6" "$cidr" 2>/dev/null) || {
        err "IPv6 子网无效: $cidr"; return 1
    }
    plen=${norm##*/}
    if (( plen < 48 || plen > 64 )); then
        err "IPv6 子网前缀需在 /48–/64 之间: $cidr"
        return 1
    fi
    printf '%s\n' "$norm"
}

# 本机已占用的网络: 内核直连路由 + WAN 上全部全局地址 (/128) + 所有接口的 AllowedIPs
_used_networks() {
    ip -4 route show proto kernel 2>/dev/null | awk '{print $1}'
    ip -6 route show proto kernel 2>/dev/null | awk '{print $1}'
    ip -6 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]"/128"}'
    local f
    for f in $(list_wg_interfaces); do
        _iface_allowed_ips "$f"
    done
}

# 若 CIDR 与已占用网络重叠: 输出重叠网络并返回 0; 否则返回 1
check_subnet_conflict() {
    local cidr="$1" hit
    local -a nets=()
    mapfile -t nets < <(_used_networks | awk 'NF')
    hit=$(python3 -c "$PY_OVERLAP" "$cidr" "${nets[@]:-}" 2>/dev/null) || return 1
    printf '%s\n' "$hit"
    return 0
}

# 添加前的守卫: 有重叠则报错并返回 1
guard_subnet() {
    local cidr="$1" label="$2" hit
    if hit=$(check_subnet_conflict "$cidr"); then
        local hint=""
        [[ "$cidr" == *:* ]] && hint="（常见原因：填成了服务器 WAN 的 /64）"
        err "${label} ${cidr} 与已占用网络 ${hit} 重叠, 请更换${hint}"
        return 1
    fi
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
    [ "$a" -eq 198 ] && [ "$b" -ge 18 ] && [ "$b" -le 19 ] && return 0   # benchmark
    [ "$a" -ge 224 ] && return 0                      # multicast + reserved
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
    local deps=(wg wg-quick iptables jq qrencode curl ip flock python3)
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
# IPv6 NAT 是否可用 (需要 ip6tables 及 nat 表内核模块)
ipv6_ok() {
    command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -S >/dev/null 2>&1
}

# 按地址族选择 NAT 命令: 含 ":" 的是 IPv6
_ipt_bin() {
    case "${1:-}" in
        *:*) echo ip6tables ;;
        *)   echo iptables ;;
    esac
}

# FORWARD 类规则需要写入的命令 (IPv6 可用时同时写入 ip6tables)
_fw_bins() {
    echo iptables
    ipv6_ok && echo ip6tables
    return 0
}

ensure_chains() {
    local b
    for b in $(_fw_bins); do
        $b -t nat -N "$CHAIN_SNAT"     2>/dev/null || true
        $b -t nat -N "$CHAIN_DNAT"     2>/dev/null || true
        $b         -N "$CHAIN_FORWARD" 2>/dev/null || true

        $b -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || \
            $b -t nat -A POSTROUTING -j "$CHAIN_SNAT"
        $b -t nat -C PREROUTING  -j "$CHAIN_DNAT" 2>/dev/null || \
            $b -t nat -A PREROUTING  -j "$CHAIN_DNAT"
        $b         -C FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || \
            $b         -A FORWARD    -j "$CHAIN_FORWARD"
    done
}

flush_wg_chains() {
    local b
    for b in $(_fw_bins); do
        $b -t nat -F "$CHAIN_SNAT"     2>/dev/null || true
        $b -t nat -F "$CHAIN_DNAT"     2>/dev/null || true
        $b         -F "$CHAIN_FORWARD" 2>/dev/null || true
    done
}



_add_snat() {
    local dip="$1" pub="$2" wan="$3" b
    [ -n "$dip" ] && [ -n "$pub" ] && [ -n "$wan" ] || return 1
    b=$(_ipt_bin "$dip")
    local r=(-s "$dip" -o "$wan" -j SNAT --to-source "$pub")
    $b -t nat -C "$CHAIN_SNAT" "${r[@]}" 2>/dev/null && return 0
    $b -t nat -A "$CHAIN_SNAT" "${r[@]}" || return 1
    debug "+ SNAT $dip => $pub via $wan"
    return 0
}

_del_snat() {
    local dip="$1" pub="$2" wan="$3" b
    [ -n "$dip" ] && [ -n "$pub" ] && [ -n "$wan" ] || return 1
    b=$(_ipt_bin "$dip")
    local r=(-s "$dip" -o "$wan" -j SNAT --to-source "$pub")
    $b -t nat -C "$CHAIN_SNAT" "${r[@]}" 2>/dev/null || return 1
    $b -t nat -D "$CHAIN_SNAT" "${r[@]}" 2>/dev/null
}

_add_dnat() {
    local pub="$1" dip="$2" wan="$3" b
    [ -n "$dip" ] && [ -n "$pub" ] && [ -n "$wan" ] || return 1
    b=$(_ipt_bin "$pub")
    local r=(-i "$wan" -d "$pub" -j DNAT --to-destination "$dip")
    $b -t nat -C "$CHAIN_DNAT" "${r[@]}" 2>/dev/null && return 0
    $b -t nat -A "$CHAIN_DNAT" "${r[@]}" || return 1
    debug "+ DNAT $pub => $dip via $wan"
    return 0
}

_del_dnat() {
    local pub="$1" dip="$2" wan="$3" b
    [ -n "$dip" ] && [ -n "$pub" ] && [ -n "$wan" ] || return 1
    b=$(_ipt_bin "$pub")
    local r=(-i "$wan" -d "$pub" -j DNAT --to-destination "$dip")
    $b -t nat -C "$CHAIN_DNAT" "${r[@]}" 2>/dev/null || return 1
    $b -t nat -D "$CHAIN_DNAT" "${r[@]}" 2>/dev/null
}

# FORWARD 放行: IPv4 与 IPv6 (IPv6 可用时) 同时写入
_add_forward() {
    local wg="$1" wan="$2" b
    [ -n "$wg" ] && [ -n "$wan" ] || return 1
    for b in $(_fw_bins); do
        $b -C "$CHAIN_FORWARD" -i "$wg" -o "$wan" -j ACCEPT 2>/dev/null || \
            $b -A "$CHAIN_FORWARD" -i "$wg" -o "$wan" -j ACCEPT
        $b -C "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j ACCEPT 2>/dev/null || \
            $b -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j ACCEPT
    done
}

_del_forward() {
    local wg="$1" wan="$2" b
    [ -n "$wg" ] && [ -n "$wan" ] || return 0
    for b in $(_fw_bins); do
        $b -D "$CHAIN_FORWARD" -i "$wg" -o "$wan" -j ACCEPT 2>/dev/null || true
        $b -D "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j ACCEPT 2>/dev/null || true
    done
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
    if ipv6_ok; then
        if ! ip6tables-save > "$IPTABLES_RULES6" 2>/dev/null; then
            warn "ip6tables-save 写入 $IPTABLES_RULES6 失败"
        fi
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || \
            warn "netfilter-persistent save 失败"
    fi
    return 0
}

#-------------------------------------------------------------------------------
# reconcile — 从 JSON 完全重建 iptables WG_* 链
#-------------------------------------------------------------------------------
# 接口 AllowedIPs 逐条列出 (仅 [Peer] 中存在)
_iface_allowed_ips() {
    awk -F'=' '/^AllowedIPs/ {print $2}' "${CONFIG_DIR}/$1.conf" 2>/dev/null | \
        tr ',' '\n' | tr -d ' \t' | awk 'NF'
}

# 内核路由补齐。wg syncconf 只更新加密路由表, 不会为新增 AllowedIPs 添加内核路由
# (wg-quick up 才会添加), 因此需要显式 ip route replace。
apply_wg_routes() {
    local iface="$1" tok
    conf_exists "$iface" || return 0
    iface_link_exists "$iface" || return 0
    while IFS= read -r tok; do
        [ -n "$tok" ] || continue
        if [[ "$tok" == *:* ]]; then
            ip -6 route replace "$tok" dev "$iface" 2>/dev/null || \
                warn "IPv6 路由添加失败: $tok via $iface"
        else
            ip route replace "$tok" dev "$iface" 2>/dev/null || \
                warn "路由添加失败: $tok via $iface"
        fi
    done < <(_iface_allowed_ips "$iface")
}

# 服务器自身的 IPv6 出口源地址 (保留, 不分配给下游)
_server_src_ip6() {
    ip -6 route get 2001:4860:4860::8888 2>/dev/null | \
        awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# IPv6 公网池: WAN 上的全局单播地址 (2000::/3)。排除 deprecated/tentative/temporary,
# 排除服务器自身出口地址与已被映射占用的地址。与 mihomo 脚本的出口地址筛选规则一致。
_list_available_public_ips6() {
    local wan="$1" reserved6 ip c
    [ -n "$wan" ] || return 0
    reserved6=$(canon6 "$(_server_src_ip6)" 2>/dev/null || true)

    local -A used=()
    while IFS= read -r ip; do
        [ -n "$ip" ] && used["$ip"]=1
    done < <(_list_used_public_ips)

    while IFS= read -r ip; do
        c=$(canon6 "$ip" 2>/dev/null || true)
        [ -n "$c" ] || continue
        [ -n "$reserved6" ] && [ "$c" = "$reserved6" ] && continue
        [ -n "${used[$c]:-}" ] && continue
        printf '%s\n' "$c"
    done < <(
        ip -o -6 addr show dev "$wan" scope global 2>/dev/null | awk '
            $0 ~ /deprecated|tentative|temporary/ { next }
            { split($4, a, "/"); if (a[1] ~ /^[23][0-9a-fA-F]*:/ && a[1] !~ /::$/) print a[1] }'
    ) | sort -u
}

reconcile_impl() {
    local quiet="${1:-0}"

    command -v iptables >/dev/null 2>&1 || { err "iptables 未安装"; return 1; }
    command -v jq       >/dev/null 2>&1 || { err "jq 未安装";       return 1; }

    local wan
    wan=$(get_wan_iface)
    if [ -z "$wan" ]; then
        # 无 WAN 时保留现有规则不清空, 避免中断服务
        err "未找到默认 WAN 接口, 跳过 SNAT/DNAT 重建"
        return 1
    fi

    ensure_forwarding
    ensure_chains
    flush_wg_chains

    local mf iface count=0
    for mf in "$CONFIG_DIR"/route_mappings_*.json; do
        [ -f "$mf" ] || continue
        iface=$(basename "$mf" | sed 's/^route_mappings_//; s/\.json$//')
        conf_exists "$iface" || {
            warn "映射文件 $mf 对应接口 $iface 配置缺失, 跳过"
            continue
        }

        _add_forward "$iface" "$wan"

        # 恢复 INPUT 规则
        local port
        port=$(iface_listen_port "$iface")
        [ -n "$port" ] && _add_input_rule "$wan" "$port"

        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] && [ -n "$pub" ] || continue
            _add_snat "$dip" "$pub" "$wan" || \
                warn "SNAT 恢复失败: $dip => $pub"
            _add_dnat "$pub" "$dip" "$wan" || \
                warn "DNAT 恢复失败: $pub => $dip"
            count=$((count + 1))
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
    done

    # 为所有接口补齐内核路由 (自愈, 覆盖 syncconf 后未生效的新子网)
    local wg_if
    for wg_if in $(list_wg_interfaces); do
        apply_wg_routes "$wg_if"
    done

    save_rules
    mkdir -p "$STATE_DIR"
    date +%s > "${STATE_DIR}/last_reconcile"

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
    local cands=()
    [ -n "${PUBLIC_IP:-}" ] && cands+=("$PUBLIC_IP")

    local local_ips ip ext
    local_ips=$(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)

    # 外部探测结果仅在确实配置于本机时采用。1:1 NAT 云主机 (如 AWS EIP) 上外部看到的
    # 公网 IP 不在本机, 以它作为 SNAT --to-source 会被上游丢弃。
    for ext in \
        "$(curl -s --connect-timeout 2 http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)" \
        "$(curl -s --connect-timeout 3 https://api.ipify.org 2>/dev/null || true)"; do
        [ -n "$ext" ] || continue
        if grep -qxF "$ext" <<< "$local_ips"; then
            cands+=("$ext")
        else
            warn "外部探测到 $ext 但未配置在本机网卡上, 已忽略 (1:1 NAT 环境请手动写入 $PUBLIC_IP_FILE)"
        fi
    done

    while IFS= read -r ip; do
        is_private_ip "$ip" || cands+=("$ip")
    done <<< "$local_ips"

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

    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"

    ok "公网 IP 检测完成:"
    sed 's/^/  - /' "$PUBLIC_IP_FILE"
}

#-------------------------------------------------------------------------------
# 初始化
#-------------------------------------------------------------------------------
# 转发开关: 每次 init/reconcile 都确认, 不依赖 menu 1 时的 sysctl 持久化
ensure_forwarding() {
    sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || true
    if [ -d /proc/sys/net/ipv6 ]; then
        # accept_ra=2: 开启转发后仍接受 WAN 上的 RA, 否则 IPv6 默认路由会丢失
        sysctl -qw net.ipv6.conf.all.accept_ra=2 2>/dev/null || true
        sysctl -qw net.ipv6.conf.all.forwarding=1 2>/dev/null || true
    fi
}

init_resources() {
    ensure_forwarding
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR" "$STATE_DIR" /etc/iptables
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true

    [ -f "$PUBLIC_IP_FILE" ] || detect_public_ips || return 1
    [ -f "$RESERVED_IP_FILE" ] || \
        head -n 1 "$PUBLIC_IP_FILE" | atomic_write_stdin "$RESERVED_IP_FILE"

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
    umask 077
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
    guard_subnet "$server_ip" "隧道网段" || return 1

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
            _del_dnat "$pub" "$dip" "$wan"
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
    rm -rf "${CLIENT_DIR:?}/${iface:?}"

    save_rules
    ok "接口 $iface 已删除"
}

#-------------------------------------------------------------------------------
# 添加客户端
#-------------------------------------------------------------------------------
add_client_impl() {
    umask 077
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
    guard_subnet "$subnet" "客户端子网" || return 1

    local subnet6="" tunnel6=""
    read -rp "客户端 IPv6 子网 (可选: 路由器 LAN 的 /64, 或整段委派的 /56~/64; 回车跳过): " subnet6 || return 1
    if [ -n "$subnet6" ]; then
        subnet6=$(validate_subnet6 "$subnet6") || return 1
        guard_subnet "$subnet6" "客户端 IPv6 子网" || return 1
    fi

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

    # IPv6 隧道地址 (ULA, 由服务端 IPv4 网段派生, 与 IPv4 隧道 IP 一一对应)
    if [ -n "$subnet6" ]; then
        local o1 o2 o3 last="${client_ip##*.}"
        IFS=. read -r o1 o2 o3 <<< "$base"
        tunnel6="fd00:${o1}:${o2}:${o3}::${last}"
    fi

    # 构建新配置
    local tmp_conf
    tmp_conf=$(mktemp "${CONFIG_DIR}/${iface}.conf.XXXXXX") || return 1
    cp "${CONFIG_DIR}/${iface}.conf" "$tmp_conf"

    local peer_allowed="${subnet}, ${client_ip}/32"
    if [ -n "$subnet6" ]; then
        peer_allowed+=", ${subnet6}, ${tunnel6}/128"
    fi

    cat >> "$tmp_conf" <<EOF

[Peer]
PublicKey = ${cpub}
AllowedIPs = ${peer_allowed}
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
    # syncconf 不会添加内核路由, 这里显式补齐, 否则新子网的回程流量走错出口
    apply_wg_routes "$iface"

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

    local c_addr="${client_ip}/${server_mask}"
    local c_dns="8.8.8.8, 8.8.4.4, 1.1.1.1"
    local c_allowed="0.0.0.0/0"
    if [ -n "$subnet6" ]; then
        c_addr+=", ${tunnel6}/64"
        c_dns+=", 2001:4860:4860::8888"
        c_allowed+=", ::/0"
    fi

    mkdir -p "${CLIENT_DIR}/${iface}"
    cat > "$cfile" <<EOF
[Interface]
PrivateKey = ${cpriv}
Address = ${c_addr}
DNS = ${c_dns}

[Peer]
PublicKey = ${spub}
Endpoint = ${spip}:${port}
AllowedIPs = ${c_allowed}
PersistentKeepalive = 25
EOF
    chmod 600 "$cfile"

    qrencode -t ansiutf8 < "$cfile"
    ok "客户端 $name 已添加"
    info "  隧道 IP: ${client_ip}/${server_mask}"
    info "  子网: $subnet"
    if [ -n "$subnet6" ]; then
        info "  IPv6 子网: $subnet6 (隧道 ${tunnel6}/64)"
    fi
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

    # 列出客户端子网: IPv4 排除 /30–/32 主机路由; IPv6 排除 /128 主机路由
    local subnets=()
    mapfile -t subnets < <(
        _iface_allowed_ips "$iface" | \
        grep -E '^[0-9a-fA-F:.]+/[0-9]+$' | \
        awk -F/ '(index($1,":")==0 && $2<30) || (index($1,":")>0 && $2<128)' | sort -u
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
    local is6=0
    [[ "$subnet" == *:* ]] && is6=1
    if [ "$is6" -eq 0 ]; then
        [ "${subnet#*/}" -eq 24 ] || { err "IPv4 仅支持 /24"; return 1; }
    elif ! ipv6_ok; then
        err "当前系统不支持 IPv6 NAT (ip6tables), 无法为 IPv6 子网分配"
        return 1
    fi

    local count
    read -rp "分配公网 IP 数量: " count || return 1
    [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -ge 1 ] || {
        err "数量无效"; return 1
    }

    local mf; mf=$(mapping_file "$iface")
    [ -f "$mf" ] || atomic_write_str "$mf" "{}"

    local used_down=()
    mapfile -t used_down < <(jq -r 'keys[]' "$mf" 2>/dev/null)

    local avail=()
    if [ "$is6" -eq 0 ]; then
        local base
        base=$(printf '%s' "$subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')

        local i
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
    else
        # IPv6: 在前缀内从 ::2 起按序分配; 设备需静态配置为该地址 (SLAAC 随机地址无法 1:1 映射)
        mapfile -t avail < <(printf '%s\n' "${used_down[@]:-}" | \
            python3 -c "$PY_FREE_HOSTS6" "$subnet" "$count" 2>/dev/null)
    fi
    [ ${#avail[@]} -ge "$count" ] || { err "可用内网 IP 不足"; return 1; }

    local pubs=()
    if [ "$is6" -eq 0 ]; then
        mapfile -t pubs < <(_list_available_public_ips | shuf -n "$count")
    else
        mapfile -t pubs < <(_list_available_public_ips6 "$wan" | shuf -n "$count")
    fi
    if [ ${#pubs[@]} -ne "$count" ]; then
        err "公网 IP 不足 (需要 $count, 可用 ${#pubs[@]})"
        return 1
    fi

    # 逐条应用 iptables, 任一失败即回滚已添加部分
    local applied=() idx
    for i in $(seq 0 $((count - 1))); do
        if _add_snat "${avail[$i]}" "${pubs[$i]}" "$wan" && \
           _add_dnat "${pubs[$i]}" "${avail[$i]}" "$wan"; then
            applied+=("$i")
        else
            err "iptables 规则添加失败 (index=$i), 回滚"
            for idx in "${applied[@]}"; do
                _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan" 2>/dev/null || true
                _del_dnat "${pubs[$idx]}" "${avail[$idx]}" "$wan" 2>/dev/null || true
            done
            # 尝试清理当前这条的半成品
            _del_snat "${avail[$i]}" "${pubs[$i]}" "$wan" 2>/dev/null || true
            _del_dnat "${pubs[$i]}" "${avail[$i]}" "$wan" 2>/dev/null || true
            return 1
        fi
    done

    # 构建 jq 过滤器并原子写入
    local jq_filter="."
    for i in $(seq 0 $((count - 1))); do
        jq_filter+=" | .[\"${avail[$i]}\"] = \"${pubs[$i]}\""
    done

    if ! atomic_jq "$mf" "$jq_filter"; then
        err "写入映射失败, 撤销 iptables 规则"
        for idx in "${applied[@]}"; do
            _del_snat "${avail[$idx]}" "${pubs[$idx]}" "$wan"
            _del_dnat "${pubs[$idx]}" "${avail[$idx]}" "$wan"
        done
        return 1
    fi

    _add_forward "$iface" "$wan"
    save_rules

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
    # IPv6 地址先规范化, 保证与映射文件中的键一致
    local canon
    canon=$(canon6 "$target" 2>/dev/null || true)
    [ -n "$canon" ] && target="$canon"

    if [ "$target" = "all" ]; then
        while IFS=$'\t' read -r dip pub; do
            [ -n "$dip" ] || continue
            _del_snat "$dip" "$pub" "$wan"
            _del_dnat "$pub" "$dip" "$wan"
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$mf" 2>/dev/null)
        atomic_write_str "$mf" "{}"
        ok "所有下游已删除"
    else
        local pub
        pub=$(jq -r --arg k "$target" '.[$k] // empty' "$mf")
        [ -n "$pub" ] || { err "未找到: $target"; return 1; }

        _del_snat "$target" "$pub" "$wan"
        _del_dnat "$pub" "$target" "$wan"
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
    printf '自定义链: %s / %s / %s\n\n' \
        "$CHAIN_SNAT" "$CHAIN_DNAT" "$CHAIN_FORWARD"

    printf 'SNAT:\n'
    iptables -t nat -S "$CHAIN_SNAT" 2>/dev/null | sed 's/^/  /' || true
    printf '\nDNAT:\n'
    iptables -t nat -S "$CHAIN_DNAT" 2>/dev/null | sed 's/^/  /' || true
    printf '\nFORWARD:\n'
    iptables -S "$CHAIN_FORWARD" 2>/dev/null | sed 's/^/  /' || true

    if ipv6_ok; then
        printf '\nIPv6 SNAT:\n'
        ip6tables -t nat -S "$CHAIN_SNAT" 2>/dev/null | sed 's/^/  /' || true
        printf 'IPv6 DNAT:\n'
        ip6tables -t nat -S "$CHAIN_DNAT" 2>/dev/null | sed 's/^/  /' || true
        printf 'IPv6 FORWARD:\n'
        ip6tables -S "$CHAIN_FORWARD" 2>/dev/null | sed 's/^/  /' || true
    fi

    printf '\nconntrack: %s\n' \
        "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo N/A)"
}

health_check_impl() {
    printf '\n%s===== 健康检查 =====%s\n' "$C_BLU" "$C_RST"
    local issues=0

    iptables -t nat -L "$CHAIN_SNAT" >/dev/null 2>&1 || {
        warn "链 $CHAIN_SNAT 缺失"; issues=$((issues + 1))
    }
    iptables -t nat -L "$CHAIN_DNAT" >/dev/null 2>&1 || {
        warn "链 $CHAIN_DNAT 缺失"; issues=$((issues + 1))
    }
    iptables -L "$CHAIN_FORWARD" >/dev/null 2>&1 || {
        warn "链 $CHAIN_FORWARD 缺失"; issues=$((issues + 1))
    }

    iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || {
        warn "POSTROUTING 未挂载 $CHAIN_SNAT"; issues=$((issues + 1))
    }
    iptables -t nat -C PREROUTING -j "$CHAIN_DNAT" 2>/dev/null || {
        warn "PREROUTING 未挂载 $CHAIN_DNAT"; issues=$((issues + 1))
    }
    iptables -C FORWARD -j "$CHAIN_FORWARD" 2>/dev/null || {
        warn "FORWARD 未挂载 $CHAIN_FORWARD"; issues=$((issues + 1))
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
            "$(_ipt_bin "$dip")" -t nat -C "$CHAIN_SNAT" -s "$dip" -o "$wan" \
                -j SNAT --to-source "$pub" 2>/dev/null || {
                warn "缺少 SNAT: $dip => $pub"
                issues=$((issues + 1))
            }
            "$(_ipt_bin "$dip")" -t nat -C "$CHAIN_DNAT" -i "$wan" -d "$pub" \
                -j DNAT --to-destination "$dip" 2>/dev/null || {
                warn "缺少 DNAT: $pub => $dip"
                issues=$((issues + 1))
            }
        done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' "$f" 2>/dev/null)
    done

    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || {
        warn "ip_forward 未开启"; issues=$((issues + 1))
    }

    # v9.1: 每条 AllowedIPs 都应有内核路由; IPv6 路由不得与 WAN 网络重叠
    local wan_nets=() f tok p hit
    mapfile -t wan_nets < <(
        ip -6 route show dev "$wan" proto kernel 2>/dev/null | awk '{print $1}'
        ip -6 -o addr show dev "$wan" scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]"/128"}'
    )
    for f in $(list_wg_interfaces); do
        iface_link_exists "$f" || continue
        while IFS= read -r tok; do
            [ -n "$tok" ] || continue
            p="${tok%/32}"; p="${p%/128}"
            if [[ "$tok" == *:* ]]; then
                ip -6 route show dev "$f" 2>/dev/null | awk '{print $1}' | grep -qxF "$p" || {
                    warn "接口 $f 缺少 IPv6 内核路由: $tok (执行 reconcile 可修复)"
                    issues=$((issues + 1))
                }
                if [ "${#wan_nets[@]}" -gt 0 ]; then
                    hit=$(python3 -c "$PY_OVERLAP" "$tok" "${wan_nets[@]}" 2>/dev/null) && {
                        warn "接口 $f 的 $tok 与 WAN 网络 $hit 重叠, 会把本机地址引入隧道"
                        issues=$((issues + 1))
                    }
                fi
            else
                ip -4 route show dev "$f" 2>/dev/null | awk '{print $1}' | grep -qxF "$p" || {
                    warn "接口 $f 缺少 IPv4 内核路由: $tok (执行 reconcile 可修复)"
                    issues=$((issues + 1))
                }
            fi
        done < <(_iface_allowed_ips "$f")
    done

    if ipv6_ok && [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" != "1" ]; then
        warn "ipv6 转发未开启 (执行 reconcile 可自动修复)"
        issues=$((issues + 1))
    fi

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
    printf '链计数: SNAT=%s DNAT=%s FWD=%s\n' \
        "$(iptables -t nat -S "$CHAIN_SNAT"    2>/dev/null | grep -c '^-A' || true)" \
        "$(iptables -t nat -S "$CHAIN_DNAT"    2>/dev/null | grep -c '^-A' || true)" \
        "$(iptables -S        "$CHAIN_FORWARD" 2>/dev/null | grep -c '^-A' || true)"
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
        iptables iptables-persistent netfilter-persistent python3 \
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
        "net.ipv6.conf.all.forwarding=1"
        "net.ipv6.conf.all.accept_ra=2"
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
After=network-online.target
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
            _del_dnat "$pub" "$dip" "$wan"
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
        rm -rf "${CLIENT_DIR:?}/${iface:?}"
        rm -f "$f"
    done

    uninstall_persistence_service

    local b
    for b in $(_fw_bins); do
        $b -t nat -D POSTROUTING -j "$CHAIN_SNAT"    2>/dev/null || true
        $b -t nat -D PREROUTING  -j "$CHAIN_DNAT"    2>/dev/null || true
        $b         -D FORWARD    -j "$CHAIN_FORWARD" 2>/dev/null || true

        $b -t nat -F "$CHAIN_SNAT"    2>/dev/null || true
        $b -t nat -X "$CHAIN_SNAT"    2>/dev/null || true
        $b -t nat -F "$CHAIN_DNAT"    2>/dev/null || true
        $b -t nat -X "$CHAIN_DNAT"    2>/dev/null || true
        $b         -F "$CHAIN_FORWARD" 2>/dev/null || true
        $b         -X "$CHAIN_FORWARD" 2>/dev/null || true
    done

    rm -f "$PUBLIC_IP_FILE"
    rm -rf "${STATE_DIR:?}"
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
