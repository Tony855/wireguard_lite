#!/usr/bin/env bash
# Sing-box Server Configuration Utility
# Version: 1.1.0
# Features: Auto-install Sing-box, Export configs, IPv6-only egress,
#           Multi-provider IPv6 DoH with automatic failover/recovery, per-port IPv6 egress binding, Stats, BBR.
#
# 环境变量（可选）：
#   OUTBOUND_IP_VERSION  固定为 ipv6；禁止 IPv4 出站与 DNS 回退
#   LOG_LEVEL            日志级别：info（默认）| debug | warning | error
#   PUBLIC_IPV4_OVERRIDE 指定对外连接的公网 IPv4
#   EGRESS_IPV6          手动指定出口 IPv6 列表（逗号分隔），不设置则自动检测
#
# 出口绑定原理：
#   每个端口对应一个 fwmark 与一张路由表；路由表的 default 路由通过 "src" 指定
#   该端口使用的出口 IPv6 地址。singbox-N 的 direct 出站通过 routing-mark 打标记，
#   从而让该端口的流量走对应的源地址。端口与地址按顺序轮询分配。

SCRIPT_VERSION="1.1.0"

log_info()  { printf '[INFO] %s\n' "$*"; }
log_warn()  { printf '[WARN] %s\n' "$*" >&2; }
log_error() { printf '[ERROR] %s\n' "$*" >&2; }

require_command() {
    local command_name="${1:-}"
    if [[ -z "$command_name" ]] || ! command -v "$command_name" >/dev/null 2>&1; then
        log_error "缺少必要命令: ${command_name:-<empty>}"
        return 1
    fi
}

require_root() {
    if (( EUID != 0 )); then
        log_error "此操作需要 root 权限，请使用 sudo 或 root 账户运行"
        return 1
    fi
}

validate_port_range() {
    local start="${1:-}" count="${2:-}"
    [[ "$start" =~ ^[0-9]+$ && "$count" =~ ^[0-9]+$ ]] || return 1
    (( start >= 1 && start <= 65535 && count >= 1 && count <= 10000 )) || return 1
    (( start + count - 1 <= 65535 ))
}

DEFAULT_START_PORT=21080
DEFAULT_WS_PATH="/ws"
DEFAULT_UUID=$(cat /proc/sys/kernel/random/uuid)
PUBLIC_IPV4=""
CONFIG_DIR="/etc/singbox-N"
CONFIG_FILE="$CONFIG_DIR/config.json"
LOG_DIR="/var/log/singbox-N"
LOG_FILE="$LOG_DIR/singbox-N.log"
BIN_PATH="/usr/local/bin/sing-box"
SERVICE_FILE="/etc/systemd/system/singbox-N.service"
CONFIG_BASE_DIR="/root/singbox-N"
SINGBOX_REPO="SagerNet/sing-box"

# 出站策略相关变量，由 set_outbound_policy 设置
OUTBOUND_IP_VERSION=""
OUTBOUND_DESC=""
OUTBOUND_IPV4_DISABLED="true"
DNS_SERVERS=()
LOG_LEVEL=""

# 出口绑定相关变量
EGRESS_MARK_BASE=4096          # fwmark 与路由表编号从这里开始，每个端口 +1
EGRESS_PRIORITY_BASE=1000      # ip rule 优先级从这里开始，每个端口 +1
EGRESS_SCRIPT="/usr/local/sbin/singbox-N-egress.sh"
EGRESS_SERVICE="/etc/systemd/system/singbox-N-egress.service"
EGRESS_STATE_FILE="/var/lib/singbox-N/egress-marks"
LOGROTATE_FILE="/etc/logrotate.d/singbox-N"
EGRESS_DEV=""
EGRESS_GW=""
EGRESS_ADDRS=()
CONFIG_BACKUP_FILE=""

# ==========================================
# 0. 出站策略与日志级别
# ==========================================
set_outbound_policy() {
    OUTBOUND_IP_VERSION="${OUTBOUND_IP_VERSION:-ipv6}"
    [[ "$OUTBOUND_IP_VERSION" == "ipv6" ]] || {
        log_error "singbox-v6.sh 仅支持 IPv6-only，拒绝 IPv4/双栈回退策略"
        exit 1
    }
    OUTBOUND_IP_VERSION="ipv6"
    OUTBOUND_DESC="仅使用 IPv6（IPv4 目标站点不可达）"
    OUTBOUND_IPV4_DISABLED="true"
    DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111" "2620:fe::fe")

    LOG_LEVEL="${LOG_LEVEL:-info}"
    case "$LOG_LEVEL" in
        info|debug|warning|error) ;;
        *)
            log_error "无效的 LOG_LEVEL: $LOG_LEVEL（可选值：info | debug | warning | error）"
            exit 1
            ;;
    esac
}

# ==========================================
# 1. 公网 IPv4 检测与交互
# ==========================================
is_public_ipv4() {
    local ip="$1" a b c d
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}; c=${BASH_REMATCH[3]}; d=${BASH_REMATCH[4]}
    (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
    (( a != 0 && a != 10 && a != 127 && a < 224 )) || return 1
    (( a != 169 || b != 254 )) || return 1
    (( a != 172 || b < 16 || b > 31 )) || return 1
    (( a != 192 || b != 168 )) || return 1
    (( a != 100 || b < 64 || b > 127 )) || return 1
    return 0
}

detect_public_ipv4_auto() {
    local candidate source
    if command -v ip >/dev/null 2>&1; then
        while IFS= read -r candidate; do
            candidate=${candidate%%/*}
            is_public_ipv4 "$candidate" && { printf '%s\n' "$candidate"; return 0; }
        done < <(ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}')
    fi
    for source in https://api.ipify.org https://ipv4.icanhazip.com https://checkip.amazonaws.com; do
        if command -v curl >/dev/null 2>&1; then
            candidate=$(curl -4 -fsS --connect-timeout 3 --max-time 6 "$source" 2>/dev/null | tr -d '[:space:]' || true)
            is_public_ipv4 "$candidate" && { printf '%s\n' "$candidate"; return 0; }
        fi
    done
    return 1
}

interactive_select_public_ipv4() {
    local auto_ip="" user_input=""
    echo ""
    echo "=== 公网 IPv4 配置 (客户端连接入口) ==="
    if [[ -n "${PUBLIC_IPV4_OVERRIDE:-}" ]]; then
        if is_public_ipv4 "$PUBLIC_IPV4_OVERRIDE"; then
            PUBLIC_IPV4="$PUBLIC_IPV4_OVERRIDE"
            echo "使用环境变量指定的公网 IPv4：$PUBLIC_IPV4"
            return 0
        fi
    fi

    auto_ip=$(detect_public_ipv4_auto || true)
    if [[ -n "$auto_ip" ]]; then
        echo "自动检测到公网 IPv4：$auto_ip"
        read -r -p "是否使用此地址? (Y/n，直接回车使用): " user_input
        user_input=${user_input:-y}
        if [[ "$user_input" =~ ^[Yy]$ ]]; then
            PUBLIC_IPV4="$auto_ip"
            return 0
        fi
    fi

    while true; do
        read -r -p "请输入对外连接的公网 IPv4 地址: " user_input
        user_input=$(printf '%s' "$user_input" | tr -d '[:space:]')
        if is_public_ipv4 "$user_input"; then
            PUBLIC_IPV4="$user_input"
            return 0
        fi
        log_error "无效的公网 IPv4 地址：$user_input，请重新输入"
    done
}

detect_group() {
    if grep -q '^nobody:' /etc/group; then echo "nobody"
    elif grep -q '^nogroup:' /etc/group; then echo "nogroup"
    else echo "root"; fi
}

# ==========================================
# 2. 出口 IPv6 检测与绑定（策略路由）
# ==========================================

# 从默认 IPv6 路由中解析出口网卡和网关
detect_egress_dev_gw() {
    local line
    line=$(ip -6 route show default 2>/dev/null | head -n 1)
    [[ -n "$line" ]] || return 1
    EGRESS_GW=$(awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$line")
    EGRESS_DEV=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$line")
    [[ -n "$EGRESS_DEV" ]]
}

# 收集候选出口地址：手动指定优先；否则取出口网卡上的全局单播 IPv6（2000::/3），
# 排除 deprecated / tentative / temporary（隐私扩展临时地址）
collect_egress_candidates() {
    if [[ -n "${EGRESS_IPV6:-}" ]]; then
        tr ',' ' ' <<< "$EGRESS_IPV6" | tr -s ' ' '\n' | awk 'NF'
        return 0
    fi
    ip -o -6 addr show dev "$EGRESS_DEV" scope global 2>/dev/null | awk '
        $0 ~ /deprecated|tentative|temporary/ { next }
        {
            split($4, a, "/")
            addr = a[1]
            if (addr ~ /^[23][0-9a-fA-F]*:/ && !seen[addr]++) print addr
        }'
}

# Read ownership markers from this generated script. Keep a fallback for
# older generated versions that predate MANAGED_MARK comments.
read_managed_egress_marks() {
    local script_path="${1:-$EGRESS_SCRIPT}"
    [[ -f "$script_path" ]] || return 0
    {
        sed -nE 's/^# MANAGED_MARK: ([0-9]+)$/\1/p' "$script_path"
        sed -nE 's/.*ip -6 rule del fwmark ([0-9]+) table.*/\1/p' "$script_path"
    } | sort -nu
}

# 写入出口策略路由脚本：每个端口一个 fwmark、一张路由表、一条带 src 的 default 路由
write_egress_script() {
    local count="$1"
    local i mark prio addr gw_part="" route_onlink="" old_mark
    local old_marks=()
    if [[ -n "$EGRESS_GW" ]]; then
        gw_part="via $EGRESS_GW "
        route_onlink="onlink "
    fi
    # 只清理由上一版本脚本生成的规则，绝不扫描/删除整个编号区间。
    if [[ -f "$EGRESS_SCRIPT" ]]; then
        mapfile -t old_marks < <(read_managed_egress_marks "$EGRESS_SCRIPT")
        cp -p "$EGRESS_SCRIPT" "$EGRESS_SCRIPT.previous.tmp" || return 1
        mv -f "$EGRESS_SCRIPT.previous.tmp" "$EGRESS_SCRIPT.previous" || return 1
    else
        rm -f "$EGRESS_SCRIPT.previous" "$EGRESS_SCRIPT.previous.tmp"
    fi
    {
        echo "#!/usr/bin/env bash"
        echo "set -Eeuo pipefail"
        echo "# singbox-N managed policy routes; generated $(date -Iseconds)"
        printf 'previous_script=%q\n' "$EGRESS_SCRIPT.previous"
        cat <<'ROLLBACK'
rollback() {
    local rc=$?
    trap - ERR
    if (( rc != 0 )); then
        for mark in "${new_marks[@]}"; do
            ip -6 rule del fwmark "$mark" table "$mark" 2>/dev/null || true
            ip -6 rule del fwmark "$mark" prohibit 2>/dev/null || true
            ip -6 route flush table "$mark" 2>/dev/null || true
        done
        if [[ -x "$previous_script" ]]; then
            "$previous_script" || logger -t singbox-N-egress "rollback to previous policy failed"
            # Restore the previous executable as well as its kernel rules.
            # Otherwise the next service start would replay the failed script.
            if [[ -f "$previous_script" ]]; then
                cp -p "$previous_script" "$0.rollback.tmp" &&
                    mv -f "$0.rollback.tmp" "$0" ||
                    logger -t singbox-N-egress "could not restore previous egress script"
            fi
        fi
    fi
    exit "$rc"
}
trap rollback ERR
ROLLBACK
        printf 'new_marks=('
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            printf '%q ' "$mark"
        done
        echo
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            echo "# MANAGED_MARK: $mark"
        done
        echo ')'
        for old_mark in "${old_marks[@]}"; do
            echo "ip -6 rule del fwmark $old_mark table $old_mark 2>/dev/null || true"
            echo "ip -6 rule del fwmark $old_mark prohibit 2>/dev/null || true"
            echo "ip -6 route flush table $old_mark 2>/dev/null || true"
        done
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            prio=$((EGRESS_PRIORITY_BASE + i))
            addr=${EGRESS_ADDRS[i]}
            echo "ip -6 route replace default ${gw_part}dev $EGRESS_DEV src $addr ${route_onlink}table $mark"
            echo "ip -6 rule add fwmark $mark table $mark priority $prio"
            # Prevent marked packets from falling through to the main table.
            echo "ip -6 rule add fwmark $mark prohibit priority $((EGRESS_PRIORITY_BASE + 10000 + i))"
        done
        echo 'trap - ERR'
        # Remove old tables no longer used only after every new rule is installed.
        for old_mark in "${old_marks[@]}"; do
            local still_used=false
            for ((i=0; i<count; i++)); do
                [[ "$old_mark" == "$((EGRESS_MARK_BASE + i))" ]] && still_used=true
            done
            if [[ "$still_used" != true ]]; then
                echo "ip -6 rule del fwmark $old_mark table $old_mark 2>/dev/null || true"
                echo "ip -6 rule del fwmark $old_mark prohibit 2>/dev/null || true"
                echo "ip -6 route flush table $old_mark 2>/dev/null || true"
            fi
        done
    } > "$EGRESS_SCRIPT.tmp"
    chmod 0755 "$EGRESS_SCRIPT.tmp" || { rm -f "$EGRESS_SCRIPT.tmp"; return 1; }
    mv -f "$EGRESS_SCRIPT.tmp" "$EGRESS_SCRIPT" || { rm -f "$EGRESS_SCRIPT.tmp"; return 1; }
}

write_egress_service() {
    cat <<EOF > "$EGRESS_SERVICE"
[Unit]
Description=Sing-box IPv6 egress policy routing
After=network-online.target
Wants=network-online.target
Before=singbox-N.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$EGRESS_SCRIPT

[Install]
WantedBy=multi-user.target
EOF
}

# 检测出口地址并为每个端口分配一个（轮询），写入策略路由脚本并立即生效
prepare_egress() {
    local requested_start="${1:-}" requested_count="${2:-}"
    if ! validate_port_range "$requested_start" "$requested_count"; then
        log_error "出口绑定端口范围无效：最多支持 10000 个端口"
        return 1
    fi
    local start="$1" count="$2"
    local candidates=() assigned="" valid=() a i rule_snapshot="" route_snapshot=""

    if ! detect_egress_dev_gw; then
        log_error "未找到 IPv6 默认路由，无法配置出口绑定"
        return 1
    fi

    mapfile -t candidates < <(collect_egress_candidates)
    assigned=$(ip -o -6 addr show dev "$EGRESS_DEV" 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')

    # Deduplicate candidates so repeated input cannot masquerade as distinct exits.
    local -A seen_addresses=()
    for a in "${candidates[@]}"; do
        if grep -qxF "$a" <<< "$assigned"; then
            if [[ -z "${seen_addresses[$a]+x}" ]]; then
                valid+=("$a")
                seen_addresses[$a]=1
            fi
        else
            log_warn "地址 $a 不在接口 $EGRESS_DEV 上，已忽略"
        fi
    done

    if (( ${#valid[@]} == 0 )); then
        log_error "接口 $EGRESS_DEV 上没有可用的全局 IPv6 出口地址"
        return 1
    fi
    if (( count > 10000 )); then
        log_error "单次最多支持 10000 个端口和独立 IPv6 出口"
        return 1
    fi
    # One distinct source address per port is a hard guarantee, not best effort.
    if (( count > ${#valid[@]} )); then
        log_error "请求 $count 个独立出口，但接口 $EGRESS_DEV 只有 ${#valid[@]} 个唯一可用 IPv6 地址；拒绝复用出口"
        return 1
    fi

    # Snapshot policy rules once; test all requested marks in memory.
    rule_snapshot=$(ip -6 rule show 2>/dev/null) || {
        log_error "无法读取 IPv6 策略路由规则，拒绝继续配置"
        return 1
    }
    # Read all IPv6 routes once. A non-empty table outside our previous
    # generated script belongs to another service and must never be reused.
    route_snapshot=$(ip -6 route show table all 2>/dev/null) || {
        log_error "无法读取 IPv6 路由表，拒绝继续配置"
        return 1
    }
    local old_marks=() old_mark mark_hex candidate_priority
    if [[ -f "$EGRESS_SCRIPT" ]]; then
        mapfile -t old_marks < <(read_managed_egress_marks "$EGRESS_SCRIPT")
    fi
    for ((i=0; i<count; i++)); do
        local candidate_mark=$((EGRESS_MARK_BASE + i))
        candidate_priority=$((EGRESS_PRIORITY_BASE + i))
        local fail_closed_priority=$((EGRESS_PRIORITY_BASE + 10000 + i))
        mark_hex=$(printf '0x%x' "$candidate_mark")
        local is_owned=false
        for old_mark in "${old_marks[@]}"; do
            [[ "$old_mark" == "$candidate_mark" ]] && is_owned=true
        done
        if [[ "$rule_snapshot" =~ fwmark[[:space:]]+($candidate_mark|$mark_hex)(/|[[:space:]]) ]] && [[ "$is_owned" != true ]]; then
            log_error "fwmark $candidate_mark 已被其他服务占用，拒绝覆盖"
            return 1
        fi
        # A different rule at the priority we need would make ip rule add fail
        # (or reorder traffic unexpectedly); only the exact managed rule is reusable.
        if grep -Eq "(^|[[:space:]])${candidate_priority}:" <<< "$rule_snapshot" &&
           ! grep -Eq "^${candidate_priority}:[[:space:]].*fwmark[[:space:]]+($candidate_mark|$mark_hex)(/|[[:space:]])" <<< "$rule_snapshot"; then
            log_error "IPv6 策略路由优先级 $candidate_priority 已被其他规则占用，拒绝覆盖"
            return 1
        fi
        if [[ "$is_owned" != true ]] &&
           grep -Eq "(^|[[:space:]])table[[:space:]]+$candidate_mark([[:space:]]|$)" <<< "$route_snapshot"; then
            log_error "IPv6 路由表 $candidate_mark 已包含其他服务的路由，拒绝复用"
            return 1
        fi
        if grep -Eq "(^|[[:space:]])${fail_closed_priority}:" <<< "$rule_snapshot" &&
           ! grep -Eq "^${fail_closed_priority}:[[:space:]].*fwmark[[:space:]]+($candidate_mark|$mark_hex)(/|[[:space:]]).*prohibit" <<< "$rule_snapshot"; then
            log_error "IPv6 fail-closed 优先级 $fail_closed_priority 已被其他规则占用，拒绝覆盖"
            return 1
        fi
    done

    EGRESS_ADDRS=()
    for ((i=0; i<count; i++)); do
        EGRESS_ADDRS[i]="${valid[i]}"
    done

    echo ""
    echo "=== 出口 IPv6 分配 ==="
    echo "出口接口: $EGRESS_DEV    网关: ${EGRESS_GW:-（on-link 直连）}"
    echo "可用出口地址数: ${#valid[@]}"
    for ((i=0; i<count; i++)); do
        echo "  端口 $((start + i)) -> 出口 ${EGRESS_ADDRS[i]}"
    done

    write_egress_script "$count"
    write_egress_service
    systemctl daemon-reload
    systemctl enable singbox-N-egress.service >/dev/null 2>&1 || true
    if ! systemctl restart singbox-N-egress.service; then
        log_error "出口策略路由应用失败，请执行 journalctl -u singbox-N-egress -n 20 查看"
        return 1
    fi
    echo "出口策略路由已生效"
}

# 清理出口策略路由（卸载时使用）
cleanup_egress() {
    local mark
    local owned_marks=()
    # 只从本脚本生成的出口脚本读取已登记的 mark；不再删除固定编号段。
    if [[ -f "$EGRESS_SCRIPT" ]]; then
        mapfile -t owned_marks < <(read_managed_egress_marks "$EGRESS_SCRIPT")
    fi
    for mark in "${owned_marks[@]}"; do
        ip -6 rule del fwmark "$mark" table "$mark" 2>/dev/null || true
        ip -6 rule del fwmark "$mark" prohibit 2>/dev/null || true
        ip -6 route flush table "$mark" 2>/dev/null || true
    done
    systemctl stop singbox-N-egress.service 2>/dev/null || true
    systemctl disable singbox-N-egress.service 2>/dev/null || true
    rm -f "$EGRESS_SERVICE" "$EGRESS_SCRIPT"
    systemctl daemon-reload
}

# ==========================================
# 3. 环境与安装
# ==========================================
check_port_conflicts() {
    local start="${1:-}" count="${2:-}" end ss_output conflicts line
    if ! command -v ss >/dev/null 2>&1; then
        log_error "缺少 ss，无法安全检查监听端口冲突"
        return 1
    fi
    end=$((start + count - 1))
    # Snapshot the socket table once instead of rescanning it for every port.
    ss_output=$(ss -H -lntup 2>/dev/null) || {
        log_error "无法读取监听端口状态，拒绝继续配置"
        return 1
    }
    conflicts=$(awk -v start="$start" -v end="$end" '
        {
            local_addr = $5
            port = local_addr
            sub(/^.*:/, "", port)
            if (port ~ /^[0-9]+$/ && port + 0 >= start && port + 0 <= end &&
                $0 !~ /"sing-box"/) {
                print "端口 " (port + 0) " 已被其他进程占用：" $0
            }
        }
    ' <<< "$ss_output")
    if [[ -n "$conflicts" ]]; then
        while IFS= read -r line; do log_error "$line"; done <<< "$conflicts"
        return 1
    fi
    return 0
}

# 写入 singbox-N 服务单元。CAP_NET_ADMIN 用于 routing-mark（SO_MARK）；非 root 运行时必须授予
write_service_unit() {
    cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=Sing-box proxy server
After=network-online.target singbox-N-egress.service
Wants=network-online.target singbox-N-egress.service

[Service]
Type=simple
User=nobody
Group=$(detect_group)
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=$BIN_PATH run -c $CONFIG_FILE
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

write_dns_failover_controller() {
    local helper="/usr/local/sbin/singbox-N-dns-failover.py"
    install -d -m 0755 /usr/local/sbin /var/lib/singbox-N
    cat > "$helper" <<'DNS_FAILOVER_EOF'
#!/usr/bin/env python3
import base64, fcntl, json, os, pathlib, struct, subprocess, tempfile

CONFIG = pathlib.Path("/etc/singbox-N/config.json")
STATE = pathlib.Path("/var/lib/singbox-N/dns-failover-state.json")
LOCK = str(CONFIG.parent / ".dns-failover.lock")
SINGBOX = "/usr/local/bin/sing-box"
ORDER = ("upstream", "cloudflare", "quad9")
PROVIDERS = {
    "upstream": ("dns.google", "2001:4860:4860::8888"),
    "cloudflare": ("cloudflare-dns.com", "2606:4700:4700::1111"),
    "quad9": ("dns.quad9.net", "2620:fe::fe"),
}

def log(message):
    subprocess.run(["logger", "-t", "singbox-N-dns-failover", "--", message],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def query_wire():
    ident = 0x4A31
    qname = b"".join(bytes((len(label),)) + label.encode() for label in "example.com".split(".")) + b"\0"
    packet = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 28, 1)
    return ident, base64.urlsafe_b64encode(packet).decode().rstrip("=")

def probe(tag, interface):
    host, address = PROVIDERS[tag]
    ident, encoded = query_wire()
    with tempfile.NamedTemporaryFile() as response:
        command = [
            "curl", "--silent", "--show-error", "--fail", "--max-time", "5",
            "--connect-timeout", "2", "--interface", interface,
            "--resolve", host + ":443:[" + address + "]", "--get",
            "--data-urlencode", "dns=" + encoded,
            "-H", "accept: application/dns-message",
            "https://" + host + "/dns-query", "-o", response.name,
        ]
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode:
            return False
        data = pathlib.Path(response.name).read_bytes()
    if len(data) < 12:
        return False
    rid, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", data[:12])
    return rid == ident and bool(flags & 0x8000) and (flags & 0x000F) == 0 and questions == 1 and answers > 0

def atomic_json(path, value, mode):
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def choose_target(current, healthy, failures, successes):
    if failures.get(current, 0) >= 2:
        return next((tag for tag in ORDER if healthy.get(tag, False)), None)
    current_index = ORDER.index(current)
    for tag in ORDER[:current_index]:
        if healthy.get(tag, False) and successes.get(tag, 0) >= 5:
            return tag
    return current

def main():
    if not CONFIG.is_file():
        return 0
    os.makedirs("/run/lock", exist_ok=True)
    with open(LOCK, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        active = subprocess.run(["systemctl", "is-active", "--quiet", "singbox-N.service"]).returncode == 0
        if not active:
            return 0
        with CONFIG.open() as stream:
            config = json.load(stream)
        interface = next((x.get("bind_interface") for x in config.get("outbounds", [])
                          if x.get("tag") == "DNS-DIRECT" and x.get("type") == "direct"), None)
        current = config.get("dns", {}).get("final", "upstream")
        if interface not in (None, "") and current in ORDER:
            pass
        else:
            log("Invalid DNS interface or active resolver tag; refusing to modify configuration")
            return 1
        try:
            state = json.loads(STATE.read_text())
        except (OSError, ValueError):
            state = {"failures": {}, "successes": {}}
        healthy = {tag: probe(tag, interface) for tag in ORDER}
        failures, successes = state.setdefault("failures", {}), state.setdefault("successes", {})
        for tag, ok in healthy.items():
            failures[tag] = 0 if ok else int(failures.get(tag, 0)) + 1
            successes[tag] = int(successes.get(tag, 0)) + 1 if ok else 0
        atomic_json(STATE, state, 0o600)
        target = choose_target(current, healthy, failures, successes)
        if not target or target == current:
            return 0
        original = CONFIG.read_bytes()
        candidate = dict(config)
        candidate["dns"] = dict(config.get("dns", {}))
        candidate["dns"]["final"] = target
        fd, tmp = tempfile.mkstemp(prefix="config.dns.", dir=str(CONFIG.parent))
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(candidate, stream, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, CONFIG.stat().st_mode & 0o777)
            try:
                os.chown(tmp, CONFIG.stat().st_uid, CONFIG.stat().st_gid)
            except PermissionError:
                pass
            checked = subprocess.run([SINGBOX, "check", "-c", tmp],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if checked.returncode:
                log("Candidate DNS configuration failed sing-box validation")
                return 1
            os.replace(tmp, CONFIG)
            restarted = subprocess.run(["systemctl", "restart", "singbox-N.service"]).returncode == 0
            if not restarted:
                fd2, rollback = tempfile.mkstemp(prefix="config.rollback.", dir=str(CONFIG.parent))
                with os.fdopen(fd2, "wb") as stream:
                    stream.write(original)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(rollback, CONFIG.stat().st_mode & 0o777)
                os.replace(rollback, CONFIG)
                subprocess.run(["systemctl", "restart", "singbox-N.service"])
                log("DNS switch failed; previous configuration restored")
                return 1
            log("DNS upstream switched: " + current + " -> " + target + " (IPv6 DoH)")
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
DNS_FAILOVER_EOF
    chmod 0755 "$helper"
    cat > /etc/systemd/system/singbox-N-dns-failover.service <<'EOF'
[Unit]
Description=Sing-box IPv6 DoH DNS health check and failover
After=network-online.target singbox-N-egress.service singbox-N.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/singbox-N-dns-failover.py
EOF
    cat > /etc/systemd/system/singbox-N-dns-failover.timer <<'EOF'
[Unit]
Description=Run Sing-box DNS health checks every 30 seconds

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
Unit=singbox-N-dns-failover.service

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now singbox-N-dns-failover.timer >/dev/null
}

write_logrotate_config() {
    mkdir -p "$(dirname "$LOGROTATE_FILE")"
    cat > "$LOGROTATE_FILE" <<EOF
$LOG_FILE {
    daily
    rotate 7
    size 50M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    su nobody $(detect_group)
}
EOF
}

SINGBOX_DEFAULT_VERSION="v1.14.10"

validate_singbox_version() {
    local version="${1:-}"
    [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
        log_error "版本号格式无效: ${version:-<empty>}，请使用 vX.Y.Z"
        return 1
    }
}

download_singbox_binary() {
    local requested_version="${1:-$SINGBOX_DEFAULT_VERSION}" destination="${2:-}"
    local version download_arch asset release_json expected_sha tmp extracted
    validate_singbox_version "$requested_version" || return 1
    [[ -n "$destination" ]] || { log_error "未指定候选二进制保存路径"; return 1; }
    version="${requested_version#v}"

    case "$(uname -m)" in
        x86_64) download_arch="amd64" ;;
        aarch64|arm64) download_arch="arm64" ;;
        *) log_error "不支持的架构: $(uname -m)"; return 1 ;;
    esac
    require_command curl || return 1
    require_command jq || return 1
    require_command tar || return 1
    require_command sha256sum || return 1

    log_info "正在下载 Sing-box v$version（默认固定版本：$SINGBOX_DEFAULT_VERSION）..."
    release_json=$(curl -fsSL --connect-timeout 10 --max-time 60 \
        "https://api.github.com/repos/$SINGBOX_REPO/releases/tags/v$version") || {
        log_error "无法获取 Sing-box v$version Release"; return 1;
    }
    asset="sing-box-$version-linux-$download_arch.tar.gz"
    expected_sha=$(jq -r --arg asset "$asset" '.assets[] | select(.name==$asset) | .digest' <<<"$release_json")
    [[ "$expected_sha" =~ ^sha256:[a-f0-9]{64}$ ]] || {
        log_error "官方 Release 未提供 $asset 的有效 SHA-256 摘要"; return 1;
    }

    tmp=$(mktemp -d) || return 1
    if ! curl -fL --connect-timeout 10 --max-time 300 --retry 3 \
        "https://github.com/$SINGBOX_REPO/releases/download/v$version/$asset" -o "$tmp/sing-box.tar.gz"; then
        rm -rf "$tmp"; log_error "Sing-box v$version 下载失败"; return 1
    fi
    if ! printf '%s  %s\n' "${expected_sha#sha256:}" "$tmp/sing-box.tar.gz" | sha256sum -c - >/dev/null; then
        rm -rf "$tmp"; log_error "Sing-box v$version 安装包 SHA-256 校验失败"; return 1
    fi
    if ! tar -xzf "$tmp/sing-box.tar.gz" -C "$tmp"; then
        rm -rf "$tmp"; log_error "Sing-box 安装包解压失败"; return 1
    fi
    extracted=$(find "$tmp" -type f -name sing-box -perm -u+x -print -quit)
    if [[ -z "$extracted" ]] || ! install -m 0755 "$extracted" "$destination"; then
        rm -rf "$tmp"; log_error "无法提取或安装 Sing-box v$version"; return 1
    fi
    rm -rf "$tmp"
    local version_output
    version_output=$("$destination" version 2>/dev/null) || {
        rm -f "$destination"; log_error "候选 Sing-box 二进制无法执行"; return 1;
    }
    grep -Eq "version ${version}([[:space:]]|$)" <<<"$version_output" || {
        rm -f "$destination"; log_error "下载的二进制版本与请求版本 v$version 不一致"; return 1;
    }
}

install_singbox() {
    local requested_version="${1:-$SINGBOX_DEFAULT_VERSION}" candidate
    echo "安装 Sing-box ${requested_version#v}..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y jq curl wget tar ca-certificates openssl iproute2 qrencode python3
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y jq curl wget tar ca-certificates openssl iproute qrencode python3
    elif command -v yum >/dev/null 2>&1; then
        yum install -y jq curl wget tar ca-certificates openssl iproute qrencode python3
    fi
    require_command ip || return 1
    candidate=$(mktemp "${BIN_PATH}.candidate.XXXXXX") || return 1
    if ! download_singbox_binary "$requested_version" "$candidate"; then
        rm -f "$candidate"; return 1
    fi
    install -m 0755 "$candidate" "$BIN_PATH" || { rm -f "$candidate"; return 1; }
    rm -f "$candidate"
    mkdir -p "$CONFIG_DIR" "$LOG_DIR"
    touch "$LOG_FILE"
    chown -R nobody:"$(detect_group)" "$CONFIG_DIR" "$LOG_DIR" 2>/dev/null || true
    write_service_unit
    write_dns_failover_controller
    write_logrotate_config
    systemctl enable singbox-N.service
    echo "Sing-box ${requested_version#v} 安装完成。"
}

upgrade_singbox() {
    local requested_version="${1:-$SINGBOX_DEFAULT_VERSION}" candidate backup was_active=false
    require_root || return 1
    validate_singbox_version "$requested_version" || return 1
    [[ -x "$BIN_PATH" ]] || { log_error "当前未安装 Sing-box，请先执行安装"; return 1; }
    candidate=$(mktemp "${BIN_PATH}.candidate.XXXXXX") || return 1
    backup=$(mktemp "${BIN_PATH}.backup.XXXXXX") || { rm -f "$candidate"; return 1; }
    rm -f "$backup"

    if ! download_singbox_binary "$requested_version" "$candidate"; then
        rm -f "$candidate" "$backup"; return 1
    fi
    if [[ -f "$CONFIG_FILE" ]] && ! "$candidate" check -c "$CONFIG_FILE"; then
        rm -f "$candidate" "$backup"
        log_error "目标版本无法通过现有配置检查，拒绝升级"
        return 1
    fi
    if ! cp -p "$BIN_PATH" "$backup" || ! cmp -s "$BIN_PATH" "$backup"; then
        rm -f "$candidate" "$backup"
        log_error "无法可靠备份当前二进制，拒绝升级"
        return 1
    fi

    if systemctl is-active --quiet singbox-N.service; then
        was_active=true
        systemctl stop singbox-N.service || { rm -f "$candidate" "$backup"; return 1; }
    fi
    if ! install -m 0755 "$candidate" "$BIN_PATH"; then
        if install -m 0755 "$backup" "$BIN_PATH" && cmp -s "$BIN_PATH" "$backup"; then
            if [[ "$was_active" == true ]] && ! systemctl start singbox-N.service; then
                log_error "旧版本二进制已恢复，但服务未能启动；请检查 systemd 日志"
            fi
            rm -f "$backup"
        else
            log_error "自动回滚二进制失败；旧版本备份保留在: $backup"
        fi
        rm -f "$candidate"
        log_error "替换 Sing-box 失败"
        return 1
    fi
    if [[ "$was_active" == true ]] && ! systemctl start singbox-N.service; then
        if install -m 0755 "$backup" "$BIN_PATH" && cmp -s "$BIN_PATH" "$backup"; then
            if ! systemctl start singbox-N.service; then
                log_error "旧版本二进制已恢复，但服务仍无法启动；请检查 systemd 日志"
            fi
            rm -f "$backup"
        else
            log_error "自动回滚二进制失败；旧版本备份保留在: $backup"
        fi
        rm -f "$candidate"
        log_error "新版本启动失败，升级已中止"
        return 1
    fi
    rm -f "$candidate" "$backup"
    log_info "Sing-box 已升级至 ${requested_version#v}"
}

# ==========================================
# 4. 配置生成
# ==========================================
generate_singbox_config() {
    local config_type="$1" start_port="$2" port_count="$3"
    local uuid="${4:-}" ws_path="${5:-}" proxy_user="${6:-}" proxy_pass="${7:-}"
    local timestamp strategy singbox_log_level config_tmp backup_tmp
    timestamp=$(date +%Y%m%d_%H%M%S)
    [[ "$config_type" == vmess || "$config_type" == socks || "$config_type" == http ]] || {
        log_error "不支持的入站协议: $config_type"; return 1;
    }
    CONFIG_BACKUP_FILE=""
    if [[ -f "$CONFIG_FILE" ]]; then
        mkdir -p "$CONFIG_DIR" || return 1
        backup_tmp=$(mktemp "$CONFIG_DIR/.config-backup.XXXXXX") || return 1
        CONFIG_BACKUP_FILE=$(mktemp "${CONFIG_FILE}.bak.${timestamp}.XXXXXX") || {
            rm -f "$backup_tmp"
            return 1
        }
        rm -f "$CONFIG_BACKUP_FILE"
        if ! cp -p "$CONFIG_FILE" "$backup_tmp" ||
           ! cmp -s "$CONFIG_FILE" "$backup_tmp" ||
           ! mv -f "$backup_tmp" "$CONFIG_BACKUP_FILE"; then
            rm -f "$backup_tmp" "$CONFIG_BACKUP_FILE"
            CONFIG_BACKUP_FILE=""
            log_error "现有配置备份校验失败，拒绝继续生成"
            return 1
        fi
    fi

    strategy="ipv6_only"
    [[ -n "$EGRESS_DEV" ]] || { log_error "DNS 出站接口未确定，拒绝生成可能泄漏的 DNS 配置"; return 1; }
    singbox_log_level="$LOG_LEVEL"
    [[ "$singbox_log_level" != "warning" ]] || singbox_log_level="warn"

    mkdir -p "$CONFIG_DIR" "$LOG_DIR" || return 1
    config_tmp=$(mktemp "$CONFIG_DIR/.config.json.XXXXXX") || return 1

    # Build all port objects in one jq process. The previous implementation
    # launched jq repeatedly and recopied growing JSON arrays for every port,
    # causing quadratic work and thousands of process launches at large port counts.
    if ! jq -n \
        --arg config_type "$config_type" \
        --arg uuid "$uuid" \
        --arg ws_path "$ws_path" \
        --arg proxy_user "$proxy_user" \
        --arg proxy_pass "$proxy_pass" \
        --arg strategy "$strategy" \
        --arg iface "$EGRESS_DEV" \
        --arg level "$singbox_log_level" \
        --arg output "$LOG_FILE" \
        --argjson start_port "$start_port" \
        --argjson port_count "$port_count" \
        --argjson mark_base "$EGRESS_MARK_BASE" \
        --argjson ipv6_only "$([[ "$OUTBOUND_IP_VERSION" == ipv6 ]] && echo true || echo false)" \
        '{
          ports: [range(0; $port_count) as $i |
            ($start_port + $i) as $port |
            ($config_type + "-" + ($port|tostring)) as $tag |
            if $config_type == "vmess" then
              {type:"vmess",tag:$tag,listen:"0.0.0.0",listen_port:$port,
               users:[{name:("user-"+($port|tostring)),uuid:$uuid,alterId:0}],
               transport:{type:"ws",path:$ws_path}}
            elif $config_type == "socks" then
              {type:"socks",tag:$tag,listen:"0.0.0.0",listen_port:$port} +
              (if $proxy_user != "" then {users:[{username:$proxy_user,password:$proxy_pass}]} else {} end)
            else
              {type:"http",tag:$tag,listen:"0.0.0.0",listen_port:$port} +
              (if $proxy_user != "" then {users:[{username:$proxy_user,password:$proxy_pass}]} else {} end)
            end
          ],
          exits: [range(0; $port_count) as $i |
            {type:"direct",tag:("EGRESS-"+(($start_port+$i)|tostring)),
             routing_mark:($mark_base+$i),
             domain_resolver:{server:"upstream",strategy:$strategy}}],
          selector_tags: [range(0; $port_count) as $i |
            "EGRESS-"+(($start_port+$i)|tostring)],
          rules: [range(0; $port_count) as $i |
            {inbound:[($config_type+"-"+(($start_port+$i)|tostring))],
             action:"route",outbound:("EGRESS-"+(($start_port+$i)|tostring))}]
        } |
        {
          log:{level:$level,output:$output,timestamp:true},
          dns:{
            servers:[
              {type:"https",tag:"upstream",server:"2001:4860:4860::8888",server_port:443,path:"/dns-query",
               tls:{enabled:true,server_name:"dns.google",min_version:"1.2"},detour:"DNS-DIRECT",connect_timeout:"5s"},
              {type:"https",tag:"cloudflare",server:"2606:4700:4700::1111",server_port:443,path:"/dns-query",
               tls:{enabled:true,server_name:"cloudflare-dns.com",min_version:"1.2"},detour:"DNS-DIRECT",connect_timeout:"5s"},
              {type:"https",tag:"quad9",server:"2620:fe::fe",server_port:443,path:"/dns-query",
               tls:{enabled:true,server_name:"dns.quad9.net",min_version:"1.2"},detour:"DNS-DIRECT",connect_timeout:"5s"}
            ],
            final:"upstream",strategy:"ipv6_only",timeout:"5s",
            cache_capacity:8192,optimistic:{enabled:true,timeout:"1h"}
          },
          inbounds:.ports,
          outbounds:(.exits + [
            {type:"direct",tag:"DNS-DIRECT",bind_interface:$iface},
            {type:"selector",tag:"PROXY",outbounds:.selector_tags,default:.selector_tags[0]}
          ]),
          route:{
            rules:((if $ipv6_only then [{ip_version:4,action:"reject"}] else [] end) + .rules),
            final:"PROXY",auto_detect_interface:true,
            default_domain_resolver:{server:"upstream",strategy:$strategy}
          }
        }' > "$config_tmp"; then
        rm -f "$config_tmp"
        log_error "Sing-box JSON 配置生成失败，保留现有配置"
        return 1
    fi
    # Merge by stable port identity. Preserve unrelated inbound/outbound/DNS/route
    # objects, replace only ports requested by this run, and rebuild the selector
    # from all retained + newly generated egresses.
    if [[ -f "$CONFIG_FILE" ]]; then
        local merged_tmp
        merged_tmp=$(mktemp "$CONFIG_DIR/.config-merged.XXXXXX") || { rm -f "$config_tmp"; return 1; }
        if ! jq -s '
          .[0] as $old | .[1] as $new |
          ($new.inbounds // [] | map(.listen_port) | unique) as $replace_ports |
          ([
            ($old.inbounds // [])[] |
            select(.listen_port as $port | $replace_ports | index($port) != null) | .tag
          ] + ($new.inbounds // [] | map(.tag))) as $replace_inbound_tags |
          ($new.inbounds // [] | map("EGRESS-" + (.listen_port|tostring))) as $replace_egress_tags |
          ([
            ($old.inbounds // [])[] |
            select((.listen_port as $port | $replace_ports | index($port)) == null)
          ] + ($new.inbounds // [])) as $inbounds |
          ([
            ($old.outbounds // [])[] |
            select(
              ((.tag // "") as $tag | $replace_egress_tags | index($tag)) == null and
              ((.tag // "") != "DNS-DIRECT") and
              ((.tag // "") != "PROXY")
            )
          ] + [
            ($new.outbounds // [])[] |
            select((.tag // "") | startswith("EGRESS-"))
          ] + [
            ($new.outbounds // [])[] |
            select((.tag // "") == "DNS-DIRECT")
          ]) as $base_outbounds |
          ([
            ($old.outbounds // [])[] |
            select((.tag // "") == "PROXY") | .outbounds[]?
          ] + [
            ($new.outbounds // [])[] |
            select((.tag // "") == "PROXY") | .outbounds[]?
          ] | unique) as $selector_members |
          ([
            ($old.outbounds // [])[] |
            select((.tag // "") == "PROXY") | .default
          ][0] // null) as $old_default |
          ([
            ($new.outbounds // [])[] |
            select((.tag // "") == "PROXY") | .default
          ][0] // null) as $new_default |
          ($base_outbounds + [{
            type:"selector", tag:"PROXY",
            outbounds:$selector_members,
            default:(if ($old_default != null and ($selector_members | index($old_default)) != null)
                     then $old_default
                     elif ($new_default != null and ($selector_members | index($new_default)) != null)
                     then $new_default
                     else $selector_members[0]
                     end)
          }] | unique_by(.tag)) as $outbounds |
          ($outbounds | map(
            if ((.tag // "") | startswith("EGRESS-")) and (.domain_resolver? != null)
            then .domain_resolver.strategy = $new.dns.strategy
            else .
            end
          )) as $synced_outbounds |
          ($old.dns.servers // []) as $old_dns_servers |
          ($new.dns.servers // []) as $new_dns_servers |
          ([
            $old_dns_servers[] |
            select(
              ((.tag // "") != "upstream") and
              ((.tag // "") != "cloudflare") and
              ((.tag as $tag | ($new_dns_servers | map(.tag)) | index($tag)) == null)
            )
          ] + $new_dns_servers) as $dns_servers |
          ([
            ($old.route.rules // [])[] |
            select(
              # Remove the exact legacy global IPv4 reject generated by IPv6-only mode.
              # Preserve unrelated user rules, including richer custom reject rules.
              ((.ip_version? == 4) and (.action? == "reject") and
               ((keys - ["ip_version","action"]) | length == 0)) | not
            ) |
            select(
              ([.inbound // []] | flatten |
                any(. as $tag | $replace_inbound_tags | index($tag) != null)) | not
            )
          ] + ($new.route.rules // []) | unique_by(tojson)) as $route_rules |
          $old + {
            log: ($old.log // {}) + ($new.log // {}),
            dns: (($old.dns // {}) + ($new.dns // {}) + {servers:$dns_servers}),
            inbounds: $inbounds,
            outbounds: $synced_outbounds,
            route: (($old.route // {}) + ($new.route // {}) + {
              rules: $route_rules,
              final: "PROXY"
            })
          }
        ' "$CONFIG_FILE" "$config_tmp" > "$merged_tmp"; then
            rm -f "$config_tmp" "$merged_tmp"
            log_error "现有配置增量合并失败，保留当前生效配置"
            return 1
        fi
        mv -f "$merged_tmp" "$config_tmp" || { rm -f "$config_tmp" "$merged_tmp"; return 1; }
    fi

    # Reject malformed or internally inconsistent output before the atomic swap.
    if ! jq -e '
      (.inbounds // []) as $ins | (.outbounds // []) as $outs |
      ([ $ins[].tag ] | length == (unique | length)) and
      ([ $ins[].listen_port ] | length == (unique | length)) and
      ([ $outs[].tag ] | length == (unique | length)) and
      ([ $outs[] | select(.tag=="PROXY") | .outbounds[]? ] | all(. as $tag | ($outs | map(.tag) | index($tag)) != null)) and
      ([ $outs[] | select(.tag=="PROXY") | .default ] | all(. as $tag | ($outs | map(.tag) | index($tag)) != null)) and
      ([ (.route.rules // [])[] | .outbound? // empty ] | all(. as $tag | ($outs | map(.tag) | index($tag)) != null)) and
      (.dns.final == "upstream" or .dns.final == "cloudflare" or .dns.final == "quad9") and (.dns.strategy == "ipv6_only") and
      ((.dns.servers // []) | length >= 3) and
      ([.dns.servers[].tag] | index("upstream") != null and index("cloudflare") != null and index("quad9") != null) and
      all((.dns.servers // [])[];
        .type == "https" and
        .server_port == 443 and
        .path == "/dns-query" and
        (.server | type == "string" and test("^[0-9A-Fa-f:]+$") and contains(":")) and
        .tls.enabled == true and
        (.tls.server_name | type == "string" and length > 0) and
        .detour == "DNS-DIRECT"
      ) and
      ([ $outs[] | select(.tag=="DNS-DIRECT" and .type=="direct" and (.bind_interface|type=="string" and length>0)) ] | length == 1)
    ' "$config_tmp" >/dev/null; then
        rm -f "$config_tmp"
        log_error "合并后的配置存在重复标签、重复监听端口或悬空出站引用；未替换现有配置"
        return 1
    fi

    # Serialize config replacement with the DNS failover controller.
    local dns_lock_fd
    exec {dns_lock_fd}>"$CONFIG_DIR/.dns-failover.lock"
    flock -x "$dns_lock_fd" || { rm -f "$config_tmp"; return 1; }
    chmod 0640 "$config_tmp" || { flock -u "$dns_lock_fd"; exec {dns_lock_fd}>&-; rm -f "$config_tmp"; return 1; }
    chown nobody:"$(detect_group)" "$config_tmp" 2>/dev/null || true
    if ! mv -f "$config_tmp" "$CONFIG_FILE"; then
        flock -u "$dns_lock_fd"
        exec {dns_lock_fd}>&-
        rm -f "$config_tmp"
        return 1
    fi
    flock -u "$dns_lock_fd"
    exec {dns_lock_fd}>&-
    echo "Sing-box 配置文件已原子更新: $CONFIG_FILE"
}

# ==========================================
# 5. 配置导出模块
# ==========================================
generate_config_files() {
    local config_type="$1" start_port="$2" port_count="$3"
    local uuid="$4" ws_path="$5" proxy_user="$6" proxy_pass="$7"
    local timestamp share_dir share_file
    local vmess_links=()
    timestamp=$(date +%Y%m%d_%H%M%S)
    share_dir="$CONFIG_BASE_DIR/${config_type}_config_$timestamp"
    mkdir -p "$share_dir"/{json,clients,qrcodes,import}
    share_file="$share_dir/${config_type}_config.txt"

    local user_uri="" pass_uri=""
    if [[ -n "$proxy_user" ]]; then
        user_uri=$(jq -nr --arg value "$proxy_user" '$value | @uri')
        pass_uri=$(jq -nr --arg value "$proxy_pass" '$value | @uri')
    fi

    local v2rayn_file="$share_dir/clients/v2rayN_import.txt"
    local shadowrocket_file="$share_dir/clients/Shadowrocket_import.txt"
    local v2rayn_http_file="$share_dir/clients/v2rayN_HTTP_manual.txt"
    local import_file="$share_dir/import/import_links.txt"
    : > "$v2rayn_file"
    : > "$shadowrocket_file"
    : > "$import_file"

    {
        echo "=== Sing-box ${config_type^^} 配置信息 ==="
        echo "生成时间: $(date)"
        echo "协议类型: $config_type"
        echo "起始端口: $start_port"
        echo "结束端口: $((start_port + port_count - 1))"
        echo "对外连接服务器 IPv4: $PUBLIC_IPV4"
        echo "出站策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)"
        echo
    } > "$share_file"

    # VMess links are generated in one jq process rather than one process
    # per port; keep the export loop focused on writing the client files.
    if [[ "$config_type" == "vmess" ]]; then
        mapfile -t vmess_links < <(
            jq -nr --arg uuid "$uuid" --arg host "$PUBLIC_IPV4" --arg path "$ws_path" \
                --argjson start "$start_port" --argjson count "$port_count" \
                'range(0; $count) as $i |
                 {v:"2",ps:("Sing-box-IPv6-"+(($start+$i)|tostring)),add:$host,
                  port:(($start+$i)|tostring),id:$uuid,aid:"0",scy:"auto",
                  net:"ws",type:"none",host:"",path:$path,tls:""} |
                 @base64 | "vmess://"+.'
        )
        if (( ${#vmess_links[@]} != port_count )); then
            log_error "VMess 批量分享链接生成数量不正确"
            return 1
        fi
    fi

    if [[ "$config_type" == "http" ]]; then
        {
            echo "v2rayN 不提供通用 HTTP 分享链接导入；请在 v2rayN 中选择“添加 [HTTP]”并按下列信息逐个添加。"
            echo
            echo "服务器地址: $PUBLIC_IPV4"
            echo "认证用户名: ${proxy_user:-（无认证）}"
            echo "认证密码: ${proxy_user:+$proxy_pass}"
            echo "端口范围: $start_port-$((start_port + port_count - 1))"
            echo
            echo "端口清单:"
        } > "$v2rayn_http_file"
    fi

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i)) link=""
        local remarks="Sing-box-IPv6-$port"
        {
            echo "=== 配置 $((i + 1)) ==="
            echo "服务器: $PUBLIC_IPV4"
            echo "端口: $port"
            echo "出口IPv6: ${EGRESS_ADDRS[i]:-未提供}"
        } >> "$share_file"

        case "$config_type" in
            vmess)
                echo "协议: VMess + WebSocket" >> "$share_file"
                echo "UUID: $uuid" >> "$share_file"
                echo "WebSocket路径: $ws_path" >> "$share_file"
                link="${vmess_links[i]}"
                printf '%s\n' "$link" >> "$v2rayn_file"
                printf '%s\n' "$link" >> "$shadowrocket_file"
                ;;
            socks)
                if [[ -n "$proxy_user" ]]; then
                    echo "协议: SOCKS5（带认证）" >> "$share_file"
                    echo "用户名: $proxy_user" >> "$share_file"
                    echo "密码: $proxy_pass" >> "$share_file"
                    link="socks5://$user_uri:$pass_uri@$PUBLIC_IPV4:$port#$remarks"
                else
                    echo "协议: SOCKS5（无认证）" >> "$share_file"
                    link="socks5://$PUBLIC_IPV4:$port#$remarks"
                fi
                printf '%s\n' "$link" >> "$v2rayn_file"
                printf '%s\n' "$link" >> "$shadowrocket_file"
                ;;
            http)
                if [[ -n "$proxy_user" ]]; then
                    echo "协议: HTTP代理（带认证）" >> "$share_file"
                    echo "用户名: $proxy_user" >> "$share_file"
                    echo "密码: $proxy_pass" >> "$share_file"
                    link="http://$user_uri:$pass_uri@$PUBLIC_IPV4:$port#$remarks"
                else
                    echo "协议: HTTP代理（无认证）" >> "$share_file"
                    link="http://$PUBLIC_IPV4:$port#$remarks"
                fi
                printf '%s\n' "$link" >> "$shadowrocket_file"
                {
                    printf '端口: %s\n' "$port"
                    printf '类型: HTTP\n'
                    printf '服务器: %s\n' "$PUBLIC_IPV4"
                    printf '认证: %s\n' "${proxy_user:+启用}"
                    if [[ -n "$proxy_user" ]]; then
                        printf '用户名: %s\n密码: %s\n' "$proxy_user" "$proxy_pass"
                    else
                        printf '认证: 未启用\n'
                    fi
                    echo
                } >> "$v2rayn_http_file"
                ;;
        esac

        printf '%s\n' "$link" >> "$import_file"
        {
            echo "分享链接: $link"
            echo
        } >> "$share_file"

        if command -v qrencode >/dev/null 2>&1 && [[ -n "$link" ]]; then
            qrencode -s 6 -l H -o "$share_dir/qrcodes/${config_type}_$port.png" "$link"
        fi
    done

    jq -n --arg protocol "$config_type" --arg timestamp "$(date -Iseconds)" \
        --arg outbound "$OUTBOUND_IP_VERSION" --arg egress_dev "$EGRESS_DEV" \
        --argjson ipv4_disabled "$OUTBOUND_IPV4_DISABLED" \
        --argjson start_port "$start_port" --argjson count "$port_count" \
        '{protocol:$protocol,timestamp:$timestamp,outbound_ip_version:$outbound,ipv4_outbound_disabled:$ipv4_disabled,egress_dev:$egress_dev,servers:[{port:$start_port,count:$count}]}' \
        > "$share_dir/json/metadata.json"

    echo -e "\\033[32m=== 客户端配置文件已生成 ===\\033[0m"
    echo "所有文件已保存至: $share_dir"
    echo "  - v2rayN 批量导入: $v2rayn_file"
    echo "  - Shadowrocket 批量导入: $shadowrocket_file"
    [[ "$config_type" != http ]] || echo "  - v2rayN HTTP 手动添加清单: $v2rayn_http_file"
    echo "  - 通用分享链接: $import_file"
    echo "  - 二维码目录: $share_dir/qrcodes/"
}

# Restore the last known-good config through a same-directory atomic rename.
restore_config_backup() {
    local backup="${1:-}" restore_tmp
    if [[ -n "$backup" && -f "$backup" ]]; then
        restore_tmp=$(mktemp "$CONFIG_DIR/.config-restore.XXXXXX") || return 1
        if ! cp -p "$backup" "$restore_tmp" || ! mv -f "$restore_tmp" "$CONFIG_FILE"; then
            rm -f "$restore_tmp"
            log_error "旧配置原子恢复失败：$CONFIG_FILE"
            return 1
        fi
        return 0
    fi
    rm -f "$CONFIG_FILE"
}

# ==========================================
# 6. 主配置逻辑
# ==========================================
config_singbox() {
    local config_type="$1"
    local PORT_COUNT=1
    local START_PORT=""
    local UUID=""
    local WS_PATH=""
    local PROXY_USER=""
    local PROXY_PASS=""
    local ENABLE_AUTH="" DEFAULT_PASS="" input_pass=""

    read -r -p "起始端口 (默认 $DEFAULT_START_PORT): " START_PORT
    START_PORT=${START_PORT:-$DEFAULT_START_PORT}
    read -r -p "生成端口数量 (默认 1): " PORT_COUNT
    PORT_COUNT=${PORT_COUNT:-1}

    if ! validate_port_range "$START_PORT" "$PORT_COUNT"; then
        log_error "端口范围无效"
        return 1
    fi
    check_port_conflicts "$START_PORT" "$PORT_COUNT" || return 1

    if [ "$config_type" == "vmess" ]; then
        read -r -p "UUID (默认随机): " UUID
        UUID=${UUID:-$DEFAULT_UUID}
        read -r -p "WebSocket 路径 (默认 $DEFAULT_WS_PATH): " WS_PATH
        WS_PATH=${WS_PATH:-$DEFAULT_WS_PATH}
        WS_PATH="/${WS_PATH#/}"
    fi

    if [ "$config_type" == "socks" ] || [ "$config_type" == "http" ]; then
        read -r -p "启用认证? (Y/n): " ENABLE_AUTH
        ENABLE_AUTH=${ENABLE_AUTH:-y}
        if [[ $ENABLE_AUTH =~ ^[Yy]$ ]]; then
            read -r -p "用户名 (默认: singbox-Nadmin): " PROXY_USER
            PROXY_USER=${PROXY_USER:-singbox-Nadmin}
            DEFAULT_PASS=$(openssl rand -base64 12 | tr -d '=+/' | cut -c1-16)
            read -r -p "密码 (默认: $DEFAULT_PASS): " input_pass
            PROXY_PASS=${input_pass:-$DEFAULT_PASS}
        fi
    fi

    # 先检测出口并分配地址（端口与出口一一对应）
    prepare_egress "$START_PORT" "$PORT_COUNT" || return 1

    generate_singbox_config "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS" || return 1

    echo -e "\n测试配置..."
    if ! "$BIN_PATH" check -c "$CONFIG_FILE"; then
        log_error "配置校验失败，恢复上一次有效配置"
        restore_config_backup "$CONFIG_BACKUP_FILE" || log_error "旧配置恢复失败，请勿再次生成配置";
        return 1
    fi

    write_service_unit
    if ! systemctl restart singbox-N.service; then
        log_error "Sing-box 重启失败，恢复上一次有效配置"
        if restore_config_backup "$CONFIG_BACKUP_FILE"; then
            systemctl restart singbox-N.service || log_error "旧配置恢复后服务仍未启动，请检查 systemd 日志"
        else
            log_error "旧配置恢复失败，请勿再次生成配置"
        fi
        return 1
    fi
    # systemd 在进程刚启动时可能短暂显示 active，随后才因 DNS/transport 初始化失败退出。
    # 要求主进程连续稳定运行 5 秒，避免把短暂 active 误报为成功。
    local stable_pid="" current_pid="" stable_seconds=0
    for ((i=0; i<10; i++)); do
        if systemctl is-active --quiet singbox-N.service; then
            current_pid=$(systemctl show -p MainPID --value singbox-N.service 2>/dev/null || true)
            if [[ "$current_pid" =~ ^[1-9][0-9]*$ ]]; then
                if [[ "$current_pid" == "$stable_pid" ]]; then
                    ((stable_seconds+=1))
                else
                    stable_pid="$current_pid"
                    stable_seconds=1
                fi
                (( stable_seconds >= 5 )) && break
            else
                stable_pid=""
                stable_seconds=0
            fi
        else
            stable_pid=""
            stable_seconds=0
        fi
        sleep 1
    done
    if (( stable_seconds < 5 )) || ! systemctl is-active --quiet singbox-N.service; then
        log_error "Sing-box 未能连续稳定运行 5 秒，恢复上一次有效配置"
        journalctl -u singbox-N.service -n 20 --no-pager -o cat >&2 || true
        if [[ -n "$CONFIG_BACKUP_FILE" && -f "$CONFIG_BACKUP_FILE" ]]; then
            cp -p "$CONFIG_BACKUP_FILE" "$CONFIG_FILE"
            systemctl restart singbox-N.service || log_error "旧配置恢复后服务仍未启动，请检查 systemd 日志"
        else
            rm -f "$CONFIG_FILE"
        fi
        return 1
    fi
    echo -e "\033[32mSing-box 服务启动成功\033[0m"

    generate_config_files "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS"

    echo -e "\n\033[32m=== 配置已生效 ===\033[0m"
    echo "出站策略: $OUTBOUND_IP_VERSION - $OUTBOUND_DESC"
    echo "出口绑定: 每个端口使用独立的 IPv6 出口地址（见上方分配表）"
    echo -e "\033[33m提示：如果手机连不上，请检查小火箭里是否关闭了「多路复用 (Mux)」，并确认 TLS 已关闭、传输方式为 WebSocket。\033[0m"
}

# ==========================================
# 7. 连接统计与系统管理
# ==========================================
stats_ips() {
    echo -e "\n\033[34m=== Sing-box 连接统计功能 ===\033[0m"
    if [[ ! -f "$LOG_FILE" ]]; then echo "错误：日志文件 $LOG_FILE 不存在" >&2; return 1; fi
    local recent
    recent=$(tail -n 1000 "$LOG_FILE" | grep -oE 'inbound connection from (\[[0-9a-fA-F:]+\]|[0-9.]+):[0-9]+' | awk '{print $4}' | sed -E 's/^\[|\](:[0-9]+)$//g' | sort | uniq -c | sort -nr | head -n 20 || true)
    echo -e "\033[36m最近1000行日志中的客户端 IP（TOP20）:\033[0m"
    [[ -n "$recent" ]] && printf '%s\n' "$recent" || echo "暂无可统计的入站连接记录"
    echo -e "\n\033[36m历史连接 IP（TOP20）:\033[0m"
    grep -oE 'inbound connection from (\[[0-9a-fA-F:]+\]|[0-9.]+):[0-9]+' "$LOG_FILE" | awk '{print $4}' | sed -E 's/^\[|\](:[0-9]+)$//g' | sort | uniq -c | sort -nr | head -n 20 || true
}

list_configs() {
    echo -e "\n\033[34m=== 现有配置文件 ===\033[0m"
    if [ -d "$CONFIG_BASE_DIR" ]; then
        find "$CONFIG_BASE_DIR" -name "*.txt" -type f | while read -r file; do
            echo "文件: $file"
            echo "生成时间: $(grep "生成时间:" "$file" | head -1 | cut -d: -f2-)"
            echo "协议类型: $(grep "协议类型:" "$file" | head -1 | cut -d: -f2-)"
            echo "目录: $(dirname "$file")"
            echo "---"
        done
    else
        echo "未找到任何配置文件"
    fi
}

show_egress() {
    echo -e "\n\033[34m=== 出口绑定状态 ===\033[0m"
    if [[ ! -f "$EGRESS_SCRIPT" ]]; then
        echo "未找到出口策略脚本，请先生成配置。"
        return 0
    fi
    echo "--- 策略路由规则 ---"
    ip -6 rule show | grep -E "fwmark" || echo "（无）"
    echo "--- 出口路由 ---"
    grep -oE 'table [0-9]+' "$EGRESS_SCRIPT" | awk '{print $2}' | sort -u | while read -r t; do
        echo "[table $t]"
        ip -6 route show table "$t"
    done
}

install_bbr() {
    echo "配置内核原生 BBR（不下载或执行第三方远程脚本）..."
    require_command sysctl || return 1
    local available
    available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
    if ! grep -qw bbr <<< "$available"; then
        log_error "当前内核未提供 BBR；请升级/更换支持 BBR 的内核后重试"
        return 1
    fi
    mkdir -p /etc/sysctl.d
    cat > /etc/sysctl.d/99-singbox-N-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    sysctl --system >/dev/null || {
        rm -f /etc/sysctl.d/99-singbox-N-bbr.conf
        log_error "应用 BBR sysctl 配置失败"
        return 1
    }
    echo "BBR 已启用（内核支持时立即生效），无需运行第三方脚本。"
}

check_bbr_status() {
    echo -e "\n\033[34m=== BBR 状态检查 ===\033[0m"
    local CURRENT_CC CURRENT_QDISC
    CURRENT_CC=$(sysctl net.ipv4.tcp_congestion_control 2>/dev/null | awk '{print $3}')
    if [ "$CURRENT_CC" = "bbr" ]; then
        echo -e "\033[32m✓ BBR 已启用\033[0m"
    else
        echo -e "\033[31m✗ BBR 未启用\033[0m"
        echo "当前拥塞控制算法: $CURRENT_CC"
    fi
    if lsmod | grep -q bbr; then
        echo -e "\033[32m✓ BBR 模块已加载\033[0m"
    else
        echo -e "\033[31m✗ BBR 模块未加载\033[0m"
    fi
    CURRENT_QDISC=$(sysctl net.core.default_qdisc 2>/dev/null | awk '{print $3}')
    echo "当前队列规则: $CURRENT_QDISC"
}

reinstall_singbox() {
    echo "=== 一键重装 Sing-box ==="
    local keep=""
    read -r -p "是否保留现有配置? (y/N): " keep
    systemctl stop singbox-N.service 2>/dev/null || true
    rm -f "$BIN_PATH"
    if [[ ! "$keep" =~ ^[Yy]$ ]]; then
        rm -rf "$CONFIG_DIR" "$LOG_DIR"
    fi
    install_singbox || return 1
    if [[ -f "$CONFIG_FILE" ]]; then
        systemctl restart singbox-N.service
        echo "服务已重启，使用原配置。"
    else
        echo "重装完成，请重新运行脚本生成配置。"
    fi
}

uninstall_singbox() {
    echo "=== 一键完全卸载 Sing-box ==="
    local confirm=""
    read -r -p "确认完全卸载? 输入 yes 继续: " confirm
    [[ "$confirm" == "yes" ]] || return 1

    cleanup_egress
    systemctl disable --now singbox-N-dns-failover.timer 2>/dev/null || true
    rm -f /etc/systemd/system/singbox-N-dns-failover.timer /etc/systemd/system/singbox-N-dns-failover.service /usr/local/sbin/singbox-N-dns-failover.py /var/lib/singbox-N/dns-failover-state.json
    systemctl daemon-reload
    systemctl stop singbox-N.service 2>/dev/null || true
    systemctl disable singbox-N.service 2>/dev/null || true
    rm -f "$SERVICE_FILE" "$LOGROTATE_FILE"
    systemctl daemon-reload
    rm -f "$BIN_PATH"
    rm -rf "$CONFIG_DIR" "$LOG_DIR"
    rm -rf "$CONFIG_BASE_DIR"
    echo "卸载完成。"
}

# ==========================================
# 8. 主函数
# ==========================================
main() {
    require_root || exit 1
    set_outbound_policy

    case "${1:-}" in
        "--version") echo "$SCRIPT_VERSION"; exit 0 ;;
        "reinstall") reinstall_singbox; exit 0 ;;
        "upgrade") upgrade_singbox "${2:-$SINGBOX_DEFAULT_VERSION}"; exit $? ;;
        "uninstall") uninstall_singbox; exit 0 ;;
        "stats") stats_ips; exit 0 ;;
        "list") list_configs; exit 0 ;;
        "egress") show_egress; exit 0 ;;
        "bbr") install_bbr; exit 0 ;;
        "bbr-status") check_bbr_status; exit 0 ;;
    esac

    echo -e "\033[36m=== Sing-box 服务端配置脚本 v${SCRIPT_VERSION} ===\033[0m"
    echo "功能: Sing-box 默认版本 $SINGBOX_DEFAULT_VERSION；出站策略 $OUTBOUND_IP_VERSION（$OUTBOUND_DESC）+ 每端口独立 IPv6 出口 + 配置导出至 $CONFIG_BASE_DIR"

    if [[ ! -x "$BIN_PATH" ]]; then
        echo "未检测到 Sing-box，正在安装..."
        install_singbox
    fi
    # Ensure existing installations also receive the DNS health-check timer.
    write_dns_failover_controller

    local config_type=""
    if [ $# -ge 1 ]; then
        config_type="$1"
    else
        echo ""
        echo "请选择操作:"
        echo "1) 配置 VMess + WS"
        echo "2) 配置 SOCKS5"
        echo "3) 配置 HTTP"
        echo "4) 安装 BBR 加速"
        echo "5) 检查 BBR 状态"
        echo "6) 连接统计"
        echo "7) 列出历史配置文件"
        echo "8) 一键重装 Sing-box"
        echo "9) 一键完全卸载 Sing-box"
        echo "10) 查看出口绑定状态"
        echo "11) 手动升级 Sing-box 版本（默认 v1.14.10）"
        echo "0) 退出"
        read -r -p "选择 [0-11]: " choice
        case $choice in
            0) echo "已退出。"; exit 0 ;;
            1) config_type="vmess" ;;
            2) config_type="socks" ;;
            3) config_type="http" ;;
            4) install_bbr; exit 0 ;;
            5) check_bbr_status; exit 0 ;;
            6) stats_ips; exit 0 ;;
            7) list_configs; exit 0 ;;
            8) reinstall_singbox; exit 0 ;;
            9) uninstall_singbox; exit 0 ;;
            10) show_egress; exit 0 ;;
            11) local target_version; read -r -p "请输入目标版本 [默认 v1.14.10]: " target_version; upgrade_singbox "${target_version:-$SINGBOX_DEFAULT_VERSION}"; exit $? ;;
            *) exit 1 ;;
        esac
    fi

    # Only configuration actions need a public IPv4; upgrade and maintenance
    # menu actions must not prompt for unrelated network configuration.
    interactive_select_public_ipv4

    case $config_type in
        vmess|socks|http) config_singbox "$config_type" ;;
        *) echo "不支持的协议"; exit 1 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
