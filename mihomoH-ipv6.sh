#!/usr/bin/env bash

# Restrict permissions for generated credentials, configs, and exports.
umask 077
# Mihomo Server Configuration Utility
# Version: 3.2.3
# Features: Auto-install Mihomo, Export configs, IPv6-only/IPv6-prefer outbound,
#           Per-port IPv6 egress binding (policy routing), Stats, BBR.
#
# 环境变量（可选）：
#   OUTBOUND_IP_VERSION  出站策略：ipv6（仅 IPv6，默认）| ipv6-prefer（优先 IPv6）
#   LOG_LEVEL            日志级别：info（默认）| debug | warning | error
#   PUBLIC_IPV4_OVERRIDE 指定对外连接的公网 IPv4
#   EGRESS_IPV6          手动指定出口 IPv6 列表（逗号分隔），不设置则自动检测
#
# 出口绑定原理：
#   每个端口对应一个 fwmark 与一张路由表；路由表的 default 路由通过 "src" 指定
#   该端口使用的出口 IPv6 地址。mihomo 的 direct 出站通过 routing-mark 打标记，
#   从而让该端口的流量走对应的源地址。端口与地址按顺序轮询分配。

SCRIPT_VERSION="3.2.3"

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
    (( start >= 1 && start <= 65535 && count >= 1 && count <= 1000 )) || return 1
    (( start + count - 1 <= 65535 ))
}

validate_uuid() {
    [[ "${1:-}" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]]
}

validate_ws_path() {
    local value="${1:-}"
    [[ "$value" =~ ^/[A-Za-z0-9._~/%-]*$ && ${#value} -le 1024 ]]
}

validate_proxy_credential() {
    local value="${1:-}" label="${2:-凭证}"
    [[ -n "$value" && ${#value} -le 128 ]] || {
        log_error "$label 长度必须为 1–128 个字符"
        return 1
    }
    [[ "$value" != *
DEFAULT_START_PORT=21080
DEFAULT_WS_PATH="/ws"
DEFAULT_UUID=$(cat /proc/sys/kernel/random/uuid)
PUBLIC_IPV4=""
CONFIG_DIR="/etc/mihomo"
CONFIG_FILE="$CONFIG_DIR/config.yaml"
LOG_DIR="/var/log/mihomo"
LOG_FILE="$LOG_DIR/mihomo.log"
BIN_PATH="/usr/local/bin/mihomo"
SERVICE_FILE="/etc/systemd/system/mihomo.service"
CONFIG_BASE_DIR="/root/mihomo"
MIHOMO_FALLBACK_VERSION="v1.19.33"

# 出站策略相关变量，由 set_outbound_policy 设置
OUTBOUND_IP_VERSION=""
OUTBOUND_DESC=""
OUTBOUND_IPV4_DISABLED="false"
DNS_SERVERS=()
LOG_LEVEL=""

# 出口绑定相关变量
EGRESS_MARK_BASE=4096          # fwmark 与路由表编号从这里开始，每个端口 +1
EGRESS_PRIORITY_BASE=1000      # ip rule 优先级从这里开始，每个端口 +1
EGRESS_SCRIPT="/usr/local/sbin/mihomo-egress.sh"
EGRESS_SERVICE="/etc/systemd/system/mihomo-egress.service"
EGRESS_STATE_DIR="/var/lib/mihomo"
EGRESS_STATE_FILE="$EGRESS_STATE_DIR/egress.resources"
EGRESS_DEV=""
EGRESS_GW=""
EGRESS_ADDRS=()

# ==========================================
# 0. 出站策略与日志级别
# ==========================================
set_outbound_policy() {
    OUTBOUND_IP_VERSION="${OUTBOUND_IP_VERSION:-ipv6}"
    case "$OUTBOUND_IP_VERSION" in
        ipv6)
            OUTBOUND_DESC="仅使用 IPv6（IPv4 目标站点不可达）"
            OUTBOUND_IPV4_DISABLED="true"
            DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111")
            ;;
        ipv6-prefer)
            OUTBOUND_DESC="优先使用 IPv6（兼容 IPv4 网站）"
            OUTBOUND_IPV4_DISABLED="false"
            DNS_SERVERS=("8.8.8.8" "1.1.1.1")
            ;;
        *)
            log_error "无效的 OUTBOUND_IP_VERSION: $OUTBOUND_IP_VERSION（可选值：ipv6 | ipv6-prefer）"
            exit 1
            ;;
    esac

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
    require_command ip || return 1
    line=$(ip -6 route show default 2>/dev/null | awk 'NR==1 {print; exit}')
    [[ -n "$line" ]] || return 1
    EGRESS_GW=$(awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$line")
    EGRESS_DEV=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$line")
    [[ -n "$EGRESS_DEV" ]] || return 1
    ip link show dev "$EGRESS_DEV" >/dev/null 2>&1 || {
        log_error "默认 IPv6 路由引用了不存在的接口: $EGRESS_DEV"
        return 1
    }
}

# 收集候选出口地址：手动指定优先；否则取出口网卡上的全局单播 IPv6（2000::/3），
# 排除 deprecated / tentative / temporary（隐私扩展临时地址）
collect_egress_candidates() {
    local available requested
    available=$(ip -o -6 addr show dev "$EGRESS_DEV" scope global 2>/dev/null | awk '
        $0 ~ /deprecated|tentative|temporary/ { next }
        {
            split($4, a, "/")
            addr = tolower(a[1])
            if (addr ~ /^[23][0-9a-f]*:/ && !seen[addr]++) print addr
        }')
    [[ -n "$available" ]] || return 0

    if [[ -n "${EGRESS_IPV6:-}" ]]; then
        while IFS= read -r requested; do
            [[ -n "$requested" ]] || continue
            if grep -qxF "$requested" <<< "$available"; then
                printf '%s\n' "$requested"
            else
                log_warn "手动出口地址 $requested 不是接口 $EGRESS_DEV 上可用的全局 IPv6 地址，已忽略"
            fi
        done < <(tr ',' '\n' <<< "$EGRESS_IPV6" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]' | awk 'NF && !seen[$0]++')
        return 0
    fi
    printf '%s\n' "$available"
}

# 写入出口策略路由脚本：每个端口一个 fwmark、一张路由表、一条带 src 的 default 路由
egress_state_has() {
    local field="$1" value="$2"
    [[ -r "$EGRESS_STATE_FILE" ]] || return 1
    awk -v field="$field" -v value="$value" '
        NF == 3 && $field == value { found=1 }
        END { exit(found ? 0 : 1) }
    ' "$EGRESS_STATE_FILE"
}

check_egress_resource_conflicts() {
    local count="$1" i mark mark_hex prio table rules routes
    if [[ -r "$EGRESS_STATE_FILE" ]] && awk -v base="$EGRESS_MARK_BASE" -v count="$count" '$1 < base || $1 >= base + count {stale=1} END {exit(stale ? 0 : 1)}' "$EGRESS_STATE_FILE"; then
        log_error "现有出口资源数量大于本次配置；请先执行安全卸载清理旧出口规则，再重新配置，避免遗留路由"
        return 1
    fi
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        printf -v mark_hex '%x' "$mark"
        prio=$((EGRESS_PRIORITY_BASE + i))
        table=$mark
        rules=$(ip -6 rule show 2>/dev/null || true)
        routes=$(ip -6 route show table "$table" 2>/dev/null || true)
        if awk -v p="$prio" '$1 ~ /^[0-9]+:$/ {sub(/:$/, "", $1); if ($1 == p) found=1} END {exit(found ? 0 : 1)}' <<< "$rules" && ! egress_state_has 2 "$prio"; then
            log_error "IPv6 rule priority $prio 已被其他程序占用，拒绝覆盖"
            return 1
        fi
        if grep -Eq "fwmark (0x0*${mark_hex}(/[[:xdigit:]x]+)?|${mark})([[:space:]]|$)" <<< "$rules" && ! egress_state_has 1 "$mark"; then
            log_error "fwmark $mark 已被其他程序使用，拒绝覆盖"
            return 1
        fi
        if [[ -n "$routes" ]] && ! egress_state_has 3 "$table"; then
            log_error "IPv6 路由表 $table 已有路由且不属于本脚本，拒绝清空"
            return 1
        fi
    done
}

write_egress_state() {
    local count="$1" i mark prio tmp
    install -d -m 0700 "$EGRESS_STATE_DIR" || return 1
    tmp=$(mktemp "$EGRESS_STATE_DIR/.egress.resources.XXXXXX") || return 1
    chmod 0600 "$tmp"
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        prio=$((EGRESS_PRIORITY_BASE + i))
        printf '%s %s %s\n' "$mark" "$prio" "$mark" >> "$tmp"
    done
    mv -f -- "$tmp" "$EGRESS_STATE_FILE"
    chmod 0600 "$EGRESS_STATE_FILE"
}

write_egress_script() {
    local count="$1"
    local i mark prio addr gw_part=""
    [[ -n "$EGRESS_GW" ]] && gw_part="via $EGRESS_GW "

    install -d -m 0755 "$(dirname "$EGRESS_SCRIPT")" || return 1
    {
        echo "#!/usr/bin/env bash"
        echo "set -euo pipefail"
        echo "# 由 Xraysocks 脚本自动生成，请勿手动修改。生成时间: $(date -Iseconds)"
        echo "# 每个端口：fwmark -> 路由表 -> default 路由（src 指定出口 IPv6）"
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            prio=$((EGRESS_PRIORITY_BASE + i))
            addr=${EGRESS_ADDRS[i]}
            echo "ip -6 rule del fwmark $mark table $mark priority $prio 2>/dev/null || true"
            echo "ip -6 route flush table $mark 2>/dev/null || true"
            echo "ip -6 route replace default ${gw_part}dev $EGRESS_DEV src $addr table $mark"
            echo "ip -6 rule add fwmark $mark table $mark priority $prio"
        done
    } > "$EGRESS_SCRIPT"
    chmod 0755 "$EGRESS_SCRIPT"
}

write_egress_service() {
    cat <<EOF > "$EGRESS_SERVICE"
[Unit]
Description=Mihomo IPv6 egress policy routing
After=network-online.target
Wants=network-online.target
Before=mihomo.service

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
    local start="$1" count="$2"
    local candidates=() valid=() a i

    validate_port_range "$start" "$count" || {
        log_error "出口绑定端口范围无效"
        return 1
    }
    require_command ip || return 1
    require_command systemctl || return 1
    if ! detect_egress_dev_gw; then
        log_error "未找到有效的 IPv6 默认路由，无法配置出口绑定"
        return 1
    fi

    mapfile -t candidates < <(collect_egress_candidates)
    for a in "${candidates[@]}"; do
        [[ -n "$a" ]] && valid+=("$a")
    done
    if (( ${#valid[@]} == 0 )); then
        log_error "接口 $EGRESS_DEV 上没有可用的全局 IPv6 出口地址"
        return 1
    fi

    EGRESS_ADDRS=()
    for ((i=0; i<count; i++)); do
        EGRESS_ADDRS[i]="${valid[$(( i % ${#valid[@]} ))]}"
    done
    check_egress_resource_conflicts "$count" || return 1

    echo ""
    echo "=== 出口 IPv6 分配 ==="
    echo "出口接口: $EGRESS_DEV    网关: ${EGRESS_GW:-（on-link 直连）}"
    echo "可用出口地址数: ${#valid[@]}"
    for ((i=0; i<count; i++)); do
        echo "  端口 $((start + i)) -> 出口 ${EGRESS_ADDRS[i]}"
    done
    if (( count > ${#valid[@]} )); then
        log_warn "端口数 ($count) 多于可用出口地址数 (${#valid[@]})，部分端口将共享出口地址"
    fi

    write_egress_script "$count" || return 1
    write_egress_service
    write_egress_state "$count" || return 1
    systemctl daemon-reload
    systemctl enable mihomo-egress.service >/dev/null 2>&1 || true
    if ! systemctl restart mihomo-egress.service; then
        log_error "出口策略路由应用失败；资源清单已保留以便安全清理，请检查 journalctl -u mihomo-egress"
        return 1
    fi
    echo "出口策略路由已生效"
}

# 清理出口策略路由（卸载时使用）
cleanup_egress() {
    local mark prio table
    if [[ -r "$EGRESS_STATE_FILE" ]]; then
        while read -r mark prio table; do
            [[ "$mark" =~ ^[0-9]+$ && "$prio" =~ ^[0-9]+$ && "$table" =~ ^[0-9]+$ ]] || {
                log_warn "出口资源清单格式异常，停止清理以避免误删系统路由"
                return 1
            }
            ip -6 rule del fwmark "$mark" table "$table" priority "$prio" 2>/dev/null || true
            ip -6 route flush table "$table" 2>/dev/null || true
        done < "$EGRESS_STATE_FILE"
        rm -f -- "$EGRESS_STATE_FILE"
    else
        log_warn "未找到本脚本的出口资源清单；不会按编号范围删除任何系统策略路由"
    fi
    systemctl stop mihomo-egress.service 2>/dev/null || true
    systemctl disable mihomo-egress.service 2>/dev/null || true
    rm -f -- "$EGRESS_SERVICE" "$EGRESS_SCRIPT"
    systemctl daemon-reload
}

# ==========================================
# 3. 环境与安装
# ==========================================
check_port_conflicts() {
    local start="${1:-}" count="${2:-}" i port line local_addr
    if ! command -v ss >/dev/null 2>&1; then return 0; fi
    for ((i=0; i<count; i++)); do
        port=$((start+i))
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            local_addr=$(awk '{print $5}' <<< "$line")
            [[ "$local_addr" == *":$port" ]] || continue
            if [[ "$line" != *'"mihomo"'* ]]; then
                log_error "端口 $port 已被其他进程占用：$line"
                return 1
            fi
        done < <(ss -H -lntup 2>/dev/null || true)
    done
}

# 写入 mihomo 服务单元。CAP_NET_ADMIN 用于 routing-mark（SO_MARK）；非 root 运行时必须授予
write_service_unit() {
    cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=Mihomo Daemon
After=network-online.target mihomo-egress.service
Wants=network-online.target mihomo-egress.service

[Service]
Type=simple
User=nobody
Group=$(detect_group)
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=$BIN_PATH -d $CONFIG_DIR
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

install_mihomo() {
    echo "安装最新版 Mihomo (Clash Meta)..."

    # 先安装依赖，再检查命令是否存在
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y unzip jq wget curl qrencode openssl iproute2
    elif command -v yum >/dev/null 2>&1; then
        yum install -y unzip jq wget curl qrencode openssl iproute
    fi

    require_command curl || exit 1
    require_command jq || exit 1
    require_command gunzip || exit 1
    require_command ip || exit 1

    local arch
    arch=$(uname -m)
    local download_arch=""
    if [[ "$arch" == "x86_64" ]]; then download_arch="amd64"
    elif [[ "$arch" == "aarch64" ]]; then download_arch="arm64"
    else log_error "不支持的架构: $arch"; exit 1; fi

    echo "正在获取 Mihomo 最新版本..."
    local latest_version
    latest_version=$(curl -fsS --max-time 10 https://api.github.com/repos/MetaCubeX/mihomo/releases/latest 2>/dev/null | jq -r .tag_name 2>/dev/null || true)
    if [[ -z "$latest_version" || "$latest_version" == "null" ]]; then
        log_warn "无法获取最新版本，使用回退版本 $MIHOMO_FALLBACK_VERSION"
        latest_version="$MIHOMO_FALLBACK_VERSION"
    fi

    local download_url="https://github.com/MetaCubeX/mihomo/releases/download/${latest_version}/mihomo-linux-${download_arch}-${latest_version}.gz"
    echo "下载 Mihomo: $download_url"

    if ! curl -fsSL -o /tmp/mihomo.gz "$download_url"; then
        log_error "Mihomo 下载失败"
        exit 1
    fi

    gunzip -f /tmp/mihomo.gz && mv /tmp/mihomo "$BIN_PATH" && chmod +x "$BIN_PATH" && rm -f /tmp/mihomo*

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR" "$LOG_DIR"
    touch "$LOG_FILE"
    chown nobody:"$(detect_group)" "$LOG_FILE" 2>/dev/null || true
    chmod 0640 "$LOG_FILE"

    write_service_unit
    systemctl enable mihomo.service
    echo "Mihomo 安装完成."
}

# ==========================================
# 4. 配置生成
# ==========================================
generate_mihomo_config() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="${4:-}"
    local ws_path="${5:-}"
    local proxy_user="${6:-}"
    local proxy_pass="${7:-}"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i uuid_yaml="" ws_path_yaml="" proxy_user_yaml="" proxy_pass_yaml=""

    case "$config_type" in vmess|socks|http) ;; *) log_error "不支持的代理协议"; return 1 ;; esac
    validate_port_range "$start_port" "$port_count" || return 1
    if [[ "$config_type" == "vmess" ]]; then
        validate_uuid "$uuid" || { log_error "VMess UUID 格式无效"; return 1; }
        validate_ws_path "$ws_path" || { log_error "WebSocket 路径格式无效，仅允许以 / 开头的安全 ASCII 路径"; return 1; }
        uuid_yaml=$(yaml_quote "$uuid") || return 1
        ws_path_yaml=$(yaml_quote "$ws_path") || return 1
    fi
    if [[ -n "$proxy_user" || -n "$proxy_pass" ]]; then
        validate_proxy_credential "$proxy_user" "代理用户名" || return 1
        validate_proxy_credential "$proxy_pass" "代理密码" || return 1
        proxy_user_yaml=$(yaml_quote "$proxy_user") || return 1
        proxy_pass_yaml=$(yaml_quote "$proxy_pass") || return 1
    fi

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -- "$CONFIG_FILE" "${CONFIG_FILE}.bak.${timestamp}"
        chown nobody:"$(detect_group)" "${CONFIG_FILE}.bak.${timestamp}" 2>/dev/null || true
        chmod 0640 "${CONFIG_FILE}.bak.${timestamp}"
    fi

    cat <<EOF > "$CONFIG_FILE"
# Mihomo 服务端配置 - 出站策略: $OUTBOUND_IP_VERSION
# 生成时间: $(date -Iseconds)
allow-lan: true
bind-address: '*'
mode: rule
log-level: $LOG_LEVEL
log-file: $LOG_FILE
ipv6: true
ip-version: $OUTBOUND_IP_VERSION
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: true
  enhanced-mode: normal
  nameserver:
EOF
    for dns in "${DNS_SERVERS[@]}"; do
        echo "    - $dns" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

listeners:
EOF

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        if [[ "$config_type" == "vmess" ]]; then
            # mihomo 入站 VMess 的 WebSocket 路径字段是 ws-path
            cat <<EOF >> "$CONFIG_FILE"
  - name: vmess-$port
    type: vmess
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        uuid: $uuid_yaml
        alterId: 0
    ws-path: $ws_path_yaml
EOF
        elif [[ "$config_type" == "socks" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: socks-$port
    type: socks
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: $proxy_user_yaml
        password: $proxy_pass_yaml
EOF
            fi
        elif [[ "$config_type" == "http" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: http-$port
    type: http
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        fi
    done

    # 每个端口一个带 routing-mark 的 direct 出站，绑定到对应的出口 IPv6
    cat <<EOF >> "$CONFIG_FILE"

proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        cat <<EOF >> "$CONFIG_FILE"
  - name: EGRESS-$port
    type: direct
    udp: true
    ip-version: $OUTBOUND_IP_VERSION
    routing-mark: $((EGRESS_MARK_BASE + i))
EOF
    done

    cat <<EOF >> "$CONFIG_FILE"

proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        echo "      - EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

rules:
EOF
    # 按入站端口分流到对应出口
    for ((i=0; i<port_count; i++)); do
        echo "  - IN-PORT,$((start_port + i)),EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    # 纯 IPv6 策略下拒绝 IPv4 字面量目标
    if [[ "$OUTBOUND_IP_VERSION" == "ipv6" ]]; then
        echo "  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve" >> "$CONFIG_FILE"
    fi
    echo "  - MATCH,PROXY" >> "$CONFIG_FILE"

    chown nobody:"$(detect_group)" "$CONFIG_FILE" 2>/dev/null || true
    chmod 0640 "$CONFIG_FILE"
    chmod 0750 "$CONFIG_DIR"
    echo "配置文件已生成: $CONFIG_FILE"
}

# ==========================================
# 5. 配置导出模块
# ==========================================
generate_config_files() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="$4"
    local ws_path="$5"
    local proxy_user="$6"
    local proxy_pass="$7"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    local share_dir="$CONFIG_BASE_DIR/${config_type}_config_$timestamp"
    install -d -m 0700 "$share_dir" "$share_dir/json" "$share_dir/clients" "$share_dir/qrcodes" "$share_dir/import"
    local share_file="$share_dir/${config_type}_config.txt"

    local user_uri="" pass_uri=""
    if [[ -n "$proxy_user" ]]; then
        user_uri=$(jq -nr --arg value "$proxy_user" '$value | @uri')
        pass_uri=$(jq -nr --arg value "$proxy_pass" '$value | @uri')
    fi

    echo "=== Mihomo ${config_type^^} 配置信息 ===" > "$share_file"
    echo "生成时间: $(date)" >> "$share_file"
    echo "协议类型: $config_type" >> "$share_file"
    echo "起始端口: $start_port" >> "$share_file"
    echo "结束端口: $((start_port + port_count - 1))" >> "$share_file"
    echo "对外连接服务器 IPv4: $PUBLIC_IPV4" >> "$share_file"
    echo "出站策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)" >> "$share_file"
    echo "" >> "$share_file"

    local tmp_v2rayn="$share_dir/clients/v2rayn_config.json"
    local tmp_import="$share_dir/import/import_links.txt"
    printf '{\n    "version": "1.0",\n    "remarks": "Mihomo IPv6 配置",\n    "servers": [\n' > "$tmp_v2rayn"

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        local link=""
        echo "=== 配置 $((i + 1)) ===" >> "$share_file"
        echo "服务器: $PUBLIC_IPV4" >> "$share_file"
        echo "端口: $port" >> "$share_file"
        echo "出口IPv6: ${EGRESS_ADDRS[i]}" >> "$share_file"

        if [[ "$config_type" == "vmess" ]]; then
            echo "协议: VMess + WebSocket" >> "$share_file"
            echo "UUID: $uuid" >> "$share_file"
            echo "WebSocket路径: $ws_path" >> "$share_file"

            local vmess_json
            vmess_json=$(jq -cn \
                --arg remarks "Mihomo-IPv6-$port" \
                --arg address "$PUBLIC_IPV4" \
                --arg port "$port" \
                --arg uuid "$uuid" \
                --arg path "$ws_path" \
                '{v:"2",ps:$remarks,add:$address,port:$port,id:$uuid,aid:"0",scy:"auto",net:"ws",type:"none",host:"",path:$path,tls:""}') || return 1
            local vmess_base64
            vmess_base64=$(printf '%s' "$vmess_json" | base64 -w 0)
            link="vmess://$vmess_base64"
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

            if [ "$i" -gt 0 ]; then echo "," >> "$tmp_v2rayn"; fi
            jq -cn \
                --arg address "$PUBLIC_IPV4" \
                --argjson port "$port" \
                --arg uuid "$uuid" \
                --arg path "$ws_path" \
                --arg remarks "Mihomo-IPv6-$port" \
                '{address:$address,port:$port,id:$uuid,alterId:0,security:"auto",network:"ws",path:$path,remarks:$remarks}' >> "$tmp_v2rayn" || return 1

        elif [[ "$config_type" == "socks" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: SOCKS5 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="socks5h://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: SOCKS5 (无认证)" >> "$share_file"
                link="socks5h://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

        elif [[ "$config_type" == "http" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: HTTP代理 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="http://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: HTTP代理 (无认证)" >> "$share_file"
                link="http://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"
        fi
        echo "" >> "$share_file"

        if command -v qrencode >/dev/null 2>&1 && [[ -n "$link" ]]; then
            local qr_file="$share_dir/qrcodes/${config_type}_${port}.png"
            qrencode -s 6 -l H -o "$qr_file" "$link"
        fi
    done
    printf '    ]\n}\n' >> "$tmp_v2rayn"
    chmod 0600 "$share_file" "$tmp_v2rayn" "$tmp_import"

    jq -n \
        --arg protocol "$config_type" \
        --arg timestamp "$(date -Iseconds)" \
        --arg outbound_ip_version "$OUTBOUND_IP_VERSION" \
        --arg egress_dev "$EGRESS_DEV" \
        --argjson ipv4_outbound_disabled "$OUTBOUND_IPV4_DISABLED" \
        --argjson port "$start_port" \
        --argjson count "$port_count" \
        '{protocol:$protocol,timestamp:$timestamp,outbound_ip_version:$outbound_ip_version,ipv4_outbound_disabled:$ipv4_outbound_disabled,egress_dev:$egress_dev,servers:[{port:$port,count:$count}]}' > "$share_dir/json/metadata.json" || return 1

    chmod 0600 "$share_dir/json/metadata.json"
    find "$share_dir/qrcodes" -type f -exec chmod 0600 {} + 2>/dev/null || true
    echo -e "\033[32m=== 配置文件已生成 ===\033[0m"
    echo -e "所有文件已保存至: \033[36m$share_dir\033[0m"
    echo -e "  - 文本说明: \033[36m$share_file\033[0m"
    echo -e "  - 二维码: \033[36m$share_dir/qrcodes/\033[0m"
    echo -e "  - 导入链接: \033[36m$tmp_import\033[0m"
    echo -e "  - v2rayN配置: \033[36m$tmp_v2rayn\033[0m"
}

# ==========================================
# 6. 主配置逻辑
# ==========================================
config_mihomo() {
    local config_type="$1"
    case "$config_type" in vmess|socks|http) ;; *) log_error "不支持的代理协议"; return 1 ;; esac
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
        validate_uuid "$UUID" || { log_error "UUID 格式无效"; return 1; }
        read -r -p "WebSocket 路径 (默认 $DEFAULT_WS_PATH): " WS_PATH
        WS_PATH=${WS_PATH:-$DEFAULT_WS_PATH}
        WS_PATH="/${WS_PATH#/}"
        validate_ws_path "$WS_PATH" || { log_error "WebSocket 路径格式无效"; return 1; }
    fi

    if [ "$config_type" == "socks" ] || [ "$config_type" == "http" ]; then
        read -r -p "启用认证? (Y/n): " ENABLE_AUTH
        ENABLE_AUTH=${ENABLE_AUTH:-y}
        if [[ $ENABLE_AUTH =~ ^[Yy]$ ]]; then
            read -r -p "用户名 (默认: mihomoadmin): " PROXY_USER
            PROXY_USER=${PROXY_USER:-mihomoadmin}
            DEFAULT_PASS=$(openssl rand -base64 12 | tr -d '=+/' | cut -c1-16)
            read -r -p "密码 (默认: $DEFAULT_PASS): " input_pass
            PROXY_PASS=${input_pass:-$DEFAULT_PASS}
            validate_proxy_credential "$PROXY_USER" "代理用户名" || return 1
            validate_proxy_credential "$PROXY_PASS" "代理密码" || return 1
        fi
    fi

    # 先检测出口并分配地址（端口与出口一一对应）
    prepare_egress "$START_PORT" "$PORT_COUNT" || return 1

    if ! generate_mihomo_config "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS"; then
        log_error "代理配置生成失败，未启动 Mihomo"
        return 1
    fi

    echo -e "\n测试配置..."
    if ! "$BIN_PATH" -t -d "$CONFIG_DIR"; then
        log_error "配置校验失败，请检查日志"
        return 1
    fi

    write_service_unit
    systemctl restart mihomo.service
    sleep 1
    if ! systemctl is-active --quiet mihomo.service; then
        log_error "Mihomo 启动失败，请执行 journalctl -u mihomo -n 20 查看日志"
        return 1
    fi
    echo -e "\033[32mMihomo 服务启动成功\033[0m"

    if ! generate_config_files "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS"; then
        log_error "客户端配置导出失败；代理服务已启动，请检查导出目录与 jq/qrencode 日志"
        return 1
    fi

    echo -e "\n\033[32m=== 配置已生效 ===\033[0m"
    echo "出站策略: $OUTBOUND_IP_VERSION - $OUTBOUND_DESC"
    echo "出口绑定: 每个端口使用独立的 IPv6 出口地址（见上方分配表）"
    echo -e "\033[33m提示：如果手机连不上，请检查小火箭里是否关闭了「多路复用 (Mux)」，并确认 TLS 已关闭、传输方式为 WebSocket。\033[0m"
}

# ==========================================
# 7. 连接统计与系统管理
# ==========================================
stats_ips() {
    echo -e "\n\033[34m=== 连接统计功能 ===\033[0m"
    if [ ! -f "$LOG_FILE" ]; then
        echo "错误：日志文件 $LOG_FILE 不存在" >&2
        exit 1
    fi

    echo -e "\033[36m最近1000行日志中的连接IP:\033[0m"
    tail -n 1000 "$LOG_FILE" | grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20

    echo -e "\n\033[36m历史连接TOP20:\033[0m"
    grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' "$LOG_FILE" | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20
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
    echo "配置系统 BBR 加速..."
    require_command sysctl || return 1

    local available
    available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
    if ! grep -qw bbr <<< "$available"; then
        log_error "当前内核未提供 BBR，拒绝下载并执行未经校验的第三方安装脚本"
        return 1
    fi

    cat > /etc/sysctl.d/99-mihomo-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    chmod 0644 /etc/sysctl.d/99-mihomo-bbr.conf

    if ! sysctl --system; then
        rm -f /etc/sysctl.d/99-mihomo-bbr.conf
        log_error "BBR sysctl 配置应用失败，已移除本次配置文件"
        return 1
    fi

    if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != "bbr" ]]; then
        log_error "BBR 未能启用，请检查内核与系统日志"
        return 1
    fi
    echo "BBR 已启用并持久化，无需执行第三方远程安装脚本。"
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

reinstall_mihomo() {
    echo "=== 一键重装 Mihomo ==="
    local keep=""
    read -r -p "是否保留现有配置? (y/N): " keep
    systemctl stop mihomo.service 2>/dev/null || true
    rm -f "$BIN_PATH"
    if [[ ! "$keep" =~ ^[Yy]$ ]]; then
        rm -rf "$CONFIG_DIR" "$LOG_DIR"
    fi
    install_mihomo
    if [[ -f "$CONFIG_FILE" ]]; then
        systemctl restart mihomo.service
        echo "服务已重启，使用原配置。"
    else
        echo "重装完成，请重新运行脚本生成配置。"
    fi
}

uninstall_mihomo() {
    echo "=== 一键完全卸载 Mihomo ==="
    local confirm=""
    read -r -p "确认完全卸载? 输入 yes 继续: " confirm
    [[ "$confirm" == "yes" ]] || return 1

    cleanup_egress
    systemctl stop mihomo.service 2>/dev/null || true
    systemctl disable mihomo.service 2>/dev/null || true
    rm -f "$SERVICE_FILE"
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
        "reinstall") reinstall_mihomo; exit 0 ;;
        "uninstall") uninstall_mihomo; exit 0 ;;
        "stats") stats_ips; exit 0 ;;
        "list") list_configs; exit 0 ;;
        "egress") show_egress; exit 0 ;;
        "bbr") install_bbr; exit 0 ;;
        "bbr-status") check_bbr_status; exit 0 ;;
    esac

    echo -e "\033[36m=== Mihomo 服务端配置脚本 v${SCRIPT_VERSION} ===\033[0m"
    echo "功能: 出站策略 $OUTBOUND_IP_VERSION（$OUTBOUND_DESC）+ 每端口独立 IPv6 出口 + 配置导出至 $CONFIG_BASE_DIR"

    if [[ ! -x "$BIN_PATH" ]]; then
        echo "未检测到 Mihomo，正在安装..."
        install_mihomo
    fi

    interactive_select_public_ipv4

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
        echo "8) 一键重装 Mihomo"
        echo "9) 一键完全卸载 Mihomo"
        echo "10) 查看出口绑定状态"
        read -r -p "选择 (1-10): " choice
        case $choice in
            1) config_type="vmess" ;;
            2) config_type="socks" ;;
            3) config_type="http" ;;
            4) install_bbr; exit 0 ;;
            5) check_bbr_status; exit 0 ;;
            6) stats_ips; exit 0 ;;
            7) list_configs; exit 0 ;;
            8) reinstall_mihomo; exit 0 ;;
            9) uninstall_mihomo; exit 0 ;;
            10) show_egress; exit 0 ;;
            *) exit 1 ;;
        esac
    fi

    case $config_type in
        vmess|socks|http) config_mihomo "$config_type" ;;
        *) echo "不支持的协议"; exit 1 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
\n'* && "$value" != *
DEFAULT_START_PORT=21080
DEFAULT_WS_PATH="/ws"
DEFAULT_UUID=$(cat /proc/sys/kernel/random/uuid)
PUBLIC_IPV4=""
CONFIG_DIR="/etc/mihomo"
CONFIG_FILE="$CONFIG_DIR/config.yaml"
LOG_DIR="/var/log/mihomo"
LOG_FILE="$LOG_DIR/mihomo.log"
BIN_PATH="/usr/local/bin/mihomo"
SERVICE_FILE="/etc/systemd/system/mihomo.service"
CONFIG_BASE_DIR="/root/mihomo"
MIHOMO_FALLBACK_VERSION="v1.19.33"

# 出站策略相关变量，由 set_outbound_policy 设置
OUTBOUND_IP_VERSION=""
OUTBOUND_DESC=""
OUTBOUND_IPV4_DISABLED="false"
DNS_SERVERS=()
LOG_LEVEL=""

# 出口绑定相关变量
EGRESS_MARK_BASE=4096          # fwmark 与路由表编号从这里开始，每个端口 +1
EGRESS_PRIORITY_BASE=1000      # ip rule 优先级从这里开始，每个端口 +1
EGRESS_SCRIPT="/usr/local/sbin/mihomo-egress.sh"
EGRESS_SERVICE="/etc/systemd/system/mihomo-egress.service"
EGRESS_STATE_DIR="/var/lib/mihomo"
EGRESS_STATE_FILE="$EGRESS_STATE_DIR/egress.resources"
EGRESS_DEV=""
EGRESS_GW=""
EGRESS_ADDRS=()

# ==========================================
# 0. 出站策略与日志级别
# ==========================================
set_outbound_policy() {
    OUTBOUND_IP_VERSION="${OUTBOUND_IP_VERSION:-ipv6}"
    case "$OUTBOUND_IP_VERSION" in
        ipv6)
            OUTBOUND_DESC="仅使用 IPv6（IPv4 目标站点不可达）"
            OUTBOUND_IPV4_DISABLED="true"
            DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111")
            ;;
        ipv6-prefer)
            OUTBOUND_DESC="优先使用 IPv6（兼容 IPv4 网站）"
            OUTBOUND_IPV4_DISABLED="false"
            DNS_SERVERS=("8.8.8.8" "1.1.1.1")
            ;;
        *)
            log_error "无效的 OUTBOUND_IP_VERSION: $OUTBOUND_IP_VERSION（可选值：ipv6 | ipv6-prefer）"
            exit 1
            ;;
    esac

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
    require_command ip || return 1
    line=$(ip -6 route show default 2>/dev/null | awk 'NR==1 {print; exit}')
    [[ -n "$line" ]] || return 1
    EGRESS_GW=$(awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$line")
    EGRESS_DEV=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$line")
    [[ -n "$EGRESS_DEV" ]] || return 1
    ip link show dev "$EGRESS_DEV" >/dev/null 2>&1 || {
        log_error "默认 IPv6 路由引用了不存在的接口: $EGRESS_DEV"
        return 1
    }
}

# 收集候选出口地址：手动指定优先；否则取出口网卡上的全局单播 IPv6（2000::/3），
# 排除 deprecated / tentative / temporary（隐私扩展临时地址）
collect_egress_candidates() {
    local available requested
    available=$(ip -o -6 addr show dev "$EGRESS_DEV" scope global 2>/dev/null | awk '
        $0 ~ /deprecated|tentative|temporary/ { next }
        {
            split($4, a, "/")
            addr = tolower(a[1])
            if (addr ~ /^[23][0-9a-f]*:/ && !seen[addr]++) print addr
        }')
    [[ -n "$available" ]] || return 0

    if [[ -n "${EGRESS_IPV6:-}" ]]; then
        while IFS= read -r requested; do
            [[ -n "$requested" ]] || continue
            if grep -qxF "$requested" <<< "$available"; then
                printf '%s\n' "$requested"
            else
                log_warn "手动出口地址 $requested 不是接口 $EGRESS_DEV 上可用的全局 IPv6 地址，已忽略"
            fi
        done < <(tr ',' '\n' <<< "$EGRESS_IPV6" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]' | awk 'NF && !seen[$0]++')
        return 0
    fi
    printf '%s\n' "$available"
}

# 写入出口策略路由脚本：每个端口一个 fwmark、一张路由表、一条带 src 的 default 路由
egress_state_has() {
    local field="$1" value="$2"
    [[ -r "$EGRESS_STATE_FILE" ]] || return 1
    awk -v field="$field" -v value="$value" '
        NF == 3 && $field == value { found=1 }
        END { exit(found ? 0 : 1) }
    ' "$EGRESS_STATE_FILE"
}

check_egress_resource_conflicts() {
    local count="$1" i mark mark_hex prio table rules routes
    if [[ -r "$EGRESS_STATE_FILE" ]] && awk -v base="$EGRESS_MARK_BASE" -v count="$count" '$1 < base || $1 >= base + count {stale=1} END {exit(stale ? 0 : 1)}' "$EGRESS_STATE_FILE"; then
        log_error "现有出口资源数量大于本次配置；请先执行安全卸载清理旧出口规则，再重新配置，避免遗留路由"
        return 1
    fi
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        printf -v mark_hex '%x' "$mark"
        prio=$((EGRESS_PRIORITY_BASE + i))
        table=$mark
        rules=$(ip -6 rule show 2>/dev/null || true)
        routes=$(ip -6 route show table "$table" 2>/dev/null || true)
        if awk -v p="$prio" '$1 ~ /^[0-9]+:$/ {sub(/:$/, "", $1); if ($1 == p) found=1} END {exit(found ? 0 : 1)}' <<< "$rules" && ! egress_state_has 2 "$prio"; then
            log_error "IPv6 rule priority $prio 已被其他程序占用，拒绝覆盖"
            return 1
        fi
        if grep -Eq "fwmark (0x0*${mark_hex}(/[[:xdigit:]x]+)?|${mark})([[:space:]]|$)" <<< "$rules" && ! egress_state_has 1 "$mark"; then
            log_error "fwmark $mark 已被其他程序使用，拒绝覆盖"
            return 1
        fi
        if [[ -n "$routes" ]] && ! egress_state_has 3 "$table"; then
            log_error "IPv6 路由表 $table 已有路由且不属于本脚本，拒绝清空"
            return 1
        fi
    done
}

write_egress_state() {
    local count="$1" i mark prio tmp
    install -d -m 0700 "$EGRESS_STATE_DIR" || return 1
    tmp=$(mktemp "$EGRESS_STATE_DIR/.egress.resources.XXXXXX") || return 1
    chmod 0600 "$tmp"
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        prio=$((EGRESS_PRIORITY_BASE + i))
        printf '%s %s %s\n' "$mark" "$prio" "$mark" >> "$tmp"
    done
    mv -f -- "$tmp" "$EGRESS_STATE_FILE"
    chmod 0600 "$EGRESS_STATE_FILE"
}

write_egress_script() {
    local count="$1"
    local i mark prio addr gw_part=""
    [[ -n "$EGRESS_GW" ]] && gw_part="via $EGRESS_GW "

    install -d -m 0755 "$(dirname "$EGRESS_SCRIPT")" || return 1
    {
        echo "#!/usr/bin/env bash"
        echo "set -euo pipefail"
        echo "# 由 Xraysocks 脚本自动生成，请勿手动修改。生成时间: $(date -Iseconds)"
        echo "# 每个端口：fwmark -> 路由表 -> default 路由（src 指定出口 IPv6）"
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            prio=$((EGRESS_PRIORITY_BASE + i))
            addr=${EGRESS_ADDRS[i]}
            echo "ip -6 rule del fwmark $mark table $mark priority $prio 2>/dev/null || true"
            echo "ip -6 route flush table $mark 2>/dev/null || true"
            echo "ip -6 route replace default ${gw_part}dev $EGRESS_DEV src $addr table $mark"
            echo "ip -6 rule add fwmark $mark table $mark priority $prio"
        done
    } > "$EGRESS_SCRIPT"
    chmod 0755 "$EGRESS_SCRIPT"
}

write_egress_service() {
    cat <<EOF > "$EGRESS_SERVICE"
[Unit]
Description=Mihomo IPv6 egress policy routing
After=network-online.target
Wants=network-online.target
Before=mihomo.service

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
    local start="$1" count="$2"
    local candidates=() valid=() a i

    validate_port_range "$start" "$count" || {
        log_error "出口绑定端口范围无效"
        return 1
    }
    require_command ip || return 1
    require_command systemctl || return 1
    if ! detect_egress_dev_gw; then
        log_error "未找到有效的 IPv6 默认路由，无法配置出口绑定"
        return 1
    fi

    mapfile -t candidates < <(collect_egress_candidates)
    for a in "${candidates[@]}"; do
        [[ -n "$a" ]] && valid+=("$a")
    done
    if (( ${#valid[@]} == 0 )); then
        log_error "接口 $EGRESS_DEV 上没有可用的全局 IPv6 出口地址"
        return 1
    fi

    EGRESS_ADDRS=()
    for ((i=0; i<count; i++)); do
        EGRESS_ADDRS[i]="${valid[$(( i % ${#valid[@]} ))]}"
    done
    check_egress_resource_conflicts "$count" || return 1

    echo ""
    echo "=== 出口 IPv6 分配 ==="
    echo "出口接口: $EGRESS_DEV    网关: ${EGRESS_GW:-（on-link 直连）}"
    echo "可用出口地址数: ${#valid[@]}"
    for ((i=0; i<count; i++)); do
        echo "  端口 $((start + i)) -> 出口 ${EGRESS_ADDRS[i]}"
    done
    if (( count > ${#valid[@]} )); then
        log_warn "端口数 ($count) 多于可用出口地址数 (${#valid[@]})，部分端口将共享出口地址"
    fi

    write_egress_script "$count" || return 1
    write_egress_service
    write_egress_state "$count" || return 1
    systemctl daemon-reload
    systemctl enable mihomo-egress.service >/dev/null 2>&1 || true
    if ! systemctl restart mihomo-egress.service; then
        log_error "出口策略路由应用失败；资源清单已保留以便安全清理，请检查 journalctl -u mihomo-egress"
        return 1
    fi
    echo "出口策略路由已生效"
}

# 清理出口策略路由（卸载时使用）
cleanup_egress() {
    local mark prio table
    if [[ -r "$EGRESS_STATE_FILE" ]]; then
        while read -r mark prio table; do
            [[ "$mark" =~ ^[0-9]+$ && "$prio" =~ ^[0-9]+$ && "$table" =~ ^[0-9]+$ ]] || {
                log_warn "出口资源清单格式异常，停止清理以避免误删系统路由"
                return 1
            }
            ip -6 rule del fwmark "$mark" table "$table" priority "$prio" 2>/dev/null || true
            ip -6 route flush table "$table" 2>/dev/null || true
        done < "$EGRESS_STATE_FILE"
        rm -f -- "$EGRESS_STATE_FILE"
    else
        log_warn "未找到本脚本的出口资源清单；不会按编号范围删除任何系统策略路由"
    fi
    systemctl stop mihomo-egress.service 2>/dev/null || true
    systemctl disable mihomo-egress.service 2>/dev/null || true
    rm -f -- "$EGRESS_SERVICE" "$EGRESS_SCRIPT"
    systemctl daemon-reload
}

# ==========================================
# 3. 环境与安装
# ==========================================
check_port_conflicts() {
    local start="${1:-}" count="${2:-}" i port line local_addr
    if ! command -v ss >/dev/null 2>&1; then return 0; fi
    for ((i=0; i<count; i++)); do
        port=$((start+i))
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            local_addr=$(awk '{print $5}' <<< "$line")
            [[ "$local_addr" == *":$port" ]] || continue
            if [[ "$line" != *'"mihomo"'* ]]; then
                log_error "端口 $port 已被其他进程占用：$line"
                return 1
            fi
        done < <(ss -H -lntup 2>/dev/null || true)
    done
}

# 写入 mihomo 服务单元。CAP_NET_ADMIN 用于 routing-mark（SO_MARK）；非 root 运行时必须授予
write_service_unit() {
    cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=Mihomo Daemon
After=network-online.target mihomo-egress.service
Wants=network-online.target mihomo-egress.service

[Service]
Type=simple
User=nobody
Group=$(detect_group)
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=$BIN_PATH -d $CONFIG_DIR
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

install_mihomo() {
    echo "安装最新版 Mihomo (Clash Meta)..."

    # 先安装依赖，再检查命令是否存在
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y unzip jq wget curl qrencode openssl iproute2
    elif command -v yum >/dev/null 2>&1; then
        yum install -y unzip jq wget curl qrencode openssl iproute
    fi

    require_command curl || exit 1
    require_command jq || exit 1
    require_command gunzip || exit 1
    require_command ip || exit 1

    local arch
    arch=$(uname -m)
    local download_arch=""
    if [[ "$arch" == "x86_64" ]]; then download_arch="amd64"
    elif [[ "$arch" == "aarch64" ]]; then download_arch="arm64"
    else log_error "不支持的架构: $arch"; exit 1; fi

    echo "正在获取 Mihomo 最新版本..."
    local latest_version
    latest_version=$(curl -fsS --max-time 10 https://api.github.com/repos/MetaCubeX/mihomo/releases/latest 2>/dev/null | jq -r .tag_name 2>/dev/null || true)
    if [[ -z "$latest_version" || "$latest_version" == "null" ]]; then
        log_warn "无法获取最新版本，使用回退版本 $MIHOMO_FALLBACK_VERSION"
        latest_version="$MIHOMO_FALLBACK_VERSION"
    fi

    local download_url="https://github.com/MetaCubeX/mihomo/releases/download/${latest_version}/mihomo-linux-${download_arch}-${latest_version}.gz"
    echo "下载 Mihomo: $download_url"

    if ! curl -fsSL -o /tmp/mihomo.gz "$download_url"; then
        log_error "Mihomo 下载失败"
        exit 1
    fi

    gunzip -f /tmp/mihomo.gz && mv /tmp/mihomo "$BIN_PATH" && chmod +x "$BIN_PATH" && rm -f /tmp/mihomo*

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR" "$LOG_DIR"
    touch "$LOG_FILE"
    chown nobody:"$(detect_group)" "$LOG_FILE" 2>/dev/null || true
    chmod 0640 "$LOG_FILE"

    write_service_unit
    systemctl enable mihomo.service
    echo "Mihomo 安装完成."
}

# ==========================================
# 4. 配置生成
# ==========================================
generate_mihomo_config() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="${4:-}"
    local ws_path="${5:-}"
    local proxy_user="${6:-}"
    local proxy_pass="${7:-}"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -- "$CONFIG_FILE" "${CONFIG_FILE}.bak.${timestamp}"
        chown nobody:"$(detect_group)" "${CONFIG_FILE}.bak.${timestamp}" 2>/dev/null || true
        chmod 0640 "${CONFIG_FILE}.bak.${timestamp}"
    fi

    cat <<EOF > "$CONFIG_FILE"
# Mihomo 服务端配置 - 出站策略: $OUTBOUND_IP_VERSION
# 生成时间: $(date -Iseconds)
allow-lan: true
bind-address: '*'
mode: rule
log-level: $LOG_LEVEL
log-file: $LOG_FILE
ipv6: true
ip-version: $OUTBOUND_IP_VERSION
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: true
  enhanced-mode: normal
  nameserver:
EOF
    for dns in "${DNS_SERVERS[@]}"; do
        echo "    - $dns" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

listeners:
EOF

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        if [[ "$config_type" == "vmess" ]]; then
            # mihomo 入站 VMess 的 WebSocket 路径字段是 ws-path
            cat <<EOF >> "$CONFIG_FILE"
  - name: vmess-$port
    type: vmess
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        uuid: $uuid
        alterId: 0
    ws-path: "$ws_path"
EOF
        elif [[ "$config_type" == "socks" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: socks-$port
    type: socks
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        elif [[ "$config_type" == "http" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: http-$port
    type: http
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        fi
    done

    # 每个端口一个带 routing-mark 的 direct 出站，绑定到对应的出口 IPv6
    cat <<EOF >> "$CONFIG_FILE"

proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        cat <<EOF >> "$CONFIG_FILE"
  - name: EGRESS-$port
    type: direct
    udp: true
    ip-version: $OUTBOUND_IP_VERSION
    routing-mark: $((EGRESS_MARK_BASE + i))
EOF
    done

    cat <<EOF >> "$CONFIG_FILE"

proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        echo "      - EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

rules:
EOF
    # 按入站端口分流到对应出口
    for ((i=0; i<port_count; i++)); do
        echo "  - IN-PORT,$((start_port + i)),EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    # 纯 IPv6 策略下拒绝 IPv4 字面量目标
    if [[ "$OUTBOUND_IP_VERSION" == "ipv6" ]]; then
        echo "  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve" >> "$CONFIG_FILE"
    fi
    echo "  - MATCH,PROXY" >> "$CONFIG_FILE"

    chown nobody:"$(detect_group)" "$CONFIG_FILE" 2>/dev/null || true
    chmod 0640 "$CONFIG_FILE"
    chmod 0750 "$CONFIG_DIR"
    echo "配置文件已生成: $CONFIG_FILE"
}

# ==========================================
# 5. 配置导出模块
# ==========================================
generate_config_files() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="$4"
    local ws_path="$5"
    local proxy_user="$6"
    local proxy_pass="$7"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    local share_dir="$CONFIG_BASE_DIR/${config_type}_config_$timestamp"
    install -d -m 0700 "$share_dir" "$share_dir/json" "$share_dir/clients" "$share_dir/qrcodes" "$share_dir/import"
    local share_file="$share_dir/${config_type}_config.txt"

    local user_uri="" pass_uri=""
    if [[ -n "$proxy_user" ]]; then
        user_uri=$(jq -nr --arg value "$proxy_user" '$value | @uri')
        pass_uri=$(jq -nr --arg value "$proxy_pass" '$value | @uri')
    fi

    echo "=== Mihomo ${config_type^^} 配置信息 ===" > "$share_file"
    echo "生成时间: $(date)" >> "$share_file"
    echo "协议类型: $config_type" >> "$share_file"
    echo "起始端口: $start_port" >> "$share_file"
    echo "结束端口: $((start_port + port_count - 1))" >> "$share_file"
    echo "对外连接服务器 IPv4: $PUBLIC_IPV4" >> "$share_file"
    echo "出站策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)" >> "$share_file"
    echo "" >> "$share_file"

    local tmp_v2rayn="$share_dir/clients/v2rayn_config.json"
    local tmp_import="$share_dir/import/import_links.txt"
    printf '{\n    "version": "1.0",\n    "remarks": "Mihomo IPv6 配置",\n    "servers": [\n' > "$tmp_v2rayn"

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        local link=""
        echo "=== 配置 $((i + 1)) ===" >> "$share_file"
        echo "服务器: $PUBLIC_IPV4" >> "$share_file"
        echo "端口: $port" >> "$share_file"
        echo "出口IPv6: ${EGRESS_ADDRS[i]}" >> "$share_file"

        if [[ "$config_type" == "vmess" ]]; then
            echo "协议: VMess + WebSocket" >> "$share_file"
            echo "UUID: $uuid" >> "$share_file"
            echo "WebSocket路径: $ws_path" >> "$share_file"

            local vmess_json
            vmess_json=$(cat <<JSON
{
  "v": "2",
  "ps": "Mihomo-IPv6-${port}",
  "add": "$PUBLIC_IPV4",
  "port": "$port",
  "id": "$uuid",
  "aid": "0",
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "",
  "path": "$ws_path",
  "tls": ""
}
JSON
            )
            local vmess_base64
            vmess_base64=$(printf '%s' "$vmess_json" | base64 -w 0)
            link="vmess://$vmess_base64"
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

            if [ "$i" -gt 0 ]; then echo "," >> "$tmp_v2rayn"; fi
            cat <<EOF >> "$tmp_v2rayn"
        {
            "address": "$PUBLIC_IPV4",
            "port": $port,
            "id": "$uuid",
            "alterId": 0,
            "security": "auto",
            "network": "ws",
            "path": "$ws_path",
            "remarks": "Mihomo-IPv6-${port}"
        }
EOF

        elif [[ "$config_type" == "socks" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: SOCKS5 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="socks5h://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: SOCKS5 (无认证)" >> "$share_file"
                link="socks5h://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

        elif [[ "$config_type" == "http" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: HTTP代理 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="http://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: HTTP代理 (无认证)" >> "$share_file"
                link="http://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"
        fi
        echo "" >> "$share_file"

        if command -v qrencode >/dev/null 2>&1 && [[ -n "$link" ]]; then
            local qr_file="$share_dir/qrcodes/${config_type}_${port}.png"
            qrencode -s 6 -l H -o "$qr_file" "$link"
        fi
    done
    printf '    ]\n}\n' >> "$tmp_v2rayn"
    chmod 0600 "$share_file" "$tmp_v2rayn" "$tmp_import"

    cat <<EOF > "$share_dir/json/metadata.json"
{
    "protocol": "$config_type",
    "timestamp": "$(date -Iseconds)",
    "outbound_ip_version": "$OUTBOUND_IP_VERSION",
    "ipv4_outbound_disabled": $OUTBOUND_IPV4_DISABLED,
    "egress_dev": "$EGRESS_DEV",
    "servers": [
        {"port": $start_port, "count": $port_count}
    ]
}
EOF

    chmod 0600 "$share_dir/json/metadata.json"
    find "$share_dir/qrcodes" -type f -exec chmod 0600 {} + 2>/dev/null || true
    echo -e "\033[32m=== 配置文件已生成 ===\033[0m"
    echo -e "所有文件已保存至: \033[36m$share_dir\033[0m"
    echo -e "  - 文本说明: \033[36m$share_file\033[0m"
    echo -e "  - 二维码: \033[36m$share_dir/qrcodes/\033[0m"
    echo -e "  - 导入链接: \033[36m$tmp_import\033[0m"
    echo -e "  - v2rayN配置: \033[36m$tmp_v2rayn\033[0m"
}

# ==========================================
# 6. 主配置逻辑
# ==========================================
config_mihomo() {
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
            read -r -p "用户名 (默认: mihomoadmin): " PROXY_USER
            PROXY_USER=${PROXY_USER:-mihomoadmin}
            DEFAULT_PASS=$(openssl rand -base64 12 | tr -d '=+/' | cut -c1-16)
            read -r -p "密码 (默认: $DEFAULT_PASS): " input_pass
            PROXY_PASS=${input_pass:-$DEFAULT_PASS}
        fi
    fi

    # 先检测出口并分配地址（端口与出口一一对应）
    prepare_egress "$START_PORT" "$PORT_COUNT" || return 1

    generate_mihomo_config "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS"

    echo -e "\n测试配置..."
    if ! "$BIN_PATH" -t -d "$CONFIG_DIR"; then
        log_error "配置校验失败，请检查日志"
        return 1
    fi

    write_service_unit
    systemctl restart mihomo.service
    sleep 1
    if ! systemctl is-active --quiet mihomo.service; then
        log_error "Mihomo 启动失败，请执行 journalctl -u mihomo -n 20 查看日志"
        return 1
    fi
    echo -e "\033[32mMihomo 服务启动成功\033[0m"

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
    echo -e "\n\033[34m=== 连接统计功能 ===\033[0m"
    if [ ! -f "$LOG_FILE" ]; then
        echo "错误：日志文件 $LOG_FILE 不存在" >&2
        exit 1
    fi

    echo -e "\033[36m最近1000行日志中的连接IP:\033[0m"
    tail -n 1000 "$LOG_FILE" | grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20

    echo -e "\n\033[36m历史连接TOP20:\033[0m"
    grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' "$LOG_FILE" | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20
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
    echo "配置系统 BBR 加速..."
    require_command sysctl || return 1

    local available
    available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
    if ! grep -qw bbr <<< "$available"; then
        log_error "当前内核未提供 BBR，拒绝下载并执行未经校验的第三方安装脚本"
        return 1
    fi

    cat > /etc/sysctl.d/99-mihomo-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    chmod 0644 /etc/sysctl.d/99-mihomo-bbr.conf

    if ! sysctl --system; then
        rm -f /etc/sysctl.d/99-mihomo-bbr.conf
        log_error "BBR sysctl 配置应用失败，已移除本次配置文件"
        return 1
    fi

    if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != "bbr" ]]; then
        log_error "BBR 未能启用，请检查内核与系统日志"
        return 1
    fi
    echo "BBR 已启用并持久化，无需执行第三方远程安装脚本。"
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

reinstall_mihomo() {
    echo "=== 一键重装 Mihomo ==="
    local keep=""
    read -r -p "是否保留现有配置? (y/N): " keep
    systemctl stop mihomo.service 2>/dev/null || true
    rm -f "$BIN_PATH"
    if [[ ! "$keep" =~ ^[Yy]$ ]]; then
        rm -rf "$CONFIG_DIR" "$LOG_DIR"
    fi
    install_mihomo
    if [[ -f "$CONFIG_FILE" ]]; then
        systemctl restart mihomo.service
        echo "服务已重启，使用原配置。"
    else
        echo "重装完成，请重新运行脚本生成配置。"
    fi
}

uninstall_mihomo() {
    echo "=== 一键完全卸载 Mihomo ==="
    local confirm=""
    read -r -p "确认完全卸载? 输入 yes 继续: " confirm
    [[ "$confirm" == "yes" ]] || return 1

    cleanup_egress
    systemctl stop mihomo.service 2>/dev/null || true
    systemctl disable mihomo.service 2>/dev/null || true
    rm -f "$SERVICE_FILE"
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
        "reinstall") reinstall_mihomo; exit 0 ;;
        "uninstall") uninstall_mihomo; exit 0 ;;
        "stats") stats_ips; exit 0 ;;
        "list") list_configs; exit 0 ;;
        "egress") show_egress; exit 0 ;;
        "bbr") install_bbr; exit 0 ;;
        "bbr-status") check_bbr_status; exit 0 ;;
    esac

    echo -e "\033[36m=== Mihomo 服务端配置脚本 v${SCRIPT_VERSION} ===\033[0m"
    echo "功能: 出站策略 $OUTBOUND_IP_VERSION（$OUTBOUND_DESC）+ 每端口独立 IPv6 出口 + 配置导出至 $CONFIG_BASE_DIR"

    if [[ ! -x "$BIN_PATH" ]]; then
        echo "未检测到 Mihomo，正在安装..."
        install_mihomo
    fi

    interactive_select_public_ipv4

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
        echo "8) 一键重装 Mihomo"
        echo "9) 一键完全卸载 Mihomo"
        echo "10) 查看出口绑定状态"
        read -r -p "选择 (1-10): " choice
        case $choice in
            1) config_type="vmess" ;;
            2) config_type="socks" ;;
            3) config_type="http" ;;
            4) install_bbr; exit 0 ;;
            5) check_bbr_status; exit 0 ;;
            6) stats_ips; exit 0 ;;
            7) list_configs; exit 0 ;;
            8) reinstall_mihomo; exit 0 ;;
            9) uninstall_mihomo; exit 0 ;;
            10) show_egress; exit 0 ;;
            *) exit 1 ;;
        esac
    fi

    case $config_type in
        vmess|socks|http) config_mihomo "$config_type" ;;
        *) echo "不支持的协议"; exit 1 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
\r'* && "$value" != *
DEFAULT_START_PORT=21080
DEFAULT_WS_PATH="/ws"
DEFAULT_UUID=$(cat /proc/sys/kernel/random/uuid)
PUBLIC_IPV4=""
CONFIG_DIR="/etc/mihomo"
CONFIG_FILE="$CONFIG_DIR/config.yaml"
LOG_DIR="/var/log/mihomo"
LOG_FILE="$LOG_DIR/mihomo.log"
BIN_PATH="/usr/local/bin/mihomo"
SERVICE_FILE="/etc/systemd/system/mihomo.service"
CONFIG_BASE_DIR="/root/mihomo"
MIHOMO_FALLBACK_VERSION="v1.19.33"

# 出站策略相关变量，由 set_outbound_policy 设置
OUTBOUND_IP_VERSION=""
OUTBOUND_DESC=""
OUTBOUND_IPV4_DISABLED="false"
DNS_SERVERS=()
LOG_LEVEL=""

# 出口绑定相关变量
EGRESS_MARK_BASE=4096          # fwmark 与路由表编号从这里开始，每个端口 +1
EGRESS_PRIORITY_BASE=1000      # ip rule 优先级从这里开始，每个端口 +1
EGRESS_SCRIPT="/usr/local/sbin/mihomo-egress.sh"
EGRESS_SERVICE="/etc/systemd/system/mihomo-egress.service"
EGRESS_STATE_DIR="/var/lib/mihomo"
EGRESS_STATE_FILE="$EGRESS_STATE_DIR/egress.resources"
EGRESS_DEV=""
EGRESS_GW=""
EGRESS_ADDRS=()

# ==========================================
# 0. 出站策略与日志级别
# ==========================================
set_outbound_policy() {
    OUTBOUND_IP_VERSION="${OUTBOUND_IP_VERSION:-ipv6}"
    case "$OUTBOUND_IP_VERSION" in
        ipv6)
            OUTBOUND_DESC="仅使用 IPv6（IPv4 目标站点不可达）"
            OUTBOUND_IPV4_DISABLED="true"
            DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111")
            ;;
        ipv6-prefer)
            OUTBOUND_DESC="优先使用 IPv6（兼容 IPv4 网站）"
            OUTBOUND_IPV4_DISABLED="false"
            DNS_SERVERS=("8.8.8.8" "1.1.1.1")
            ;;
        *)
            log_error "无效的 OUTBOUND_IP_VERSION: $OUTBOUND_IP_VERSION（可选值：ipv6 | ipv6-prefer）"
            exit 1
            ;;
    esac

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
    require_command ip || return 1
    line=$(ip -6 route show default 2>/dev/null | awk 'NR==1 {print; exit}')
    [[ -n "$line" ]] || return 1
    EGRESS_GW=$(awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$line")
    EGRESS_DEV=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$line")
    [[ -n "$EGRESS_DEV" ]] || return 1
    ip link show dev "$EGRESS_DEV" >/dev/null 2>&1 || {
        log_error "默认 IPv6 路由引用了不存在的接口: $EGRESS_DEV"
        return 1
    }
}

# 收集候选出口地址：手动指定优先；否则取出口网卡上的全局单播 IPv6（2000::/3），
# 排除 deprecated / tentative / temporary（隐私扩展临时地址）
collect_egress_candidates() {
    local available requested
    available=$(ip -o -6 addr show dev "$EGRESS_DEV" scope global 2>/dev/null | awk '
        $0 ~ /deprecated|tentative|temporary/ { next }
        {
            split($4, a, "/")
            addr = tolower(a[1])
            if (addr ~ /^[23][0-9a-f]*:/ && !seen[addr]++) print addr
        }')
    [[ -n "$available" ]] || return 0

    if [[ -n "${EGRESS_IPV6:-}" ]]; then
        while IFS= read -r requested; do
            [[ -n "$requested" ]] || continue
            if grep -qxF "$requested" <<< "$available"; then
                printf '%s\n' "$requested"
            else
                log_warn "手动出口地址 $requested 不是接口 $EGRESS_DEV 上可用的全局 IPv6 地址，已忽略"
            fi
        done < <(tr ',' '\n' <<< "$EGRESS_IPV6" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]' | awk 'NF && !seen[$0]++')
        return 0
    fi
    printf '%s\n' "$available"
}

# 写入出口策略路由脚本：每个端口一个 fwmark、一张路由表、一条带 src 的 default 路由
egress_state_has() {
    local field="$1" value="$2"
    [[ -r "$EGRESS_STATE_FILE" ]] || return 1
    awk -v field="$field" -v value="$value" '
        NF == 3 && $field == value { found=1 }
        END { exit(found ? 0 : 1) }
    ' "$EGRESS_STATE_FILE"
}

check_egress_resource_conflicts() {
    local count="$1" i mark mark_hex prio table rules routes
    if [[ -r "$EGRESS_STATE_FILE" ]] && awk -v base="$EGRESS_MARK_BASE" -v count="$count" '$1 < base || $1 >= base + count {stale=1} END {exit(stale ? 0 : 1)}' "$EGRESS_STATE_FILE"; then
        log_error "现有出口资源数量大于本次配置；请先执行安全卸载清理旧出口规则，再重新配置，避免遗留路由"
        return 1
    fi
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        printf -v mark_hex '%x' "$mark"
        prio=$((EGRESS_PRIORITY_BASE + i))
        table=$mark
        rules=$(ip -6 rule show 2>/dev/null || true)
        routes=$(ip -6 route show table "$table" 2>/dev/null || true)
        if awk -v p="$prio" '$1 ~ /^[0-9]+:$/ {sub(/:$/, "", $1); if ($1 == p) found=1} END {exit(found ? 0 : 1)}' <<< "$rules" && ! egress_state_has 2 "$prio"; then
            log_error "IPv6 rule priority $prio 已被其他程序占用，拒绝覆盖"
            return 1
        fi
        if grep -Eq "fwmark (0x0*${mark_hex}(/[[:xdigit:]x]+)?|${mark})([[:space:]]|$)" <<< "$rules" && ! egress_state_has 1 "$mark"; then
            log_error "fwmark $mark 已被其他程序使用，拒绝覆盖"
            return 1
        fi
        if [[ -n "$routes" ]] && ! egress_state_has 3 "$table"; then
            log_error "IPv6 路由表 $table 已有路由且不属于本脚本，拒绝清空"
            return 1
        fi
    done
}

write_egress_state() {
    local count="$1" i mark prio tmp
    install -d -m 0700 "$EGRESS_STATE_DIR" || return 1
    tmp=$(mktemp "$EGRESS_STATE_DIR/.egress.resources.XXXXXX") || return 1
    chmod 0600 "$tmp"
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        prio=$((EGRESS_PRIORITY_BASE + i))
        printf '%s %s %s\n' "$mark" "$prio" "$mark" >> "$tmp"
    done
    mv -f -- "$tmp" "$EGRESS_STATE_FILE"
    chmod 0600 "$EGRESS_STATE_FILE"
}

write_egress_script() {
    local count="$1"
    local i mark prio addr gw_part=""
    [[ -n "$EGRESS_GW" ]] && gw_part="via $EGRESS_GW "

    install -d -m 0755 "$(dirname "$EGRESS_SCRIPT")" || return 1
    {
        echo "#!/usr/bin/env bash"
        echo "set -euo pipefail"
        echo "# 由 Xraysocks 脚本自动生成，请勿手动修改。生成时间: $(date -Iseconds)"
        echo "# 每个端口：fwmark -> 路由表 -> default 路由（src 指定出口 IPv6）"
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            prio=$((EGRESS_PRIORITY_BASE + i))
            addr=${EGRESS_ADDRS[i]}
            echo "ip -6 rule del fwmark $mark table $mark priority $prio 2>/dev/null || true"
            echo "ip -6 route flush table $mark 2>/dev/null || true"
            echo "ip -6 route replace default ${gw_part}dev $EGRESS_DEV src $addr table $mark"
            echo "ip -6 rule add fwmark $mark table $mark priority $prio"
        done
    } > "$EGRESS_SCRIPT"
    chmod 0755 "$EGRESS_SCRIPT"
}

write_egress_service() {
    cat <<EOF > "$EGRESS_SERVICE"
[Unit]
Description=Mihomo IPv6 egress policy routing
After=network-online.target
Wants=network-online.target
Before=mihomo.service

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
    local start="$1" count="$2"
    local candidates=() valid=() a i

    validate_port_range "$start" "$count" || {
        log_error "出口绑定端口范围无效"
        return 1
    }
    require_command ip || return 1
    require_command systemctl || return 1
    if ! detect_egress_dev_gw; then
        log_error "未找到有效的 IPv6 默认路由，无法配置出口绑定"
        return 1
    fi

    mapfile -t candidates < <(collect_egress_candidates)
    for a in "${candidates[@]}"; do
        [[ -n "$a" ]] && valid+=("$a")
    done
    if (( ${#valid[@]} == 0 )); then
        log_error "接口 $EGRESS_DEV 上没有可用的全局 IPv6 出口地址"
        return 1
    fi

    EGRESS_ADDRS=()
    for ((i=0; i<count; i++)); do
        EGRESS_ADDRS[i]="${valid[$(( i % ${#valid[@]} ))]}"
    done
    check_egress_resource_conflicts "$count" || return 1

    echo ""
    echo "=== 出口 IPv6 分配 ==="
    echo "出口接口: $EGRESS_DEV    网关: ${EGRESS_GW:-（on-link 直连）}"
    echo "可用出口地址数: ${#valid[@]}"
    for ((i=0; i<count; i++)); do
        echo "  端口 $((start + i)) -> 出口 ${EGRESS_ADDRS[i]}"
    done
    if (( count > ${#valid[@]} )); then
        log_warn "端口数 ($count) 多于可用出口地址数 (${#valid[@]})，部分端口将共享出口地址"
    fi

    write_egress_script "$count" || return 1
    write_egress_service
    write_egress_state "$count" || return 1
    systemctl daemon-reload
    systemctl enable mihomo-egress.service >/dev/null 2>&1 || true
    if ! systemctl restart mihomo-egress.service; then
        log_error "出口策略路由应用失败；资源清单已保留以便安全清理，请检查 journalctl -u mihomo-egress"
        return 1
    fi
    echo "出口策略路由已生效"
}

# 清理出口策略路由（卸载时使用）
cleanup_egress() {
    local mark prio table
    if [[ -r "$EGRESS_STATE_FILE" ]]; then
        while read -r mark prio table; do
            [[ "$mark" =~ ^[0-9]+$ && "$prio" =~ ^[0-9]+$ && "$table" =~ ^[0-9]+$ ]] || {
                log_warn "出口资源清单格式异常，停止清理以避免误删系统路由"
                return 1
            }
            ip -6 rule del fwmark "$mark" table "$table" priority "$prio" 2>/dev/null || true
            ip -6 route flush table "$table" 2>/dev/null || true
        done < "$EGRESS_STATE_FILE"
        rm -f -- "$EGRESS_STATE_FILE"
    else
        log_warn "未找到本脚本的出口资源清单；不会按编号范围删除任何系统策略路由"
    fi
    systemctl stop mihomo-egress.service 2>/dev/null || true
    systemctl disable mihomo-egress.service 2>/dev/null || true
    rm -f -- "$EGRESS_SERVICE" "$EGRESS_SCRIPT"
    systemctl daemon-reload
}

# ==========================================
# 3. 环境与安装
# ==========================================
check_port_conflicts() {
    local start="${1:-}" count="${2:-}" i port line local_addr
    if ! command -v ss >/dev/null 2>&1; then return 0; fi
    for ((i=0; i<count; i++)); do
        port=$((start+i))
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            local_addr=$(awk '{print $5}' <<< "$line")
            [[ "$local_addr" == *":$port" ]] || continue
            if [[ "$line" != *'"mihomo"'* ]]; then
                log_error "端口 $port 已被其他进程占用：$line"
                return 1
            fi
        done < <(ss -H -lntup 2>/dev/null || true)
    done
}

# 写入 mihomo 服务单元。CAP_NET_ADMIN 用于 routing-mark（SO_MARK）；非 root 运行时必须授予
write_service_unit() {
    cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=Mihomo Daemon
After=network-online.target mihomo-egress.service
Wants=network-online.target mihomo-egress.service

[Service]
Type=simple
User=nobody
Group=$(detect_group)
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=$BIN_PATH -d $CONFIG_DIR
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

install_mihomo() {
    echo "安装最新版 Mihomo (Clash Meta)..."

    # 先安装依赖，再检查命令是否存在
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y unzip jq wget curl qrencode openssl iproute2
    elif command -v yum >/dev/null 2>&1; then
        yum install -y unzip jq wget curl qrencode openssl iproute
    fi

    require_command curl || exit 1
    require_command jq || exit 1
    require_command gunzip || exit 1
    require_command ip || exit 1

    local arch
    arch=$(uname -m)
    local download_arch=""
    if [[ "$arch" == "x86_64" ]]; then download_arch="amd64"
    elif [[ "$arch" == "aarch64" ]]; then download_arch="arm64"
    else log_error "不支持的架构: $arch"; exit 1; fi

    echo "正在获取 Mihomo 最新版本..."
    local latest_version
    latest_version=$(curl -fsS --max-time 10 https://api.github.com/repos/MetaCubeX/mihomo/releases/latest 2>/dev/null | jq -r .tag_name 2>/dev/null || true)
    if [[ -z "$latest_version" || "$latest_version" == "null" ]]; then
        log_warn "无法获取最新版本，使用回退版本 $MIHOMO_FALLBACK_VERSION"
        latest_version="$MIHOMO_FALLBACK_VERSION"
    fi

    local download_url="https://github.com/MetaCubeX/mihomo/releases/download/${latest_version}/mihomo-linux-${download_arch}-${latest_version}.gz"
    echo "下载 Mihomo: $download_url"

    if ! curl -fsSL -o /tmp/mihomo.gz "$download_url"; then
        log_error "Mihomo 下载失败"
        exit 1
    fi

    gunzip -f /tmp/mihomo.gz && mv /tmp/mihomo "$BIN_PATH" && chmod +x "$BIN_PATH" && rm -f /tmp/mihomo*

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR" "$LOG_DIR"
    touch "$LOG_FILE"
    chown nobody:"$(detect_group)" "$LOG_FILE" 2>/dev/null || true
    chmod 0640 "$LOG_FILE"

    write_service_unit
    systemctl enable mihomo.service
    echo "Mihomo 安装完成."
}

# ==========================================
# 4. 配置生成
# ==========================================
generate_mihomo_config() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="${4:-}"
    local ws_path="${5:-}"
    local proxy_user="${6:-}"
    local proxy_pass="${7:-}"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -- "$CONFIG_FILE" "${CONFIG_FILE}.bak.${timestamp}"
        chown nobody:"$(detect_group)" "${CONFIG_FILE}.bak.${timestamp}" 2>/dev/null || true
        chmod 0640 "${CONFIG_FILE}.bak.${timestamp}"
    fi

    cat <<EOF > "$CONFIG_FILE"
# Mihomo 服务端配置 - 出站策略: $OUTBOUND_IP_VERSION
# 生成时间: $(date -Iseconds)
allow-lan: true
bind-address: '*'
mode: rule
log-level: $LOG_LEVEL
log-file: $LOG_FILE
ipv6: true
ip-version: $OUTBOUND_IP_VERSION
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: true
  enhanced-mode: normal
  nameserver:
EOF
    for dns in "${DNS_SERVERS[@]}"; do
        echo "    - $dns" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

listeners:
EOF

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        if [[ "$config_type" == "vmess" ]]; then
            # mihomo 入站 VMess 的 WebSocket 路径字段是 ws-path
            cat <<EOF >> "$CONFIG_FILE"
  - name: vmess-$port
    type: vmess
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        uuid: $uuid
        alterId: 0
    ws-path: "$ws_path"
EOF
        elif [[ "$config_type" == "socks" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: socks-$port
    type: socks
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        elif [[ "$config_type" == "http" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: http-$port
    type: http
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        fi
    done

    # 每个端口一个带 routing-mark 的 direct 出站，绑定到对应的出口 IPv6
    cat <<EOF >> "$CONFIG_FILE"

proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        cat <<EOF >> "$CONFIG_FILE"
  - name: EGRESS-$port
    type: direct
    udp: true
    ip-version: $OUTBOUND_IP_VERSION
    routing-mark: $((EGRESS_MARK_BASE + i))
EOF
    done

    cat <<EOF >> "$CONFIG_FILE"

proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        echo "      - EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

rules:
EOF
    # 按入站端口分流到对应出口
    for ((i=0; i<port_count; i++)); do
        echo "  - IN-PORT,$((start_port + i)),EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    # 纯 IPv6 策略下拒绝 IPv4 字面量目标
    if [[ "$OUTBOUND_IP_VERSION" == "ipv6" ]]; then
        echo "  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve" >> "$CONFIG_FILE"
    fi
    echo "  - MATCH,PROXY" >> "$CONFIG_FILE"

    chown nobody:"$(detect_group)" "$CONFIG_FILE" 2>/dev/null || true
    chmod 0640 "$CONFIG_FILE"
    chmod 0750 "$CONFIG_DIR"
    echo "配置文件已生成: $CONFIG_FILE"
}

# ==========================================
# 5. 配置导出模块
# ==========================================
generate_config_files() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="$4"
    local ws_path="$5"
    local proxy_user="$6"
    local proxy_pass="$7"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    local share_dir="$CONFIG_BASE_DIR/${config_type}_config_$timestamp"
    install -d -m 0700 "$share_dir" "$share_dir/json" "$share_dir/clients" "$share_dir/qrcodes" "$share_dir/import"
    local share_file="$share_dir/${config_type}_config.txt"

    local user_uri="" pass_uri=""
    if [[ -n "$proxy_user" ]]; then
        user_uri=$(jq -nr --arg value "$proxy_user" '$value | @uri')
        pass_uri=$(jq -nr --arg value "$proxy_pass" '$value | @uri')
    fi

    echo "=== Mihomo ${config_type^^} 配置信息 ===" > "$share_file"
    echo "生成时间: $(date)" >> "$share_file"
    echo "协议类型: $config_type" >> "$share_file"
    echo "起始端口: $start_port" >> "$share_file"
    echo "结束端口: $((start_port + port_count - 1))" >> "$share_file"
    echo "对外连接服务器 IPv4: $PUBLIC_IPV4" >> "$share_file"
    echo "出站策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)" >> "$share_file"
    echo "" >> "$share_file"

    local tmp_v2rayn="$share_dir/clients/v2rayn_config.json"
    local tmp_import="$share_dir/import/import_links.txt"
    printf '{\n    "version": "1.0",\n    "remarks": "Mihomo IPv6 配置",\n    "servers": [\n' > "$tmp_v2rayn"

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        local link=""
        echo "=== 配置 $((i + 1)) ===" >> "$share_file"
        echo "服务器: $PUBLIC_IPV4" >> "$share_file"
        echo "端口: $port" >> "$share_file"
        echo "出口IPv6: ${EGRESS_ADDRS[i]}" >> "$share_file"

        if [[ "$config_type" == "vmess" ]]; then
            echo "协议: VMess + WebSocket" >> "$share_file"
            echo "UUID: $uuid" >> "$share_file"
            echo "WebSocket路径: $ws_path" >> "$share_file"

            local vmess_json
            vmess_json=$(cat <<JSON
{
  "v": "2",
  "ps": "Mihomo-IPv6-${port}",
  "add": "$PUBLIC_IPV4",
  "port": "$port",
  "id": "$uuid",
  "aid": "0",
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "",
  "path": "$ws_path",
  "tls": ""
}
JSON
            )
            local vmess_base64
            vmess_base64=$(printf '%s' "$vmess_json" | base64 -w 0)
            link="vmess://$vmess_base64"
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

            if [ "$i" -gt 0 ]; then echo "," >> "$tmp_v2rayn"; fi
            cat <<EOF >> "$tmp_v2rayn"
        {
            "address": "$PUBLIC_IPV4",
            "port": $port,
            "id": "$uuid",
            "alterId": 0,
            "security": "auto",
            "network": "ws",
            "path": "$ws_path",
            "remarks": "Mihomo-IPv6-${port}"
        }
EOF

        elif [[ "$config_type" == "socks" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: SOCKS5 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="socks5h://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: SOCKS5 (无认证)" >> "$share_file"
                link="socks5h://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

        elif [[ "$config_type" == "http" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: HTTP代理 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="http://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: HTTP代理 (无认证)" >> "$share_file"
                link="http://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"
        fi
        echo "" >> "$share_file"

        if command -v qrencode >/dev/null 2>&1 && [[ -n "$link" ]]; then
            local qr_file="$share_dir/qrcodes/${config_type}_${port}.png"
            qrencode -s 6 -l H -o "$qr_file" "$link"
        fi
    done
    printf '    ]\n}\n' >> "$tmp_v2rayn"
    chmod 0600 "$share_file" "$tmp_v2rayn" "$tmp_import"

    cat <<EOF > "$share_dir/json/metadata.json"
{
    "protocol": "$config_type",
    "timestamp": "$(date -Iseconds)",
    "outbound_ip_version": "$OUTBOUND_IP_VERSION",
    "ipv4_outbound_disabled": $OUTBOUND_IPV4_DISABLED,
    "egress_dev": "$EGRESS_DEV",
    "servers": [
        {"port": $start_port, "count": $port_count}
    ]
}
EOF

    chmod 0600 "$share_dir/json/metadata.json"
    find "$share_dir/qrcodes" -type f -exec chmod 0600 {} + 2>/dev/null || true
    echo -e "\033[32m=== 配置文件已生成 ===\033[0m"
    echo -e "所有文件已保存至: \033[36m$share_dir\033[0m"
    echo -e "  - 文本说明: \033[36m$share_file\033[0m"
    echo -e "  - 二维码: \033[36m$share_dir/qrcodes/\033[0m"
    echo -e "  - 导入链接: \033[36m$tmp_import\033[0m"
    echo -e "  - v2rayN配置: \033[36m$tmp_v2rayn\033[0m"
}

# ==========================================
# 6. 主配置逻辑
# ==========================================
config_mihomo() {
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
            read -r -p "用户名 (默认: mihomoadmin): " PROXY_USER
            PROXY_USER=${PROXY_USER:-mihomoadmin}
            DEFAULT_PASS=$(openssl rand -base64 12 | tr -d '=+/' | cut -c1-16)
            read -r -p "密码 (默认: $DEFAULT_PASS): " input_pass
            PROXY_PASS=${input_pass:-$DEFAULT_PASS}
        fi
    fi

    # 先检测出口并分配地址（端口与出口一一对应）
    prepare_egress "$START_PORT" "$PORT_COUNT" || return 1

    generate_mihomo_config "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS"

    echo -e "\n测试配置..."
    if ! "$BIN_PATH" -t -d "$CONFIG_DIR"; then
        log_error "配置校验失败，请检查日志"
        return 1
    fi

    write_service_unit
    systemctl restart mihomo.service
    sleep 1
    if ! systemctl is-active --quiet mihomo.service; then
        log_error "Mihomo 启动失败，请执行 journalctl -u mihomo -n 20 查看日志"
        return 1
    fi
    echo -e "\033[32mMihomo 服务启动成功\033[0m"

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
    echo -e "\n\033[34m=== 连接统计功能 ===\033[0m"
    if [ ! -f "$LOG_FILE" ]; then
        echo "错误：日志文件 $LOG_FILE 不存在" >&2
        exit 1
    fi

    echo -e "\033[36m最近1000行日志中的连接IP:\033[0m"
    tail -n 1000 "$LOG_FILE" | grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20

    echo -e "\n\033[36m历史连接TOP20:\033[0m"
    grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' "$LOG_FILE" | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20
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
    echo "配置系统 BBR 加速..."
    require_command sysctl || return 1

    local available
    available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
    if ! grep -qw bbr <<< "$available"; then
        log_error "当前内核未提供 BBR，拒绝下载并执行未经校验的第三方安装脚本"
        return 1
    fi

    cat > /etc/sysctl.d/99-mihomo-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    chmod 0644 /etc/sysctl.d/99-mihomo-bbr.conf

    if ! sysctl --system; then
        rm -f /etc/sysctl.d/99-mihomo-bbr.conf
        log_error "BBR sysctl 配置应用失败，已移除本次配置文件"
        return 1
    fi

    if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != "bbr" ]]; then
        log_error "BBR 未能启用，请检查内核与系统日志"
        return 1
    fi
    echo "BBR 已启用并持久化，无需执行第三方远程安装脚本。"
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

reinstall_mihomo() {
    echo "=== 一键重装 Mihomo ==="
    local keep=""
    read -r -p "是否保留现有配置? (y/N): " keep
    systemctl stop mihomo.service 2>/dev/null || true
    rm -f "$BIN_PATH"
    if [[ ! "$keep" =~ ^[Yy]$ ]]; then
        rm -rf "$CONFIG_DIR" "$LOG_DIR"
    fi
    install_mihomo
    if [[ -f "$CONFIG_FILE" ]]; then
        systemctl restart mihomo.service
        echo "服务已重启，使用原配置。"
    else
        echo "重装完成，请重新运行脚本生成配置。"
    fi
}

uninstall_mihomo() {
    echo "=== 一键完全卸载 Mihomo ==="
    local confirm=""
    read -r -p "确认完全卸载? 输入 yes 继续: " confirm
    [[ "$confirm" == "yes" ]] || return 1

    cleanup_egress
    systemctl stop mihomo.service 2>/dev/null || true
    systemctl disable mihomo.service 2>/dev/null || true
    rm -f "$SERVICE_FILE"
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
        "reinstall") reinstall_mihomo; exit 0 ;;
        "uninstall") uninstall_mihomo; exit 0 ;;
        "stats") stats_ips; exit 0 ;;
        "list") list_configs; exit 0 ;;
        "egress") show_egress; exit 0 ;;
        "bbr") install_bbr; exit 0 ;;
        "bbr-status") check_bbr_status; exit 0 ;;
    esac

    echo -e "\033[36m=== Mihomo 服务端配置脚本 v${SCRIPT_VERSION} ===\033[0m"
    echo "功能: 出站策略 $OUTBOUND_IP_VERSION（$OUTBOUND_DESC）+ 每端口独立 IPv6 出口 + 配置导出至 $CONFIG_BASE_DIR"

    if [[ ! -x "$BIN_PATH" ]]; then
        echo "未检测到 Mihomo，正在安装..."
        install_mihomo
    fi

    interactive_select_public_ipv4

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
        echo "8) 一键重装 Mihomo"
        echo "9) 一键完全卸载 Mihomo"
        echo "10) 查看出口绑定状态"
        read -r -p "选择 (1-10): " choice
        case $choice in
            1) config_type="vmess" ;;
            2) config_type="socks" ;;
            3) config_type="http" ;;
            4) install_bbr; exit 0 ;;
            5) check_bbr_status; exit 0 ;;
            6) stats_ips; exit 0 ;;
            7) list_configs; exit 0 ;;
            8) reinstall_mihomo; exit 0 ;;
            9) uninstall_mihomo; exit 0 ;;
            10) show_egress; exit 0 ;;
            *) exit 1 ;;
        esac
    fi

    case $config_type in
        vmess|socks|http) config_mihomo "$config_type" ;;
        *) echo "不支持的协议"; exit 1 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
\t'* ]] || {
        log_error "$label 不能包含换行或制表符"
        return 1
    }
}

yaml_quote() {
    jq -Rn --arg value "$1" '$value'
}

DEFAULT_START_PORT=21080
DEFAULT_WS_PATH="/ws"
DEFAULT_UUID=$(cat /proc/sys/kernel/random/uuid)
PUBLIC_IPV4=""
CONFIG_DIR="/etc/mihomo"
CONFIG_FILE="$CONFIG_DIR/config.yaml"
LOG_DIR="/var/log/mihomo"
LOG_FILE="$LOG_DIR/mihomo.log"
BIN_PATH="/usr/local/bin/mihomo"
SERVICE_FILE="/etc/systemd/system/mihomo.service"
CONFIG_BASE_DIR="/root/mihomo"
MIHOMO_FALLBACK_VERSION="v1.19.33"

# 出站策略相关变量，由 set_outbound_policy 设置
OUTBOUND_IP_VERSION=""
OUTBOUND_DESC=""
OUTBOUND_IPV4_DISABLED="false"
DNS_SERVERS=()
LOG_LEVEL=""

# 出口绑定相关变量
EGRESS_MARK_BASE=4096          # fwmark 与路由表编号从这里开始，每个端口 +1
EGRESS_PRIORITY_BASE=1000      # ip rule 优先级从这里开始，每个端口 +1
EGRESS_SCRIPT="/usr/local/sbin/mihomo-egress.sh"
EGRESS_SERVICE="/etc/systemd/system/mihomo-egress.service"
EGRESS_STATE_DIR="/var/lib/mihomo"
EGRESS_STATE_FILE="$EGRESS_STATE_DIR/egress.resources"
EGRESS_DEV=""
EGRESS_GW=""
EGRESS_ADDRS=()

# ==========================================
# 0. 出站策略与日志级别
# ==========================================
set_outbound_policy() {
    OUTBOUND_IP_VERSION="${OUTBOUND_IP_VERSION:-ipv6}"
    case "$OUTBOUND_IP_VERSION" in
        ipv6)
            OUTBOUND_DESC="仅使用 IPv6（IPv4 目标站点不可达）"
            OUTBOUND_IPV4_DISABLED="true"
            DNS_SERVERS=("2001:4860:4860::8888" "2606:4700:4700::1111")
            ;;
        ipv6-prefer)
            OUTBOUND_DESC="优先使用 IPv6（兼容 IPv4 网站）"
            OUTBOUND_IPV4_DISABLED="false"
            DNS_SERVERS=("8.8.8.8" "1.1.1.1")
            ;;
        *)
            log_error "无效的 OUTBOUND_IP_VERSION: $OUTBOUND_IP_VERSION（可选值：ipv6 | ipv6-prefer）"
            exit 1
            ;;
    esac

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
    require_command ip || return 1
    line=$(ip -6 route show default 2>/dev/null | awk 'NR==1 {print; exit}')
    [[ -n "$line" ]] || return 1
    EGRESS_GW=$(awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$line")
    EGRESS_DEV=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$line")
    [[ -n "$EGRESS_DEV" ]] || return 1
    ip link show dev "$EGRESS_DEV" >/dev/null 2>&1 || {
        log_error "默认 IPv6 路由引用了不存在的接口: $EGRESS_DEV"
        return 1
    }
}

# 收集候选出口地址：手动指定优先；否则取出口网卡上的全局单播 IPv6（2000::/3），
# 排除 deprecated / tentative / temporary（隐私扩展临时地址）
collect_egress_candidates() {
    local available requested
    available=$(ip -o -6 addr show dev "$EGRESS_DEV" scope global 2>/dev/null | awk '
        $0 ~ /deprecated|tentative|temporary/ { next }
        {
            split($4, a, "/")
            addr = tolower(a[1])
            if (addr ~ /^[23][0-9a-f]*:/ && !seen[addr]++) print addr
        }')
    [[ -n "$available" ]] || return 0

    if [[ -n "${EGRESS_IPV6:-}" ]]; then
        while IFS= read -r requested; do
            [[ -n "$requested" ]] || continue
            if grep -qxF "$requested" <<< "$available"; then
                printf '%s\n' "$requested"
            else
                log_warn "手动出口地址 $requested 不是接口 $EGRESS_DEV 上可用的全局 IPv6 地址，已忽略"
            fi
        done < <(tr ',' '\n' <<< "$EGRESS_IPV6" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]' | awk 'NF && !seen[$0]++')
        return 0
    fi
    printf '%s\n' "$available"
}

# 写入出口策略路由脚本：每个端口一个 fwmark、一张路由表、一条带 src 的 default 路由
egress_state_has() {
    local field="$1" value="$2"
    [[ -r "$EGRESS_STATE_FILE" ]] || return 1
    awk -v field="$field" -v value="$value" '
        NF == 3 && $field == value { found=1 }
        END { exit(found ? 0 : 1) }
    ' "$EGRESS_STATE_FILE"
}

check_egress_resource_conflicts() {
    local count="$1" i mark mark_hex prio table rules routes
    if [[ -r "$EGRESS_STATE_FILE" ]] && awk -v base="$EGRESS_MARK_BASE" -v count="$count" '$1 < base || $1 >= base + count {stale=1} END {exit(stale ? 0 : 1)}' "$EGRESS_STATE_FILE"; then
        log_error "现有出口资源数量大于本次配置；请先执行安全卸载清理旧出口规则，再重新配置，避免遗留路由"
        return 1
    fi
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        printf -v mark_hex '%x' "$mark"
        prio=$((EGRESS_PRIORITY_BASE + i))
        table=$mark
        rules=$(ip -6 rule show 2>/dev/null || true)
        routes=$(ip -6 route show table "$table" 2>/dev/null || true)
        if awk -v p="$prio" '$1 ~ /^[0-9]+:$/ {sub(/:$/, "", $1); if ($1 == p) found=1} END {exit(found ? 0 : 1)}' <<< "$rules" && ! egress_state_has 2 "$prio"; then
            log_error "IPv6 rule priority $prio 已被其他程序占用，拒绝覆盖"
            return 1
        fi
        if grep -Eq "fwmark (0x0*${mark_hex}(/[[:xdigit:]x]+)?|${mark})([[:space:]]|$)" <<< "$rules" && ! egress_state_has 1 "$mark"; then
            log_error "fwmark $mark 已被其他程序使用，拒绝覆盖"
            return 1
        fi
        if [[ -n "$routes" ]] && ! egress_state_has 3 "$table"; then
            log_error "IPv6 路由表 $table 已有路由且不属于本脚本，拒绝清空"
            return 1
        fi
    done
}

write_egress_state() {
    local count="$1" i mark prio tmp
    install -d -m 0700 "$EGRESS_STATE_DIR" || return 1
    tmp=$(mktemp "$EGRESS_STATE_DIR/.egress.resources.XXXXXX") || return 1
    chmod 0600 "$tmp"
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        prio=$((EGRESS_PRIORITY_BASE + i))
        printf '%s %s %s\n' "$mark" "$prio" "$mark" >> "$tmp"
    done
    mv -f -- "$tmp" "$EGRESS_STATE_FILE"
    chmod 0600 "$EGRESS_STATE_FILE"
}

write_egress_script() {
    local count="$1"
    local i mark prio addr gw_part=""
    [[ -n "$EGRESS_GW" ]] && gw_part="via $EGRESS_GW "

    install -d -m 0755 "$(dirname "$EGRESS_SCRIPT")" || return 1
    {
        echo "#!/usr/bin/env bash"
        echo "set -euo pipefail"
        echo "# 由 Xraysocks 脚本自动生成，请勿手动修改。生成时间: $(date -Iseconds)"
        echo "# 每个端口：fwmark -> 路由表 -> default 路由（src 指定出口 IPv6）"
        for ((i=0; i<count; i++)); do
            mark=$((EGRESS_MARK_BASE + i))
            prio=$((EGRESS_PRIORITY_BASE + i))
            addr=${EGRESS_ADDRS[i]}
            echo "ip -6 rule del fwmark $mark table $mark priority $prio 2>/dev/null || true"
            echo "ip -6 route flush table $mark 2>/dev/null || true"
            echo "ip -6 route replace default ${gw_part}dev $EGRESS_DEV src $addr table $mark"
            echo "ip -6 rule add fwmark $mark table $mark priority $prio"
        done
    } > "$EGRESS_SCRIPT"
    chmod 0755 "$EGRESS_SCRIPT"
}

write_egress_service() {
    cat <<EOF > "$EGRESS_SERVICE"
[Unit]
Description=Mihomo IPv6 egress policy routing
After=network-online.target
Wants=network-online.target
Before=mihomo.service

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
    local start="$1" count="$2"
    local candidates=() valid=() a i

    validate_port_range "$start" "$count" || {
        log_error "出口绑定端口范围无效"
        return 1
    }
    require_command ip || return 1
    require_command systemctl || return 1
    if ! detect_egress_dev_gw; then
        log_error "未找到有效的 IPv6 默认路由，无法配置出口绑定"
        return 1
    fi

    mapfile -t candidates < <(collect_egress_candidates)
    for a in "${candidates[@]}"; do
        [[ -n "$a" ]] && valid+=("$a")
    done
    if (( ${#valid[@]} == 0 )); then
        log_error "接口 $EGRESS_DEV 上没有可用的全局 IPv6 出口地址"
        return 1
    fi

    EGRESS_ADDRS=()
    for ((i=0; i<count; i++)); do
        EGRESS_ADDRS[i]="${valid[$(( i % ${#valid[@]} ))]}"
    done
    check_egress_resource_conflicts "$count" || return 1

    echo ""
    echo "=== 出口 IPv6 分配 ==="
    echo "出口接口: $EGRESS_DEV    网关: ${EGRESS_GW:-（on-link 直连）}"
    echo "可用出口地址数: ${#valid[@]}"
    for ((i=0; i<count; i++)); do
        echo "  端口 $((start + i)) -> 出口 ${EGRESS_ADDRS[i]}"
    done
    if (( count > ${#valid[@]} )); then
        log_warn "端口数 ($count) 多于可用出口地址数 (${#valid[@]})，部分端口将共享出口地址"
    fi

    write_egress_script "$count" || return 1
    write_egress_service
    write_egress_state "$count" || return 1
    systemctl daemon-reload
    systemctl enable mihomo-egress.service >/dev/null 2>&1 || true
    if ! systemctl restart mihomo-egress.service; then
        log_error "出口策略路由应用失败；资源清单已保留以便安全清理，请检查 journalctl -u mihomo-egress"
        return 1
    fi
    echo "出口策略路由已生效"
}

# 清理出口策略路由（卸载时使用）
cleanup_egress() {
    local mark prio table
    if [[ -r "$EGRESS_STATE_FILE" ]]; then
        while read -r mark prio table; do
            [[ "$mark" =~ ^[0-9]+$ && "$prio" =~ ^[0-9]+$ && "$table" =~ ^[0-9]+$ ]] || {
                log_warn "出口资源清单格式异常，停止清理以避免误删系统路由"
                return 1
            }
            ip -6 rule del fwmark "$mark" table "$table" priority "$prio" 2>/dev/null || true
            ip -6 route flush table "$table" 2>/dev/null || true
        done < "$EGRESS_STATE_FILE"
        rm -f -- "$EGRESS_STATE_FILE"
    else
        log_warn "未找到本脚本的出口资源清单；不会按编号范围删除任何系统策略路由"
    fi
    systemctl stop mihomo-egress.service 2>/dev/null || true
    systemctl disable mihomo-egress.service 2>/dev/null || true
    rm -f -- "$EGRESS_SERVICE" "$EGRESS_SCRIPT"
    systemctl daemon-reload
}

# ==========================================
# 3. 环境与安装
# ==========================================
check_port_conflicts() {
    local start="${1:-}" count="${2:-}" i port line local_addr
    if ! command -v ss >/dev/null 2>&1; then return 0; fi
    for ((i=0; i<count; i++)); do
        port=$((start+i))
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            local_addr=$(awk '{print $5}' <<< "$line")
            [[ "$local_addr" == *":$port" ]] || continue
            if [[ "$line" != *'"mihomo"'* ]]; then
                log_error "端口 $port 已被其他进程占用：$line"
                return 1
            fi
        done < <(ss -H -lntup 2>/dev/null || true)
    done
}

# 写入 mihomo 服务单元。CAP_NET_ADMIN 用于 routing-mark（SO_MARK）；非 root 运行时必须授予
write_service_unit() {
    cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=Mihomo Daemon
After=network-online.target mihomo-egress.service
Wants=network-online.target mihomo-egress.service

[Service]
Type=simple
User=nobody
Group=$(detect_group)
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=$BIN_PATH -d $CONFIG_DIR
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

install_mihomo() {
    echo "安装最新版 Mihomo (Clash Meta)..."

    # 先安装依赖，再检查命令是否存在
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y unzip jq wget curl qrencode openssl iproute2
    elif command -v yum >/dev/null 2>&1; then
        yum install -y unzip jq wget curl qrencode openssl iproute
    fi

    require_command curl || exit 1
    require_command jq || exit 1
    require_command gunzip || exit 1
    require_command ip || exit 1

    local arch
    arch=$(uname -m)
    local download_arch=""
    if [[ "$arch" == "x86_64" ]]; then download_arch="amd64"
    elif [[ "$arch" == "aarch64" ]]; then download_arch="arm64"
    else log_error "不支持的架构: $arch"; exit 1; fi

    echo "正在获取 Mihomo 最新版本..."
    local latest_version
    latest_version=$(curl -fsS --max-time 10 https://api.github.com/repos/MetaCubeX/mihomo/releases/latest 2>/dev/null | jq -r .tag_name 2>/dev/null || true)
    if [[ -z "$latest_version" || "$latest_version" == "null" ]]; then
        log_warn "无法获取最新版本，使用回退版本 $MIHOMO_FALLBACK_VERSION"
        latest_version="$MIHOMO_FALLBACK_VERSION"
    fi

    local download_url="https://github.com/MetaCubeX/mihomo/releases/download/${latest_version}/mihomo-linux-${download_arch}-${latest_version}.gz"
    echo "下载 Mihomo: $download_url"

    if ! curl -fsSL -o /tmp/mihomo.gz "$download_url"; then
        log_error "Mihomo 下载失败"
        exit 1
    fi

    gunzip -f /tmp/mihomo.gz && mv /tmp/mihomo "$BIN_PATH" && chmod +x "$BIN_PATH" && rm -f /tmp/mihomo*

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR" "$LOG_DIR"
    touch "$LOG_FILE"
    chown nobody:"$(detect_group)" "$LOG_FILE" 2>/dev/null || true
    chmod 0640 "$LOG_FILE"

    write_service_unit
    systemctl enable mihomo.service
    echo "Mihomo 安装完成."
}

# ==========================================
# 4. 配置生成
# ==========================================
generate_mihomo_config() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="${4:-}"
    local ws_path="${5:-}"
    local proxy_user="${6:-}"
    local proxy_pass="${7:-}"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -- "$CONFIG_FILE" "${CONFIG_FILE}.bak.${timestamp}"
        chown nobody:"$(detect_group)" "${CONFIG_FILE}.bak.${timestamp}" 2>/dev/null || true
        chmod 0640 "${CONFIG_FILE}.bak.${timestamp}"
    fi

    cat <<EOF > "$CONFIG_FILE"
# Mihomo 服务端配置 - 出站策略: $OUTBOUND_IP_VERSION
# 生成时间: $(date -Iseconds)
allow-lan: true
bind-address: '*'
mode: rule
log-level: $LOG_LEVEL
log-file: $LOG_FILE
ipv6: true
ip-version: $OUTBOUND_IP_VERSION
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: true
  enhanced-mode: normal
  nameserver:
EOF
    for dns in "${DNS_SERVERS[@]}"; do
        echo "    - $dns" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

listeners:
EOF

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        if [[ "$config_type" == "vmess" ]]; then
            # mihomo 入站 VMess 的 WebSocket 路径字段是 ws-path
            cat <<EOF >> "$CONFIG_FILE"
  - name: vmess-$port
    type: vmess
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        uuid: $uuid
        alterId: 0
    ws-path: "$ws_path"
EOF
        elif [[ "$config_type" == "socks" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: socks-$port
    type: socks
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        elif [[ "$config_type" == "http" ]]; then
            cat <<EOF >> "$CONFIG_FILE"
  - name: http-$port
    type: http
    port: $port
    listen: 0.0.0.0
EOF
            if [[ -n "$proxy_user" ]]; then
                cat <<EOF >> "$CONFIG_FILE"
    users:
      - username: "$proxy_user"
        password: "$proxy_pass"
EOF
            fi
        fi
    done

    # 每个端口一个带 routing-mark 的 direct 出站，绑定到对应的出口 IPv6
    cat <<EOF >> "$CONFIG_FILE"

proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        cat <<EOF >> "$CONFIG_FILE"
  - name: EGRESS-$port
    type: direct
    udp: true
    ip-version: $OUTBOUND_IP_VERSION
    routing-mark: $((EGRESS_MARK_BASE + i))
EOF
    done

    cat <<EOF >> "$CONFIG_FILE"

proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        echo "      - EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    cat <<EOF >> "$CONFIG_FILE"

rules:
EOF
    # 按入站端口分流到对应出口
    for ((i=0; i<port_count; i++)); do
        echo "  - IN-PORT,$((start_port + i)),EGRESS-$((start_port + i))" >> "$CONFIG_FILE"
    done

    # 纯 IPv6 策略下拒绝 IPv4 字面量目标
    if [[ "$OUTBOUND_IP_VERSION" == "ipv6" ]]; then
        echo "  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve" >> "$CONFIG_FILE"
    fi
    echo "  - MATCH,PROXY" >> "$CONFIG_FILE"

    chown nobody:"$(detect_group)" "$CONFIG_FILE" 2>/dev/null || true
    chmod 0640 "$CONFIG_FILE"
    chmod 0750 "$CONFIG_DIR"
    echo "配置文件已生成: $CONFIG_FILE"
}

# ==========================================
# 5. 配置导出模块
# ==========================================
generate_config_files() {
    local config_type="$1"
    local start_port="$2"
    local port_count="$3"
    local uuid="$4"
    local ws_path="$5"
    local proxy_user="$6"
    local proxy_pass="$7"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local i

    local share_dir="$CONFIG_BASE_DIR/${config_type}_config_$timestamp"
    install -d -m 0700 "$share_dir" "$share_dir/json" "$share_dir/clients" "$share_dir/qrcodes" "$share_dir/import"
    local share_file="$share_dir/${config_type}_config.txt"

    local user_uri="" pass_uri=""
    if [[ -n "$proxy_user" ]]; then
        user_uri=$(jq -nr --arg value "$proxy_user" '$value | @uri')
        pass_uri=$(jq -nr --arg value "$proxy_pass" '$value | @uri')
    fi

    echo "=== Mihomo ${config_type^^} 配置信息 ===" > "$share_file"
    echo "生成时间: $(date)" >> "$share_file"
    echo "协议类型: $config_type" >> "$share_file"
    echo "起始端口: $start_port" >> "$share_file"
    echo "结束端口: $((start_port + port_count - 1))" >> "$share_file"
    echo "对外连接服务器 IPv4: $PUBLIC_IPV4" >> "$share_file"
    echo "出站策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)" >> "$share_file"
    echo "" >> "$share_file"

    local tmp_v2rayn="$share_dir/clients/v2rayn_config.json"
    local tmp_import="$share_dir/import/import_links.txt"
    printf '{\n    "version": "1.0",\n    "remarks": "Mihomo IPv6 配置",\n    "servers": [\n' > "$tmp_v2rayn"

    for ((i=0; i<port_count; i++)); do
        local port=$((start_port + i))
        local link=""
        echo "=== 配置 $((i + 1)) ===" >> "$share_file"
        echo "服务器: $PUBLIC_IPV4" >> "$share_file"
        echo "端口: $port" >> "$share_file"
        echo "出口IPv6: ${EGRESS_ADDRS[i]}" >> "$share_file"

        if [[ "$config_type" == "vmess" ]]; then
            echo "协议: VMess + WebSocket" >> "$share_file"
            echo "UUID: $uuid" >> "$share_file"
            echo "WebSocket路径: $ws_path" >> "$share_file"

            local vmess_json
            vmess_json=$(cat <<JSON
{
  "v": "2",
  "ps": "Mihomo-IPv6-${port}",
  "add": "$PUBLIC_IPV4",
  "port": "$port",
  "id": "$uuid",
  "aid": "0",
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "",
  "path": "$ws_path",
  "tls": ""
}
JSON
            )
            local vmess_base64
            vmess_base64=$(printf '%s' "$vmess_json" | base64 -w 0)
            link="vmess://$vmess_base64"
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

            if [ "$i" -gt 0 ]; then echo "," >> "$tmp_v2rayn"; fi
            cat <<EOF >> "$tmp_v2rayn"
        {
            "address": "$PUBLIC_IPV4",
            "port": $port,
            "id": "$uuid",
            "alterId": 0,
            "security": "auto",
            "network": "ws",
            "path": "$ws_path",
            "remarks": "Mihomo-IPv6-${port}"
        }
EOF

        elif [[ "$config_type" == "socks" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: SOCKS5 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="socks5h://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: SOCKS5 (无认证)" >> "$share_file"
                link="socks5h://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"

        elif [[ "$config_type" == "http" ]]; then
            if [[ -n "$proxy_user" ]]; then
                echo "协议: HTTP代理 (带认证)" >> "$share_file"
                echo "用户名: $proxy_user" >> "$share_file"
                echo "密码: $proxy_pass" >> "$share_file"
                link="http://$user_uri:$pass_uri@$PUBLIC_IPV4:$port"
            else
                echo "协议: HTTP代理 (无认证)" >> "$share_file"
                link="http://$PUBLIC_IPV4:$port"
            fi
            echo "分享链接: $link" >> "$share_file"
            echo "$link" >> "$tmp_import"
        fi
        echo "" >> "$share_file"

        if command -v qrencode >/dev/null 2>&1 && [[ -n "$link" ]]; then
            local qr_file="$share_dir/qrcodes/${config_type}_${port}.png"
            qrencode -s 6 -l H -o "$qr_file" "$link"
        fi
    done
    printf '    ]\n}\n' >> "$tmp_v2rayn"
    chmod 0600 "$share_file" "$tmp_v2rayn" "$tmp_import"

    cat <<EOF > "$share_dir/json/metadata.json"
{
    "protocol": "$config_type",
    "timestamp": "$(date -Iseconds)",
    "outbound_ip_version": "$OUTBOUND_IP_VERSION",
    "ipv4_outbound_disabled": $OUTBOUND_IPV4_DISABLED,
    "egress_dev": "$EGRESS_DEV",
    "servers": [
        {"port": $start_port, "count": $port_count}
    ]
}
EOF

    chmod 0600 "$share_dir/json/metadata.json"
    find "$share_dir/qrcodes" -type f -exec chmod 0600 {} + 2>/dev/null || true
    echo -e "\033[32m=== 配置文件已生成 ===\033[0m"
    echo -e "所有文件已保存至: \033[36m$share_dir\033[0m"
    echo -e "  - 文本说明: \033[36m$share_file\033[0m"
    echo -e "  - 二维码: \033[36m$share_dir/qrcodes/\033[0m"
    echo -e "  - 导入链接: \033[36m$tmp_import\033[0m"
    echo -e "  - v2rayN配置: \033[36m$tmp_v2rayn\033[0m"
}

# ==========================================
# 6. 主配置逻辑
# ==========================================
config_mihomo() {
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
            read -r -p "用户名 (默认: mihomoadmin): " PROXY_USER
            PROXY_USER=${PROXY_USER:-mihomoadmin}
            DEFAULT_PASS=$(openssl rand -base64 12 | tr -d '=+/' | cut -c1-16)
            read -r -p "密码 (默认: $DEFAULT_PASS): " input_pass
            PROXY_PASS=${input_pass:-$DEFAULT_PASS}
        fi
    fi

    # 先检测出口并分配地址（端口与出口一一对应）
    prepare_egress "$START_PORT" "$PORT_COUNT" || return 1

    generate_mihomo_config "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS"

    echo -e "\n测试配置..."
    if ! "$BIN_PATH" -t -d "$CONFIG_DIR"; then
        log_error "配置校验失败，请检查日志"
        return 1
    fi

    write_service_unit
    systemctl restart mihomo.service
    sleep 1
    if ! systemctl is-active --quiet mihomo.service; then
        log_error "Mihomo 启动失败，请执行 journalctl -u mihomo -n 20 查看日志"
        return 1
    fi
    echo -e "\033[32mMihomo 服务启动成功\033[0m"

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
    echo -e "\n\033[34m=== 连接统计功能 ===\033[0m"
    if [ ! -f "$LOG_FILE" ]; then
        echo "错误：日志文件 $LOG_FILE 不存在" >&2
        exit 1
    fi

    echo -e "\033[36m最近1000行日志中的连接IP:\033[0m"
    tail -n 1000 "$LOG_FILE" | grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20

    echo -e "\n\033[36m历史连接TOP20:\033[0m"
    grep -oE '\[(TCP|UDP)\] [0-9a-fA-F:.\[\]]+:[0-9]+' "$LOG_FILE" | awk '{print $2}' | sed -E 's/:[0-9]+$//' | tr -d '[]' | sort | uniq -c | sort -nr | head -n 20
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
    echo "配置系统 BBR 加速..."
    require_command sysctl || return 1

    local available
    available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
    if ! grep -qw bbr <<< "$available"; then
        log_error "当前内核未提供 BBR，拒绝下载并执行未经校验的第三方安装脚本"
        return 1
    fi

    cat > /etc/sysctl.d/99-mihomo-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    chmod 0644 /etc/sysctl.d/99-mihomo-bbr.conf

    if ! sysctl --system; then
        rm -f /etc/sysctl.d/99-mihomo-bbr.conf
        log_error "BBR sysctl 配置应用失败，已移除本次配置文件"
        return 1
    fi

    if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != "bbr" ]]; then
        log_error "BBR 未能启用，请检查内核与系统日志"
        return 1
    fi
    echo "BBR 已启用并持久化，无需执行第三方远程安装脚本。"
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

reinstall_mihomo() {
    echo "=== 一键重装 Mihomo ==="
    local keep=""
    read -r -p "是否保留现有配置? (y/N): " keep
    systemctl stop mihomo.service 2>/dev/null || true
    rm -f "$BIN_PATH"
    if [[ ! "$keep" =~ ^[Yy]$ ]]; then
        rm -rf "$CONFIG_DIR" "$LOG_DIR"
    fi
    install_mihomo
    if [[ -f "$CONFIG_FILE" ]]; then
        systemctl restart mihomo.service
        echo "服务已重启，使用原配置。"
    else
        echo "重装完成，请重新运行脚本生成配置。"
    fi
}

uninstall_mihomo() {
    echo "=== 一键完全卸载 Mihomo ==="
    local confirm=""
    read -r -p "确认完全卸载? 输入 yes 继续: " confirm
    [[ "$confirm" == "yes" ]] || return 1

    cleanup_egress
    systemctl stop mihomo.service 2>/dev/null || true
    systemctl disable mihomo.service 2>/dev/null || true
    rm -f "$SERVICE_FILE"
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
        "reinstall") reinstall_mihomo; exit 0 ;;
        "uninstall") uninstall_mihomo; exit 0 ;;
        "stats") stats_ips; exit 0 ;;
        "list") list_configs; exit 0 ;;
        "egress") show_egress; exit 0 ;;
        "bbr") install_bbr; exit 0 ;;
        "bbr-status") check_bbr_status; exit 0 ;;
    esac

    echo -e "\033[36m=== Mihomo 服务端配置脚本 v${SCRIPT_VERSION} ===\033[0m"
    echo "功能: 出站策略 $OUTBOUND_IP_VERSION（$OUTBOUND_DESC）+ 每端口独立 IPv6 出口 + 配置导出至 $CONFIG_BASE_DIR"

    if [[ ! -x "$BIN_PATH" ]]; then
        echo "未检测到 Mihomo，正在安装..."
        install_mihomo
    fi

    interactive_select_public_ipv4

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
        echo "8) 一键重装 Mihomo"
        echo "9) 一键完全卸载 Mihomo"
        echo "10) 查看出口绑定状态"
        read -r -p "选择 (1-10): " choice
        case $choice in
            1) config_type="vmess" ;;
            2) config_type="socks" ;;
            3) config_type="http" ;;
            4) install_bbr; exit 0 ;;
            5) check_bbr_status; exit 0 ;;
            6) stats_ips; exit 0 ;;
            7) list_configs; exit 0 ;;
            8) reinstall_mihomo; exit 0 ;;
            9) uninstall_mihomo; exit 0 ;;
            10) show_egress; exit 0 ;;
            *) exit 1 ;;
        esac
    fi

    case $config_type in
        vmess|socks|http) config_mihomo "$config_type" ;;
        *) echo "不支持的协议"; exit 1 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
