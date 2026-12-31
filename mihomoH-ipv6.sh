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

SCRIPT_VERSION="3.3.1"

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
    if printf '%s' "$value" | LC_ALL=C grep -q '[[:cntrl:]]'; then
        log_error "$label 不能包含控制字符"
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
egress_state_row() {
    local mark="$1"
    [[ -r "$EGRESS_STATE_FILE" ]] || return 1
    awk -v mark="$mark" '$1 == mark && NF == 6 {print; found=1; exit} END {if (!found) exit 1}' "$EGRESS_STATE_FILE"
}

validate_egress_state() {
    [[ -e "$EGRESS_STATE_FILE" || -L "$EGRESS_STATE_FILE" ]] || return 0
    if [[ ! -f "$EGRESS_STATE_FILE" || -L "$EGRESS_STATE_FILE" || ! -d "$EGRESS_STATE_DIR" || -L "$EGRESS_STATE_DIR" ]]; then
        log_error "出口资源清单或目录不是安全的普通文件/目录"
        return 1
    fi
    local owner mode dir_owner dir_mode
    owner=$(stat -c '%u' -- "$EGRESS_STATE_FILE" 2>/dev/null) || return 1
    mode=$(stat -c '%a' -- "$EGRESS_STATE_FILE" 2>/dev/null) || return 1
    dir_owner=$(stat -c '%u' -- "$EGRESS_STATE_DIR" 2>/dev/null) || return 1
    dir_mode=$(stat -c '%a' -- "$EGRESS_STATE_DIR" 2>/dev/null) || return 1
    if [[ "$owner" != 0 || "$dir_owner" != 0 ]] || (( (8#$mode & 077) != 0 || (8#$dir_mode & 077) != 0 )); then
        log_error "出口资源清单及目录必须由 root 拥有且权限不能开放给组/其他用户"
        return 1
    fi
    awk -v base="$EGRESS_MARK_BASE" -v pbase="$EGRESS_PRIORITY_BASE" '
        NF != 6 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ ||
        $1 < base || $1 >= base + 1000 || $3 != $1 || $2 != pbase + ($1-base) ||
        $4 !~ /^[[:alnum:]_.:-]+$/ || $5 !~ /^[23][0-9a-fA-F:]+$/ ||
        ($6 != "-" && $6 !~ /^([23][0-9a-fA-F:]+|fe[89abAB][0-9a-fA-F:]+)$/) || seen[$1]++ {bad=1}
        {rows++}
        END {if (bad || rows == 0) exit 1}
    ' "$EGRESS_STATE_FILE" || {
        log_error "出口资源清单格式或资源范围校验失败"
        return 1
    }
}

egress_state_has() {
    local field="$1" value="$2"
    [[ -r "$EGRESS_STATE_FILE" ]] || return 1
    awk -v field="$field" -v value="$value" '
        NF == 6 && $field == value { found=1 }
        END { exit(found ? 0 : 1) }
    ' "$EGRESS_STATE_FILE"
}

verify_egress_rule() {
    local mark="$1" prio="$2" table="$3" rules="$4"
    awk -v p="${prio}:" -v mark="$(printf '0x%x' "$mark")" -v table="$table" '
        {
            uses_mark=0; fwmark=""; lookup=""
            for (i=1; i<NF; i++) {
                if ($i=="fwmark") {
                    fwmark=$(i+1)
                    if (fwmark == mark || index(fwmark, mark "/") == 1) uses_mark=1
                }
                if ($i=="lookup" || $i=="table") lookup=$(i+1)
            }
            if ($1 == p || uses_mark) {
                rows++
                if ($1 != p || fwmark != mark || lookup != table) bad=1
            }
        }
        END {if (bad || rows > 1) exit 1}
    ' <<< "$rules"
}

check_egress_resource_conflicts() {
    local count="$1" i mark mark_hex prio table rules routes row owned_mark owned_prio owned_table owned_dev owned_addr owned_gateway
    validate_egress_state || return 1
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
        if [[ -n "$(egress_state_row "$mark" 2>/dev/null || true)" ]]; then
            verify_egress_rule "$mark" "$prio" "$table" "$rules" || {
                log_error "IPv6 rule $prio 与所有权记录不符"
                return 1
            }
        fi
        routes=$(ip -6 route show table "$table" 2>/dev/null || true)
        if awk -v p="$prio" '$1 ~ /^[0-9]+:$/ {sub(/:$/, "", $1); if ($1 == p) found=1} END {exit(found ? 0 : 1)}' <<< "$rules" && ! egress_state_has 2 "$prio"; then
            log_error "IPv6 rule priority $prio 已被其他程序占用，拒绝覆盖"
            return 1
        fi
        if grep -Eq "fwmark (0x0*${mark_hex}(/[[:xdigit:]x]+)?|${mark})([[:space:]]|$)" <<< "$rules" && ! egress_state_has 1 "$mark"; then
            log_error "fwmark $mark 已被其他程序使用，拒绝覆盖"
            return 1
        fi
        if [[ -n "$routes" ]]; then
            row=$(egress_state_row "$mark" 2>/dev/null || true)
            if [[ -z "$row" ]]; then
                log_error "IPv6 路由表 $table 已有路由且没有有效的本脚本所有权记录"
                return 1
            fi
            read -r owned_mark owned_prio owned_table owned_dev owned_addr owned_gateway <<< "$row"
            awk -v dev="$owned_dev" -v addr="$owned_addr" -v gw="$owned_gateway" '
                NF {
                    rows++
                    if ($1 != "default") bad=1
                    d=""; s=""; v=""
                    for (i=1; i<NF; i++) {
                        if ($i=="dev") d=$(i+1)
                        if ($i=="src") s=$(i+1)
                        if ($i=="via") v=$(i+1)
                    }
                    if (d!=dev || s!=addr || v!=(gw=="-" ? "" : gw)) bad=1
                }
                END {if (bad || rows!=1) exit 1}
            ' <<< "$routes" || {
                log_error "IPv6 路由表 $table 已偏离所有权清单，拒绝覆盖"
                return 1
            }
        fi
    done
}

write_egress_state() {
    local count="$1" i mark prio tmp gateway
    install -d -o root -g root -m 0700 "$EGRESS_STATE_DIR" || return 1
    [[ -d "$EGRESS_STATE_DIR" && ! -L "$EGRESS_STATE_DIR" ]] || return 1
    tmp=$(mktemp "$EGRESS_STATE_DIR/.egress.resources.XXXXXX") || return 1
    chmod 0600 "$tmp"
    gateway="${EGRESS_GW:--}"
    for ((i=0; i<count; i++)); do
        mark=$((EGRESS_MARK_BASE + i))
        prio=$((EGRESS_PRIORITY_BASE + i))
        printf '%s %s %s %s %s %s\n' "$mark" "$prio" "$mark" "$EGRESS_DEV" "${EGRESS_ADDRS[i]}" "$gateway" >> "$tmp" || {
            rm -f -- "$tmp"
            return 1
        }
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
    local mark prio table dev addr gateway owner mode routes rules
    require_command ip || return 1
    require_command systemctl || return 1
    validate_egress_state || return 1
    if [[ -e "$EGRESS_STATE_FILE" || -L "$EGRESS_STATE_FILE" ]]; then
        if [[ ! -f "$EGRESS_STATE_FILE" || -L "$EGRESS_STATE_FILE" ]]; then
            log_error "出口资源清单不是普通文件或是符号链接，拒绝清理"
            return 1
        fi
        owner=$(stat -c '%u' -- "$EGRESS_STATE_FILE" 2>/dev/null) || return 1
        mode=$(stat -c '%a' -- "$EGRESS_STATE_FILE" 2>/dev/null) || return 1
        if [[ "$owner" != 0 ]] || (( (8#$mode & 077) != 0 )); then
            log_error "出口资源清单必须由 root 拥有且权限不能开放给组/其他用户"
            return 1
        fi

        # Preflight every rule and route before deleting any live resource.
        while read -r mark prio table dev addr gateway; do
            rules=$(ip -6 rule show 2>/dev/null) || return 1
            verify_egress_rule "$mark" "$prio" "$table" "$rules" || {
                log_error "IPv6 rule/fwmark $mark 与所有权记录不符，拒绝清理"
                return 1
            }
            routes=$(ip -6 route show table "$table" 2>/dev/null) || return 1
            if [[ -n "$routes" ]]; then
                awk -v dev="$dev" -v addr="$addr" -v gw="$gateway" '
                    NF {
                        rows++
                        if ($1 != "default") bad=1
                        d=""; s=""; v=""
                        for (i=1; i<NF; i++) {
                            if ($i=="dev") d=$(i+1)
                            if ($i=="src") s=$(i+1)
                            if ($i=="via") v=$(i+1)
                        }
                        if (d!=dev || s!=addr || v!=(gw=="-" ? "" : gw)) bad=1
                    }
                    END {if (bad || rows!=1) exit 1}
                ' <<< "$routes" || {
                    log_error "路由表 $table 已包含非本脚本登记的路由，拒绝清理"
                    return 1
                }
            fi
        done < "$EGRESS_STATE_FILE"

        # Delete only exact recorded entries. Keep the manifest on any failure.
        while read -r mark prio table dev addr gateway; do
            rules=$(ip -6 rule show 2>/dev/null) || return 1
            if awk -v p="$prio:" -v m="$(printf '0x%x' "$mark")" -v t="$table" '
                $1==p {
                    for(i=1;i<NF;i++) {
                        if($i=="fwmark") f=$(i+1)
                        if($i=="lookup" || $i=="table") l=$(i+1)
                    }
                    if(f==m && l==t) found=1
                }
                END {exit(found ? 0 : 1)}
            ' <<< "$rules"; then
                ip -6 rule del fwmark "$mark" table "$table" priority "$prio" || return 1
            fi
            rules=$(ip -6 rule show 2>/dev/null) || return 1
            verify_egress_rule "$mark" "$prio" "$table" "$rules" || {
                log_error "IPv6 fwmark $mark 仍残留或已被重新分配，保留资源清单"
                return 1
            }
            if [[ -n "$(ip -6 route show table "$table" 2>/dev/null)" ]]; then
                if [[ "$gateway" == "-" ]]; then
                    ip -6 route del default dev "$dev" src "$addr" table "$table" || return 1
                else
                    ip -6 route del default via "$gateway" dev "$dev" src "$addr" table "$table" || return 1
                fi
                if [[ -n "$(ip -6 route show table "$table" 2>/dev/null)" ]]; then
                    log_error "路由表 $table 清理后仍存在路由，保留资源清单"
                    return 1
                fi
            fi
        done < "$EGRESS_STATE_FILE"
        rm -f -- "$EGRESS_STATE_FILE" || return 1
    else
        if [[ -e "$EGRESS_SERVICE" || -e "$EGRESS_SCRIPT" ]]; then
            log_error "发现出口服务/脚本但缺少资源清单，无法证明路由归属；拒绝卸载并保留现场"
            return 1
        fi
        log_info "未发现出口资源清单或出口服务，无需清理策略路由"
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
    require_command gzip || exit 1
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

    if [[ ! "$latest_version" =~ ^v?[0-9A-Za-z][0-9A-Za-z._+-]*$ ]]; then
        log_warn "GitHub 返回的版本标签格式无效，使用回退版本 $MIHOMO_FALLBACK_VERSION"
        latest_version="$MIHOMO_FALLBACK_VERSION"
    fi

    local download_url="https://github.com/MetaCubeX/mihomo/releases/download/${latest_version}/mihomo-linux-${download_arch}-${latest_version}.gz"
    local archive_tmp binary_tmp binary_dir
    binary_dir=$(dirname "$BIN_PATH")
    install -d -o root -g root -m 0755 "$binary_dir" || return 1
    archive_tmp=$(mktemp /tmp/mihomo-download.XXXXXX.gz) || return 1
    binary_tmp=$(mktemp "$binary_dir/.mihomo.XXXXXX") || {
        rm -f -- "$archive_tmp"
        return 1
    }

    echo "下载 Mihomo: $download_url"
    if ! curl --proto '=https' --tlsv1.2 -fsSL --max-time 180 -o "$archive_tmp" "$download_url"; then
        log_error "Mihomo 下载失败"
        rm -f -- "$archive_tmp" "$binary_tmp"
        return 1
    fi
    if ! gzip -t "$archive_tmp" || ! gzip -dc "$archive_tmp" > "$binary_tmp"; then
        log_error "Mihomo 压缩包校验或解压失败"
        rm -f -- "$archive_tmp" "$binary_tmp"
        return 1
    fi
    chmod 0755 "$binary_tmp" || {
        rm -f -- "$archive_tmp" "$binary_tmp"
        return 1
    }
    chown root:root "$binary_tmp" || {
        rm -f -- "$archive_tmp" "$binary_tmp"
        return 1
    }
    if ! mv -f -- "$binary_tmp" "$BIN_PATH"; then
        log_error "无法原子安装 Mihomo 二进制文件"
        rm -f -- "$archive_tmp" "$binary_tmp"
        return 1
    fi
    rm -f -- "$archive_tmp"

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
    local config_type="$1" start_port="$2" port_count="$3"
    local uuid="${4:-}" ws_path="${5:-}" proxy_user="${6:-}" proxy_pass="${7:-}"
    local tls_cert="${8:-}" tls_key="${9:-}" tls_domain="${10:-}"
    local timestamp i port
    timestamp=$(date +%Y%m%d_%H%M%S)
    case "$config_type" in
        vmess|socks|http|shadowsocks|vless|trojan|anytls|hysteria2|tuic) ;;
        *) log_error "不支持的代理协议"; return 1 ;;
    esac
    validate_port_range "$start_port" "$port_count" || return 1
    if [[ "$config_type" == "vmess" || "$config_type" == "vless" || "$config_type" == "tuic" ]]; then
        validate_uuid "$uuid" || { log_error "UUID 格式无效"; return 1; }
    fi
    if [[ "$config_type" == "vmess" ]]; then
        validate_ws_path "$ws_path" || { log_error "WebSocket 路径格式无效"; return 1; }
    fi
    if [[ "$config_type" != "vmess" && "$config_type" != "socks" && "$config_type" != "http" ]]; then
        validate_proxy_credential "$proxy_pass" "代理密码" || return 1
    fi
    if [[ "$config_type" == "socks" || "$config_type" == "http" || "$config_type" == "trojan" ]]; then
        if [[ -n "$proxy_user" ]]; then validate_proxy_credential "$proxy_user" "代理用户名" || return 1; fi
    fi
    if [[ "$config_type" == "vless" || "$config_type" == "trojan" || "$config_type" == "anytls" || "$config_type" == "hysteria2" || "$config_type" == "tuic" ]]; then
        [[ -r "$tls_cert" && -r "$tls_key" ]] || { log_error "TLS 证书或私钥不存在/不可读"; return 1; }
        [[ "$tls_domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]] || { log_error "TLS 域名格式无效"; return 1; }
        openssl x509 -in "$tls_cert" -noout >/dev/null 2>&1 || { log_error "TLS 证书无法解析"; return 1; }
        openssl pkey -in "$tls_key" -passin pass: -noout >/dev/null 2>&1 || { log_error "TLS 私钥无法解析或受密码保护；请提供可由服务直接读取的 PEM 私钥"; return 1; }
        openssl x509 -in "$tls_cert" -noout -checkhost "$tls_domain" >/dev/null 2>&1 || { log_error "TLS 证书 SAN/CN 不匹配域名 $tls_domain"; return 1; }
        openssl x509 -in "$tls_cert" -noout -checkend 604800 >/dev/null 2>&1 || { log_error "TLS 证书已过期或将在 7 天内过期"; return 1; }
        local cert_pub key_pub
        cert_pub=$(openssl x509 -in "$tls_cert" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}') || return 1
        key_pub=$(openssl pkey -in "$tls_key" -passin pass: -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}') || return 1
        [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] || { log_error "TLS 证书与私钥不匹配"; return 1; }
        install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR"
        [[ "$tls_cert" == "$CONFIG_DIR/server.crt" ]] || install -o nobody -g "$(detect_group)" -m 0640 "$tls_cert" "$CONFIG_DIR/server.crt"
        [[ "$tls_key" == "$CONFIG_DIR/server.key" ]] || install -o nobody -g "$(detect_group)" -m 0640 "$tls_key" "$CONFIG_DIR/server.key"
        tls_cert="$CONFIG_DIR/server.crt"
        tls_key="$CONFIG_DIR/server.key"
        chown nobody:"$(detect_group)" "$tls_cert" "$tls_key" || return 1
        chmod 0640 "$tls_cert" "$tls_key" || return 1
    fi
    local pass_yaml user_yaml uuid_yaml cert_yaml key_yaml path_yaml
    pass_yaml=$(yaml_quote "$proxy_pass") || return 1
    user_yaml=$(yaml_quote "$proxy_user") || return 1
    uuid_yaml=$(yaml_quote "$uuid") || return 1
    cert_yaml=$(yaml_quote "$tls_cert") || return 1
    key_yaml=$(yaml_quote "$tls_key") || return 1
    path_yaml=$(yaml_quote "$ws_path") || return 1

    install -d -o nobody -g "$(detect_group)" -m 0750 "$CONFIG_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -- "$CONFIG_FILE" "${CONFIG_FILE}.bak.$timestamp"
        chown nobody:"$(detect_group)" "${CONFIG_FILE}.bak.$timestamp" 2>/dev/null || true
        chmod 0640 "${CONFIG_FILE}.bak.$timestamp"
    fi
    cat <<EOF > "$CONFIG_FILE"
# Mihomo server config - outbound policy: $OUTBOUND_IP_VERSION
# Generated: $(date -Iseconds)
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
    for dns in "${DNS_SERVERS[@]}"; do printf '    - %s\n' "$dns" >> "$CONFIG_FILE"; done
    printf '\nlisteners:\n' >> "$CONFIG_FILE"
    local listener_bind="0.0.0.0"
    if [[ ( "$config_type" == "socks" || "$config_type" == "http" ) && -z "$proxy_user" ]]; then
        listener_bind="127.0.0.1"
        log_warn "$config_type 未启用认证：入口仅绑定 127.0.0.1，不会暴露到公网"
    fi
    for ((i=0; i<port_count; i++)); do
        port=$((start_port+i))
        case "$config_type" in
            vmess)
                cat <<EOF >> "$CONFIG_FILE"
  - name: vmess-$port
    type: vmess
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        uuid: $uuid_yaml
        alterId: 0
    ws-path: $path_yaml
EOF
                ;;
            socks|http)
                printf '  - name: %s-%s\n    type: %s\n    port: %s\n    listen: %s\n' "$config_type" "$port" "$config_type" "$port" "$listener_bind" >> "$CONFIG_FILE"
                if [[ -n "$proxy_user" ]]; then
                    printf '    users:\n      - username: %s\n        password: %s\n' "$user_yaml" "$pass_yaml" >> "$CONFIG_FILE"
                fi
                ;;
            shadowsocks)
                cat <<EOF >> "$CONFIG_FILE"
  - name: shadowsocks-$port
    type: shadowsocks
    port: $port
    listen: 0.0.0.0
    cipher: chacha20-ietf-poly1305
    password: $pass_yaml
    udp: true
EOF
                ;;
            vless)
                cat <<EOF >> "$CONFIG_FILE"
  - name: vless-$port
    type: vless
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        uuid: $uuid_yaml
    certificate: $cert_yaml
    private-key: $key_yaml
EOF
                ;;
            trojan)
                cat <<EOF >> "$CONFIG_FILE"
  - name: trojan-$port
    type: trojan
    port: $port
    listen: 0.0.0.0
    users:
      - username: user-$port
        password: $pass_yaml
    certificate: $cert_yaml
    private-key: $key_yaml
EOF
                ;;
            anytls)
                cat <<EOF >> "$CONFIG_FILE"
  - name: anytls-$port
    type: anytls
    port: $port
    listen: 0.0.0.0
    users:
      user-$port: $pass_yaml
    certificate: $cert_yaml
    private-key: $key_yaml
EOF
                ;;
            hysteria2)
                cat <<EOF >> "$CONFIG_FILE"
  - name: hysteria2-$port
    type: hysteria2
    port: $port
    listen: 0.0.0.0
    users:
      user-$port: $pass_yaml
    alpn:
      - h3
    certificate: $cert_yaml
    private-key: $key_yaml
EOF
                ;;
            tuic)
                cat <<EOF >> "$CONFIG_FILE"
  - name: tuic-$port
    type: tuic
    port: $port
    listen: 0.0.0.0
    users:
      $uuid_yaml: $pass_yaml
    certificate: $cert_yaml
    private-key: $key_yaml
    congestion-controller: bbr
    alpn:
      - h3
EOF
                ;;
        esac
    done
    cat <<EOF >> "$CONFIG_FILE"

proxies:
EOF
    for ((i=0; i<port_count; i++)); do
        port=$((start_port+i))
        cat <<EOF >> "$CONFIG_FILE"
  - name: EGRESS-$port
    type: direct
    udp: true
    ip-version: $OUTBOUND_IP_VERSION
    routing-mark: $((EGRESS_MARK_BASE+i))
EOF
    done
    cat <<EOF >> "$CONFIG_FILE"

proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF
    for ((i=0; i<port_count; i++)); do echo "      - EGRESS-$((start_port+i))" >> "$CONFIG_FILE"; done
    printf '\nrules:\n' >> "$CONFIG_FILE"
    for ((i=0; i<port_count; i++)); do echo "  - IN-PORT,$((start_port+i)),EGRESS-$((start_port+i))" >> "$CONFIG_FILE"; done
    if [[ "$OUTBOUND_IP_VERSION" == "ipv6" ]]; then echo "  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve" >> "$CONFIG_FILE"; fi
    echo "  - MATCH,PROXY" >> "$CONFIG_FILE"
    chown nobody:"$(detect_group)" "$CONFIG_FILE" 2>/dev/null || true
    chmod 0640 "$CONFIG_FILE"
    chmod 0750 "$CONFIG_DIR"
    echo "配置文件已生成: $CONFIG_FILE"
}

# ==========================================
# 5. 配置导出模块

# ==========================================
# 5. 配置导出模块
# ==========================================
generate_config_files() {
    local config_type="$1" start_port="$2" port_count="$3" uuid="$4" ws_path="$5"
    local proxy_user="$6" proxy_pass="$7" tls_domain="${8:-}"
    local timestamp share_dir share_file tmp_import i port link userinfo vmess_json vmess_base64 share_host
    timestamp=$(date +%Y%m%d_%H%M%S)
    share_dir="$CONFIG_BASE_DIR/${config_type}_config_$timestamp"
    install -d -m 0700 "$share_dir" "$share_dir/json" "$share_dir/clients" "$share_dir/qrcodes" "$share_dir/import"
    share_host="$PUBLIC_IPV4"
    if [[ ( "$config_type" == "socks" || "$config_type" == "http" ) && -z "$proxy_user" ]]; then share_host="127.0.0.1"; fi
    share_file="$share_dir/${config_type}_config.txt"
    tmp_import="$share_dir/import/import_links.txt"
    : > "$tmp_import"
    {
        echo "=== Mihomo ${config_type^^} 配置信息 ==="
        echo "生成时间: $(date)"
        echo "协议类型: $config_type"
        echo "服务器地址: $share_host"
        echo "出站策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)"
        [[ -n "$tls_domain" ]] && echo "TLS SNI: $tls_domain"
        echo ""
    } > "$share_file"
    local tmp_v2rayn="$share_dir/clients/v2rayn_config.json"
    local vmess_entries='[]'
    printf '{\n  "version":"1.0",\n  "remarks":"Mihomo IPv6",\n  "servers":[]\n}\n' > "$tmp_v2rayn"
    for ((i=0; i<port_count; i++)); do
        port=$((start_port+i)); link=""
        case "$config_type" in
            vmess)
                vmess_json=$(jq -cn --arg ps "Mihomo-$port" --arg add "$PUBLIC_IPV4" --arg port "$port" --arg id "$uuid" --arg path "$ws_path" '{v:"2",ps:$ps,add:$add,port:$port,id:$id,aid:"0",scy:"auto",net:"ws",type:"none",host:"",path:$path,tls:""}') || return 1
                vmess_base64=$(printf '%s' "$vmess_json" | base64 -w 0)
                link="vmess://$vmess_base64"
                vmess_entries=$(jq -cn --argjson old "$vmess_entries" --arg address "$PUBLIC_IPV4" --argjson port "$port" --arg uuid "$uuid" --arg path "$ws_path" --arg remarks "Mihomo-$port" '$old + [{address:$address,port:$port,id:$uuid,alterId:0,security:"auto",network:"ws",path:$path,remarks:$remarks}]') || return 1
                ;;
            socks)
                if [[ -n "$proxy_user" ]]; then
                    local eu ep
                    eu=$(jq -nr --arg v "$proxy_user" '$v|@uri'); ep=$(jq -nr --arg v "$proxy_pass" '$v|@uri')
                    link="socks5h://$eu:$ep@$share_host:$port"
                else link="socks5h://$share_host:$port"; fi
                ;;
            http)
                if [[ -n "$proxy_user" ]]; then
                    local eu ep
                    eu=$(jq -nr --arg v "$proxy_user" '$v|@uri'); ep=$(jq -nr --arg v "$proxy_pass" '$v|@uri')
                    link="http://$eu:$ep@$share_host:$port"
                else link="http://$share_host:$port"; fi
                ;;
            shadowsocks)
                userinfo=$(printf 'chacha20-ietf-poly1305:%s' "$proxy_pass" | base64 -w 0 | tr '+/' '-_' | tr -d '=\n')
                link="ss://$userinfo@$PUBLIC_IPV4:$port#Mihomo-$port"
                ;;
            vless)
                link="vless://$uuid@$tls_domain:$port?encryption=none&security=tls&sni=$tls_domain&type=tcp#Mihomo-$port"
                ;;
            trojan)
                link="trojan://$(jq -nr --arg v "$proxy_pass" '$v|@uri')@$tls_domain:$port?sni=$tls_domain&security=tls&type=tcp#Mihomo-$port"
                ;;
            anytls)
                link="anytls://$(jq -nr --arg v "$proxy_pass" '$v|@uri')@$tls_domain:$port?sni=$tls_domain#Mihomo-$port"
                ;;
            hysteria2)
                link="hysteria2://$(jq -nr --arg v "$proxy_pass" '$v|@uri')@$tls_domain:$port/?sni=$tls_domain&alpn=h3#Mihomo-$port"
                ;;
            tuic)
                link="tuic://$uuid:$(jq -nr --arg v "$proxy_pass" '$v|@uri')@$tls_domain:$port?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=$tls_domain#Mihomo-$port"
                ;;
        esac
        {
            echo "配置 $((i+1))"
            echo "端口: $port"
            echo "出口 IPv6: ${EGRESS_ADDRS[i]}"
            echo "分享链接: $link"
            echo ""
        } >> "$share_file"
        printf '%s\n' "$link" >> "$tmp_import"
        if command -v qrencode >/dev/null 2>&1; then qrencode -s 6 -l H -o "$share_dir/qrcodes/${config_type}_$port.png" "$link"; fi
    done
    if [[ "$config_type" == "vmess" ]]; then
        jq --argjson servers "$vmess_entries" '.servers=$servers' "$tmp_v2rayn" > "$tmp_v2rayn.tmp" || return 1
        mv -f "$tmp_v2rayn.tmp" "$tmp_v2rayn"
    fi
    chmod 0600 "$share_file" "$tmp_v2rayn" "$tmp_import"
    jq -n --arg protocol "$config_type" --arg timestamp "$(date -Iseconds)" --arg domain "$tls_domain" --argjson port "$start_port" --argjson count "$port_count" '{protocol:$protocol,timestamp:$timestamp,tls_domain:$domain,servers:[{port:$port,count:$count}]}' > "$share_dir/json/metadata.json" || return 1
    chmod 0600 "$share_dir/json/metadata.json"
    find "$share_dir/qrcodes" -type f -exec chmod 0600 {} + 2>/dev/null || true
    echo "配置导出完成: $share_dir"
}

# ==========================================
# 6. 主配置逻辑

# ==========================================
# 6. 主配置逻辑
# ==========================================
config_mihomo() {
    local config_type="$1" PORT_COUNT=1 START_PORT="" UUID="" WS_PATH="$DEFAULT_WS_PATH"
    local PROXY_USER="" PROXY_PASS="" TLS_CERT="" TLS_KEY="" TLS_DOMAIN="" input_pass=""
    case "$config_type" in vmess|socks|http|shadowsocks|vless|trojan|anytls|hysteria2|tuic) ;; *) log_error "不支持的代理协议"; return 1 ;; esac
    read -r -p "起始端口 (默认 $DEFAULT_START_PORT): " START_PORT
    START_PORT=${START_PORT:-$DEFAULT_START_PORT}
    read -r -p "生成端口数量 (默认 1): " PORT_COUNT
    PORT_COUNT=${PORT_COUNT:-1}
    validate_port_range "$START_PORT" "$PORT_COUNT" || { log_error "端口范围无效"; return 1; }
    check_port_conflicts "$START_PORT" "$PORT_COUNT" || return 1

    if [[ "$config_type" == "vmess" || "$config_type" == "vless" || "$config_type" == "tuic" ]]; then
        read -r -p "UUID (默认随机): " UUID
        UUID=${UUID:-$DEFAULT_UUID}
        validate_uuid "$UUID" || { log_error "UUID 格式无效"; return 1; }
    fi
    if [[ "$config_type" == "vmess" ]]; then
        read -r -p "WebSocket 路径 (默认 $DEFAULT_WS_PATH): " WS_PATH
        WS_PATH=${WS_PATH:-$DEFAULT_WS_PATH}; WS_PATH="/${WS_PATH#/}"
        validate_ws_path "$WS_PATH" || return 1
    fi
    if [[ "$config_type" == "socks" || "$config_type" == "http" ]]; then
        read -r -p "启用认证? (Y/n): " input_pass
        if [[ ! "$input_pass" =~ ^[Nn]$ ]]; then
            read -r -p "用户名 (默认 mihomoadmin): " PROXY_USER
            PROXY_USER=${PROXY_USER:-mihomoadmin}
            read -r -s -p "密码 (留空自动生成): " PROXY_PASS; echo
            PROXY_PASS=${PROXY_PASS:-$(openssl rand -hex 16)}
        fi
    fi
    if [[ "$config_type" != "vmess" && "$config_type" != "socks" && "$config_type" != "http" ]]; then
        read -r -s -p "代理密码 (留空自动生成): " PROXY_PASS; echo
        PROXY_PASS=${PROXY_PASS:-$(openssl rand -hex 24)}
        validate_proxy_credential "$PROXY_PASS" "代理密码" || return 1
    fi
    if [[ "$config_type" == "vless" || "$config_type" == "trojan" || "$config_type" == "anytls" || "$config_type" == "hysteria2" || "$config_type" == "tuic" ]]; then
        read -r -p "TLS 域名 (必须已解析到本机): " TLS_DOMAIN
        read -r -p "TLS 证书文件路径 (PEM): " TLS_CERT
        read -r -p "TLS 私钥文件路径 (PEM): " TLS_KEY
        [[ -r "$TLS_CERT" && -r "$TLS_KEY" ]] || { log_error "证书或私钥文件不可读"; return 1; }
        openssl x509 -in "$TLS_CERT" -noout >/dev/null 2>&1 || { log_error "TLS 证书无法解析"; return 1; }
        openssl pkey -in "$TLS_KEY" -passin pass: -noout >/dev/null 2>&1 || { log_error "TLS 私钥无法解析或受密码保护"; return 1; }
        [[ "$TLS_DOMAIN" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]] || { log_error "域名格式无效"; return 1; }
        openssl x509 -in "$TLS_CERT" -noout -checkhost "$TLS_DOMAIN" >/dev/null 2>&1 || { log_error "证书域名不匹配"; return 1; }
        openssl x509 -in "$TLS_CERT" -noout -checkend 604800 >/dev/null 2>&1 || { log_error "TLS 证书已过期或将在 7 天内过期"; return 1; }
        local cert_pub key_pub
        cert_pub=$(openssl x509 -in "$TLS_CERT" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}') || return 1
        key_pub=$(openssl pkey -in "$TLS_KEY" -passin pass: -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}') || return 1
        [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] || { log_error "TLS 证书与私钥不匹配"; return 1; }
    fi
    prepare_egress "$START_PORT" "$PORT_COUNT" || return 1
    generate_mihomo_config "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS" "$TLS_CERT" "$TLS_KEY" "$TLS_DOMAIN" || { log_error "代理配置生成失败"; return 1; }
    echo "正在校验 Mihomo 配置..."
    "$BIN_PATH" -t -d "$CONFIG_DIR" || { log_error "配置校验失败，未重启服务"; return 1; }
    write_service_unit
    systemctl restart mihomo.service
    sleep 1
    systemctl is-active --quiet mihomo.service || { log_error "Mihomo 启动失败"; return 1; }
    generate_config_files "$config_type" "$START_PORT" "$PORT_COUNT" "$UUID" "$WS_PATH" "$PROXY_USER" "$PROXY_PASS" "$TLS_DOMAIN" || { log_error "客户端配置导出失败"; return 1; }
    if [[ "$config_type" == "hysteria2" || "$config_type" == "tuic" ]]; then
        log_warn "该协议使用 UDP/QUIC。请确认云安全组及系统防火墙已放行 UDP/$START_PORT 至 UDP/$((START_PORT+PORT_COUNT-1))。脚本不会自动改写防火墙。"
    fi
    echo "代理服务已启动；出口策略: $OUTBOUND_IP_VERSION ($OUTBOUND_DESC)"
}

# ==========================================
# 7. 连接统计与系统管理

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
    require_command install || return 1

    local available config_file="/etc/sysctl.d/99-mihomo-bbr.conf"
    local tmp backup="" had_previous=0
    available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
    if ! grep -qw bbr <<< "$available"; then
        log_error "当前内核未提供 BBR，拒绝下载并执行未经校验的第三方安装脚本"
        return 1
    fi

    if [[ -L "$config_file" || ( -e "$config_file" && ! -f "$config_file" ) ]]; then
        log_error "$config_file 不是普通文件，拒绝覆盖"
        return 1
    fi
    if [[ -f "$config_file" ]]; then
        backup=$(mktemp /etc/sysctl.d/.mihomo-bbr-backup.XXXXXX) || return 1
        cp -a -- "$config_file" "$backup" || {
            rm -f -- "$backup"
            return 1
        }
        had_previous=1
    fi

    tmp=$(mktemp /etc/sysctl.d/.mihomo-bbr.XXXXXX) || {
        [[ -n "$backup" ]] && rm -f -- "$backup"
        return 1
    }
    cat > "$tmp" <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    chmod 0644 "$tmp"
    if ! mv -f -- "$tmp" "$config_file"; then
        rm -f -- "$tmp"
        [[ -n "$backup" ]] && rm -f -- "$backup"
        return 1
    fi

    if ! sysctl --system || [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != "bbr" ]]; then
        log_error "BBR 配置应用失败，正在恢复原有 sysctl 配置"
        if (( had_previous )); then
            mv -f -- "$backup" "$config_file"
        else
            rm -f -- "$config_file"
        fi
        sysctl --system >/dev/null 2>&1 || log_warn "原 sysctl 配置重新应用失败，请检查系统状态"
        return 1
    fi

    [[ -n "$backup" ]] && rm -f -- "$backup"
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

    cleanup_egress || { log_error "出口策略路由清理未通过，停止卸载以保留现场"; return 1; }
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
        "uninstall") uninstall_mihomo || exit 1; exit 0 ;;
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
        echo "1) 配置 VMess + WebSocket"
        echo "2) 配置 SOCKS5"
        echo "3) 配置 HTTP"
        echo "4) 配置 Shadowsocks"
        echo "5) 配置 VLESS + TLS"
        echo "6) 配置 Trojan + TLS"
        echo "7) 配置 AnyTLS"
        echo "8) 配置 Hysteria2 (UDP/QUIC)"
        echo "9) 配置 TUIC v5 (UDP/QUIC)"
        echo "10) 安装 BBR 加速"
        echo "11) 检查 BBR 状态"
        echo "12) 连接统计"
        echo "13) 列出历史配置文件"
        echo "14) 一键重装 Mihomo"
        echo "15) 一键完全卸载 Mihomo"
        echo "16) 查看出口绑定状态"
        read -r -p "选择 (1-16): " choice
        case $choice in
            1) config_type="vmess" ;; 2) config_type="socks" ;; 3) config_type="http" ;;
            4) config_type="shadowsocks" ;; 5) config_type="vless" ;; 6) config_type="trojan" ;;
            7) config_type="anytls" ;; 8) config_type="hysteria2" ;; 9) config_type="tuic" ;;
            10) install_bbr; exit 0 ;; 11) check_bbr_status; exit 0 ;; 12) stats_ips; exit 0 ;;
            13) list_configs; exit 0 ;; 14) reinstall_mihomo; exit 0 ;; 15) uninstall_mihomo || exit 1; exit 0 ;;
            16) show_egress; exit 0 ;; *) exit 1 ;;
        esac
    fi

    case $config_type in
        vmess|socks|http|shadowsocks|vless|trojan|anytls|hysteria2|tuic) config_mihomo "$config_type" ;;
        *) echo "不支持的协议"; exit 1 ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
