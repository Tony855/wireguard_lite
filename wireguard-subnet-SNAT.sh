#!/bin/bash

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/network-validation.sh"

# WireGuard Lite Standard Routing + SNAT + Conntrack — release 8.2.1
readonly SCRIPT_VERSION="8.2.1"

# ========================
# 配置参数
# ========================
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="/var/log/wireguard-lite.log"
LOCK_FILE="/run/lock/wireguard-lite.lock"
SYSCTL_OWNED_FILE="/var/lib/wireguard-lite/sysctl-owned"

# All operations that mutate interfaces, peer subnets, mappings, or IP reservations
# share one exclusive lock. The worker runs in a subshell so the FD closes on return.
run_with_network_lock() {
    local action="$1"
    shift
    mkdir -p "$(dirname "$LOCK_FILE")" || return 1
    (
        exec 9>"$LOCK_FILE"
        flock -x 9 || exit 1
        "$action" "$@"
    )
}

# ========================
# 初始化函数
# ========================
init_resources() {
    [ ! -f "$PUBLIC_IP_FILE" ] && detect_public_ips
    touch "$USED_IP_FILE"
    
    # 为每个接口初始化路由映射文件
    for iface_conf in "$CONFIG_DIR"/*.conf; do
        [ ! -f "$iface_conf" ] && continue
        iface=$(basename "$iface_conf" .conf)
        local route_mapping="$CONFIG_DIR/route_mappings_${iface}.json"
        [ ! -f "$route_mapping" ] && echo "{}" > "$route_mapping"
    done
}


# ========================
# 标准路由 / SNAT / Conntrack
# ========================
get_default_wan_interface() {
    ip -4 route show default 2>/dev/null |
        awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}'
}

ensure_forwarding_rules() {
    local iface="$1" wan outbound_added=0
    wan=$(get_default_wan_interface)
    [ -n "$wan" ] || { echo "错误: 未检测到 IPv4 默认出口路由" >&2; return 1; }
    sysctl -w net.ipv4.ip_forward=1 >/dev/null || return 1
    if ! iptables -C FORWARD -i "$iface" -o "$wan" -j ACCEPT 2>/dev/null; then
        iptables -I FORWARD 1 -i "$iface" -o "$wan" -j ACCEPT || return 1
        outbound_added=1
    fi
    if ! iptables -C FORWARD -i "$wan" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then
        if ! iptables -I FORWARD 1 -i "$wan" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; then
            if [ "$outbound_added" -eq 1 ]; then
                iptables -D FORWARD -i "$iface" -o "$wan" -j ACCEPT 2>/dev/null || log "回程规则失败且清理临时出站规则失败"
            fi
            return 1
        fi
    fi
    printf '%s\n' "$wan"
}

ensure_device_snat() {
    local iface="$1" dip="$2" pub="$3" wan="$4"
    [ -n "$wan" ] || return 1
    if ! iptables -t nat -C POSTROUTING -s "$dip" -o "$wan" \
        -j SNAT --to-source "$pub" 2>/dev/null; then
        iptables -t nat -I POSTROUTING 1 -s "$dip" -o "$wan" \
            -j SNAT --to-source "$pub" || return 1
    fi
    iptables -t nat -C POSTROUTING -s "$dip" -o "$wan" \
        -j SNAT --to-source "$pub" 2>/dev/null
}

remove_device_snat() {
    remove_managed_device_snat "$1" "$2"
}

# ========================
# 公网IP自动检测
# ========================
detect_public_ips() {
    echo "正在自动检测公网IP..."
    log "开始检测公网IP"
    
    local public_ips=()
    while IFS= read -r ip; do
        IFS=. read -r a b c d <<< "$ip"
        private=false
        [[ $a -eq 10 ]] && private=true
        [[ $a -eq 172 && $b -ge 16 && $b -le 31 ]] && private=true
        [[ $a -eq 192 && $b -eq 168 ]] && private=true
        [[ $a -eq 127 ]] && private=true
        [[ $a -eq 169 && $b -eq 254 ]] && private=true

        if ! $private; then
            public_ips+=("$ip")
        fi
    done < <(ip -4 addr show 2>/dev/null | grep 'inet ' | awk '{print $2}' | cut -d'/' -f1)

    # Do not use metadata/NAT egress identities as per-device SNAT addresses.
    # Only locally assigned addresses are auto-discovered; provider-routed extras are manual.

    if [ ${#public_ips[@]} -gt 0 ]; then
        printf "%s\n" "${public_ips[@]}" > "$PUBLIC_IP_FILE"
        validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1
        echo "检测到公网IP：${public_ips[*]}"
        log "公网IP已保存"
    else
        echo "错误: 未检测到公网IP，请手动创建 $PUBLIC_IP_FILE"
        log "公网IP检测失败"
        exit 1
    fi
}

# ========================
# 通用功能函数
# ========================
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}



show_remaining_public_ips() {
    remaining=($(comm -23 <(sort "$PUBLIC_IP_FILE") <(sort "$USED_IP_FILE")))
    echo "剩余可用公网IP数量: ${#remaining[@]}"
}

# ========================
# 接口管理函数
# ========================
list_interfaces() {
    ls /etc/wireguard/*.conf 2>/dev/null | sed 's/.*\///; s/\.conf$//' | grep -v '^wg-snat-restore$'
}

select_interface() {
    local interfaces=($(list_interfaces))
    if [ ${#interfaces[@]} -eq 0 ]; then
        echo "没有可用的WireGuard接口，请先创建一个。" >&2
        return 1
    fi

    PS3="请选择接口: "
    select iface in "${interfaces[@]}" "返回主菜单"; do
        if [[ $REPLY -ge 1 && $REPLY -le ${#interfaces[@]} ]]; then
            selected_iface="${interfaces[$((REPLY-1))]}"
            break
        elif [[ $REPLY -eq $((${#interfaces[@]}+1)) ]]; then
            return 2
        else
            echo "无效的选择，请重新输入。"
        fi
    done
    
    echo "$selected_iface"
    return 0
}

get_route_mapping() {
    local iface=$1
    echo "$CONFIG_DIR/route_mappings_${iface}.json"
}

# ========================
# 规则持久化管理
# ========================
install_persistence() {
    # 创建规则恢复脚本
    cat > /usr/local/bin/restore-wg-snat.sh <<'EOF'
#!/bin/bash
CONFIG_DIR="/etc/wireguard"
LOG_FILE="/var/log/wireguard-lite.log"
LOCK_FILE="/run/lock/wireguard-lite.lock"

mkdir -p "$(dirname "$LOCK_FILE")"
exec 9>"$LOCK_FILE"
flock -x 9 || exit 1

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

# 恢复映射对应的转发与SNAT规则；不启动管理员主动停止的接口
WAN_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')
if [ -z "$WAN_IFACE" ]; then
    log "错误: 未检测到IPv4默认出口，跳过网络规则恢复"
    exit 1
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null

for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
    [ ! -f "$route_mapping" ] && continue
    iface=$(basename "$route_mapping" | sed 's/route_mappings_//; s/\.json//')
    while read -r dip pub; do
        [ -n "$dip" ] && [ -n "$pub" ] || continue
        iptables -C FORWARD -i "$iface" -o "$WAN_IFACE" -j ACCEPT 2>/dev/null ||
            iptables -I FORWARD 1 -i "$iface" -o "$WAN_IFACE" -j ACCEPT
        iptables -C FORWARD -i "$WAN_IFACE" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null ||
            iptables -I FORWARD 1 -i "$WAN_IFACE" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -t nat -C POSTROUTING -s "$dip" -o "$WAN_IFACE" -j SNAT --to-source "$pub" 2>/dev/null ||
            iptables -t nat -I POSTROUTING 1 -s "$dip" -o "$WAN_IFACE" -j SNAT --to-source "$pub"
    done < <(jq -r 'to_entries[] | "\(.key) \(.value)"' "$route_mapping")
done
EOF

    chmod +x /usr/local/bin/restore-wg-snat.sh
    
    # 添加定时任务（每5分钟检查一次）
    if ! crontab -l 2>/dev/null | grep -q "restore-wg-snat.sh"; then
        (crontab -l 2>/dev/null; echo "*/5 * * * * /usr/local/bin/restore-wg-snat.sh") | crontab -
        log "添加SNAT规则监控定时任务"
    fi
    
    # 启动时恢复规则
    cat > /etc/systemd/system/wg-snat-restore.service <<EOF
[Unit]
Description=Restore WireGuard SNAT Rules
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/restore-wg-snat.sh

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable wg-snat-restore.service >/dev/null 2>&1
    log "安装SNAT规则恢复服务"
}

# ========================
# 依赖安装（支持Debian和Ubuntu）
# ========================
install_dependencies() {
    echo "正在安装依赖..."
    log "开始安装依赖"
    export DEBIAN_FRONTEND=noninteractive

    # 检测操作系统
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
        VERSION=$VERSION_ID
    else
        echo "错误: 无法确定操作系统类型"
        log "无法确定操作系统类型"
        exit 1
    fi

    # 更新包列表
    apt-get update >/dev/null 2>&1 || {
        echo "错误: 无法更新包列表"
        log "更新包列表失败"
        exit 1
    }

    # 安装通用依赖
    apt-get install -y --no-install-recommends \
        iptables iptables-persistent \
        sipcalc qrencode curl jq cron iftop util-linux >/dev/null 2>&1
        
    # 安装WireGuard
    if [[ "$OS" == "debian" ]]; then
        echo "检测到Debian系统 $VERSION"
        
        # 对于Debian 10 (Buster) 和 11 (Bullseye)
        if [[ "$VERSION" == "10" || "$VERSION" == "11" ]]; then
            # 添加backports源
            echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" > /etc/apt/sources.list.d/backports.list
            apt-get update >/dev/null 2>&1
            apt-get install -y -t ${VERSION_CODENAME}-backports wireguard-tools >/dev/null 2>&1
        else
            # 对于Debian 12+ 或其他版本
            apt-get install -y wireguard-tools >/dev/null 2>&1
        fi
    elif [[ "$OS" == "ubuntu" ]]; then
        echo "检测到Ubuntu系统 $VERSION"
        
        # 安装PPA支持
        apt-get install -y software-properties-common >/dev/null 2>&1
        add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
        apt-get update >/dev/null 2>&1
        apt-get install -y wireguard-tools >/dev/null 2>&1
    else
        echo "错误: 不支持的操作系统: $OS"
        log "不支持的操作系统: $OS"
        exit 1
    fi

    # 检查所有包是否安装成功
    local missing=()
    for pkg in wireguard-tools iptables iptables-persistent sipcalc qrencode curl jq cron iftop util-linux; do
        if ! dpkg -s "$pkg" >/dev/null 2>&1; then
            missing+=("$pkg")
        fi
    done
    
    if [ ${#missing[@]} -gt 0 ]; then
        echo "错误: 以下依赖安装失败: ${missing[*]}"
        log "依赖安装失败: ${missing[*]}"
        exit 1
    fi

    systemctl enable --now netfilter-persistent >/dev/null 2>&1
    systemctl enable --now cron >/dev/null 2>&1

    # 配置内核参数
    sysctl_conf=(
        "net.ipv4.ip_forward=1"
        "net.core.default_qdisc=fq"
        "net.ipv4.tcp_congestion_control=bbr"
    )
    for param in "${sysctl_conf[@]}"; do
        if ! grep -qxF "$param" /etc/sysctl.conf; then
            echo "$param" >> /etc/sysctl.conf || return 1
            mkdir -p "$(dirname "$SYSCTL_OWNED_FILE")" || return 1
            touch "$SYSCTL_OWNED_FILE" || return 1
            grep -qxF "$param" "$SYSCTL_OWNED_FILE" 2>/dev/null || echo "$param" >> "$SYSCTL_OWNED_FILE" || return 1
        fi
    done
    sysctl -p >/dev/null 2>&1

    # 安装持久化机制
    install_persistence
    
    echo "系统配置完成！"
    log "依赖安装完成"
}

# ========================
# IP分配管理
# ========================
allocate_public_ips() {
    local count="$1"
    validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1
    local -a available ips
    mapfile -t available < <(comm -23 <(sort -u "$PUBLIC_IP_FILE") <(sort -u "$USED_IP_FILE"))
    if (( ${#available[@]} < count )); then
        echo "错误: 公网IP不足（需要 $count，剩余 ${#available[@]}）" >&2
        return 1
    fi
    mapfile -t ips < <(shuf -e "${available[@]}" -n "$count")
    (( ${#ips[@]} == count )) || {
        echo "错误: 公网IP分配结果数量不正确" >&2
        return 1
    }
    printf "%s\n" "${ips[@]}" >> "$USED_IP_FILE" || return 1
    printf "%s " "${ips[@]}"
}

rollback_downstream_allocation() {
    local map dip pub cleanup_failed=false used_tmp
    for map in "${mappings[@]}"; do
        dip="${map%%:*}"
        pub="${map#*:}"
        if ! remove_device_snat "$dip" "$pub"; then
            cleanup_failed=true
            echo "错误: 回滚 SNAT 清理失败，保留公网IP占用: $pub" >&2
        fi
    done
    if [[ "$cleanup_failed" == true ]]; then
        return 1
    fi
    iptables-save > /etc/iptables/rules.v4 || {
        echo "错误: 回滚后防火墙规则保存失败，保留公网IP占用" >&2
        return 1
    }
    netfilter-persistent save >/dev/null || {
        echo "错误: 回滚后持久化失败，保留公网IP占用" >&2
        return 1
    }
    for pub in "${public_ips[@]}"; do
        used_tmp=$(mktemp "${USED_IP_FILE}.XXXXXX") || return 1
        awk -v ip="$pub" '$0 != ip' "$USED_IP_FILE" > "$used_tmp" || {
            rm -f "$used_tmp"
            return 1
        }
        chmod --reference="$USED_IP_FILE" "$used_tmp" 2>/dev/null || true
        mv "$used_tmp" "$USED_IP_FILE" || {
            rm -f "$used_tmp"
            return 1
        }
    done
    return 0
}

# ========================
# 核心功能函数
# ========================
create_interface() {
    run_with_network_lock create_interface_locked "$@"
}

create_interface_locked() {
    init_resources
    echo "正在创建WireGuard接口..."
    log "创建接口开始"

    read -p "请输入接口名称（例如wg0, wg1）: " iface
    [[ "$iface" =~ ^[a-zA-Z0-9]+$ ]] || {
        echo "错误: 接口名称只能包含字母和数字"
        return 1
    }

    [ -f "$CONFIG_DIR/$iface.conf" ] && {
        echo "错误: 接口已存在"
        return 1
    }

    read -p "请输入服务器私有IP地址（例如10.0.0.1）: " server_ip
    [[ "$server_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
        echo "错误: IP地址格式无效"
        return 1
    }

    # 确保服务器IP以/24结尾
    [[ "$server_ip" =~ /[0-9]+$ ]] || server_ip="$server_ip/24"

    port=$(shuf -i 51620-52000 -n 1)
    server_private=$(wg genkey)

    # 创建接口配置 - 移除了所有MASQUERADE规则
    cat > "$CONFIG_DIR/$iface.conf" <<EOF
[Interface]
Address = $server_ip
PrivateKey = $server_private
ListenPort = $port
Mtu = 1420
# 移除了MASQUERADE规则
EOF

    chmod 600 "$CONFIG_DIR/$iface.conf"
    systemctl enable --now "wg-quick@$iface" >/dev/null && {
        echo "接口 $iface 创建成功！"
        log "接口 $iface 创建成功"
        
        # 创建接口专属目录
        mkdir -p "$CLIENT_DIR/$iface"
        
        # 初始化路由映射文件
        local route_mapping=$(get_route_mapping "$iface")
        [ ! -f "$route_mapping" ] && echo "{}" > "$route_mapping"
    } || {
        echo "错误: 服务启动失败"
        rm -f "$CONFIG_DIR/$iface.conf"
        return 1
    }
}

# ========================
# 添加客户端（路由器）
# ========================
add_client() {
    run_with_network_lock add_client_locked "$@"
}

add_client_locked() {
    echo "正在添加路由型客户端..."
    log "添加路由型客户端开始"
    
    # 选择接口
    iface=$(select_interface)
    local select_status=$?
    if [ "$select_status" -ne 0 ]; then
        return "$select_status"
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口"
        return 1
    }
    
    [ ! -f "$CONFIG_DIR/$iface.conf" ] && {
        echo "错误: 接口 $iface 不存在"
        return 1
    }

    read -p "客户端名称（例如office-router）: " client_name
    [[ "$client_name" =~ [/\\] ]] && {
        echo "错误: 名称包含非法字符"
        return 1
    }

    read -p "请输入客户端需路由的子网（例如192.168.1.0/24）: " client_subnet
    validate_subnet "$client_subnet" || return 1
    subnet_conflicts_with_existing || return 1

    local dns_servers
    read -r -p "客户端 DNS 上游 IPv4（逗号分隔，默认 8.8.8.8,1.1.1.1）: " dns_servers || return 1
    dns_servers="${dns_servers:-8.8.8.8,1.1.1.1}"
    validate_dns_servers "$dns_servers" || return 1
    dns_servers="$DNS_SERVERS_NORMALIZED"

    client_private=$(wg genkey)
    client_public=$(echo "$client_private" | wg pubkey)
    server_public=$(wg show "$iface" public-key)

    server_subnet=$(grep 'Address' "$CONFIG_DIR/$iface.conf" | awk -F= '{print $2}' | tr -d ' ')
    base_net=$(echo $server_subnet | cut -d'/' -f1 | sed 's/\.[0-9]*$//')
    
    # 获取所有已使用的隧道IP（包括服务器IP）
    used_ips=(
        $(grep 'Address' "$CONFIG_DIR/$iface.conf" | awk -F= '{print $2}' | cut -d'/' -f1)
        $(grep 'AllowedIPs' "$CONFIG_DIR/$iface.conf" | awk -F= '{print $2}' | tr ',' '\n' | awk '{print $1}' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+')
    )
    
    # 查找可用的隧道IP（从.2开始）
    for i in {2..254}; do
        candidate_ip="${base_net}.$i"
        if ! printf '%s\n' "${used_ips[@]}" | grep -q "^${candidate_ip}$"; then
            client_tunnel_ip="$candidate_ip"
            break
        fi
    done
    
    [ -z "$client_tunnel_ip" ] && {
        echo "错误: 找不到可用的隧道IP地址"
        return 1
    }

    # 在服务器配置中添加Peer
    {
        echo -e "\n[Peer]"
        echo "PublicKey = $client_public"
        echo "AllowedIPs = $client_subnet, $client_tunnel_ip/32"
    } >> "$CONFIG_DIR/$iface.conf"

    mkdir -p "$CLIENT_DIR/$iface"
    client_file="$CLIENT_DIR/$iface/$client_name.conf"
    
    server_port=$(grep 'ListenPort' "$CONFIG_DIR/$iface.conf" | awk -F= '{print $2}' | tr -d ' ')
    server_public_ip=$(head -n 1 "$PUBLIC_IP_FILE")

    # 客户端配置使用正确的隧道IP
    cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_tunnel_ip/24
DNS = $dns_servers

[Peer]
PublicKey = $server_public
Endpoint = ${server_public_ip}:${server_port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

    qrencode -t ansiutf8 < "$client_file"
    chmod 600 "$client_file"

    wg syncconf "$iface" <(wg-quick strip "$iface") >/dev/null
    echo "路由型客户端添加成功！"
    echo "接口: $iface"
    echo "客户端子网: $client_subnet"
    echo "隧道端点IP: $client_tunnel_ip（仅用于建立连接）"
    log "接口 $iface 添加路由型客户端 $client_name"
}

# ========================
# 下游设备管理（使用SNAT）
# ========================
add_downstream() {
    run_with_network_lock add_downstream_locked "$@"
}

add_downstream_locked() {
    echo "正在添加下游设备（SNAT）..."
    log "添加下游设备开始"
    
    # 选择接口
    iface=$(select_interface)
    local select_status=$?
    if [ "$select_status" -ne 0 ]; then
        return "$select_status"
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口"
        return 1
    }
    
    [ ! -f "$CONFIG_DIR/$iface.conf" ] && {
        echo "错误: 接口 $iface 不存在"
        return 1
    }

    read -p "输入客户端子网（例如192.168.1.0/24）: " client_subnet
    validate_subnet "$client_subnet" || return 1
    subnet_is_peer_allowed "$iface" "$client_subnet" || return 1
    cidr_to_range "$client_subnet" || return 1
    if [ "$SUBNET_PREFIX" -ne 24 ]; then
        echo "错误: 下游设备只支持/24子网"
        return 1
    fi

    read -p "需要分配的公网IP数量: " ip_count
    [[ "$ip_count" =~ ^[0-9]+$ ]] || {
        echo "错误: 请输入有效数字"
        return 1
    }
    [ $ip_count -lt 1 ] && {
        echo "错误: 至少分配1个公网IP"
        return 1
    }

    [ "$ip_count" -le 253 ] || {
        echo "错误: /24 子网最多只能分配 253 个地址（.2 至 .254）"
        return 1
    }
    allocate_downstream_ips "$client_subnet" "$ip_count" || return 1

    local wan_iface
    wan_iface=$(ensure_forwarding_rules "$iface") || return 1

    local allocated_output
    allocated_output=$(allocate_public_ips "$ip_count") || return 1
    read -r -a public_ips <<< "$allocated_output"
    mappings=()

    for i in $(seq 1 "$ip_count"); do
        downstream_ip="${DOWNSTREAM_IPS[$((i-1))]}"
        public_ip="${public_ips[$((i-1))]}"

        mappings+=("$downstream_ip:$public_ip")
        ensure_device_snat "$iface" "$downstream_ip" "$public_ip" "$wan_iface" || {
            echo "错误: SNAT规则添加或验证失败: $downstream_ip" >&2
            rollback_downstream_allocation || echo "警告: 回滚未完全完成，公网IP占用记录已保留" >&2
            return 1
        }
    done

    local route_mapping tmp_mapping tmp_next map dip pub
    route_mapping=$(get_route_mapping "$iface")
    tmp_mapping=$(mktemp "${route_mapping}.XXXXXX") || {
        rollback_downstream_allocation
        return 1
    }
    cp "$route_mapping" "$tmp_mapping" || {
        rm -f "$tmp_mapping"
        rollback_downstream_allocation
        return 1
    }
    for map in "${mappings[@]}"; do
        dip="${map%%:*}"
        pub="${map#*:}"
        tmp_next="${tmp_mapping}.next"
        if ! jq --arg dip "$dip" --arg pub "$pub" '. + { ($dip): $pub }' "$tmp_mapping" > "$tmp_next"; then
            rm -f "$tmp_mapping" "$tmp_next"
            rollback_downstream_allocation
            return 1
        fi
        mv "$tmp_next" "$tmp_mapping" || {
            rm -f "$tmp_mapping" "$tmp_next"
            rollback_downstream_allocation
            return 1
        }
    done
    if ! iptables-save > /etc/iptables/rules.v4 ||
       ! netfilter-persistent save >/dev/null ||
       ! mv "$tmp_mapping" "$route_mapping"; then
        rm -f "$tmp_mapping" "${tmp_mapping}.next"
        rollback_downstream_allocation
        return 1
    fi

    # 确保持久化机制已安装
    if [ ! -f "/usr/local/bin/restore-wg-snat.sh" ]; then
        install_persistence
    fi

    echo "下游设备添加成功！"
    echo "接口: $iface"
    echo "子网: $client_subnet"
    echo "分配的公网IP: ${public_ips[*]}"
    show_remaining_public_ips
    log "接口 $iface 添加下游设备"
}

delete_downstream() {
    run_with_network_lock delete_downstream_locked "$@"
}

delete_downstream_locked() {
    echo "正在删除下游设备（SNAT）..."
    log "删除下游设备开始"
    iface=$(select_interface)
    local select_status=$?
    (( select_status == 0 )) || return "$select_status"
    [ -n "$iface" ] && [ -f "$CONFIG_DIR/$iface.conf" ] || return 1
    local route_mapping
    route_mapping=$(get_route_mapping "$iface")
    [ -f "$route_mapping" ] && jq -e 'type == "object"' "$route_mapping" >/dev/null || {
        echo "错误: 映射文件不存在或格式无效" >&2
        return 1
    }
    read -r -p "输入下游设备私有IP（或输入 all 删除所有）: " downstream_ip
    local dip pub tmp_mapping used_tmp
    local -a entries=() released=()
    if [[ "$downstream_ip" == all ]]; then
        while IFS=$'\t' read -r dip pub; do
            [[ -n "$dip" && -n "$pub" ]] && entries+=("$dip:$pub")
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$route_mapping")
    else
        pub=$(jq -r --arg dip "$downstream_ip" '.[$dip] // empty' "$route_mapping") || return 1
        [ -n "$pub" ] || { echo "错误: 未找到映射记录" >&2; return 1; }
        entries+=("$downstream_ip:$pub")
    fi
    (( ${#entries[@]} > 0 )) || { echo "没有需要删除的映射"; return 0; }
    for entry in "${entries[@]}"; do
        dip="${entry%%:*}"; pub="${entry#*:}"
        remove_device_snat "$dip" "$pub" || return 1
        released+=("$pub")
    done
    iptables-save > /etc/iptables/rules.v4 || { echo "错误: iptables-save 失败，保留IP占用" >&2; return 1; }
    netfilter-persistent save >/dev/null || { echo "错误: 防火墙持久化失败，保留IP占用" >&2; return 1; }
    tmp_mapping=$(mktemp "${route_mapping}.XXXXXX") || return 1
    if [[ "$downstream_ip" == all ]]; then
        printf '{}\n' > "$tmp_mapping"
    else
        jq --arg dip "$downstream_ip" 'del(.[$dip])' "$route_mapping" > "$tmp_mapping" || { rm -f "$tmp_mapping"; return 1; }
    fi
    mv "$tmp_mapping" "$route_mapping" || { rm -f "$tmp_mapping"; return 1; }
    for pub in "${released[@]}"; do
        used_tmp=$(mktemp "${USED_IP_FILE}.XXXXXX") || return 1
        awk -v ip="$pub" '$0 != ip' "$USED_IP_FILE" > "$used_tmp" || { rm -f "$used_tmp"; return 1; }
        mv "$used_tmp" "$USED_IP_FILE" || return 1
    done
    echo "下游设备映射删除成功"
    show_remaining_public_ips
    log "接口 $iface 下游设备映射删除成功"
}

# ========================
# 状态管理
# ========================
show_mappings() {
    echo "当前路由映射状态："
    local has_mappings=false
    
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [ ! -f "$route_mapping" ] && continue
        
        iface=$(basename "$route_mapping" | sed 's/route_mappings_//; s/\.json//')
        count=$(jq 'length' "$route_mapping")
        
        if [ "$count" -gt 0 ]; then
            has_mappings=true
            echo "接口: $iface"
            jq -r 'to_entries[] | "  \(.key) => \(.value)"' "$route_mapping"
        fi
    done
    
    if ! $has_mappings; then
        echo "无映射记录"
    fi
}

restart_interface() {
    run_with_network_lock restart_interface_locked "$@"
}

restart_interface_locked() {
    iface=$(select_interface)
    local select_status=$?
    if [ "$select_status" -ne 0 ]; then
        return "$select_status"
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口"
        return 1
    }
    
    systemctl restart "wg-quick@$iface" && echo "接口 $iface 已重启" || echo "接口 $iface 重启失败"
}

delete_interface() {
    run_with_network_lock delete_interface_locked "$@"
}

delete_interface_locked() {
    iface=$(select_interface)
    local select_status=$?
    (( select_status == 0 )) || return "$select_status"
    [ -n "$iface" ] && [ -f "$CONFIG_DIR/$iface.conf" ] || return 1
    read -r -p "确认删除接口 $iface？(y/N) " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return 0
    local route_mapping dip pub tmp_mapping used_tmp
    local -a released=()
    # Stop forwarding before removing its NAT state; if stop fails, leave all state intact.
    systemctl stop "wg-quick@$iface" || {
        echo "错误: 接口停止失败，保留接口配置与映射" >&2
        return 1
    }
    route_mapping=$(get_route_mapping "$iface")
    if [ -f "$route_mapping" ]; then
        jq -e 'type == "object"' "$route_mapping" >/dev/null || { echo "错误: 映射文件格式无效，拒绝删除接口" >&2; return 1; }
        while IFS=$'\t' read -r dip pub; do
            [[ -n "$dip" && -n "$pub" ]] || continue
            remove_device_snat "$dip" "$pub" || return 1
            released+=("$pub")
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$route_mapping")
        iptables-save > /etc/iptables/rules.v4 || { echo "错误: iptables-save 失败，保留接口和IP占用" >&2; return 1; }
        netfilter-persistent save >/dev/null || { echo "错误: 防火墙持久化失败，保留接口和IP占用" >&2; return 1; }
        tmp_mapping=$(mktemp "${route_mapping}.XXXXXX") || return 1
        printf '{}\n' > "$tmp_mapping"
        mv "$tmp_mapping" "$route_mapping" || { rm -f "$tmp_mapping"; return 1; }
        for pub in "${released[@]}"; do
            used_tmp=$(mktemp "${USED_IP_FILE}.XXXXXX") || return 1
            awk -v ip="$pub" '$0 != ip' "$USED_IP_FILE" > "$used_tmp" || { rm -f "$used_tmp"; return 1; }
            mv "$used_tmp" "$USED_IP_FILE" || return 1
        done
    fi
    rm -f "$CONFIG_DIR/$iface.conf" || return 1
    rm -f "$route_mapping" || return 1
    rm -rf "$CLIENT_DIR/$iface" || return 1
    echo "接口 $iface 已删除"
    log "接口 $iface 已删除"
}

remove_interface_forward_rules() {
    local iface="$1" line in_iface="" out_iface="" ctstate="" target="" rules
    local -a args=()
    local changed
    while :; do
        rules=$(iptables-save) || { echo "错误: 无法读取当前防火墙规则" >&2; return 1; }
        changed=false
        while IFS= read -r line; do
            [[ "$line" == "-A FORWARD "* ]] || continue
            args=()
            read -r -a args <<< "${line#-A FORWARD }"
            in_iface="" out_iface="" ctstate="" target=""
            for ((i=0; i<${#args[@]}; i++)); do
                case "${args[$i]}" in
                    -i) (( i + 1 < ${#args[@]} )) && in_iface="${args[$((i+1))]}" ;;
                    -o) (( i + 1 < ${#args[@]} )) && out_iface="${args[$((i+1))]}" ;;
                    --ctstate) (( i + 1 < ${#args[@]} )) && ctstate="${args[$((i+1))]}" ;;
                    -j) (( i + 1 < ${#args[@]} )) && target="${args[$((i+1))]}" ;;
                esac
            done
            if [[ "$target" == "ACCEPT" ]] && { [[ "$in_iface" == "$iface" && -n "$out_iface" && -z "$ctstate" ]] || [[ "$out_iface" == "$iface" && -n "$in_iface" && "$ctstate" == "ESTABLISHED,RELATED" ]]; }; then
                iptables -D FORWARD "${args[@]}" || return 1
                changed=true
                break
            fi
        done <<< "$rules"
        [[ "$changed" == true ]] || break
    done
}

uninstall_wireguard() {
    run_with_network_lock uninstall_wireguard_locked "$@"
}

uninstall_wireguard_locked() {
    cat <<'WARNING'
警告：此操作将彻底卸载本机 WireGuard，包括所有接口、客户端配置、
WireGuard Lite 数据、相关防火墙持久化文件及 WireGuard 相关软件包。
这可能影响本机其他服务使用的 WireGuard、iptables-persistent/netfilter-persistent。
请输入大写 YES 确认，其他输入均取消。
WARNING
    read -r -p "输入 YES 执行完全卸载: " confirm
    [[ "$confirm" == "YES" ]] || {
        echo "已取消卸载。"
        return 0
    }

    local conf iface route_mapping dip pub cron_tmp wan_iface sysctl_tmp
    local -a interfaces=()
    local -a package_candidates=(wireguard wireguard-tools wireguard-dkms wireguard-kmod wireguard-go iptables-persistent netfilter-persistent)
    local -a installed_packages=()

    # Discover every configured or currently active WireGuard interface.
    for conf in "$CONFIG_DIR"/*.conf; do
        [[ -f "$conf" ]] || continue
        iface=$(basename "$conf" .conf)
        [[ "$iface" =~ ^[a-zA-Z0-9_=+.-]+$ ]] || {
            echo "错误: 接口配置文件名异常，停止卸载: $conf" >&2
            return 1
        }
        interfaces+=("$iface")
    done
    if command -v wg >/dev/null 2>&1; then
        while IFS= read -r iface; do
            [[ -n "$iface" ]] || continue
            [[ " ${interfaces[*]} " == *" $iface "* ]] || interfaces+=("$iface")
        done < <(wg show interfaces 2>/dev/null | tr ' ' '\n')
    fi

    # Validate every mapping before stopping interfaces or mutating firewall state.
    command -v jq >/dev/null 2>&1 || { echo "错误: 缺少 jq，停止卸载。" >&2; return 1; }
    command -v iptables-save >/dev/null 2>&1 || { echo "错误: 缺少 iptables-save，停止卸载。" >&2; return 1; }
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [[ -f "$route_mapping" ]] || continue
        jq -e 'type == "object" and all(to_entries[]; (.key | type == "string") and (.value | type == "string"))' "$route_mapping" >/dev/null || { echo "错误: 映射文件格式无效: $route_mapping" >&2; return 1; }
        while IFS=
    for iface in "${interfaces[@]}"; do
        if ! systemctl disable --now "wg-quick@$iface" >/dev/null 2>&1; then
            if command -v wg-quick >/dev/null 2>&1; then
                wg-quick down "$iface" >/dev/null 2>&1 || ip link delete "$iface" >/dev/null 2>&1 || {
                    echo "错误: 无法停止 WireGuard 接口 $iface，停止卸载。" >&2
                    return 1
                }
            else
                ip link delete "$iface" >/dev/null 2>&1 || {
                    echo "错误: 无法停止 WireGuard 接口 $iface，停止卸载。" >&2
                    return 1
                }
            fi
        fi
    done

    wan_iface=$(get_default_wan_interface)
    # Remove per-device SNAT and interface-specific forwarding rules.
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [[ -f "$route_mapping" ]] || continue
        jq -e 'type == "object"' "$route_mapping" >/dev/null || {
            echo "错误: 映射文件格式无效，停止卸载: $route_mapping" >&2
            return 1
        }
        while IFS=$'\t' read -r dip pub; do
            [[ -n "$dip" && -n "$pub" ]] || continue
            ipv4_to_int "$dip" && ipv4_to_int "$pub" || {
                echo "错误: 映射包含无效 IPv4: $dip -> $pub" >&2
                return 1
            }
            remove_device_snat "$dip" "$pub" || {
                echo "错误: 清理 SNAT 失败: $dip -> $pub" >&2
                return 1
            }
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$route_mapping")
        iface=$(basename "$route_mapping" | sed 's/^route_mappings_//; s/\.json$//')
        remove_interface_forward_rules "$iface" || {
            echo "错误: 清理接口 $iface 的历史 WAN 转发规则失败。" >&2
            return 1
        }
    done

    # Remove all WireGuard Lite scheduled and boot-time restoration hooks.
    cron_tmp=$(mktemp) || return 1
    if crontab -l > "$cron_tmp" 2>/dev/null; then
        awk 'index($0, "/usr/local/bin/restore-wg-snat.sh") == 0' "$cron_tmp" > "${cron_tmp}.next" || {
            rm -f "$cron_tmp" "${cron_tmp}.next"
            return 1
        }
        crontab "${cron_tmp}.next" || {
            rm -f "$cron_tmp" "${cron_tmp}.next"
            echo "错误: 无法清理 WireGuard Lite 定时任务。" >&2
            return 1
        }
    fi
    rm -f "$cron_tmp" "${cron_tmp}.next"
    systemctl disable --now wg-snat-restore.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/wg-snat-restore.service /usr/local/bin/restore-wg-snat.sh

    # Delete global persistence files as explicitly confirmed; do not flush unrelated
    # live firewall chains, which could expose SSH/Web services.
    rm -f /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ip6tables.rules
    systemctl daemon-reload || return 1

    # Remove only sysctl settings recorded as newly added by this installer.
    if [[ -f "$SYSCTL_OWNED_FILE" && -f /etc/sysctl.conf ]]; then
        sysctl_tmp=$(mktemp) || return 1
        awk 'NR==FNR { owned[$0]=1; next } !($0 in owned)' "$SYSCTL_OWNED_FILE" /etc/sysctl.conf > "$sysctl_tmp" || { rm -f "$sysctl_tmp"; return 1; }
        cat "$sysctl_tmp" > /etc/sysctl.conf || { rm -f "$sysctl_tmp"; return 1; }
        rm -f "$sysctl_tmp" "$SYSCTL_OWNED_FILE"
    fi
    rm -rf "$(dirname "$SYSCTL_OWNED_FILE")"
    rm -rf "$CONFIG_DIR" || return 1
    rm -f /var/log/wireguard-lite.log /run/lock/wireguard-lite.lock
    rm -f /etc/apt/sources.list.d/backports.list
    rm -f /etc/apt/sources.list.d/wireguard-ubuntu-wireguard-*.list
    rm -f /etc/apt/sources.list.d/wireguard-ubuntu-wireguard-*.sources

    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        for pkg in "${package_candidates[@]}"; do
            if dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null | grep -qx installed; then
                installed_packages+=("$pkg")
            fi
        done
        if (( ${#installed_packages[@]} > 0 )); then
        apt-get purge -y "${installed_packages[@]}" || {
            echo "错误: 软件包清理失败；请检查 apt 输出。" >&2
            return 1
        }
        fi
        apt-get autoremove -y --purge || {
            echo "错误: 孤立依赖清理失败。" >&2
            return 1
        }
    fi

    echo "WireGuard 完全卸载完成：接口、配置、客户端数据、IP池、映射、恢复任务和持久化防火墙文件已清理。"
    echo "iptables 核心软件包及非 WireGuard 活动防火墙规则予以保留，避免破坏系统网络管理。"
}

# ========================
# 主菜单
# ========================
main_menu() {
    echo "WireGuard Lite v${SCRIPT_VERSION} — Standard Routing + SNAT + Conntrack"
    PS3='请选择操作: '
    options=(
        "安装依赖"
        "创建接口" 
        "添加客户端（路由器）"
        "添加下游设备"
        "删除下游设备"
        "查看路由映射"
        "重启接口"
        "删除接口"
        "完全卸载"
        "退出"
    )
    
    while true; do
        select opt in "${options[@]}"; do
            case $REPLY in
                1) install_dependencies ;;
                2) create_interface ;;
                3) add_client ;;
                4) add_downstream ;;
                5) delete_downstream ;;
                6) show_mappings ;;
                7) restart_interface ;;
                8) delete_interface ;;
                9) uninstall_wireguard ;;
                10) exit 0 ;;
                *) echo "无效选项" ;;
            esac
            break
        done
    done
}

# ========================
# 脚本入口
# ========================
mkdir -p "$CONFIG_DIR"
mkdir -p "$CLIENT_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"
init_resources
main_menu\\t' read -r dip pub; do
            [[ -n "$dip" && -n "$pub" ]] || continue
            ipv4_to_int "$dip" && ipv4_to_int "$pub" || { echo "错误: 映射 IPv4 无效: $dip -> $pub" >&2; return 1; }
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$route_mapping") || return 1
    done

    # Stop and disable all wg-quick instances before deleting their configuration.
    for iface in "${interfaces[@]}"; do
        if ! systemctl disable --now "wg-quick@$iface" >/dev/null 2>&1; then
            if command -v wg-quick >/dev/null 2>&1; then
                wg-quick down "$iface" >/dev/null 2>&1 || ip link delete "$iface" >/dev/null 2>&1 || {
                    echo "错误: 无法停止 WireGuard 接口 $iface，停止卸载。" >&2
                    return 1
                }
            else
                ip link delete "$iface" >/dev/null 2>&1 || {
                    echo "错误: 无法停止 WireGuard 接口 $iface，停止卸载。" >&2
                    return 1
                }
            fi
        fi
    done

    wan_iface=$(get_default_wan_interface)
    # Remove per-device SNAT and interface-specific forwarding rules.
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [[ -f "$route_mapping" ]] || continue
        jq -e 'type == "object"' "$route_mapping" >/dev/null || {
            echo "错误: 映射文件格式无效，停止卸载: $route_mapping" >&2
            return 1
        }
        while IFS=$'\t' read -r dip pub; do
            [[ -n "$dip" && -n "$pub" ]] || continue
            ipv4_to_int "$dip" && ipv4_to_int "$pub" || {
                echo "错误: 映射包含无效 IPv4: $dip -> $pub" >&2
                return 1
            }
            remove_device_snat "$dip" "$pub" || {
                echo "错误: 清理 SNAT 失败: $dip -> $pub" >&2
                return 1
            }
        done < <(jq -r 'to_entries[] | [.key,.value] | @tsv' "$route_mapping")
        iface=$(basename "$route_mapping" | sed 's/^route_mappings_//; s/\.json$//')
        remove_interface_forward_rules "$iface" || {
            echo "错误: 清理接口 $iface 的历史 WAN 转发规则失败。" >&2
            return 1
        }
    done

    # Remove all WireGuard Lite scheduled and boot-time restoration hooks.
    cron_tmp=$(mktemp) || return 1
    if crontab -l > "$cron_tmp" 2>/dev/null; then
        awk 'index($0, "/usr/local/bin/restore-wg-snat.sh") == 0' "$cron_tmp" > "${cron_tmp}.next" || {
            rm -f "$cron_tmp" "${cron_tmp}.next"
            return 1
        }
        crontab "${cron_tmp}.next" || {
            rm -f "$cron_tmp" "${cron_tmp}.next"
            echo "错误: 无法清理 WireGuard Lite 定时任务。" >&2
            return 1
        }
    fi
    rm -f "$cron_tmp" "${cron_tmp}.next"
    systemctl disable --now wg-snat-restore.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/wg-snat-restore.service /usr/local/bin/restore-wg-snat.sh

    # Delete global persistence files as explicitly confirmed; do not flush unrelated
    # live firewall chains, which could expose SSH/Web services.
    rm -f /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ip6tables.rules
    systemctl daemon-reload || return 1

    # Remove the exact kernel tuning entries this installer appends.
    if [[ -f /etc/sysctl.conf ]]; then
        sysctl_tmp=$(mktemp) || return 1
        awk '!/^[[:space:]]*net\.ipv4\.ip_forward=1[[:space:]]*$/ &&
             !/^[[:space:]]*net\.core\.default_qdisc=fq[[:space:]]*$/ &&
             !/^[[:space:]]*net\.ipv4\.tcp_congestion_control=bbr[[:space:]]*$/' \
             /etc/sysctl.conf > "$sysctl_tmp" || { rm -f "$sysctl_tmp"; return 1; }
        cat "$sysctl_tmp" > /etc/sysctl.conf || { rm -f "$sysctl_tmp"; return 1; }
        rm -f "$sysctl_tmp"
    fi

    rm -rf "$CONFIG_DIR" || return 1
    rm -f /var/log/wireguard-lite.log /run/lock/wireguard-lite.lock
    rm -f /etc/apt/sources.list.d/backports.list
    rm -f /etc/apt/sources.list.d/wireguard-ubuntu-wireguard-*.list
    rm -f /etc/apt/sources.list.d/wireguard-ubuntu-wireguard-*.sources

    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        for pkg in "${package_candidates[@]}"; do
            if dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null | grep -qx installed; then
                installed_packages+=("$pkg")
            fi
        done
        if (( ${#installed_packages[@]} > 0 )); then
        apt-get purge -y "${installed_packages[@]}" || {
            echo "错误: 软件包清理失败；请检查 apt 输出。" >&2
            return 1
        }
        fi
        apt-get autoremove -y --purge || {
            echo "错误: 孤立依赖清理失败。" >&2
            return 1
        }
    fi

    echo "WireGuard 完全卸载完成：接口、配置、客户端数据、IP池、映射、恢复任务和持久化防火墙文件已清理。"
    echo "iptables 核心软件包及非 WireGuard 活动防火墙规则予以保留，避免破坏系统网络管理。"
}

# ========================
# 主菜单
# ========================
main_menu() {
    echo "WireGuard Lite v${SCRIPT_VERSION} — Standard Routing + SNAT + Conntrack"
    PS3='请选择操作: '
    options=(
        "安装依赖"
        "创建接口" 
        "添加客户端（路由器）"
        "添加下游设备"
        "删除下游设备"
        "查看路由映射"
        "重启接口"
        "删除接口"
        "完全卸载"
        "退出"
    )
    
    while true; do
        select opt in "${options[@]}"; do
            case $REPLY in
                1) install_dependencies ;;
                2) create_interface ;;
                3) add_client ;;
                4) add_downstream ;;
                5) delete_downstream ;;
                6) show_mappings ;;
                7) restart_interface ;;
                8) delete_interface ;;
                9) uninstall_wireguard ;;
                10) exit 0 ;;
                *) echo "无效选项" ;;
            esac
            break
        done
    done
}

# ========================
# 脚本入口
# ========================
mkdir -p "$CONFIG_DIR"
mkdir -p "$CLIENT_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"
init_resources
main_menu