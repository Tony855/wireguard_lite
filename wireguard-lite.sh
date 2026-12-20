#!/bin/bash

# 定义配置目录和IP池文件
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
IP_POOL_DIR="$CONFIG_DIR/ip-pools"
PUBLIC_IP_FILE="$IP_POOL_DIR/public_ips.txt"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/public-ip-pool.sh"
source "$SCRIPT_DIR/lib/client-snat.sh"
WG_IP_POOL_DIR="$IP_POOL_DIR"
FIXED_IFACE="wg0"  # 固定接口名称
SUBNET="10.199.199.0/24"  # 固定子网
LOG_FILE="/var/log/wireguard-lite.log"

# 检查root权限
if [ "$EUID" -ne 0 ]; then
    echo "请使用sudo或root用户运行此脚本"
    exit 1
fi

# ========================
# 通用功能函数
# ========================
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

validate_ip() {
    if ! wg_ip_pool_validate_ipv4 "${1:-}"; then
        echo "错误: IPv4地址无效"
        return 1
    fi
}

backup_config() {
    cp "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.conf.bak" 2>/dev/null && \
    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf.bak"
}

# ========================
# 依赖安装函数（关键修复点）
# ========================
install_dependencies() {
    echo "正在安装依赖和配置系统..."
    log "开始安装依赖"
    export DEBIAN_FRONTEND=noninteractive

    # 修复PPA检查逻辑：确保目录存在并处理空目录场景
    mkdir -p /etc/apt/sources.list.d  # 创建目录（如果不存在）
    
    # 检查是否已添加WireGuard PPA（兼容空目录场景）
    if [ -n "$(ls -A /etc/apt/sources.list.d 2>/dev/null)" ]; then
        if ! grep -q "wireguard/wireguard" /etc/apt/sources.list.d/* 2>/dev/null; then
            add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
            apt-get update >/dev/null 2>&1
        fi
    else
        # 目录为空时直接添加PPA
        add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
        apt-get update >/dev/null 2>&1
    fi

    # 安装核心依赖
    if ! apt-get install -y --install-recommends wireguard-tools iptables iptables-persistent sipcalc qrencode curl iftop; then
        echo "错误: 依赖安装失败"
        log "依赖安装失败"
        exit 1
    fi

    # 验证wg命令
    if ! command -v wg &>/dev/null; then
        echo "错误: wireguard-tools 未正确安装"
        log "wireguard-tools安装失败"
        exit 1
    fi
    
    # 自动保存iptables规则
    echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections
    echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections
    
    # 配置sysctl参数（避免引用未创建的接口）
    sysctl_conf=(
        "net.ipv4.ip_forward=1"
        "net.core.default_qdisc=fq"
        "net.ipv4.tcp_congestion_control=bbr"
        "net.ipv4.conf.all.rp_filter=0"
        "net.ipv4.conf.default.rp_filter=0"
    )
    for param in "${sysctl_conf[@]}"; do
        grep -qxF "$param" /etc/sysctl.conf || echo "$param" >> /etc/sysctl.conf
    done
    
    # 加载sysctl参数（忽略接口未创建的警告）
    if ! sysctl -p >/dev/null 2>&1; then
        echo "警告: sysctl加载部分参数失败（接口可能尚未创建）"
        log "sysctl部分参数加载失败"
    fi
    
    echo "系统配置完成！"
    log "依赖安装完成"
}

# ========================
# IP池管理功能
# ========================
init_ip_pool() {
    wg_ip_pool_init || {
        echo "错误: 公网IP池初始化失败：$PUBLIC_IP_FILE"
        log "公网IP池初始化失败"
        return 1
    }
    if [ ! -s "$PUBLIC_IP_FILE" ]; then
        echo "错误: 公网IP池为空，请在 $PUBLIC_IP_FILE 中每行配置一个公网IPv4地址"
        log "公网IP池为空"
        return 1
    fi
}

get_available_public_ip() {
    wg_ip_pool_allocate "$FIXED_IFACE"
}

mark_ip_used() {
    wg_ip_pool_reserve "$FIXED_IFACE" "$1"
}

rollback_ip_allocation() {
    wg_ip_pool_release "$FIXED_IFACE" "$1"
}

# ========================
# 核心功能
# ========================
generate_client_ip() {
    local subnet=$(echo "$SUBNET" | cut -d',' -f1)
    local existing_ips=($(awk -F'[ ,/]' '/^\[Peer\]/ { flag=1 } flag && /AllowedIPs/ { print $3; flag=0 }' "$CONFIG_DIR/$FIXED_IFACE.conf" 2>/dev/null | sort -u))
    
    local network_info=$(sipcalc "$subnet" 2>/dev/null)
    local network=$(echo "$network_info" | grep "Network address" | awk '{print $4}')
    local broadcast=$(echo "$network_info" | grep "Broadcast address" | awk '{print $4}')
    
    for i in $(seq 2 254); do
        candidate_ip="${network%.*}.$i"
        [[ "$candidate_ip" == "$broadcast" ]] && continue
        if ! [[ " ${existing_ips[*]} " =~ " $candidate_ip " ]]; then
            echo "$candidate_ip"
            return 0
        fi
    done
    
    echo "错误: 子网IP已耗尽"
    log "子网IP耗尽"
    return 1
}

get_available_port() {
    base_port=51620
    while [ $base_port -lt 52000 ]; do
        if ! ss -uln | grep -q ":$base_port "; then
            echo $base_port
            return 0
        fi
        ((base_port++))
    done
    echo "错误: 未找到可用端口"
    log "端口扫描失败"
    return 1
}

create_interface() {
    local requested_iface requested_subnet subnet_file config_file existing_subnet existing_address
    read -r -p "输入新接口名称（默认 wg0）: " requested_iface
    FIXED_IFACE=${requested_iface:-wg0}
    if ! wg_ip_pool_validate_interface "$FIXED_IFACE"; then
        echo "错误: 接口名称无效"
        return 1
    fi
    if [ -e "$CONFIG_DIR/$FIXED_IFACE.conf" ]; then
        echo "错误: 接口 $FIXED_IFACE 已存在"
        return 1
    fi
    read -r -p "输入接口子网（默认 10.199.199.0/24，仅支持 /24）: " requested_subnet
    SUBNET=${requested_subnet:-10.199.199.0/24}
    if [[ ! "$SUBNET" =~ ^([0-9]{1,3}\.){3}0/24$ ]] || ! wg_ip_pool_validate_ipv4 "${SUBNET%/*}"; then
        echo "错误: 子网格式无效，目前接口子网仅支持有效的 IPv4 /24 网段"
        return 1
    fi
    for config_file in "$CONFIG_DIR"/*.conf; do
        [ -f "$config_file" ] || continue
        subnet_file="${config_file%.conf}.subnet"
        if [ -s "$subnet_file" ]; then
            existing_subnet=$(cat "$subnet_file")
        else
            existing_address=$(awk -F'[[:space:]]*=[[:space:]]*' '/^[[:space:]]*Address[[:space:]]*=/ {print $2; exit}' "$config_file")
            if [[ "$existing_address" == */24 ]]; then
                existing_subnet="${existing_address%.*}.0/24"
            else
                existing_subnet=""
            fi
        fi
        if [ "$existing_subnet" = "$SUBNET" ]; then
            echo "错误: 子网 $SUBNET 已被其他接口使用"
            return 1
        fi
    done
    init_ip_pool || return 1
    echo "正在创建WireGuard接口..."
    log "开始创建接口"
    
    public_ip=$(get_available_public_ip) || { echo "$public_ip"; return 1; }

    # 持久化存储公网IP
    echo "$public_ip" > "$CONFIG_DIR/${FIXED_IFACE}_public_ip"

    if [ -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]; then
        echo "错误: 接口 $FIXED_IFACE 已存在"
        log "接口已存在"
        rollback_ip_allocation "$public_ip"
        return 1
    fi

    ext_if=$(ip route show default | awk '/default/ {print $5; exit}')  # 添加 exit 确保仅取第一个默认路由的接口
    [ -z "$ext_if" ] && { 
        echo "错误: 未找到默认出口接口"
        log "未找到出口接口"
        rollback_ip_allocation "$public_ip"
        return 1 
    }

    port=$(get_available_port) || { 
        rollback_ip_allocation "$public_ip"
        return 1 
    }

    server_private=$(wg genkey)
    server_public=$(echo "$server_private" | wg pubkey)

    # 使用MASQUERADE替换SNAT（关键修复）
    cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<EOF
[Interface]
Address = ${SUBNET%.*}.1/24
PrivateKey = $server_private
ListenPort = $port

# 持久化 NAT 规则（防止重启丢失）
PreUp = iptables -t nat -A POSTROUTING -s $SUBNET -o $ext_if -j MASQUERADE
PreDown = iptables -t nat -D POSTROUTING -s $SUBNET -o $ext_if -j MASQUERADE
EOF

    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf"
    printf '%s\n' "$SUBNET" > "$CONFIG_DIR/$FIXED_IFACE.subnet"
    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.subnet"

    if systemctl enable --now "wg-quick@$FIXED_IFACE" &>/dev/null; then
        echo "接口 $FIXED_IFACE 创建成功！"
        echo "分配公网IP: $public_ip"
        echo "内网子网: $SUBNET"
        log "接口创建成功"
        
        # 接口启动后配置wg0的rp_filter（新增代码）
        echo "正在配置wg0接口的反向路径过滤..."
        if ! grep -qxF "net.ipv4.conf.$FIXED_IFACE.rp_filter=0" /etc/sysctl.conf; then
            echo "net.ipv4.conf.$FIXED_IFACE.rp_filter=0" >> /etc/sysctl.conf
            sysctl -p /etc/sysctl.conf >/dev/null 2>&1 || echo "警告: 无法加载wg0的rp_filter配置"
        fi
        log "wg0接口rp_filter已配置"
    else
        rollback_ip_allocation "$public_ip"
        rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.subnet" "$CONFIG_DIR/${FIXED_IFACE}_public_ip"
        echo "错误: 服务启动失败"
        log "接口启动失败"
        return 1
    fi
}

# ...（后续函数 add_client、delete_client、delete_interface 等保持不变，请直接参考用户原始代码）

add_client() {
    local reserved_client_nat_ip="" client_nat_ip=""
    echo "正在添加新客户端..."
    log "开始添加客户端"
    
    if [ ! -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]; then
        echo "错误: 接口 $FIXED_IFACE 不存在"
        log "接口不存在"
        return 1
    fi

    # 从持久化文件读取公网IP
    public_ip=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null | tr -d '\r')
    [ -z "$public_ip" ] && {
        echo "错误: 无法获取接口公网IP"
        log "接口公网IP未配置"
        return 1
    }

    client_count=$(ls "$CLIENT_DIR/$FIXED_IFACE"/*.conf 2>/dev/null | wc -l)
    default_name="client$((client_count + 1))"
    
    read -p "输入客户端名称（默认 $default_name）: " client_name
    client_name=${client_name:-$default_name}
    if ! wg_client_snat_validate_client_name "$client_name"; then
        echo "错误: 客户端名称无效（不能包含路径分隔符或控制字符）"
        log "非法客户端名称"
        return 1
    fi
    local client_dir="$CLIENT_DIR/$FIXED_IFACE"
    local client_file="$client_dir/$client_name.conf"
    if [ -e "$client_file" ] || [ -e "$client_file.png" ]; then
        echo "错误: 客户端配置或二维码已存在，拒绝覆盖"
        return 1
    fi

    client_ip=$(generate_client_ip "$SUBNET" "$FIXED_IFACE") || { 
        echo "$client_ip"
        return 1 
    }
    
    client_private=$(wg genkey)
    client_public=$(echo "$client_private" | wg pubkey)
    client_preshared=$(wg genpsk)

    # 备份当前配置；事务未完成前保留可恢复副本。
    backup_config || {
        echo "错误: 无法备份接口配置，取消添加客户端"
        return 1
    }
    local client_add_backup
    client_add_backup="$(mktemp "$CONFIG_DIR/$FIXED_IFACE.conf.add-rollback.XXXXXX")" || return 1
    cp -p "$CONFIG_DIR/$FIXED_IFACE.conf" "$client_add_backup" || {
        rm -f "$client_add_backup"
        echo "错误: 无法创建客户端添加回滚副本"
        return 1
    }

    # 添加Peer配置
    tmp_conf=$(mktemp /tmp/wg_conf.XXXXXX)
    chmod 600 "$tmp_conf"
    trap "rm -f '$tmp_conf'" EXIT

    grep -v '^$' "$CONFIG_DIR/$FIXED_IFACE.conf" > "$tmp_conf"
    cat >> "$tmp_conf" <<EOF

[Peer]
# $client_name
PublicKey = $client_public
PresharedKey = $client_preshared
AllowedIPs = $client_ip/32
EOF

    read -p "是否为该客户端指定独立公网IP？(y/N) " custom_ip
    if [[ $custom_ip =~ ^[Yy]$ ]]; then
        read -p "输入自定义公网IP: " client_nat_ip
        if ! validate_ip "$client_nat_ip"; then
            return 1
        fi
        
        if grep -qxF "$client_nat_ip" "$PUBLIC_IP_FILE"; then
            if ! wg_ip_pool_reserve "$FIXED_IFACE" "$client_nat_ip"; then
                echo "错误: 该公网IP已被当前接口占用，或在 exclusive 模式下被其他接口占用"
                log "客户端公网IP分配冲突: $client_nat_ip"
                return 1
            fi
            reserved_client_nat_ip="$client_nat_ip"
        else
            echo "警告: 该IP不在全局公网IP池中，不会纳入接口占用记录"
            log "使用非池中公网IP: $client_nat_ip"
        fi
        
        ext_if=$(ip route show default | awk '/default/ {print $5; exit}')
        [ -z "$ext_if" ] && {
            echo "错误: 无法获取物理接口"
            log "物理接口提取失败"
            [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip"
            return 1
        }
        
        # 以客户端隧道地址为唯一键，持久化精确的 PostUp/PostDown 规则。
        if ! wg_client_snat_add_config "$tmp_conf" "$client_ip" "$client_nat_ip" "$ext_if"; then
            echo "错误: 无法持久化客户端 SNAT 规则"
            [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip"
            return 1
        fi

        if ! wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if"; then
            echo "错误: iptables 规则添加失败"
            wg_client_snat_remove_config "$tmp_conf" "$client_ip"
            [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip"
            return 1
        fi
    fi

    # 先在最终配置提交前生成客户端文件和二维码，避免产物失败留下孤立 Peer。
    local client_dir="$CLIENT_DIR/$FIXED_IFACE" client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    local client_stage client_png_stage server_public server_port server_private_key
    if ! mkdir -p "$client_dir"; then
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
        [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
        rm -f "$tmp_conf" "$client_add_backup"
        echo "错误: 无法创建客户端配置目录"
        return 1
    fi
    client_stage="$(mktemp "$client_dir/.${client_name}.conf.XXXXXX")" || {
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
        [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
        rm -f "$tmp_conf" "$client_add_backup"
        return 1
    }
    client_png_stage="${client_stage}.png"
    read -p "输入客户端DNS服务器（默认 8.8.8.8,9.9.9.9）: " client_dns
    client_dns=${client_dns:-"8.8.8.8,9.9.9.9"}
    server_private_key=$(awk -F' = ' '/^PrivateKey[[:space:]]*=/ {print $2; exit}' "$client_add_backup")
    server_public=$(printf '%s' "$server_private_key" | wg pubkey)
    server_port=$(awk -F' = ' '/^ListenPort[[:space:]]*=/ {print $2; exit}' "$client_add_backup")
    if [ -z "$server_public" ] || [ -z "$server_port" ] || ! cat > "$client_stage" <<EOF
# PublicIP = $client_nat_ip
[Interface]
PrivateKey = $client_private
Address = $client_ip/32
DNS = $client_dns

[Peer]
PublicKey = $server_public
PresharedKey = $client_preshared
Endpoint = ${public_ip}:$server_port
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    then
        rm -f "$client_stage" "$client_png_stage" "$tmp_conf" "$client_add_backup"
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
        [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
        echo "错误: 客户端配置生成失败，已取消添加"
        return 1
    fi
    if ! chmod 600 "$client_stage" || ! command -v qrencode >/dev/null 2>&1 ||
       ! qrencode -t ansiutf8 < "$client_stage" ||
       ! qrencode -o "$client_png_stage" < "$client_stage" ||
       ! chmod 600 "$client_png_stage"; then
        rm -f "$client_stage" "$client_png_stage" "$tmp_conf" "$client_add_backup"
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
        [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
        echo "错误: 客户端文件或二维码生成失败，已取消添加"
        log "客户端文件或二维码生成失败: $client_name"
        return 1
    fi

    # 所有客户端产物准备完成后，才提交服务端 Peer 配置。
    chmod 600 "$tmp_conf"
    if ! mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf"; then
        rm -f "$client_stage" "$client_png_stage"
        mv "$client_add_backup" "$CONFIG_DIR/$FIXED_IFACE.conf"
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
        [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
        echo "错误: 保存接口配置失败，已回滚客户端添加"
        return 1
    fi
    if ! mv "$client_stage" "$client_file" || ! mv "$client_png_stage" "${client_file}.png"; then
        rm -f "$client_stage" "$client_png_stage" "$client_file" "${client_file}.png"
        mv "$client_add_backup" "$CONFIG_DIR/$FIXED_IFACE.conf"
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
        [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
        wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null || true
        echo "错误: 安装客户端文件失败，已回滚客户端添加"
        return 1
    fi

    # 动态加载配置
    if wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null; then
        echo "配置已动态加载"
        log "配置动态加载成功"
    else
        echo "警告: 动态加载失败，尝试重启接口..."
        log "动态加载失败，尝试重启"
        if ! systemctl restart "wg-quick@$FIXED_IFACE"; then
            echo "错误: 接口重启失败，正在回滚客户端添加"
            log "接口重启失败，回滚客户端添加"
            mv "$client_add_backup" "$CONFIG_DIR/$FIXED_IFACE.conf"
            rm -f "$client_file" "${client_file}.png"
            [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if" || true
            [ -n "$reserved_client_nat_ip" ] && wg_ip_pool_release "$FIXED_IFACE" "$reserved_client_nat_ip" || true
            wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null || true
            return 1
        fi
    fi

    rm -f "$client_add_backup"
    echo "客户端 $client_name 添加成功！"
    echo "出口公网IP: ${client_nat_ip:-$public_ip}"
    echo "配置文件: $client_file"
    echo "二维码: ${client_file}.png"
    log "客户端添加成功: $client_name"
}

# 删除客户端
delete_client() {
    echo "正在删除客户端..."
    log "开始删除客户端"
    
    if [ ! -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]; then
        echo "错误: 接口 $FIXED_IFACE 不存在"
        log "接口不存在"
        return 1
    fi

    read -p "输入要删除的客户端名称: " client_name
    if ! wg_client_snat_validate_client_name "$client_name"; then
        echo "错误: 客户端名称无效（不能包含路径分隔符或控制字符）"
        log "拒绝使用非法客户端名称删除客户端"
        return 1
    fi
    client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    if [ ! -f "$client_file" ]; then
        echo "错误: 客户端不存在"
        log "客户端不存在: $client_name"
        return 1
    fi

    # 获取客户端IP及其绑定的独立公网SNAT IP
    client_ip=$(grep 'Address = ' "$client_file" | awk '{print $3}' | cut -d'/' -f1)
    client_nat_ip=$(awk -F' = ' '/^# PublicIP = / {print $2; exit}' "$client_file")
    
    # 备份配置；备份失败时不得进入删除事务。
    backup_config || {
        echo "错误: 无法备份接口配置，取消删除客户端"
        return 1
    }

    # 按 Peer 区块删除指定客户端，完整保留 [Interface] 和其他 Peer。
    tmp_conf=$(mktemp "$CONFIG_DIR/$FIXED_IFACE.conf.delete.XXXXXX") || return 1
    awk -v client="$client_name" '
        function flush_peer(   i, drop) {
            if (!in_peer) return
            drop = 0
            for (i = 1; i <= count; i++) {
                if (peer[i] == "# " client) drop = 1
            }
            if (drop) peer_found = 1
            if (!drop) for (i = 1; i <= count; i++) print peer[i]
            delete peer
            count = 0
            in_peer = 0
        }
        /^\[Peer\][[:space:]]*$/ {
            flush_peer()
            in_peer = 1
            peer[++count] = $0
            next
        }
        in_peer { peer[++count] = $0; next }
        { print }
        END {
            flush_peer()
            if (!peer_found) exit 3
        }
    ' "$CONFIG_DIR/$FIXED_IFACE.conf" > "$tmp_conf"
    awk_status=$?
    if [ "$awk_status" -ne 0 ]; then
        rm -f "$tmp_conf"
        if [ "$awk_status" -eq 3 ]; then
            echo "错误: 接口配置中找不到客户端 $client_name 对应的 Peer，拒绝删除"
        else
            echo "错误: 无法生成客户端删除配置"
        fi
        return 1
    fi

    # 先在临时配置中移除该客户端的持久化 SNAT block。
    # 这一步失败时尚未触碰运行时规则，避免留下“规则已删、配置仍在”的半状态。
    if [ -n "$client_nat_ip" ]; then
        ext_if=$(wg_client_snat_find_iface "$CONFIG_DIR/$FIXED_IFACE.conf" "$client_ip" "$client_nat_ip")
        if [ -z "$ext_if" ]; then
            echo "错误: 无法确定客户端 SNAT 出口接口，拒绝删除以避免遗留运行时规则"
            rm -f "$tmp_conf"
            return 1
        fi
        wg_client_snat_remove_config "$tmp_conf" "$client_ip" || {
            echo "错误: 无法更新客户端 SNAT 配置，未修改运行时规则"
            rm -f "$tmp_conf"
            return 1
        }
        if ! wg_client_snat_remove_runtime "$client_ip" "$client_nat_ip" "$ext_if"; then
            wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if" || log "客户端 SNAT 删除失败且恢复失败: $client_ip $client_nat_ip $ext_if"
            echo "错误: 无法完整删除客户端 SNAT 规则，保留客户端配置"
            rm -f "$tmp_conf"
            return 1
        fi
    fi

    # 先备份原配置，再原子替换；任何文件提交失败都恢复运行时 SNAT。
    local original_conf="$CONFIG_DIR/$FIXED_IFACE.conf"
    local rollback_conf
    rollback_conf="$(mktemp "${original_conf}.rollback.XXXXXX")" || {
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if" || true
        rm -f "$tmp_conf"
        return 1
    }
    cp -p "$original_conf" "$rollback_conf" || {
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if" || true
        rm -f "$tmp_conf" "$rollback_conf"
        return 1
    }
    chmod 600 "$tmp_conf"
    if ! mv "$tmp_conf" "$original_conf"; then
        [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if" || true
        rm -f "$tmp_conf" "$rollback_conf"
        echo "错误: 无法提交接口配置，已尝试恢复客户端 SNAT"
        return 1
    fi
    if ! wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null; then
        if ! mv "$rollback_conf" "$original_conf"; then
            log "严重错误: 客户端删除后配置回滚文件无法恢复: $rollback_conf"
            [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if" || true
            echo "严重错误: 配置重载失败且原配置恢复失败；回滚副本保留在 $rollback_conf"
            return 1
        fi
        if ! wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null; then
            log "严重错误: 客户端删除回滚后的 WireGuard 运行时同步失败: $FIXED_IFACE"
            [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] && wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if" || true
            echo "严重错误: 原配置已恢复，但 WireGuard 运行时恢复失败；请检查接口状态"
            return 1
        fi
        if [ -n "$client_nat_ip" ] && [ -n "$ext_if" ] &&
           ! wg_client_snat_apply "$client_ip" "$client_nat_ip" "$ext_if"; then
            log "严重错误: 客户端删除回滚后 SNAT 恢复失败: $client_ip $client_nat_ip $ext_if"
            echo "严重错误: 原配置已恢复，但客户端 SNAT 恢复失败"
            return 1
        fi
        rm -f "$rollback_conf"
        echo "错误: 配置重载失败，已恢复原配置与客户端 SNAT"
        return 1
    fi
    rm -f "$rollback_conf"

    # Quarantine local artifacts first. This avoids partially deleting the
    # config/QR pair before the IP reservation has been safely released.
    local staged_client_dir
    staged_client_dir="$(wg_client_snat_stage_client_files "$client_file")" || {
        log "客户端 Peer 已删除，但客户端文件无法安全暂存，保留公网IP占用记录: $client_file"
        echo "警告: 客户端 Peer 已删除，但配置文件或二维码无法安全暂存；公网IP占用记录保持不变"
        return 1
    }
    if [ -n "$client_nat_ip" ]; then
        if ! wg_ip_pool_release "$FIXED_IFACE" "$client_nat_ip"; then
            log "客户端已删除，但公网IP占用记录释放失败，暂存文件保留: $client_nat_ip $staged_client_dir"
            echo "警告: 客户端 Peer 已删除，但公网IP $client_nat_ip 的占用记录释放失败；暂存文件保留在 $staged_client_dir"
            return 1
        fi
    fi
    if ! wg_client_snat_purge_staged_client_files "$staged_client_dir"; then
        log "客户端已删除且公网IP已释放，但隐藏暂存文件清理失败: $staged_client_dir"
        echo "警告: 客户端已删除且公网IP已释放，但隐藏暂存文件清理失败: $staged_client_dir"
        return 1
    fi
    
    echo "客户端 $client_name 已删除"
    log "客户端删除成功: $client_name"
}

# 删除接口
delete_interface() {
    read -p "确定要删除接口 $FIXED_IFACE 吗？(y/N) " confirm
    [[ ! $confirm =~ ^[Yy]$ ]] && return
    
    echo "正在删除接口..."
    log "开始删除接口"
    
    # 必须确认接口已停止、PostDown 已执行，才允许释放地址和删除配置。
    if ! systemctl stop "wg-quick@$FIXED_IFACE"; then
        echo "错误: 接口停止失败，保留配置与公网IP占用记录"
        log "接口停止失败，取消删除: $FIXED_IFACE"
        return 1
    fi
    if systemctl is-active --quiet "wg-quick@$FIXED_IFACE"; then
        echo "错误: 接口仍处于活动状态，保留配置与公网IP占用记录"
        log "接口仍活动，取消删除: $FIXED_IFACE"
        return 1
    fi
    systemctl disable "wg-quick@$FIXED_IFACE" 2>/dev/null || {
        echo "错误: 无法禁用接口服务，保留配置与公网IP占用记录"
        return 1
    }
    local used_file used_ip
    used_file="$IP_POOL_DIR/$FIXED_IFACE/used_ips.txt"
    if [ -f "$used_file" ]; then
        while IFS= read -r used_ip; do
            [ -n "$used_ip" ] || continue
            if ! wg_ip_pool_release "$FIXED_IFACE" "$used_ip"; then
                echo "错误: 无法释放接口 $FIXED_IFACE 的公网IP $used_ip；保留接口文件以便排查"
                log "接口公网IP释放失败: $FIXED_IFACE $used_ip"
                return 1
            fi
        done < "$used_file"
    fi
    rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/${FIXED_IFACE}_public_ip" "$CONFIG_DIR/$FIXED_IFACE.subnet"
    rm -rf "$CLIENT_DIR/$FIXED_IFACE" "$IP_POOL_DIR/$FIXED_IFACE"
    
    # systemctl stop 已触发该接口配置中的 PostDown 钩子。
    # 不再按 SUBNET 扫描全机 NAT 表：不同 WireGuard 接口可能使用重叠子网，
    # 扫描删除会误删其他接口或宿主机服务拥有的 SNAT 规则。
    
    echo "接口 $FIXED_IFACE 已删除"
    log "接口删除成功"
}

# 重启接口（优化版）
restart_interface() {
    echo "正在重启接口..."
    log "尝试重启接口"
    
    # 优先动态加载配置
    if wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null; then
        echo "配置已动态加载"
        log "接口配置动态加载成功"
    else
        echo "警告: 动态加载失败，尝试完整重启接口..."
        log "动态加载失败，开始完整重启"
        systemctl restart "wg-quick@$FIXED_IFACE" && \
        echo "接口重启成功" || {
            echo "错误: 接口重启失败"
            log "接口重启失败"
            return 1
        }
    fi
}

# 完全卸载
uninstall_wireguard() {
    read -p "确定要完全卸载WireGuard吗？(y/N) " confirm
    [[ ! $confirm =~ ^[Yy]$ ]] && return
    
    echo "正在卸载WireGuard..."
    log "开始卸载"
    
    systemctl stop "wg-quick@$FIXED_IFACE" 2>/dev/null
    rm -rf "$CONFIG_DIR" "$CLIENT_DIR"
    apt-get purge -y --auto-remove wireguard-tools iptables-persistent qrencode
    
    iptables -F
    iptables -t nat -F
    
    echo "WireGuard已完全卸载"
    log "卸载完成"
}

# ========================
# 主菜单
# ========================
select_existing_interface() {
    local -a interfaces=()
    local file choice address host prefix
    for file in "$CONFIG_DIR"/*.conf; do
        [ -f "$file" ] || continue
        interfaces+=("${file##*/}")
    done
    if [ "${#interfaces[@]}" -eq 0 ]; then
        echo "错误: 当前没有已创建的 WireGuard 接口"
        return 1
    fi
    echo "可用 WireGuard 接口:"
    for ((i=0; i<${#interfaces[@]}; i++)); do
        printf '%d) %s\n' "$((i+1))" "${interfaces[$i]%.conf}"
    done
    read -r -p "选择接口编号: " choice
    if [[ ! "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#interfaces[@]}" ]; then
        echo "错误: 接口选择无效"
        return 1
    fi
    FIXED_IFACE="${interfaces[$((choice-1))]%.conf}"
    if [ -s "$CONFIG_DIR/$FIXED_IFACE.subnet" ]; then
        SUBNET=$(cat "$CONFIG_DIR/$FIXED_IFACE.subnet")
    else
        address=$(awk -F'[[:space:]]*=[[:space:]]*' '/^[[:space:]]*Address[[:space:]]*=/ {print $2; exit}' "$CONFIG_DIR/$FIXED_IFACE.conf")
        host="${address%%/*}"
        prefix="${address##*/}"
        if [[ "$prefix" == "24" && "$host" == *.* ]]; then
            SUBNET="${host%.*}.0/24"
        else
            echo "错误: 无法确定接口 $FIXED_IFACE 的 IPv4 /24 子网"
            return 1
        fi
    fi
}

configure_ip_allocation_mode() {
    local current choice new_mode
    current=$(wg_ip_pool_current_mode) || return 1
    echo "当前跨接口公网IP分配模式: $current"
    echo "1) exclusive - 独占模式：同一IP只能分配给一个接口"
    echo "2) shared    - 共享模式：允许不同接口使用相同IP"
    read -r -p "请选择模式 [1-2]（默认保持当前）: " choice
    case "$choice" in
        1) new_mode="exclusive" ;;
        2) new_mode="shared" ;;
        "") echo "保持当前模式: $current"; return 0 ;;
        *) echo "无效选择"; return 1 ;;
    esac
    if wg_ip_pool_set_mode "$new_mode"; then
        echo "公网IP分配模式已切换为: $new_mode"
        log "公网IP分配模式切换为: $new_mode"
    else
        echo "模式切换失败；切换到 exclusive 时，请先解决跨接口重复占用。"
        log "公网IP分配模式切换失败: $new_mode"
        return 1
    fi
}

main_menu() {
    PS3='请选择操作: '
    options=("安装依赖" "创建接口" "添加客户端" "删除客户端" "重启接口" "删除接口" "公网IP分配模式" "完全卸载" "退出")
    select opt in "${options[@]}"; do
        case $opt in
            "安装依赖") install_dependencies ;;
            "创建接口") create_interface ;;
            "添加客户端") select_existing_interface && add_client ;;
            "删除客户端") select_existing_interface && delete_client ;;
            "重启接口") select_existing_interface && restart_interface ;;
            "删除接口") select_existing_interface && delete_interface ;;
            "公网IP分配模式") configure_ip_allocation_mode ;;
            "完全卸载") uninstall_wireguard ;;
            "退出") 
                echo "配置已保存，再见！"
                log "脚本正常退出"
                break ;;
            *) echo "无效选项" ;;
        esac
    done
    iptables-save > /etc/iptables/rules.v4 2>/dev/null
    log "脚本正常退出"
}

# 初始化
mkdir -p "$CLIENT_DIR/$FIXED_IFACE"
init_ip_pool
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

main_menu
