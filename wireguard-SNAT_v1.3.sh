#!/bin/bash

# 设置安全的 umask
umask 077

# 定义配置目录和IP池文件
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
DEFAULT_IFACE="wg1"
DEFAULT_SERVER_IP="10.11.1.1"  # 默认服务器内网IP
LOG_FILE="/var/log/wireguard-lite.log"
INTERFACE_FILE="$CONFIG_DIR/interfaces.conf"
PORT_MIN=51620
PORT_MAX=52000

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
    local ip=$1
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    return 0
}

# 验证服务器内网IP是否有效
validate_server_ip() {
    local ip=$1
    
    if ! validate_ip "$ip"; then
        echo "❌ IP地址格式无效"
        return 1
    fi
    
    # 检查是否是私有IP地址
    IFS=. read -r a b c d <<< "$ip"
    
    # 私有IP范围检查
    local private=false
    [[ $a -eq 10 ]] && private=true
    [[ $a -eq 172 && $b -ge 16 && $b -le 31 ]] && private=true
    [[ $a -eq 192 && $b -eq 168 ]] && private=true
    
    if ! $private; then
        echo "❌ 请输入私有IP地址范围（10.x.x.x, 172.16-31.x.x, 192.168.x.x）"
        return 1
    fi
    
    # 检查IP地址是否在子网范围内有效
    # 对于/24子网，主机位不能为0或255
    if [[ $d -eq 0 ]] || [[ $d -eq 255 ]]; then
        echo "❌ IP地址不能是网络地址(.0)或广播地址(.255)"
        return 1
    fi
    
    return 0
}

# 根据服务器IP计算子网（固定/24）
calculate_subnet() {
    local server_ip=$1
    IFS=. read -r a b c d <<< "$server_ip"
    echo "$a.$b.$c.0/24"
}

backup_config() {
    local iface=$1
    cp "$CONFIG_DIR/$iface.conf" "$CONFIG_DIR/$iface.conf.bak" 2>/dev/null && \
    chmod 600 "$CONFIG_DIR/$iface.conf.bak"
}

# ========================
# WireGuard安装检查函数
# ========================
check_wireguard_installed() {
    if ! command -v wg &> /dev/null; then
        echo "❌ WireGuard未安装或未找到wg命令"
        echo "请先执行以下操作之一："
        echo "1. 返回主菜单选择'安装依赖'"
        echo "2. 手动安装：sudo apt install wireguard-tools"
        echo ""
        read -p "是否要立即安装WireGuard？(y/n): " choice
        if [[ "$choice" == "y" || "$choice" == "Y" ]]; then
            install_dependencies
        else
            exit 1
        fi
    fi
    
    # 检查内核模块
    if ! lsmod | grep -q wireguard; then
        echo "⚠️  WireGuard内核模块未加载，尝试加载..."
        if modprobe wireguard 2>/dev/null; then
            echo "✅ 内核模块加载成功"
            log "WireGuard内核模块已加载"
        else
            echo "⚠️  无法加载内核模块，但可能不影响使用"
            log "警告: WireGuard内核模块加载失败"
        fi
    fi
}

# 改进的WireGuard接口启动函数
start_wireguard_interface() {
    local iface=$1
    echo "正在启动WireGuard接口 $iface..."
    log "启动WireGuard接口: $iface"
    
    # 确保配置文件权限正确
    chmod 600 "/etc/wireguard/$iface.conf" 2>/dev/null
    
    # 先尝试简单的wg-quick up
    wg-quick up "$iface" 2>&1
    local wg_status=$?
    
    if [ $wg_status -eq 0 ]; then
        # 启用开机启动 - 确保systemd服务存在
        if [ -f "/lib/systemd/system/wg-quick@.service" ]; then
            systemctl enable wg-quick@"$iface" 2>/dev/null && \
            systemctl start wg-quick@"$iface" 2>/dev/null
        fi
        echo "✅ 接口启动成功"
        log "接口启动成功: $iface"
        return 0
    else
        echo "❌ 直接启动失败，尝试systemctl方式..."
        log "wg-quick启动失败，尝试systemctl方式"
        
        # 尝试systemctl方式
        if systemctl start wg-quick@"$iface" 2>&1; then
            systemctl enable wg-quick@"$iface" 2>/dev/null
            echo "✅ 接口启动成功（通过systemctl）"
            log "接口启动成功（通过systemctl）: $iface"
            return 0
        else
            # 显示详细错误信息
            echo "====== 错误详细信息 ======"
            journalctl -u wg-quick@"$iface" -n 10 --no-pager 2>/dev/null || \
                echo "无法获取journal日志，尝试直接启动..."
            echo "====== 配置内容（前20行） ======"
            cat "/etc/wireguard/$iface.conf" 2>/dev/null | head -20
            echo "====== 建议操作 ======"
            echo "1. 检查端口是否被占用：ss -tuln | grep :$(grep ListenPort "/etc/wireguard/$iface.conf" 2>/dev/null | awk '{print $3}')"
            echo "2. 检查IP地址是否冲突：ip addr show"
            echo "3. 尝试手动启动：wg-quick up $iface"
            log "接口启动失败: $iface"
            return 1
        fi
    fi
}

# ========================
# 自动检测物理接口
# ========================
detect_physical_interface() {
    # 方法1: 通过默认路由检测
    local default_iface=$(ip route show default 2>/dev/null | awk '/default/ {print $5}' | head -1)
    
    if [ -n "$default_iface" ]; then
        echo "$default_iface"
        return 0
    fi
    
    # 方法2: 通过非回环和非Docker接口检测
    local physical_ifaces=$(ip -o link show | awk -F': ' '{print $2}' | grep -vE '^(lo|docker|veth|br-|wg|tun)' | head -1)
    
    if [ -n "$physical_ifaces" ]; then
        echo "$physical_ifaces"
        return 0
    fi
    
    # 方法3: 通过/proc/net/dev检测
    local proc_ifaces=$(cat /proc/net/dev | awk -F: 'NR>2 {print $1}' | tr -d ' ' | grep -vE '^(lo|docker|veth|br-)' | head -1)
    
    if [ -n "$proc_ifaces" ]; then
        echo "$proc_ifaces"
        return 0
    fi
    
    # 如果所有方法都失败，回退到常见的接口名
    echo "eth0"
    return 1
}

# 自动设置物理接口
PHYSICAL_IFACE=$(detect_physical_interface)
if [ $? -eq 0 ]; then
    echo "自动检测到物理接口: $PHYSICAL_IFACE"
    log "自动检测物理接口: $PHYSICAL_IFACE"
else
    echo "警告: 无法自动检测物理接口，使用默认值: $PHYSICAL_IFACE"
    log "警告: 使用默认物理接口: $PHYSICAL_IFACE"
fi

# ========================
# 自动检测服务器公网IP
# ========================
detect_server_public_ip() {
    echo "正在自动检测服务器公网IP..."
    log "开始检测服务器公网IP"
    
    local detected_ip=""
    
    # 方法1: 优先使用已有的公网IP池中的第一个IP（保留IP）
    if [ -f "$PUBLIC_IP_FILE" ]; then
        detected_ip=$(head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null)
        if validate_ip "$detected_ip"; then
            echo "使用公网IP池中的保留IP: $detected_ip"
            SERVER_PUBLIC_IP="$detected_ip"
            return 0
        fi
    fi
    
    # 方法2: 通过外部API获取
    local external_apis=(
        "ipv4.icanhazip.com"
        "api.ipify.org"
        "ifconfig.me"
        "checkip.amazonaws.com"
        "ipecho.net/plain"
    )
    
    for api in "${external_apis[@]}"; do
        echo "尝试通过 $api 获取..."
        local temp_ip=$(curl -s --connect-timeout 3 "$api" | tr -d '\n\r')
        if validate_ip "$temp_ip"; then
            detected_ip="$temp_ip"
            echo "成功获取到公网IP: $detected_ip (通过: $api)"
            break
        fi
    done
    
    # 方法3: 通过本地网卡信息获取
    if [ -z "$detected_ip" ]; then
        echo "外部API获取失败，尝试本地检测..."
        while IFS= read -r ip; do
            IFS=. read -r a b c d <<< "$ip"
            private=false
            [[ $a -eq 10 ]] && private=true
            [[ $a -eq 172 && $b -ge 16 && $b -le 31 ]] && private=true
            [[ $a -eq 192 && $b -eq 168 ]] && private=true
            [[ $a -eq 127 ]] && private=true
            [[ $a -eq 169 && $b -eq 254 ]] && private=true

            if ! $private; then
                detected_ip="$ip"
                echo "从本地网卡检测到公网IP: $detected_ip"
                break
            fi
        done < <(ip -4 addr show 2>/dev/null | grep 'inet ' | awk '{print $2}' | cut -d'/' -f1)
    fi
    
    # 方法4: 云厂商metadata
    if [ -z "$detected_ip" ]; then
        echo "尝试获取云厂商公网IP..."
        local cloud_ip=$(curl -s --connect-timeout 2 http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)
        if validate_ip "$cloud_ip"; then
            detected_ip="$cloud_ip"
            echo "从云平台获取到公网IP: $detected_ip"
        fi
    fi
    
    if [ -n "$detected_ip" ] && validate_ip "$detected_ip"; then
        SERVER_PUBLIC_IP="$detected_ip"
        echo "✅ 服务器公网IP已自动检测: $SERVER_PUBLIC_IP"
        log "服务器公网IP检测成功: $SERVER_PUBLIC_IP"
        return 0
    else
        echo "❌ 自动检测服务器公网IP失败"
        log "服务器公网IP检测失败"
        return 1
    fi
}

# ========================
# 接口管理函数
# ========================
get_available_interfaces() {
    ls /etc/wireguard/*.conf 2>/dev/null | sed 's|/etc/wireguard/||g' | sed 's/\.conf//g' | grep -v "server_info" | grep -v "interfaces"
}

# 在51620-52000范围内随机分配端口，确保不重复
get_next_port() {
    # 获取已分配的端口
    local used_ports=()
    if [ -f "$INTERFACE_FILE" ]; then
        used_ports=($(grep "^PORT_" "$INTERFACE_FILE" 2>/dev/null | cut -d= -f2))
    fi
    
    # 获取系统已使用的端口
    local system_ports=($(ss -tuln 2>/dev/null | awk '/LISTEN/ {print $5}' | sed 's/.*://' | sort -un))
    
    # 合并已使用端口列表
    local all_used_ports=("${used_ports[@]}" "${system_ports[@]}")
    
    # 计算可用端口数量
    local total_ports=$((PORT_MAX - PORT_MIN + 1))
    local used_count=${#all_used_ports[@]}
    
    if [ $used_count -ge $total_ports ]; then
        echo "错误: 端口池已耗尽 (范围: $PORT_MIN-$PORT_MAX)" >&2
        return 1
    fi
    
    # 尝试随机分配，最多尝试100次
    local max_attempts=100
    local attempt=0
    local random_port
    
    while [ $attempt -lt $max_attempts ]; do
        # 生成随机端口
        random_port=$((RANDOM % (PORT_MAX - PORT_MIN + 1) + PORT_MIN))
        
        # 检查端口是否已被使用
        if ! [[ " ${all_used_ports[@]} " =~ " $random_port " ]]; then
            # 检查端口是否正在使用中
            if ! ss -tuln | grep -q ":$random_port "; then
                echo "$random_port"
                return 0
            fi
        fi
        
        attempt=$((attempt + 1))
    done
    
    # 如果随机分配失败，回退到顺序查找
    for ((port=PORT_MIN; port<=PORT_MAX; port++)); do
        if ! [[ " ${all_used_ports[@]} " =~ " $port " ]] && ! ss -tuln | grep -q ":$port "; then
            echo "$port"
            return 0
        fi
    done
    
    echo "错误: 无法找到可用端口 (范围: $PORT_MIN-$PORT_MAX)" >&2
    return 1
}

save_interface_info() {
    local iface=$1
    local subnet=$2
    local server_public=$3
    local port=$4
    local server_public_key=$5
    local server_private_ip=$6
    
    if [ ! -f "$INTERFACE_FILE" ]; then
        echo "# WireGuard 接口配置" > "$INTERFACE_FILE"
        echo "# 物理接口: $PHYSICAL_IFACE" >> "$INTERFACE_FILE"
        echo "# 端口范围: $PORT_MIN-$PORT_MAX" >> "$INTERFACE_FILE"
    fi
    
    # 移除旧的配置（如果存在）
    sed -i "/^IFACE_${iface}=/d" "$INTERFACE_FILE" 2>/dev/null
    sed -i "/^SUBNET_${iface}=/d" "$INTERFACE_FILE" 2>/dev/null
    sed -i "/^PUBLIC_${iface}=/d" "$INTERFACE_FILE" 2>/dev/null
    sed -i "/^PORT_${iface}=/d" "$INTERFACE_FILE" 2>/dev/null
    sed -i "/^PUBLIC_KEY_${iface}=/d" "$INTERFACE_FILE" 2>/dev/null
    sed -i "/^SERVER_IP_${iface}=/d" "$INTERFACE_FILE" 2>/dev/null
    
    # 添加新配置
    echo "IFACE_${iface}=${iface}" >> "$INTERFACE_FILE"
    echo "SUBNET_${iface}=${subnet}" >> "$INTERFACE_FILE"
    echo "PUBLIC_${iface}=${server_public}" >> "$INTERFACE_FILE"
    echo "PORT_${iface}=${port}" >> "$INTERFACE_FILE"
    echo "PUBLIC_KEY_${iface}=${server_public_key}" >> "$INTERFACE_FILE"
    echo "SERVER_IP_${iface}=${server_private_ip}" >> "$INTERFACE_FILE"
    
    # 设置正确的文件权限
    chmod 600 "$INTERFACE_FILE"
}

load_interface_info() {
    local iface=$1
    if [ -f "$INTERFACE_FILE" ]; then
        source <(grep "^SUBNET_${iface}=" "$INTERFACE_FILE" 2>/dev/null)
        source <(grep "^PUBLIC_${iface}=" "$INTERFACE_FILE" 2>/dev/null)
        source <(grep "^PORT_${iface}=" "$INTERFACE_FILE" 2>/dev/null)
        source <(grep "^PUBLIC_KEY_${iface}=" "$INTERFACE_FILE" 2>/dev/null)
        source <(grep "^SERVER_IP_${iface}=" "$INTERFACE_FILE" 2>/dev/null)
        eval "SUBNET=\$SUBNET_${iface}"
        eval "SERVER_PUBLIC_IP=\$PUBLIC_${iface}"
        eval "PORT=\$PORT_${iface}"
        eval "SERVER_PUBLIC_KEY=\$PUBLIC_KEY_${iface}"
        eval "SERVER_PRIVATE_IP=\$SERVER_IP_${iface}"
    fi
}

# ========================
# 依赖安装
# ========================
install_dependencies() {
    echo "正在安装依赖..."
    log "开始安装依赖"
    export DEBIAN_FRONTEND=noninteractive

    # 检查是否需要添加PPA
    if ! apt-cache policy | grep -q wireguard; then
        echo "添加WireGuard PPA仓库..."
        add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
    fi
    
    apt-get update >/dev/null 2>&1

    echo "安装WireGuard和相关工具..."
    apt-get install -y --install-recommends wireguard-tools iptables iptables-persistent sipcalc iproute2 curl || {
        echo "❌ 依赖安装失败"
        log "依赖安装失败"
        
        # 尝试替代方案
        echo "尝试替代安装方案..."
        apt-get install -y wireguard iptables curl 2>/dev/null || {
            echo "❌ 所有安装尝试都失败，请手动安装WireGuard"
            echo "参考命令: apt install wireguard-tools"
            exit 1
        }
    }

    # 启用iptables持久化服务
    systemctl enable netfilter-persistent >/dev/null 2>&1

    # 配置系统参数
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
    sysctl -p >/dev/null 2>&1

    # 确保wg-quick systemd服务存在
    if [ ! -f "/lib/systemd/system/wg-quick@.service" ]; then
        echo "确保wg-quick systemd服务存在..."
        cat > /etc/systemd/system/wg-quick@.service << 'EOF'
[Unit]
Description=WireGuard via wg-quick(8) for %I
After=network-online.target nss-lookup.target
Wants=network-online.target nss-lookup.target
Documentation=man:wg-quick(8)
Documentation=man:wg(8)
Documentation=https://www.wireguard.com/
Documentation=https://www.wireguard.com/quickstart/
Documentation=https://git.zx2c4.com/wireguard-tools/about/src/man/wg-quick.8
Documentation=https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/wg-quick up %i
ExecStop=/usr/bin/wg-quick down %i
ExecReload=/bin/bash -c 'exec /usr/bin/wg syncconf %i <(exec /usr/bin/wg-quick strip %i)'
Environment=WG_ENDPOINT_RESOLUTION_RETRIES=infinity

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
    fi

    echo "✅ 系统配置完成"
    log "依赖安装完成"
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

    if [ ${#public_ips[@]} -eq 0 ]; then
        log "尝试通过metadata获取云厂商公网IP"
        cloud_ip=$(curl -s --connect-timeout 2 http://169.254.169.254/latest/meta-data/public-ipv4 || true)
        [ -n "$cloud_ip" ] && public_ips+=("$cloud_ip")
    fi

    if [ ${#public_ips[@]} -gt 0 ]; then
        printf "%s\n" "${public_ips[@]}" > "$PUBLIC_IP_FILE"
        # 设置正确的文件权限
        chmod 600 "$PUBLIC_IP_FILE"
        echo "检测到公网IP：${public_ips[*]}"
        echo "注意：第一个IP (${public_ips[0]}) 将被保留，不分配给客户端"
        log "公网IP已保存，保留第一个IP: ${public_ips[0]}"
    else
        echo "错误: 未检测到公网IP，请手动创建 $PUBLIC_IP_FILE"
        log "公网IP检测失败"
        exit 1
    fi
}

# ========================
# IP池管理 - 支持随机分配
# ========================
init_ip_pool() {
    [ -f "$PUBLIC_IP_FILE" ] || { 
        echo "错误: 公网IP池文件不存在: $PUBLIC_IP_FILE" 
        echo "文件格式要求：每行一个客户端公网IP"
        echo "注意：第一个IP将被保留，不分配给客户端"
        exit 1
    }
    
    [ $(wc -l < "$PUBLIC_IP_FILE") -lt 2 ] && {
        echo "错误: IP池文件至少需要2行（第一个IP保留，至少一个用于分配）"
        exit 1
    }
    touch "$USED_IP_FILE"
    chmod 600 "$USED_IP_FILE"
}

# 修改：随机分配公网IP（跳过第一个保留IP）
get_available_public_ip() {
    # 获取保留IP（第一行）
    local reserved_ip=$(head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null)
    
    # 读取所有可用的公网IP（跳过保留IP）
    local available_ips=()
    while IFS= read -r ip; do
        available_ips+=("$ip")
    done < <(tail -n +2 "$PUBLIC_IP_FILE")
    
    # 读取已使用的IP
    local used_ips=()
    if [ -f "$USED_IP_FILE" ] && [ -s "$USED_IP_FILE" ]; then
        while IFS= read -r ip; do
            used_ips+=("$ip")
        done < "$USED_IP_FILE"
    fi
    
    # 找出未使用的IP
    local unused_ips=()
    for ip in "${available_ips[@]}"; do
        local is_used=false
        for used_ip in "${used_ips[@]}"; do
            if [ "$ip" = "$used_ip" ]; then
                is_used=true
                break
            fi
        done
        if [ "$is_used" = false ]; then
            unused_ips+=("$ip")
        fi
    done
    
    # 检查是否有可用IP
    if [ ${#unused_ips[@]} -eq 0 ]; then
        echo "错误: 没有可用的公网IP" >&2
        return 1
    fi
    
    # 随机选择一个未使用的IP
    local random_index=$((RANDOM % ${#unused_ips[@]}))
    echo "${unused_ips[$random_index]}"
    return 0
}

# 获取保留IP（第一个IP）
get_reserved_ip() {
    head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null
}

mark_ip_used() {
    grep -qxF "$1" "$USED_IP_FILE" || echo "$1" >> "$USED_IP_FILE"
}

release_ip() {
    sed -i "/^$1$/d" "$USED_IP_FILE"
}

# 显示IP池状态（新功能）
show_ip_pool_status() {
    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        echo "公网IP池文件不存在"
        return 1
    fi
    
    echo "📊 公网IP池状态"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    
    # 显示保留IP
    local reserved_ip=$(get_reserved_ip)
    echo "保留IP: $reserved_ip (不分配给客户端)"
    
    # 显示所有可用IP
    echo "可用IP池:"
    local index=1
    while IFS= read -r ip; do
        # 跳过第一行（保留IP）
        if [ $index -eq 1 ]; then
            index=$((index + 1))
            continue
        fi
        
        # 检查是否已使用
        local status="🟢 可用"
        if [ -f "$USED_IP_FILE" ] && grep -q "^$ip$" "$USED_IP_FILE" 2>/dev/null; then
            status="🔴 已用"
        fi
        
        echo "  $status $ip"
        index=$((index + 1))
    done < "$PUBLIC_IP_FILE"
    
    # 统计信息
    local total_ips=$(wc -l < "$PUBLIC_IP_FILE")
    local used_ips=0
    if [ -f "$USED_IP_FILE" ]; then
        used_ips=$(wc -l < "$USED_IP_FILE")
    fi
    local available_ips=$((total_ips - 1))
    echo ""
    echo "统计:"
    echo "  总IP数: $total_ips"
    echo "  保留IP: 1"
    echo "  可用IP: $available_ips"
    echo "  已分配: $used_ips"
    echo "  剩余: $((available_ips - used_ips))"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

# ========================
# IP分配验证函数
# ========================
validate_client_ip_allocation() {
    local total_client_ips=$(wc -l < "$PUBLIC_IP_FILE")
    local used_client_ips=$(wc -l < "$USED_IP_FILE")
    local available_ips=$((total_client_ips - 1))  # 减去保留的IP
    
    [ "$available_ips" -le "$used_client_ips" ] && {
        echo "错误: 客户端公网IP已耗尽（总数：$total_client_ips，可用：$available_ips，已用：$used_client_ips）"
        echo "注意：第一个IP (保留IP) 不参与分配"
        exit 1
    }
}

# ========================
# 核心功能
# ========================
generate_client_ip() {
    local iface=$1
    local subnet=$2
    local server_ip=$3
    
    # 从服务器配置中精确提取已分配IP
    existing_ips=($(awk -F'[ /]' '/AllowedIPs/ && !/^#/ {print $3}' "$CONFIG_DIR/$iface.conf" 2>/dev/null))
    
    # 获取子网信息（固定/24）
    network_info=$(sipcalc "$subnet")
    network=$(echo "$network_info" | grep "Network address" | awk '{print $4}')
    broadcast=$(echo "$network_info" | grep "Broadcast address" | awk '{print $4}')
    
    # 遍历2-254地址段（跳过服务器IP）
    for i in $(seq 2 254); do
        candidate_ip="${network%.*}.$i"
        [[ "$candidate_ip" == "$broadcast" ]] && continue
        [[ "$candidate_ip" == "$server_ip" ]] && continue  # 跳过服务器IP
        if ! [[ " ${existing_ips[@]} " =~ " $candidate_ip " ]]; then
            echo "$candidate_ip"
            return 0
        fi
    done
    
    echo "错误: 子网IP已耗尽" >&2
    log "子网IP耗尽: $subnet"
    return 1
}

create_interface() {
    # 检查WireGuard是否已安装
    check_wireguard_installed
    
    # 自动检测公网IP（如果公网IP池文件不存在）
    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        detect_public_ips
    fi
    
    init_ip_pool
    echo "正在创建WireGuard接口..."
    log "接口创建开始"

    # 获取接口名
    local iface
    read -p "请输入接口名 [默认: $DEFAULT_IFACE]: " iface
    iface=${iface:-$DEFAULT_IFACE}
    
    # 检查接口是否已存在
    if [ -f "$CONFIG_DIR/$iface.conf" ]; then
        echo "错误: 接口 $iface 已存在"
        exit 1
    fi

    # 获取服务器内网IP
    local server_private_ip
    while true; do
        read -p "输入服务端内网IP [默认: $DEFAULT_SERVER_IP]: " server_private_ip
        server_private_ip=${server_private_ip:-$DEFAULT_SERVER_IP}
        
        if validate_server_ip "$server_private_ip"; then
            break
        fi
    done

    # 自动计算子网（固定/24）
    local subnet=$(calculate_subnet "$server_private_ip")
    echo "✅ 自动计算子网: $subnet"

    # 自动检测服务器公网IP
    if ! detect_server_public_ip; then
        # 如果自动检测失败，则回退到手动输入
        while true; do
            read -p "请输入服务器公网IP地址: " SERVER_PUBLIC_IP
            if validate_ip "$SERVER_PUBLIC_IP"; then
                break
            else
                echo "无效的IP地址，请重新输入"
            fi
        done
    fi

    # 生成端口
    local port=$(get_next_port)
    
    if [ $? -ne 0 ]; then
        echo "错误: 获取端口失败"
        exit 1
    fi

    # 生成密钥时确保安全权限
    server_private=$(wg genkey)
    server_public=$(echo "$server_private" | wg pubkey)

    # 服务器地址（固定/24）
    server_address="$server_private_ip/24"

    cat > "$CONFIG_DIR/$iface.conf" <<EOF
[Interface]
Address = $server_address
PrivateKey = $server_private
ListenPort = $port
EOF

    # 设置正确的文件权限
    chmod 600 "$CONFIG_DIR/$iface.conf"

    # 使用改进的启动函数
    if ! start_wireguard_interface "$iface"; then
        log "接口创建失败: $iface"
        exit 1
    fi

    # 保存接口信息
    save_interface_info "$iface" "$subnet" "$SERVER_PUBLIC_IP" "$port" "$server_public" "$server_private_ip"

    echo ""
    echo "✅ 接口 $iface 创建成功"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "服务器公网IP: $SERVER_PUBLIC_IP"
    echo "服务器内网IP: $server_private_ip/24"
    echo "服务端子网: $subnet"
    echo "监听端口: $port (随机分配范围: $PORT_MIN-$PORT_MAX)"
    echo "物理接口: $PHYSICAL_IFACE"
    echo "保留IP: $(get_reserved_ip) (不分配给客户端)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "接口创建成功: $iface (子网: $subnet, 端口: $port)"
}

add_client() {
    # 选择接口
    local interfaces=($(get_available_interfaces))
    if [ ${#interfaces[@]} -eq 0 ]; then
        echo "错误：没有可用的WireGuard接口，请先创建接口。"
        exit 1
    fi

    echo "可用的接口:"
    for i in "${!interfaces[@]}"; do
        echo "$((i+1)). ${interfaces[i]}"
    done

    local choice
    read -p "请选择接口 [1-${#interfaces[@]}]: " choice
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#interfaces[@]}" ]; then
        echo "无效的选择"
        exit 1
    fi

    local iface="${interfaces[$((choice-1))]}"
    
    # 加载接口信息
    load_interface_info "$iface"
    if [ -z "$SUBNET" ] || [ -z "$SERVER_PUBLIC_IP" ] || [ -z "$PORT" ] || [ -z "$SERVER_PUBLIC_KEY" ] || [ -z "$SERVER_PRIVATE_IP" ]; then
        echo "错误：无法加载接口 $iface 的配置信息"
        exit 1
    fi

    validate_client_ip_allocation
    echo "正在为接口 $iface 添加新客户端..."
    log "开始添加客户端到接口 $iface"

    # 分配客户端公网IP（随机分配）
    client_nat_ip=$(get_available_public_ip) || {
        echo "错误: 没有可用的公网IP"
        exit 1
    }
    mark_ip_used "$client_nat_ip" || {
        echo "IP标记失败: $client_nat_ip"
        exit 1
    }

    # 分配内网IP
    client_ip=$(generate_client_ip "$iface" "$SUBNET" "$SERVER_PRIVATE_IP") || {
        release_ip "$client_nat_ip"
        exit 1
    }

    # 生成客户端密钥
    client_private=$(wg genkey)
    client_public=$(echo "$client_private" | wg pubkey)
    client_preshared=$(wg genpsk)

    # 更新服务器配置
    backup_config "$iface"
    cat >> "$CONFIG_DIR/$iface.conf" <<EOF

[Peer]
# $client_nat_ip
PublicKey = $client_public
PresharedKey = $client_preshared
AllowedIPs = $client_ip/32
EOF

    # 设置服务器配置文件权限
    chmod 600 "$CONFIG_DIR/$iface.conf"

    # ================ SNAT规则处理 ================
    # 使用自动检测的物理接口
    ext_if="$PHYSICAL_IFACE"
    [ -z "$ext_if" ] && {
        echo "错误: 无法获取物理接口" 
        release_ip "$client_nat_ip"
        exit 1
    }

    # 添加SNAT规则
    iptables -t nat -I POSTROUTING 1 -s "$client_ip/32" -o "$ext_if" -j SNAT --to-source "$client_nat_ip"
    # 持久化规则
    iptables-save > /etc/iptables/rules.v4

    # 生成客户端配置（使用服务器公网IP）
    mkdir -p "$CLIENT_DIR/$iface"
    client_file="$CLIENT_DIR/$iface/${client_nat_ip}.conf"
    
    cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_ip/24
DNS = 8.8.8.8, 1.1.1.1
MTU = 1420

[Peer]
PublicKey = $SERVER_PUBLIC_KEY
Endpoint = ${SERVER_PUBLIC_IP}:${PORT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
PresharedKey = $client_preshared
EOF

    # 设置客户端配置文件权限
    chmod 600 "$client_file"

    # 应用配置
    if ! wg syncconf $iface <(wg-quick strip $iface); then
        # 重启接口
        restart_wg_silent "$iface"
        log "配置动态加载失败，已执行完整重启"
    fi

    echo ""
    echo "✅ 客户端添加成功"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "接口: $iface"
    echo "出口公网IP: $client_nat_ip (随机分配)"
    echo "内网IP: $client_ip/24"
    echo "服务器公网IP: $SERVER_PUBLIC_IP"
    echo "服务器端口: $PORT (随机分配范围: $PORT_MIN-$PORT_MAX)"
    echo "服务器内网IP: $SERVER_PRIVATE_IP/24"
    echo "服务端子网: $SUBNET"
    echo "配置文件: $client_file"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "客户端添加: $client_nat_ip 到接口 $iface"
}

# ========================
# 批量添加客户端功能
# ========================
batch_add_clients() {
    # 选择接口
    local interfaces=($(get_available_interfaces))
    if [ ${#interfaces[@]} -eq 0 ]; then
        echo "错误：没有可用的WireGuard接口，请先创建接口。"
        exit 1
    fi

    echo "可用的接口:"
    for i in "${!interfaces[@]}"; do
        echo "$((i+1)). ${interfaces[i]}"
    done

    local choice
    read -p "请选择接口 [1-${#interfaces[@]}]: " choice
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#interfaces[@]}" ]; then
        echo "无效的选择"
        exit 1
    fi

    local iface="${interfaces[$((choice-1))]}"
    
    # 加载接口信息
    load_interface_info "$iface"
    if [ -z "$SUBNET" ] || [ -z "$SERVER_PUBLIC_IP" ] || [ -z "$PORT" ] || [ -z "$SERVER_PUBLIC_KEY" ] || [ -z "$SERVER_PRIVATE_IP" ]; then
        echo "错误：无法加载接口 $iface 的配置信息"
        exit 1
    fi

    # 获取要添加的客户端数量
    local total_ips=$(wc -l < "$PUBLIC_IP_FILE")
    local reserved_ip=$(get_reserved_ip)
    local available_ips=$((total_ips - 1))
    local used_ips=$(wc -l < "$USED_IP_FILE")
    local remaining_ips=$((available_ips - used_ips))

    echo "接口: $iface"
    echo "可用公网IP总数: $available_ips (保留IP: $reserved_ip)"
    echo "已使用IP: $used_ips"
    echo "剩余IP: $remaining_ips"
    echo "服务器端口: $PORT (随机分配范围: $PORT_MIN-$PORT_MAX)"
    echo "服务端子网: $SUBNET"
    echo "服务器内网IP: $SERVER_PRIVATE_IP"
    echo "⚠️  注意：公网IP将随机分配给客户端"
    
    local count
    read -p "请输入要添加的客户端数量 [1-$remaining_ips]: " count
    
    if ! [[ "$count" =~ ^[0-9]+$ ]] || [ "$count" -lt 1 ] || [ "$count" -gt "$remaining_ips" ]; then
        echo "无效的数量，请输入1到$remaining_ips之间的数字"
        exit 1
    fi

    echo "正在批量添加 $count 个客户端到接口 $iface..."
    echo "⚠️  公网IP将随机分配"
    log "开始批量添加 $count 个客户端到接口 $iface"

    backup_config "$iface"
    
    # 批量添加客户端
    for ((i=1; i<=count; i++)); do
        validate_client_ip_allocation
        
        # 分配客户端公网IP（随机分配）
        client_nat_ip=$(get_available_public_ip) || {
            echo "错误: 没有可用的公网IP"
            exit 1
        }
        mark_ip_used "$client_nat_ip" || {
            echo "IP标记失败: $client_nat_ip"
            exit 1
        }

        # 分配内网IP
        client_ip=$(generate_client_ip "$iface" "$SUBNET" "$SERVER_PRIVATE_IP") || {
            release_ip "$client_nat_ip"
            echo "错误: 内网IP分配失败"
            exit 1
        }

        # 生成客户端密钥
        client_private=$(wg genkey)
        client_public=$(echo "$client_private" | wg pubkey)
        client_preshared=$(wg genpsk)

        # 更新服务器配置
        cat >> "$CONFIG_DIR/$iface.conf" <<EOF

[Peer]
# $client_nat_ip
PublicKey = $client_public
PresharedKey = $client_preshared
AllowedIPs = $client_ip/32
EOF

        # 添加SNAT规则
        iptables -t nat -I POSTROUTING 1 -s "$client_ip/32" -o "$PHYSICAL_IFACE" -j SNAT --to-source "$client_nat_ip"

        # 生成客户端配置
        mkdir -p "$CLIENT_DIR/$iface"
        client_file="$CLIENT_DIR/$iface/${client_nat_ip}.conf"
        cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_ip/24
DNS = 8.8.8.8, 1.1.1.1
MTU = 1420

[Peer]
PublicKey = $SERVER_PUBLIC_KEY
Endpoint = ${SERVER_PUBLIC_IP}:${PORT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
PresharedKey = $client_preshared
EOF

        # 设置客户端配置文件权限
        chmod 600 "$client_file"

        echo "  [$i/$count] 客户端添加成功: 公网IP $client_nat_ip -> 内网IP $client_ip/32"
        log "批量添加客户端: $client_nat_ip 到接口 $iface"
    done

    # 设置服务器配置文件权限
    chmod 600 "$CONFIG_DIR/$iface.conf"
    
    # 持久化iptables规则
    iptables-save > /etc/iptables/rules.v4

    # 应用配置
    if ! wg syncconf $iface <(wg-quick strip $iface); then
        # 重启接口
        restart_wg_silent "$iface"
        log "批量添加后配置动态加载失败，已执行完整重启"
    fi

    echo ""
    echo "✅ 批量添加完成！"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "共添加 $count 个客户端到接口 $iface"
    echo "配置文件保存在: $CLIENT_DIR/$iface/"
    echo "服务器公网IP: $SERVER_PUBLIC_IP"
    echo "服务器端口: $PORT (随机分配范围: $PORT_MIN-$PORT_MAX)"
    echo "服务端子网: $SUBNET"
    echo "服务器内网IP: $SERVER_PRIVATE_IP/24"
    echo "⚠️  注意：公网IP已随机分配"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "批量添加 $count 个客户端完成"
}

delete_client() {
    # 选择接口
    local interfaces=($(get_available_interfaces))
    if [ ${#interfaces[@]} -eq 0 ]; then
        echo "错误：没有可用的WireGuard接口"
        exit 1
    fi

    echo "可用的接口:"
    for i in "${!interfaces[@]}"; do
        echo "$((i+1)). ${interfaces[i]}"
    done

    local choice
    read -p "请选择接口 [1-${#interfaces[@]}]: " choice
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#interfaces[@]}" ]; then
        echo "无效的选择"
        exit 1
    fi

    local iface="${interfaces[$((choice-1))]}"
    
    [ -n "$1" ] || { 
        read -p "请输入要删除的客户端公网IP: " ip
        client_ip_to_delete="$ip"
    }
    client_ip_to_delete=${1:-$client_ip_to_delete}
    
    # 检查是否为保留IP
    local reserved_ip=$(get_reserved_ip)
    if [ "$client_ip_to_delete" = "$reserved_ip" ]; then
        echo "错误: 不能删除保留IP ($reserved_ip)"
        exit 1
    fi
    
    client_file="$CLIENT_DIR/$iface/$client_ip_to_delete.conf"
    [ -f "$client_file" ] || { echo "客户端不存在"; exit 1; }

    # ================ SNAT规则处理 ================
    client_ip=$(grep 'Address = ' "$client_file" | awk '{print $3}' | cut -d'/' -f1)
    
    # 使用自动检测的物理接口
    ext_if="$PHYSICAL_IFACE"
    
    # 删除SNAT规则
    iptables -t nat -D POSTROUTING -s "$client_ip/32" -o "$ext_if" -j SNAT --to-source "$client_ip_to_delete" 2>/dev/null || \
        echo "警告: SNAT规则删除失败（可能已不存在）"
    # 持久化规则
    iptables-save > /etc/iptables/rules.v4

    release_ip "$client_ip_to_delete"
    
    # 关键修复：使用空行作为Peer块结束标记
    sed -i "/^# $client_ip_to_delete$/,/^$/d" "$CONFIG_DIR/$iface.conf"
    
    # 设置服务器配置文件权限
    chmod 600 "$CONFIG_DIR/$iface.conf"
    
    rm -f "$client_file" "${client_file}.png"

    # 关键修复：增强配置同步稳定性
    if ! wg-quick strip $iface | wg syncconf $iface /dev/stdin; then
        # 重启接口
        restart_wg_silent "$iface"
        log "配置动态加载失败，已执行完整重启"
    fi

    echo "✅ 客户端 $client_ip_to_delete 已从接口 $iface 删除"
    log "客户端删除: $client_ip_to_delete 从接口 $iface"
}

# ========================
# 重启接口函数（改进版）
# ========================
restart_wg_silent() {
    local iface=$1
    log "尝试重启接口: $iface"
    
    # 首先尝试使用wg-quick命令
    echo "正在重启接口 $iface..."
    
    # 停止接口
    wg-quick down "$iface" 2>/dev/null
    
    # 等待一下确保接口完全停止
    sleep 1
    
    # 启动接口
    if wg-quick up "$iface" 2>/dev/null; then
        echo "✅ 接口 $iface 重启成功"
        log "接口重启成功: $iface"
        return 0
    else
        echo "❌ 接口重启失败，尝试systemctl方式..."
        
        # 尝试systemctl方式
        if systemctl restart wg-quick@"$iface" 2>/dev/null; then
            echo "✅ 接口 $iface 重启成功（通过systemctl）"
            log "接口重启成功（通过systemctl）: $iface"
            return 0
        else
            # 最后尝试直接重启
            echo "尝试直接重启..."
            ip link delete "$iface" 2>/dev/null
            wg-quick up "$iface" 2>/dev/null
            
            if [ $? -eq 0 ]; then
                echo "✅ 接口 $iface 重启成功（通过强制重启）"
                log "接口重启成功（通过强制重启）: $iface"
                return 0
            else
                echo "❌ 接口 $iface 重启失败，请检查日志"
                log "接口重启失败: $iface"
                return 1
            fi
        fi
    fi
}

restart_wg() {
    # 选择接口
    local interfaces=($(get_available_interfaces))
    if [ ${#interfaces[@]} -eq 0 ]; then
        echo "错误：没有可用的WireGuard接口"
        exit 1
    fi

    echo "可用的接口:"
    for i in "${!interfaces[@]}"; do
        echo "$((i+1)). ${interfaces[i]}"
    done

    local choice
    read -p "请选择接口 [1-${#interfaces[@]}]: " choice
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#interfaces[@]}" ]; then
        echo "无效的选择"
        exit 1
    fi

    local iface="${interfaces[$((choice-1))]}"
    
    # 使用改进的静默重启函数
    restart_wg_silent "$iface"
}

list_interfaces() {
    local interfaces=($(get_available_interfaces))
    if [ ${#interfaces[@]} -eq 0 ]; then
        echo "没有可用的WireGuard接口"
        return
    fi

    echo "📊 当前WireGuard接口:"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "物理接口: $PHYSICAL_IFACE"
    echo "端口分配范围: $PORT_MIN-$PORT_MAX"
    echo ""
    
    # 显示IP池信息
    if [ -f "$PUBLIC_IP_FILE" ]; then
        local total_ips=$(wc -l < "$PUBLIC_IP_FILE")
        local used_ips=$(wc -l < "$USED_IP_FILE")
        local reserved_ip=$(get_reserved_ip)
        echo "公网IP池信息:"
        echo "  总IP数: $total_ips"
        echo "  保留IP: $reserved_ip (不分配)"
        echo "  已使用: $used_ips"
        echo "  可用IP: $((total_ips - 1 - used_ips))"
        echo "  ⚠️  分配方式: 随机分配"
        echo ""
    fi
    
    # 显示已分配的端口
    if [ -f "$INTERFACE_FILE" ]; then
        echo "已分配的端口:"
        grep "^PORT_" "$INTERFACE_FILE" 2>/dev/null | while read line; do
            local iface_name=$(echo "$line" | cut -d= -f1 | sed 's/PORT_//')
            local port=$(echo "$line" | cut -d= -f2)
            echo "  $iface_name: $port"
        done
        echo ""
    fi
    
    for iface in "${interfaces[@]}"; do
        # 检查接口状态
        local status="停止"
        if ip link show "$iface" 2>/dev/null | grep -q "state UP"; then
            status="运行中"
        fi
        
        echo "🔹 接口: $iface [状态: $status]"
        
        # 显示接口信息
        if [ -f "$INTERFACE_FILE" ]; then
            load_interface_info "$iface"
            echo "   子网: $SUBNET"
            echo "   服务器公网IP: $SERVER_PUBLIC_IP"
            echo "   服务器内网IP: $SERVER_PRIVATE_IP"
            echo "   端口: $PORT (随机分配)"
        fi
        
        # 显示客户端数量
        local client_count=0
        if [ -d "$CLIENT_DIR/$iface" ]; then
            client_count=$(ls "$CLIENT_DIR/$iface"/*.conf 2>/dev/null | wc -l)
        fi
        echo "   客户端数量: $client_count"
        
        # 显示分配的客户端IP
        if [ $client_count -gt 0 ]; then
            echo "   已分配公网IP:"
            for client_file in "$CLIENT_DIR/$iface"/*.conf; do
                client_ip=$(basename "$client_file" .conf)
                echo "     - $client_ip"
            done | head -5
            [ $client_count -gt 5 ] && echo "     ... 还有 $(($client_count - 5)) 个客户端"
        fi
        
        echo ""
    done
}

# ========================
# 修复现有配置文件的权限
# ========================
fix_permissions() {
    echo "正在修复WireGuard配置文件权限..."
    
    # 修复/etc/wireguard目录权限
    chmod 700 /etc/wireguard 2>/dev/null
    
    # 修复所有配置文件权限
    for conf_file in /etc/wireguard/*.conf; do
        if [ -f "$conf_file" ]; then
            chmod 600 "$conf_file"
            echo "已修复: $conf_file"
        fi
    done
    
    # 修复接口信息文件
    if [ -f "$INTERFACE_FILE" ]; then
        chmod 600 "$INTERFACE_FILE"
        echo "已修复: $INTERFACE_FILE"
    fi
    
    # 修复IP池文件
    if [ -f "$PUBLIC_IP_FILE" ]; then
        chmod 600 "$PUBLIC_IP_FILE"
        echo "已修复: $PUBLIC_IP_FILE"
    fi
    
    if [ -f "$USED_IP_FILE" ]; then
        chmod 600 "$USED_IP_FILE"
        echo "已修复: $USED_IP_FILE"
    fi
    
    # 修复客户端目录权限
    if [ -d "$CLIENT_DIR" ]; then
        find "$CLIENT_DIR" -type f -name "*.conf" -exec chmod 600 {} \;
        find "$CLIENT_DIR" -type f -name "*.png" -exec chmod 600 {} \;
        echo "已修复客户端配置文件权限"
    fi
    
    echo "✅ 权限修复完成"
    log "权限修复完成"
}

# ========================
# 查看IP池状态
# ========================
view_ip_pool() {
    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        echo "公网IP池文件不存在，请先创建接口"
        return 1
    fi
    
    show_ip_pool_status
}

# ========================
# 管理IP池（添加/删除IP）
# ========================
manage_ip_pool() {
    echo "📋 IP池管理"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    
    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        echo "公网IP池文件不存在，请先创建接口"
        return 1
    fi
    
    # 显示当前IP池状态
    show_ip_pool_status
    
    echo ""
    echo "请选择操作:"
    echo "1. 添加新的公网IP"
    echo "2. 删除公网IP"
    echo "3. 重置已使用的IP记录"
    echo "4. 返回主菜单"
    
    read -p "请输入选择 [1-4]: " choice
    
    case $choice in
        1)
            read -p "请输入要添加的公网IP: " new_ip
            if validate_ip "$new_ip"; then
                # 检查IP是否已存在
                if grep -q "^$new_ip$" "$PUBLIC_IP_FILE" 2>/dev/null; then
                    echo "❌ 该IP已在IP池中"
                else
                    echo "$new_ip" >> "$PUBLIC_IP_FILE"
                    chmod 600 "$PUBLIC_IP_FILE"
                    echo "✅ IP $new_ip 已添加到IP池"
                    
                    # 从已使用记录中移除（如果是重新添加的IP）
                    if grep -q "^$new_ip$" "$USED_IP_FILE" 2>/dev/null; then
                        sed -i "/^$new_ip$/d" "$USED_IP_FILE"
                        echo "⚠️  该IP之前已被使用，已从使用记录中移除"
                    fi
                fi
            else
                echo "❌ 无效的IP地址"
            fi
            ;;
        2)
            read -p "请输入要删除的公网IP: " del_ip
            # 检查是否为保留IP
            local reserved_ip=$(get_reserved_ip)
            if [ "$del_ip" = "$reserved_ip" ]; then
                echo "❌ 不能删除保留IP ($reserved_ip)"
            elif grep -q "^$del_ip$" "$PUBLIC_IP_FILE" 2>/dev/null; then
                # 从IP池中删除
                sed -i "/^$del_ip$/d" "$PUBLIC_IP_FILE"
                # 从已使用记录中删除
                sed -i "/^$del_ip$/d" "$USED_IP_FILE"
                echo "✅ IP $del_ip 已从IP池中删除"
            else
                echo "❌ IP不在IP池中"
            fi
            ;;
        3)
            echo "⚠️  即将重置已使用的IP记录"
            echo "这将释放所有已分配的公网IP，但不会影响现有的客户端配置"
            read -p "确认重置吗？(y/N): " confirm
            if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                > "$USED_IP_FILE"
                echo "✅ 已使用IP记录已重置"
            else
                echo "操作已取消"
            fi
            ;;
        4)
            return
            ;;
        *)
            echo "❌ 无效的选择"
            ;;
    esac
}

# ========================
# 完全卸载功能（增强版）
# ========================
uninstall_wireguard() {
    echo "⚠️  即将执行完全卸载操作，此操作将："
    echo "1. 永久删除所有WireGuard接口和配置"
    echo "2. 移除所有已安装的依赖包"
    echo "3. 清除所有相关的iptables规则"
    echo "4. 删除所有相关目录和文件"
    echo "5. 恢复系统网络参数"
    echo "6. 清理系统服务和日志"
    echo ""
    echo "❗ 此操作不可逆！请确保已备份重要数据"
    
    read -p "❗ 确认要完全卸载吗？(输入 'YES' 确认): " confirm
    [[ "$confirm" != "YES" ]] && {
        echo "卸载已取消"
        return
    }

    echo "开始执行完全卸载..."
    log "启动完全卸载流程"

    # 步骤1: 停止并删除所有WireGuard接口
    echo "1. 停止并删除所有WireGuard接口..."
    for iface in $(get_available_interfaces); do
        echo "  处理接口: $iface"
        
        # 停止接口
        systemctl stop wg-quick@$iface 2>/dev/null
        systemctl disable wg-quick@$iface 2>/dev/null
        
        # 删除接口
        wg-quick down $iface 2>/dev/null
        ip link delete $iface 2>/dev/null
        
        # 删除接口配置文件
        rm -f "$CONFIG_DIR/$iface.conf" "$CONFIG_DIR/$iface.conf.bak" 2>/dev/null
        
        # 删除客户端配置目录
        if [ -d "$CLIENT_DIR/$iface" ]; then
            rm -rf "$CLIENT_DIR/$iface"
            echo "    - 已删除客户端目录: $CLIENT_DIR/$iface"
        fi
        
        echo "   - 接口 $iface 已删除"
    done
    
    # 清理可能残留的接口
    for iface in $(ip link show | grep -o 'wg[0-9]*' 2>/dev/null); do
        echo "  清理残留接口: $iface"
        ip link delete $iface 2>/dev/null
    done

    # 步骤2: 删除所有配置目录和文件
    echo "2. 删除所有配置目录和文件..."
    if [ -d "$CONFIG_DIR" ]; then
        # 备份接口信息文件以便后续清理iptables规则
        if [ -f "$INTERFACE_FILE" ]; then
            # 先加载所有接口信息，清理对应的iptables规则
            while IFS= read -r line; do
                if [[ "$line" =~ ^IFACE_([a-zA-Z0-9_]+)=([a-zA-Z0-9]+) ]]; then
                    iface="${BASH_REMATCH[2]}"
                    # 清理该接口的iptables规则
                    clean_interface_iptables "$iface"
                fi
            done < "$INTERFACE_FILE"
        fi
        
        # 删除整个配置目录
        rm -rf "$CONFIG_DIR"
        echo "   - 已删除配置目录: $CONFIG_DIR"
    fi
    
    # 删除客户端根目录
    if [ -d "/root/wireguard-clients" ]; then
        rm -rf "/root/wireguard-clients"
        echo "   - 已删除客户端根目录"
    fi

    # 步骤3: 清除所有相关的iptables规则
    echo "3. 清除所有相关的iptables规则..."
    
    # 清理NAT表规则
    echo "  清理NAT表规则..."
    iptables -t nat -L -n | grep -E "(SNAT|wireguard|wg)" | while read rule; do
        # 删除所有WireGuard相关的NAT规则
        iptables -t nat -D POSTROUTING -m comment --comment "wireguard" -j ACCEPT 2>/dev/null
    done
    
    # 清理filter表规则
    echo "  清理filter表规则..."
    iptables -L -n | grep -E "(wireguard|wg)" | while read rule; do
        # 删除所有WireGuard相关的filter规则
        iptables -D FORWARD -m comment --comment "wireguard" -j ACCEPT 2>/dev/null
    done
    
    # 清理mangle表规则
    echo "  清理mangle表规则..."
    iptables -t mangle -F 2>/dev/null
    iptables -t mangle -X 2>/dev/null
    
    # 持久化空规则
    iptables-save > /etc/iptables/rules.v4 2>/dev/null
    ip6tables-save > /etc/iptables/rules.v6 2>/dev/null
    
    echo "   - iptables规则已清理"

    # 步骤4: 恢复系统网络参数
    echo "4. 恢复系统网络参数..."
    
    # 从sysctl.conf中删除WireGuard相关的配置
    sed -i '/^net.ipv4.ip_forward=1$/d' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net.core.default_qdisc=fq$/d' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net.ipv4.tcp_congestion_control=bbr$/d' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net.ipv4.conf.all.rp_filter=0$/d' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net.ipv4.conf.default.rp_filter=0$/d' /etc/sysctl.conf 2>/dev/null
    
    # 应用更改
    sysctl -p /etc/sysctl.conf >/dev/null 2>&1
    
    # 禁用IP转发
    echo 0 > /proc/sys/net/ipv4/ip_forward
    
    echo "   - 系统网络参数已恢复"

    # 步骤5: 卸载所有相关软件包
    echo "5. 卸载所有相关软件包..."
    
    # 先停止相关服务
    systemctl stop wg-quick@* 2>/dev/null
    systemctl disable wg-quick@* 2>/dev/null
    
    # 卸载软件包
    apt-get purge -y --auto-remove \
        wireguard-tools \
        wireguard-dkms \
        wireguard \
        iptables-persistent \
        sipcalc \
        iproute2 2>/dev/null
    
    echo "   - 相关软件包已卸载"

    # 步骤6: 清理系统服务和日志
    echo "6. 清理系统服务和日志..."
    
    # 删除systemd服务文件
    rm -f /etc/systemd/system/wg-quick@.service 2>/dev/null
    rm -f /lib/systemd/system/wg-quick@.service 2>/dev/null
    rm -f /usr/lib/systemd/system/wg-quick@.service 2>/dev/null
    
    # 重载systemd
    systemctl daemon-reload
    systemctl reset-failed
    
    # 清理日志文件
    rm -f "$LOG_FILE" 2>/dev/null
    rm -f "/var/log/wireguard*" 2>/dev/null
    journalctl --vacuum-time=1d 2>/dev/null
    
    echo "   - 系统服务和日志已清理"

    # 步骤7: 清理内核模块
    echo "7. 清理内核模块..."
    
    # 移除WireGuard内核模块
    if lsmod | grep -q wireguard; then
        modprobe -r wireguard 2>/dev/null
        echo "   - WireGuard内核模块已移除"
    fi
    
    # 删除内核模块文件
    rm -f /lib/modules/*/wireguard.ko 2>/dev/null
    depmod -a 2>/dev/null
    
    echo "   - 内核模块清理完成"

    # 步骤8: 清理残留文件和目录
    echo "8. 清理残留文件和目录..."
    
    # 清理临时目录
    rm -rf /tmp/wireguard-* 2>/dev/null
    rm -rf /var/tmp/wireguard-* 2>/dev/null
    
    # 清理用户目录中的配置文件
    find /home -name "*.conf" -type f -path "*wireguard*" -delete 2>/dev/null
    find /root -name "*.conf" -type f -path "*wireguard*" -delete 2>/dev/null
    
    echo "   - 残留文件已清理"

    echo ""
    echo "✅ WireGuard 完全卸载完成！"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "已执行以下操作："
    echo "1. ✓ 删除所有WireGuard接口"
    echo "2. ✓ 删除所有配置文件"
    echo "3. ✓ 清理所有iptables规则"
    echo "4. ✓ 恢复系统网络参数"
    echo "5. ✓ 卸载相关软件包"
    echo "6. ✓ 清理系统服务和日志"
    echo "7. ✓ 移除内核模块"
    echo "8. ✓ 清理残留文件"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "建议执行以下操作确保完全清理："
    echo "1. 重启系统: reboot"
    echo "2. 检查是否还有wireguard进程: ps aux | grep -i wireguard"
    echo "3. 检查iptables规则: iptables -t nat -L -n"
    echo "4. 检查网络接口: ip link show | grep wg"
    echo "5. 检查内核模块: lsmod | grep wireguard"
    echo ""
    
    log "WireGuard 完全卸载完成"
}

# ========================
# 清理特定接口的iptables规则
# ========================
clean_interface_iptables() {
    local iface=$1
    
    echo "   清理接口 $iface 的iptables规则..."
    
    # 获取该接口的所有客户端IP（从接口配置文件）
    if [ -f "$CONFIG_DIR/$iface.conf" ]; then
        # 提取所有客户端内网IP
        grep -E "^AllowedIPs = " "$CONFIG_DIR/$iface.conf" | while read line; do
            client_ip=$(echo "$line" | awk '{print $3}' | cut -d'/' -f1)
            # 查找并删除对应的SNAT规则
            iptables -t nat -L POSTROUTING -n --line-numbers | grep "$client_ip" | while read rule_line; do
                rule_num=$(echo "$rule_line" | awk '{print $1}')
                iptables -t nat -D POSTROUTING $rule_num 2>/dev/null
            done
        done
    fi
    
    echo "    - 接口 $iface 的iptables规则已清理"
}

# ========================
# 主菜单
# ========================
main_menu() {
    PS3='请选择操作: '
    options=("安装依赖" "创建接口" "添加单个客户端" "批量添加客户端" "删除客户端" "重启接口" "列出接口" "查看IP池" "管理IP池" "修复权限" "完全卸载" "退出")
    select opt in "${options[@]}"; do
        case $opt in
            "安装依赖") install_dependencies ;;
            "创建接口") create_interface ;;
            "添加单个客户端") add_client ;;
            "批量添加客户端") batch_add_clients ;;
            "删除客户端") 
                read -p "输入要删除的公网IP: " ip
                delete_client "$ip" ;;
            "重启接口") restart_wg ;;
            "列出接口") list_interfaces ;;
            "查看IP池") view_ip_pool ;;
            "管理IP池") manage_ip_pool ;;
            "修复权限") fix_permissions ;;
            "完全卸载") uninstall_wireguard ;;
            "退出") exit 0 ;;
            *) echo "无效选项" ;;
        esac
    done
}

# 初始化环境
mkdir -p "$CONFIG_DIR" "$CLIENT_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

main_menu