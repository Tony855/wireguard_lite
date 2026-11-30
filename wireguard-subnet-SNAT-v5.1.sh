#!/bin/bash

# ========================
# 配置参数
# ========================
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
LOG_FILE="/var/log/wireguard-lite.log"
FIREWALL_TYPE="iptables"  # 强制使用 iptables
NFTABLES_BACKUP="$CONFIG_DIR/iptables_backup.rules"

# ========================
# 基础功能函数（必须最先定义）
# ========================
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

# ========================
# 输入验证函数
# ========================
validate_interface_name() {
    [[ "$1" =~ ^[a-zA-Z0-9]{1,15}$ ]] || {
        echo "错误: 接口名称格式无效（1-15位字母数字）" >&2
        return 1
    }
    return 0
}

validate_ip_address() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
        echo "错误: IP地址格式无效" >&2
        return 1
    }
    return 0
}

validate_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ] || {
        echo "错误: 端口号无效（1-65535）" >&2
        return 1
    }
    return 0
}

# ========================
# JSON处理函数
# ========================
update_route_mapping() {
    local route_mapping="$1"
    local dip="$2"
    local pub="$3"
    
    if ! jq --arg dip "$dip" --arg pub "$pub" \
           '. + { ($dip): $pub }' "$route_mapping" > tmp.json 2>/dev/null; then
        echo "错误: 无法更新路由映射文件" >&2
        log "JSON更新失败: $route_mapping"
        return 1
    fi
    if ! mv tmp.json "$route_mapping" 2>/dev/null; then
        echo "错误: 无法移动临时文件" >&2
        return 1
    fi
    return 0
}

# ========================
# 依赖检查函数
# ========================
check_dependencies() {
    local deps=("wg" "wg-quick" "iptables" "jq" "qrencode" "curl")
    local missing=()
    
    for dep in "${deps[@]}"; do
        if ! command -v "$dep" >/dev/null 2>&1; then
            missing+=("$dep")
        fi
    done
    
    if [ ${#missing[@]} -gt 0 ]; then
        echo "错误: 缺少以下依赖: ${missing[*]}" >&2
        echo "请先运行安装依赖选项" >&2
        return 1
    fi
    return 0
}

# ========================
# 信号处理函数
# ========================
setup_signal_handlers() {
    trap 'echo "脚本被中断"; log "脚本被中断"; exit 1' INT TERM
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
        echo "检测到公网IP：${public_ips[*]}"
        log "公网IP已保存"
    else
        echo "错误: 未检测到公网IP，请手动创建 $PUBLIC_IP_FILE" >&2
        log "公网IP检测失败"
        exit 1
    fi
}

# ========================
# 系统检测函数
# ========================
detect_system_info() {
    echo "正在检测系统信息..."
    
    # CPU 信息
    CPU_CORES=$(nproc)
    CPU_THREADS=$(grep -c "processor" /proc/cpuinfo)
    ARCH=$(uname -m)
    
    echo "CPU 架构: $ARCH"
    echo "CPU 核心数: $CPU_CORES"
    echo "CPU 线程数: $CPU_THREADS"
    
    # 内存信息
    MEM_TOTAL=$(free -h | grep Mem | awk '{print $2}')
    echo "内存总量: $MEM_TOTAL"
    
    # 内核版本
    KERNEL_VERSION=$(uname -r)
    echo "内核版本: $KERNEL_VERSION"
    
    log "系统检测: $ARCH, ${CPU_CORES}核心, ${CPU_THREADS}线程, ${KERNEL_VERSION}"
}

detect_firewall_type() {
    echo "正在检测防火墙类型..."
    
    # 强制使用 iptables
    FIREWALL_TYPE="iptables"
    echo "使用 iptables 作为防火墙后端"
    log "使用 iptables 作为防火墙后端"
}

# ========================
# 多核心优化函数
# ========================
get_cpu_mask() {
    local cores=$(nproc)
    local mask=0
    
    for ((i=0; i<cores; i++)); do
        mask=$((mask | (1 << i)))
    done
    
    printf "%x" "$mask"
}

configure_netdev_multiqueue() {
    echo "配置网卡多队列..."
    
    local cpu_mask=$(get_cpu_mask)
    local configured_count=0
    
    echo "CPU 掩码: $cpu_mask"
    
    # 为物理网卡配置多队列
    for phys_iface in $(ls /sys/class/net/ | grep -E "^(eth|ens|enp|eno)"); do
        if [ -d "/sys/class/net/$phys_iface/queues" ]; then
            local queues=$(ls /sys/class/net/$phys_iface/queues/ | grep -c rx)
            if [ "$queues" -gt 1 ]; then
                echo "为 $phys_iface 配置 $queues 个队列"
                
                # 设置RPS
                local rps_set=0
                for i in /sys/class/net/$phys_iface/queues/rx-*/rps_cpus; do
                    if [ -w "$i" ]; then
                        echo "$cpu_mask" > "$i" 2>/dev/null
                        if [ $? -eq 0 ]; then
                            ((rps_set++))
                        fi
                    fi
                done
                
                # 设置RFS
                local rfs_set=0
                if [ -w /proc/sys/net/core/rps_sock_flow_entries ]; then
                    echo 32768 > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null
                    [ $? -eq 0 ] && ((rfs_set++))
                fi
                
                for i in /sys/class/net/$phys_iface/queues/rx-*/rps_flow_cnt; do
                    if [ -w "$i" ]; then
                        echo 32768 > "$i" 2>/dev/null
                        if [ $? -eq 0 ]; then
                            ((rfs_set++))
                        fi
                    fi
                done
                
                echo "  - RPS配置: $rps_set 个队列"
                echo "  - RFS配置: $rfs_set 个队列"
                ((configured_count++))
            else
                echo "网卡 $phys_iface 只有 $queues 个队列，跳过配置"
            fi
        else
            echo "网卡 $phys_iface 不支持多队列配置"
        fi
    done
    
    if [ $configured_count -eq 0 ]; then
        echo "警告: 没有找到支持多队列的网卡"
    else
        echo "成功为 $configured_count 个网卡配置多队列"
    fi
    
    log "网卡多队列配置完成: $configured_count 个网卡"
}

configure_irq_balance() {
    echo "配置中断平衡..."
    
    # 检查是否已安装 irqbalance
    if ! command -v irqbalance >/dev/null 2>&1; then
        echo "安装 irqbalance..."
        apt-get install -y irqbalance >/dev/null 2>&1
        if [ $? -eq 0 ]; then
            echo "irqbalance 安装成功"
        else
            echo "警告: irqbalance 安装失败"
            return 1
        fi
    fi
    
    # 创建高性能配置
    cat > /etc/default/irqbalance <<'EOF'
# 高性能中断平衡配置
ENABLED="1"
ONESHOT="0"
IRQBALANCE_ARGS="--hintpolicy=exact --powerthresh=10 --deepestcache=1"
EOF
    
    if systemctl enable irqbalance >/dev/null 2>&1; then
        echo "irqbalance 服务已启用"
    else
        echo "警告: 无法启用 irqbalance 服务"
    fi
    
    if systemctl restart irqbalance >/dev/null 2>&1; then
        echo "irqbalance 服务已重启"
    else
        echo "警告: 无法重启 irqbalance 服务"
    fi
    
    # 检查服务状态
    if systemctl is-active irqbalance >/dev/null 2>&1; then
        echo "irqbalance 服务运行状态: 活跃"
    else
        echo "irqbalance 服务运行状态: 未运行"
    fi
    
    log "中断平衡配置完成"
}

optimize_for_multicore() {
    echo "正在优化多核心性能..."
    
    # CPU 核心数
    local cores=$(nproc)
    local half_cores=$((cores / 2))
    
    echo "检测到 $cores 个 CPU 核心"
    
    # 高性能内核参数
    sysctl_conf=(
        # 基础网络优化
        "net.ipv4.ip_forward=1"
        "net.core.default_qdisc=fq"
        "net.ipv4.tcp_congestion_control=bbr"
        
        # 多核心内存优化
        "net.core.rmem_max = 134217728"
        "net.core.wmem_max = 134217728"
        "net.core.rmem_default = 134217728"
        "net.core.wmem_default = 134217728"
        "net.core.optmem_max = 134217728"
        "net.ipv4.udp_rmem_min = 131072"
        "net.ipv4.udp_wmem_min = 131072"
        
        # 连接跟踪优化
        "net.netfilter.nf_conntrack_max = 1048576"
        "net.netfilter.nf_conntrack_tcp_timeout_established = 3600"
        "net.netfilter.nf_conntrack_udp_timeout = 60"
        "net.netfilter.nf_conntrack_udp_timeout_stream = 180"
        
        # 多队列优化
        "net.core.netdev_max_backlog = 16384"
        "net.core.somaxconn = 8192"
        "net.core.netdev_budget = 600"
        "net.core.netdev_budget_usecs = 8000"
        
        # TCP 优化
        "net.ipv4.tcp_rmem = 4096 87380 134217728"
        "net.ipv4.tcp_wmem = 4096 65536 134217728"
        "net.ipv4.udp_mem = 786432 1048576 1572864"
        "net.ipv4.tcp_max_syn_backlog = 8192"
        "net.ipv4.tcp_syncookies = 1"
        "net.ipv4.tcp_tw_reuse = 1"
        "net.ipv4.tcp_fin_timeout = 30"
    )
    
    # 根据核心数动态调整参数
    if [ "$cores" -gt 8 ]; then
        sysctl_conf+=(
            "net.core.netdev_max_backlog = 32768"
            "net.core.somaxconn = 16384"
            "net.netfilter.nf_conntrack_max = 2097152"
        )
        echo "检测到高核心数系统，应用高性能配置"
    fi
    
    local added_count=0
    local existing_count=0
    
    for param in "${sysctl_conf[@]}"; do
        local key=$(echo "$param" | cut -d'=' -f1 | tr -d ' ')
        local value=$(echo "$param" | cut -d'=' -f2-)
        
        if grep -qxF "$param" /etc/sysctl.conf; then
            ((existing_count++))
        else
            echo "$param" >> /etc/sysctl.conf
            ((added_count++))
            echo "添加参数: $key = $value"
        fi
    done
    
    echo "内核参数配置: 新增 $added_count 个，已存在 $existing_count 个"
    
    # 应用配置
    echo "应用内核参数..."
    if sysctl -p >/dev/null 2>&1; then
        echo "内核参数应用成功"
    else
        echo "警告: 部分内核参数应用失败"
    fi
    
    # 配置网卡多队列
    configure_netdev_multiqueue
    
    # 配置中断平衡
    configure_irq_balance
    
    echo "多核心优化完成"
    log "多核心优化完成: ${cores}核心, 添加${added_count}个参数"
}

# ========================
# 统一的规则管理函数（使用 iptables）
# ========================
add_snat_rule() {
    local dip="$1"
    local pub="$2"
    
    # 使用 iptables 实现
    if ! iptables -t nat -C POSTROUTING -s "$dip" -j SNAT --to-source "$pub" 2>/dev/null; then
        iptables -t nat -I POSTROUTING 1 -s "$dip" -j SNAT --to-source "$pub"
        log "添加iptables SNAT规则: $dip => $pub"
        
        # 立即保存规则
        save_iptables_rules
        return 0
    else
        log "iptables SNAT规则已存在: $dip => $pub"
        return 1
    fi
}

add_dnat_rule() {
    local pub="$1"
    local dip="$2"
    
    # 使用 iptables 实现
    if ! iptables -t nat -C PREROUTING -d "$pub" -j DNAT --to-destination "$dip" 2>/dev/null; then
        iptables -t nat -I PREROUTING 1 -d "$pub" -j DNAT --to-destination "$dip"
        log "添加iptables DNAT规则: $pub => $dip"
        
        # 立即保存规则
        save_iptables_rules
        return 0
    else
        log "iptables DNAT规则已存在: $pub => $dip"
        return 1
    fi
}

delete_snat_rule() {
    local dip="$1"
    local pub="$2"
    
    # 使用 iptables 实现
    if iptables -t nat -C POSTROUTING -s "$dip" -j SNAT --to-source "$pub" 2>/dev/null; then
        iptables -t nat -D POSTROUTING -s "$dip" -j SNAT --to-source "$pub" 2>/dev/null
        log "删除iptables SNAT规则: $dip => $pub"
        
        # 立即保存规则
        save_iptables_rules
        return 0
    else
        log "iptables SNAT规则不存在: $dip => $pub"
        return 1
    fi
}

delete_dnat_rule() {
    local pub="$1"
    local dip="$2"
    
    # 使用 iptables 实现
    if iptables -t nat -C PREROUTING -d "$pub" -j DNAT --to-destination "$dip" 2>/dev/null; then
        iptables -t nat -D PREROUTING -d "$pub" -j DNAT --to-destination "$dip" 2>/dev/null
        log "删除iptables DNAT规则: $pub => $dip"
        
        # 立即保存规则
        save_iptables_rules
        return 0
    else
        log "iptables DNAT规则不存在: $pub => $dip"
        return 1
    fi
}

check_snat_rule() {
    local dip="$1"
    local pub="$2"
    iptables -t nat -C POSTROUTING -s "$dip" -j SNAT --to-source "$pub" 2>/dev/null
}

check_dnat_rule() {
    local pub="$1"
    local dip="$2"
    iptables -t nat -C PREROUTING -d "$pub" -j DNAT --to-destination "$dip" 2>/dev/null
}

# ========================
# 防火墙规则保存函数
# ========================
save_iptables_rules() {
    # echo "正在保存 iptables 规则..."
    log "正在保存 iptables 规则..."
    
    # 保存规则
    if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
        log "iptables 规则已保存到 /etc/iptables/rules.v4"
        
        # 尝试使用 netfilter-persistent 保存
        if command -v netfilter-persistent >/dev/null 2>&1; then
            if netfilter-persistent save >/dev/null 2>&1; then
                log "netfilter-persistent 保存成功"
            else
                log "netfilter-persistent 保存失败，使用手动保存"
            fi
        fi
        return 0
    else
        log "错误: 无法保存 iptables 规则"
        return 1
    fi
}

# ========================
# 通用功能函数
# ========================
validate_subnet() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || {
        echo "错误: 子网格式无效（示例：192.168.1.0/24）" >&2
        return 1
    }
}

show_remaining_public_ips() {
    # 获取第一个公网IP（保留IP）
    first_public_ip=$(head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null || echo "")
    
    # 计算剩余可用公网IP（排除第一个IP）
    if [ -n "$first_public_ip" ]; then
        remaining=($(comm -23 <(sort "$PUBLIC_IP_FILE" | grep -v "^$first_public_ip$") <(sort "$USED_IP_FILE")))
    else
        remaining=($(comm -23 <(sort "$PUBLIC_IP_FILE") <(sort "$USED_IP_FILE")))
    fi
    
    echo "剩余可用公网IP数量: ${#remaining[@]}"
    if [ -n "$first_public_ip" ]; then
        echo "保留的公网IP: $first_public_ip (不分配给下游设备)"
    fi
}

# ========================
# 接口诊断函数
# ========================
diagnose_wireguard() {
    local iface="$1"
    
    echo "=== WireGuard 诊断: $iface ==="
    
    # 1. 检查配置文件
    echo "1. 配置文件检查:"
    if [ -f "/etc/wireguard/$iface.conf" ]; then
        echo "   [✓] 配置文件存在"
        if wg-quick strip "$iface" >/dev/null 2>&1; then
            echo "   [✓] 配置文件语法正确"
        else
            echo "   [×] 配置文件语法错误"
        fi
    else
        echo "   [×] 配置文件不存在"
    fi
    
    # 2. 检查服务状态
    echo "2. 系统服务状态:"
    systemctl status "wg-quick@$iface" --no-pager -l | head -10
    
    # 3. 检查接口状态
    echo "3. 网络接口状态:"
    if ip link show "$iface" >/dev/null 2>&1; then
        echo "   [✓] 接口存在"
        ip addr show "$iface" 2>/dev/null | head -5
        echo "   WireGuard 状态:"
        wg show "$iface" 2>/dev/null || echo "     无法获取 WireGuard 状态"
    else
        echo "   [×] 接口不存在"
    fi
    
    # 4. 检查内核模块
    echo "4. 内核模块:"
    if lsmod | grep -q wireguard; then
        echo "   [✓] WireGuard 模块已加载"
    else
        echo "   [×] WireGuard 模块未加载"
        echo "   尝试加载模块..."
        modprobe wireguard 2>/dev/null && echo "   [✓] 模块加载成功" || echo "   [×] 模块加载失败"
    fi
    
    # 5. 检查防火墙规则
    echo "5. 防火墙规则:"
    local port=$(grep 'ListenPort' "/etc/wireguard/$iface.conf" 2>/dev/null | cut -d'=' -f2 | tr -d ' ')
    if [ -n "$port" ]; then
        if iptables -L INPUT -n 2>/dev/null | grep -q ":$port"; then
            echo "   [✓] 防火墙规则存在 (端口 $port)"
        else
            echo "   [×] 防火墙规则缺失 (端口 $port)"
        fi
    else
        echo "   [!] 无法确定监听端口"
    fi
    
    echo "=== 诊断结束 ==="
}

# ========================
# 简化的 WireGuard 启动函数
# ========================
start_wireguard_interface() {
    local iface="$1"
    
    echo "正在启动接口 $iface..."
    
    # 确保服务配置文件存在
    local service_file="/etc/systemd/system/wg-quick@${iface}.service"
    if [ ! -f "$service_file" ]; then
        # 使用 systemd 的默认模板
        systemctl enable "wg-quick@${iface}" 2>/dev/null || true
    fi
    
    # 方法1: 使用 systemctl（推荐）
    if systemctl start "wg-quick@$iface" 2>&1; then
        sleep 3
        if systemctl is-active "wg-quick@$iface" >/dev/null 2>&1; then
            echo "接口 $iface 启动成功 (systemctl)"
            return 0
        else
            echo "systemctl 启动失败，尝试其他方法..."
        fi
    fi
    
    # 方法2: 直接使用 wg-quick up
    echo "尝试方法2: 直接启动..."
    if wg-quick up "$iface" 2>&1; then
        echo "接口 $iface 启动成功 (wg-quick)"
        # 确保服务启用
        systemctl enable "wg-quick@$iface" >/dev/null 2>&1 || true
        return 0
    else
        echo "方法2失败..."
    fi
    
    echo "错误: 所有启动方法都失败"
    return 1
}

# ========================
# 初始化函数
# ========================
init_resources() {
    # 设置信号处理
    setup_signal_handlers
    
    # 检查依赖
    if ! check_dependencies; then
        echo "请先安装依赖（选项1）" >&2
        return 1
    fi
    
    # 确保目录存在（如果存在就跳过，不存在就创建）
    mkdir -p "$CONFIG_DIR" "$CLIENT_DIR"
    
    # 确保文件存在（如果存在就跳过，不存在就创建）
    [ ! -f "$PUBLIC_IP_FILE" ] && detect_public_ips
    [ ! -f "$USED_IP_FILE" ] && touch "$USED_IP_FILE"
    
    # 确保 iptables 规则文件存在（如果存在就跳过，不存在就创建）
    mkdir -p /etc/iptables
    if [ ! -f /etc/iptables/rules.v4 ]; then
        echo "# Generated by WireGuard Lite" > /etc/iptables/rules.v4
        echo "*nat" >> /etc/iptables/rules.v4
        echo ":PREROUTING ACCEPT [0:0]" >> /etc/iptables/rules.v4
        echo ":INPUT ACCEPT [0:0]" >> /etc/iptables/rules.v4
        echo ":OUTPUT ACCEPT [0:0]" >> /etc/iptables/rules.v4
        echo ":POSTROUTING ACCEPT [0:0]" >> /etc/iptables/rules.v4
        echo "COMMIT" >> /etc/iptables/rules.v4
    fi
}

# ========================
# 持久化管理
# ========================
install_persistence() {
    cat > /usr/local/bin/restore-wg-snat.sh <<'EOF'
#!/bin/bash
CONFIG_DIR="/etc/wireguard"
LOG_FILE="/var/log/wireguard-lite.log"

FIREWALL_TYPE="iptables"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

# iptables 检查函数
check_iptables_snat_rule() {
    local dip="$1"
    local pub="$2"
    iptables -t nat -C POSTROUTING -s "$dip" -j SNAT --to-source "$pub" 2>/dev/null
}

check_iptables_dnat_rule() {
    local pub="$1"
    local dip="$2"
    iptables -t nat -C PREROUTING -d "$pub" -j DNAT --to-destination "$dip" 2>/dev/null
}

# 恢复 NAT 规则
restore_nat_rules() {
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [ ! -f "$route_mapping" ] && continue
        
        iface=$(basename "$route_mapping" | sed 's/route_mappings_//; s/\.json//')
        
        jq -r 'to_entries[] | "\(.key) \(.value)"' "$route_mapping" | while read -r dip pub; do
            # 恢复 iptables SNAT 规则
            if ! check_iptables_snat_rule "$dip" "$pub"; then
                log "恢复 iptables SNAT 规则: $dip => $pub"
                iptables -t nat -I POSTROUTING 1 -s "$dip" -j SNAT --to-source "$pub" 2>/dev/null || true
            fi
            
            # 恢复 iptables DNAT 规则
            if ! check_iptables_dnat_rule "$pub" "$dip"; then
                log "恢复 iptables DNAT 规则: $pub => $dip"
                iptables -t nat -I PREROUTING 1 -d "$pub" -j DNAT --to-destination "$dip" 2>/dev/null || true
            fi
        done
    done
    
    # 保存规则
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
}

main() {
    # 等待网络就绪
    sleep 10
    
    # 恢复 NAT 规则
    restore_nat_rules
    
    # 确保 WireGuard 接口运行
    for iface_conf in /etc/wireguard/*.conf; do
        iface_name=$(basename "$iface_conf" .conf)
        if [[ "$iface_name" == "wg-snat-restore" ]]; then
            continue
        fi
        
        if ! ip link show "$iface_name" >/dev/null 2>&1; then
            log "启动 WireGuard 接口: $iface_name"
            systemctl start "wg-quick@$iface_name" 2>/dev/null || true
        fi
    done
}

main
EOF

    chmod +x /usr/local/bin/restore-wg-snat.sh
    
    # 定时任务
    if ! crontab -l 2>/dev/null | grep -q "restore-wg-snat.sh"; then
        (crontab -l 2>/dev/null; echo "*/5 * * * * /usr/local/bin/restore-wg-snat.sh") | crontab -
        (crontab -l 2>/dev/null; echo "@reboot sleep 30 && /usr/local/bin/restore-wg-snat.sh") | crontab -
        log "添加 NAT 规则监控定时任务"
    fi
    
    # 系统服务
    cat > /etc/systemd/system/wg-snat-restore.service <<EOF
[Unit]
Description=Restore WireGuard NAT Rules
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/restore-wg-snat.sh

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable wg-snat-restore.service >/dev/null 2>&1
    log "安装 NAT 规则恢复服务"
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
            echo "无效的选择，请重新输入。" >&2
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
# IP分配管理
# ========================
allocate_public_ips() {
    local count=$1
    
    # 获取第一个公网IP（保留IP）
    first_public_ip=$(head -n 1 "$PUBLIC_IP_FILE" 2>/dev/null || echo "")
    
    # 计算可用公网IP（排除第一个IP）
    if [ -n "$first_public_ip" ]; then
        available=($(comm -23 <(sort "$PUBLIC_IP_FILE" | grep -v "^$first_public_ip$") <(sort "$USED_IP_FILE")))
    else
        available=($(comm -23 <(sort "$PUBLIC_IP_FILE") <(sort "$USED_IP_FILE")))
    fi
    
    if [ ${#available[@]} -lt $count ]; then
        echo "错误: 公网IP不足（需要 $count，剩余 ${#available[@]}）" >&2
        if [ -n "$first_public_ip" ]; then
            echo "注意: 第一个公网IP $first_public_ip 被保留，不分配给下游设备" >&2
        fi
        return 1
    fi
    
    ips=($(shuf -e "${available[@]}" -n $count))
    printf "%s\n" "${ips[@]}" >> "$USED_IP_FILE"
    echo "${ips[@]}"
}


# ========================
# 创建接口函数
# ========================
create_interface() {
    init_resources
    echo "正在创建WireGuard接口..."
    log "创建接口开始"

    read -p "请输入接口名称（例如wg1, wg2）: " iface
    if ! validate_interface_name "$iface"; then
        return 1
    fi

    [ -f "$CONFIG_DIR/$iface.conf" ] && {
        echo "错误: 接口已存在" >&2
        return 1
    }

    read -p "请输入服务器私有IP地址（例如10.11.0.1）: " server_ip
    if ! validate_ip_address "${server_ip%/*}"; then
        return 1
    fi

    # 确保服务器IP以/24结尾
    [[ "$server_ip" =~ /[0-9]+$ ]] || server_ip="$server_ip/24"

    port=$(shuf -i 51620-52000 -n 1)
    server_private=$(wg genkey)
    server_public=$(echo "$server_private" | wg pubkey)

    # 创建接口配置
    cat > "$CONFIG_DIR/$iface.conf" <<EOF
[Interface]
Address = $server_ip
PrivateKey = $server_private
ListenPort = $port
SaveConfig = false
MTU = 1420
EOF
    chmod 600 "$CONFIG_DIR/$iface.conf"
    
    # 使用简化的启动函数
    if start_wireguard_interface "$iface"; then
        echo "接口 $iface 创建成功！"
        log "接口 $iface 创建成功"
        
        # 确保服务设置为开机自启动
        systemctl enable "wg-quick@$iface" >/dev/null 2>&1
        
        # 创建接口专属目录
        mkdir -p "$CLIENT_DIR/$iface"
        
        # 初始化路由映射文件
        local route_mapping=$(get_route_mapping "$iface")
        [ ! -f "$route_mapping" ] && echo "{}" > "$route_mapping"
        
        # 添加防火墙规则允许WireGuard端口（检查是否存在）
        if ! iptables -C INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null; then
            iptables -A INPUT -p udp --dport "$port" -j ACCEPT
            save_iptables_rules
            log "添加防火墙规则允许端口: $port"
        fi
    else
        echo "错误: 接口启动失败" >&2
        echo "请检查日志: journalctl -u wg-quick@$iface" >&2
        rm -f "$CONFIG_DIR/$iface.conf"
        return 1
    fi
}

# ========================
# 添加客户端（路由器）
# ========================
add_client() {
    echo "正在添加路由型客户端..."
    log "添加路由型客户端开始"
    
    # 选择接口
    iface=$(select_interface)
    if [ $? -ne 0 ]; then
        return $?
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口" >&2
        return 1
    }
    
    [ ! -f "$CONFIG_DIR/$iface.conf" ] && {
        echo "错误: 接口 $iface 不存在" >&2
        return 1
    }

    read -p "客户端名称（例如office-router）: " client_name
    [[ "$client_name" =~ [/\\] ]] && {
        echo "错误: 名称包含非法字符" >&2
        return 1
    }

    read -p "请输入客户端需路由的子网（例如192.168.88.0/24）: " client_subnet
    validate_subnet "$client_subnet" || return 1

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
        echo "错误: 找不到可用的隧道IP地址" >&2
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
    
    # 使用第一个公网IP作为服务器端点
    server_public_ip=$(head -n 1 "$PUBLIC_IP_FILE")
    if [ -z "$server_public_ip" ]; then
        echo "错误: 未找到公网IP" >&2
        return 1
    fi

    # 客户端配置使用正确的隧道IP
    cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_tunnel_ip/24
Dns = 8.8.8.8, 8.8.4.4, 1.1.1.1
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
    echo "服务器公网端点: $server_public_ip:$server_port"
    log "接口 $iface 添加路由型客户端 $client_name"
}

# ========================
# 下游设备管理（使用SNAT和DNAT）
# ========================
add_downstream() {
    echo "正在添加下游设备（SNAT+DNAT）..."
    log "添加下游设备开始"
    
    # 选择接口
    iface=$(select_interface)
    if [ $? -ne 0 ]; then
        return $?
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口" >&2
        return 1
    }
    
    [ ! -f "$CONFIG_DIR/$iface.conf" ] && {
        echo "错误: 接口 $iface 不存在" >&2
        return 1
    }

    # 获取当前接口的所有客户端子网
    client_subnets=($(grep 'AllowedIPs' "$CONFIG_DIR/$iface.conf" | awk -F= '{print $2}' | tr ',' '\n' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | sort -u))
    
    if [ ${#client_subnets[@]} -gt 0 ]; then
        echo "检测到以下客户端子网:"
        for i in "${!client_subnets[@]}"; do
            echo "$((i+1))). ${client_subnets[$i]}"
        done
        echo "$(( ${#client_subnets[@]} + 1 )). 输入新的子网"
        
        read -p "请选择子网 (1-${#client_subnets[@]}, 或输入新子网): " subnet_choice
        
        if [[ "$subnet_choice" =~ ^[0-9]+$ ]] && [ "$subnet_choice" -ge 1 ] && [ "$subnet_choice" -le ${#client_subnets[@]} ]; then
            client_subnet="${client_subnets[$((subnet_choice-1))]}"
            echo "已选择子网: $client_subnet"
        elif [[ "$subnet_choice" =~ ^[0-9]+$ ]] && [ "$subnet_choice" -eq $((${#client_subnets[@]} + 1)) ]; then
            read -p "请输入新的客户端子网（例如192.168.88.0/24）: " client_subnet
            validate_subnet "$client_subnet" || return 1
        else
            read -p "请输入客户端子网（例如192.168.88.0/24）: " client_subnet
            validate_subnet "$client_subnet" || return 1
        fi
    else
        read -p "请输入客户端子网（例如192.168.88.0/24）: " client_subnet
        validate_subnet "$client_subnet" || return 1
    fi

    # 检查子网掩码必须为24
    mask=$(echo "$client_subnet" | cut -d'/' -f2)
    if [ "$mask" -ne 24 ]; then
        echo "错误: 下游设备支持到/24子网" >&2
        return 1
    fi

    read -p "需要分配的公网IP数量: " ip_count
    [[ "$ip_count" =~ ^[0-9]+$ ]] || {
        echo "错误: 请输入有效数字" >&2
        return 1
    }
    [ $ip_count -lt 1 ] && {
        echo "错误: 至少分配1个公网IP" >&2
        return 1
    }

    # 获取路由映射文件
    local route_mapping=$(get_route_mapping "$iface")
    
    # 获取已使用的下游IP地址
    used_downstream_ips=($(jq -r 'keys[]' "$route_mapping" 2>/dev/null || true))
    
    base_ip=$(echo "$client_subnet" | awk -F'[./]' '{print $1"."$2"."$3"."}')
    
    # 查找可用的下游IP（从.2开始）
    available_ips=()
    for i in {2..254}; do
        candidate_ip="${base_ip}$i"
        if ! printf '%s\n' "${used_downstream_ips[@]}" | grep -q "^${candidate_ip}$"; then
            available_ips+=("$candidate_ip")
            if [ ${#available_ips[@]} -ge $ip_count ]; then
                break
            fi
        fi
    done
    
    if [ ${#available_ips[@]} -lt $ip_count ]; then
        echo "错误: 子网 $client_subnet 中可用的下游IP不足（需要 $ip_count，可用 ${#available_ips[@]}）" >&2
        return 1
    fi

    public_ips=($(allocate_public_ips "$ip_count")) || {
        # 错误信息已经在allocate_public_ips中输出
        return 1
    }

    mappings=()

    for i in $(seq 0 $((ip_count-1))); do
        downstream_ip="${available_ips[$i]}"
        public_ip="${public_ips[$i]}"

        # 删除可能存在的旧规则
        delete_snat_rule "$downstream_ip" "$public_ip"
        delete_dnat_rule "$public_ip" "$downstream_ip"
        
        # 添加SNAT规则
        if ! add_snat_rule "$downstream_ip" "$public_ip"; then
            echo "警告: SNAT规则已存在: $downstream_ip => $public_ip" >&2
        fi
        
        # 添加DNAT规则
        if ! add_dnat_rule "$public_ip" "$downstream_ip"; then
            echo "警告: DNAT规则已存在: $public_ip => $downstream_ip" >&2
        fi
        
        mappings+=("$downstream_ip:$public_ip")
    done

    # 更新映射文件
    for map in "${mappings[@]}"; do
        dip=$(echo "$map" | cut -d: -f1)
        pub=$(echo "$map" | cut -d: -f2)
        if ! update_route_mapping "$route_mapping" "$dip" "$pub"; then
            echo "错误: 无法更新路由映射文件" >&2
            log "路由映射文件更新失败: $dip => $pub"
            return 1
        fi
    done

    # 确保持久化机制已安装
    if [ ! -f "/usr/local/bin/restore-wg-snat.sh" ]; then
        install_persistence
    fi
	
	echo "iptables 规则已保存..."
    # 不重启接口，而是重新加载配置
    echo "正在重新加载接口配置..."
    if wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        echo "重新加载接口配置已完成"
        log "接口 $iface 配置已重新加载"
    else
        echo "警告: 无法重新加载配置，但NAT规则已添加" >&2
        log "接口 $iface 配置重新加载失败，但NAT规则已添加"
    fi

    # 最终验证
    echo -e "\n验证配置有效性:"
    for map in "${mappings[@]}"; do
        dip=$(echo "$map" | cut -d: -f1)
        pub=$(echo "$map" | cut -d: -f2)
        
        # 检查SNAT规则
        if check_snat_rule "$dip" "$pub"; then
            echo "[✓] SNAT规则有效: $dip => $pub"
        else
            echo "[×] SNAT规则缺失: $dip => $pub" >&2
        fi
        
        # 检查DNAT规则
        if check_dnat_rule "$pub" "$dip"; then
            echo "[✓] DNAT规则有效: $pub => $dip"
        else
            echo "[×] DNAT规则缺失: $pub => $dip" >&2
        fi
        
        # 检查映射文件
        if [ "$(jq -r ".\"$dip\"" "$route_mapping")" == "$pub" ]; then
            echo "[✓] 映射文件记录有效: $dip => $pub"
        else
            echo "[×] 映射文件记录缺失: $dip => $pub" >&2
        fi
    done

    echo -e "\n下游设备添加成功！"
    echo "接口: $iface"
    echo "子网: $client_subnet"
    echo "分配的公网IP: ${public_ips[@]}"
    echo "分配的下游IP: ${available_ips[@]}"
    show_remaining_public_ips
    log "接口 $iface 添加下游设备到子网 $client_subnet"
}

delete_downstream() {
    echo "正在删除下游设备（SNAT+DNAT）..."
    log "删除下游设备开始"
    
    # 选择接口
    iface=$(select_interface)
    if [ $? -ne 0 ]; then
        return $?
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口" >&2
        return 1
    }
    
    local route_mapping=$(get_route_mapping "$iface")

    read -p "输入下游设备私有IP（或输入 all 删除所有）: " downstream_ip

    if [ "$downstream_ip" = "all" ]; then
        jq -r 'keys[]' "$route_mapping" | while read -r dip; do
            public_ip=$(jq -r ".\"$dip\"" "$route_mapping")
            # 删除SNAT规则
            delete_snat_rule "$dip" "$public_ip"
            # 删除DNAT规则
            delete_dnat_rule "$public_ip" "$dip"
            sed -i "/^$public_ip$/d" "$USED_IP_FILE"
        done

        echo "{}" > "$route_mapping"
        echo "已删除所有下游设备"
        show_remaining_public_ips
        log "接口 $iface 所有下游设备已删除"
    else
        public_ip=$(jq -r ".\"$downstream_ip\"" "$route_mapping")
        [ -z "$public_ip" ] || [ "$public_ip" = "null" ] && {
            echo "错误: 未找到映射记录" >&2
            return 1
        }

        # 删除SNAT规则
        delete_snat_rule "$downstream_ip" "$public_ip"
        # 删除DNAT规则
        delete_dnat_rule "$public_ip" "$downstream_ip"
        sed -i "/^$public_ip$/d" "$USED_IP_FILE"
        jq "del(.\"$downstream_ip\")" "$route_mapping" > tmp.json && mv tmp.json "$route_mapping"
        
        echo "已删除下游设备 $downstream_ip"
        show_remaining_public_ips
        log "接口 $iface 下游设备 $downstream_ip 已删除"
    fi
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

# ========================
# 接口状态查询
# ========================
show_interface_status() {
    echo "正在查询接口状态..."
    
    # 选择接口
    iface=$(select_interface)
    if [ $? -ne 0 ]; then
        return $?
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口" >&2
        return 1
    }
    
    # 检查接口是否存在
    if [ ! -f "$CONFIG_DIR/$iface.conf" ]; then
        echo "错误: 接口 $iface 不存在" >&2
        return 1
    fi
    
    # 检查接口是否运行
    if ! ip link show "$iface" >/dev/null 2>&1; then
        echo "接口 $iface 当前未运行" >&2
        return 1
    fi
    
    echo -e "\n===== 接口 $iface 状态 ====="
    
    # 显示接口基本信息
    echo "1. 接口基本信息:"
    echo "   状态: $(ip link show $iface | grep -o "state [A-Z]*" | cut -d' ' -f2)"
    echo "   IP地址: $(ip addr show $iface | grep 'inet ' | awk '{print $2}')"
    echo "   MTU: $(ip link show $iface | grep -o "mtu [0-9]*" | cut -d' ' -f2)"
    
    # 显示WireGuard特定信息
    echo -e "\n2. WireGuard配置信息:"
    wg show "$iface" | sed 's/^/   /'
    
    # 显示监听端口
    listen_port=$(wg show "$iface" | grep "listening port" | awk '{print $3}')
    echo "   监听端口: $listen_port"
    
    # 显示对等端数量
    peer_count=$(wg show "$iface" | grep -c "peer:")
    echo "   对等端数量: $peer_count"
    
    # 显示路由映射状态
    local route_mapping=$(get_route_mapping "$iface")
    if [ -f "$route_mapping" ]; then
        mapping_count=$(jq 'length' "$route_mapping")
        echo -e "\n3. 下游设备映射状态:"
        echo "   映射数量: $mapping_count"
        if [ "$mapping_count" -gt 0 ]; then
            jq -r 'to_entries[] | "   \(.key) => \(.value)"' "$route_mapping"
        fi
    fi
    
    # 显示NAT规则状态
    echo -e "\n4. NAT规则状态:"
    snat_count=$(iptables -t nat -L POSTROUTING -n -v | grep -c "SNAT" || echo "0")
    dnat_count=$(iptables -t nat -L PREROUTING -n -v | grep -c "DNAT" || echo "0")
    echo "   SNAT规则数量: $snat_count"
    echo "   DNAT规则数量: $dnat_count"
    
    # 显示流量统计
    echo -e "\n5. 流量统计:"
    rx_bytes=$(ip -s link show $iface 2>/dev/null | awk '/RX:/{getline; print $1}' || echo "0")
    tx_bytes=$(ip -s link show $iface 2>/dev/null | awk '/TX:/{getline; print $1}' || echo "0")
    echo "   接收流量: $(numfmt --to=iec $rx_bytes 2>/dev/null || echo "未知")"
    echo "   发送流量: $(numfmt --to=iec $tx_bytes 2>/dev/null || echo "未知")"
    
    # 显示服务状态
    echo -e "\n6. 系统服务状态:"
    if systemctl is-active "wg-quick@$iface" >/dev/null 2>&1; then
        echo "   服务状态: 运行中"
        echo "   启动时间: $(systemctl show "wg-quick@$iface" --property=ActiveEnterTimestamp 2>/dev/null | cut -d= -f2 || echo "未知")"
    else
        echo "   服务状态: 未运行"
    fi
    
    echo -e "\n==================================="
}

restart_interface() {
    iface=$(select_interface)
    if [ $? -ne 0 ]; then
        return $?
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口" >&2
        return 1
    }
    
    # 检查接口配置文件是否存在
    if [ ! -f "$CONFIG_DIR/$iface.conf" ]; then
        echo "错误: 接口配置文件 $iface.conf 不存在" >&2
        return 1
    fi
    
    # 完全停止接口
    echo "正在停止接口 $iface..."
    systemctl stop "wg-quick@$iface" 2>/dev/null || true
    sleep 2
    
    # 确保接口设备被删除
    ip link delete "$iface" 2>/dev/null || true
    sleep 1
    
    # 检查配置文件格式
    echo "检查配置文件格式..."
    if ! wg-quick strip "$iface" >/dev/null 2>&1; then
        echo "错误: 配置文件格式有问题，请检查 $CONFIG_DIR/$iface.conf" >&2
        return 1
    fi
    
    # 启动接口
    echo "启动接口 $iface..."
    if start_wireguard_interface "$iface"; then
        echo "接口 $iface 已成功启动"
        log "接口 $iface 已成功重启"
    else
        echo "错误: 接口 $iface 启动失败" >&2
        echo "请检查配置文件: $CONFIG_DIR/$iface.conf" >&2
        log "接口 $iface 启动失败"
        return 1
    fi
    
    # 恢复NAT规则
    if [ -f "/usr/local/bin/restore-wg-snat.sh" ]; then
        echo "恢复NAT规则..."
        /usr/local/bin/restore-wg-snat.sh
    fi
    
    # 显示接口状态
    echo "接口状态:"
    wg show "$iface"
}

delete_interface() {
    iface=$(select_interface)
    if [ $? -ne 0 ]; then
        return $?
    fi
    
    [ -z "$iface" ] && {
        echo "错误: 未选择接口" >&2
        return 1
    }
    
    read -p "确认删除接口 $iface？(y/N) " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return
    
    # 清除该接口的所有下游设备映射
    local route_mapping=$(get_route_mapping "$iface")
    if [ -f "$route_mapping" ]; then
        jq -r 'keys[]' "$route_mapping" | while read -r dip; do
            public_ip=$(jq -r ".\"$dip\"" "$route_mapping")
            # 删除SNAT规则
            delete_snat_rule "$dip" "$public_ip"
            # 删除DNAT规则
            delete_dnat_rule "$public_ip" "$dip"
            sed -i "/^$public_ip$/d" "$USED_IP_FILE"
        done
        rm -f "$route_mapping"
    fi
    
    # 停止并禁用服务
    systemctl stop "wg-quick@$iface" 2>/dev/null || true
    systemctl disable "wg-quick@$iface" 2>/dev/null || true
    
    # 删除配置文件
    rm -f "$CONFIG_DIR/$iface.conf"
    rm -rf "$CLIENT_DIR/$iface"
    
    echo "接口 $iface 已删除"
    log "接口 $iface 已删除"
}

# ========================
# 清理和重载规则函数
# ========================
clean_and_reload_rules() {
    echo "正在清理和重载所有NAT规则..."
    log "开始清理和重载NAT规则"
    
    # 确认操作
    read -p "这将删除所有现有的SNAT/DNAT规则并重新加载。确定继续？(y/N): " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return
    
    echo "步骤1: 清理所有现有的NAT规则..."
    
    # 清理 iptables 规则
    echo "清理 iptables 规则..."
    iptables -t nat -F POSTROUTING 2>/dev/null || true
    iptables -t nat -F PREROUTING 2>/dev/null || true
    
    sleep 2
    
    echo "步骤2: 从映射文件重新加载所有规则..."
    local reloaded_count=0
    
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [ ! -f "$route_mapping" ] && continue
        
        iface=$(basename "$route_mapping" | sed 's/route_mappings_//; s/\.json//')
        echo "为接口 $iface 重新加载规则..."
        
        jq -r 'to_entries[] | "\(.key) \(.value)"' "$route_mapping" | while read -r dip pub; do
            if add_snat_rule "$dip" "$pub"; then
                echo "  [✓] 重新加载SNAT: $dip => $pub"
                ((reloaded_count++))
            else
                echo "  [!] SNAT规则已存在: $dip => $pub"
            fi
            
            if add_dnat_rule "$pub" "$dip"; then
                echo "  [✓] 重新加载DNAT: $pub => $dip"
                ((reloaded_count++))
            else
                echo "  [!] DNAT规则已存在: $pub => $dip"
            fi
        done
    done
    
    echo "步骤3: 保存防火墙规则..."
    save_iptables_rules
    
    echo "步骤4: 验证规则状态..."
    echo -e "\n当前 iptables SNAT 规则:"
    iptables -t nat -L POSTROUTING -n | grep SNAT || echo "  无SNAT规则"
    
    echo -e "\n当前 iptables DNAT 规则:"
    iptables -t nat -L PREROUTING -n | grep DNAT || echo "  无DNAT规则"
    
    echo -e "\n规则清理和重载完成！"
    echo "总共重新加载了 $reloaded_count 条规则"
    log "NAT规则清理和重载完成，重新加载了 $reloaded_count 条规则"
}

# ========================
# 防火墙管理菜单
# ========================
show_firewall_status() {
    echo -e "\n===== 防火墙状态 ====="
    echo "类型: $FIREWALL_TYPE"
    
    echo -e "\niptables NAT 规则:"
    iptables -t nat -L -n -v 2>/dev/null || echo "  无规则"
    
    echo -e "\n连接跟踪:"
    cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo "  不可用"
}

run_performance_test() {
    echo "正在执行性能测试..."
    
    # 简单的性能测试
    local start_time=$(date +%s%N)
    
    # 测试规则添加性能
    for i in {1..100}; do
        add_snat_rule "10.0.0.$i" "192.168.1.$i" 2>/dev/null
        add_dnat_rule "192.168.1.$i" "10.0.0.$i" 2>/dev/null
    done
    
    local end_time=$(date +%s%N)
    local duration=$(( (end_time - start_time) / 1000000 ))
    
    echo "性能测试完成:"
    echo "添加 200 条规则耗时: ${duration}ms"
    echo "平均每条规则: $((duration / 200))ms"
    
    # 清理测试规则
    for i in {1..100}; do
        delete_snat_rule "10.0.0.$i" "192.168.1.$i" 2>/dev/null
        delete_dnat_rule "192.168.1.$i" "10.0.0.$i" 2>/dev/null
    done
}

# ========================
# 完全卸载功能
# ========================
uninstall_all() {
    echo "正在完全卸载WireGuard Lite..."
    log "开始完全卸载"
    
    read -p "确定要完全卸载WireGuard Lite吗？这将删除所有配置和接口！(y/N): " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return
    
    echo "正在停止所有WireGuard接口..."
    # 停止所有WireGuard接口
    for iface_conf in "$CONFIG_DIR"/*.conf; do
        [ ! -f "$iface_conf" ] && continue
        iface=$(basename "$iface_conf" .conf)
        if [[ "$iface" == "wg-snat-restore" ]]; then
            continue
        fi
        
        echo "停止接口 $iface..."
        systemctl stop "wg-quick@$iface" 2>/dev/null || true
        systemctl disable "wg-quick@$iface" 2>/dev/null || true
        ip link delete "$iface" 2>/dev/null || true
    done
    
    echo "删除系统服务..."
    # 删除系统服务
    systemctl stop wg-snat-restore 2>/dev/null || true
    systemctl disable wg-snat-restore 2>/dev/null || true
    rm -f /etc/systemd/system/wg-snat-restore.service
    systemctl daemon-reload
    
    echo "删除定时任务..."
    # 删除定时任务
    crontab -l 2>/dev/null | grep -v "restore-wg-snat.sh" | crontab - 2>/dev/null || true
    
    echo "删除脚本文件..."
    # 删除脚本文件
    rm -f /usr/local/bin/restore-wg-snat.sh
    
    echo "清理iptables规则..."
    # 清理所有SNAT和DNAT规则
    for route_mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [ ! -f "$route_mapping" ] && continue
        
        jq -r 'to_entries[] | "\(.key) \(.value)"' "$route_mapping" | while read -r dip pub; do
            # 删除SNAT规则
            delete_snat_rule "$dip" "$pub"
            # 删除DNAT规则
            delete_dnat_rule "$pub" "$dip"
        done
    done
    
    # 保存清理后的iptables规则
    save_iptables_rules
    
    echo "删除配置文件..."
    # 删除所有配置文件
    rm -rf "$CONFIG_DIR"
    
    echo "删除日志文件..."
    # 删除日志文件
    rm -f "$LOG_FILE"
    
    echo "WireGuard Lite已完全卸载！"
    log "WireGuard Lite已完全卸载"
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
        echo "错误: 无法确定操作系统类型" >&2
        log "无法确定操作系统类型"
        exit 1
    fi

    # 更新包列表
    apt-get update >/dev/null 2>&1 || {
        echo "错误: 无法更新包列表" >&2
        log "更新包列表失败"
        exit 1
    }

    # 安装依赖包
    apt-get install -y --no-install-recommends \
        iptables iptables-persistent \
        sipcalc qrencode curl jq cron iputils-ping iftop irqbalance >/dev/null 2>&1
        
    # WireGuard 安装
    if [[ "$OS" == "debian" ]]; then
        if [[ "$VERSION" == "10" || "$VERSION" == "11" ]]; then
            echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" > /etc/apt/sources.list.d/backports.list
            apt-get update >/dev/null 2>&1
            apt-get install -y -t ${VERSION_CODENAME}-backports wireguard-tools >/dev/null 2>&1
        else
            apt-get install -y wireguard-tools >/dev/null 2>&1
        fi
    elif [[ "$OS" == "ubuntu" ]]; then
        apt-get install -y software-properties-common >/dev/null 2>&1
        add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
        apt-get update >/dev/null 2>&1
        apt-get install -y wireguard-tools >/dev/null 2>&1
    else
        echo "错误: 不支持的操作系统: $OS" >&2
        exit 1
    fi

    # 检查安装结果
    local missing=()
    for pkg in wireguard-tools iptables iptables-persistent sipcalc qrencode curl jq cron iftop irqbalance; do
        if ! dpkg -s "$pkg" >/dev/null 2>&1; then
            missing+=("$pkg")
        fi
    done
    
    if [ ${#missing[@]} -gt 0 ]; then
        echo "错误: 以下依赖安装失败: ${missing[*]}" >&2
        exit 1
    fi

    systemctl enable netfilter-persistent >/dev/null 2>&1
    systemctl start netfilter-persistent >/dev/null 2>&1
    systemctl enable cron >/dev/null 2>&1
    systemctl start cron >/dev/null 2>&1

    # 初始化系统优化
    detect_system_info
    detect_firewall_type
    optimize_for_multicore

    install_persistence
    
    echo "系统配置完成！"
    echo "CPU: ${CPU_CORES}核心, 防火墙: $FIREWALL_TYPE"
    log "依赖安装完成"
}

# ========================
# 主菜单
# ========================
main_menu() {
    while true; do
        echo -e "\n===== WireGuard 管理菜单 ====="
        echo "系统: $(nproc)核心, 防火墙: $FIREWALL_TYPE"
        echo "1. 安装依赖"
        echo "2. 创建WireGuard接口"
        echo "3. 添加路由型客户端"
        echo "4. 添加下游设备（SNAT+DNAT）"
        echo "5. 删除下游设备（SNAT+DNAT）"
        echo "6. 显示当前映射"
        echo "7. 显示接口状态"
        echo "8. 重启接口"
        echo "9. 删除接口"
        echo "10. 清理并重载所有NAT规则"
        echo "11. 显示当前规则状态"
        echo "12. 性能测试"
        echo "13. 完全卸载"
        echo "14. 退出"
        echo "=============================="
        
        read -p "请选择操作 (1-14): " choice
        
        case $choice in
            1) install_dependencies ;;
            2) create_interface ;;
            3) add_client ;;
            4) add_downstream ;;
            5) delete_downstream ;;
            6) show_mappings ;;
            7) show_interface_status ;;
            8) restart_interface ;;
            9) delete_interface ;;
            10) clean_and_reload_rules ;;
            11) show_firewall_status ;;
            12) run_performance_test ;;
            13) uninstall_all ;;
            14) echo "再见！"; exit 0 ;;
            *) echo "无效选择，请重新输入" >&2 ;;
        esac
    done
}

# ========================
# 脚本入口点
# ========================
if [ "$(id -u)" -ne 0 ]; then
    echo "错误: 需要root权限运行此脚本" >&2
    exit 1
fi

init_resources
main_menu