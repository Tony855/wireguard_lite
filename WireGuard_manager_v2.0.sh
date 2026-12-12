#!/bin/bash

# WireGuard 管理器 v2.0
# 修复版本：修复了安全漏洞、错误处理和性能问题
# 修复日期：2026年
# 修复内容：sysctl重定向、trap嵌套、stat兼容性、通配符处理

# 配置目录和默认设置
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
BACKUP_DIR="/var/backups/wireguard"
LOG_FILE="/var/log/wireguard-lite.log"
LOCK_FILE="/tmp/wireguard-manager.lock"

# 全局变量
SELECTED_INTERFACE=""
ORIGINAL_TRAPS=""

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# ========================
# 初始化函数
# ========================

# 获取系统信息
get_system_info() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        echo "$NAME $VERSION"
    elif type lsb_release >/dev/null 2>&1; then
        lsb_release -ds
    else
        uname -o
    fi
}

# ========================
# 通用功能函数
# ========================

# 检查root权限
check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "${RED}错误: 请使用sudo或root用户运行此脚本${NC}"
        exit 1
    fi
}

# 创建互斥锁
create_lock() {
    if [ -e "$LOCK_FILE" ]; then
        local lock_pid
        lock_pid=$(cat "$LOCK_FILE" 2>/dev/null)
        if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null; then
            echo -e "${RED}错误: 另一个WireGuard管理器实例正在运行 (PID: $lock_pid)${NC}"
            exit 1
        else
            # 锁文件存在但进程不存在，清理锁文件
            rm -f "$LOCK_FILE"
        fi
    fi
    echo $$ > "$LOCK_FILE"
    trap 'rm -f "$LOCK_FILE" 2>/dev/null' EXIT INT TERM
}

# 清理锁文件
cleanup_lock() {
    rm -f "$LOCK_FILE" 2>/dev/null
}

# 日志记录函数 - 改进：添加错误处理
log() {
    # 确保日志目录存在
    if [ ! -d "$(dirname "$LOG_FILE")" ]; then
        mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || return 1
    fi
    
    if ! echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE" 2>/dev/null; then
        # 如果无法写入系统日志目录，尝试用户目录
        LOG_FILE="$HOME/.wireguard-lite.log"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE" 2>/dev/null
    fi
}

# 输出信息函数
info() {
    echo -e "${BLUE}[信息]${NC} $1"
    log "信息: $1"
}

# 输出警告函数
warning() {
    echo -e "${YELLOW}[警告]${NC} $1"
    log "警告: $1"
}

# 输出错误函数
error() {
    echo -e "${RED}[错误]${NC} $1"
    log "错误: $1"
}

# 输出成功函数
success() {
    echo -e "${GREEN}[成功]${NC} $1"
    log "成功: $1"
}

# 验证接口名称
validate_interface_name() {
    local name="$1"
    if [[ ! "$name" =~ ^[a-zA-Z0-9_\-]+$ ]] || [[ ${#name} -gt 15 ]]; then
        error "接口名称只能包含字母、数字、下划线和连字符，且长度不超过15"
        return 1
    fi
    return 0
}

# 检查命令是否存在
check_command() {
    if ! command -v "$1" &> /dev/null; then
        error "命令 '$1' 未安装"
        return 1
    fi
    return 0
}

# 获取所有WireGuard接口
get_wg_interfaces() {
    local interfaces=()
    if [ -d "$CONFIG_DIR" ]; then
        for conf in "$CONFIG_DIR"/*.conf; do
            if [ -f "$conf" ]; then
                local ifname
                ifname=$(basename "$conf" .conf)
                if validate_interface_name "$ifname" 2>/dev/null; then
                    interfaces+=("$ifname")
                fi
            fi
        done
    fi
    echo "${interfaces[@]}"
}

# 选择接口
select_interface() {
    local interfaces=($(get_wg_interfaces))
    
    if [ ${#interfaces[@]} -eq 0 ]; then
        error "没有找到可用的WireGuard接口"
        return 1
    fi
    
    echo "可用的接口:"
    for i in "${!interfaces[@]}"; do
        echo "$((i+1)). ${interfaces[i]}"
    done
    
    read -p "请选择接口编号 (1-${#interfaces[@]}): " choice
    if [[ ! "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt ${#interfaces[@]} ]; then
        error "无效的选择"
        return 1
    fi
    
    SELECTED_INTERFACE="${interfaces[$((choice-1))]}"
    return 0
}

# 获取接口的子网配置
get_interface_subnet() {
    local interface="$1"
    
    # 验证接口名称
    if ! validate_interface_name "$interface"; then
        return 1
    fi
    
    if [ -f "$CONFIG_DIR/$interface.conf" ]; then
        # 使用更简单直接的方式提取子网 - 改进：添加错误处理
        local subnet_line
        subnet_line=$(grep -E "^Address[[:space:]]*=[[:space:]]*" "$CONFIG_DIR/$interface.conf" 2>/dev/null | head -1)
        if [ -n "$subnet_line" ]; then
            # 提取完整的地址（如 10.225.225.1/24）
            local full_address
            full_address=$(echo "$subnet_line" | awk -F'=' '{print $2}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
            # 提取IP部分（去掉CIDR后缀）
            echo "$full_address" | cut -d'/' -f1
        fi
    fi
}

# 获取接口的完整子网CIDR
get_interface_cidr() {
    local interface="$1"
    
    # 验证接口名称
    if ! validate_interface_name "$interface"; then
        return 1
    fi
    
    if [ -f "$CONFIG_DIR/$interface.conf" ]; then
        local subnet_line
        subnet_line=$(grep -E "^Address[[:space:]]*=[[:space:]]*" "$CONFIG_DIR/$interface.conf" 2>/dev/null | head -1)
        if [ -n "$subnet_line" ]; then
            # 提取完整的地址（如 10.225.225.1/24）
            echo "$subnet_line" | awk -F'=' '{print $2}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
        fi
    fi
}

# 检查接口状态
check_interface_status() {
    local interface="$1"
    ip link show "$interface" >/dev/null 2>&1
}

# 确认操作
confirm_action() {
    local message="$1"
    read -p "$message (y/N): " confirm
    [[ "$confirm" =~ ^[Yy]$ ]]
}

# 获取客户端数量
get_client_count() {
    local interface="$1"
    local count=0
    
    if [ -f "$CONFIG_DIR/$interface.conf" ]; then
        # 使用更可靠的方法计算 Peer 数量
        count=$(awk '/^\[Peer\]/ {count++} END {print count+0}' "$CONFIG_DIR/$interface.conf" 2>/dev/null)
    fi
    
    echo "${count:-0}"
}

# ========================
# 依赖安装函数
# ========================
install_dependencies() {
    info "正在安装依赖..."
    
    export DEBIAN_FRONTEND=noninteractive

    # 更新包列表
    if ! apt-get update >/dev/null 2>&1; then
        error "apt-get update 失败"
        return 1
    fi
    
    # 安装核心依赖
    info "安装核心软件包..."
    local packages=("wireguard-tools" "wireguard" "iptables" "iptables-persistent" "iftop" "qrencode" "curl" "iputils-ping")
    
    if ! apt-get install -y --install-recommends "${packages[@]}" >/dev/null 2>&1; then
        error "依赖安装失败"
        return 1
    fi

    # 检查关键命令
    for cmd in wg wg-quick qrencode iptables; do
        if ! check_command "$cmd"; then
            error "必需的命令 $cmd 安装失败"
            return 1
        fi
    done

    # 确保sysctl.conf存在
    if [ ! -f /etc/sysctl.conf ]; then
        touch /etc/sysctl.conf
        chmod 644 /etc/sysctl.conf
    fi

    # 配置sysctl参数
    info "配置系统参数..."
    local sysctl_conf=(
        "net.ipv4.ip_forward=1"
        "net.core.default_qdisc=fq"
        "net.ipv4.tcp_congestion_control=bbr"
    )
    
    for param in "${sysctl_conf[@]}"; do
        if ! grep -qxF "$param" /etc/sysctl.conf 2>/dev/null; then
            echo "$param" >> /etc/sysctl.conf
        fi
    done
    
    # 应用sysctl配置 - 修复：正确重定向输出
    if ! sysctl -p >/dev/null 2>&1; then
        warning "部分sysctl配置应用失败，但将继续执行"
    fi
    
    # 立即启用IP转发
    echo 1 > /proc/sys/net/ipv4/ip_forward
    
    success "系统配置完成！"
    
    # 显示安装的系统信息
    info "系统: $(get_system_info)"
    info "WireGuard版本: $(wg --version 2>/dev/null || echo '未知')"
    
    # 短暂延时后返回主菜单
    sleep 2
}

# ========================
# IP地址管理函数
# ========================

# 安全地收集已使用的IP地址
collect_used_ips() {
    local interface="$1"
    local temp_file="$2"
    
    if [ ! -f "$CONFIG_DIR/$interface.conf" ]; then
        return 0
    fi
    
    # 使用简单的方式提取IP地址
    grep -E "^AllowedIPs[[:space:]]*=[[:space:]]*" "$CONFIG_DIR/$interface.conf" 2>/dev/null | \
        awk -F'=' '{print $2}' | \
        sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | \
        cut -d'/' -f1 > "$temp_file" 2>/dev/null
}

# 分配IP地址 - 改进：添加完整实现
allocate_ip_address() {
    local interface="$1"
    local temp_file="/tmp/wg_used_ips_${interface}_$$"
    
    # 设置trap确保临时文件被清理
    trap 'rm -f "$temp_file" 2>/dev/null' EXIT INT TERM
    
    # 验证接口名称
    if ! validate_interface_name "$interface"; then
        rm -f "$temp_file" 2>/dev/null
        return 1
    fi
    
    # 获取子网信息
    local subnet_base
    subnet_base=$(get_interface_subnet "$interface")
    local cidr
    cidr=$(get_interface_cidr "$interface")
    
    if [ -z "$subnet_base" ] || [ -z "$cidr" ]; then
        error "无法获取接口 $interface 的子网配置"
        error "请检查配置文件 $CONFIG_DIR/$interface.conf 中的 Address 设置"
        rm -f "$temp_file" 2>/dev/null
        return 1
    fi
    
    # 提取网络地址（如 10.225.225）
    local network="${subnet_base%.*}"
    
    # 收集已使用的IP
    collect_used_ips "$interface" "$temp_file"
    
    # 使用shuf随机分配IP，避免顺序分配
    for i in $(seq 2 254 | shuf); do
        local candidate_ip="$network.$i"
        if [ ! -f "$temp_file" ] || ! grep -q "^$candidate_ip$" "$temp_file" 2>/dev/null; then
            rm -f "$temp_file" 2>/dev/null
            echo "$candidate_ip"
            return 0
        fi
    done
    
    rm -f "$temp_file" 2>/dev/null
    error "子网IP已耗尽"
    return 1
}

# 批量分配IP地址
allocate_multiple_ips() {
    local interface="$1"
    local count="$2"
    local ips=()
    local temp_file="/tmp/wg_used_ips_${interface}_$$"
    
    # 设置trap确保临时文件被清理
    trap 'rm -f "$temp_file" 2>/dev/null' EXIT INT TERM
    
    # 验证接口名称
    if ! validate_interface_name "$interface"; then
        rm -f "$temp_file" 2>/dev/null
        return 1
    fi
    
    # 获取子网信息
    local subnet_base
    subnet_base=$(get_interface_subnet "$interface")
    local cidr
    cidr=$(get_interface_cidr "$interface")
    
    if [ -z "$subnet_base" ] || [ -z "$cidr" ]; then
        error "无法获取接口 $interface 的子网配置"
        error "请检查配置文件 $CONFIG_DIR/$interface.conf 中的 Address 设置"
        rm -f "$temp_file" 2>/dev/null
        return 1
    fi
    
    local network="${subnet_base%.*}"
    
    # 收集已使用的IP
    collect_used_ips "$interface" "$temp_file"
    
    # 分配IP地址
    for ((i=1; i<=count; i++)); do
        local found=0
        for j in $(seq 2 254 | shuf); do
            local candidate_ip="$network.$j"
            # 检查IP是否已存在
            if [ ! -f "$temp_file" ] || ! grep -q "^$candidate_ip$" "$temp_file" 2>/dev/null; then
                ips+=("$candidate_ip")
                # 添加到临时文件避免重复分配
                echo "$candidate_ip" >> "$temp_file"
                found=1
                break
            fi
        done
        if [ $found -eq 0 ]; then
            rm -f "$temp_file" 2>/dev/null
            error "子网IP已耗尽"
            return 1
        fi
    done
    
    rm -f "$temp_file" 2>/dev/null
    echo "${ips[*]}"
    return 0
}

# 获取可用端口
get_available_port() {
    # 创建端口范围数组
    local ports=({51620..52000})
    local used_ports_file="/tmp/wg_used_ports_$$"
    
    # 设置trap确保临时文件被清理
    trap 'rm -f "$used_ports_file" 2>/dev/null' EXIT INT TERM
    
    # 收集已使用的端口
    ss -uln 2>/dev/null | awk '$4 ~ /:[0-9]+$/ {split($4, a, ":"); print a[2]}' | sort -u > "$used_ports_file" 2>/dev/null || true
    
    # 随机打乱端口数组
    for ((i=${#ports[@]}-1; i>0; i--)); do
        j=$((RANDOM % (i+1)))
        temp=${ports[i]}
        ports[i]=${ports[j]}
        ports[j]=$temp
    done
    
    # 检查每个端口是否可用
    for port in "${ports[@]}"; do
        if [ ! -f "$used_ports_file" ] || ! grep -q "^$port$" "$used_ports_file" 2>/dev/null; then
            rm -f "$used_ports_file" 2>/dev/null
            echo "$port"
            return 0
        fi
    done
    
    rm -f "$used_ports_file" 2>/dev/null
    error "未找到可用端口"
    return 1
}

# 获取服务器公网IPv4
get_server_public_ipv4() {
    # 尝试多个源获取公网IP
    local sources=(
        "https://api.ipify.org"
        "https://icanhazip.com"
        "https://ifconfig.me"
        "https://ident.me"
    )
    
    for source in "${sources[@]}"; do
        local ipv4_address
        if ipv4_address=$(curl -4 -s --connect-timeout 3 --max-time 5 "$source" 2>/dev/null); then
            if [[ $ipv4_address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                echo "$ipv4_address"
                return 0
            fi
        fi
        sleep 1
    done
    
    # 如果所有在线服务都失败，尝试从网络接口获取
    local ipv4_address
    ipv4_address=$(ip -4 addr show 2>/dev/null | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | grep -v '127.0.0.1' | head -n1)
    if [ -n "$ipv4_address" ]; then
        echo "$ipv4_address"
        return 0
    fi
    
    error "无法获取服务器的公网IPv4地址"
    return 1
}

# 验证子网格式
validate_subnet() {
    local subnet="$1"
    if [[ ! "$subnet" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then
        error "子网格式不正确，应为 CIDR 格式 (如: 10.0.0.0/24)"
        return 1
    fi
    
    # 验证CIDR前缀
    local prefix
    prefix=$(echo "$subnet" | cut -d'/' -f2)
    if [ "$prefix" -lt 8 ] || [ "$prefix" -gt 30 ]; then
        error "CIDR前缀应在8-30之间"
        return 1
    fi
    
    # 检查是否是有效的私有IP段
    local base_ip
    base_ip=$(echo "$subnet" | cut -d'/' -f1)
    local first_octet
    first_octet=$(echo "$base_ip" | cut -d'.' -f1)
    local second_octet
    second_octet=$(echo "$base_ip" | cut -d'.' -f2)
    
    if [[ "$first_octet" -eq 10 ]] || \
       { [[ "$first_octet" -eq 172 ]] && [[ "$second_octet" -ge 16 ]] && [[ "$second_octet" -le 31 ]]; } || \
       { [[ "$first_octet" -eq 192 ]] && [[ "$second_octet" -eq 168 ]]; }; then
        return 0
    else
        warning "建议使用私有IP段 (10.x.x.x, 172.16.x.x-172.31.x.x, 192.168.x.x)"
        if confirm_action "是否继续使用公网IP段?"; then
            return 0
        else
            return 1
        fi
    fi
}

# 获取下一个可用的客户端编号
get_next_client_number() {
    local interface="$1"
    local interface_client_dir="$CLIENT_DIR/$interface"
    mkdir -p "$interface_client_dir"
    
    # 从2开始编号
    local client_count=2
    
    # 查找已存在的最大编号（匹配数字格式的文件名）
    local existing_nums=()
    for conf_file in "$interface_client_dir"/*.conf; do
        if [ -f "$conf_file" ]; then
            local filename
            filename=$(basename "$conf_file" .conf)
            # 检查文件名是否为纯数字
            if [[ "$filename" =~ ^[0-9]+$ ]]; then
                existing_nums+=("$filename")
            fi
        fi
    done
    
    # 如果有已存在的数字文件名，找到最大的并递增
    if [ ${#existing_nums[@]} -gt 0 ]; then
        # 按数字排序
        IFS=$'\n' sorted_nums=($(sort -n <<<"${existing_nums[*]}"))
        unset IFS
        local max_num=${sorted_nums[-1]}
        client_count=$((max_num + 1))
    fi
    
    # 确保编号不小于2
    if [ $client_count -lt 2 ]; then
        client_count=2
    fi
    
    echo "$client_count"
}

# ========================
# 接口管理函数（完整版本）
# ========================

# 创建接口 - 完整实现
create_interface() {
    info "正在创建WireGuard接口..."

    # 获取接口名称
    read -p "请输入接口名称 (如: wg1, wg2): " interface_name
    if [ -z "$interface_name" ]; then
        error "接口名称不能为空"
        return 1
    fi
    
    # 验证接口名称
    if ! validate_interface_name "$interface_name"; then
        return 1
    fi

    if [ -f "$CONFIG_DIR/$interface_name.conf" ]; then
        error "接口 $interface_name 已存在"
        return 1
    fi

    # 检查接口是否已在系统上存在
    if ip link show "$interface_name" >/dev/null 2>&1; then
        error "网络接口 $interface_name 已存在"
        return 1
    fi

    # 获取子网配置
    read -p "请输入子网CIDR (如: 10.225.225.0/24): " subnet_cidr
    if [ -z "$subnet_cidr" ]; then
        subnet_cidr="10.225.225.0/24"
        info "使用默认子网: $subnet_cidr"
    else
        if ! validate_subnet "$subnet_cidr"; then
            return 1
        fi
    fi

    # 获取动态端口
    local port
    port=$(get_available_port) || return 1
    
    # 获取服务器IP
    local server_ipv4
    server_ipv4=$(get_server_public_ipv4) || { 
        # 如果自动获取失败，提示用户手动输入
        read -p "无法自动获取公网IP，请输入服务器公网IPv4地址: " server_ipv4
        if [ -z "$server_ipv4" ] || ! [[ "$server_ipv4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            error "无效的IP地址"
            return 1
        fi
    }

    # 默认使用服务器IP，可选输入域名
    read -p "请输入服务器域名（直接回车将使用服务器IP $server_ipv4）: " server_domain_input
    if [ -z "$server_domain_input" ]; then
        server_domain="$server_ipv4"
        info "使用服务器IP作为端点: $server_domain"
    else
        server_domain="$server_domain_input"
        # 验证域名格式（基本验证）
        if [[ ! "$server_domain" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
            warning "域名格式可能不正确，但将继续使用: $server_domain"
        fi
    fi

    local server_private
    server_private=$(wg genkey)
    local server_public
    server_public=$(echo "$server_private" | wg pubkey)

    # 获取外部接口用于NAT
    local ext_if
    ext_if=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
    [ -z "$ext_if" ] && { 
        error "未找到默认出口接口"
        return 1 
    }

    # 创建WireGuard配置目录并设置权限
    mkdir -p "$CONFIG_DIR"
    chmod 755 "$CONFIG_DIR"
    
    # 创建WireGuard配置
    cat > "$CONFIG_DIR/$interface_name.conf" <<EOF
[Interface]
Address = ${subnet_cidr%.*}.1/$(echo "$subnet_cidr" | cut -d'/' -f2)
PrivateKey = $server_private
ListenPort = $port
# Endpoint: $server_domain
# Subnet: $subnet_cidr
# Created: $(date '+%Y-%m-%d %H:%M:%S')

# IPv4 NAT规则
PostUp = iptables -t nat -A POSTROUTING -s $subnet_cidr -o $ext_if -j MASQUERADE
PostDown = iptables -t nat -D POSTROUTING -s $subnet_cidr -o $ext_if -j MASQUERADE
EOF

    # 设置权限
    chmod 600 "$CONFIG_DIR/$interface_name.conf"
    chown root:root "$CONFIG_DIR/$interface_name.conf"

    # 尝试加载内核模块
    modprobe wireguard 2>/dev/null || true
    
    # 启动WireGuard接口
    info "正在启动接口: $interface_name"
    
    if wg-quick up "$interface_name" 2>&1; then
        # 启用系统服务
        if systemctl enable "wg-quick@$interface_name" --now 2>/dev/null; then
            success "接口 $interface_name 创建并启动成功！"
        else
            warning "系统服务启用失败，但接口已启动"
        fi
        
        info "监听端口: $port"
        info "服务器公网IP: $server_ipv4"
        info "端点地址: $server_domain"
        info "IPv4子网: $subnet_cidr"
        info "客户端IP范围: ${subnet_cidr%.*}.2-254"
        
        # 显示接口状态
        echo -e "\n=== 接口状态 ==="
        if wg show "$interface_name" 2>/dev/null; then
            true
        else
            warning "无法显示接口详情"
        fi
    else
        error "接口启动失败"
        
        # 尝试使用备用方案
        if confirm_action "是否尝试使用备用方案启动接口?"; then
            warning "尝试备用方案启动接口..."
            
            # 使用wg命令手动配置
            if ip link add "$interface_name" type wireguard 2>/dev/null && \
               wg set "$interface_name" private-key <(echo "$server_private") listen-port "$port" 2>/dev/null && \
               ip address add "${subnet_cidr%.*}.1/$(echo "$subnet_cidr" | cut -d'/' -f2)" dev "$interface_name" 2>/dev/null && \
               ip link set "$interface_name" up 2>/dev/null; then
                
                # 配置NAT
                iptables -t nat -A POSTROUTING -s "$subnet_cidr" -o "$ext_if" -j MASQUERADE 2>/dev/null
                success "接口 $interface_name 已通过备用方案启动"
            else
                error "备用方案也失败，清理配置..."
                rm -f "$CONFIG_DIR/$interface_name.conf"
                return 1
            fi
        else
            # 清理配置文件
            rm -f "$CONFIG_DIR/$interface_name.conf"
            return 1
        fi
    fi
    
    # 短暂延时后返回主菜单
    sleep 2
}

# 添加客户端 - 完整实现
add_client() {
    info "正在添加新客户端..."
    
    # 选择接口
    if ! select_interface; then
        return 1
    fi
    local interface="$SELECTED_INTERFACE"
    
    if [ ! -f "$CONFIG_DIR/$interface.conf" ]; then
        error "接口 $interface 不存在"
        error "配置文件路径: $CONFIG_DIR/$interface.conf"
        return 1
    fi

    # 询问要创建多少个客户端
    read -p "请输入要创建的客户端数量 (默认: 1): " client_count_input
    local client_count=${client_count_input:-1}
    
    if ! [[ "$client_count" =~ ^[0-9]+$ ]] || [ "$client_count" -lt 1 ]; then
        error "客户端数量必须是大于0的数字"
        return 1
    fi
    
    # 添加上限限制
    if [ "$client_count" -gt 100 ]; then
        error "单次最多只能创建100个客户端"
        return 1
    fi
    
    # 检查是否有足够的IP地址
    local available_ips=253
    local existing_clients=0
    
    # 使用改进的方法获取现有客户端数量
    existing_clients=$(get_client_count "$interface")
    
    local remaining_ips=$((available_ips - existing_clients))
    
    if [ "$client_count" -gt "$remaining_ips" ]; then
        error "请求创建 $client_count 个客户端，但只剩下 $remaining_ips 个可用IP地址"
        return 1
    fi

    # 获取起始客户端编号
    local start_number
    start_number=$(get_next_client_number "$interface")
    
    # 分配所有客户端IP
    info "正在为 $client_count 个客户端分配IP地址..."
    local client_ips_result
    client_ips_result=$(allocate_multiple_ips "$interface" "$client_count")
    if [ $? -ne 0 ]; then
        error "分配客户端IP失败: $client_ips_result"
        return 1
    fi
    
    # 将结果转换为数组
    IFS=' ' read -ra client_ips <<< "$client_ips_result"

    # 获取服务器信息
    local listen_port
    listen_port=$(grep "ListenPort" "$CONFIG_DIR/$interface.conf" | awk '{print $3}')
    local server_private_key
    server_private_key=$(grep 'PrivateKey' "$CONFIG_DIR/$interface.conf" | awk '{print $3}')
    local server_pubkey
    server_pubkey=$(echo "$server_private_key" | wg pubkey)
    local server_domain
    server_domain=$(grep "Endpoint" "$CONFIG_DIR/$interface.conf" | awk '{print $3}')
    local subnet_cidr
    subnet_cidr=$(get_interface_cidr "$interface")
    
    if [ -z "$subnet_cidr" ]; then
        error "无法获取子网CIDR，请检查配置文件格式"
        return 1
    fi
    
    # 清理服务器域名（去除注释）
    server_domain=$(echo "$server_domain" | sed 's/^#//g')
    
    if [ -z "$server_domain" ] || [[ "$server_domain" == "#"* ]]; then
        info "使用服务器IP作为端点"
        server_domain=$(get_server_public_ipv4) || { 
            error "无法获取服务器IP"
            return 1 
        }
    fi

    local interface_client_dir="$CLIENT_DIR/$interface"
    mkdir -p "$interface_client_dir"
    chmod 755 "$interface_client_dir"
    
    info "正在创建 $client_count 个客户端..."
    
    # 批量创建客户端
    for ((i=0; i<client_count; i++)); do
        local client_number=$((start_number + i))
        local client_name="$client_number"
        local client_ipv4="${client_ips[i]}"
        
        # 生成客户端密钥
        local client_private
        client_private=$(wg genkey)
        local client_public
        client_public=$(echo "$client_private" | wg pubkey)
        local client_preshared
        client_preshared=$(wg genpsk)

        # 添加Peer配置到服务器
        cat >> "$CONFIG_DIR/$interface.conf" <<EOF

[Peer]
# $client_name
PublicKey = $client_public
PresharedKey = $client_preshared
AllowedIPs = $client_ipv4/32
EOF

        # 生成客户端配置文件
        local client_file="$interface_client_dir/$client_name.conf"
        cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_ipv4/$(echo "$subnet_cidr" | cut -d'/' -f2)
DNS = 8.8.8.8, 1.1.1.1

[Peer]
PublicKey = $server_pubkey
PresharedKey = $client_preshared
Endpoint = $server_domain:$listen_port
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

        chmod 600 "$client_file"
        
        # 生成二维码
        if command -v qrencode &> /dev/null; then
            if qrencode -o "${client_file}.png" < "$client_file" 2>/dev/null; then
                info "客户端 $client_name 二维码已生成"
            else
                warning "客户端 $client_name 二维码生成失败"
            fi
        fi
        
        success "客户端 $client_name 创建成功 - IP: $client_ipv4"
    done

    # 重新加载配置
    if wg syncconf "$interface" <(wg-quick strip "$interface") 2>/dev/null; then
        success "接口配置已重新加载"
    else
        warning "配置重新加载失败，但客户端已添加"
    fi

    echo -e "\n=== 批量创建完成 ==="
    success "成功创建 $client_count 个客户端"
    info "接口: $interface"
    info "起始客户端编号: $start_number"
    info "结束客户端编号: $((start_number + client_count - 1))"
    info "客户端配置文件目录: $interface_client_dir"
    info "端点地址: $server_domain:$listen_port"
    info "子网: $subnet_cidr"
    
    # 显示创建的客户端列表
    echo -e "\n=== 创建的客户端列表 ==="
    for ((i=0; i<client_count; i++)); do
        local client_number=$((start_number + i))
        local client_ipv4="${client_ips[i]}"
        echo "客户端 $client_number - IP: $client_ipv4"
    done
    
    # 短暂延时后返回主菜单
    sleep 3
}

# 删除客户端 - 完整实现
delete_client() {
    info "正在删除客户端..."
    
    # 选择接口
    if ! select_interface; then
        return 1
    fi
    local interface="$SELECTED_INTERFACE"
    
    if [ ! -f "$CONFIG_DIR/$interface.conf" ]; then
        error "接口 $interface 不存在"
        return 1
    fi

    local interface_client_dir="$CLIENT_DIR/$interface"
    if [ ! -d "$interface_client_dir" ]; then
        error "该接口没有客户端"
        return 1
    fi

    # 列出客户端
    local clients=()
    while IFS= read -r -d '' client; do
        clients+=("$(basename "$client" .conf)")
    done < <(find "$interface_client_dir" -name "*.conf" -type f -print0 2>/dev/null)
    
    if [ ${#clients[@]} -eq 0 ]; then
        error "该接口没有客户端"
        return 1
    fi

    echo "可用的客户端:"
    for i in "${!clients[@]}"; do
        echo "$((i+1)). ${clients[i]}"
    done

    read -p "输入要删除的客户端编号 (输入多个编号用空格分隔，或输入 'all' 删除所有): " client_choice_input
    
    if [ "$client_choice_input" = "all" ]; then
        # 删除所有客户端
        if ! confirm_action "确定要删除接口 $interface 的所有客户端吗"; then
            info "操作已取消"
            return 0
        fi
        
        # 从服务器配置中移除所有Peer
        sed -i '/^\[Peer\]/,/^AllowedIPs/d' "$CONFIG_DIR/$interface.conf"
        
        # 删除所有客户端文件
        rm -f "$interface_client_dir"/*.conf
        rm -f "$interface_client_dir"/*.png
        
        success "已删除接口 $interface 的所有客户端"
    else
        # 删除选定的客户端
        IFS=' ' read -ra client_choices <<< "$client_choice_input"
        
        for client_choice in "${client_choices[@]}"; do
            if [[ ! "$client_choice" =~ ^[0-9]+$ ]] || [ "$client_choice" -lt 1 ] || [ "$client_choice" -gt ${#clients[@]} ]; then
                warning "无效的选择 '$client_choice'，跳过"
                continue
            fi

            local client_name="${clients[$((client_choice-1))]}"
            local client_file="$interface_client_dir/$client_name.conf"

            # 从服务器配置中移除Peer
            sed -i "/# $client_name$/,/AllowedIPs/d" "$CONFIG_DIR/$interface.conf"
            
            # 删除客户端文件
            rm -f "$client_file" "${client_file}.png"
            
            success "客户端 $client_name 已从接口 $interface 删除"
        done
    fi
    
    # 重新加载配置
    if wg syncconf "$interface" <(wg-quick strip "$interface") 2>/dev/null; then
        info "接口配置已更新"
    fi
    
    # 短暂延时后返回主菜单
    sleep 2
}

# 重启接口的占位函数
restart_interface() {
    if ! select_interface; then
        return 1
    fi
    
    info "重启接口: $SELECTED_INTERFACE"
    
    if check_interface_status "$SELECTED_INTERFACE"; then
        wg-quick down "$SELECTED_INTERFACE" >/dev/null 2>&1
        sleep 1
        if wg-quick up "$SELECTED_INTERFACE" >/dev/null 2>&1; then
            success "接口 $SELECTED_INTERFACE 已重启"
        else
            error "接口 $SELECTED_INTERFACE 重启失败"
            return 1
        fi
    else
        error "接口 $SELECTED_INTERFACE 未运行"
        return 1
    fi
    
    sleep 2
}

# 删除接口的占位函数
delete_interface() {
    if ! select_interface; then
        return 1
    fi
    
    warning "此操作将删除接口: $SELECTED_INTERFACE"
    if confirm_action "确定要删除此接口吗"; then
        if check_interface_status "$SELECTED_INTERFACE"; then
            wg-quick down "$SELECTED_INTERFACE" >/dev/null 2>&1
        fi
        rm -f "$CONFIG_DIR/$SELECTED_INTERFACE.conf"
        success "接口已删除"
    else
        info "删除操作已取消"
    fi
    
    sleep 2
}

# ========================
# 备份和恢复函数
# ========================

show_interface_status() {
    local interfaces=($(get_wg_interfaces))
    
    if [ ${#interfaces[@]} -eq 0 ]; then
        warning "没有找到可用的WireGuard接口"
        sleep 2
        return
    fi
    
    echo "======================================"
    echo "        WireGuard 接口状态"
    echo "======================================"
    
    for interface in "${interfaces[@]}"; do
        if check_interface_status "$interface"; then
            echo -e "${GREEN}[运行中]${NC} $interface"
            local client_count
            client_count=$(get_client_count "$interface")
            echo "  客户端数量: $client_count"
        else
            echo -e "${YELLOW}[未运行]${NC} $interface"
        fi
    done
    
    echo "======================================"
    sleep 2
}

create_backup() {
    if [ ! -d "$CONFIG_DIR" ] || [ -z "$(ls -A "$CONFIG_DIR")" ]; then
        warning "没有WireGuard配置需要备份"
        sleep 2
        return
    fi
    
    info "正在创建备份..."
    
    local backup_name="wireguard_backup_$(date '+%Y%m%d_%H%M%S').tar.gz"
    local backup_path="$BACKUP_DIR/$backup_name"
    
    if tar -czf "$backup_path" -C /etc wireguard 2>/dev/null; then
        success "备份已创建: $backup_name"
        info "备份路径: $backup_path"
    else
        error "备份创建失败"
        return 1
    fi
    
    sleep 2
}

list_backups() {
    if [ ! -d "$BACKUP_DIR" ] || [ -z "$(ls -A "$BACKUP_DIR" 2>/dev/null)" ]; then
        warning "没有找到备份文件"
        sleep 2
        return
    fi
    
    echo "======================================"
    echo "        可用的备份文件"
    echo "======================================"
    
    local count=1
    for backup in "$BACKUP_DIR"/*.tar.gz; do
        if [ -f "$backup" ]; then
            local size
            size=$(du -h "$backup" | cut -f1)
            local mtime
            mtime=$(stat -f %Sm -t "%Y-%m-%d %H:%M:%S" "$backup" 2>/dev/null || \
                    stat -c %y "$backup" 2>/dev/null | cut -d' ' -f1-2)
            echo "$count. $(basename "$backup") - 大小: $size - 时间: $mtime"
            ((count++))
        fi
    done
    
    echo "======================================"
    sleep 2
}

restore_backup() {
    if [ ! -d "$BACKUP_DIR" ] || [ -z "$(ls -A "$BACKUP_DIR" 2>/dev/null)" ]; then
        warning "没有找到备份文件可恢复"
        sleep 2
        return
    fi
    
    list_backups
    
    read -p "请输入备份编号进行恢复: " backup_num
    
    # 获取备份文件路径
    local backup_files=()
    while IFS= read -r -d '' file; do
        backup_files+=("$file")
    done < <(find "$BACKUP_DIR" -type f -name "*.tar.gz" -print0 | sort -zr)
    
    if [ "$backup_num" -lt 1 ] || [ "$backup_num" -gt "${#backup_files[@]}" ]; then
        error "无效的备份编号"
        return 1
    fi
    
    local selected_backup="${backup_files[$((backup_num-1))]}"
    info "选择的备份文件: $(basename "$selected_backup")"
    
    # 确认恢复操作
    if ! confirm_action "此操作将覆盖现有配置。确定要继续吗"; then
        info "恢复操作已取消"
        return 0
    fi
    
    # 停止所有WireGuard服务
    local interfaces=($(get_wg_interfaces))
    for interface in "${interfaces[@]}"; do
        if check_interface_status "$interface"; then
            info "停止接口: $interface"
            wg-quick down "$interface" >/dev/null 2>&1
            systemctl disable "wg-quick@$interface" >/dev/null 2>&1
        fi
    done
    
    # 备份当前配置（防止恢复失败）
    local temp_backup="/tmp/wireguard-temp-backup-$$.tar.gz"
    if [ -d "$CONFIG_DIR" ] && [ "$(ls -A "$CONFIG_DIR")" ]; then
        if tar -czf "$temp_backup" -C /etc wireguard 2>/dev/null; then
            info "当前配置已备份到: $temp_backup"
        else
            warning "当前配置备份失败"
        fi
    fi
    
    # 删除现有配置
    rm -rf "${CONFIG_DIR:?}"/*
    rm -rf "${CLIENT_DIR:?}"/*
    
    # 恢复备份
    info "正在恢复配置..."
    if tar -xzf "$selected_backup" -C / 2>/dev/null; then
        # 重新设置权限
        chmod 755 "$CONFIG_DIR" 2>/dev/null || true
        find "$CONFIG_DIR" -type f -name "*.conf" -exec chmod 600 {} \; 2>/dev/null || true
        
        success "配置恢复成功"
        
        # 重新启动WireGuard服务
        local restored_interfaces=($(get_wg_interfaces))
        for interface in "${restored_interfaces[@]}"; do
            info "启动接口: $interface"
            systemctl enable "wg-quick@$interface" >/dev/null 2>&1
            if wg-quick up "$interface" >/dev/null 2>&1; then
                info "接口 $interface 启动成功"
            else
                warning "接口 $interface 启动失败"
            fi
        done
        
        # 删除临时备份
        rm -f "$temp_backup"
        
        success "恢复完成"
        info "恢复的接口: ${restored_interfaces[*]:-无}"
    else
        error "恢复失败，尝试回滚..."
        
        # 回滚到之前的配置
        if [ -f "$temp_backup" ]; then
            rm -rf "${CONFIG_DIR:?}"/*
            rm -rf "${CLIENT_DIR:?}"/*
            tar -xzf "$temp_backup" -C / 2>/dev/null
            
            local original_interfaces=($(get_wg_interfaces))
            for interface in "${original_interfaces[@]}"; do
                systemctl enable "wg-quick@$interface" >/dev/null 2>&1
                wg-quick up "$interface" >/dev/null 2>&1
            done
            
            rm -f "$temp_backup"
            info "已回滚到恢复前的状态"
        else
            error "回滚失败，配置可能已损坏"
        fi
        
        return 1
    fi
    
    # 短暂延时后返回主菜单
    sleep 2
}

cleanup_old_backups() {
    info "正在清理旧备份..."
    
    if [ ! -d "$BACKUP_DIR" ]; then
        info "备份目录不存在，无需清理"
        return 0
    fi
    
    read -p "保留最近多少天的备份? (默认: 30): " keep_days
    keep_days=${keep_days:-30}
    
    if ! [[ "$keep_days" =~ ^[0-9]+$ ]] || [ "$keep_days" -lt 1 ]; then
        error "请输入有效的天数"
        return 1
    fi
    
    local deleted_count=0
    local current_time
    current_time=$(date +%s)
    local cutoff_time=$((current_time - keep_days * 24 * 60 * 60))
    
    for backup in "$BACKUP_DIR"/*.tar.gz; do
        if [ -f "$backup" ]; then
            local file_time
            # 修复：使用兼容的方式获取文件修改时间
            file_time=$(stat -f %m "$backup" 2>/dev/null || stat -c %Y "$backup" 2>/dev/null)
            
            if [ -n "$file_time" ] && [ "$file_time" -lt "$cutoff_time" ]; then
                if rm -f "$backup"; then
                    info "删除: $(basename "$backup")"
                    ((deleted_count++))
                else
                    warning "删除失败: $(basename "$backup")"
                fi
            fi
        fi
    done
    
    success "已删除 $deleted_count 个超过 $keep_days 天的备份文件"
    
    # 短暂延时后返回主菜单
    sleep 2
}

# ========================
# 完全卸载功能
# ========================

complete_uninstall() {
    echo "======================================"
    echo "        WireGuard 完全卸载"
    echo "======================================"
    warning "警告: 此操作将永久删除所有WireGuard配置和数据！"
    echo
    
    # 确认卸载
    read -p "确定要完全卸载WireGuard吗? 此操作不可逆! (输入 'YES' 确认): " confirm
    if [ "$confirm" != "YES" ]; then
        info "卸载操作已取消"
        return 0
    fi
    
    info "开始完全卸载..."
    
    # 1. 停止所有WireGuard服务
    info "步骤 1/6: 停止所有WireGuard服务..."
    local interfaces=($(get_wg_interfaces))
    for interface in "${interfaces[@]}"; do
        if check_interface_status "$interface"; then
            info "停止接口: $interface"
            wg-quick down "$interface" >/dev/null 2>&1
            systemctl disable "wg-quick@$interface" >/dev/null 2>&1
        fi
    done
    
    # 2. 删除系统服务 - 修复：更安全的通配符处理
    info "步骤 2/6: 删除系统服务..."
    if systemctl list-units --all "wg-quick@*" >/dev/null 2>&1; then
        systemctl stop "wg-quick@*" >/dev/null 2>&1
        systemctl disable "wg-quick@*" >/dev/null 2>&1
    fi
    
    # 3. 删除配置文件
    info "步骤 3/6: 删除配置文件..."
    rm -rf "${CONFIG_DIR:?}" 2>/dev/null || true
    rm -rf "${CLIENT_DIR:?}" 2>/dev/null || true
    
    # 4. 删除备份文件
    info "步骤 4/6: 删除备份文件..."
    rm -rf "${BACKUP_DIR:?}" 2>/dev/null || true
    
    # 5. 删除日志文件
    info "步骤 5/6: 删除日志文件..."
    rm -f "$LOG_FILE" 2>/dev/null || true
    
    # 6. 可选: 卸载软件包
    if confirm_action "是否要卸载WireGuard软件包"; then
        info "步骤 6/6: 卸载软件包..."
        apt-get remove --purge -y wireguard-tools iptables-persistent qrencode >/dev/null 2>&1
        apt-get autoremove -y >/dev/null 2>&1
        success "软件包已卸载"
    else
        info "步骤 6/6: 跳过软件包卸载"
    fi
    
    # 清理iptables规则
    info "清理iptables规则..."
    # 清理可能残留的规则
    iptables-save 2>/dev/null | grep -v "WireGuard\|wg" | iptables-restore 2>/dev/null || true
    
    # 清理临时文件
    info "清理临时文件..."
    rm -f /tmp/wg_used_ips_* /tmp/wg_used_ports_* 2>/dev/null
    
    echo "======================================"
    success "完全卸载完成"
    info "所有WireGuard配置和数据已被删除"
    
    # 清理锁文件
    cleanup_lock
    
    # 短暂延时后退出程序
    sleep 3
    exit 0
}

# ========================
# 主菜单和初始化
# ========================

# 主菜单
main_menu() {
    while true; do
        clear
        echo "======================================"
        echo "       WireGuard 管理器 v2.0"        
        echo "======================================"      
        echo "修复版本: 安全性、稳定性和性能改进"
        echo "系统: $(get_system_info)"
        echo "======================================"
        echo "1.  安装依赖        7.  显示接口状态"
        echo "2.  创建接口        8.  创建备份"
        echo "3.  添加客户端      9.  恢复备份"
        echo "4.  删除客户端      10. 列出备份"
        echo "5.  重启接口        11. 清理旧备份"
        echo "6.  删除接口        12. 完全卸载"
        echo "0.  退出"
        echo "======================================"
        
        read -p "请选择操作 (0-12): " choice
        
        case $choice in
            1) install_dependencies ;;
            2) create_interface ;;
            3) add_client ;;
            4) delete_client ;;
            5) restart_interface ;;
            6) delete_interface ;;
            7) show_interface_status ;;
            8) create_backup ;;
            9) restore_backup ;;
            10) list_backups ;;
            11) cleanup_old_backups ;;
            12) complete_uninstall ;;
            0) 
                echo
                info "再见！"
                cleanup_lock
                break 
                ;;
            *) 
                error "无效选项，请输入 0-12 之间的数字"
                sleep 1
                ;;
        esac

        if [ $? -ne 0 ]; then
            warning "操作执行过程中出现错误"
        fi
        
        if [ "$choice" != "0" ]; then
            echo
            read -p "按回车键返回主菜单..." dummy
        fi
    done
}

# 初始化
initialize() {
    # 检查root权限
    check_root
    
    # 创建锁
    create_lock
    
    # 创建必要的目录
    mkdir -p "$CLIENT_DIR"
    mkdir -p "$BACKUP_DIR"
    
    # 创建日志文件
    touch "$LOG_FILE" 2>/dev/null || LOG_FILE="$HOME/.wireguard-lite.log"
    chmod 600 "$LOG_FILE" 2>/dev/null || true
    
    # 设置正确的权限
    if [ -d "$CONFIG_DIR" ]; then
        chmod 755 "$CONFIG_DIR"
    fi
    
    # 显示欢迎信息
    clear
    echo "======================================"
    echo "    WireGuard 管理器 v2.0"
    echo "======================================"
    info "系统: $(get_system_info)"
    info "日志文件: $LOG_FILE"
    info "配置目录: $CONFIG_DIR"
    info "开始时间: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "======================================"
    sleep 2
}

# 主程序
main() {
    # 设置信号处理
    trap 'cleanup_lock; exit 1' INT TERM
    
    # 初始化
    initialize
    
    # 显示主菜单
    main_menu
    
    # 清理退出
    cleanup_lock
    exit 0
}

# 运行主程序
main "$@"