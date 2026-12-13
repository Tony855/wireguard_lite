#!/bin/bash

# 定义配置目录和IP池文件
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
FIXED_IFACE="wg1"  # 固定接口名称
SUBNET="10.222.222.0/24"  # 固定子网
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

backup_config() {
    cp "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.conf.bak" 2>/dev/null && \
    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf.bak"
}

# ========================
# 依赖安装函数
# ========================
install_dependencies() {
    echo "正在安装依赖和配置系统..."
    log "开始安装依赖"
    export DEBIAN_FRONTEND=noninteractive

    # 添加WireGuard官方PPA
    if ! grep -q "wireguard/wireguard" /etc/apt/sources.list.d/*; then
        add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
        apt-get update >/dev/null 2>&1
    fi

    # 安装核心依赖
    if ! apt-get install -y --install-recommends wireguard-tools iptables iptables-persistent sipcalc qrencode curl iftop python3; then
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
    
    # 配置sysctl参数
    sysctl_conf=("net.ipv4.ip_forward=1" "net.core.default_qdisc=fq" "net.ipv4.tcp_congestion_control=bbr")
    for param in "${sysctl_conf[@]}"; do
        grep -qxF "$param" /etc/sysctl.conf || echo "$param" >> /etc/sysctl.conf
    done
    
    if ! sysctl -p >/dev/null 2>&1; then
        echo "警告: sysctl加载失败"
        log "sysctl加载失败"
    fi
    
    echo "系统配置完成！"
    log "依赖安装完成"
}

# ========================
# IP池管理功能
# ========================
init_ip_pool() {
    if [ ! -f "$PUBLIC_IP_FILE" ]; then
        echo "错误: 公网IP池文件不存在！"
        echo "请先创建 $PUBLIC_IP_FILE"
        echo "文件格式：每行一个公网IP地址"
        log "公网IP池文件不存在"
        exit 1
    fi
    touch "$USED_IP_FILE" 2>/dev/null || :
}

get_available_public_ip() {
    while read -r ip; do
        if ! grep -qxF "$ip" "$USED_IP_FILE"; then
            echo "$ip"
            return 0
        fi
    done < "$PUBLIC_IP_FILE"
    
    echo "错误: 所有公网IP已分配完毕"
    log "公网IP已耗尽"
    return 1
}

mark_ip_used() {
    echo "$1" >> "$USED_IP_FILE"
}

rollback_ip_allocation() {
    sed -i "/^$1$/d" "$USED_IP_FILE" 2>/dev/null
}

# ========================
# 核心功能
# ========================
generate_client_ip() {
    local subnet="${SUBNET%%,*}" network_info network broadcast candidate_ip
    local config="$CONFIG_DIR/$FIXED_IFACE.conf"
    network_info=$(sipcalc "$subnet" 2>/dev/null)
    network=$(awk '/Network address/ {print $4; exit}' <<< "$network_info")
    broadcast=$(awk '/Broadcast address/ {print $4; exit}' <<< "$network_info")
    [[ -n "$network" && -n "$broadcast" ]] || {
        echo "错误: 无法解析 WireGuard 子网 $subnet"
        return 1
    }

    for i in $(seq 2 254); do
        candidate_ip="${network%.*}.$i"
        [[ "$candidate_ip" == "$broadcast" ]] && continue
        if ! python3 - "$candidate_ip" "$config" <<'PY'
import ipaddress, re, sys
address = ipaddress.ip_address(sys.argv[1])
try:
    lines = open(sys.argv[2], encoding="utf-8").read().splitlines()
except OSError:
    sys.exit(1)
for line in lines:
    match = re.match(r"^\s*AllowedIPs\s*=\s*(.*)$", line, re.IGNORECASE)
    if not match:
        continue
    for value in match.group(1).split(","):
        try:
            if address in ipaddress.ip_network(value.strip(), strict=False):
                sys.exit(0)
        except ValueError:
            continue
sys.exit(1)
PY
        then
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
    echo "正在创建WireGuard接口..."
    log "开始创建接口"

    # Check before allocating an address so an existing interface's metadata
    # and IP-pool reservation can never be overwritten by a failed create.
    if [ -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]; then
        echo "错误: 接口 $FIXED_IFACE 已存在"
        log "接口已存在"
        return 1
    fi

    init_ip_pool
    public_ip=$(get_available_public_ip) || { echo "$public_ip"; return 1; }
    mark_ip_used "$public_ip"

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

    # Persist the selected public IP only after all preflight checks pass.
    echo "$public_ip" > "$CONFIG_DIR/${FIXED_IFACE}_public_ip"

    server_private=$(wg genkey)
    server_public=$(echo "$server_private" | wg pubkey)

    cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<EOF
[Interface]
Address = ${SUBNET%.*}.1/24
PrivateKey = $server_private
ListenPort = $port

# 持久化 NAT 规则（防止重启丢失）
PreUp = iptables -t nat -A POSTROUTING -s $SUBNET -o $ext_if -j SNAT --to-source $public_ip
PreDown = iptables -t nat -D POSTROUTING -s $SUBNET -o $ext_if -j SNAT --to-source $public_ip
EOF

    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf"

    if systemctl enable --now "wg-quick@$FIXED_IFACE" &>/dev/null; then
        echo "接口 $FIXED_IFACE 创建成功！"
        echo "分配公网IP: $public_ip"
        echo "内网子网: $SUBNET"
        log "接口创建成功"
    else
        rollback_ip_allocation "$public_ip"
        rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/${FIXED_IFACE}_public_ip"
        echo "错误: 服务启动失败"
        log "接口启动失败"
        return 1
    fi
}

add_client() {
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
    [[ "$client_name" =~ [/\\] ]] && { 
        echo "错误: 名称含非法字符"
        log "非法客户端名称"
        return 1 
    }

    client_ip=$(generate_client_ip "$SUBNET" "$FIXED_IFACE") || { 
        echo "$client_ip"
        return 1 
    }

    local lan_cidr=""
    read -r -p "如该客户端为 RouterOS，可输入其后方 LAN 网段 CIDR（例如 192.168.10.0/24；普通客户端留空）: " lan_cidr
    if [[ -n "$lan_cidr" ]]; then
        valid_ipv4_cidr "$lan_cidr" || { echo "错误: LAN 网段 CIDR 无效"; return 1; }
        if cidr_overlaps_existing_peers "$lan_cidr" "$CONFIG_DIR/$FIXED_IFACE.conf"; then
            echo "错误: LAN 网段与现有 Peer AllowedIPs 重叠"; return 1
        fi
        if [[ "$lan_cidr" == "$SUBNET" || "$lan_cidr" == "$client_ip/32" ]]; then
            echo "错误: LAN 网段不能与 WireGuard 隧道地址段重叠"; return 1
        fi
    fi
    
    client_private=$(wg genkey)
    client_public=$(echo "$client_private" | wg pubkey)
    client_preshared=$(wg genpsk)

    # 备份当前配置
    backup_config

    # 添加Peer配置
    tmp_conf=$(mktemp /tmp/wg_conf.XXXXXX)
    chmod 600 "$tmp_conf"
    trap "rm -f '$tmp_conf'" EXIT

    grep -v '^$' "$CONFIG_DIR/$FIXED_IFACE.conf" > "$tmp_conf"
    cat >> "$tmp_conf" <<EOF

[Peer]
# $client_name
$( [[ -n "$lan_cidr" ]] && printf '# WGROUTER-LAN-CIDR=%s\n' "$lan_cidr" )
PublicKey = $client_public
PresharedKey = $client_preshared
AllowedIPs = $client_ip/32$( [[ -n "$lan_cidr" ]] && printf ', %s' "$lan_cidr" )
EOF

    # 保存配置
    chmod 600 "$tmp_conf"
    mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf"

    # 生成客户端配置
    mkdir -p "$CLIENT_DIR/$FIXED_IFACE"
    client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    
    read -p "输入客户端DNS服务器（默认 8.8.8.8,9.9.9.9）: " client_dns
    client_dns=${client_dns:-"8.8.8.8,9.9.9.9"}

    cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_ip/24
DNS = $client_dns

[Peer]
PublicKey = $(grep 'PrivateKey' "$CONFIG_DIR/$FIXED_IFACE.conf" | awk '{print $3}' | wg pubkey)
PresharedKey = $client_preshared
Endpoint = ${public_ip}:$(grep ListenPort "$CONFIG_DIR/$FIXED_IFACE.conf" | awk '{print $3}')
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 15
EOF

    chmod 600 "$client_file"
    qrencode -t ansiutf8 < "$client_file"
    qrencode -o "${client_file}.png" < "$client_file"
    chmod 600 "${client_file}.png"

    # 动态加载配置
    if wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null; then
        echo "配置已动态加载"
        log "配置动态加载成功"
    else
        echo "警告: 动态加载失败，尝试重启接口..."
        log "动态加载失败，尝试重启"
        if ! systemctl restart "wg-quick@$FIXED_IFACE"; then
            echo "错误: 接口重启失败"
            log "接口重启失败"
            return 1
        fi
    fi

    if [[ -n "$lan_cidr" ]]; then
        local routeros_export
        routeros_export=$(export_routeros_config "$client_name") || {
            echo "警告: RouterOS .rsc 配置生成失败，请检查客户端密钥及 LAN 网段登记"
            log "RouterOS 配置导出失败: $client_name"
        }
        [[ -n "$routeros_export" ]] && echo "RouterOS 导入文件: $routeros_export"
    fi

    echo "客户端 $client_name 添加成功！"
    echo "出口公网IP: $public_ip"
    [[ -n "$lan_cidr" ]] && echo "RouterOS 后方 LAN 网段: $lan_cidr（已加入服务端 Peer AllowedIPs）"
    echo "配置文件: $client_file"
    echo "二维码: ${client_file}.png"
    log "客户端添加成功: $client_name"
}


# 为 RouterOS 客户端生成可直接导入的 .rsc 配置。
# 私钥文件权限为 600；仅在登记了后方 LAN 网段时生成。
export_routeros_config() {
    local client_name="$1"
    local client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    local conf="$CONFIG_DIR/$FIXED_IFACE.conf" lan_cidr client_ip client_private psk server_private server_public endpoint listen_port iface_name export_file
    [[ -f "$client_file" && -f "$conf" ]] || return 1
    lan_cidr=$(awk -v name="$client_name" '
        /^\[Peer\][[:space:]]*$/ { in_peer=1; matched=0; next }
        in_peer && $0 == "# " name { matched=1; next }
        in_peer && matched && /^# WGROUTER-LAN-CIDR=/ { sub(/^# WGROUTER-LAN-CIDR=/, ""); print; exit }
    ' "$conf")
    [[ -n "$lan_cidr" ]] || return 2
    client_ip=$(awk -F= '/^[[:space:]]*Address[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); split($2,a,"/"); print a[1]; exit }' "$client_file")
    client_private=$(awk -F= '/^[[:space:]]*PrivateKey[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); print; exit }' "$client_file")
    psk=$(awk -F= '/^[[:space:]]*PresharedKey[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); print; exit }' "$client_file")
    server_private=$(awk -F= '/^[[:space:]]*PrivateKey[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); print; exit }' "$conf")
    endpoint=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null | tr -d '\r')
    listen_port=$(awk -F= '/^[[:space:]]*ListenPort[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' "$conf")
    valid_ipv4 "$client_ip" && valid_ipv4 "$endpoint" && valid_port "$listen_port" || return 1
    [[ -n "$client_private" && -n "$psk" && -n "$server_private" ]] || return 1
    server_public=$(printf '%s\n' "$server_private" | wg pubkey) || return 1
    iface_name="wg-${client_ip##*.}"
    export_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.rsc"
    cat > "$export_file" <<EOF
# WireGuard RouterOS import for $iface_name
# LAN: $lan_cidr
:if ([:len [/interface/wireguard find where name="$iface_name"]] = 0) do={
    /interface/wireguard add name="$iface_name" mtu=1420 private-key="$client_private"
    }

:if ([:len [/ip/address find where interface="$iface_name" and address="$client_ip/24"]] = 0) do={
    /ip/address add address="$client_ip/24" interface="$iface_name"
    }

:if ([:len [/interface/wireguard/peers find where interface="$iface_name" and public-key="$server_public"]] = 0) do={
    /interface/wireguard/peers add interface="$iface_name" public-key="$server_public" preshared-key="$psk" endpoint-address="$endpoint" endpoint-port=$listen_port allowed-address=10.222.222.1/32 persistent-keepalive=25s
    }

:if ([:len [/ip/firewall/filter find where comment="WGROUTER $iface_name WG to LAN"]] = 0) do={
    /ip/firewall/filter add chain=forward action=accept in-interface="$iface_name" dst-address="$lan_cidr" src-address=10.222.222.1/32 comment="WGROUTER $iface_name WG to LAN" place-before=0
    }
:if ([:len [/ip/firewall/filter find where comment="WGROUTER $iface_name LAN return"]] = 0) do={
    /ip/firewall/filter add chain=forward action=accept out-interface="$iface_name" src-address="$lan_cidr" connection-state=established,related comment="WGROUTER $iface_name LAN return" place-before=0
    }
EOF
    chmod 600 "$export_file"
    printf '%s\n' "$export_file"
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
    client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    if [ ! -f "$client_file" ]; then
        echo "错误: 客户端不存在"
        log "客户端不存在: $client_name"
        return 1
    fi

    # 获取客户端IP
    client_ip=$(grep 'Address = ' "$client_file" | awk '{print $3}' | cut -d'/' -f1)
    
    # 备份配置
    backup_config

    # 从服务器配置中移除Peer
    tmp_conf=$(mktemp /tmp/wg_conf.XXXXXX)
    awk -v client="$client_name" '
        /^\[Peer\][[:space:]]*$/ {
            if (skip) skip = 0
            in_peer = 1
        }
        in_peer && $0 == "# " client {
            skip = 1
            next
        }
        !skip { print }
    ' "$CONFIG_DIR/$FIXED_IFACE.conf" > "$tmp_conf"

    # Clients share the interface-level SNAT rule. Do not sweep NAT rules
    # by a client /24: that can match unrelated or shared subnet rules.

    # 保存配置
    mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf"
    
    # 删除客户端文件
    rm -f "$client_file" "${client_file}.png" "${client_file%.conf}.rsc"
    
    # 重新加载配置
    wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") 2>/dev/null
    
    echo "客户端 $client_name 已删除"
    log "客户端删除成功: $client_name"
}

# 删除接口
delete_interface() {
    read -p "确定要删除接口 $FIXED_IFACE 吗？(y/N) " confirm
    [[ ! $confirm =~ ^[Yy]$ ]] && return
    
    echo "正在删除接口..."
    log "开始删除接口"
    
    systemctl stop "wg-quick@$FIXED_IFACE" 2>/dev/null
    systemctl disable "wg-quick@$FIXED_IFACE" 2>/dev/null

    # Read the allocation marker and the exact PreUp rule before removing config.
    public_ip=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null)
    local preup_rule=""
    local -a preup_parts=()
    if [[ -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]]; then
        preup_rule=$(sed -n 's/^[[:space:]]*PreUp[[:space:]]*=[[:space:]]*//p' "$CONFIG_DIR/$FIXED_IFACE.conf" | grep -m1 '^iptables -t nat -A POSTROUTING ' || :)
    fi

    if [ -n "$public_ip" ]; then
        sed -i "/^$public_ip$/d" "$USED_IP_FILE" 2>/dev/null
    fi

    # Delete only the exact interface SNAT rule. Do not sweep unrelated rules
    # sharing the same WireGuard source subnet.
    if [[ -n "$preup_rule" ]]; then
        read -r -a preup_parts <<< "$preup_rule"
        if (( ${#preup_parts[@]} == 13 )) &&
            [[ "${preup_parts[0]}" == "iptables" &&
               "${preup_parts[1]}" == "-t" &&
               "${preup_parts[2]}" == "nat" &&
               "${preup_parts[3]}" == "-A" &&
               "${preup_parts[4]}" == "POSTROUTING" &&
               "${preup_parts[5]}" == "-s" &&
               "${preup_parts[6]}" == "$SUBNET" &&
               "${preup_parts[7]}" == "-o" &&
               -n "${preup_parts[8]}" &&
               "${preup_parts[9]}" == "-j" &&
               "${preup_parts[10]}" == "SNAT" &&
               "${preup_parts[11]}" == "--to-source" &&
               "${preup_parts[12]}" == "$public_ip" ]]; then
            iptables -t nat -D POSTROUTING "${preup_parts[@]:5}"
        fi
    fi

    rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/${FIXED_IFACE}_public_ip"
    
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
    
    # 不清空全局 iptables 规则，避免影响 Docker、其他 VPN 和主机防火墙。
    
    echo "WireGuard已完全卸载"
    log "卸载完成"
}

# ========================
# 主菜单
# ========================

# ========================
# DNAT 端口转发
# ========================
valid_ipv4() {
    local ip="$1" a b c d
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    for octet in "$a" "$b" "$c" "$d"; do (( 10#$octet <= 255 )) || return 1; done
}
valid_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}
valid_ipv4_cidr() {
    python3 - "$1" <<'PY'
import ipaddress, sys
try:
    network = ipaddress.ip_network(sys.argv[1], strict=True)
except ValueError:
    sys.exit(1)
if network.version != 4 or network.prefixlen == 0:
    sys.exit(1)
if network.network_address.is_unspecified or network.network_address.is_multicast:
    sys.exit(1)
PY
}

cidr_overlaps_existing_peers() {
    local candidate="$1" conf="$2"
    python3 - "$candidate" "$conf" <<'PY'
import ipaddress, re, sys
candidate=ipaddress.ip_network(sys.argv[1], strict=False)
try:
    lines=open(sys.argv[2], encoding="utf-8").read().splitlines()
except OSError:
    sys.exit(1)
for line in lines:
    m=re.match(r"^\s*AllowedIPs\s*=\s*(.*)$", line, re.IGNORECASE)
    if m:
        for item in m.group(1).split(","):
            item=item.strip()
            try: net=ipaddress.ip_network(item, strict=False)
            except ValueError: continue
            if candidate.overlaps(net):
                print(item)
                sys.exit(0)
    address=re.match(r"^\s*Address\s*=\s*(\S+)", line, re.IGNORECASE)
    if address:
        try: net=ipaddress.ip_interface(address.group(1)).network
        except ValueError: continue
        if candidate.overlaps(net):
            print("interface:"+str(net))
            sys.exit(0)
sys.exit(1)
PY
}
dnat_delete_iptables_rule() {
    local table="$1" chain="$2" check_rc
    shift 2
    local -a table_args=()
    [[ -n "$table" ]] && table_args=(-t "$table")

    if iptables "${table_args[@]}" -C "$chain" "$@" 2>/dev/null; then
        iptables "${table_args[@]}" -D "$chain" "$@" || return 1
    else
        check_rc=$?
        # iptables exit 1 means the exact rule is already absent; other
        # failures indicate a real cleanup problem and must be reported.
        [[ "$check_rc" -eq 1 ]] || return "$check_rc"
    fi
}

dnat_apply_rule() {
    local action="$1" proto="$2" ext_if="$3" ext_port="$4" target_ip="$5" target_port="$6" id="$7" snat_ip="$8"
    local forward_action="$action" rc=0
    local mark="wgrouter-dnat-$id"
    local -a forward_position=()
    if [[ "$action" == "-A" ]]; then
        forward_action="-I"
        forward_position=(1)
    fi

    if [[ "$action" == "-D" ]]; then
        dnat_delete_iptables_rule nat PREROUTING -i "$ext_if" -p "$proto" --dport "$ext_port" -m comment --comment "$mark" -j DNAT --to-destination "$target_ip:$target_port" || rc=1
        dnat_delete_iptables_rule nat POSTROUTING -o "$FIXED_IFACE" -p "$proto" -d "$target_ip" --dport "$target_port" -m conntrack --ctstate DNAT -m comment --comment "$mark" -j SNAT --to-source "$snat_ip" || rc=1
        dnat_delete_iptables_rule "" FORWARD -i "$ext_if" -o "$FIXED_IFACE" -p "$proto" -d "$target_ip" --dport "$target_port" -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$mark" -j ACCEPT || rc=1
        dnat_delete_iptables_rule "" FORWARD -i "$FIXED_IFACE" -o "$ext_if" -p "$proto" -s "$target_ip" --sport "$target_port" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$mark" -j ACCEPT || rc=1
    else
        iptables -t nat "$action" PREROUTING -i "$ext_if" -p "$proto" --dport "$ext_port" -m comment --comment "$mark" -j DNAT --to-destination "$target_ip:$target_port" || rc=1
        iptables -t nat "$action" POSTROUTING -o "$FIXED_IFACE" -p "$proto" -d "$target_ip" --dport "$target_port" -m conntrack --ctstate DNAT -m comment --comment "$mark" -j SNAT --to-source "$snat_ip" || rc=1
        iptables "$forward_action" FORWARD "${forward_position[@]}" -i "$ext_if" -o "$FIXED_IFACE" -p "$proto" -d "$target_ip" --dport "$target_port" -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$mark" -j ACCEPT || rc=1
        iptables "$forward_action" FORWARD "${forward_position[@]}" -i "$FIXED_IFACE" -o "$ext_if" -p "$proto" -s "$target_ip" --sport "$target_port" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$mark" -j ACCEPT || rc=1
    fi
    return "$rc"
}
dnat_hook_lines() {
    local id="$1" proto="$2" ext_if="$3" ext_port="$4" target_ip="$5" target_port="$6" snat_ip="$7"
    local mark="wgrouter-dnat-$id"
    cat <<EOF
# WGROUTER-DNAT-BEGIN|$id|$proto|$ext_if|$ext_port|$target_ip|$target_port|$snat_ip
PostUp = iptables -t nat -A PREROUTING -i $ext_if -p $proto --dport $ext_port -m comment --comment $mark -j DNAT --to-destination $target_ip:$target_port
PostUp = iptables -t nat -A POSTROUTING -o $FIXED_IFACE -p $proto -d $target_ip --dport $target_port -m conntrack --ctstate DNAT -m comment --comment $mark -j SNAT --to-source $snat_ip
PostUp = iptables -I FORWARD 1 -i $ext_if -o $FIXED_IFACE -p $proto -d $target_ip --dport $target_port -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment $mark -j ACCEPT
PostUp = iptables -I FORWARD 1 -i $FIXED_IFACE -o $ext_if -p $proto -s $target_ip --sport $target_port -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment $mark -j ACCEPT
PostDown = iptables -t nat -D PREROUTING -i $ext_if -p $proto --dport $ext_port -m comment --comment $mark -j DNAT --to-destination $target_ip:$target_port
PostDown = iptables -t nat -D POSTROUTING -o $FIXED_IFACE -p $proto -d $target_ip --dport $target_port -m conntrack --ctstate DNAT -m comment --comment $mark -j SNAT --to-source $snat_ip
PostDown = iptables -D FORWARD -i $ext_if -o $FIXED_IFACE -p $proto -d $target_ip --dport $target_port -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment $mark -j ACCEPT
PostDown = iptables -D FORWARD -i $FIXED_IFACE -o $ext_if -p $proto -s $target_ip --sport $target_port -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment $mark -j ACCEPT
# WGROUTER-DNAT-END|$id
EOF
}
add_dnat_rule() {
    local conf="$CONFIG_DIR/$FIXED_IFACE.conf" ext_if target_ip ext_port target_port proto id p snat_ip
    [[ -f "$conf" ]] || { echo "错误: 请先创建接口 $FIXED_IFACE"; return 1; }
    snat_ip=$(awk -F= '/^[[:space:]]*Address[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); split($2, a, "/"); print a[1]; exit }' "$conf")
    valid_ipv4 "$snat_ip" || { echo "错误: 无法从 WireGuard 接口配置读取有效 IPv4 地址"; return 1; }
    ext_if=$(ip route show default | awk '/default/ {print $5; exit}')
    [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "错误: 无法识别默认出口网卡"; return 1; }
    read -r -p "输入协议 (tcp/udp/both): " proto
    proto=$(printf '%s' "$proto" | tr '[:upper:]' '[:lower:]')
    [[ "$proto" == "both" ]] && proto="tcp udp"
    [[ "$proto" == "tcp" || "$proto" == "udp" || "$proto" == "tcp udp" ]] || { echo "错误: 协议仅支持 tcp、udp、both"; return 1; }
    read -r -p "输入公网入口端口: " ext_port
    valid_port "$ext_port" || { echo "错误: 公网端口无效"; return 1; }
    read -r -p "输入内网目标 IPv4: " target_ip
    valid_ipv4 "$target_ip" || { echo "错误: 目标 IPv4 地址无效"; return 1; }
    read -r -p "输入内网目标端口: " target_port
    valid_port "$target_port" || { echo "错误: 目标端口无效"; return 1; }
    if ! ip -4 route get "$target_ip" 2>/dev/null | grep -Eq "(^|[[:space:]])dev[[:space:]]+$FIXED_IFACE([[:space:]]|$)"; then
        echo "错误: 目标地址 $target_ip 当前没有经 $FIXED_IFACE 的路由。请先在服务器端 Peer AllowedIPs 登记 RouterOS 后方 LAN 网段。"
        return 1
    fi
    local marker existing_id existing_proto existing_if existing_port existing_target existing_target_port conflict=0
    while IFS='|' read -r marker existing_id existing_proto existing_if existing_port existing_target existing_target_port; do
        [[ "$marker" == "# WGROUTER-DNAT-BEGIN" && "$existing_port" == "$ext_port" ]] || continue
        for p in $proto; do
            [[ "$existing_proto" == "$p" ]] && conflict=1
        done
    done < "$conf"
    if (( conflict )); then
        echo "错误: 相同协议的公网入口端口已被占用"; return 1
    fi
    id="$(date +%s)-$RANDOM-$ext_port"
    backup_config
    local -a added_protos=()
    for p in $proto; do
        if ! dnat_apply_rule -A "$p" "$ext_if" "$ext_port" "$target_ip" "$target_port" "$id" "$snat_ip"; then
            dnat_apply_rule -D "$p" "$ext_if" "$ext_port" "$target_ip" "$target_port" "$id" "$snat_ip" 2>/dev/null || :
            local rollback_proto
            for rollback_proto in "${added_protos[@]}"; do
                dnat_apply_rule -D "$rollback_proto" "$ext_if" "$ext_port" "$target_ip" "$target_port" "$id" "$snat_ip" 2>/dev/null || :
            done
            echo "错误: 添加 iptables DNAT/FORWARD 规则失败，已回滚本次新增规则"; return 1
        fi
        added_protos+=("$p")
    done
    for p in "${added_protos[@]}"; do
        dnat_hook_lines "$id" "$p" "$ext_if" "$ext_port" "$target_ip" "$target_port" "$snat_ip" >> "$conf"
    done
    chmod 600 "$conf"
    echo "DNAT 规则已添加，编号: $id"
    echo "公网入口: $ext_if:$ext_port -> $target_ip:$target_port"
    echo "DNAT 回程已由专用 SNAT 处理：目标设备看到的来源地址为 $snat_ip；不会改动其他 WireGuard 流量。"
    log "添加 DNAT: $id $proto $ext_if:$ext_port -> $target_ip:$target_port"
}
list_dnat_rules() {
    local conf="$CONFIG_DIR/$FIXED_IFACE.conf" found=0 marker id proto ext_if ext_port target_ip target_port snat_ip
    [[ -f "$conf" ]] || { echo "WireGuard 接口尚未创建"; return 1; }
    while IFS='|' read -r marker id proto ext_if ext_port target_ip target_port snat_ip; do
        [[ "$marker" == "# WGROUTER-DNAT-BEGIN" ]] || continue
        printf '编号: %s | 协议: %s | 公网入口: %s:%s -> %s:%s\n' "$id" "$proto" "$ext_if" "$ext_port" "$target_ip" "$target_port"
        found=1
    done < "$conf"
    (( found )) || echo "当前没有 DNAT 规则"
}
delete_dnat_rule() {
    local conf="$CONFIG_DIR/$FIXED_IFACE.conf" id tmp line marker rid proto ext_if ext_port target_ip target_port snat_ip found=0 delete_failed=0
    [[ -f "$conf" ]] || { echo "错误: 接口配置不存在"; return 1; }
    list_dnat_rules
    read -r -p "输入要删除的 DNAT 规则编号: " id
    [[ "$id" =~ ^[0-9]+-[0-9]+-[0-9]+$ ]] || { echo "错误: 规则编号无效"; return 1; }
    while IFS= read -r line; do
        [[ "$line" == "# WGROUTER-DNAT-BEGIN|"* ]] || continue
        IFS='|' read -r marker rid proto ext_if ext_port target_ip target_port snat_ip <<< "$line"
        [[ "$rid" == "$id" ]] || continue
        found=1
        dnat_apply_rule -D "$proto" "$ext_if" "$ext_port" "$target_ip" "$target_port" "$id" "$snat_ip" 2>/dev/null || delete_failed=1
    done < "$conf"
    (( found )) || { echo "错误: 未找到该规则"; return 1; }
    if (( delete_failed )); then
        echo "警告: 部分 DNAT/FORWARD 规则删除失败，配置块已保留，请检查 iptables 后重试"
        log "DNAT 规则删除失败，保留配置: $id"
        return 1
    fi
    backup_config
    tmp=$(mktemp) || return 1
    awk -F'|' -v wanted="$id" '
        $1 == "# WGROUTER-DNAT-BEGIN" && $2 == wanted { skip=1; next }
        $1 == "# WGROUTER-DNAT-END" && $2 == wanted { skip=0; next }
        !skip { print }
    ' "$conf" > "$tmp" && mv "$tmp" "$conf"
    chmod 600 "$conf"
    echo "DNAT 规则 $id 已删除"
    log "删除 DNAT: $id"
}

main_menu() {
    PS3='请选择操作: '
    options=("安装依赖" "创建接口" "添加客户端" "删除客户端" "添加DNAT转发" "删除DNAT转发" "查看DNAT转发" "重启接口" "删除接口" "完全卸载" "退出")
    select opt in "${options[@]}"; do
        case $opt in
            "安装依赖") install_dependencies ;;
            "创建接口") create_interface ;;
            "添加客户端") add_client ;;
            "删除客户端") delete_client ;;
            "添加DNAT转发") add_dnat_rule ;;
            "删除DNAT转发") delete_dnat_rule ;;
            "查看DNAT转发") list_dnat_rules ;;
            "重启接口") restart_interface ;;
            "删除接口") delete_interface ;;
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
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

main_menu
