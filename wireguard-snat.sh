#!/bin/bash

# ========================
# 配置参数
# ========================
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
PUBLIC_IP_FILE="$CONFIG_DIR/public_ips.txt"
USED_IP_FILE="$CONFIG_DIR/used_ips.txt"
PRIVATE_IP_FILE="$CONFIG_DIR/private_ips.txt"
FIXED_IFACE="wg0"
SUBNET="172.30.20.0/24"
LOG_FILE="/var/log/wireguard-lite.log"
NAT_MAPPING="$CONFIG_DIR/nat_mappings.json"

# ========================
# 初始化函数
# ========================
init_resources() {
    # 初始化公网IP池
    [ ! -f "$PUBLIC_IP_FILE" ] && {
        echo "错误: 请先创建公网IP池文件 $PUBLIC_IP_FILE"
        echo "文件格式：每行一个公网IP地址"
        exit 1
    }
    touch "$USED_IP_FILE"

    # 初始化私有IP池（172.30.20.2-253）
    [ ! -s "$PRIVATE_IP_FILE" ] && seq 2 253 | while read i; do echo "172.30.20.$i"; done > "$PRIVATE_IP_FILE"
    
    # 初始化NAT映射文件
    [ ! -f "$NAT_MAPPING" ] && echo "{}" > "$NAT_MAPPING"
}

# ========================
# 通用功能函数
# ========================
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

validate_ip() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
        echo "错误: IP格式无效"
        return 1
    }
}

backup_config() {
    cp "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.conf.bak" 2>/dev/null
    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf.bak"
}

# ========================
# 依赖安装函数
# ========================
install_dependencies() {
    echo "正在安装依赖..."
    log "开始安装依赖"
    export DEBIAN_FRONTEND=noninteractive

    add-apt-repository -y ppa:wireguard/wireguard >/dev/null 2>&1
    apt-get update >/dev/null 2>&1
    apt-get install -y --install-recommends \
        wireguard-tools iptables iptables-persistent \
        sipcalc qrencode curl iftop jq >/dev/null 2>&1 || {
        echo "错误: 依赖安装失败"
        log "依赖安装失败"
        exit 1
    }

    sysctl_conf=(
        "net.ipv4.ip_forward=1"
        "net.core.default_qdisc=fq"
        "net.ipv4.tcp_congestion_control=bbr"
    )
    for param in "${sysctl_conf[@]}"; do
        grep -qxF "$param" /etc/sysctl.conf || echo "$param" >> /etc/sysctl.conf
    done
    sysctl -p >/dev/null 2>&1

    echo "系统配置完成！"
    log "依赖安装完成"
}

# ========================
# IP分配管理
# ========================
allocate_private_ips() {
    local count=$1
    [ $(wc -l < "$PRIVATE_IP_FILE") -lt $count ] && {
        echo "错误: 私有IP不足（需要$count，剩余$(wc -l < "$PRIVATE_IP_FILE"))"
        return 1
    }
    ips=($(head -n "$count" "$PRIVATE_IP_FILE"))
    sed -i "1,${count}d" "$PRIVATE_IP_FILE"
    echo "${ips[@]}"
}

allocate_public_ips() {
    local client_name=$1 count=$2
    available=($(comm -23 <(sort "$PUBLIC_IP_FILE") <(sort "$USED_IP_FILE")))
    [ ${#available[@]} -lt $count ] && {
        echo "错误: 公网IP不足（需要$count，剩余${#available[@]}）"
        return 1
    }
    selected=($(shuf -e "${available[@]}" -n "$count"))
    printf "%s\n" "${selected[@]}" >> "$USED_IP_FILE"
    jq --arg n "$client_name" --arg ips "${selected[*]}" \
       '. + { ($n): $ips | split(" ") }' "$NAT_MAPPING" > tmp.json && mv tmp.json "$NAT_MAPPING"
    echo "${selected[@]}"
}

# ========================
# 核心功能函数
# ========================
create_interface() {
    init_resources
    echo "正在创建WireGuard接口..."
    log "创建接口开始"

    [ -f "$CONFIG_DIR/$FIXED_IFACE.conf" ] && {
        echo "错误: 接口已存在"
        return 1
    }

    ext_if=$(ip route show default | awk '/default/ {print $5; exit}')
    port=$(shuf -i 51620-52000 -n 1)
    server_private=$(wg genkey)

    cat > "$CONFIG_DIR/$FIXED_IFACE.conf" <<EOF
[Interface]
Address = 172.30.20.254/24
PrivateKey = $server_private
ListenPort = $port
PreUp = iptables -t nat -A POSTROUTING -s $SUBNET -o $ext_if -j MASQUERADE
PreDown = iptables -t nat -D POSTROUTING -s $SUBNET -o $ext_if -j MASQUERADE
EOF

    chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf"
    systemctl enable --now "wg-quick@$FIXED_IFACE" >/dev/null && {
        echo "接口创建成功！"
        log "接口创建成功"
    } || {
        echo "错误: 服务启动失败"
        rm -f "$CONFIG_DIR/$FIXED_IFACE.conf"
        return 1
    }
}

add_client() {
    echo "正在添加客户端..."
    log "添加客户端开始"
    [ ! -f "$CONFIG_DIR/$FIXED_IFACE.conf" ] && {
        echo "错误: 请先创建接口"
        return 1
    }

    # 客户端信息
    client_count=$(ls "$CLIENT_DIR/$FIXED_IFACE"/*.conf 2>/dev/null | wc -l)
    default_name="router$((client_count + 1))"
    read -p "客户端名称（默认 $default_name）: " client_name
    client_name=${client_name:-$default_name}
    [[ "$client_name" =~ [/\\] ]] && {
        echo "错误: 非法字符"
        return 1
    }

    # IP数量
    while :; do
        read -p "需要分配的出口IP数量（1-253）: " ip_count
        [[ "$ip_count" =~ ^[1-9]$|^[1-9][0-9]$|^253$ ]] && break
        echo "错误: 请输入1-253之间的数字"
    done

    # 分配IP
    private_ips=($(allocate_private_ips "$ip_count")) || {
        echo "$private_ips"
        return 1
    }
    public_ips=($(allocate_public_ips "$client_name" "$ip_count")) || {
        printf "%s\n" "${private_ips[@]}" >> "$PRIVATE_IP_FILE"
        echo "$public_ips"
        return 1
    }

    # 生成密钥
    client_private=$(wg genkey)
    client_public=$(echo "$client_private" | wg pubkey)
    client_preshared=$(wg genpsk)
    server_public=$(wg show "$FIXED_IFACE" public-key)

    # 更新服务端配置
    backup_config
    tmp_conf=$(mktemp)
    awk -v name="$client_name" -v pubkey="$client_public" -v psk="$client_preshared" -v ips="${private_ips[*]}" '
    BEGIN {
        split(ips, arr, " ")
        last=length(arr)
    }
    /^\[Peer\]/ {in_peer=1}
    in_peer && /^$/ {
        print "\n[Peer]"
        print "# " name
        print "PublicKey = " pubkey
        print "PresharedKey = " psk
        for (i=1; i<=last; i++) print "AllowedIPs = " arr[i] "/32"
        in_peer=0
        next
    }
    {print}
    ' "$CONFIG_DIR/$FIXED_IFACE.conf" > "$tmp_conf"

    # 添加SNAT规则（检查是否存在后再添加，并添加客户端注释）
    ext_if=$(ip route show default | awk '{print $5; exit}')
    for i in "${!private_ips[@]}"; do
        if ! iptables -t nat -C POSTROUTING -s "${private_ips[i]}" -o "$ext_if" -j SNAT --to-source "${public_ips[i]}" 2>/dev/null; then
            # 添加客户端名称注释到规则行
            echo "PostUp = iptables -t nat -A POSTROUTING -s ${private_ips[i]} -o $ext_if -j SNAT --to-source ${public_ips[i]}  # $client_name" >> "$tmp_conf"
            echo "PostDown = iptables -t nat -D POSTROUTING -s ${private_ips[i]} -o $ext_if -j SNAT --to-source ${public_ips[i]}  # $client_name" >> "$tmp_conf"
            iptables -t nat -A POSTROUTING -s "${private_ips[i]}" -o "$ext_if" -j SNAT --to-source "${public_ips[i]}"
        fi
    done

    mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf"

    # 生成客户端配置
    mkdir -p "$CLIENT_DIR/$FIXED_IFACE"
    client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    read -p "DNS服务器（默认8.8.8.8,9.9.9.9）: " client_dns

    cat > "$client_file" <<EOF
[Interface]
PrivateKey = $client_private
Address = $(IFS=, ; echo "${private_ips[@]/%//32}")
DNS = ${client_dns:-8.8.8.8,9.9.9.9}

[Peer]
PublicKey = $server_public
PresharedKey = $client_preshared
Endpoint = $(head -n1 "$PUBLIC_IP_FILE"):$(awk '/ListenPort/{print $3}' "$CONFIG_DIR/$FIXED_IFACE.conf")
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

    qrencode -t ansiutf8 < "$client_file"
    qrencode -o "${client_file}.png" < "$client_file"
    chmod 600 "${client_file}.png"

    wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") >/dev/null || systemctl restart "wg-quick@$FIXED_IFACE"

    echo "客户端添加成功！"
    echo "私有IP: ${private_ips[*]}"
    echo "对应公网IP: ${public_ips[*]}"
    log "客户端 $client_name 添加成功"
}

delete_client() {
    echo "正在删除客户端..."
    log "删除客户端开始"
    read -p "输入客户端名称: " client_name

    client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    [ ! -f "$client_file" ] && {
        echo "错误: 客户端不存在"
        return 1
    }

    # 获取IP信息
    private_ips=($(awk -F'[ /,]+' '/Address/{for(i=3;i<=NF;i+=2) print $i}' "$client_file"))
    public_ips=($(jq -r ".${client_name}[]" "$NAT_MAPPING"))

    # 清理iptables规则（精确删除）
    ext_if=$(ip route show default | awk '{print $5; exit}')
    for i in "${!private_ips[@]}"; do
        iptables -t nat -D POSTROUTING -s "${private_ips[i]}" -o "$ext_if" -j SNAT --to-source "${public_ips[i]}" 2>/dev/null
    done

    # 释放IP资源
    printf "%s\n" "${private_ips[@]}" | sort -t. -k4n >> "$PRIVATE_IP_FILE"
    for ip in "${public_ips[@]}"; do
        sed -i "/^$ip$/d" "$USED_IP_FILE"
    done

    # 更新服务端配置（删除Peer段和关联的SNAT规则行）
    backup_config
    tmp_conf=$(mktemp)
    awk -v name="$client_name" '
        BEGIN {del_peer=0}
        $0 ~ "^# " name "$" {  # 匹配Peer段的注释行
            del_peer=1
            next
        }
        del_peer && /^$/ {  # 匹配Peer段后的空行
            del_peer=0
            next
        }
        $0 ~ "# " name "$" {  # 删除包含客户端注释的SNAT规则行
            next
        }
        del_peer {next}  # 跳过Peer段内容
        {print}
    ' "$CONFIG_DIR/$FIXED_IFACE.conf" > "$tmp_conf"

    mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf"

    # 删除客户端文件
    rm -f "$client_file" "${client_file}.png"
    jq "del(.${client_name})" "$NAT_MAPPING" > tmp.json && mv tmp.json "$NAT_MAPPING"

    wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") >/dev/null
    echo "客户端已删除"
    log "客户端 $client_name 已删除"
}

# ========================
# 状态管理函数
# ========================
show_mappings() {
    echo "当前IP分配状态："
    clients=($(ls "$CLIENT_DIR/$FIXED_IFACE"/*.conf 2>/dev/null | xargs -n1 basename | sed 's/.conf$//'))
    for client in "${clients[@]}"; do
        private_ips=($(awk -F'[ /,]+' '/Address/{for(i=3;i<=NF;i+=2) print $i}' "$CLIENT_DIR/$FIXED_IFACE/$client.conf"))
        public_ips=($(jq -r ".${client}[]" "$NAT_MAPPING" 2>/dev/null))
        echo "客户端: $client"
        echo "私有IP列表: ${private_ips[*]}"
        echo "公网IP映射:"
        for i in "${!private_ips[@]}"; do
            echo "  ${private_ips[i]} => ${public_ips[i]}"
        done
        echo "------------------------"
    done
    [ ${#clients[@]} -eq 0 ] && echo "无分配记录"
}

restart_interface() {
    systemctl restart "wg-quick@$FIXED_IFACE" && echo "接口重启成功" || echo "接口重启失败"
}

delete_interface() {
    read -p "确认删除接口？(y/N) " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return

    systemctl stop "wg-quick@$FIXED_IFACE"
    rm -f "$CONFIG_DIR/$FIXED_IFACE.conf"
    echo "接口已删除"
}

uninstall_wireguard() {
    read -p "确认完全卸载？(y/N) " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return

    systemctl stop "wg-quick@$FIXED_IFACE"
    apt-get purge -y wireguard-tools iptables-persistent qrencode jq
    rm -rf "$CONFIG_DIR"
    echo "WireGuard已卸载"
}

# ========================
# 主菜单
# ========================
main_menu() {
    PS3='请选择操作: '
    options=(
        "安装依赖"
        "创建接口" 
        "添加客户端"
        "删除客户端"
        "查看状态"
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
                4) delete_client ;;
                5) show_mappings ;;
                6) restart_interface ;;
                7) delete_interface ;;
                8) uninstall_wireguard ;;
                9) 
                    echo "再见！"
                    exit 0
                    ;;
                *) echo "无效选项" ;;
            esac
            break
        done
    done
}

# ========================
# 脚本入口
# ========================
mkdir -p "$CLIENT_DIR/$FIXED_IFACE"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"
init_resources
main_menu