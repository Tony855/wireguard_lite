#!/bin/bash

umask 077
# WireGuard-only_wg.sh：独立公网 IPv4 / nftables / Conntrack 管理器

# 定义配置目录和IP池文件
CONFIG_DIR="/etc/wireguard"
CLIENT_DIR="$CONFIG_DIR/clients"
IP_POOL_DIR="$CONFIG_DIR/ip-pools"
PUBLIC_IP_FILE="$IP_POOL_DIR/public_ips.txt"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/public-ip-pool.sh"
source "$SCRIPT_DIR/lib/client-snat.sh" # legacy cleanup and safe client-name validation
source "$SCRIPT_DIR/lib/interface-snat.sh"
source "$SCRIPT_DIR/lib/network-validation.sh"
WG_IP_POOL_DIR="$IP_POOL_DIR"
FIXED_IFACE="wg0"  # 固定接口名称
SUBNET="10.199.199.0/24"  # 固定子网
LOG_FILE="/var/log/wireguard-only-wg.log"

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
    cp "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.conf.bak" 2>/dev/null &&
        chmod 600 "$CONFIG_DIR/$FIXED_IFACE.conf.bak"
}

write_metadata_atomic() {
    local target="$1" value="$2" tmp
    tmp="$(mktemp "$CONFIG_DIR/.metadata.XXXXXX")" || return 1
    printf '%s\n' "$value" > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp" && mv -f "$tmp" "$target" || {
        rm -f "$tmp"
        return 1
    }
}

# ========================
# 依赖安装函数（关键修复点）
# ========================
install_dependencies() {
    echo "正在安装 WireGuard、nftables 和 Conntrack 依赖..."
    log "开始安装依赖"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update || { echo "错误: apt-get update 失败"; return 1; }
    apt-get install -y wireguard-tools nftables iproute2 conntrack qrencode curl iftop || {
        echo "错误: 依赖安装失败"; log "依赖安装失败"; return 1;
    }
    command -v wg >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && command -v conntrack >/dev/null 2>&1 || {
        echo "错误: WireGuard/nftables/conntrack 工具缺失"; return 1;
    }
    install -d -m 0755 /etc/sysctl.d
    if ! grep -qxF 'net.ipv4.ip_forward=1' /etc/sysctl.d/99-wireguard-lite.conf 2>/dev/null; then
        printf '%s\n' 'net.ipv4.ip_forward=1' >> /etc/sysctl.d/99-wireguard-lite.conf
        chmod 0644 /etc/sysctl.d/99-wireguard-lite.conf
    fi
    sysctl --system >/dev/null || { echo "警告: sysctl 加载失败"; log "sysctl 加载失败"; }
    echo "依赖安装完成"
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
    validate_public_ip_pool "$PUBLIC_IP_FILE" || {
        echo "错误: 公网 IP 池包含非公网、无效或重复地址"
        log "公网 IP 池校验失败"
        return 1
    }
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

rollback_owned_public_ip() {
    local ownership_file="${1:-}" public_ip="${2:-}"
    if ! wg_iface_snat_release_public_ip "$ownership_file"; then
        echo "严重错误: 公网 IP 所有权释放失败，保留 IP 池占用: $public_ip" >&2
        return 1
    fi
    rollback_ip_allocation "$public_ip"
}

# ========================
# 核心功能
# ========================
generate_client_ip() {
    local prefix="${SUBNET%.*}" candidate
    local -A used=()
    [[ "$SUBNET" =~ ^([0-9]{1,3}\.){3}0/24$ ]] || return 1
    while IFS= read -r candidate; do
        [[ -n "$candidate" ]] && used["$candidate"]=1
    done < <(awk -F= '/^[[:space:]]*AllowedIPs[[:space:]]*=/ {
        value=$2; gsub(/[[:space:]]/,"",value); n=split(value,items,",");
        for(i=1;i<=n;i++){sub(/\/.*/,"",items[i]); print items[i]}
    }' "$CONFIG_DIR/$FIXED_IFACE.conf" 2>/dev/null)
    for ((i=2; i<=254; i++)); do
        candidate="$prefix.$i"
        if [[ -z "${used[$candidate]+x}" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    echo "错误: 子网客户端地址已耗尽" >&2
    log "子网客户端地址耗尽: $FIXED_IFACE"
    return 1
}

get_available_port() {
    local port
    for ((port=51620; port<52000; port++)); do
        if ! ss -H -lun 2>/dev/null | awk -v p=":$port" 'index($0,p) {found=1} END{exit found}'; then
            printf '%s\n' "$port"
            return 0
        fi
    done
    echo "错误: 未找到可用 UDP 端口" >&2
    return 1
}

create_interface() (
    local requested_iface requested_subnet config_file subnet_file existing_subnet existing_address
    local public_ip ext_if port server_private server_public lock_fd owned_file conf_tmp
    exec {lock_fd}>"$CONFIG_DIR/.wireguard-lite-create.lock" || return 1
    flock -x "$lock_fd" || return 1
    read -r -p "输入新接口名称（默认 wg0）: " requested_iface
    FIXED_IFACE=${requested_iface:-wg0}
    if ! wg_ip_pool_validate_interface "$FIXED_IFACE"; then
        echo "错误: 接口名称无效"; return 1
    fi
    [[ ! -e "$CONFIG_DIR/$FIXED_IFACE.conf" ]] || {
        echo "错误: 接口 $FIXED_IFACE 已存在"; return 1;
    }
    read -r -p "输入接口子网（默认 10.199.199.0/24，仅支持 /24）: " requested_subnet
    SUBNET=${requested_subnet:-10.199.199.0/24}
    if [[ ! "$SUBNET" =~ ^([0-9]{1,3}\.){3}0/24$ ]] || ! wg_ip_pool_validate_ipv4 "${SUBNET%/*}"; then
        echo "错误: 子网格式无效，目前仅支持有效 IPv4 /24"; return 1
    fi
    validate_subnet "$SUBNET" || return 1
    subnet_conflicts_with_existing || {
        echo "错误: 接口子网与现有 WireGuard 地址或 Peer 网段冲突"
        return 1
    }
    init_ip_pool || return 1
    ext_if=$(ip route show default | awk '/^default/ {print $5; exit}')
    [[ -n "$ext_if" ]] || { echo "错误: 未找到默认出口接口"; return 1; }
    public_ip=$(get_available_public_ip) || { echo "错误: 公网 IP 池无可用地址"; return 1; }
    owned_file="$CONFIG_DIR/$FIXED_IFACE.public-ip-owned"
    if ! wg_iface_snat_ensure_public_ip "$public_ip" "$ext_if" "$owned_file"; then
        rollback_ip_allocation "$public_ip" || :
        echo "错误: 公网 IP 无法绑定到出口接口"; return 1
    fi
    port=$(get_available_port) || {
        rollback_owned_public_ip "$owned_file" "$public_ip" || :
        return 1
    }
    server_private=$(wg genkey) || {
        rollback_owned_public_ip "$owned_file" "$public_ip" || :; return 1;
    }
    server_public=$(printf '%s' "$server_private" | wg pubkey) || {
        rollback_owned_public_ip "$owned_file" "$public_ip" || :; return 1;
    }
    conf_tmp=$(mktemp "$CONFIG_DIR/.$FIXED_IFACE.conf.XXXXXX") || {
        rollback_owned_public_ip "$owned_file" "$public_ip" || :; return 1;
    }
    cat > "$conf_tmp" <<EOF
[Interface]
Address = ${SUBNET%.*}.1/24
PrivateKey = $server_private
ListenPort = $port

EOF
    if ! wg_iface_snat_configure_config "$conf_tmp" "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if" "$CONFIG_DIR/$FIXED_IFACE.nft" "$CONFIG_DIR/$FIXED_IFACE-nft-up.sh"; then
        rm -f "$conf_tmp" "$CONFIG_DIR/$FIXED_IFACE.nft" "$CONFIG_DIR/$FIXED_IFACE-nft-up.sh"
        rollback_owned_public_ip "$owned_file" "$public_ip" || :
        echo "错误: 无法生成接口 SNAT/Conntrack 配置"
        return 1
    fi
    chmod 600 "$conf_tmp" || {
        rm -f "$conf_tmp"
        rollback_owned_public_ip "$owned_file" "$public_ip" || :
        return 1
    }
    if ! mv "$conf_tmp" "$CONFIG_DIR/$FIXED_IFACE.conf"; then
        rm -f "$conf_tmp"; rollback_owned_public_ip "$owned_file" "$public_ip" || :; return 1
    fi
    if ! write_metadata_atomic "$CONFIG_DIR/$FIXED_IFACE.subnet" "$SUBNET" ||
       ! write_metadata_atomic "$CONFIG_DIR/${FIXED_IFACE}_public_ip" "$public_ip" ||
       ! write_metadata_atomic "$CONFIG_DIR/$FIXED_IFACE.ext_if" "$ext_if" ||
       ! write_metadata_atomic "$CONFIG_DIR/$FIXED_IFACE.wg-lite-managed" "managed"; then
        echo "错误: 接口元数据持久化失败，正在回滚"
        if ! rollback_owned_public_ip "$owned_file" "$public_ip"; then
            echo "严重错误: 公网 IP 回滚失败，保留接口配置与所有权记录用于恢复" >&2
            return 1
        fi
        rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.nft" "$CONFIG_DIR/$FIXED_IFACE-nft-up.sh" "$CONFIG_DIR/$FIXED_IFACE.subnet" "$CONFIG_DIR/${FIXED_IFACE}_public_ip" "$CONFIG_DIR/$FIXED_IFACE.ext_if" "$CONFIG_DIR/$FIXED_IFACE.wg-lite-managed"
        return 1
    fi
    if systemctl enable --now "wg-quick@$FIXED_IFACE" && wg_iface_snat_apply "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if"; then
        echo "接口 $FIXED_IFACE 创建成功"
        echo "公网出口 IP: $public_ip"
        echo "内网子网: $SUBNET"
        log "接口创建成功: $FIXED_IFACE $public_ip $SUBNET $ext_if"
        return 0
    fi
    local rollback_ok=1
    if ! systemctl stop "wg-quick@$FIXED_IFACE" 2>/dev/null ||
       systemctl is-active --quiet "wg-quick@$FIXED_IFACE"; then
        rollback_ok=0
    fi
    # Never tear down NAT or conntrack while the interface service may still run.
    if (( rollback_ok )); then
        wg_iface_snat_remove "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if" || rollback_ok=0
    fi
    if (( rollback_ok )); then
        wg_iface_snat_flush_conntrack "$SUBNET" || rollback_ok=0
    fi
    if (( rollback_ok )); then
        systemctl disable "wg-quick@$FIXED_IFACE" 2>/dev/null || rollback_ok=0
    fi
    if (( rollback_ok )); then
        rollback_owned_public_ip "$owned_file" "$public_ip" || rollback_ok=0
    fi
    if (( rollback_ok )); then
        rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.nft" "$CONFIG_DIR/$FIXED_IFACE-nft-up.sh" "$CONFIG_DIR/$FIXED_IFACE.subnet" "$CONFIG_DIR/${FIXED_IFACE}_public_ip" "$CONFIG_DIR/$FIXED_IFACE.ext_if" "$CONFIG_DIR/$FIXED_IFACE.wg-lite-managed"
        echo "错误: 接口启动或 SNAT/Conntrack 初始化失败，资源已安全回滚"
    else
        echo "严重错误: 接口创建回滚未完成；保留公网 IP 和配置记录以便恢复: $FIXED_IFACE" >&2
        log "严重错误: 接口创建回滚未完成，保留资源: $FIXED_IFACE"
    fi
    log "接口创建回滚: $FIXED_IFACE"
    return 1
)


add_client() (
    local client_name client_ip client_private client_public client_preshared client_dns
    local client_dir client_file client_stage png_stage tmp_conf backup server_private server_public server_port lock_fd
    [[ -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]] || { echo "错误: 接口不存在"; return 1; }
    exec {lock_fd}>"$CONFIG_DIR/$FIXED_IFACE.lock" || return 1
    flock -x "$lock_fd" || return 1
    client_dir="$CLIENT_DIR/$FIXED_IFACE"
    mkdir -p "$client_dir" || return 1
    local count=0
    for f in "$client_dir"/*.conf; do [[ -f "$f" ]] && ((count+=1)); done
    read -r -p "输入客户端名称（默认 client$((count+1))）: " client_name
    client_name=${client_name:-client$((count+1))}
    wg_client_snat_validate_client_name "$client_name" || { echo "错误: 客户端名称无效"; return 1; }
    client_file="$client_dir/$client_name.conf"
    [[ ! -e "$client_file" && ! -e "$client_file.png" ]] || { echo "错误: 客户端文件已存在"; return 1; }
    client_ip=$(generate_client_ip) || return 1
    client_private=$(wg genkey) || return 1
    client_public=$(printf '%s' "$client_private" | wg pubkey) || return 1
    client_preshared=$(wg genpsk) || return 1
    backup=$(mktemp "$CONFIG_DIR/$FIXED_IFACE.conf.add-rollback.XXXXXX") || return 1
    tmp_conf=$(mktemp "$CONFIG_DIR/.$FIXED_IFACE.conf.add.XXXXXX") || { rm -f "$backup"; return 1; }
    cp -p "$CONFIG_DIR/$FIXED_IFACE.conf" "$backup" || { rm -f "$backup" "$tmp_conf"; return 1; }
    cat "$backup" > "$tmp_conf" || { rm -f "$backup" "$tmp_conf"; return 1; }
    cat >> "$tmp_conf" <<EOF

[Peer]
# $client_name
PublicKey = $client_public
PresharedKey = $client_preshared
AllowedIPs = $client_ip/32
EOF
    client_stage=$(mktemp "$client_dir/.$client_name.conf.XXXXXX") || { rm -f "$backup" "$tmp_conf"; return 1; }
    png_stage="$client_stage.png"
    read -r -p "输入客户端 DNS（默认 8.8.8.8,9.9.9.9）: " client_dns
    client_dns=${client_dns:-8.8.8.8,9.9.9.9}
    validate_dns_servers "$client_dns" || {
        rm -f "$backup" "$tmp_conf" "$client_stage"
        echo "错误: DNS 服务器列表无效"
        return 1
    }
    client_dns="$DNS_SERVERS_NORMALIZED"
    server_private=$(awk -F' = ' '/^PrivateKey[[:space:]]*=/ {print $2; exit}' "$backup")
    server_public=$(printf '%s' "$server_private" | wg pubkey) || { rm -f "$backup" "$tmp_conf" "$client_stage"; return 1; }
    server_port=$(awk -F' = ' '/^ListenPort[[:space:]]*=/ {print $2; exit}' "$backup")
    local endpoint_ip
    endpoint_ip=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null)
    if [[ -z "$server_port" || -z "$endpoint_ip" ]] || ! cat > "$client_stage" <<EOF
[Interface]
PrivateKey = $client_private
Address = $client_ip/32
DNS = $client_dns

[Peer]
PublicKey = $server_public
PresharedKey = $client_preshared
Endpoint = $endpoint_ip:$server_port
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    then
        rm -f "$backup" "$tmp_conf" "$client_stage"; return 1
    fi
    chmod 600 "$client_stage" || { rm -f "$backup" "$tmp_conf" "$client_stage"; return 1; }
    command -v qrencode >/dev/null 2>&1 && qrencode -o "$png_stage" < "$client_stage" || {
        rm -f "$backup" "$tmp_conf" "$client_stage" "$png_stage"; echo "错误: 二维码生成失败"; return 1;
    }
    chmod 600 "$png_stage" || { rm -f "$backup" "$tmp_conf" "$client_stage" "$png_stage"; return 1; }
    if ! mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf"; then
        rm -f "$backup" "$tmp_conf" "$client_stage" "$png_stage"; return 1
    fi
    if ! mv "$client_stage" "$client_file" || ! mv "$png_stage" "$client_file.png"; then
        cp -p "$backup" "$CONFIG_DIR/$FIXED_IFACE.conf" || {
            echo "严重错误: 配置回滚失败，备份保留: $backup"; return 1;
        }
        wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") || {
            echo "严重错误: WireGuard 运行时回滚失败，备份保留: $backup"; return 1;
        }
        rm -f "$client_file" "$client_file.png" "$client_stage" "$png_stage" "$backup"
        return 1
    fi
    if ! wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE"); then
        cp -p "$backup" "$CONFIG_DIR/$FIXED_IFACE.conf" || {
            echo "严重错误: 配置回滚失败，备份保留: $backup"; return 1;
        }
        if ! wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE"); then
            echo "严重错误: 运行时回滚失败，备份保留: $backup"; return 1
        fi
        rm -f "$client_file" "$client_file.png" "$backup"
        echo "错误: Peer 加载失败，已回滚"; return 1
    fi
    rm -f "$backup"
    echo "客户端 $client_name 添加成功"
    echo "客户端隧道 IP: $client_ip"
    echo "接口共享出口 IP: $endpoint_ip"
    echo "配置文件: $client_file"
    echo "二维码: $client_file.png"
    log "客户端添加成功: $FIXED_IFACE/$client_name $client_ip"
)

# 删除客户端
delete_client() (
    local client_name client_file client_ip tmp_conf backup awk_status lock_fd
    [[ -f "$CONFIG_DIR/$FIXED_IFACE.conf" ]] || { echo "错误: 接口不存在"; return 1; }
    exec {lock_fd}>"$CONFIG_DIR/$FIXED_IFACE.lock" || return 1
    flock -x "$lock_fd" || return 1
    read -r -p "输入要删除的客户端名称: " client_name
    wg_client_snat_validate_client_name "$client_name" || { echo "错误: 客户端名称无效"; return 1; }
    client_file="$CLIENT_DIR/$FIXED_IFACE/$client_name.conf"
    [[ -f "$client_file" ]] || { echo "错误: 客户端不存在"; return 1; }
    client_ip=$(awk -F'[[:space:]]*=[[:space:]]*' '/^[[:space:]]*Address[[:space:]]*=/ {split($2,a,"/"); print a[1]; exit}' "$client_file")
    wg_ip_pool_validate_ipv4 "$client_ip" || { echo "错误: 客户端配置中的隧道 IP 无效"; return 1; }
    backup=$(mktemp "$CONFIG_DIR/$FIXED_IFACE.conf.delete-rollback.XXXXXX") || return 1
    tmp_conf=$(mktemp "$CONFIG_DIR/.$FIXED_IFACE.conf.delete.XXXXXX") || { rm -f "$backup"; return 1; }
    cp -p "$CONFIG_DIR/$FIXED_IFACE.conf" "$backup" || { rm -f "$backup" "$tmp_conf"; return 1; }
    awk -v client="$client_name" '
      function flush_peer( i, drop) {
        if (!in_peer) return
        drop=0
        for(i=1;i<=count;i++) if(peer[i]=="# " client) drop=1
        if(drop) peer_found=1
        if(!drop) for(i=1;i<=count;i++) print peer[i]
        delete peer; count=0; in_peer=0
      }
      /^\[Peer\][[:space:]]*$/ { flush_peer(); in_peer=1; peer[++count]=$0; next }
      in_peer { peer[++count]=$0; next }
      { print }
      END { flush_peer(); if(!peer_found) exit 3 }
    ' "$backup" > "$tmp_conf"
    awk_status=$?
    if [[ "$awk_status" -ne 0 ]]; then
        rm -f "$backup" "$tmp_conf"
        echo "错误: 未找到客户端对应 Peer，拒绝删除"; return 1
    fi
    chmod 600 "$tmp_conf" || { rm -f "$backup" "$tmp_conf"; return 1; }
    mv "$tmp_conf" "$CONFIG_DIR/$FIXED_IFACE.conf" || { rm -f "$backup" "$tmp_conf"; return 1; }
    if ! wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE"); then
        cp -p "$backup" "$CONFIG_DIR/$FIXED_IFACE.conf" || {
            echo "严重错误: 原配置恢复失败，备份保留: $backup"; return 1;
        }
        wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE") || {
            echo "严重错误: 原 Peer 运行时恢复失败，备份保留: $backup"; return 1;
        }
        rm -f "$backup"; echo "错误: Peer 删除失败，已恢复原状态"; return 1
    fi
    if ! wg_iface_snat_flush_conntrack "$client_ip/32"; then
        echo "警告: Conntrack 清理失败，正在恢复客户端 Peer"
        if ! cp -p "$backup" "$CONFIG_DIR/$FIXED_IFACE.conf" ||
           ! wg syncconf "$FIXED_IFACE" <(wg-quick strip "$FIXED_IFACE"); then
            echo "严重错误: Conntrack 清理失败且 Peer 恢复失败；备份保留: $backup"
            log "严重错误: 客户端删除后 Conntrack 清理失败且 Peer 恢复失败: $client_ip"
            return 1
        fi
        rm -f "$backup"
        echo "客户端 Peer 已恢复，客户端文件保持不变"
        return 1
    fi
    rm -f "$backup" "$client_file" "$client_file.png"
    echo "客户端 $client_name 已删除，相关 Conntrack 会话已清理"
    log "客户端删除成功: $FIXED_IFACE/$client_name $client_ip"
)

# 删除接口
delete_interface() (
    local confirm public_ip ext_if used_file used_ip lock_fd
    read -r -p "确定删除接口 $FIXED_IFACE 及其专属公网 IP 吗？(y/N) " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return 0
    exec {lock_fd}>"$CONFIG_DIR/$FIXED_IFACE.lock" || return 1
    flock -x "$lock_fd" || return 1
    # Do not rewrite an active legacy interface: its old wg-quick hooks must
    # run during shutdown so their iptables rules are removed before nftables takes over.
    if systemctl is-active --quiet "wg-quick@$FIXED_IFACE" &&
       grep -Eq 'iptables|WG_CLIENT_SNAT|WG_INTERFACE_SNAT' "$config" 2>/dev/null; then
        echo "错误: 检测到仍在运行的旧 iptables 接口。请先使用旧版本正常停止 $FIXED_IFACE，再运行本迁移；不会在活动旧规则上叠加 nftables。"
        return 1
    fi
    public_ip=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null)
    ext_if=$(cat "$CONFIG_DIR/$FIXED_IFACE.ext_if" 2>/dev/null)
    [[ -n "$public_ip" && -n "$ext_if" && -s "$CONFIG_DIR/$FIXED_IFACE.subnet" ]] || {
        echo "错误: 接口公网 IP/出口/子网元数据缺失，拒绝自动删除"; return 1;
    }
    [[ -f "$CONFIG_DIR/$FIXED_IFACE.wg-lite-managed" || -f "$CONFIG_DIR/${FIXED_IFACE}_public_ip" ]] || {
        echo "错误: 不是 WireGuard Lite 管理的接口"; return 1;
    }
    SUBNET=$(cat "$CONFIG_DIR/$FIXED_IFACE.subnet")
    if ! systemctl stop "wg-quick@$FIXED_IFACE"; then
        echo "错误: 接口停止失败，保留全部资源"; return 1
    fi
    if systemctl is-active --quiet "wg-quick@$FIXED_IFACE"; then
        echo "错误: 接口仍处于活动状态，保留全部资源"; return 1
    fi
    wg_iface_snat_remove "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if" || {
        echo "错误: SNAT/转发规则清理失败，保留配置和 IP 占用记录"; return 1;
    }
    wg_iface_snat_flush_conntrack "$SUBNET" || {
        echo "错误: Conntrack 会话清理失败，保留公网 IP 占用记录"; return 1;
    }
    systemctl disable "wg-quick@$FIXED_IFACE" || {
        echo "错误: 无法禁用接口服务，保留配置"; return 1;
    }
    wg_iface_snat_release_public_ip "$CONFIG_DIR/$FIXED_IFACE.public-ip-owned" || {
        echo "错误: 无法释放脚本绑定的公网 IP，保留配置"; return 1;
    }
    used_file="$IP_POOL_DIR/$FIXED_IFACE/used_ips.txt"
    if [[ -f "$used_file" ]]; then
        while IFS= read -r used_ip; do
            [[ -n "$used_ip" ]] || continue
            wg_ip_pool_release "$FIXED_IFACE" "$used_ip" || {
                echo "错误: 公网 IP 占用释放失败: $used_ip"; return 1;
            }
        done < "$used_file"
    fi
    rm -f "$CONFIG_DIR/$FIXED_IFACE.conf" "$CONFIG_DIR/$FIXED_IFACE.subnet" "$CONFIG_DIR/${FIXED_IFACE}_public_ip" "$CONFIG_DIR/$FIXED_IFACE.ext_if" "$CONFIG_DIR/$FIXED_IFACE.wg-lite-managed"
    rm -rf "$CLIENT_DIR/$FIXED_IFACE" "$IP_POOL_DIR/$FIXED_IFACE"
    echo "接口 $FIXED_IFACE 已安全删除"
    log "接口删除成功: $FIXED_IFACE"
)

# 重启接口（优化版）
restart_interface() (
    local public_ip ext_if lock_fd
    exec {lock_fd}>"$CONFIG_DIR/$FIXED_IFACE.lock" || return 1
    flock -x "$lock_fd" || return 1
    public_ip=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null)
    ext_if=$(cat "$CONFIG_DIR/$FIXED_IFACE.ext_if" 2>/dev/null)
    [[ -n "$public_ip" && -n "$ext_if" && -s "$CONFIG_DIR/$FIXED_IFACE.subnet" ]] || {
        echo "错误: 接口 SNAT 元数据缺失"; return 1;
    }
    SUBNET=$(cat "$CONFIG_DIR/$FIXED_IFACE.subnet")
    echo "正在完整重启接口并校验 SNAT/Conntrack 规则..."
    systemctl restart "wg-quick@$FIXED_IFACE" || {
        echo "错误: 接口重启失败"; log "接口重启失败: $FIXED_IFACE"; return 1;
    }
    wg_iface_snat_apply "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if" || {
        echo "错误: 接口启动成功，但 SNAT/Conntrack 规则校验失败"; return 1;
    }
    wg show "$FIXED_IFACE" >/dev/null 2>&1 || { echo "错误: WireGuard 接口状态校验失败"; return 1; }
    echo "接口重启及 SNAT/Conntrack 校验成功"
    log "接口重启及 SNAT/Conntrack 校验成功: $FIXED_IFACE"
)

# 完全卸载
uninstall_wireguard() (
    local confirm file iface public_ip ext_if subnet used_file used_ip
    read -r -p "确定卸载 WireGuard Lite 管理的全部接口吗？(y/N) " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || return 0
    for file in "$CONFIG_DIR"/*.conf; do
        [[ -f "$file" ]] || continue
        iface="${file##*/}"; iface="${iface%.conf}"
        [[ -f "$CONFIG_DIR/$iface.wg-lite-managed" || -f "$CONFIG_DIR/${iface}_public_ip" ]] || continue
        FIXED_IFACE="$iface"
        local lock_fd
        exec {lock_fd}>"$CONFIG_DIR/$iface.lock" || return 1
        flock -x "$lock_fd" || return 1
        public_ip=$(cat "$CONFIG_DIR/${iface}_public_ip" 2>/dev/null)
        ext_if=$(cat "$CONFIG_DIR/$iface.ext_if" 2>/dev/null)
        subnet=$(cat "$CONFIG_DIR/$iface.subnet" 2>/dev/null)
        [[ -n "$public_ip" && -n "$ext_if" && -n "$subnet" ]] || {
            echo "错误: $iface 元数据不完整，停止卸载以避免误删"; return 1;
        }
        systemctl stop "wg-quick@$iface" || { echo "错误: $iface 停止失败"; return 1; }
        systemctl is-active --quiet "wg-quick@$iface" && { echo "错误: $iface 仍活动"; return 1; }
        wg_iface_snat_remove "$iface" "$subnet" "$public_ip" "$ext_if" || { echo "错误: $iface 网络规则清理失败"; return 1; }
        wg_iface_snat_flush_conntrack "$subnet" || { echo "错误: $iface Conntrack 清理失败"; return 1; }
        systemctl disable "wg-quick@$iface" || { echo "错误: $iface 服务禁用失败"; return 1; }
        wg_iface_snat_release_public_ip "$CONFIG_DIR/$iface.public-ip-owned" || { echo "错误: $iface 公网 IP 释放失败"; return 1; }
        used_file="$IP_POOL_DIR/$iface/used_ips.txt"
        if [[ -f "$used_file" ]]; then
            while IFS= read -r used_ip; do
                [[ -n "$used_ip" ]] || continue
                wg_ip_pool_release "$iface" "$used_ip" || { echo "错误: $iface IP $used_ip 释放失败"; return 1; }
            done < "$used_file"
        fi
        rm -f "$CONFIG_DIR/$iface.conf" "$CONFIG_DIR/$iface.nft" "$CONFIG_DIR/$iface-nft-up.sh" "$CONFIG_DIR/$iface.subnet" "$CONFIG_DIR/${iface}_public_ip" "$CONFIG_DIR/$iface.ext_if" "$CONFIG_DIR/$iface.wg-lite-managed"
        rm -rf "$CLIENT_DIR/$iface" "$IP_POOL_DIR/$iface"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
    done
    echo "WireGuard Lite 管理的接口和专属网络规则已卸载。"
    echo "为避免影响其他程序，WireGuard、nftables、Conntrack 软件包及全局防火墙规则均予以保留。"
    log "WireGuard Lite 管理资源卸载完成"
)

# ========================
# 主菜单
# ========================
migrate_interface_snat() (
    local config="$CONFIG_DIR/$FIXED_IFACE.conf" public_ip ext_if marker client_ip nat_ip client_iface lock_fd
    exec {lock_fd}>"$CONFIG_DIR/$FIXED_IFACE.lock" || return 1
    flock -x "$lock_fd" || return 1
    public_ip=$(cat "$CONFIG_DIR/${FIXED_IFACE}_public_ip" 2>/dev/null)
    ext_if=$(cat "$CONFIG_DIR/$FIXED_IFACE.ext_if" 2>/dev/null)
    [[ -n "$public_ip" ]] || { echo "错误: 接口公网 IP 元数据缺失"; return 1; }
    [[ -n "$ext_if" ]] || {
        ext_if=$(ip route show default | awk '/^default/ {print $5; exit}')
        [[ -n "$ext_if" ]] || { echo "错误: 无法确定出口接口"; return 1; }
        printf '%s\n' "$ext_if" > "$CONFIG_DIR/$FIXED_IFACE.ext_if"
        chmod 600 "$CONFIG_DIR/$FIXED_IFACE.ext_if"
    }
    validate_public_ip_pool <(printf '%s\n' "$public_ip") || { echo "错误: 接口公网 IP 不是有效公网 IPv4"; return 1; }
    # Remove legacy per-client SNAT rules and their persisted hooks before switching to interface-wide SNAT.
    while IFS= read -r marker; do
        client_ip=$(sed -n 's/.*client=\([^ ]*\).*/\1/p' <<< "$marker")
        nat_ip=$(sed -n 's/.*nat=\([^ ]*\).*/\1/p' <<< "$marker")
        client_iface=$(sed -n 's/.*iface=\([^ ]*\).*/\1/p' <<< "$marker")
        [[ -n "$client_ip" && -n "$nat_ip" && -n "$client_iface" ]] || {
            echo "错误: 发现无法解析的旧客户端 SNAT 标记，拒绝自动迁移"; return 1;
        }
        wg_iface_snat_flush_conntrack "$client_ip/32" || {
            echo "错误: 无法清理旧客户端 Conntrack 会话: $client_ip"; return 1;
        }
        wg_client_snat_remove_config "$config" "$client_ip" || {
            echo "错误: 无法移除旧客户端 SNAT 配置: $client_ip"; return 1;
        }
        wg_ip_pool_release "$FIXED_IFACE" "$nat_ip" || {
            echo "错误: 无法释放旧客户端公网 IP 占用: $nat_ip"; return 1;
        }
    done < <(grep '^# WG_CLIENT_SNAT ' "$config" 2>/dev/null || :)
    # Collapse legacy per-client reservations so this interface owns exactly one public IP.
    local used_file used_ip
    used_file="$IP_POOL_DIR/$FIXED_IFACE/used_ips.txt"
    if [[ -f "$used_file" ]]; then
        while IFS= read -r used_ip; do
            [[ -n "$used_ip" && "$used_ip" != "$public_ip" ]] || continue
            wg_ip_pool_release "$FIXED_IFACE" "$used_ip" || {
                echo "错误: 无法释放历史客户端公网 IP 占用: $used_ip"; return 1;
            }
        done < "$used_file"
    fi
    if ! grep -qxF "$public_ip" "$used_file" 2>/dev/null; then
        echo "错误: 接口公网 IP 未在该接口的占用记录中，拒绝猜测或重新分配"; return 1;
    fi
    # The old interface must be stopped with its legacy hooks before migration.
    # This path deliberately never invokes iptables or flushes global firewall state.
    wg_iface_snat_ensure_public_ip "$public_ip" "$ext_if" "$CONFIG_DIR/$FIXED_IFACE.public-ip-owned" || {
        echo "错误: 无法确保接口公网 IP 已绑定到出口接口"; return 1;
    }
    wg_iface_snat_configure_config "$config" "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if" "$CONFIG_DIR/$FIXED_IFACE.nft" "$CONFIG_DIR/$FIXED_IFACE-nft-up.sh" || {
        echo "错误: 无法持久化接口 SNAT/Conntrack hooks"; return 1;
    }
    if systemctl is-active --quiet "wg-quick@$FIXED_IFACE"; then
        wg_iface_snat_apply "$FIXED_IFACE" "$SUBNET" "$public_ip" "$ext_if" || {
            echo "错误: 活动接口 SNAT/Conntrack 规则应用失败"; return 1;
        }
    fi
    write_metadata_atomic "$CONFIG_DIR/$FIXED_IFACE.wg-lite-managed" "managed" || {
        echo "错误: 无法写入接口管理标记"; return 1;
    }
    flock -u "$lock_fd"
    exec {lock_fd}>&-
)

select_existing_interface() {
    local -a interfaces=()
    local file choice address host prefix
    for file in "$CONFIG_DIR"/*.conf; do
        [[ -f "$file" ]] || continue
        local iface="${file##*/}"; iface="${iface%.conf}"
        [[ -f "$CONFIG_DIR/$iface.wg-lite-managed" || -f "$CONFIG_DIR/${iface}_public_ip" ]] || continue
        interfaces+=("$iface")
    done
    [[ "${#interfaces[@]}" -gt 0 ]] || { echo "错误: 没有 WireGuard Lite 管理的接口"; return 1; }
    echo "可用 WireGuard Lite 接口:"
    for ((i=0; i<${#interfaces[@]}; i++)); do printf '%d) %s\n' "$((i+1))" "${interfaces[$i]}"; done
    read -r -p "选择接口编号: " choice
    [[ "$choice" =~ ^[0-9]+$ && "$choice" -ge 1 && "$choice" -le "${#interfaces[@]}" ]] || {
        echo "错误: 接口选择无效"; return 1;
    }
    FIXED_IFACE="${interfaces[$((choice-1))]}"
    if [[ -s "$CONFIG_DIR/$FIXED_IFACE.subnet" ]]; then
        SUBNET=$(cat "$CONFIG_DIR/$FIXED_IFACE.subnet")
    else
        address=$(awk -F'[[:space:]]*=[[:space:]]*' '/^[[:space:]]*Address[[:space:]]*=/ {print $2; exit}' "$CONFIG_DIR/$FIXED_IFACE.conf")
        host="${address%%/*}"; prefix="${address##*/}"
        [[ "$prefix" == 24 && "$host" == *.* ]] || { echo "错误: 无法确定接口子网"; return 1; }
        SUBNET="${host%.*}.0/24"
    fi
    migrate_interface_snat || return 1;
}

configure_ip_allocation_mode() {
    local current
    wg_ip_pool_migrate_exclusive || {
        echo "错误: 公网 IP 池存在跨接口重复占用；先清理重复记录后才能切换到独占模式"; return 1;
    }
    current=$(wg_ip_pool_current_mode) || {
        echo "错误: IP 池模式异常；请检查是否存在历史 shared 模式或重复占用"; return 1;
    }
    [[ "$current" == exclusive ]] || {
        echo "错误: 每个接口必须独占一个公网 IP，禁止 shared 模式"; return 1;
    }
    echo "公网 IP 分配策略固定为 exclusive：每个 WireGuard 接口独占一个公网 IPv4。"
}

main_menu() {
    PS3='请选择操作: '
    options=("安装依赖" "创建接口" "添加客户端" "删除客户端" "重启接口" "删除接口" "公网IP分配模式" "卸载 WireGuard Lite 管理资源" "退出")
    select opt in "${options[@]}"; do
        case "$opt" in
            "安装依赖") install_dependencies ;;
            "创建接口") create_interface ;;
            "添加客户端") select_existing_interface && add_client ;;
            "删除客户端") select_existing_interface && delete_client ;;
            "重启接口") select_existing_interface && restart_interface ;;
            "删除接口") select_existing_interface && delete_interface ;;
            "公网IP分配模式") configure_ip_allocation_mode ;;
            "卸载 WireGuard Lite 管理资源") uninstall_wireguard ;;
            "退出") echo "配置已保存，再见！"; log "脚本正常退出"; break ;;
            *) echo "无效选项" ;;
        esac
    done
}

# 初始化
mkdir -p "$CLIENT_DIR" "$IP_POOL_DIR"
init_ip_pool
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

main_menu
