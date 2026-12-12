#!/bin/bash
# IPv4 CIDR validation and overlap helpers for WireGuard Lite.
# Functions set SUBNET_* globals and do not mutate system networking.

ipv4_to_int() {
    local ip="$1" a b c d
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    a="${BASH_REMATCH[1]}"; b="${BASH_REMATCH[2]}"
    c="${BASH_REMATCH[3]}"; d="${BASH_REMATCH[4]}"
    (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 )) || return 1
    IPV4_INT=$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
}

cidr_to_range() {
    local cidr="$1" allow_host="${2:-strict}" ip prefix address mask
    [[ "$cidr" == */* ]] || return 1
    ip="${cidr%/*}"
    prefix="${cidr##*/}"
    [[ "$prefix" =~ ^[0-9]{1,2}$ ]] || return 1
    (( 10#$prefix >= 0 && 10#$prefix <= 32 )) || return 1
    ipv4_to_int "$ip" || return 1
    address=$IPV4_INT
    if (( 10#$prefix == 0 )); then
        mask=0
    else
        mask=$(( (0xFFFFFFFF << (32 - 10#$prefix)) & 0xFFFFFFFF ))
    fi
    SUBNET_START=$(( address & mask ))
    SUBNET_END=$(( SUBNET_START | (0xFFFFFFFF ^ mask) ))
    [[ "$allow_host" == "relaxed" ]] || (( address == SUBNET_START )) || return 2
    SUBNET_PREFIX=$((10#$prefix))
    SUBNET_NETWORK=$(printf '%d.%d.%d.%d' \
        $(( (SUBNET_START >> 24) & 255 )) $(( (SUBNET_START >> 16) & 255 )) \
        $(( (SUBNET_START >> 8) & 255 )) $(( SUBNET_START & 255 )))
}

validate_subnet() {
    local input="$1"
    if ! cidr_to_range "$input"; then
        echo "错误: 子网无效或不是规范网络地址（示例：192.168.1.0/24，前缀范围 /0 至 /32）" >&2
        return 1
    fi
}

subnet_conflicts_with_existing() {
    local candidate_start="$SUBNET_START" candidate_end="$SUBNET_END"
    local conf line value entry
    local -a entries
    for conf in "$CONFIG_DIR"/*.conf; do
        [[ -f "$conf" ]] || continue
        while IFS= read -r line; do
            value="${line#*=}"
            IFS=',' read -r -a entries <<< "$value"
            for entry in "${entries[@]}"; do
                entry="${entry//[[:space:]]/}"
                [[ "$entry" == *.* ]] || continue
                [[ "$entry" == */* ]] || entry="$entry/32"
                if ! cidr_to_range "$entry" relaxed; then
                    echo "错误: 现有配置 $conf 包含无法解析的 IPv4 网段: $entry" >&2
                    return 1
                fi
                if (( candidate_start <= SUBNET_END && SUBNET_START <= candidate_end )); then
                    echo "错误: 子网与现有 WireGuard 地址或 Peer 网段冲突: $entry ($conf)" >&2
                    return 1
                fi
            done
        done < <(grep -E '^[[:space:]]*(Address|AllowedIPs)[[:space:]]*=' "$conf" || true)
    done
    return 0
}

subnet_is_peer_allowed() {
    local iface="$1" requested="$2" conf
    conf="$CONFIG_DIR/$iface.conf"
    local line value entry
    local -a entries
    [[ -f "$conf" ]] || return 1
    while IFS= read -r line; do
        value="${line#*=}"
        IFS=',' read -r -a entries <<< "$value"
        for entry in "${entries[@]}"; do
            entry="${entry//[[:space:]]/}"
            [[ "$entry" == "$requested" ]] && return 0
        done
    done < <(grep -E '^[[:space:]]*AllowedIPs[[:space:]]*=' "$conf" || true)
    echo "错误: 子网 $requested 未配置为接口 $iface 的 Peer AllowedIPs" >&2
    return 1
}

allocate_downstream_ips() {
    local subnet="$1" count="$2" mapping candidate base_ip i
    local -A assigned=()
    DOWNSTREAM_IPS=()
    cidr_to_range "$subnet" || return 1
    (( SUBNET_PREFIX == 24 )) || {
        echo "错误: 下游设备目前只支持 /24 子网" >&2
        return 1
    }
    base_ip=$(printf '%d.%d.%d.' $(( (SUBNET_START >> 24) & 255 )) \
        $(( (SUBNET_START >> 16) & 255 )) $(( (SUBNET_START >> 8) & 255 )))
    for mapping in "$CONFIG_DIR"/route_mappings_*.json; do
        [[ -f "$mapping" ]] || continue
        while IFS= read -r candidate; do
            [[ -n "$candidate" ]] && assigned["$candidate"]=1
        done < <(jq -r 'keys[]' "$mapping" 2>/dev/null)
    done
    for ((i=2; i<=254 && ${#DOWNSTREAM_IPS[@]}<count; i++)); do
        candidate="${base_ip}$i"
        [[ -n "${assigned[$candidate]+x}" ]] || DOWNSTREAM_IPS+=("$candidate")
    done
    if (( ${#DOWNSTREAM_IPS[@]} != count )); then
        echo "错误: 子网中可分配的未映射地址不足；请检查 DHCP/静态地址规划" >&2
        return 1
    fi
}
