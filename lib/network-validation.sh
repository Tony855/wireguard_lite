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

# Validate a comma-separated list of IPv4 DNS resolvers and normalize spacing.
validate_dns_servers() {
    local input="${1:-}" item
    local -a entries=() normalized=()
    [[ -n "$input" ]] || { echo "DNS 服务器列表不能为空" >&2; return 1; }
    IFS=',' read -r -a entries <<< "$input"
    (( ${#entries[@]} >= 1 && ${#entries[@]} <= 4 )) || {
        echo "DNS 服务器数量必须为 1 至 4 个" >&2
        return 1
    }
    for item in "${entries[@]}"; do
        item="${item//[[:space:]]/}"
        ipv4_to_int "$item" || {
            echo "DNS 服务器 IPv4 无效: $item" >&2
            return 1
        }
        [[ "$item" != "0.0.0.0" ]] || {
            echo "DNS 服务器不能是 0.0.0.0" >&2
            return 1
        }
        normalized+=("$item")
    done
    DNS_SERVERS_NORMALIZED=$(printf '%s, ' "${normalized[@]}")
    DNS_SERVERS_NORMALIZED="${DNS_SERVERS_NORMALIZED%, }"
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

# Match only an exact per-device SNAT rule. Token parsing avoids substring IP matches.
snat_rule_matches() {
    local line="$1" dip="$2" pub="$3"
    local -a fields
    local source="" target="" has_snat=false i
    read -r -a fields <<< "$line"
    [[ "${fields[0]:-}" == "-A" && "${fields[1]:-}" == "POSTROUTING" ]] || return 1
    for ((i=2; i<${#fields[@]}; i++)); do
        case "${fields[$i]}" in
            -s) (( i+1 < ${#fields[@]} )) && source="${fields[$((i+1))]}" ;;
            -s=*) source="${fields[$i]#-s=}" ;;
            -j) (( i+1 < ${#fields[@]} )) && [[ "${fields[$((i+1))]}" == "SNAT" ]] && has_snat=true ;;
            --to-source) (( i+1 < ${#fields[@]} )) && target="${fields[$((i+1))]}" ;;
            --to-source=*) target="${fields[$i]#--to-source=}" ;;
        esac
    done
    [[ ( "$source" == "$dip" || "$source" == "$dip/32" ) && "$target" == "$pub" && "$has_snat" == true ]]
}

remove_managed_device_snat() {
    local dip="$1" pub="$2" rules line
    local -a fields
    ipv4_to_int "$dip" && ipv4_to_int "$pub" || return 1
    rules=$(iptables-save -t nat) || return 1
    while IFS= read -r line; do
        snat_rule_matches "$line" "$dip" "$pub" || continue
        read -r -a fields <<< "$line"
        iptables -t nat -D POSTROUTING "${fields[@]:2}" || return 1
    done <<< "$rules"
    rules=$(iptables-save -t nat) || return 1
    while IFS= read -r line; do
        if snat_rule_matches "$line" "$dip" "$pub"; then
            echo "SNAT rule still exists for $dip -> $pub" >&2
            return 1
        fi
    done <<< "$rules"
    return 0
}

# Only globally routable unicast IPv4 addresses may enter the SNAT pool.
validate_public_ip_pool() {
    local file="$1" ip value
    local -A seen=()
    [[ -f "$file" ]] || { echo "公网IP池文件不存在: $file" >&2; return 1; }
    while IFS= read -r ip || [[ -n "$ip" ]]; do
        ip="${ip%%#*}"
        ip="${ip//[[:space:]]/}"
        [[ -n "$ip" ]] || continue
        ipv4_to_int "$ip" || { echo "公网IP池包含无效IPv4: $ip" >&2; return 1; }
        value=$IPV4_INT
        # Exclude non-global unicast ranges, including RFC1918, CGNAT,
        # documentation, benchmarking, protocol-assignment and reserved blocks.
        if (( (value >> 24) == 0 || (value >> 24) == 10 ||
              (value >> 24) == 127 || (value >> 24) >= 224 ||
              (value >> 20) == 0xAC1 ||
              (value >> 16) == 0xC0A8 ||
              (value >> 16) == 0xA9FE ||
              (value >> 8) == 0xC00000 ||
              (value >> 8) == 0xC00002 ||
              (value >> 8) == 0xC05863 ||
              (value >> 8) == 0xC63364 ||
              (value >> 8) == 0xCB0071 ||
              (value >> 17) == 0xC612 ||
              (value >> 22) == 0x191 ||
              (value >> 24) == 100 && ((value >> 18) & 0x3F) == 0x10 ||
              value == 0xFFFFFFFF )); then
            echo "公网IP池包含非公网/保留IPv4: $ip" >&2
            return 1
        fi
        [[ -z "${seen[$value]+x}" ]] || { echo "公网IP池存在重复地址: $ip" >&2; return 1; }
        seen["$value"]=1
    done < "$file"
    (( ${#seen[@]} > 0 )) || { echo "公网IP池为空" >&2; return 1; }
}
