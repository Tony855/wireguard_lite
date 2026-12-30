#!/usr/bin/env bash
# Interface-scoped SNAT and stateful forwarding. Linux conntrack owns reverse NAT.

wg_iface_snat_validate() {
    local iface="${1:-}" subnet="${2:-}" public_ip="${3:-}" ext_if="${4:-}"
    wg_ip_pool_validate_interface "$iface" &&
        [[ "$subnet" =~ ^([0-9]{1,3}\\.){3}0/24$ ]] &&
        wg_ip_pool_validate_ipv4 "${subnet%/*}" &&
        wg_ip_pool_validate_ipv4 "$public_ip" &&
        [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

wg_iface_snat_comment() {
    printf 'wireguard-lite:%s' "$1"
}

wg_iface_snat_rule_add() {
    local table="$1"; shift
    local chain="$1"; shift
    local status
    if [[ -n "$table" ]]; then
        iptables -t "$table" -C "$chain" "$@" 2>/dev/null
        status=$?
        (( status == 0 )) && return 0
        (( status == 1 )) || return "$status"
        iptables -t "$table" -I "$chain" 1 "$@"
    else
        iptables -C "$chain" "$@" 2>/dev/null
        status=$?
        (( status == 0 )) && return 0
        (( status == 1 )) || return "$status"
        iptables -I "$chain" 1 "$@"
    fi
}

wg_iface_snat_rule_delete() {
    local table="$1"; shift
    local chain="$1"; shift
    local status
    while :; do
        if [[ -n "$table" ]]; then
            iptables -t "$table" -C "$chain" "$@" 2>/dev/null
            status=$?
        else
            iptables -C "$chain" "$@" 2>/dev/null
            status=$?
        fi
        if (( status == 0 )); then
            if [[ -n "$table" ]]; then
                iptables -t "$table" -D "$chain" "$@" || return 1
            else
                iptables -D "$chain" "$@" || return 1
            fi
        elif (( status == 1 )); then
            return 0
        else
            return "$status"
        fi
    done
}

wg_iface_snat_apply() {
    local iface="$1" subnet="$2" public_ip="$3" ext_if="$4"
    local comment had_snat=0 had_out=0
    wg_iface_snat_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    comment="$(wg_iface_snat_comment "$iface")"

    iptables -t nat -C POSTROUTING -s "$subnet" -o "$ext_if" \
        -m conntrack --ctstate NEW -m comment --comment "$comment" -j SNAT --to-source "$public_ip" 2>/dev/null && had_snat=1
    iptables -C FORWARD -i "$iface" -o "$ext_if" -s "$subnet" \
        -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$comment" -j ACCEPT 2>/dev/null && had_out=1

    wg_iface_snat_rule_add nat POSTROUTING -s "$subnet" -o "$ext_if" \
        -m conntrack --ctstate NEW -m comment --comment "$comment" \
        -j SNAT --to-source "$public_ip" || return 1

    if ! wg_iface_snat_rule_add "" FORWARD -i "$iface" -o "$ext_if" -s "$subnet" \
        -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$comment" -j ACCEPT; then
        (( had_snat )) || wg_iface_snat_rule_delete nat POSTROUTING -s "$subnet" -o "$ext_if" \
            -m conntrack --ctstate NEW -m comment --comment "$comment" -j SNAT --to-source "$public_ip" || :
        return 1
    fi

    if ! wg_iface_snat_rule_add "" FORWARD -i "$ext_if" -o "$iface" -d "$subnet" \
        -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$comment" -j ACCEPT; then
        (( had_out )) || wg_iface_snat_rule_delete "" FORWARD -i "$iface" -o "$ext_if" -s "$subnet" \
            -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$comment" -j ACCEPT || :
        (( had_snat )) || wg_iface_snat_rule_delete nat POSTROUTING -s "$subnet" -o "$ext_if" \
            -m conntrack --ctstate NEW -m comment --comment "$comment" -j SNAT --to-source "$public_ip" || :
        return 1
    fi
}

wg_iface_snat_remove() {
    local iface="$1" subnet="$2" public_ip="$3" ext_if="$4" failed=0 comment
    wg_iface_snat_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    comment="$(wg_iface_snat_comment "$iface")"

    wg_iface_snat_rule_delete nat POSTROUTING -s "$subnet" -o "$ext_if" \
        -m conntrack --ctstate NEW -m comment --comment "$comment" -j SNAT --to-source "$public_ip" || failed=1
    wg_iface_snat_rule_delete "" FORWARD -i "$iface" -o "$ext_if" -s "$subnet" \
        -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment "$comment" -j ACCEPT || failed=1
    wg_iface_snat_rule_delete "" FORWARD -i "$ext_if" -o "$iface" -d "$subnet" \
        -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$comment" -j ACCEPT || failed=1
    return "$failed"
}

wg_iface_snat_flush_conntrack() {
    local source="${1:-}" ip prefix
    [[ "$source" == */* ]] || return 2
    ip="${source%/*}"
    prefix="${source##*/}"
    wg_ip_pool_validate_ipv4 "$ip" || return 2
    [[ "$prefix" == 24 || "$prefix" == 32 ]] || return 2
    command -v conntrack >/dev/null 2>&1 || return 127
    conntrack -D -s "$source" >/dev/null 2>&1
}

wg_iface_snat_ensure_public_ip() {
    local public_ip="$1" ext_if="$2" ownership_file="$3" found tmp
    wg_ip_pool_validate_ipv4 "$public_ip" || return 2
    [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || return 2

    found="$(ip -o -4 addr show dev "$ext_if" 2>/dev/null |
        awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{print found+0}')"
    [[ "$found" == 1 ]] && return 0

    if ip -o -4 addr show 2>/dev/null |
        awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{exit !found}'; then
        echo "Public IP $public_ip is already assigned to another interface" >&2
        return 1
    fi

    ip address add "$public_ip/32" dev "$ext_if" || return 1
    tmp="$(mktemp "${ownership_file}.XXXXXX")" || {
        ip address del "$public_ip/32" dev "$ext_if" || :
        return 1
    }
    printf '%s %s\\n' "$ext_if" "$public_ip" > "$tmp" || {
        rm -f "$tmp"
        ip address del "$public_ip/32" dev "$ext_if" || :
        return 1
    }
    chmod 600 "$tmp" && mv -f "$tmp" "$ownership_file" || {
        rm -f "$tmp"
        ip address del "$public_ip/32" dev "$ext_if" || :
        return 1
    }
}

wg_iface_snat_release_public_ip() {
    local ownership_file="$1" ext_if public_ip
    [[ -f "$ownership_file" ]] || return 0
    read -r ext_if public_ip < "$ownership_file" || return 1
    [[ -n "$ext_if" && -n "$public_ip" ]] || return 1
    wg_ip_pool_validate_ipv4 "$public_ip" || return 1
    [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || return 1

    if ip -o -4 addr show dev "$ext_if" 2>/dev/null |
        awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{exit !found}'; then
        ip address del "$public_ip/32" dev "$ext_if" || return 1
    fi
    rm -f "$ownership_file"
}

wg_iface_snat_configure_config() {
    local config="$1" iface="$2" subnet="$3" public_ip="$4" ext_if="$5" tmp
    wg_iface_snat_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    [[ -f "$config" ]] || return 1
    tmp="$(mktemp "${config}.XXXXXX")" || return 1

    awk -v iface="$iface" -v subnet="$subnet" -v ip="$public_ip" -v ext="$ext_if" '
        /^# WG_INTERFACE_SNAT / { replacing=1; removed=0; next }
        replacing && /^(PreUp|PostUp|PreDown)[[:space:]]*=/ && removed < 7 { removed++; next }
        replacing { replacing=0 }
        index($0, "iptables -t nat") && index($0, "-s " subnet) &&
            index($0, "-o " ext) && index($0, "-j MASQUERADE") { next }
        /^ListenPort[[:space:]]*=/ && !inserted {
            print
            print "# WG_INTERFACE_SNAT iface=" iface " public_ip=" ip " ext_if=" ext " subnet=" subnet
            print "PreUp = ip -4 addr show dev " ext " | grep -Fq " sprintf("%c",39) ip "/" sprintf("%c",39) " || ip address add " ip "/32 dev " ext
            print "PostUp = iptables -t nat -C POSTROUTING -s " subnet " -o " ext " -m conntrack --ctstate NEW -m comment --comment wireguard-lite:" iface " -j SNAT --to-source " ip " || iptables -t nat -I POSTROUTING 1 -s " subnet " -o " ext " -m conntrack --ctstate NEW -m comment --comment wireguard-lite:" iface " -j SNAT --to-source " ip
            print "PostUp = iptables -C FORWARD -i " iface " -o " ext " -s " subnet " -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment wireguard-lite:" iface " -j ACCEPT || iptables -I FORWARD 1 -i " iface " -o " ext " -s " subnet " -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment wireguard-lite:" iface " -j ACCEPT"
            print "PostUp = iptables -C FORWARD -i " ext " -o " iface " -d " subnet " -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment wireguard-lite:" iface " -j ACCEPT || iptables -I FORWARD 1 -i " ext " -o " iface " -d " subnet " -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment wireguard-lite:" iface " -j ACCEPT"
            print "PreDown = iptables -t nat -D POSTROUTING -s " subnet " -o " ext " -m conntrack --ctstate NEW -m comment --comment wireguard-lite:" iface " -j SNAT --to-source " ip " 2>/dev/null || true"
            print "PreDown = iptables -D FORWARD -i " iface " -o " ext " -s " subnet " -m conntrack --ctstate NEW,ESTABLISHED,RELATED -m comment --comment wireguard-lite:" iface " -j ACCEPT 2>/dev/null || true"
            print "PreDown = iptables -D FORWARD -i " ext " -o " iface " -d " subnet " -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment wireguard-lite:" iface " -j ACCEPT 2>/dev/null || true"
            inserted=1
            next
        }
        { print }
        END { if (!inserted) exit 3 }
    ' "$config" > "$tmp" || { rm -f "$tmp"; return 1; }

    chmod 600 "$tmp" && mv -f "$tmp" "$config"
}
