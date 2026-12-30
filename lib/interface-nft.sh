#!/usr/bin/env bash
# Native nftables backend: one independently-owned inet table per WireGuard interface.
# No iptables compatibility layer is used. Conntrack remains the kernel state engine.

wg_nft_validate() {
    local iface="${1:-}" subnet="${2:-}" public_ip="${3:-}" ext_if="${4:-}"
    wg_ip_pool_validate_interface "$iface" &&
        [[ "$subnet" =~ ^([0-9]{1,3}\.){3}0/24$ ]] &&
        wg_ip_pool_validate_ipv4 "${subnet%/*}" &&
        wg_ip_pool_validate_ipv4 "$public_ip" &&
        [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

wg_nft_table_name() {
    local iface="${1:-}" encoded
    wg_ip_pool_validate_interface "$iface" || return 2
    # Hex encoding is collision-free (wg-a and wg_a must never share a table).
    encoded="$(printf '%s' "$iface" | od -An -tx1 | tr -d ' \n')" || return 1
    printf 'wglt_%s' "$encoded"
}

# Emit one complete atomic nft transaction. The table is dedicated to this
# interface, so replacing its chains cannot flush rules owned by other software.
wg_nft_apply() {
    local iface="$1" subnet="$2" public_ip="$3" ext_if="$4" table
    wg_nft_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    command -v nft >/dev/null 2>&1 || return 127
    table="$(wg_nft_table_name "$iface")" || return 2

    nft -exist -f - <<NFT_RULES
add table inet $table
add chain inet $table forward { type filter hook forward priority filter; policy accept; }
add chain inet $table postrouting { type nat hook postrouting priority srcnat; policy accept; }
flush chain inet $table forward
flush chain inet $table postrouting
add rule inet $table forward iifname "$iface" oifname "$ext_if" ip saddr $subnet ct state new,established,related accept
add rule inet $table forward iifname "$ext_if" oifname "$iface" ip daddr $subnet ct state established,related accept
add rule inet $table postrouting ip saddr $subnet oifname "$ext_if" snat to $public_ip
NFT_RULES
}

wg_nft_remove() {
    local iface="${1:-}" table
    table="$(wg_nft_table_name "$iface")" || return 2
    command -v nft >/dev/null 2>&1 || return 127
    local tables
    tables="$(nft list tables 2>/dev/null)" || return 1
    grep -qxF "table inet $table" <<< "$tables" || return 0
    nft delete table inet "$table" || return 1
}

wg_nft_flush_conntrack() {
    local source="${1:-}" ip prefix
    [[ "$source" == */* ]] || return 2
    ip="${source%/*}"
    prefix="${source##*/}"
    wg_ip_pool_validate_ipv4 "$ip" || return 2
    [[ "$prefix" == 24 || "$prefix" == 32 ]] || return 2
    command -v conntrack >/dev/null 2>&1 || return 127
    conntrack -D -s "$source" >/dev/null 2>&1
}

# Persist a generated nft file with atomic replacement and restrictive permissions.
wg_nft_write_rules_file() {
    local target="$1" iface="$2" subnet="$3" public_ip="$4" ext_if="$5" tmp
    wg_nft_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    tmp="$(mktemp "${target}.XXXXXX")" || return 1
    cat > "$tmp" <<NFT_RULES
add table inet $(wg_nft_table_name "$iface")
add chain inet $(wg_nft_table_name "$iface") forward { type filter hook forward priority filter; policy accept; }
add chain inet $(wg_nft_table_name "$iface") postrouting { type nat hook postrouting priority srcnat; policy accept; }
flush chain inet $(wg_nft_table_name "$iface") forward
flush chain inet $(wg_nft_table_name "$iface") postrouting
add rule inet $(wg_nft_table_name "$iface") forward iifname "$iface" oifname "$ext_if" ip saddr $subnet ct state new,established,related accept
add rule inet $(wg_nft_table_name "$iface") forward iifname "$ext_if" oifname "$iface" ip daddr $subnet ct state established,related accept
add rule inet $(wg_nft_table_name "$iface") postrouting ip saddr $subnet oifname "$ext_if" snat to $public_ip
NFT_RULES
    chmod 600 "$tmp" && mv -f "$tmp" "$target" || {
        rm -f "$tmp"
        return 1
    }
}
